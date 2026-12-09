mod crl;
mod policy;
mod vek;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

use sev::certs::snp::{Certificate, Verifiable};
use sev::firmware::guest::AttestationReport;
use sev::parser::ByteParser;

use crate::collateral::{AmdCrl, AmdKey, CollateralUsed, Store, Vcek};
use crate::error::{AttestationError, Result};
use crate::platform::Platform;
use crate::types::{PlatformType, ProcessorGeneration, SnpTcb};

use crl::issuer_revoked;
pub(crate) use crl::{vek_revoked, verify_crl_signature};
pub(crate) use policy::snp_tcb;
use policy::{check_host_data_bindings, match_padded, ReportDataMode};
pub use policy::{check_report_bindings, evaluate_report, min_tcb_met, SnpParams, SnpResult};
pub(crate) use vek::is_vlek_cert;
use vek::ParsedVek;
pub use vek::{
    check_vek_binding, verify_cert_chain, verify_vcek_tcb, verify_vek_endorsement,
    verify_vek_validity_period,
};

use super::evidence::SnpEvidence;
use super::measurement_registers;

/// SNP Attestation Report version (must be >= 3 for cpuid fields).
const MIN_REPORT_VERSION: u32 = 3;

/// Maximum supported SNP report version.
/// Matches Trustee's upper bound — future versions may change field layout.
pub const MAX_REPORT_VERSION: u32 = 5;

/// The SEV-SNP collateral set.
pub struct SnpCollateralSet {
    /// The VEK the report is signed with (DER): carried in the evidence (a
    /// VCEK or VLEK), or the VCEK fetched from AMD KDS.
    pub vek: Vec<u8>,
    pub crl: AmdCrl,
}

struct VerifiedInlineReport {
    measurement: [u8; 48],
    gen: ProcessorGeneration,
    vek: Vec<u8>,
    key: AmdKey,
}

impl VerifiedInlineReport {
    async fn gather_crl_with<T, F, Fut>(
        self,
        store: &Store,
        now: i64,
        after_verified: F,
    ) -> Result<(SnpCollateralSet, Vec<CollateralUsed>, T)>
    where
        F: FnOnce([u8; 48]) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T>> + Send,
    {
        let crl_id = (self.gen, self.key);
        let (crl, extra) = futures_util::join!(
            store.get::<AmdCrl>(&crl_id, now),
            after_verified(self.measurement),
        );
        let (crl, used) = crl?;
        let collateral = SnpCollateralSet { vek: self.vek, crl };
        Ok((collateral, vec![used], extra?))
    }
}

struct UnverifiedReport {
    report: AttestationReport,
    gen: ProcessorGeneration,
    tcb: SnpTcb,
}

impl UnverifiedReport {
    async fn fetch_vcek_and_verify<T, F, Fut>(
        self,
        store: &Store,
        now: i64,
        after_verified: F,
    ) -> Result<(SnpCollateralSet, Vec<CollateralUsed>, T)>
    where
        F: FnOnce([u8; 48]) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T>> + Send,
    {
        let vcek_id = (self.gen, self.report.chip_id, self.tcb);
        let crl_id = (self.gen, AmdKey::Vcek);
        let (vcek, crl) = futures_util::join!(
            store.get::<Vcek>(&vcek_id, now),
            store.get::<AmdCrl>(&crl_id, now),
        );
        let (vcek, vcek_used) = vcek?;
        check_report(&self.report, &vcek.der, self.gen, now)?;
        let (crl, crl_used) = crl?;
        let extra = after_verified(self.report.measurement).await?;
        let collateral = SnpCollateralSet { vek: vcek.der, crl };
        Ok((collateral, vec![vcek_used, crl_used], extra))
    }
}

enum PreparedSnpReport {
    VerifiedInline(VerifiedInlineReport),
    NeedsVcek(Box<UnverifiedReport>),
}

impl PreparedSnpReport {
    fn prepare(evidence: &SnpEvidence, now: i64) -> Result<Self> {
        let (_, report, gen) = parse_evidence(evidence)?;
        if let Some(vek) = inline_vek(evidence)? {
            let key = check_report(&report, &vek, gen, now)?;
            return Ok(Self::VerifiedInline(VerifiedInlineReport {
                measurement: report.measurement,
                gen,
                vek,
                key,
            }));
        }
        if report.chip_id.iter().all(|&b| b == 0) {
            return Err(AttestationError::CertChainError(
                "evidence carries no VEK and the report's CHIP_ID is masked".into(),
            ));
        }
        let tcb = snp_tcb(&report.reported_tcb);
        if gen == ProcessorGeneration::Turin && tcb.fmc.is_none() {
            return Err(AttestationError::QuoteParseFailed(
                "Turin report missing FMC TCB field".into(),
            ));
        }
        Ok(Self::NeedsVcek(Box::new(UnverifiedReport {
            report,
            gen,
            tcb,
        })))
    }
}

impl SnpCollateralSet {
    /// Gather SNP collateral for `evidence`, running `after_verified` only once
    /// the report signature and VEK endorsement have passed. With an inline VEK
    /// the callback runs concurrently with the CRL fetch; without one it runs
    /// after VCEK verification and the CRL fetch succeed.
    pub(crate) async fn gather_with<T, F, Fut>(
        evidence: &SnpEvidence,
        store: &Store,
        now: i64,
        after_verified: F,
    ) -> Result<(Self, Vec<CollateralUsed>, T)>
    where
        F: FnOnce([u8; 48]) -> Fut + Send,
        Fut: std::future::Future<Output = Result<T>> + Send,
    {
        match PreparedSnpReport::prepare(evidence, now)? {
            PreparedSnpReport::VerifiedInline(verified) => {
                verified.gather_crl_with(store, now, after_verified).await
            }
            PreparedSnpReport::NeedsVcek(unverified) => {
                unverified
                    .fetch_vcek_and_verify(store, now, after_verified)
                    .await
            }
        }
    }
}

/// Bare-metal AMD SEV-SNP.
pub struct Snp;

impl Platform for Snp {
    const KIND: PlatformType = PlatformType::Snp;
    type Evidence = SnpEvidence;
    type Params = SnpParams;
    type Result = SnpResult;
    type CollateralSet = SnpCollateralSet;

    fn validate(params: &SnpParams) -> Result<()> {
        params.validate()
    }

    /// The VEK (unless the evidence carries it) and the AMD CRL for its
    /// issuer. A report that carries its VEK is checked before anything is
    /// fetched; otherwise an unverified CHIP_ID names the VCEK to fetch, and
    /// the report is checked against it before the collateral is returned.
    async fn gather(
        evidence: &SnpEvidence,
        store: &Store,
        now: i64,
    ) -> Result<(SnpCollateralSet, Vec<CollateralUsed>)> {
        let (set, used, ()) =
            SnpCollateralSet::gather_with(evidence, store, now, |_| std::future::ready(Ok(())))
                .await?;
        Ok((set, used))
    }

    fn evaluate(
        evidence: &SnpEvidence,
        params: &SnpParams,
        collateral: &SnpCollateralSet,
        now: i64,
    ) -> Result<SnpResult> {
        let mode = params.validate_mode()?;
        let (_, report, gen) = parse_evidence(evidence)?;
        let key = check_report(&report, &collateral.vek, gen, now)?;

        let revoked = issuer_revoked(key, &collateral.crl, gen)?;
        let mut result = evaluate_report(&report, params, Some(!revoked));
        // Host-data pins must run before measurement_registers gates on result.passed().
        check_host_data_bindings(&mut result, &report, params)?;
        match mode {
            ReportDataMode::Direct(expected) => {
                result.report_data_match = match_padded(expected, &report.report_data[..])?;
            }
            ReportDataMode::MeasurementRegisters {
                caller_data,
                expected,
            } => {
                measurement_registers::check_measurement_registers(
                    &mut result,
                    &report.report_data,
                    evidence.event_log.as_deref(),
                    caller_data,
                    expected,
                )?;
            }
        }
        Ok(result)
    }
}

/// Decode and parse the report, check its version, and find its generation.
pub(crate) fn parse_evidence(
    evidence: &SnpEvidence,
) -> Result<(Vec<u8>, AttestationReport, ProcessorGeneration)> {
    crate::utils::check_field_size("attestation_report", evidence.attestation_report.len())?;
    let report_bytes = BASE64
        .decode(&evidence.attestation_report)
        .map_err(|e| AttestationError::EvidenceDeserialize(format!("base64 decode: {e}")))?;
    let (report, gen) = supported_report(&report_bytes)?;
    Ok((report_bytes, report, gen))
}

/// Parse a report, check its version, and find its generation: what a report
/// must pass before anything else about it is verified.
pub(crate) fn supported_report(
    report_bytes: &[u8],
) -> Result<(AttestationReport, ProcessorGeneration)> {
    let report = parse_report(report_bytes)?;
    if report.version < MIN_REPORT_VERSION || report.version > MAX_REPORT_VERSION {
        return Err(AttestationError::UnsupportedReportVersion {
            version: report.version,
            min: MIN_REPORT_VERSION,
            max: MAX_REPORT_VERSION,
        });
    }
    // v3+ reports carry the CPUID fields.
    let (Some(family), Some(model)) = (report.cpuid_fam_id, report.cpuid_mod_id) else {
        return Err(AttestationError::QuoteParseFailed(
            "v3+ SNP report missing CPUID fields".to_string(),
        ));
    };
    let gen = ProcessorGeneration::from_cpuid(family, model).ok_or_else(|| {
        AttestationError::QuoteParseFailed(format!(
            "unknown processor: family=0x{family:02X}, model=0x{model:02X}"
        ))
    })?;
    Ok((report, gen))
}

/// The VEK chains to the bundled AMD roots (VLEK auto-detected), is valid at
/// `now` and names the report's chip and TCB, and it signed the report.
pub(super) fn check_report(
    report: &AttestationReport,
    vek: &[u8],
    gen: ProcessorGeneration,
    now: i64,
) -> Result<AmdKey> {
    let parsed = ParsedVek::parse(vek)?;
    let cert = parsed.verify_endorsement(report, gen, now)?;
    (&cert, report)
        .verify()
        .map_err(|e| AttestationError::SignatureVerificationFailed(format!("{e}")))?;
    Ok(parsed.key)
}

fn inline_vek(evidence: &SnpEvidence) -> Result<Option<Vec<u8>>> {
    evidence
        .cert_chain
        .as_ref()
        .map(|chain| {
            BASE64
                .decode(&chain.vcek)
                .map_err(|e| AttestationError::CertChainError(format!("VCEK base64: {e}")))
        })
        .transpose()
}

/// Verify a report signature against a VCEK certificate.
/// Delegates to the sev crate's Verifiable trait.
pub fn verify_report_signature(report_bytes: &[u8], vcek_der: &[u8]) -> Result<()> {
    let report = AttestationReport::from_bytes(report_bytes)
        .map_err(|e| AttestationError::QuoteParseFailed(format!("SNP report parse: {e}")))?;
    let vek = Certificate::from_der(vcek_der)
        .map_err(|e| AttestationError::CertChainError(format!("VCEK parse: {e}")))?;
    (&vek, &report)
        .verify()
        .map_err(|e| AttestationError::SignatureVerificationFailed(format!("{e}")))?;
    Ok(())
}

/// Parse an SNP attestation report from raw bytes using the sev crate.
pub fn parse_report(report_bytes: &[u8]) -> Result<AttestationReport> {
    AttestationReport::from_bytes(report_bytes)
        .map_err(|e| AttestationError::QuoteParseFailed(format!("SNP report parse: {e}")))
}

#[cfg(test)]
mod tests {
    use super::crl::{genoa_crl, mint_crl, mint_issuer};
    use super::*;
    use crate::testing;
    use der::Decode;
    use x509_parser::prelude::{FromDer as X509FromDer, X509Certificate};

    // Load real test fixtures at compile time
    pub(super) const TEST_REPORT: &[u8] =
        include_bytes!("../../../../test_data/snp/test-report.bin");
    pub(super) const TEST_VCEK: &[u8] = include_bytes!("../../../../test_data/snp/test-vcek.der");

    // Live Genoa v5 fixtures captured from this machine
    pub(super) const LIVE_REPORT_V5: &[u8] =
        include_bytes!("../../../../test_data/snp/live-report-v5-genoa.bin");
    pub(super) const LIVE_VCEK_GENOA: &[u8] =
        include_bytes!("../../../../test_data/snp/live-vcek-genoa.der");
    const TEST_VLEK_REPORT: &[u8] =
        include_bytes!("../../../../test_data/snp/test-vlek-report.bin");
    const TEST_VCEK_INVALID_LEGACY: &[u8] =
        include_bytes!("../../../../test_data/snp/test-vcek-invalid-legacy.der");
    const TEST_VCEK_INVALID_NEW: &[u8] =
        include_bytes!("../../../../test_data/snp/test-vcek-invalid-new.der");

    // Azure IMDS real certificates (Milan)
    pub(super) const IMDS_VCEK: &[u8] =
        include_bytes!("../../../../test_data/az_snp/imds-vcek.der");
    const IMDS_ASK: &[u8] = include_bytes!("../../../../test_data/az_snp/imds-chain-0.der");
    const IMDS_ARK: &[u8] = include_bytes!("../../../../test_data/az_snp/imds-chain-1.der");

    #[test]
    fn test_parse_report_fields() {
        let report = parse_report(TEST_REPORT).expect("failed to parse report");
        assert_eq!(report.version, 2);
        assert_eq!(report.guest_svn, 4);
        assert_eq!(report.vmpl, 0);
        assert_eq!(report.sig_algo, 1);

        // Policy
        assert_eq!(report.policy.abi_minor(), 31);
        assert_eq!(report.policy.abi_major(), 0);
        assert!(report.policy.smt_allowed());
        assert!(!report.policy.migrate_ma_allowed());
        assert!(!report.policy.debug_allowed());
        assert!(!report.policy.single_socket_required());

        // Platform info
        assert!(report.plat_info.smt_enabled());
        assert!(!report.plat_info.tsme_enabled());

        // TCB
        assert_eq!(report.reported_tcb.bootloader, 3);
        assert_eq!(report.reported_tcb.tee, 0);
        assert_eq!(report.reported_tcb.snp, 8);
        assert_eq!(report.reported_tcb.microcode, 115);

        // Version 2 has no CPUID fields
        assert!(report.cpuid_fam_id.is_none() || report.cpuid_fam_id == Some(0));
        assert!(report.cpuid_mod_id.is_none() || report.cpuid_mod_id == Some(0));
    }

    #[test]
    fn test_parse_vlek_report() {
        let report = parse_report(TEST_VLEK_REPORT).expect("failed to parse VLEK report");
        assert_eq!(report.version, 3);
        assert_eq!(report.guest_svn, 0);
        assert_eq!(report.vmpl, 1);
        assert_eq!(report.sig_algo, 1);
        assert!(report.measurement.iter().any(|&b| b != 0));
    }

    #[test]
    fn test_parse_report_too_short() {
        let data = vec![0u8; 100];
        assert!(parse_report(&data).is_err());
    }

    // ---------------------------------------------------------------
    // Certificate chain tests
    // ---------------------------------------------------------------

    #[test]
    fn test_cert_chain_validation_milan() {
        let (ark_der, ask_der) = super::super::certs::get_bundled_certs(ProcessorGeneration::Milan);
        let result = verify_cert_chain(ark_der, ask_der, TEST_VCEK);
        assert!(
            result.is_ok(),
            "Milan cert chain should verify: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_cert_chain_wrong_generation_fails() {
        let (ark_der, ask_der) = super::super::certs::get_bundled_certs(ProcessorGeneration::Genoa);
        let result = verify_cert_chain(ark_der, ask_der, TEST_VCEK);
        assert!(result.is_err(), "wrong generation certs should fail");
    }

    #[test]
    fn test_cert_chain_invalid_vcek_legacy() {
        let (ark_der, ask_der) = super::super::certs::get_bundled_certs(ProcessorGeneration::Milan);
        let result = verify_cert_chain(ark_der, ask_der, TEST_VCEK_INVALID_LEGACY);
        assert!(result.is_err(), "invalid legacy VCEK should fail");
    }

    #[test]
    fn test_cert_chain_invalid_vcek_new() {
        let (ark_der, ask_der) = super::super::certs::get_bundled_certs(ProcessorGeneration::Milan);
        let result = verify_cert_chain(ark_der, ask_der, TEST_VCEK_INVALID_NEW);
        assert!(result.is_err(), "invalid new VCEK should fail");
    }

    // ---------------------------------------------------------------
    // Report signature tests
    // ---------------------------------------------------------------

    #[test]
    fn test_report_signature_valid() {
        let result = verify_report_signature(TEST_REPORT, TEST_VCEK);
        assert!(
            result.is_ok(),
            "report signature should verify: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_report_tamper_detection() {
        let mut tampered = TEST_REPORT.to_vec();
        tampered[0x90] ^= 0xFF; // Flip byte in measurement
        let result = verify_report_signature(&tampered, TEST_VCEK);
        assert!(result.is_err(), "tampered report should fail sig check");
    }

    #[test]
    fn test_signature_tamper_detection() {
        let mut tampered = TEST_REPORT.to_vec();
        tampered[0x2A0] ^= 0xFF; // Flip byte in signature R
        let result = verify_report_signature(&tampered, TEST_VCEK);
        assert!(result.is_err(), "tampered signature should fail");
    }

    // ---------------------------------------------------------------
    // Azure IMDS real certificate tests
    // ---------------------------------------------------------------

    #[test]
    fn test_imds_full_cert_chain() {
        let result = verify_cert_chain(IMDS_ARK, IMDS_ASK, IMDS_VCEK);
        assert!(
            result.is_ok(),
            "IMDS cert chain should verify: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_imds_bundled_certs_verify() {
        let (ark_der, ask_der) = super::super::certs::get_bundled_certs(ProcessorGeneration::Milan);
        let result = verify_cert_chain(ark_der, ask_der, IMDS_VCEK);
        assert!(
            result.is_ok(),
            "IMDS VCEK against bundled certs: {:?}",
            result.err()
        );
    }

    // ---------------------------------------------------------------
    // Live Genoa v5 tests
    // ---------------------------------------------------------------

    #[test]
    fn test_live_v5_report_parses() {
        assert_eq!(LIVE_REPORT_V5.len(), 1184);
        let report = parse_report(LIVE_REPORT_V5).expect("live v5 parse");
        assert_eq!(report.version, 5);
        assert_eq!(report.vmpl, 0);
        assert_eq!(report.sig_algo, 1);
        assert_eq!(report.cpuid_fam_id, Some(0x19));
        assert_eq!(report.cpuid_mod_id, Some(0xA0));
        let gen = ProcessorGeneration::from_cpuid(
            report.cpuid_fam_id.unwrap(),
            report.cpuid_mod_id.unwrap(),
        );
        assert_eq!(gen, Some(ProcessorGeneration::Genoa));
    }

    #[test]
    fn test_live_v5_genoa_cert_chain() {
        let (ark_der, ask_der) = super::super::certs::get_bundled_certs(ProcessorGeneration::Genoa);
        let result = verify_cert_chain(ark_der, ask_der, LIVE_VCEK_GENOA);
        assert!(
            result.is_ok(),
            "Genoa cert chain should verify: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_live_v5_report_signature() {
        let result = verify_report_signature(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        assert!(
            result.is_ok(),
            "live v5 sig should verify: {:?}",
            result.err()
        );
    }

    // ---------------------------------------------------------------
    // ASVK bundled root tests
    // ---------------------------------------------------------------

    #[test]
    fn test_asvk_certs_parse() {
        // Verify ASVK certs for all generations can be parsed
        for gen in [
            ProcessorGeneration::Milan,
            ProcessorGeneration::Genoa,
            ProcessorGeneration::Turin,
        ] {
            let asvk_der = super::super::certs::get_asvk(gen);
            let cert = x509_cert::Certificate::from_der(asvk_der)
                .unwrap_or_else(|e| panic!("{gen:?} ASVK parse failed: {e}"));
            let subject = format!("{}", cert.tbs_certificate.subject);
            assert!(
                subject.contains("VLEK"),
                "{gen:?} ASVK subject should contain VLEK: {subject}"
            );
        }
    }

    #[test]
    fn test_asvk_chain_validates() {
        // ARK → ASVK chain should verify for all generations
        // (We can't do full chain verify without a real VLEK cert, but we can
        // verify the ARK → ASVK link)
        for gen in [
            ProcessorGeneration::Milan,
            ProcessorGeneration::Genoa,
            ProcessorGeneration::Turin,
        ] {
            let ark_der = super::super::certs::get_ark(gen);
            let asvk_der = super::super::certs::get_asvk(gen);
            // Parse via sev crate to verify the crypto
            let ark = Certificate::from_der(ark_der)
                .unwrap_or_else(|e| panic!("{gen:?} ARK sev parse: {e}"));
            let asvk = Certificate::from_der(asvk_der)
                .unwrap_or_else(|e| panic!("{gen:?} ASVK sev parse: {e}"));
            // ARK should verify ASVK
            (&ark, &asvk)
                .verify()
                .unwrap_or_else(|e| panic!("{gen:?} ARK->ASVK verify failed: {e}"));
            // The bundled ARK and ASK links are not checked per report.
            let ask = Certificate::from_der(super::super::certs::get_ask(gen)).unwrap();
            (&ark, &ark).verify().unwrap();
            (&ark, &ask).verify().unwrap();
        }
    }

    // expected_launch_digest tests against the live Genoa v5 fixture.

    fn make_snp_evidence_with_vcek(report: &[u8], vcek_der: &[u8]) -> SnpEvidence {
        use crate::platforms::snp::evidence::SnpCertChain;
        SnpEvidence {
            attestation_report: BASE64.encode(report),
            cert_chain: Some(SnpCertChain {
                vcek: BASE64.encode(vcek_der),
                ask: None,
                ark: None,
            }),
            event_log: None,
        }
    }

    #[tokio::test]
    async fn a_crl_held_nowhere_is_collateral_unavailable() {
        let evidence = make_snp_evidence_with_vcek(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        let err = testing::evaluate::<Snp>(&evidence, &SnpParams::default(), vec![])
            .await
            .expect_err("the CRL was needed and is held nowhere");
        assert!(err.is_retryable());
    }

    #[tokio::test]
    async fn an_inline_vek_amd_did_not_sign_or_another_report_is_refused() {
        let crl = || vec![testing::amd_crl(ProcessorGeneration::Genoa)];
        let mut forged = LIVE_VCEK_GENOA.to_vec();
        *forged.last_mut().unwrap() ^= 1;
        let evidence = make_snp_evidence_with_vcek(LIVE_REPORT_V5, &forged);
        let params = SnpParams::default();
        assert!(testing::evaluate::<Snp>(&evidence, &params, crl())
            .await
            .is_err());
        // Collateral gathered for one report does not vouch for another.
        let ctx = testing::context(crl());
        let genuine = make_snp_evidence_with_vcek(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        let (set, _) = Snp::gather(&genuine, ctx.store(), testing::NOW)
            .await
            .unwrap();
        let mut other = LIVE_REPORT_V5.to_vec();
        other[0x50] ^= 1;
        let other = make_snp_evidence_with_vcek(&other, LIVE_VCEK_GENOA);
        assert!(Snp::evaluate(&other, &params, &set, testing::NOW).is_err());
    }

    async fn verify(params: &SnpParams) -> Result<SnpResult> {
        let evidence = make_snp_evidence_with_vcek(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        testing::evaluate::<Snp>(
            &evidence,
            params,
            vec![testing::amd_crl(ProcessorGeneration::Genoa)],
        )
        .await
    }

    #[tokio::test]
    async fn test_verify_evidence_no_expected_launch_digest_yields_none() {
        let r = verify(&SnpParams::default())
            .await
            .expect("live v5 fixture should verify");
        assert!(r.launch_digest_match.is_none(), "no pin → None");
        assert!(r.min_tcb_met.is_none(), "no minimum → None");
        assert!(r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_matching_launch_digest() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let mut expected = [0u8; 48];
        expected.copy_from_slice(&report.measurement[..]);

        let params = SnpParams {
            launch_digest: Some(vec![[0xAA; 48], expected]),
            ..Default::default()
        };
        let r = verify(&params).await.unwrap();
        assert_eq!(r.launch_digest_match, Some(true));
    }

    #[tokio::test]
    async fn test_report_and_host_data_mismatch_are_values() {
        let params = SnpParams {
            report_data: Some(vec![0xFF; 64]),
            host_data: Some(vec![0xFF; 32]),
            ..Default::default()
        };
        let r = verify(&params)
            .await
            .expect("binding mismatches are values, not errors");
        assert_eq!(r.report_data_match, Some(false));
        assert_eq!(r.host_data_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_min_tcb_below_floor_is_a_value() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let mut floor = snp_tcb(&report.reported_tcb);
        let r = verify(&SnpParams {
            min_tcb: Some(floor),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(r.min_tcb_met, Some(true));
        assert_eq!(r.reported_tcb, floor);
        assert!(r.passed());

        floor.microcode += 1;
        let r = verify(&SnpParams {
            min_tcb: Some(floor),
            ..Default::default()
        })
        .await
        .expect("a TCB below the minimum is a value, not an error");
        assert_eq!(r.min_tcb_met, Some(false));
        assert!(!r.passed());
    }

    use time::{Duration as TimeDuration, OffsetDateTime};

    pub(super) fn now_secs() -> i64 {
        chrono::Utc::now().timestamp()
    }

    pub(super) fn valid_window() -> (OffsetDateTime, OffsetDateTime) {
        let now = OffsetDateTime::now_utc();
        (now - TimeDuration::days(1), now + TimeDuration::days(1))
    }

    #[tokio::test]
    async fn a_host_data_mismatch_alone_fails() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let mut params = SnpParams {
            report_data: Some(report.report_data.to_vec()),
            host_data: Some(report.host_data.to_vec()),
            ..Default::default()
        };
        let r = verify(&params).await.unwrap();
        assert_eq!(r.host_data_match, Some(true));
        assert!(r.passed());
        params.host_data.as_mut().unwrap()[0] ^= 1;
        let r = verify(&params).await.unwrap();
        assert_eq!(r.report_data_match, Some(true));
        assert_eq!(r.host_data_match, Some(false));
        assert!(!r.passed());
    }

    #[test]
    fn snp_verify_fails_a_report_whose_ask_is_revoked() {
        let ask = super::super::certs::get_ask(ProcessorGeneration::Genoa);
        let (_, ask_cert) = X509Certificate::from_der(ask).unwrap();
        let (this_update, next_update) = valid_window();
        let listing = mint_crl(
            &mint_issuer("TEST-ARK"),
            Some(ask_cert.raw_serial()),
            this_update,
            next_update,
        );
        let amd = testing::raw("2026-10-14/amd_crl_genoa.der", None).0;
        let evidence = make_snp_evidence_with_vcek(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        let verify = |crl: Vec<u8>| {
            let collateral = SnpCollateralSet {
                vek: LIVE_VCEK_GENOA.to_vec(),
                crl: genoa_crl(crl),
            };
            Snp::evaluate(&evidence, &SnpParams::default(), &collateral, now_secs()).unwrap()
        };
        let r = verify(amd);
        assert_eq!(r.crl_ok, Some(true));
        assert!(r.passed());
        let r = verify(listing);
        assert_eq!(r.crl_ok, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn test_verify_evidence_wrong_launch_digest_is_some_false() {
        // Wrong digest must record Some(false) without failing verification.
        let params = SnpParams {
            launch_digest: Some(vec![[0xAA; 48]]),
            ..Default::default()
        };
        let r = verify(&params).await.unwrap();
        assert_eq!(r.launch_digest_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn gather_rejects_masked_chip_id_and_turin_without_fmc_before_store_lookup() {
        // Masked CHIP_ID with no inline VEK is rejected without querying the store.
        let mut masked_bytes = LIVE_REPORT_V5.to_vec();
        masked_bytes[0x1a0..0x1e0].fill(0);
        let masked = SnpEvidence {
            attestation_report: BASE64.encode(masked_bytes),
            cert_chain: None,
            event_log: None,
        };
        let ctx = crate::context::Context::held([]);
        let err = Snp::gather(&masked, ctx.store(), testing::NOW)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
        assert!(ctx.store().missing().is_empty());

        // Turin v3 report (no FMC TCB field) with no inline VEK fails before lookup.
        let mut turin_v3 = LIVE_REPORT_V5.to_vec();
        turin_v3[0..4].copy_from_slice(&3u32.to_le_bytes()); // version = 3 (no FMC)
        turin_v3[0x188] = 0x1A; // cpuid_fam_id = Turin
        turin_v3[0x189] = 0x01; // cpuid_mod_id = Turin
        let turin = SnpEvidence {
            attestation_report: BASE64.encode(turin_v3),
            cert_chain: None,
            event_log: None,
        };
        let ctx = crate::context::Context::held([]);
        let err = Snp::gather(&turin, ctx.store(), testing::NOW)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, AttestationError::QuoteParseFailed(_)),
            "{err}"
        );
        assert!(ctx.store().missing().is_empty());
    }
}

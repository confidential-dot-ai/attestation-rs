use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use der::{Decode, Reader};
use signature::Verifier as _;
use spki::DecodePublicKey;
use x509_parser::prelude::{CertificateRevocationList, FromDer as X509FromDer, X509Certificate};

use sev::certs::snp::{Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;
use sev::parser::ByteParser;

use serde::{Deserialize, Serialize};

use crate::collateral::{AmdCrl, AmdKey, CollateralUsed, Store, Vcek};
use crate::error::{AttestationError, Result};
use crate::platform::Platform;
use crate::types::{Claims, PlatformType, ProcessorGeneration, SnpTcb};
use crate::utils::b64;

// OID constants for CRL signature algorithm identification.
// x509-parser's verify_signature does not support OID_RSA_PSS (rsaPSS with parameters),
// which Milan ARK uses for CRL signing. We dispatch on OID and verify with the `rsa`
// and `p384` crates directly.
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

use super::claims::extract_claims;
use super::evidence::SnpEvidence;
use super::measurement_registers::{self, MeasurementRegisters};

/// SNP Attestation Report version (must be >= 3 for cpuid fields).
const MIN_REPORT_VERSION: u32 = 3;

/// Maximum supported SNP report version.
/// Matches Trustee's upper bound — future versions may change field layout.
pub const MAX_REPORT_VERSION: u32 = 5;

/// What a caller can ask of SEV-SNP evidence. In JSON, byte values are
/// base64 and `launch_digest` is one value or an array.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnpParams {
    /// Expected `report_data` (at most 64 bytes, zero-padded). Result in
    /// [`SnpResult::report_data_match`]. On Azure (vTPM) this is checked
    /// against the vTPM quote nonce instead. With `measurement_registers`, the
    /// exact 64 bytes the requester passed, which `REPORT_DATA` must commit to.
    #[serde(with = "b64::bytes")]
    pub report_data: Option<Vec<u8>>,
    /// Expected HOST_DATA (at most 32 bytes, zero-padded). On Azure (vTPM) a
    /// 32-byte init-data hash checked against `PCR[8]`.
    #[serde(with = "b64::bytes")]
    pub host_data: Option<Vec<u8>>,
    /// Allowed launch digests (`report.measurement`): the measurement must
    /// equal one of them. Must not be empty.
    #[serde(with = "b64::digests")]
    pub launch_digest: Option<Vec<[u8; 48]>>,
    /// Accept a guest whose policy allows debug. Default: false.
    pub allow_debug: bool,
    /// Minimum TCB: each component of the reported, committed and launch
    /// TCB must be at least this.
    pub min_tcb: Option<SnpTcb>,
    /// Highest VMPL accepted. Default: 0.
    pub max_vmpl: u32,
    /// Bare-metal guest kernel measurement registers: the expected final values
    /// in index order, at most 16; registers past the list must be zero (`[]`:
    /// all zero). Setting it selects the mode: `REPORT_DATA` must commit to
    /// the evidence's event log and `report_data`. It needs a 64-byte
    /// `report_data`, `launch_digest` and VMPL 0. Azure and GCP refuse it
    /// (`InvalidParams`). On a provider image `REPORT_DATA` is always the
    /// commitment, so only this mode binds the requester's bytes there.
    ///
    /// **Every `launch_digest` value must be an image whose kernel has the
    /// measurement-register provider.** On an image without it, guest root
    /// chooses `REPORT_DATA` and can forge any registers; never pin such an
    /// image here, not even next to provider images.
    ///
    /// With debug allowed, the host can read and change guest memory, so
    /// register values are not protected against the host. Likewise with
    /// `min_tcb` unset: a host on firmware with known bugs can forge
    /// registers, so production verifiers should set `min_tcb`.
    #[serde(
        with = "b64::digest_list::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub measurement_registers: Option<Vec<[u8; 48]>>,
    /// HOSTDATA must be the anchor's SHA-256 (attestation-go's
    /// `runtimemeasure.HostData`); `extends` must be empty. Result in
    /// [`SnpResult::host_data_binding_match`]. Refused on Azure, whose
    /// paravisor owns HOSTDATA. Pin a launch digest of an image that enforces
    /// the anchor too: HOSTDATA says what the launcher committed, not that the
    /// guest honours it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_data_binding: Option<crate::runtime_measurement::BindingPin>,
}

/// Validated `report_data` verification mode derived from [`SnpParams`].
enum ReportDataMode<'a> {
    Direct(Option<&'a [u8]>),
    MeasurementRegisters {
        caller_data: &'a [u8; 64],
        expected: &'a [[u8; 48]],
    },
}

impl SnpParams {
    /// Reject params that cannot be applied. Runs before any collateral is
    /// fetched, so caller misuse is never reported as a retryable error.
    pub fn validate(&self) -> Result<()> {
        self.validate_mode().map(|_| ())
    }

    fn validate_mode(&self) -> Result<ReportDataMode<'_>> {
        if self.report_data.as_ref().is_some_and(|d| d.len() > 64) {
            return Err(AttestationError::ReportDataTooLarge { max: 64 });
        }
        if self.host_data.as_ref().is_some_and(|d| d.len() > 32) {
            return Err(AttestationError::InvalidParams(
                "host_data exceeds 32 bytes".into(),
            ));
        }
        let mode = if let Some(expected) = &self.measurement_registers {
            let caller_data = self.report_data.as_deref().and_then(|d| d.try_into().ok());
            match caller_data {
                Some(caller_data)
                    if expected.len() <= measurement_registers::REGISTER_COUNT
                        && self.launch_digest.is_some()
                        && self.max_vmpl == 0 =>
                {
                    ReportDataMode::MeasurementRegisters {
                        caller_data,
                        expected,
                    }
                }
                _ => {
                    return Err(AttestationError::InvalidParams(
                        "measurement_registers needs at most 16 values, a 64-byte report_data, \
                         launch_digest and VMPL 0"
                            .into(),
                    ));
                }
            }
        } else {
            ReportDataMode::Direct(self.report_data.as_deref())
        };
        if let Some(pin) = &self.host_data_binding {
            pin.expected(PlatformType::Snp)
                .map_err(|e| AttestationError::InvalidParams(format!("host_data_binding: {e}")))?;
        }
        crate::utils::check_allowed_set("launch_digest", self.launch_digest.as_deref())?;
        Ok(mode)
    }
}

/// The answer for genuine SEV-SNP evidence. Every `*_match` is `None` when
/// the params did not ask, `Some(false)` on a mismatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[must_use]
pub struct SnpResult {
    pub claims: Claims,
    pub report_data_match: Option<bool>,
    pub host_data_match: Option<bool>,
    pub launch_digest_match: Option<bool>,
    /// The guest policy allows debug.
    pub debug: bool,
    /// The params allowed a debug guest.
    pub allow_debug: bool,
    /// The guest policy allows a migration agent (never accepted).
    #[serde(default)]
    pub migrate_ma: bool,
    /// VMPL the report was requested from.
    pub vmpl: u32,
    /// The highest VMPL the params accept.
    pub max_vmpl: u32,
    /// TCB the report was signed under.
    pub reported_tcb: SnpTcb,
    /// The reported, committed and launch TCB are each at or above `min_tcb`
    /// (`None` if no minimum given).
    pub min_tcb_met: Option<bool>,
    /// The AMD CRL does not revoke the VEK's issuing ASK/ASVK (`None` only on
    /// results not from [`Snp::evaluate`]).
    pub crl_ok: Option<bool>,
    /// The guest kernel's measurement registers that `REPORT_DATA` commits to;
    /// `None` unless the result [passed](Self::passed).
    pub measurement_registers: Option<MeasurementRegisters>,
    /// `measurement_registers` equal the expected ones (`None` outside
    /// measurement-register mode).
    pub measurement_registers_match: Option<bool>,
    /// HOSTDATA is what `host_data_binding` requires (`None` when not pinned).
    #[serde(default)]
    pub host_data_binding_match: Option<bool>,
}

impl SnpResult {
    /// True when the evidence satisfied every rule in the params.
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// The rules behind a `passed()` of false, named by their result field.
    pub fn failures(&self) -> Vec<String> {
        crate::platform::failed(&[
            ("report_data_match", self.report_data_match),
            ("host_data_match", self.host_data_match),
            ("launch_digest_match", self.launch_digest_match),
            ("min_tcb_met", self.min_tcb_met),
            ("crl_ok", self.crl_ok),
            (
                "measurement_registers_match",
                self.measurement_registers_match,
            ),
            ("host_data_binding_match", self.host_data_binding_match),
            ("debug", Some(!self.debug || self.allow_debug)),
            ("migrate_ma", Some(!self.migrate_ma)),
            ("vmpl", Some(self.vmpl <= self.max_vmpl)),
        ])
    }
}

/// Evaluate the params' report rules (launch digest, debug, VMPL, minimum
/// TCB) on a report whose signature has already been verified.
/// `report_data_match` and `host_data_match` are left `None`: where those
/// values live depends on the platform (report or vTPM).
pub fn evaluate_report(
    report: &AttestationReport,
    params: &SnpParams,
    crl_ok: Option<bool>,
) -> SnpResult {
    let reported_tcb = snp_tcb(&report.reported_tcb);
    SnpResult {
        claims: extract_claims(report),
        report_data_match: None,
        host_data_match: None,
        launch_digest_match: crate::utils::match_any(
            &report.measurement[..],
            params.launch_digest.as_deref(),
        ),
        debug: report.policy.debug_allowed(),
        allow_debug: params.allow_debug,
        migrate_ma: report.policy.migrate_ma_allowed(),
        vmpl: report.vmpl,
        max_vmpl: params.max_vmpl,
        min_tcb_met: params.min_tcb.as_ref().map(|min| {
            [
                &report.reported_tcb,
                &report.committed_tcb,
                &report.launch_tcb,
            ]
            .into_iter()
            .all(|tcb| min_tcb_met(&snp_tcb(tcb), min))
        }),
        reported_tcb,
        crl_ok,
        measurement_registers: None,
        measurement_registers_match: None,
        host_data_binding_match: None,
    }
}

pub(crate) fn snp_tcb(tcb: &sev::firmware::host::TcbVersion) -> SnpTcb {
    SnpTcb {
        bootloader: tcb.bootloader,
        tee: tcb.tee,
        snp: tcb.snp,
        microcode: tcb.microcode,
        fmc: tcb.fmc,
    }
}

/// The SEV-SNP collateral set.
pub struct SnpCollateralSet {
    /// The VEK the report is signed with (DER): carried in the evidence (a
    /// VCEK or VLEK), or the VCEK fetched from AMD KDS.
    pub vek: Vec<u8>,
    pub crl: AmdCrl,
}

enum PreparedSnpReport {
    VerifiedInline {
        report: AttestationReport,
        gen: ProcessorGeneration,
        vek: Vec<u8>,
        key: AmdKey,
    },
    NeedsVcek {
        report: AttestationReport,
        gen: ProcessorGeneration,
        tcb: SnpTcb,
    },
}

impl PreparedSnpReport {
    fn prepare(evidence: &SnpEvidence, now: i64) -> Result<Self> {
        let (_, report, gen) = parse_evidence(evidence)?;
        if let Some(vek) = inline_vek(evidence)? {
            let key = check_report(&report, &vek, gen, now)?;
            return Ok(Self::VerifiedInline {
                report,
                gen,
                vek,
                key,
            });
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
        Ok(Self::NeedsVcek { report, gen, tcb })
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
            PreparedSnpReport::VerifiedInline {
                report,
                gen,
                vek,
                key,
            } => {
                let crl_id = (gen, key);
                let (crl, extra) = futures_util::join!(
                    store.get::<AmdCrl>(&crl_id, now),
                    after_verified(report.measurement),
                );
                let (crl, used) = crl?;
                Ok((Self { vek, crl }, vec![used], extra?))
            }
            PreparedSnpReport::NeedsVcek { report, gen, tcb } => {
                let (vcek_id, crl_id) = ((gen, report.chip_id, tcb), (gen, AmdKey::Vcek));
                let (vcek, crl) = futures_util::join!(
                    store.get::<Vcek>(&vcek_id, now),
                    store.get::<AmdCrl>(&crl_id, now),
                );
                let (vcek, vcek_used) = vcek?;
                check_report(&report, &vcek.der, gen, now)?;
                let (crl, crl_used) = crl?;
                let extra = after_verified(report.measurement).await?;
                Ok((
                    Self { vek: vcek.der, crl },
                    vec![vcek_used, crl_used],
                    extra,
                ))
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

/// Whether `crl` revokes the AMD certificate that issued `vek_der` (its ASK,
/// or ASVK for a VLEK). AMD CRLs are signed by the ARK and list the
/// ARK-issued ASKs and ASVKs; every VEK carries serial 0, so the entry that
/// can revoke a VEK is its issuer's. The CRL's signature was checked when it
/// was stored; here it must be the one for this VEK.
pub(crate) fn vek_revoked(
    vek_der: &[u8],
    crl: &AmdCrl,
    processor_gen: ProcessorGeneration,
) -> Result<bool> {
    issuer_revoked(ParsedVek::parse(vek_der)?.key, crl, processor_gen)
}

fn issuer_revoked(key: AmdKey, crl: &AmdCrl, processor_gen: ProcessorGeneration) -> Result<bool> {
    if (crl.generation, crl.key) != (processor_gen, key) {
        return Err(AttestationError::CertChainError(format!(
            "collateral has the {:?} {:?} CRL, the VEK is a {processor_gen:?} {key:?}",
            crl.generation, crl.key
        )));
    }
    let (_, issuer) = X509Certificate::from_der(issuer_der(key, processor_gen))
        .map_err(|e| AttestationError::CertChainError(format!("VEK issuer x509 parse: {e}")))?;
    let (_, list) = CertificateRevocationList::from_der(&crl.der)
        .map_err(|e| AttestationError::CertChainError(format!("AMD CRL parse: {e}")))?;
    let revoked = list
        .iter_revoked_certificates()
        .any(|r| r.raw_serial() == issuer.raw_serial());
    if revoked {
        log::warn!("{} is listed in the AMD CRL", issuer.subject());
    }
    Ok(revoked)
}

fn match_padded(expected: Option<&[u8]>, actual: &[u8]) -> Result<Option<bool>> {
    expected
        .map(|e| {
            let padded = crate::utils::pad_report_data(e, actual.len())?;
            Ok::<_, AttestationError>(crate::utils::constant_time_eq(actual, &padded))
        })
        .transpose()
}

fn check_host_data_bindings(
    result: &mut SnpResult,
    report: &AttestationReport,
    params: &SnpParams,
) -> Result<()> {
    result.host_data_match = match_padded(params.host_data.as_deref(), &report.host_data[..])?;
    result.host_data_binding_match = params
        .host_data_binding
        .as_ref()
        .map(|pin| pin.matches(PlatformType::Snp, &report.host_data[..]));
    Ok(())
}

/// Compare the report's `report_data` and HOST_DATA with the params (each
/// zero-padded, constant-time), and HOST_DATA with the anchor pin, into
/// `result`.
pub fn check_report_bindings(
    result: &mut SnpResult,
    report: &AttestationReport,
    params: &SnpParams,
) -> Result<()> {
    result.report_data_match =
        match_padded(params.report_data.as_deref(), &report.report_data[..])?;
    check_host_data_bindings(result, report, params)
}

/// True when every component of `tcb` is at or above `min_tcb` (including FMC
/// when the minimum names one).
///
/// Shared between bare-metal SNP and Azure SNP verification paths.
pub fn min_tcb_met(tcb: &SnpTcb, min_tcb: &SnpTcb) -> bool {
    let fmc_below = match (min_tcb.fmc, tcb.fmc) {
        (Some(min_fmc), Some(report_fmc)) => report_fmc < min_fmc,
        (Some(_), None) => true, // min requires FMC but report doesn't have it
        _ => false,
    };
    !(tcb.bootloader < min_tcb.bootloader
        || tcb.tee < min_tcb.tee
        || tcb.snp < min_tcb.snp
        || tcb.microcode < min_tcb.microcode
        || fmc_below)
}

/// Verify the AMD certificate chain: ARK (self-signed) -> ASK -> VCEK.
/// Delegates to the sev crate's Verifiable trait.
pub fn verify_cert_chain(ark_der: &[u8], ask_der: &[u8], vcek_der: &[u8]) -> Result<()> {
    let chain = Chain::from_der(ark_der, ask_der, vcek_der)
        .map_err(|e| AttestationError::CertChainError(format!("chain parse: {e}")))?;
    chain
        .verify()
        .map_err(|e| AttestationError::CertChainError(format!("chain verify: {e}")))?;
    Ok(())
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

fn check_cert_validity(cert: &X509Certificate<'_>, now: i64) -> Result<()> {
    let validity = cert.validity();
    let now = crate::utils::asn1_time(now)?;
    if now < validity.not_before {
        return Err(AttestationError::CertChainError(format!(
            "VEK certificate is not yet valid (notBefore: {})",
            validity.not_before
        )));
    }
    if now > validity.not_after {
        return Err(AttestationError::CertChainError(format!(
            "VEK certificate has expired (notAfter: {})",
            validity.not_after
        )));
    }
    Ok(())
}

/// Verify a VEK (VCEK/VLEK) certificate's validity period (notBefore/notAfter)
/// at `now` (Unix seconds).
pub fn verify_vek_validity_period(vek_der: &[u8], now: i64) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(vek_der).map_err(|e| {
        AttestationError::CertChainError(format!("VEK x509 parse for validity: {e}"))
    })?;
    check_cert_validity(&cert, now)
}

/// Verify the full endorsement-key policy for an inline VEK against the
/// bundled AMD roots: the ASK/ASVK → VEK link (VLEK auto-detected from
/// the certificate CN), the VEK validity period, and the VEK's chip-id/TCB OID
/// cross-validation against the report. This is step 6 of
/// [`Snp::evaluate`] as one unit, for callers that resolve the VEK
/// themselves. Revocation is out of scope; use [`Snp`] for verification with
/// AMD revocation checks.
pub fn verify_vek_endorsement(
    report: &AttestationReport,
    vek_der: &[u8],
    processor_gen: ProcessorGeneration,
    now: i64,
) -> Result<()> {
    ParsedVek::parse(vek_der)?
        .verify_endorsement(report, processor_gen, now)
        .map(|_| ())
}

fn issuer_der(key: AmdKey, processor_gen: ProcessorGeneration) -> &'static [u8] {
    match key {
        AmdKey::Vcek => super::certs::get_ask(processor_gen),
        AmdKey::Vlek => super::certs::get_asvk(processor_gen),
    }
}

/// Parsed AMD VEK (VCEK or VLEK) with its X.509 certificate and key kind resolved once.
struct ParsedVek<'a> {
    der: &'a [u8],
    cert: X509Certificate<'a>,
    key: AmdKey,
}

impl<'a> ParsedVek<'a> {
    fn parse(der: &'a [u8]) -> Result<Self> {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|e| AttestationError::CertChainError(format!("VEK x509 parse: {e}")))?;
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .ok_or_else(|| {
                AttestationError::CertChainError("VEK certificate has no Common Name".to_string())
            })?
            .as_str()
            .map_err(|e| {
                AttestationError::CertChainError(format!("VEK Common Name is not valid UTF-8: {e}"))
            })?;
        let key = if cn.contains("VLEK") {
            AmdKey::Vlek
        } else {
            AmdKey::Vcek
        };
        Ok(Self { der, cert, key })
    }

    fn verify_endorsement(
        &self,
        report: &AttestationReport,
        processor_gen: ProcessorGeneration,
        now: i64,
    ) -> Result<Certificate> {
        // The bundled ARK and its ASK/ASVK links are checked by a test, not here.
        let parse = |der, what| {
            Certificate::from_der(der)
                .map_err(|e| AttestationError::CertChainError(format!("{what} parse: {e}")))
        };
        let issuer = parse(issuer_der(self.key, processor_gen), "VEK issuer")?;
        let vek = parse(self.der, "VEK")?;
        (&issuer, &vek)
            .verify()
            .map_err(|e| AttestationError::CertChainError(format!("VEK signature: {e}")))?;
        check_cert_validity(&self.cert, now)?;
        self.check_binding(
            &report.chip_id,
            &snp_tcb(&report.reported_tcb),
            processor_gen,
        )?;
        Ok(vek)
    }

    fn check_binding(
        &self,
        chip_id: &[u8; 64],
        tcb: &SnpTcb,
        processor_gen: ProcessorGeneration,
    ) -> Result<()> {
        if self.key == AmdKey::Vcek {
            let ext = self
                .cert
                .extensions()
                .iter()
                .find(|e| e.oid.to_string() == HW_ID_OID)
                .ok_or_else(|| {
                    AttestationError::TcbMismatch(
                        "VCEK missing required HW_ID OID extension".to_string(),
                    )
                })?;
            let chip_id_bytes = get_oid_octets(ext.value).ok_or_else(|| {
                AttestationError::TcbMismatch("VCEK HW_ID OID has unparseable value".to_string())
            })?;
            let report_chip_id = &chip_id[..];
            let prefix_len = chip_id_bytes.len();

            let ok = if processor_gen == ProcessorGeneration::Turin {
                // Turin's VCEK HW_ID is shorter than the report's 64-byte chip_id
                // field (8 meaningful bytes + 56 zero pad). Compare the meaningful
                // prefix in constant time and confirm the remainder is zero.
                const MIN_CHIP_ID_LEN: usize = 8;
                prefix_len >= MIN_CHIP_ID_LEN
                    && prefix_len <= report_chip_id.len()
                    && crate::utils::constant_time_eq(chip_id_bytes, &report_chip_id[..prefix_len])
                    && report_chip_id[prefix_len..].iter().all(|b| *b == 0)
            } else {
                // Milan/Genoa: require full 64-byte chip_id equality. No short path.
                prefix_len == report_chip_id.len()
                    && crate::utils::constant_time_eq(chip_id_bytes, report_chip_id)
            };
            if !ok {
                return Err(AttestationError::TcbMismatch(
                    "VCEK chip_id does not match report chip_id".to_string(),
                ));
            }
        }

        let key_name = match self.key {
            AmdKey::Vcek => "VCEK",
            AmdKey::Vlek => "VLEK",
        };
        let checks: &[(&str, u8, &str)] = &[
            (LOADER_SPL_OID, tcb.bootloader, "bootloader"),
            (TEE_SPL_OID, tcb.tee, "tee"),
            (SNP_SPL_OID, tcb.snp, "snp"),
            (UCODE_SPL_OID, tcb.microcode, "microcode"),
        ];

        for &(oid_str, expected, name) in checks {
            let ext = self
                .cert
                .extensions()
                .iter()
                .find(|e| e.oid.to_string() == oid_str)
                .ok_or_else(|| {
                    AttestationError::TcbMismatch(format!(
                        "{key_name} missing required OID extension: {name}"
                    ))
                })?;
            let cert_val = get_oid_int(ext.value).ok_or_else(|| {
                AttestationError::TcbMismatch(format!(
                    "{key_name} {name} OID has unparseable value"
                ))
            })?;
            if cert_val != expected {
                return Err(AttestationError::TcbMismatch(format!(
                    "{key_name} {name} SPL {cert_val} does not match report {expected}"
                )));
            }
        }

        if let Some(fmc_expected) = tcb.fmc {
            if let Some(ext) = self
                .cert
                .extensions()
                .iter()
                .find(|e| e.oid.to_string() == FMC_SPL_OID)
            {
                let cert_val = get_oid_int(ext.value).ok_or_else(|| {
                    AttestationError::TcbMismatch(format!(
                        "{key_name} FMC OID has unparseable value"
                    ))
                })?;
                if cert_val != fmc_expected {
                    return Err(AttestationError::TcbMismatch(format!(
                        "{key_name} fmc SPL {cert_val} does not match report {fmc_expected}"
                    )));
                }
            } else if fmc_expected != 0 || processor_gen == ProcessorGeneration::Turin {
                return Err(AttestationError::TcbMismatch(format!(
                    "report FMC SPL is {fmc_expected} but {key_name} certificate lacks FMC OID extension"
                )));
            }
        }

        Ok(())
    }
}

/// Check if a VEK certificate is a VLEK (versioned loaded endorsement key)
/// by examining its Common Name.
pub(crate) fn is_vlek_cert(vek_der: &[u8]) -> Result<bool> {
    Ok(ParsedVek::parse(vek_der)?.key == AmdKey::Vlek)
}

// --- VCEK OID cross-validation ---
// OID constants from AMD SEV-SNP ABI specification
const HW_ID_OID: &str = "1.3.6.1.4.1.3704.1.4";
const UCODE_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.8";
const SNP_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.3";
const TEE_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.2";
const LOADER_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.1";
const FMC_SPL_OID: &str = "1.3.6.1.4.1.3704.1.3.9";

/// Extract a u8 integer value from a DER-encoded extension value.
/// AMD VCEK TCB extensions encode SPL values as DER INTEGERs.
fn get_oid_int(ext_value: &[u8]) -> Option<u8> {
    <u8 as Decode>::from_der(ext_value).ok()
}

/// Extract the chip_id bytes from the VCEK HW_ID extension value.
///
/// Some VCEK certificates encode the chip_id as a DER OCTET STRING,
/// while others (notably Azure VCEK certs from THIM/IMDS) encode it
/// as raw bytes without an inner DER wrapper. This matches the approach
/// used by the Trustee reference implementation.
fn get_oid_octets(ext_value: &[u8]) -> Option<&[u8]> {
    // Try proper DER OCTET STRING decode first.
    if let Ok(octet_string) = der::asn1::OctetStringRef::from_der(ext_value) {
        return Some(octet_string.as_bytes());
    }
    // Raw bytes (no inner DER wrapper) — return as-is if non-empty.
    if !ext_value.is_empty() {
        return Some(ext_value);
    }
    None
}

/// Verify that a VEK certificate was issued for the report's chip and TCB.
pub fn verify_vcek_tcb(
    report: &AttestationReport,
    vcek_der: &[u8],
    processor_gen: ProcessorGeneration,
) -> Result<()> {
    check_vek_binding(
        vcek_der,
        &report.chip_id,
        &snp_tcb(&report.reported_tcb),
        processor_gen,
    )
}

/// Verify that a VEK certificate's TCB extensions name `chip_id` and `tcb`.
///
/// - For "VCEK" certificates: validates chip_id and TCB SPL exact equality.
/// - For "VLEK" certificates: skips chip_id check, only validates TCB SPLs.
///
/// `processor_gen` gates the chip_id comparison: only Turin uses a short
/// (8-byte + zero-pad) HW_ID, so the short-prefix path is taken there alone.
/// Milan/Genoa must match the full 64-byte chip_id exactly.
pub fn check_vek_binding(
    vcek_der: &[u8],
    chip_id: &[u8; 64],
    tcb: &SnpTcb,
    processor_gen: ProcessorGeneration,
) -> Result<()> {
    ParsedVek::parse(vcek_der)?.check_binding(chip_id, tcb, processor_gen)
}

/// Extract the TBSCertList raw DER bytes from a CRL DER blob.
///
/// A CRL in DER is: SEQUENCE { TBSCertList, signatureAlgorithm, signatureValue }
/// The signed data is the raw DER encoding of the first element (TBSCertList).
///
/// Uses the `der` crate for ASN.1 parsing instead of hand-rolling DER decoding.
/// x509-parser's `TbsCertList` does not expose raw bytes publicly.
fn extract_tbs_from_crl_der(crl_der: &[u8]) -> Result<&[u8]> {
    let mut reader = der::SliceReader::new(crl_der)
        .map_err(|e| AttestationError::CertChainError(format!("CRL DER: {e}")))?;
    // Skip past the outer SEQUENCE tag+length to reach its content
    let header = der::Header::decode(&mut reader)
        .map_err(|e| AttestationError::CertChainError(format!("CRL DER header: {e}")))?;
    header
        .tag
        .assert_eq(der::Tag::Sequence)
        .map_err(|e| AttestationError::CertChainError(format!("CRL: expected SEQUENCE: {e}")))?;
    // First element inside the SEQUENCE is TBSCertList
    reader
        .tlv_bytes()
        .map_err(|e| AttestationError::CertChainError(format!("CRL TBS extract: {e}")))
}

/// Verify a CRL signature against the issuing CA certificate.
///
/// Supports:
/// - RSA-PSS SHA-384 (Milan ASK, RSA 4096)
/// - ECDSA P-384 SHA-384 (Genoa/Turin ASK)
// INVARIANT CLASS: Correctness
// INVARIANT: CRL must be signed by the issuing CA. No shortcuts.
pub(crate) fn verify_crl_signature(
    crl: &CertificateRevocationList,
    crl_der: &[u8],
    issuer_cert: &X509Certificate,
) -> Result<()> {
    // The outer algorithm is not signed; it must repeat the signed one.
    if crl.signature_algorithm != crl.tbs_cert_list.signature {
        return Err(AttestationError::CertChainError(
            "CRL signature algorithm differs from the signed one".into(),
        ));
    }
    let sig_alg_oid = crl.signature_algorithm.algorithm.to_string();
    let tbs_der = extract_tbs_from_crl_der(crl_der)?;
    let sig_value = crl.signature_value.as_ref();

    match sig_alg_oid.as_str() {
        OID_RSA_PSS => {
            // Milan ASK uses RSA 4096 with PSS SHA-384
            let spki_der = issuer_cert.public_key().raw;
            let rsa_pub = rsa::RsaPublicKey::from_public_key_der(spki_der).map_err(|e| {
                AttestationError::CertChainError(format!("CRL issuer RSA key parse: {e}"))
            })?;
            // ALGORITHM: RSA-PSS SHA-384 verification. The AMD Milan ARK signs
            // CRLs with RSASSA-PSS using SHA-384 as both hash and MGF1 hash,
            // salt length = hash length (48 bytes).
            let verifying_key = rsa::pss::VerifyingKey::<sha2::Sha384>::new(rsa_pub);
            let sig = rsa::pss::Signature::try_from(sig_value).map_err(|e| {
                AttestationError::CertChainError(format!("CRL RSA-PSS signature parse: {e}"))
            })?;
            verifying_key.verify(tbs_der, &sig).map_err(|e| {
                AttestationError::CertChainError(format!(
                    "CRL RSA-PSS signature verification failed: {e}"
                ))
            })?;
        }
        OID_ECDSA_WITH_SHA384 => {
            // Genoa/Turin ASK uses ECDSA P-384
            let verifying_key = p384::ecdsa::VerifyingKey::from_sec1_bytes(
                &issuer_cert.public_key().subject_public_key.data,
            )
            .or_else(|_| {
                p384::ecdsa::VerifyingKey::from_public_key_der(issuer_cert.public_key().raw)
            })
            .map_err(|e| {
                AttestationError::CertChainError(format!("CRL issuer ECDSA key parse: {e}"))
            })?;
            let sig = p384::ecdsa::DerSignature::from_bytes(sig_value).map_err(|e| {
                AttestationError::CertChainError(format!("CRL ECDSA signature parse: {e}"))
            })?;
            verifying_key.verify(tbs_der, &sig).map_err(|e| {
                AttestationError::CertChainError(format!(
                    "CRL ECDSA signature verification failed: {e}"
                ))
            })?;
        }
        _ => {
            return Err(AttestationError::CertChainError(format!(
                "unsupported CRL signature algorithm OID: {sig_alg_oid}"
            )));
        }
    }

    Ok(())
}

/// Parse an SNP attestation report from raw bytes using the sev crate.
pub fn parse_report(report_bytes: &[u8]) -> Result<AttestationReport> {
    AttestationReport::from_bytes(report_bytes)
        .map_err(|e| AttestationError::QuoteParseFailed(format!("SNP report parse: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use der::Decode;

    // Load real test fixtures at compile time
    const TEST_REPORT: &[u8] = include_bytes!("../../../test_data/snp/test-report.bin");
    const TEST_VCEK: &[u8] = include_bytes!("../../../test_data/snp/test-vcek.der");

    // Live Genoa v5 fixtures captured from this machine
    const LIVE_REPORT_V5: &[u8] = include_bytes!("../../../test_data/snp/live-report-v5-genoa.bin");
    const LIVE_VCEK_GENOA: &[u8] = include_bytes!("../../../test_data/snp/live-vcek-genoa.der");
    const TEST_VLEK_REPORT: &[u8] = include_bytes!("../../../test_data/snp/test-vlek-report.bin");
    const TEST_VCEK_INVALID_LEGACY: &[u8] =
        include_bytes!("../../../test_data/snp/test-vcek-invalid-legacy.der");
    const TEST_VCEK_INVALID_NEW: &[u8] =
        include_bytes!("../../../test_data/snp/test-vcek-invalid-new.der");

    // Azure IMDS real certificates (Milan)
    const IMDS_VCEK: &[u8] = include_bytes!("../../../test_data/az_snp/imds-vcek.der");
    const IMDS_ASK: &[u8] = include_bytes!("../../../test_data/az_snp/imds-chain-0.der");
    const IMDS_ARK: &[u8] = include_bytes!("../../../test_data/az_snp/imds-chain-1.der");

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
    // DER OID parsing helper tests
    // ---------------------------------------------------------------

    #[test]
    fn test_get_oid_int_single_byte() {
        // DER INTEGER: tag=0x02, len=0x01, value
        assert_eq!(get_oid_int(&[0x02, 0x01, 0x73]), Some(115));
        assert_eq!(get_oid_int(&[0x02, 0x01, 0x00]), Some(0));
        assert_eq!(get_oid_int(&[0x02, 0x01, 0x7F]), Some(127));
        // 0xFF unpadded is -1 in DER signed integer — must use 2-byte padded form
        assert_eq!(get_oid_int(&[0x02, 0x01, 0xFF]), None);
    }

    #[test]
    fn test_get_oid_int_two_byte_padded() {
        // Values > 127 need a leading 0x00 pad in DER to stay positive.
        // DER INTEGER: tag=0x02, len=0x02, value=0x00DB (219)
        assert_eq!(get_oid_int(&[0x02, 0x02, 0x00, 0xDB]), Some(219));
        assert_eq!(get_oid_int(&[0x02, 0x02, 0x00, 0x80]), Some(128));
        assert_eq!(get_oid_int(&[0x02, 0x02, 0x00, 0xFF]), Some(255));
    }

    #[test]
    fn test_get_oid_int_invalid() {
        assert_eq!(get_oid_int(&[]), None);
        assert_eq!(get_oid_int(&[0x04, 0x01, 0x00]), None); // wrong tag
        assert_eq!(get_oid_int(&[0x02]), None); // truncated
        assert_eq!(get_oid_int(&[0x02, 0x00]), None); // zero-length is invalid DER
                                                      // 3-byte value doesn't fit in u8
        assert_eq!(get_oid_int(&[0x02, 0x03, 0x01, 0x00, 0x00]), None);
    }

    #[test]
    fn test_get_oid_octets_raw_bytes() {
        // Raw chip_id bytes (no inner DER wrapper) — the common case for AMD VCEKs
        let raw = [0x06u8; 64]; // first byte is NOT 0x04
        assert_eq!(get_oid_octets(&raw), Some(raw.as_slice()));
    }

    #[test]
    fn test_get_oid_octets_der_wrapped() {
        // DER OCTET STRING: tag=0x04, len=0x03, data=[0xAA, 0xBB, 0xCC]
        let wrapped = [0x04, 0x03, 0xAA, 0xBB, 0xCC];
        assert_eq!(get_oid_octets(&wrapped), Some(&[0xAA, 0xBB, 0xCC][..]));
    }

    #[test]
    fn test_get_oid_octets_empty() {
        assert_eq!(get_oid_octets(&[]), None);
    }

    // ---------------------------------------------------------------
    // TCB cross-validation tests
    // ---------------------------------------------------------------

    #[test]
    fn test_verify_vcek_tcb_milan() {
        let report = parse_report(TEST_REPORT).expect("parse report");
        let result = verify_vcek_tcb(&report, TEST_VCEK, ProcessorGeneration::Milan);
        assert!(
            result.is_ok(),
            "Milan VCEK TCB should verify: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_verify_vcek_tcb_genoa() {
        let report = parse_report(LIVE_REPORT_V5).expect("parse report");
        let result = verify_vcek_tcb(&report, LIVE_VCEK_GENOA, ProcessorGeneration::Genoa);
        assert!(
            result.is_ok(),
            "Genoa VCEK TCB should verify: {:?}",
            result.err()
        );
    }

    // ---------------------------------------------------------------
    // VLEK / ASVK tests
    // ---------------------------------------------------------------

    #[test]
    fn test_is_vlek_vcek_detection() {
        // Regular VCEK should not be detected as VLEK
        assert!(!is_vlek_cert(TEST_VCEK).unwrap(), "VCEK should not be VLEK");
        assert!(
            !is_vlek_cert(LIVE_VCEK_GENOA).unwrap(),
            "Genoa VCEK should not be VLEK"
        );
        assert!(
            !is_vlek_cert(IMDS_VCEK).unwrap(),
            "IMDS VCEK should not be VLEK"
        );
    }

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

    // ---------------------------------------------------------------
    // Endorsement policy negative tests: VEK validity, TCB floor, and
    // CRL revocation/freshness, with rcgen-minted certificates and CRLs
    // (an ARK-signed CRL naming a fixture serial cannot be produced, so
    // the CRL contract is proven against a test issuer instead).
    // ---------------------------------------------------------------

    use time::macros::datetime;
    use time::{Duration as TimeDuration, OffsetDateTime};

    #[test]
    fn a_turin_vcek_must_carry_the_fmc_spl() {
        fn vcek(fmc: Option<u8>) -> Vec<u8> {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "SEV-VCEK");
            let ext = |oid: &str, content: Vec<u8>| {
                let arcs: Vec<u64> = oid.split('.').map(|a| a.parse().unwrap()).collect();
                rcgen::CustomExtension::from_oid_content(&arcs, content)
            };
            params.custom_extensions = vec![ext(HW_ID_OID, vec![0x04, 8, 7, 7, 7, 7, 7, 7, 7, 7])];
            for oid in [LOADER_SPL_OID, TEE_SPL_OID, SNP_SPL_OID, UCODE_SPL_OID] {
                params.custom_extensions.push(ext(oid, vec![0x02, 1, 1]));
            }
            if let Some(fmc) = fmc {
                params
                    .custom_extensions
                    .push(ext(FMC_SPL_OID, vec![0x02, 1, fmc]));
            }
            params.self_signed(&key).unwrap().der().to_vec()
        }
        let mut chip_id = [0u8; 64];
        chip_id[..8].fill(7);
        let tcb = SnpTcb {
            bootloader: 1,
            tee: 1,
            snp: 1,
            microcode: 1,
            fmc: Some(0),
        };
        let turin = ProcessorGeneration::Turin;
        assert!(check_vek_binding(&vcek(Some(0)), &chip_id, &tcb, turin).is_ok());
        assert!(check_vek_binding(&vcek(None), &chip_id, &tcb, turin).is_err());
    }

    fn mint_issuer(cn: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        (params.self_signed(&key).unwrap(), key)
    }

    fn mint_leaf(serial: &[u8], not_before: OffsetDateTime, not_after: OffsetDateTime) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(serial));
        params.not_before = not_before;
        params.not_after = not_after;
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn mint_crl(
        issuer: &(rcgen::Certificate, rcgen::KeyPair),
        revoked_serial: Option<&[u8]>,
        this_update: OffsetDateTime,
        next_update: OffsetDateTime,
    ) -> Vec<u8> {
        let params = rcgen::CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: rcgen::SerialNumber::from(1234u64),
            issuing_distribution_point: None,
            revoked_certs: revoked_serial
                .map(|serial| {
                    vec![rcgen::RevokedCertParams {
                        serial_number: rcgen::SerialNumber::from_slice(serial),
                        revocation_time: this_update,
                        reason_code: None,
                        invalidity_date: None,
                    }]
                })
                .unwrap_or_default(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        params
            .signed_by(&issuer.0, &issuer.1)
            .unwrap()
            .der()
            .to_vec()
    }

    const LEAF_SERIAL: &[u8] = &[0x01, 0x02, 0x03, 0x04];

    fn now_secs() -> i64 {
        chrono::Utc::now().timestamp()
    }

    fn valid_window() -> (OffsetDateTime, OffsetDateTime) {
        let now = OffsetDateTime::now_utc();
        (now - TimeDuration::days(1), now + TimeDuration::days(1))
    }

    #[test]
    fn test_vek_expired_rejected() {
        let leaf = mint_leaf(
            LEAF_SERIAL,
            datetime!(2020-01-01 0:00 UTC),
            datetime!(2021-01-01 0:00 UTC),
        );
        let in_window = datetime!(2020-06-01 0:00 UTC).unix_timestamp();
        verify_vek_validity_period(&leaf, in_window).expect("valid inside its window");
        let err = verify_vek_validity_period(&leaf, now_secs())
            .expect_err("expired VEK must be rejected");
        assert!(
            matches!(err, AttestationError::CertChainError(_)),
            "{err:?}"
        );
    }

    #[test]
    fn test_vek_not_yet_valid_rejected() {
        let leaf = mint_leaf(
            LEAF_SERIAL,
            datetime!(2100-01-01 0:00 UTC),
            datetime!(2101-01-01 0:00 UTC),
        );
        let in_window = datetime!(2100-06-01 0:00 UTC).unix_timestamp();
        verify_vek_validity_period(&leaf, in_window).expect("valid inside its window");
        let err =
            verify_vek_validity_period(&leaf, now_secs()).expect_err("future VEK must be rejected");
        assert!(
            matches!(err, AttestationError::CertChainError(_)),
            "{err:?}"
        );
    }

    #[test]
    fn test_vek_current_accepted() {
        let (not_before, not_after) = valid_window();
        let leaf = mint_leaf(LEAF_SERIAL, not_before, not_after);
        verify_vek_validity_period(&leaf, now_secs()).expect("current VEK must pass");
    }

    fn genoa_crl(der: Vec<u8>) -> AmdCrl {
        AmdCrl {
            der,
            generation: ProcessorGeneration::Genoa,
            key: AmdKey::Vcek,
            this_update: 0,
            next_update: 0,
            number: None,
        }
    }

    #[test]
    fn a_crl_listing_the_veks_ask_revokes_it() {
        // AMD CRLs list ASK/ASVK serials; a VEK is revoked through its issuer.
        let ask = super::super::certs::get_ask(ProcessorGeneration::Genoa);
        let (_, ask_cert) = X509Certificate::from_der(ask).unwrap();
        let issuer = mint_issuer("TEST-ARK");
        let (this_update, next_update) = valid_window();
        let listing = mint_crl(
            &issuer,
            Some(ask_cert.raw_serial()),
            this_update,
            next_update,
        );
        let gen = ProcessorGeneration::Genoa;
        assert!(vek_revoked(LIVE_VCEK_GENOA, &genoa_crl(listing), gen).unwrap());
        let amd = testing::raw("2026-10-14/amd_crl_genoa.der", None).0;
        assert!(!vek_revoked(LIVE_VCEK_GENOA, &genoa_crl(amd), gen).unwrap());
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

    #[test]
    fn a_crl_for_another_generation_or_key_is_refused() {
        let mut crl = genoa_crl(Vec::new());
        crl.generation = ProcessorGeneration::Milan;
        assert!(vek_revoked(LIVE_VCEK_GENOA, &crl, ProcessorGeneration::Genoa).is_err());
        crl.generation = ProcessorGeneration::Genoa;
        crl.key = AmdKey::Vlek;
        assert!(vek_revoked(LIVE_VCEK_GENOA, &crl, ProcessorGeneration::Genoa).is_err());
    }

    #[test]
    fn each_broken_rule_is_named_by_its_result_field() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let good = evaluate_report(&report, &SnpParams::default(), Some(true));
        assert!(good.failures().is_empty());
        type BreakRule = fn(&mut SnpResult);
        let cases: [(&str, BreakRule); 9] = [
            ("report_data_match", |r| r.report_data_match = Some(false)),
            ("host_data_match", |r| r.host_data_match = Some(false)),
            ("launch_digest_match", |r| {
                r.launch_digest_match = Some(false)
            }),
            ("min_tcb_met", |r| r.min_tcb_met = Some(false)),
            ("crl_ok", |r| r.crl_ok = Some(false)),
            ("measurement_registers_match", |r| {
                r.measurement_registers_match = Some(false)
            }),
            ("debug", |r| (r.debug, r.allow_debug) = (true, false)),
            ("migrate_ma", |r| r.migrate_ma = true),
            ("vmpl", |r| (r.vmpl, r.max_vmpl) = (1, 0)),
        ];
        for (rule, break_rule) in cases {
            let mut broken = good.clone();
            break_rule(&mut broken);
            assert_eq!(broken.failures(), [rule]);
            assert!(!broken.passed(), "{rule}");
        }
        #[cfg(feature = "az-snp")]
        {
            let az = crate::AzSnpResult {
                snp: good.clone(),
                pcrs_match: Some(false),
            };
            assert_eq!(az.failures(), ["pcrs_match"]);
        }
        #[cfg(feature = "gcp-snp")]
        {
            let gcp = crate::GcpSnpResult {
                snp: good,
                endorsement_match: Some(false),
            };
            assert_eq!(gcp.failures(), ["endorsement_match"]);
        }
    }

    #[test]
    fn test_revoked_issuer_fails_passed() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let params = SnpParams::default();
        assert!(evaluate_report(&report, &params, Some(true)).passed());
        assert!(evaluate_report(&report, &params, None).passed());
        assert!(!evaluate_report(&report, &params, Some(false)).passed());
    }

    #[test]
    fn test_vcek_tcb_report_mismatch_rejected() {
        let mut report = parse_report(LIVE_REPORT_V5).expect("parse report");
        report.reported_tcb.microcode = report.reported_tcb.microcode.wrapping_add(1);
        let err = verify_vcek_tcb(&report, LIVE_VCEK_GENOA, ProcessorGeneration::Genoa)
            .expect_err("VEK/report TCB disagreement must be rejected");
        assert!(
            matches!(err, AttestationError::TcbMismatch(_)),
            "got: {err}"
        );
    }

    #[test]
    fn test_min_tcb_fmc_required_but_absent_not_met() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let tcb = &snp_tcb(&report.reported_tcb);
        assert!(tcb.fmc.is_none(), "Genoa reports carry no FMC");
        let floor = SnpTcb {
            bootloader: 0,
            tee: 0,
            snp: 0,
            microcode: 0,
            fmc: Some(1),
        };
        assert!(
            !min_tcb_met(tcb, &floor),
            "a floor requiring FMC must reject a report without it"
        );
    }

    // ---------------------------------------------------------------
    // Guest policy
    // ---------------------------------------------------------------

    #[test]
    fn a_migration_agent_fails() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        let params = SnpParams::default();
        assert!(evaluate_report(&report, &params, Some(true)).passed());
        report.policy.set_migrate_ma_allowed(true);
        let r = evaluate_report(&report, &params, Some(true));
        assert!(r.migrate_ma && !r.passed());
    }

    #[test]
    fn a_report_above_the_accepted_vmpl_fails() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        assert_eq!(report.vmpl, 0);
        let vmpl1 = SnpParams {
            max_vmpl: 1,
            ..Default::default()
        };
        assert!(evaluate_report(&report, &SnpParams::default(), Some(true)).passed());
        for (vmpl, passes_at_vmpl1) in [(1, true), (2, false), (0xFFFF_FFFF, false)] {
            report.vmpl = vmpl;
            assert!(!evaluate_report(&report, &SnpParams::default(), Some(true)).passed());
            assert_eq!(
                evaluate_report(&report, &vmpl1, Some(true)).passed(),
                passes_at_vmpl1,
                "VMPL {vmpl:#x}"
            );
        }
    }

    #[test]
    fn a_debug_guest_passes_only_when_allowed() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        let allow_debug = SnpParams {
            allow_debug: true,
            ..Default::default()
        };
        assert!(evaluate_report(&report, &SnpParams::default(), Some(true)).passed());
        report.policy.set_debug_allowed(true);
        let r = evaluate_report(&report, &SnpParams::default(), Some(true));
        assert!(r.debug && !r.passed());
        assert!(evaluate_report(&report, &allow_debug, Some(true)).passed());
    }

    #[test]
    fn the_tcb_floor_applies_to_the_reported_committed_and_launch_tcb() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        report.committed_tcb = report.reported_tcb;
        report.launch_tcb = report.reported_tcb;
        let params = SnpParams {
            min_tcb: Some(snp_tcb(&report.reported_tcb)),
            ..Default::default()
        };
        let met =
            |report: &AttestationReport| evaluate_report(report, &params, Some(true)).min_tcb_met;
        assert_eq!(met(&report), Some(true));
        for field in 0..3 {
            let mut below = report;
            let tcb = [
                &mut below.reported_tcb,
                &mut below.committed_tcb,
                &mut below.launch_tcb,
            ]
            .into_iter()
            .nth(field)
            .unwrap();
            tcb.microcode -= 1;
            assert_eq!(met(&below), Some(false), "TCB {field}");
        }
    }

    #[test]
    fn a_result_without_migrate_ma_deserializes() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let mut json =
            serde_json::to_value(evaluate_report(&report, &SnpParams::default(), None)).unwrap();
        json.as_object_mut().unwrap().remove("migrate_ma").unwrap();
        let r: SnpResult = serde_json::from_value(json).unwrap();
        assert!(!r.migrate_ma);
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

    #[test]
    fn cn_less_cert_passes_validity_period_but_rejected_by_parsed_vek() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let (not_before, not_after) = valid_window();
        params.not_before = not_before;
        params.not_after = not_after;
        let der = params.self_signed(&key).unwrap().der().to_vec();

        verify_vek_validity_period(&der, now_secs()).unwrap();
        assert!(matches!(
            is_vlek_cert(&der),
            Err(AttestationError::CertChainError(_))
        ));
    }
}

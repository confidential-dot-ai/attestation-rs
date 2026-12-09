// INVARIANT CLASS: Correctness
// GCP SNP verification is bare-metal SNP verification plus, when the caller
// supplies one, Google's launch endorsement for the firmware.
//
// THREAT MODEL:
//   Attacker controls: the hypervisor, guest OS environment, DMI/SMBIOS tables,
//   and the `platform` field in the attestation evidence envelope.
//   Attacker goal: obtain a result tagged GcpSnp and
//   an Ok result from hardware they control (not GCP).
//   Protection: The AMD hardware root-of-trust (ARK/ASK/VCEK chain) is the
//   trust anchor for the evidence. A valid result proves the hardware is a
//   genuine AMD SEV-SNP processor with an unrevoked VCEK. The endorsement
//   (signed under the pinned GCE-cc-tcb-root) proves only that the launch
//   measurement is a Google OVMF build.
//   Non-goal: This verifier cannot distinguish GCP hardware from any other
//   valid AMD SEV-SNP machine: any SNP host can boot Google's published OVMF,
//   so `endorsement_match` is firmware provenance, not host provenance. The
//   `GcpSnp` tag is an attester-reported claim.
//
// SECURITY NOTE: Policy engines should NOT grant elevated trust based on the
// `GcpSnp` tag or `endorsement_match` as proof of GCP origin. Use report
// fields (measurement, chip_id, TCB) instead.

use serde::{Deserialize, Serialize};

use crate::collateral::{CollateralUsed, GceEndorsement, Store};
use crate::error::{AttestationError, Result};
use crate::platform::Platform;
use crate::platforms::gcp_endorsement;
use crate::platforms::snp::evidence::SnpEvidence;
use crate::platforms::snp::verify::{genuine_report, SnpCollateralSet};
use crate::platforms::snp::{Snp, SnpParams, SnpResult};
use crate::types::PlatformType;

/// What a caller can ask of GCP SEV-SNP evidence.
/// In JSON, the `snp` params.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GcpSnpParams {
    pub snp: SnpParams,
}

/// The answer for genuine GCP SEV-SNP evidence. `endorsement_match` proves
/// firmware provenance (a Google OVMF build), not that the host is GCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[must_use]
pub struct GcpSnpResult {
    #[serde(flatten)]
    pub snp: SnpResult,
    /// Google's endorsement for the report's launch measurement exists, lists
    /// it, and the guest policy is no wider than the endorsed one: the
    /// firmware is a Google OVMF build. Any SNP host can boot it,
    /// so this does not mean the host is GCP.
    pub endorsement_match: Option<bool>,
}

impl GcpSnpResult {
    /// True when the evidence satisfied every rule in the params.
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// The rules behind a `passed()` of false, named by their result field.
    pub fn failures(&self) -> Vec<String> {
        let mut failures = self.snp.failures();
        failures.extend(crate::platform::failed(&[(
            "endorsement_match",
            self.endorsement_match,
        )]));
        failures
    }
}

/// GCP Confidential VM running AMD SEV-SNP.
///
/// Delegates to the bare-metal SNP verifier. The attestation report format,
/// certificate chain, and all cryptographic verification are identical to
/// bare-metal SNP. Google's launch endorsement for the firmware is collateral,
/// matched against the report's launch measurement and guest
/// policy.
///
/// **Note:** The `GcpSnp` platform tag reflects the attester's claim, not a
/// cryptographic proof of GCP origin. Policy decisions should use report
/// fields (measurement, chip_id, TCB) rather than the platform tag alone.
pub struct GcpSnp;

impl Platform for GcpSnp {
    const KIND: PlatformType = PlatformType::GcpSnp;
    type Evidence = SnpEvidence;
    type Params = GcpSnpParams;
    type Result = GcpSnpResult;
    type CollateralSet = GcpSnpCollateralSet;

    fn validate(params: &GcpSnpParams) -> Result<()> {
        if params.snp.measurement_registers.is_some() {
            return Err(AttestationError::InvalidParams(
                "measurement registers are bare-metal SNP only".into(),
            ));
        }
        Snp::validate(&params.snp)
    }

    /// The Snp collateral and Google's endorsement for the measurement, if
    /// Google publishes one. A report that carries its VEK is checked first
    /// (as for Snp); one whose VCEK must be fetched is checked against it
    /// before the endorsement is looked at.
    async fn gather(
        evidence: &SnpEvidence,
        store: &Store,
        now: i64,
    ) -> Result<(GcpSnpCollateralSet, Vec<CollateralUsed>)> {
        let (report, gen, inline) = genuine_report(evidence, now)?;
        let measurement = (Self::KIND, report.measurement.to_vec());
        let (snp, mut used, endorsement) = if inline.is_some() {
            let (snp, endorsement) = futures_util::join!(
                SnpCollateralSet::gather(&report, gen, inline, store, now),
                store.get_if_published::<GceEndorsement>(&measurement, now)
            );
            let (snp, used) = snp?;
            (snp, used, endorsement?)
        } else {
            let (snp, used) = SnpCollateralSet::gather(&report, gen, None, store, now).await?;
            let endorsement = store
                .get_if_published::<GceEndorsement>(&measurement, now)
                .await?;
            (snp, used, endorsement)
        };
        let endorsement = endorsement.map(|(endorsement, u)| {
            used.push(u);
            endorsement
        });
        Ok((GcpSnpCollateralSet { snp, endorsement }, used))
    }

    fn evaluate(
        evidence: &SnpEvidence,
        params: &GcpSnpParams,
        collateral: &GcpSnpCollateralSet,
        now: i64,
    ) -> Result<GcpSnpResult> {
        Self::validate(params)?;
        let snp = Snp::evaluate(evidence, &params.snp, &collateral.snp, now)?;
        let report = gcp_endorsement::snp_report(evidence)?;
        let measurement = report.measurement.to_vec();
        let endorsement_match = collateral.endorsement.as_ref().is_some_and(|e| {
            gcp_endorsement::endorses_snp(&e.golden, &measurement, report.policy.into())
        });
        Ok(GcpSnpResult {
            snp,
            endorsement_match: Some(endorsement_match),
        })
    }
}

/// The GcpSnp collateral set: the Snp collateral set and Google's launch
/// endorsement for the firmware (`None` when Google publishes none for the
/// measurement).
pub struct GcpSnpCollateralSet {
    pub snp: SnpCollateralSet,
    pub endorsement: Option<GceEndorsement>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platforms::snp::evidence::SnpCertChain;
    use crate::platforms::snp::verify::parse_report;
    use crate::testing;
    use crate::types::ProcessorGeneration;
    use crate::AttestationError;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

    const LIVE_REPORT_V5: &[u8] = include_bytes!("../../../test_data/snp/live-report-v5-genoa.bin");
    const LIVE_VCEK_GENOA: &[u8] = include_bytes!("../../../test_data/snp/live-vcek-genoa.der");

    /// Verify with the SNP collateral held and no endorsement.
    async fn verify_unendorsed(evidence: &SnpEvidence, params: &GcpSnpParams) -> GcpSnpResult {
        let ctx = testing::context(vec![testing::amd_crl(ProcessorGeneration::Genoa)]);
        let collateral = GcpSnpCollateralSet {
            snp: Snp::gather(evidence, ctx.store(), testing::NOW)
                .await
                .unwrap()
                .0,
            endorsement: None,
        };
        GcpSnp::evaluate(evidence, params, &collateral, testing::NOW).unwrap()
    }

    fn make_snp_evidence(report: &[u8], vcek_der: &[u8]) -> SnpEvidence {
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
    async fn measurement_registers_are_bare_metal_only() {
        let evidence = make_snp_evidence(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        let snp = SnpParams {
            report_data: Some(parse_report(LIVE_REPORT_V5).unwrap().report_data.to_vec()),
            launch_digest: Some(vec![[1; 48]]),
            measurement_registers: Some(vec![]),
            ..Default::default()
        };
        let ctx = testing::context(vec![testing::amd_crl(ProcessorGeneration::Genoa)]);
        let collateral = GcpSnpCollateralSet {
            snp: Snp::gather(&evidence, ctx.store(), testing::NOW)
                .await
                .unwrap()
                .0,
            endorsement: None,
        };
        assert!(Snp::evaluate(&evidence, &snp, &collateral.snp, testing::NOW).is_ok());
        let params = GcpSnpParams { snp };
        assert!(GcpSnp::validate(&params).is_err());
        let err = GcpSnp::evaluate(&evidence, &params, &collateral, testing::NOW)
            .err()
            .unwrap();
        assert!(matches!(err, AttestationError::InvalidParams(_)), "{err}");
    }

    #[tokio::test]
    async fn test_gcp_snp_propagates_launch_digest_and_needs_an_endorsement() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let mut expected = [0u8; 48];
        expected.copy_from_slice(&report.measurement[..]);
        let evidence = make_snp_evidence(LIVE_REPORT_V5, LIVE_VCEK_GENOA);
        let params = |digest| GcpSnpParams {
            snp: SnpParams {
                launch_digest: Some(vec![digest]),
                ..Default::default()
            },
        };
        let r = verify_unendorsed(&evidence, &params(expected)).await;
        assert_eq!(r.snp.launch_digest_match, Some(true));
        assert_eq!(r.endorsement_match, Some(false));
        assert!(!r.passed());
        let r = verify_unendorsed(&evidence, &params([0x77; 48])).await;
        assert_eq!(r.snp.launch_digest_match, Some(false));
    }

    // Real GCP SEV-SNP evidence (n2d, Milan, 2 vCPUs, host-supplied cert chain;
    // see test_data/gcp_snp/README.md) and the endorsements of two OVMF builds:
    // the one it booted and another.
    const GCP_EVIDENCE: &str = include_str!("../../../test_data/gcp_snp/evidence-boot1.json");
    const ENDORSEMENT: &[u8] =
        include_bytes!("../../../test_data/gcp_snp/endorsement-0e017d2f.binarypb");
    const OTHER_BUILD_ENDORSEMENT: &[u8] =
        include_bytes!("../../../test_data/gcp_tdx/endorsement-c1ee9c16.binarypb");

    async fn verify_endorsed(endorsement: &[u8]) -> Result<GcpSnpResult> {
        verify_endorsed_with(endorsement, &GcpSnpParams::default()).await
    }

    async fn verify_endorsed_with(
        endorsement: &[u8],
        params: &GcpSnpParams,
    ) -> Result<GcpSnpResult> {
        let envelope: serde_json::Value = serde_json::from_str(GCP_EVIDENCE).unwrap();
        let evidence: SnpEvidence = serde_json::from_value(envelope["evidence"].clone()).unwrap();
        let report = gcp_endorsement::snp_report(&evidence).unwrap();
        let url = <GceEndorsement as crate::collateral::Collateral>::url(&(
            PlatformType::GcpSnp,
            report.measurement.to_vec(),
        ));
        let held = (url, endorsement.to_vec(), None);
        testing::evaluate::<GcpSnp>(
            &evidence,
            params,
            vec![testing::amd_crl(ProcessorGeneration::Milan), held],
        )
        .await
    }

    #[tokio::test]
    async fn test_gcp_snp_launch_endorsement() {
        let r = verify_endorsed(ENDORSEMENT).await.unwrap();
        assert_eq!(r.endorsement_match, Some(true));
        assert!(r.passed());
    }

    #[tokio::test]
    async fn the_host_data_binding_pin_is_a_rule() {
        let r = verify_endorsed(ENDORSEMENT).await.unwrap();
        assert_eq!(r.snp.host_data_binding_match, None);
        assert!(r.passed());
        let params = GcpSnpParams {
            snp: SnpParams {
                host_data_binding: Some(crate::runtime_measurement::BindingPin {
                    anchor: Some(b"wrong anchor".to_vec()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        };
        let r = verify_endorsed_with(ENDORSEMENT, &params).await.unwrap();
        assert_eq!(r.snp.host_data_binding_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn an_endorsement_for_another_build_or_tampered_is_refused() {
        let mut tampered = ENDORSEMENT.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        for endorsement in [OTHER_BUILD_ENDORSEMENT.to_vec(), tampered] {
            let err = verify_endorsed(&endorsement).await.unwrap_err();
            assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
        }
    }

    #[tokio::test]
    async fn a_forged_report_is_not_genuine_and_names_no_collateral() {
        let envelope: serde_json::Value = serde_json::from_str(GCP_EVIDENCE).unwrap();
        let mut evidence: SnpEvidence =
            serde_json::from_value(envelope["evidence"].clone()).unwrap();
        let mut report = BASE64.decode(&evidence.attestation_report).unwrap();
        // A byte of REPORT_DATA: the report no longer matches its signature.
        report[0x50] ^= 1;
        evidence.attestation_report = BASE64.encode(report);
        let ctx = crate::context::Context::held([]);
        let err = GcpSnp::gather(&evidence, ctx.store(), testing::NOW)
            .await
            .err()
            .unwrap();
        assert!(!err.is_retryable(), "{err}");
        assert!(ctx.store().missing().is_empty());
    }

    fn gcp_evidence_without_inline_vek() -> (SnpEvidence, (String, Vec<u8>, Option<String>), String)
    {
        use crate::collateral::{Collateral, Vcek};
        use crate::platforms::snp::verify::snp_tcb;

        let envelope: serde_json::Value = serde_json::from_str(GCP_EVIDENCE).unwrap();
        let mut evidence: SnpEvidence =
            serde_json::from_value(envelope["evidence"].clone()).unwrap();
        let vcek_der = BASE64
            .decode(&evidence.cert_chain.take().unwrap().vcek)
            .unwrap();
        let report = gcp_endorsement::snp_report(&evidence).unwrap();
        let vcek_url = Vcek::url(&(
            ProcessorGeneration::Milan,
            report.chip_id,
            snp_tcb(&report.reported_tcb),
        ));
        let endorsement_url =
            GceEndorsement::url(&(PlatformType::GcpSnp, report.measurement.to_vec()));
        (evidence, (vcek_url, vcek_der, None), endorsement_url)
    }

    #[tokio::test]
    async fn an_unverified_report_without_inline_vek_never_fetches_endorsement() {
        let (base, vcek, endorsement_url) = gcp_evidence_without_inline_vek();
        let mut report = BASE64.decode(&base.attestation_report).unwrap();
        report[0x50] ^= 1;
        let forged = SnpEvidence {
            attestation_report: BASE64.encode(&report),
            ..base.clone()
        };

        // Held VCEK + CRL, no endorsement: signature check rejects before endorsement lookup.
        let ctx = crate::context::Context::held([
            vcek.clone(),
            testing::amd_crl(ProcessorGeneration::Milan),
        ]);
        let err = GcpSnp::gather(&forged, ctx.store(), testing::NOW)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, AttestationError::SignatureVerificationFailed(_)),
            "{err}"
        );
        assert!(ctx.store().missing().is_empty());

        // Empty store: only VCEK + CRL are requested, never the unverified endorsement URL.
        let empty = crate::context::Context::held([]);
        let err = GcpSnp::gather(&forged, empty.store(), testing::NOW)
            .await
            .err()
            .unwrap();
        assert!(err.is_retryable(), "{err}");
        assert!(!empty.store().missing().contains(&endorsement_url));

        // Masked CHIP_ID: rejected before any collateral lookup.
        let mut masked_report = BASE64.decode(&base.attestation_report).unwrap();
        masked_report[0x1a0..0x1e0].fill(0);
        let masked = SnpEvidence {
            attestation_report: BASE64.encode(masked_report),
            ..base
        };
        let empty = crate::context::Context::held([]);
        let err = GcpSnp::gather(&masked, empty.store(), testing::NOW)
            .await
            .err()
            .unwrap();
        assert!(!err.is_retryable(), "{err}");
        assert!(empty.store().missing().is_empty());
    }

    #[tokio::test]
    async fn a_valid_report_without_inline_vek_fetches_endorsement_after_vcek_check() {
        let (evidence, vcek, endorsement_url) = gcp_evidence_without_inline_vek();
        let ctx = testing::context(vec![
            vcek,
            testing::amd_crl(ProcessorGeneration::Milan),
            (endorsement_url, ENDORSEMENT.to_vec(), None),
        ]);
        let (collateral, used) = GcpSnp::gather(&evidence, ctx.store(), testing::NOW)
            .await
            .unwrap();
        assert_eq!(used.len(), 3);
        let r = GcpSnp::evaluate(
            &evidence,
            &GcpSnpParams::default(),
            &collateral,
            testing::NOW,
        )
        .unwrap();
        assert_eq!(r.endorsement_match, Some(true));
        assert!(r.passed());
    }
}

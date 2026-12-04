use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::collateral::{CollateralUsed, Store};
use crate::error::{AttestationError, Result};
use crate::platform::Platform;
use crate::platforms::tdx::verify::{TdxCollateralSet, TdxQuote};
use crate::platforms::tdx::{verify as tdx_verify, TdxParams, TdxResult};
use crate::platforms::tpm_common;
use crate::types::PlatformType;
use crate::utils::decode_base64url;

use super::evidence::AzTdxEvidence;

/// What a caller can ask of Azure TDX (vTPM) evidence. `tdx.report_data` is
/// checked against the vTPM quote nonce and `tdx.init_data` (a 32-byte
/// init-data hash) against `PCR[8]`.
/// In JSON, the `tdx` params and `pcrs` (`{ "<index>": "<base64>" }`)
/// are one object.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzTdxParams {
    #[serde(flatten)]
    pub tdx: TdxParams,
    /// Expected vTPM PCR values (SHA-256 bank) by index. Empty means no check.
    #[serde(default, with = "crate::utils::b64::pcrs")]
    pub pcrs: BTreeMap<u8, [u8; 32]>,
}

impl AzTdxParams {
    /// Reject params that cannot be applied, before any I/O.
    pub fn validate(&self) -> Result<()> {
        self.tdx.validate()?;
        tpm_common::check_init_data_len(self.tdx.init_data.as_deref())?;
        tpm_common::check_pcr_pin_indexes(&self.pcrs)
    }
}

/// The answer for genuine Azure TDX evidence. The vTPM PCRs in the quote's
/// signed selection, and the nonce, are in `tdx.claims.platform_data.tpm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[must_use]
pub struct AzTdxResult {
    #[serde(flatten)]
    pub tdx: TdxResult,
    /// Every pinned PCR matched (`None` if no PCR was pinned). A PCR outside
    /// the quote's signed PCR selection does not match.
    pub pcrs_match: Option<bool>,
}

impl AzTdxResult {
    /// True when the evidence satisfied every rule in the params.
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// The rules behind a `passed()` of false, named by their result field.
    pub fn failures(&self) -> Vec<String> {
        let mut failures = self.tdx.failures();
        failures.extend(crate::platform::failed(&[("pcrs_match", self.pcrs_match)]));
        failures
    }
}

/// Azure TDX: a TD quote wrapped in an HCL report, bound to a vTPM quote.
pub struct AzTdx;

impl Platform for AzTdx {
    const KIND: PlatformType = PlatformType::AzTdx;
    type Evidence = AzTdxEvidence;
    type Params = AzTdxParams;
    type Result = AzTdxResult;
    type CollateralSet = TdxCollateralSet;

    fn validate(params: &AzTdxParams) -> Result<()> {
        params.validate()
    }

    /// The whole evidence verifies first; its TD quote names the collateral.
    async fn gather(
        evidence: &AzTdxEvidence,
        store: &Store,
        now: i64,
    ) -> Result<(TdxCollateralSet, Vec<CollateralUsed>)> {
        let (quote_bytes, quote, _) = verify_evidence(evidence, &AzTdxParams::default(), now)?;
        TdxCollateralSet::gather(&quote_bytes, &quote, store, now).await
    }

    fn evaluate(
        evidence: &AzTdxEvidence,
        params: &AzTdxParams,
        collateral: &TdxCollateralSet,
        now: i64,
    ) -> Result<AzTdxResult> {
        let (quote_bytes, quote, mut result) = verify_evidence(evidence, params, now)?;
        tdx_verify::check_collateral(
            &mut result.tdx,
            &quote_bytes,
            &quote,
            &params.tdx,
            collateral,
            now,
        )?;
        Ok(result)
    }
}

/// Everything but the collateral: the vTPM quote, the TD quote and their
/// binding, and the params' rules.
fn verify_evidence(
    evidence: &AzTdxEvidence,
    params: &AzTdxParams,
    now: i64,
) -> Result<(Vec<u8>, TdxQuote, AzTdxResult)> {
    params.validate()?;
    let pcrs = &params.pcrs;
    let params = &params.tdx;
    if evidence.version != 1 {
        return Err(AttestationError::EvidenceDeserialize(format!(
            "unsupported az_tdx evidence version: {}",
            evidence.version
        )));
    }

    // Input size validation
    crate::utils::check_field_size("hcl_report", evidence.hcl_report.len())?;
    crate::utils::check_field_size("td_quote", evidence.td_quote.len())?;
    crate::utils::check_field_size("tpm_quote.signature", evidence.tpm_quote.signature.len())?;
    crate::utils::check_field_size("tpm_quote.message", evidence.tpm_quote.message.len())?;

    // Decode
    let hcl_report_bytes = decode_base64url(&evidence.hcl_report)
        .map_err(|e| AttestationError::EvidenceDeserialize(format!("HCL report base64: {e}")))?;
    let hcl = tpm_common::parse_hcl_report(&hcl_report_bytes)?;
    if hcl.report_type != tpm_common::HCL_REPORT_TYPE_TDX {
        return Err(AttestationError::QuoteParseFailed(format!(
            "HCL report_type is {} (expected {} for TDX)",
            hcl.report_type,
            tpm_common::HCL_REPORT_TYPE_TDX
        )));
    }
    let td_quote_bytes = decode_base64url(&evidence.td_quote)
        .map_err(|e| AttestationError::EvidenceDeserialize(format!("TD quote base64: {e}")))?;
    let (tpm_sig, tpm_msg, tpm_pcrs) = tpm_common::decode_tpm_quote(&evidence.tpm_quote)?;

    // TPM layer
    //
    // Verification order safety:
    // 1. TPM sig uses the AK (attestation key) extracted from var_data in the HCL
    //    report — an attacker cannot substitute a different AK without forging the
    //    TPM signature (RSA-2048 with the TPM's internal signing key).
    // 2. HCL binding then confirms var_data is bound to the TEE report via
    //    report_data[..32] == SHA-256(var_data).
    // 3. The TEE report itself is signed by Intel's QE (DCAP chain for TDX).
    // Trust chain: TEE report → var_data → AK → TPM quote → nonce
    tpm_common::verify_tpm_signature(&tpm_sig, &tpm_msg, &hcl.var_data)?;
    if params.report_data.is_none() {
        log::warn!("az-tdx: no report_data provided; TPM nonce binding will not be verified");
    }
    let report_data_match = tpm_common::check_report_data(&tpm_msg, params.report_data.as_deref())?;
    tpm_common::verify_tpm_pcrs(&tpm_msg, &tpm_pcrs)?;
    let pcrs_match = tpm_common::check_pcrs(&tpm_msg, &tpm_pcrs, pcrs)?;

    // TDX DCAP layer: signature, chain, and the quote rules
    let (tdx_quote, mut tdx) = tdx_verify::verify_quote(&td_quote_bytes, params, now)?;

    // Bindings
    tpm_common::verify_hcl_var_data_binding(&tdx_quote.body.report_data, &hcl.var_data)?;
    tdx.report_data_match = report_data_match;
    tdx.init_data_match =
        tpm_common::check_init_data(&tpm_msg, &tpm_pcrs, params.init_data.as_deref())?;
    tdx.claims = tpm_common::tpm_claims(tdx.claims, &tpm_pcrs, &tpm_msg);
    Ok((td_quote_bytes, tdx_quote, AzTdxResult { tdx, pcrs_match }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platforms::tpm_common::TpmQuote;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine};

    fn build_dummy_tpm_quote() -> TpmQuote {
        TpmQuote {
            signature: "00".repeat(256),
            message: "ff544347".to_string() + &"00".repeat(100),
            pcrs: (0..24).map(|_| "00".repeat(32)).collect(),
        }
    }

    #[test]
    fn test_invalid_base64_hcl_report() {
        let evidence = AzTdxEvidence {
            version: 1,
            tpm_quote: build_dummy_tpm_quote(),
            hcl_report: "!!!invalid!!!".to_string(),
            td_quote: BASE64URL.encode([0u8; 100]),
        };

        let result = verify_evidence(&evidence, &AzTdxParams::default(), 0);
        assert!(
            matches!(result, Err(AttestationError::EvidenceDeserialize(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_evidence_version_rejected() {
        let verify = |version| {
            let evidence = AzTdxEvidence {
                version,
                tpm_quote: build_dummy_tpm_quote(),
                hcl_report: "dGVzdA".to_string(),
                td_quote: "AAAA".to_string(),
            };
            verify_evidence(&evidence, &AzTdxParams::default(), 0)
        };

        let current = verify(1);
        assert!(
            !matches!(current, Err(AttestationError::EvidenceDeserialize(_))),
            "{current:?}"
        );
        let result = verify(99);
        assert!(
            matches!(result, Err(AttestationError::EvidenceDeserialize(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_hcl_report_type_must_be_tdx() {
        let verify = |hcl: &[u8]| {
            let evidence = AzTdxEvidence {
                version: 1,
                tpm_quote: build_dummy_tpm_quote(),
                hcl_report: BASE64URL.encode(hcl),
                td_quote: BASE64URL.encode([0u8; 100]),
            };
            verify_evidence(&evidence, &AzTdxParams::default(), 0)
        };
        // A TDX HCL report gets past the type check to the TPM signature.
        let result = verify(COCO_TDX_HCL_REPORT);
        assert!(
            matches!(
                result,
                Err(AttestationError::SignatureVerificationFailed(_))
            ),
            "{result:?}"
        );
        let mut snp = COCO_TDX_HCL_REPORT.to_vec();
        let report_type = 0x20 + 1184 + 8;
        snp[report_type..report_type + 4]
            .copy_from_slice(&tpm_common::HCL_REPORT_TYPE_SNP.to_le_bytes());
        let result = verify(&snp);
        assert!(
            matches!(result, Err(AttestationError::QuoteParseFailed(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_hcl_report_too_short() {
        let short_hcl = vec![0u8; 100];

        let evidence = AzTdxEvidence {
            version: 1,
            tpm_quote: build_dummy_tpm_quote(),
            hcl_report: BASE64URL.encode(&short_hcl),
            td_quote: BASE64URL.encode([0u8; 100]),
        };

        let result = verify_evidence(&evidence, &AzTdxParams::default(), 0);
        assert!(
            matches!(result, Err(AttestationError::QuoteParseFailed(_))),
            "{result:?}"
        );
        assert!(tpm_common::parse_hcl_report(&short_hcl).is_err());
        assert!(tpm_common::parse_hcl_report(COCO_TDX_HCL_REPORT).is_ok());
    }

    // --- Tests using real CoCo TDX HCL report fixture ---

    const COCO_TDX_HCL_REPORT: &[u8] = include_bytes!("../../../test_data/az_tdx/hcl-report.bin");

    #[test]
    fn test_coco_tdx_hcl_report_parses() {
        let parsed = tpm_common::parse_hcl_report(COCO_TDX_HCL_REPORT);
        assert!(
            parsed.is_ok(),
            "TDX HCL report should parse: {:?}",
            parsed.err()
        );

        let parsed = parsed.unwrap();
        assert_eq!(parsed.tee_report.len(), 1184);
        assert_eq!(parsed.report_type, tpm_common::HCL_REPORT_TYPE_TDX);
        assert!(!parsed.var_data.is_empty());
    }

    #[test]
    fn test_coco_tdx_hcl_var_data_is_jwk_json() {
        let parsed = tpm_common::parse_hcl_report(COCO_TDX_HCL_REPORT).unwrap();

        let json: serde_json::Value =
            serde_json::from_slice(&parsed.var_data).expect("TDX var_data should be valid JSON");
        assert!(json["keys"].is_array(), "JSON should contain 'keys' array");

        let keys = json["keys"].as_array().unwrap();
        let ak_key = keys.iter().find(|k| k["kid"] == "HCLAkPub");
        assert!(ak_key.is_some(), "should contain HCLAkPub key");
        assert_eq!(ak_key.unwrap()["kty"], "RSA");
    }

    #[test]
    fn test_coco_tdx_hcl_var_data_contains_ak_pub() {
        let parsed = tpm_common::parse_hcl_report(COCO_TDX_HCL_REPORT).unwrap();

        let result = tpm_common::extract_ak_pub_from_jwk_json(&parsed.var_data);
        assert!(
            result.is_ok(),
            "should extract AK pub from TDX JWK JSON: {:?}",
            result.err()
        );

        let (modulus, exponent) = result.unwrap();
        assert_eq!(modulus.len(), 256, "RSA 2048 modulus should be 256 bytes");
        assert_eq!(exponent, vec![0x01, 0x00, 0x01], "exponent should be 65537");
    }

    #[test]
    fn test_coco_tdx_tpm_quote_v1_deserializes() {
        let json = include_str!("../../../test_data/az_tdx/tpm-quote-v1.json");
        let quote: std::result::Result<tpm_common::TpmQuote, _> = serde_json::from_str(json);
        assert!(
            quote.is_ok(),
            "tpm-quote-v1.json should deserialize: {:?}",
            quote.err()
        );

        let quote = quote.unwrap();
        assert_eq!(quote.pcrs.len(), 24);
        assert!(!quote.signature.is_empty());
        assert!(!quote.message.is_empty());
    }

    #[test]
    fn test_coco_tdx_evidence_v1_deserializes() {
        let json = include_str!("../../../test_data/az_tdx/evidence-v1.json");
        let envelope: crate::types::AttestationEvidence = serde_json::from_str(json).unwrap();
        assert_eq!(envelope.platform, crate::types::PlatformType::AzTdx);
        let evidence: std::result::Result<AzTdxEvidence, _> =
            serde_json::from_value(envelope.evidence);
        assert!(
            evidence.is_ok(),
            "TDX evidence-v1.json should deserialize: {:?}",
            evidence.err()
        );

        let evidence = evidence.unwrap();
        assert_eq!(evidence.version, 1);
        assert!(!evidence.hcl_report.is_empty());
        assert!(!evidence.td_quote.is_empty());
    }

    #[test]
    fn test_coco_tdx_tpm_signature_verification() {
        let parsed = tpm_common::parse_hcl_report(COCO_TDX_HCL_REPORT).unwrap();

        let json = include_str!("../../../test_data/az_tdx/tpm-quote-v1.json");
        let quote: tpm_common::TpmQuote = serde_json::from_str(json).unwrap();

        let sig = hex::decode(&quote.signature).unwrap();
        let msg = hex::decode(&quote.message).unwrap();

        let result = tpm_common::verify_tpm_signature(&sig, &msg, &parsed.var_data);
        assert!(
            result.is_ok(),
            "TDX TPM signature should verify: {:?}",
            result.err()
        );
    }

    // Real az-tdx evidence from an Azure DCesv6 confidential VM (confos image).
    const CONFOS_EVIDENCE: &str =
        include_str!("../../../test_data/az_tdx/confos-boot-evidence.json");

    #[tokio::test]
    async fn test_confos_pcr_pins() {
        let evidence: AzTdxEvidence = serde_json::from_str(CONFOS_EVIDENCE).unwrap();
        // PCR4/9/11 as predicted by the confos v0.1.2 image build.
        let mut pcrs: BTreeMap<u8, [u8; 32]> = [
            (
                4,
                "01a877a78619b163df80fb2cc469de09a74682efcc19b282e211285719cfa51a",
            ),
            (
                9,
                "aabf3cb9ccf46c2742a0358c5d8d6466c8b7798584dc985ba7dd1b417cd0c0a9",
            ),
            (
                11,
                "bb522ef6ca6baa0497820cc06c22c3c2ba9ec0c9055c00b758a05172b5ff3921",
            ),
        ]
        .into_iter()
        .map(|(i, h)| (i, hex::decode(h).unwrap().try_into().unwrap()))
        .collect();
        let verify = |pcrs: BTreeMap<u8, [u8; 32]>| {
            let params = AzTdxParams {
                pcrs,
                ..Default::default()
            };
            let evidence = evidence.clone();
            async move {
                crate::testing::evaluate::<AzTdx>(&evidence, &params, crate::testing::intel())
                    .await
                    .unwrap()
            }
        };

        let r = verify(pcrs.clone()).await;
        assert_eq!(r.pcrs_match, Some(true));
        assert!(r.passed());

        pcrs.get_mut(&9).unwrap()[0] ^= 1;
        let r = verify(pcrs).await;
        assert_eq!(r.pcrs_match, Some(false));
        assert!(!r.passed());
    }

    #[tokio::test]
    async fn the_rtmr3_binding_pin_is_a_rule() {
        let evidence: AzTdxEvidence = serde_json::from_str(CONFOS_EVIDENCE).unwrap();
        let verify = |rtmr3_binding| {
            let params = AzTdxParams {
                tdx: TdxParams {
                    rtmr3_binding,
                    ..Default::default()
                },
                ..Default::default()
            };
            let evidence = evidence.clone();
            async move {
                crate::testing::evaluate::<AzTdx>(&evidence, &params, crate::testing::intel())
                    .await
                    .unwrap()
            }
        };
        let r = verify(None).await;
        assert_eq!(r.tdx.rtmr3_binding_match, None);
        assert!(r.passed());
        let r = verify(Some(crate::runtime_measurement::BindingPin {
            anchor: Some(b"wrong anchor".to_vec()),
            ..Default::default()
        }))
        .await;
        assert_eq!(r.tdx.rtmr3_binding_match, Some(false));
        assert!(!r.passed());
    }
}

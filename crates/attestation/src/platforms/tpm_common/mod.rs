#[cfg(all(feature = "attest", target_os = "linux"))]
mod device;
mod hcl;
mod wire;

use rsa::pkcs1v15::VerifyingKey as RsaVerifyingKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::error::{AttestationError, Result};
use crate::types::Claims;
use crate::utils::{constant_time_eq, sha256, sha256_two, strip_trailing_nulls};

#[cfg(all(feature = "attest", target_os = "linux"))]
pub use device::azure_vtpm_available;
pub(crate) use hcl::HclVarData;
pub use hcl::{parse_hcl_report, HclReportData, HCL_REPORT_TYPE_SNP, HCL_REPORT_TYPE_TDX};
pub use wire::{extract_ak_pub_from_jwk_json, extract_ak_pub_from_var_data};

/// Decoded TPM quote components: (signature, message, pcr_values).
pub type DecodedTpmQuote = (Vec<u8>, Vec<u8>, Vec<Vec<u8>>);

/// The PCR index that init-data is measured into (`PCR[8]` = SHA256(0^32 || init_data_hash)).
const INIT_DATA_PCR: usize = 8;

impl HclVarData {
    /// Verify `quote` against this AK and keep only its signed PCR selection.
    pub(crate) fn verify_tpm_quote(self, quote: &TpmQuote) -> Result<SignedTpmQuote> {
        let var_data = self.into_bytes();
        let (sig, msg, raw_pcrs) = decode_tpm_quote(quote)?;
        verify_tpm_signature(&sig, &msg, &var_data)?;
        let quote = verify_and_extract_pcrs(&msg, &raw_pcrs)?;
        Ok(SignedTpmQuote { var_data, quote })
    }
}

struct VerifiedQuoteData {
    nonce: Vec<u8>,
    pcrs: BTreeMap<usize, [u8; 32]>,
}

/// AK-signed TPM quote awaiting TEE binding via [`Self::bind_to_tee`].
#[must_use]
pub(crate) struct SignedTpmQuote {
    var_data: Vec<u8>,
    quote: VerifiedQuoteData,
}

impl SignedTpmQuote {
    /// Require `verified_tee_report_data[..32] == SHA-256(var_data)`.
    pub(crate) fn bind_to_tee(self, verified_tee_report_data: &[u8]) -> Result<BoundTpmQuote> {
        hcl::verify_hcl_var_data_binding(verified_tee_report_data, &self.var_data)?;
        Ok(BoundTpmQuote(self.quote))
    }
}

/// TEE-bound, AK-signed TPM quote holding only its signed `pcrSelect` PCRs.
#[must_use]
pub(crate) struct BoundTpmQuote(VerifiedQuoteData);

impl BoundTpmQuote {
    pub(crate) fn check_report_data(&self, expected: Option<&[u8]>) -> Result<Option<bool>> {
        let Some(expected) = expected else {
            return Ok(None);
        };
        if expected.len() > 64 {
            return Err(AttestationError::ReportDataTooLarge { max: 64 });
        }
        Ok(Some(constant_time_eq(&self.0.nonce, expected)))
    }

    pub(crate) fn check_init_data(&self, expected: Option<&[u8]>) -> Result<Option<bool>> {
        check_init_data_len(expected)?;
        let Some(expected) = expected else {
            return Ok(None);
        };
        let Some(pcr8) = self.0.pcrs.get(&INIT_DATA_PCR) else {
            log::warn!(
                "init_data check requires PCR[{INIT_DATA_PCR}], but it is not in the quote's signed PCR selection"
            );
            return Ok(Some(false));
        };
        // TPM PCR extend: PCR[8] = SHA256(0^32 || init_data_hash).
        let extended = sha256_two(&[0u8; 32], expected);
        Ok(Some(constant_time_eq(pcr8, &extended)))
    }

    pub(crate) fn check_pcrs(&self, expected: &BTreeMap<u8, [u8; 32]>) -> Result<Option<bool>> {
        if expected.is_empty() {
            return Ok(None);
        }
        check_pcr_pin_indexes(expected)?;
        let mut all_match = true;
        for (&index, want) in expected {
            let index = usize::from(index);
            let Some(got) = self.0.pcrs.get(&index) else {
                log::warn!("PCR[{index}] is pinned but not in the quote's signed PCR selection");
                all_match = false;
                continue;
            };
            all_match &= constant_time_eq(got, want);
        }
        Ok(Some(all_match))
    }

    pub(crate) fn apply_claims(&self, base_claims: Claims) -> Claims {
        let mut platform_data = base_claims.platform_data.clone();
        let pcr_map: serde_json::Value = self
            .0
            .pcrs
            .iter()
            .map(|(&i, pcr)| {
                (
                    format!("pcr{i:02}"),
                    serde_json::Value::String(hex::encode(pcr)),
                )
            })
            .collect::<serde_json::Map<String, serde_json::Value>>()
            .into();
        platform_data["tpm"] = pcr_map;
        platform_data["tpm"]["nonce"] = serde_json::Value::String(hex::encode(&self.0.nonce));
        // Strip nulls only for display claims, after constant-time nonce checks.
        let signed_data = strip_trailing_nulls(&self.0.nonce).to_vec();

        Claims {
            signed_data,
            platform_data,
            ..base_claims
        }
    }
}

/// TPM quote data, shared between Azure SNP and Azure TDX platforms.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmQuote {
    /// TPM signature bytes (hex encoded).
    pub signature: String,
    /// TPM Attest message bytes (hex encoded).
    pub message: String,
    /// PCR values (24 entries, each hex encoded SHA-256 digest).
    pub pcrs: Vec<String>,
}

/// Verify TPM quote signature using the AK public key from HCL var_data.
///
/// The Azure vTPM uses RSA 2048 with RSASSA-PKCS1-v1.5 and SHA-256 for
/// its Attestation Key (AK). The AK public key is embedded in the HCL
/// report's variable data, either as JWK JSON (real Azure format) or
/// as a TPM2B_PUBLIC structure (synthetic test data).
pub fn verify_tpm_signature(signature: &[u8], message: &[u8], var_data: &[u8]) -> Result<()> {
    wire::check_tpm_attest_magic(message)?;

    // Extract the RSA public key: try JWK JSON first, fall back to TPM2B_PUBLIC
    let (modulus, exponent) = match extract_ak_pub_from_jwk_json(var_data) {
        Ok(result) => result,
        Err(jwk_err) => {
            log::debug!("JWK AK extraction failed, trying TPM2B_PUBLIC: {jwk_err}");
            extract_ak_pub_from_var_data(var_data)?
        }
    };

    let n = rsa::BigUint::from_bytes_be(&modulus);
    let e = rsa::BigUint::from_bytes_be(&exponent);

    let public_key = RsaPublicKey::new(n, e).map_err(|e| {
        AttestationError::SignatureVerificationFailed(format!("construct RSA key: {e}"))
    })?;

    let verifying_key = RsaVerifyingKey::<sha2::Sha256>::new(public_key);

    let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|e| {
        AttestationError::SignatureVerificationFailed(format!("parse RSA sig: {e}"))
    })?;

    verifying_key.verify(message, &sig).map_err(|e| {
        AttestationError::SignatureVerificationFailed(format!("TPM RSA PKCS1v15 SHA-256: {e}"))
    })
}

/// Verify TPM PCR digest integrity.
///
/// Parses the PCR selection and digest from the TPMS_ATTEST message,
/// then verifies that the digest matches the hash of the selected
/// PCR values.
pub fn verify_tpm_pcrs(message: &[u8], pcrs: &[Vec<u8>]) -> Result<()> {
    verify_and_extract_pcrs(message, pcrs).map(|_| ())
}

/// Validate `pcrs` and verify the quote's `pcrDigest` in one pass, returning
/// the raw nonce and only the authenticated `pcrSelect` PCRs.
fn verify_and_extract_pcrs(message: &[u8], pcrs: &[Vec<u8>]) -> Result<VerifiedQuoteData> {
    if pcrs.is_empty() {
        return Err(AttestationError::QuoteParseFailed(
            "no PCR values in TPM quote".to_string(),
        ));
    }

    for (i, pcr) in pcrs.iter().enumerate() {
        if pcr.len() != 32 {
            return Err(AttestationError::QuoteParseFailed(format!(
                "PCR[{}] has unexpected size: {} (expected 32)",
                i,
                pcr.len()
            )));
        }
    }

    let wire::QuoteInfo {
        nonce,
        selected_pcrs,
        digest: expected_digest,
    } = wire::parse_quote_info(message)?;

    let mut pcr_concat = Vec::with_capacity(selected_pcrs.len() * 32);
    let mut verified_pcrs = BTreeMap::new();
    for &idx in &selected_pcrs {
        let pcr = pcrs.get(idx).ok_or_else(|| {
            AttestationError::QuoteParseFailed(format!(
                "PCR selection references PCR[{}] but only {} PCRs available",
                idx,
                pcrs.len()
            ))
        })?;
        let pcr: [u8; 32] = pcr.as_slice().try_into().expect("validated 32-byte PCR");
        pcr_concat.extend_from_slice(&pcr);
        verified_pcrs.insert(idx, pcr);
    }

    let computed_digest = sha256(&pcr_concat);
    if !constant_time_eq(&computed_digest, expected_digest) {
        return Err(AttestationError::QuoteParseFailed(
            "PCR digest in TPM quote does not match hash of PCR values".to_string(),
        ));
    }

    Ok(VerifiedQuoteData {
        nonce: nonce.to_vec(),
        pcrs: verified_pcrs,
    })
}

/// Parse TPM quote from evidence, returning decoded (sig, msg, pcrs).
pub fn decode_tpm_quote(quote: &TpmQuote) -> Result<DecodedTpmQuote> {
    let sig = hex::decode(&quote.signature)
        .map_err(|e| AttestationError::EvidenceDeserialize(format!("TPM sig hex: {e}")))?;
    let msg = hex::decode(&quote.message)
        .map_err(|e| AttestationError::EvidenceDeserialize(format!("TPM msg hex: {e}")))?;
    let pcrs: Vec<Vec<u8>> = quote
        .pcrs
        .iter()
        .map(|p| {
            hex::decode(p)
                .map_err(|e| AttestationError::EvidenceDeserialize(format!("PCR hex: {e}")))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((sig, msg, pcrs))
}

/// The init-data hash checked against `PCR[8]` must be exactly 32 bytes.
pub(crate) fn check_init_data_len(expected: Option<&[u8]>) -> Result<()> {
    match expected {
        Some(e) if e.len() != 32 => Err(AttestationError::InvalidParams(format!(
            "init data hash must be exactly 32 bytes on vTPM platforms, got {}",
            e.len()
        ))),
        _ => Ok(()),
    }
}

/// PCR pins name TPM PCRs 0..=23.
pub(crate) fn check_pcr_pin_indexes(expected: &BTreeMap<u8, [u8; 32]>) -> Result<()> {
    match expected.keys().find(|&&i| i > 23) {
        Some(i) => Err(AttestationError::InvalidParams(format!(
            "PCR index {i} is out of range (0-23)"
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine};
    use wire::{
        build_tpm2b_public_rsa, build_tpms_attest, decode_pcr_bitmap, RSA_DEFAULT_EXPONENT,
    };

    // --- PCR verification tests ---

    #[test]
    fn test_tpm_pcrs_valid_digest() {
        // Build 24 PCR values (all zeros)
        let pcrs: Vec<Vec<u8>> = (0..24).map(|_| vec![0u8; 32]).collect();

        // Select PCRs 0-7 (first byte = 0xFF)
        let mut pcr_concat = Vec::new();
        for pcr in pcrs.iter().take(8) {
            pcr_concat.extend_from_slice(pcr);
        }
        let expected_digest = crate::utils::sha256(&pcr_concat);

        // Build TPMS_ATTEST with sizeofSelect=3, bitmap [0xFF, 0x00, 0x00] (PCRs 0-7)
        let nonce = [0u8; 32];
        let msg = build_tpms_attest(&nonce, &[3, 0xFF, 0x00, 0x00], &expected_digest);

        let result = verify_tpm_pcrs(&msg, &pcrs);
        assert!(
            result.is_ok(),
            "valid PCR digest should pass: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_tpm_pcrs_wrong_digest() {
        let pcrs: Vec<Vec<u8>> = (0..24).map(|_| vec![0u8; 32]).collect();
        let wrong_digest = [0xAA; 32];
        let nonce = [0u8; 32];
        let msg = build_tpms_attest(&nonce, &[3, 0xFF, 0x00, 0x00], &wrong_digest);

        let result = verify_tpm_pcrs(&msg, &pcrs);
        assert!(result.is_err(), "wrong PCR digest should fail");
    }

    #[test]
    fn test_tpm_pcrs_empty() {
        let result = verify_tpm_pcrs(&[], &[]);
        assert!(result.is_err(), "empty PCR list should fail");
    }

    #[test]
    fn test_tpm_pcrs_wrong_size() {
        let pcrs = vec![vec![0u8; 16]]; // Wrong size (should be 32)
        let result = verify_tpm_pcrs(&[0u8; 100], &pcrs);
        assert!(result.is_err(), "PCR with wrong size should fail");
    }

    #[test]
    fn test_tpm_pcrs_single_pcr_selected() {
        // Select only PCR[0]
        let pcrs: Vec<Vec<u8>> = (0..24).map(|i| vec![i as u8; 32]).collect();
        let pcr0_digest = crate::utils::sha256(&pcrs[0]);

        let nonce = [0u8; 32];
        let msg = build_tpms_attest(&nonce, &[3, 0x01, 0x00, 0x00], &pcr0_digest);

        assert!(verify_tpm_pcrs(&msg, &pcrs).is_ok());
    }

    #[test]
    fn test_tpm_pcrs_non_contiguous_selection() {
        // Select PCR 0, 2, 4 (bitmap: 0b00010101 = 0x15)
        let pcrs: Vec<Vec<u8>> = (0..24).map(|i| vec![i as u8; 32]).collect();
        let mut concat = Vec::new();
        concat.extend_from_slice(&pcrs[0]);
        concat.extend_from_slice(&pcrs[2]);
        concat.extend_from_slice(&pcrs[4]);
        let digest = crate::utils::sha256(&concat);

        let nonce = [0u8; 32];
        let msg = build_tpms_attest(&nonce, &[3, 0x15, 0x00, 0x00], &digest);

        assert!(verify_tpm_pcrs(&msg, &pcrs).is_ok());
    }

    // --- decode_tpm_quote tests ---

    #[test]
    fn test_decode_tpm_quote_valid() {
        let quote = TpmQuote {
            signature: "deadbeef".to_string(),
            message: "cafebabe".to_string(),
            pcrs: vec!["00".repeat(32), "ff".repeat(32)],
        };

        let (sig, msg, pcrs) = decode_tpm_quote(&quote).unwrap();
        assert_eq!(sig, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(msg, vec![0xCA, 0xFE, 0xBA, 0xBE]);
        assert_eq!(pcrs.len(), 2);
        assert_eq!(pcrs[0], vec![0x00; 32]);
        assert_eq!(pcrs[1], vec![0xFF; 32]);
    }

    #[test]
    fn test_verify_tpm_signature_tries_jwk_then_tpm2b() {
        let modulus = vec![0xAB; 256];
        let var_data = build_tpm2b_public_rsa(&modulus);
        let dummy_sig = vec![0u8; 256];
        let dummy_msg = vec![0xFF, 0x54, 0x43, 0x47, 0x80, 0x18, 0x00, 0x00, 0x00, 0x00];

        assert!(extract_ak_pub_from_jwk_json(&var_data).is_err());
        let (n, _) = extract_ak_pub_from_var_data(&var_data).expect("TPM2B_PUBLIC key");
        assert_eq!(n, modulus);

        let result = verify_tpm_signature(&dummy_sig, &dummy_msg, &var_data);
        assert!(
            matches!(
                result,
                Err(AttestationError::SignatureVerificationFailed(_))
            ),
            "{result:?}"
        );
    }

    fn bound_from(nonce: &[u8], pcrs: BTreeMap<usize, [u8; 32]>) -> BoundTpmQuote {
        BoundTpmQuote(VerifiedQuoteData {
            nonce: nonce.to_vec(),
            pcrs,
        })
    }

    // --- Nonce & claims tests ---

    #[test]
    fn test_bound_check_report_data_exact_length_and_bounds() {
        let unpadded = bound_from(b"hello", BTreeMap::new());
        assert_eq!(unpadded.check_report_data(None).unwrap(), None);
        assert_eq!(
            unpadded.check_report_data(Some(b"hello")).unwrap(),
            Some(true)
        );
        assert_eq!(
            unpadded.check_report_data(Some(b"world")).unwrap(),
            Some(false)
        );
        assert!(matches!(
            unpadded.check_report_data(Some(&[0u8; 65])),
            Err(AttestationError::ReportDataTooLarge { max: 64 })
        ));

        let mut padded = vec![0u8; 64];
        padded[..5].copy_from_slice(b"hello");
        assert_eq!(
            unpadded.check_report_data(Some(&padded)).unwrap(),
            Some(false)
        );
        assert_eq!(
            bound_from(&padded, BTreeMap::new())
                .check_report_data(Some(b"hello"))
                .unwrap(),
            Some(false)
        );
    }

    #[test]
    fn test_bound_apply_claims_preserves_report_data_and_publishes_full_selection() {
        let base_claims = Claims {
            launch_digest: "abcd".to_string(),
            report_data: vec![0xFF; 64],
            signed_data: vec![0xFF; 64],
            init_data: vec![0x00; 32],
            tcb: crate::types::TcbInfo::Tdx { tcb_svn: vec![] },
            platform_data: serde_json::json!({}),
        };
        let pcrs: BTreeMap<usize, [u8; 32]> = (0..24).map(|i| (i, [i as u8; 32])).collect();
        let mut padded_nonce = vec![0u8; 64];
        padded_nonce[..5].copy_from_slice(b"hello");

        let claims = bound_from(&padded_nonce, pcrs).apply_claims(base_claims);
        assert_eq!(claims.report_data, vec![0xFF; 64]);
        assert_eq!(claims.signed_data, b"hello");
        assert_eq!(
            claims.platform_data["tpm"]["nonce"],
            hex::encode(&padded_nonce)
        );
        let pcr_count = claims.platform_data["tpm"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with("pcr"))
            .count();
        assert_eq!(pcr_count, 24);
        assert_eq!(claims.platform_data["tpm"]["pcr00"], hex::encode([0u8; 32]));
    }

    // --- init_data tests ---

    #[test]
    fn test_bound_check_init_data_extend_formula_and_errors() {
        let init_hash = [0xAA; 32];
        let extended: [u8; 32] = sha256_two(&[0u8; 32], &init_hash).try_into().unwrap();
        let bound = bound_from(b"", BTreeMap::from([(INIT_DATA_PCR, extended)]));
        assert_eq!(bound.check_init_data(None).unwrap(), None);
        assert_eq!(bound.check_init_data(Some(&init_hash)).unwrap(), Some(true));
        assert_eq!(
            bound.check_init_data(Some(&[0xDD; 32])).unwrap(),
            Some(false)
        );
        assert!(matches!(
            bound.check_init_data(Some(&[0u8; 16])),
            Err(AttestationError::InvalidParams(_))
        ));
        // Raw (unextended) hash in PCR[8] must not match.
        let raw_pcr8 = bound_from(b"", BTreeMap::from([(INIT_DATA_PCR, init_hash)]));
        assert_eq!(
            raw_pcr8.check_init_data(Some(&init_hash)).unwrap(),
            Some(false)
        );
    }

    // --- check_pcrs tests (real Azure TDX vTPM quote from a confos v0.1.2 boot) ---

    const CONFOS_PCR4: &str = "01a877a78619b163df80fb2cc469de09a74682efcc19b282e211285719cfa51a";
    const CONFOS_PCR9: &str = "aabf3cb9ccf46c2742a0358c5d8d6466c8b7798584dc985ba7dd1b417cd0c0a9";
    const CONFOS_PCR11: &str = "bb522ef6ca6baa0497820cc06c22c3c2ba9ec0c9055c00b758a05172b5ff3921";

    fn confos_quote(extra_pcr: Option<[u8; 32]>) -> BoundTpmQuote {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test_data/az_tdx/confos-boot-evidence.json"
        ))
        .unwrap();
        let mut quote: TpmQuote = serde_json::from_value(fixture["tpm_quote"].clone()).unwrap();
        if let Some(pcr) = extra_pcr {
            quote.pcrs.push(hex::encode(pcr));
        }
        let hcl_bytes =
            crate::utils::decode_base64url(fixture["hcl_report"].as_str().unwrap()).unwrap();
        let var_data = HclVarData::parse_tdx(&hcl_bytes).unwrap();
        let tee_hash = sha256(var_data.as_bytes());
        var_data
            .verify_tpm_quote(&quote)
            .unwrap()
            .bind_to_tee(&tee_hash)
            .unwrap()
    }

    fn pins(entries: &[(u8, &str)]) -> BTreeMap<u8, [u8; 32]> {
        entries
            .iter()
            .map(|&(i, h)| (i, hex::decode(h).unwrap().try_into().unwrap()))
            .collect()
    }

    #[test]
    fn test_check_pcrs_against_real_quote() {
        let bound = confos_quote(None);
        assert_eq!(bound.check_pcrs(&BTreeMap::new()).unwrap(), None);

        let mut expected = pins(&[(4, CONFOS_PCR4), (9, CONFOS_PCR9), (11, CONFOS_PCR11)]);
        assert_eq!(bound.check_pcrs(&expected).unwrap(), Some(true));

        expected.get_mut(&9).unwrap()[0] ^= 0x01;
        assert_eq!(bound.check_pcrs(&expected).unwrap(), Some(false));
    }

    #[test]
    fn test_check_pcrs_rejects_out_of_range_pin_real_quote() {
        let forged = [0x42u8; 32];
        let bound = confos_quote(Some(forged));
        let mut expected = pins(&[(4, CONFOS_PCR4)]);
        expected.insert(24, forged);
        assert!(matches!(
            bound.check_pcrs(&expected),
            Err(AttestationError::InvalidParams(_))
        ));
    }

    fn test_ak_signing_key() -> (rsa::pkcs1v15::SigningKey<sha2::Sha256>, Vec<u8>) {
        let modulus = hex::decode(
            "dc8ea72729c86171aa855be7005e4ea3970804d05e79f29a10301b3208d5e7dc\
             54f4862caee037783640ffff543881bb9d9d02a243d6c627e232fee76503db3b\
             7b872bbc1e198c22bba0e0fd80206f27f645adb7ede230925450190b8de54306\
             0aeec8fdff9f2fe67b5fe0ee14e57e7136141497c1c38fe3d1f4e7ee0a474f67\
             7d4ef3759253f38439a790c9348ba93e508794d927eae74f503c34ac44335e7a\
             4c2f9bbf6042b05ea01aebb4e4e32ecb8649c3ba8253e5d5c45effd772446248\
             891da6a96db3195c837f346b757d4e6149c4a69ce500f73f71c8c14f9b6ec854\
             bc74e724a39db173dd233d8c1caca65c7fb69494759b7a500868c46c45f03395",
        )
        .unwrap();
        let d = hex::decode(
            "110762987f7d5d28ad85c666bb7c8c8dcce76d97b8f3a96b83bc731d15d98e21\
             50dde04e2ae25ce6072a55999d230fc1309622d1ec72f4b1b7a1405515538ae5\
             b8cfe2ec8f56619f7ce51af9f79e8976886930d476a574229827e70721598627\
             3d48da73e1fca472232c6fed71e7962f9f814565c22c1b3bf7c5f4f24810e16c\
             736ae891577e92f30e31dfee27f456d7358a4c063933d5e0095ebff03ff8f6ea\
             a951420ce34ac37378f60516b5c4e5ff6ad08d3e556433300fd2f177cad1a9a9\
             722ece4fa174c9fbb9b280fadf3de49e7e60870d29d55f4f8c02f7ea666822a7\
             b01269ef198d803ec478e454ff34b6d1c76ab1f82b033c0ef2ce56c0de7e7d81",
        )
        .unwrap();
        let p = hex::decode(
            "ee91a6e72f8c2969ad2bd57d6bd8e8f7402d50a4ed1b32f5c64ebf656d8c0b1a\
             cb37da4fe763a94bdb09f25b563c63aac9e9afa1c05192506f240ce5ce120473\
             5056b72126aeedbe23bd3cf594c58cae7b0bd9c3d0e7aec3e8bce647f92b7a48\
             b3a296f395939f7999780cf0ad5a9ddd95fc1d555edf05d22ac401a50c931109",
        )
        .unwrap();
        let q = hex::decode(
            "ecac1924233d7231280f5af732d12af34346270943d05bb7ae02d7e1dc0e6394\
             eb03ba3e6e29c42d7644ad6c6f8191a36d3fe6032c540e181a30286f18e43a0e\
             e7d0d3af24ff23b33c070ad18a78044256f7aa5bf7d7408b26f8a24beafd0739\
             d5b7b37abe7a17d531acc4a5c777c631b2412cd4cb48236ebed167f41662cd2d",
        )
        .unwrap();
        let key = rsa::RsaPrivateKey::from_components(
            rsa::BigUint::from_bytes_be(&modulus),
            rsa::BigUint::from_bytes_be(&RSA_DEFAULT_EXPONENT),
            rsa::BigUint::from_bytes_be(&d),
            vec![
                rsa::BigUint::from_bytes_be(&p),
                rsa::BigUint::from_bytes_be(&q),
            ],
        )
        .unwrap();
        (rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key), modulus)
    }

    const ALL_24_PCRS_SELECTION: &[u8] = &[3, 0xFF, 0xFF, 0xFF];

    #[test]
    fn test_bad_magic_rejected_by_verify_tpm_pcrs() {
        let pcrs = vec![vec![0x11u8; 32]; 24];
        let digest = sha256(&pcrs.concat());
        let valid = build_tpms_attest(&digest, ALL_24_PCRS_SELECTION, &digest);

        for bad_magic in [0x0000_0000u32, 0xFF54_4346u32] {
            let mut forged = valid.clone();
            forged[0..4].copy_from_slice(&bad_magic.to_be_bytes());
            assert!(matches!(
                verify_tpm_pcrs(&forged, &pcrs),
                Err(AttestationError::QuoteParseFailed(_))
            ));
        }
    }

    #[test]
    fn test_forged_magic_rsa_signed_quote_rejected() {
        use rsa::signature::{SignatureEncoding, Signer};

        let (signing_key, modulus) = test_ak_signing_key();
        let jwk_var_data = test_ak_jwk(&modulus);
        let tpm2b_var_data = build_tpm2b_public_rsa(&modulus);

        let pcrs = vec![vec![0x44u8; 32]; 24];
        let digest = sha256(&pcrs.concat());
        let valid_msg = build_tpms_attest(&digest, ALL_24_PCRS_SELECTION, &digest);
        let valid_sig = signing_key.sign(&valid_msg).to_vec();
        verify_tpm_pcrs(&valid_msg, &pcrs).unwrap();

        let mut forged_msg = valid_msg.clone();
        forged_msg[0..4].copy_from_slice(&0u32.to_be_bytes());
        let forged_sig = signing_key.sign(&forged_msg).to_vec();

        for var_data in [&jwk_var_data, &tpm2b_var_data] {
            verify_tpm_signature(&valid_sig, &valid_msg, var_data).unwrap();
            assert!(matches!(
                verify_tpm_signature(&forged_sig, &forged_msg, var_data),
                Err(AttestationError::QuoteParseFailed(_))
            ));
        }
    }

    fn test_ak_jwk(modulus: &[u8]) -> Vec<u8> {
        serde_json::json!({
            "keys": [{
                "kid": "HCLAkPub",
                "kty": "RSA",
                "n": BASE64URL.encode(modulus),
                "e": BASE64URL.encode(RSA_DEFAULT_EXPONENT),
            }]
        })
        .to_string()
        .into_bytes()
    }

    fn bound_tdx_fixture(nonce: &[u8], pcr_selection: &[u8], pcrs: &[Vec<u8>]) -> BoundTpmQuote {
        use rsa::signature::{SignatureEncoding, Signer};

        let (signing_key, modulus) = test_ak_signing_key();
        let var_data = test_ak_jwk(&modulus);
        let concat: Vec<u8> = decode_pcr_bitmap(&pcr_selection[1..])
            .into_iter()
            .flat_map(|idx| pcrs[idx].iter().copied())
            .collect();
        let msg = build_tpms_attest(nonce, pcr_selection, &sha256(&concat));
        let quote = TpmQuote {
            signature: hex::encode(signing_key.sign(&msg).to_vec()),
            message: hex::encode(&msg),
            pcrs: pcrs.iter().map(hex::encode).collect(),
        };
        let hcl = hcl::build_hcl_report(
            &[0u8; hcl::HCL_TEE_REPORT_SIZE],
            HCL_REPORT_TYPE_TDX,
            &var_data,
        );
        HclVarData::parse_tdx(&hcl)
            .unwrap()
            .verify_tpm_quote(&quote)
            .unwrap()
            .bind_to_tee(&sha256(&var_data))
            .unwrap()
    }

    #[test]
    fn test_bound_tpm_quote_roundtrip_and_signed_selection_only() {
        let init = [0xABu8; 32];
        let (pcr0, pcr8, pcr11) = ([0x10u8; 32], sha256_two(&[0u8; 32], &init), [0xBB; 32]);
        let mut pcrs = vec![vec![0x00u8; 32]; 24];
        pcrs[0] = pcr0.to_vec();
        pcrs[8] = pcr8.to_vec();
        pcrs[11] = pcr11.to_vec();
        let pin = |i, v| BTreeMap::from([(i, v)]);
        let base = || Claims {
            launch_digest: String::new(),
            report_data: vec![],
            signed_data: vec![],
            init_data: vec![],
            tcb: crate::types::TcbInfo::Tdx { tcb_svn: vec![] },
            platform_data: serde_json::json!({}),
        };

        // Select only PCR[0] — unselected PCR[8] and PCR[11] must not match or publish.
        let nonce = b"nonce\0\0\0";
        let b = bound_tdx_fixture(nonce, &[3, 0x01, 0x00, 0x00], &pcrs);
        assert_eq!(b.check_report_data(Some(nonce)).unwrap(), Some(true));
        assert_eq!(b.check_report_data(Some(b"nonce")).unwrap(), Some(false));
        assert_eq!(b.check_init_data(Some(&init)).unwrap(), Some(false));
        assert_eq!(b.check_pcrs(&pin(0, pcr0)).unwrap(), Some(true));
        assert_eq!(b.check_pcrs(&pin(11, pcr11)).unwrap(), Some(false));
        let c = b.apply_claims(base());
        assert_eq!(c.signed_data, b"nonce");
        assert_eq!(c.platform_data["tpm"]["nonce"], hex::encode(nonce));
        assert_eq!(c.platform_data["tpm"]["pcr00"], hex::encode(pcr0));
        assert!(c.platform_data["tpm"].get("pcr08").is_none());
        assert!(c.platform_data["tpm"].get("pcr11").is_none());

        // Select PCR[0] and PCR[8] — both verify and publish.
        let b = bound_tdx_fixture(nonce, &[3, 0x01, 0x01, 0x00], &pcrs);
        assert_eq!(b.check_init_data(Some(&init)).unwrap(), Some(true));
        assert_eq!(
            b.apply_claims(base()).platform_data["tpm"]["pcr08"],
            hex::encode(pcr8)
        );

        // Empty selection is valid and matches no PCR pins or init_data.
        let b = bound_tdx_fixture(nonce, &[3, 0x00, 0x00, 0x00], &pcrs);
        assert_eq!(b.check_init_data(Some(&init)).unwrap(), Some(false));
        assert_eq!(b.check_pcrs(&pin(0, pcr0)).unwrap(), Some(false));
        let c = b.apply_claims(base());
        assert!(c.platform_data["tpm"].get("pcr00").is_none());
        assert_eq!(c.platform_data["tpm"]["nonce"], hex::encode(nonce));
    }

    #[test]
    fn test_signed_and_bound_tpm_quote_reject_invalid_inputs() {
        use rsa::signature::{SignatureEncoding, Signer};

        let (key, modulus) = test_ak_signing_key();
        let hcl = hcl::build_hcl_report(
            &[0; hcl::HCL_TEE_REPORT_SIZE],
            HCL_REPORT_TYPE_TDX,
            &test_ak_jwk(&modulus),
        );
        let pcrs = vec![vec![0x22u8; 32]; 24];
        let valid_msg = build_tpms_attest(b"n", &[3, 0x01, 0x00, 0x00], &sha256(&pcrs[0]));
        let verify = |msg: &[u8], p: &[Vec<u8>]| {
            let quote = TpmQuote {
                signature: hex::encode(key.sign(msg).to_vec()),
                message: hex::encode(msg),
                pcrs: p.iter().map(hex::encode).collect(),
            };
            HclVarData::parse_tdx(&hcl)
                .unwrap()
                .verify_tpm_quote(&quote)
        };

        let (mut bad_magic, mut trailing, mut bad_type) =
            (valid_msg.clone(), valid_msg.clone(), valid_msg.clone());
        bad_magic[0..4].copy_from_slice(&0u32.to_be_bytes());
        trailing.push(0x00);
        bad_type[4..6].copy_from_slice(&0x8017u16.to_be_bytes());
        let bad_digest = build_tpms_attest(b"n", &[3, 0x01, 0x00, 0x00], &[0xFF; 32]);
        let mut bad_len = pcrs.clone();
        bad_len[23] = vec![0x22; 31];
        let oob = build_tpms_attest(b"n", &[3, 0x00, 0x01, 0x00], &[0x00; 32]);

        for (m, p) in [
            (bad_magic.as_slice(), pcrs.as_slice()),
            (&trailing, &pcrs),
            (&bad_type, &pcrs),
            (&bad_digest, &pcrs),
            (&valid_msg, &[]),
            (&valid_msg, &bad_len),
            (&oob, &pcrs[..2]),
        ] {
            assert!(matches!(
                verify(m, p),
                Err(AttestationError::QuoteParseFailed(_))
            ));
        }

        let bind = |rd: &[u8]| verify(&valid_msg, &pcrs).unwrap().bind_to_tee(rd);
        assert!(matches!(
            bind(&[0xFF; 64]),
            Err(AttestationError::SignatureVerificationFailed(_))
        ));
        assert!(matches!(
            bind(&[0x00; 31]),
            Err(AttestationError::QuoteParseFailed(_))
        ));
    }
}

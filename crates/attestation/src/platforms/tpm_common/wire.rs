//! TPM 2.0 wire-format parsers (`TPMS_ATTEST`, `TPMS_QUOTE_INFO`, `TPM2B_PUBLIC`)
//! and HCL JWK AK extraction.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine};

use crate::error::{AttestationError, Result};

/// TPM_ALG_RSA
const TPM_ALG_RSA: u16 = 0x0001;

/// TPM_ALG_NULL (used for symmetric and scheme fields)
const TPM_ALG_NULL: u16 = 0x0010;

/// TPMS_ATTEST magic value: 0xFF544347 ("TCG\xFF")
const TPM_ATTEST_MAGIC: u32 = 0xFF544347;

const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000B;

const TPM_CLOCK_INFO_SIZE: usize = 17;
const TPM_FIRMWARE_VERSION_SIZE: usize = 8;

/// Default RSA public exponent (65537 = 0x010001).
/// A zero exponent in TPM2B_PUBLIC means this default value.
pub(super) const RSA_DEFAULT_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

struct ByteReader<'a> {
    remaining: &'a [u8],
}

impl<'a> ByteReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn take(&mut self, len: usize, field: &str) -> Result<&'a [u8]> {
        let (head, tail) = self
            .remaining
            .split_at_checked(len)
            .ok_or_else(|| AttestationError::QuoteParseFailed(format!("truncated at {field}")))?;
        self.remaining = tail;
        Ok(head)
    }

    fn take_array<const N: usize>(&mut self, field: &str) -> Result<[u8; N]> {
        self.take(N, field)?
            .try_into()
            .map_err(|_| AttestationError::QuoteParseFailed(format!("truncated at {field}")))
    }

    fn u8(&mut self, field: &str) -> Result<u8> {
        Ok(self.take_array::<1>(field)?[0])
    }

    fn be_u16(&mut self, field: &str) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take_array(field)?))
    }

    fn be_u32(&mut self, field: &str) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take_array(field)?))
    }

    fn tpm2b(&mut self, field: &str) -> Result<&'a [u8]> {
        let size = self.be_u16(field)? as usize;
        self.take(size, field)
    }

    fn finish(self, context: &str) -> Result<()> {
        if !self.remaining.is_empty() {
            return Err(AttestationError::QuoteParseFailed(format!(
                "unexpected trailing bytes after {context}"
            )));
        }
        Ok(())
    }
}

struct AttestHeader<'a> {
    attest_type: u16,
    extra_data: &'a [u8],
}

fn read_tpm_attest_magic(reader: &mut ByteReader<'_>) -> Result<()> {
    let magic = reader.be_u32("TPM magic")?;
    if magic != TPM_ATTEST_MAGIC {
        return Err(AttestationError::QuoteParseFailed(format!(
            "invalid TPM Attest magic: 0x{magic:08X}"
        )));
    }
    Ok(())
}

pub(super) fn check_tpm_attest_magic(message: &[u8]) -> Result<()> {
    read_tpm_attest_magic(&mut ByteReader::new(message))
}

fn parse_attest_header(message: &[u8]) -> Result<(AttestHeader<'_>, ByteReader<'_>)> {
    let mut reader = ByteReader::new(message);
    read_tpm_attest_magic(&mut reader)?;
    let attest_type = reader.be_u16("attest type")?;
    let _qualified_signer = reader.tpm2b("qualifiedSigner")?;
    let extra_data = reader.tpm2b("extraData")?;
    Ok((
        AttestHeader {
            attest_type,
            extra_data,
        },
        reader,
    ))
}

pub(super) fn decode_pcr_bitmap(bitmap: &[u8]) -> Vec<usize> {
    let mut selected = Vec::new();
    for (byte_idx, &byte) in bitmap.iter().enumerate() {
        for bit_idx in 0..8u8 {
            if byte & (1 << bit_idx) != 0 {
                selected.push(byte_idx * 8 + bit_idx as usize);
            }
        }
    }
    selected
}

/// The parts of a SHA-256 `TPM2_Quote` message the verifier reads.
pub(super) struct QuoteInfo<'a> {
    pub(super) nonce: &'a [u8],
    pub(super) selected_pcrs: Vec<usize>,
    pub(super) digest: &'a [u8],
}

/// Parse TPMS_QUOTE_INFO from a TPMS_ATTEST message to extract the nonce,
/// PCR selection bitmap, and expected PCR digest.
pub(super) fn parse_quote_info(message: &[u8]) -> Result<QuoteInfo<'_>> {
    let (header, mut reader) = parse_attest_header(message)?;
    if header.attest_type != TPM_ST_ATTEST_QUOTE {
        return Err(AttestationError::QuoteParseFailed(format!(
            "TPM Attest type 0x{:04X} is not TPM2_Quote",
            header.attest_type
        )));
    }

    reader.take(
        TPM_CLOCK_INFO_SIZE + TPM_FIRMWARE_VERSION_SIZE,
        "attest header",
    )?;

    let pcr_selection_count = reader.be_u32("PCR selection count")?;
    if pcr_selection_count != 1 {
        return Err(AttestationError::QuoteParseFailed(format!(
            "expected 1 PCR selection in TPM quote, got {pcr_selection_count}"
        )));
    }

    let hash_alg = reader.be_u16("PCR hash alg")?;
    if hash_alg != TPM_ALG_SHA256 {
        return Err(AttestationError::QuoteParseFailed(format!(
            "TPM quote PCR bank 0x{hash_alg:04X} is not SHA-256"
        )));
    }

    let select_size = reader.u8("PCR selection size")? as usize;
    let bitmap = reader.take(select_size, "PCR selection bitmap")?;
    let selected_pcrs = decode_pcr_bitmap(bitmap);
    let digest = reader.tpm2b("PCR digest")?;
    reader.finish("TPM PCR digest")?;

    Ok(QuoteInfo {
        nonce: header.extra_data,
        selected_pcrs,
        digest,
    })
}

/// Extract the AK public key (RSA modulus and exponent) from HCL var_data JSON.
///
/// The var_data contains JSON with a "keys" array. The AK public key
/// has `kid="HCLAkPub"` and `kty="RSA"`, with base64url-encoded `n`
/// (modulus) and `e` (exponent) fields.
pub fn extract_ak_pub_from_jwk_json(json_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let json: serde_json::Value = serde_json::from_slice(json_bytes)
        .map_err(|e| AttestationError::QuoteParseFailed(format!("HCL var_data JSON: {e}")))?;

    let keys = json["keys"].as_array().ok_or_else(|| {
        AttestationError::QuoteParseFailed("HCL var_data JSON missing 'keys' array".to_string())
    })?;

    for key in keys {
        let kid = key["kid"].as_str().unwrap_or("");
        let kty = key["kty"].as_str().unwrap_or("");

        if kid == "HCLAkPub" && kty == "RSA" {
            let n_b64 = key["n"].as_str().ok_or_else(|| {
                AttestationError::QuoteParseFailed("HCLAkPub missing 'n' field".to_string())
            })?;
            let e_b64 = key["e"].as_str().ok_or_else(|| {
                AttestationError::QuoteParseFailed("HCLAkPub missing 'e' field".to_string())
            })?;

            let modulus = BASE64URL.decode(n_b64).map_err(|e| {
                AttestationError::QuoteParseFailed(format!("HCLAkPub 'n' base64: {e}"))
            })?;
            let exponent = BASE64URL.decode(e_b64).map_err(|e| {
                AttestationError::QuoteParseFailed(format!("HCLAkPub 'e' base64: {e}"))
            })?;

            return Ok((modulus, exponent));
        }
    }

    Err(AttestationError::QuoteParseFailed(
        "HCL var_data JSON does not contain HCLAkPub RSA key".to_string(),
    ))
}

/// Extract the AK public key (RSA modulus and exponent) from a `TPM2B_PUBLIC` blob.
pub fn extract_ak_pub_from_var_data(var_data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut outer = ByteReader::new(var_data);
    let body = outer.tpm2b("TPM2B_PUBLIC")?;
    let mut reader = ByteReader::new(body);

    let alg_type = reader.be_u16("TPM2B_PUBLIC type")?;
    if alg_type != TPM_ALG_RSA {
        return Err(AttestationError::SignatureVerificationFailed(format!(
            "AK key type 0x{alg_type:04x} is not RSA (expected 0x{TPM_ALG_RSA:04x})"
        )));
    }
    let _name_alg = reader.be_u16("nameAlg")?;
    reader.take(4, "objectAttributes")?;
    let _auth_policy = reader.tpm2b("authPolicy")?;

    let sym_alg = reader.be_u16("symmetric alg")?;
    if sym_alg != TPM_ALG_NULL {
        reader.take(4, "symmetric params")?;
    }
    let scheme_alg = reader.be_u16("scheme alg")?;
    if scheme_alg != TPM_ALG_NULL {
        reader.take(2, "scheme hash alg")?;
    }
    let _key_bits = reader.be_u16("keyBits")?;
    let exp_val = reader.be_u32("exponent")?;
    let exponent = if exp_val == 0 {
        RSA_DEFAULT_EXPONENT.to_vec()
    } else {
        exp_val.to_be_bytes().to_vec()
    };
    let modulus = reader.tpm2b("modulus")?.to_vec();
    reader.finish("TPM2B_PUBLIC")?;

    Ok((modulus, exponent))
}

#[cfg(test)]
pub(super) fn build_tpms_attest(nonce: &[u8], pcr_selection: &[u8], pcr_digest: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0xFF, 0x54, 0x43, 0x47]); // magic: 0xFF544347
    msg.extend_from_slice(&[0x80, 0x18]); // TPM_ST_ATTEST_QUOTE
    msg.extend_from_slice(&[0x00, 0x00]); // qualifiedSigner: size=0
    msg.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&[0u8; TPM_CLOCK_INFO_SIZE + TPM_FIRMWARE_VERSION_SIZE]);
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // TPML_PCR_SELECTION count=1
    msg.extend_from_slice(&[0x00, 0x0B]); // SHA-256
    msg.extend_from_slice(pcr_selection);
    msg.extend_from_slice(&(pcr_digest.len() as u16).to_be_bytes());
    msg.extend_from_slice(pcr_digest);
    msg
}

#[cfg(test)]
pub(super) fn build_tpm2b_public_rsa(modulus: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(&[0x00, 0x01]); // TPM_ALG_RSA
    content.extend_from_slice(&[0x00, 0x0B]); // TPM_ALG_SHA256
    content.extend_from_slice(&[0x00; 4]); // objectAttributes
    content.extend_from_slice(&[0x00, 0x00]); // authPolicy size=0
    content.extend_from_slice(&[0x00, 0x10]); // symmetric=NULL
    content.extend_from_slice(&[0x00, 0x10]); // scheme=NULL
    content.extend_from_slice(&[0x08, 0x00]); // keyBits=2048
    content.extend_from_slice(&[0x00; 4]); // exponent=0 (default 65537)
    content.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
    content.extend_from_slice(modulus);

    let mut data = Vec::new();
    data.extend_from_slice(&(content.len() as u16).to_be_bytes());
    data.extend_from_slice(&content);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_tpm2b(content: &[u8]) -> Vec<u8> {
        let mut out = (content.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn test_attest_header_rejects_bad_magic_and_truncation() {
        assert!(parse_attest_header(&[0u8; 10]).is_err());
        assert!(parse_attest_header(&[0xFF, 0x54, 0x43, 0x47, 0x00]).is_err());
    }

    #[test]
    fn test_extract_ak_pub_rsa_2048() {
        let modulus = vec![0xAB; 256];
        let (m, e) = extract_ak_pub_from_var_data(&build_tpm2b_public_rsa(&modulus)).unwrap();
        assert_eq!(m, modulus);
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
    }

    #[test]
    fn test_extract_ak_pub_custom_exponent_and_auth_policy() {
        let modulus = vec![0xCD; 256];
        let mut content = vec![0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0x00, 0x20];
        content.extend_from_slice(&[0xAA; 32]); // authPolicy
        content.extend_from_slice(&[0x00, 0x10, 0x00, 0x10, 0x08, 0x00]); // null sym/scheme, 2048
        content.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // explicit exponent=65537
        content.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        content.extend_from_slice(&modulus);
        let (m, e) = extract_ak_pub_from_var_data(&wrap_tpm2b(&content)).unwrap();
        assert_eq!(m, modulus);
        assert_eq!(e, vec![0x00, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn test_extract_ak_pub_non_null_symmetric_and_trailing_bytes() {
        let modulus = vec![0x55; 256];
        let mut content = vec![
            0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0x00,
            0x00, // RSA, SHA-256, attrs, empty policy
            0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // AES-128-CFB (2-byte alg + 4-byte params)
            0x00, 0x10, 0x08, 0x00, 0, 0, 0, 0, // scheme=NULL, keyBits=2048, exponent=0
        ];
        content.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        content.extend_from_slice(&modulus);
        let (m, e) = extract_ak_pub_from_var_data(&wrap_tpm2b(&content)).unwrap();
        assert_eq!(m, modulus);
        assert_eq!(e, vec![0x01, 0x00, 0x01]);

        content.push(0x00);
        assert!(matches!(
            extract_ak_pub_from_var_data(&wrap_tpm2b(&content)),
            Err(AttestationError::QuoteParseFailed(_))
        ));
    }

    #[test]
    fn test_extract_ak_pub_rejects_malformed_inputs() {
        assert!(extract_ak_pub_from_var_data(&[0u8; 10]).is_err());

        // Non-RSA algorithm (ECC = 0x0023)
        let mut ecc = vec![0x00, 0x23, 0x00, 0x0B, 0, 0, 0, 0, 0, 0];
        ecc.extend_from_slice(&[0u8; 20]);
        assert!(matches!(
            extract_ak_pub_from_var_data(&wrap_tpm2b(&ecc)),
            Err(AttestationError::SignatureVerificationFailed(_))
        ));

        // Truncated at authPolicy
        let no_auth = vec![0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0];
        assert!(extract_ak_pub_from_var_data(&wrap_tpm2b(&no_auth)).is_err());

        // Truncated at modulus
        let trunc_mod = vec![
            0x00, 0x01, 0x00, 0x0B, 0, 0, 0, 0, 0, 0, 0x00, 0x10, 0x00, 0x10, 0x08, 0x00, 0, 0, 0,
            0, 0x01, 0x00,
        ];
        assert!(extract_ak_pub_from_var_data(&wrap_tpm2b(&trunc_mod)).is_err());
    }

    #[test]
    fn test_parse_quote_info_selections_and_framing() {
        let digest = [0xBB; 32];
        let msg = build_tpms_attest(&[0u8; 32], &[3, 0x07, 0, 0], &digest);
        let q = parse_quote_info(&msg).unwrap();
        assert_eq!(q.selected_pcrs, vec![0, 1, 2]);
        assert_eq!(q.digest, digest);

        let msg = build_tpms_attest(&[0u8; 32], &[3, 0, 0, 0x07], &digest);
        let q = parse_quote_info(&msg).unwrap();
        assert_eq!(q.selected_pcrs, vec![16, 17, 18]);

        let msg = build_tpms_attest(&[0u8; 32], &[3, 0xFF, 0xFF, 0xFF], &digest);
        let q = parse_quote_info(&msg).unwrap();
        assert_eq!(q.selected_pcrs, (0..24).collect::<Vec<_>>());

        assert!(parse_quote_info(&[]).is_err());
        assert!(parse_quote_info(&[0xFF, 0x54, 0x43, 0x47, 0x80, 0x18]).is_err());

        let valid = build_tpms_attest(&[0u8; 32], &[3, 0x07, 0, 0], &digest);
        let mut certify = valid.clone();
        certify[4..6].copy_from_slice(&0x8017u16.to_be_bytes());
        let mut sha1_bank = valid.clone();
        let alg = 4 + 2 + 2 + 2 + 32 + TPM_CLOCK_INFO_SIZE + TPM_FIRMWARE_VERSION_SIZE + 4;
        sha1_bank[alg..alg + 2].copy_from_slice(&0x0004u16.to_be_bytes());
        let mut trailing = valid.clone();
        trailing.push(0x00);
        let count_offset = 4 + 2 + 2 + 2 + 32 + TPM_CLOCK_INFO_SIZE + TPM_FIRMWARE_VERSION_SIZE;
        let mut count0 = valid.clone();
        count0[count_offset..count_offset + 4].copy_from_slice(&0u32.to_be_bytes());
        let mut count2 = valid;
        count2[count_offset..count_offset + 4].copy_from_slice(&2u32.to_be_bytes());

        for bad in [certify, sha1_bank, trailing, count0, count2] {
            assert!(matches!(
                parse_quote_info(&bad),
                Err(AttestationError::QuoteParseFailed(_))
            ));
        }
    }

    #[test]
    fn test_extract_ak_pub_from_jwk_json() {
        let n_b64 = "A".repeat(342);
        let json = format!(
            r#"{{"keys":[{{"kid":"HCLAkPub","key_ops":["sign"],"kty":"RSA","e":"AQAB","n":"{n_b64}"}}]}}"#
        );
        let (m, e) = extract_ak_pub_from_jwk_json(json.as_bytes()).unwrap();
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
        assert_eq!(m.len(), 256);

        for bad in [
            br#"{"keys":[{"kid":"HCLEkPub","kty":"RSA","e":"AQAB","n":"AA"}]}"#.as_slice(),
            b"not json at all",
            br#"{"data": "test"}"#,
        ] {
            assert!(extract_ak_pub_from_jwk_json(bad).is_err());
        }
    }
}

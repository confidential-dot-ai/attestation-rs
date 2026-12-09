use base64::{engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL, Engine};
use rsa::pkcs1v15::VerifyingKey as RsaVerifyingKey;
use rsa::signature::Verifier;
use rsa::RsaPublicKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[cfg(all(feature = "attest", target_os = "linux"))]
use std::sync::Once;

use crate::error::{AttestationError, Result};
use crate::types::Claims;
use crate::utils::{constant_time_eq, sha256, sha256_two, strip_trailing_nulls};

/// Decoded TPM quote components: (signature, message, pcr_values).
pub type DecodedTpmQuote = (Vec<u8>, Vec<u8>, Vec<Vec<u8>>);

/// The PCR index that init-data is measured into (`PCR[8]` = SHA256(0^32 || init_data_hash)).
const INIT_DATA_PCR: usize = 8;

/// The vTPM device path `az_cvm_vtpm` opens (`TctiNameConf::Device` default).
#[cfg(all(feature = "attest", target_os = "linux"))]
const VTPM_DEVICE_PATH: &str = "/dev/tpm0";

/// Azure sets this fixed value on all its VMs
#[cfg(all(feature = "attest", target_os = "linux"))]
const AZURE_CHASSIS_ASSET_TAG: &str = "7783-7084-3265-9085-8269-3286-77";

/// Whether an Azure vTPM is present and usable for SNP/TDX detection.
///
/// For mysterious reasons, Azure offers TEE attestation via a vTPM,
/// at device `/dev/tmp0`, exactly like a real bare metal machine with
/// a real TPM. To avoid sending Azure TEE messages to the real TPMs and
/// causing ERROR log lines, we see if we are on an Azure VM first.
#[cfg(all(feature = "attest", target_os = "linux"))]
pub fn azure_vtpm_available() -> bool {
    is_azure_cvm() && vtpm_device_accessible()
}

#[cfg(all(feature = "attest", target_os = "linux"))]
fn is_azure_cvm() -> bool {
    std::fs::read_to_string("/sys/class/dmi/id/chassis_asset_tag")
        .map(|tag| tag.trim() == AZURE_CHASSIS_ASSET_TAG)
        .unwrap_or(false)
}

#[cfg(all(feature = "attest", target_os = "linux"))]
static WARN_FOUND: Once = Once::new();

/// Whether the vTPM device exists and is readable/writable.
/// Warns if we can see a device but don't have permissions.
/// Uses a Once guard to avoid one warning each for snp and tdx.
#[cfg(all(feature = "attest", target_os = "linux"))]
fn vtpm_device_accessible() -> bool {
    let access = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(VTPM_DEVICE_PATH);
    let access_ok = access.is_ok();

    if access.is_err() {
        let exists = std::fs::exists(VTPM_DEVICE_PATH).unwrap_or(false);
        if exists {
            WARN_FOUND.call_once(|| {
                let e = access.unwrap_err();
                eprintln!(
                    "WARNING: found TPM device {} with error {}",
                    VTPM_DEVICE_PATH, e
                )
            });
        }
    };

    access_ok
}

// --- TPM algorithm constants ---

/// TPM_ALG_RSA
const TPM_ALG_RSA: u16 = 0x0001;

/// TPM_ALG_NULL (used for symmetric and scheme fields)
const TPM_ALG_NULL: u16 = 0x0010;

/// TPMS_ATTEST magic value: 0xFF544347 ("TCG\xFF")
const TPM_ATTEST_MAGIC: u32 = 0xFF544347;

const TPM_CLOCK_INFO_SIZE: usize = 17;
const TPM_FIRMWARE_VERSION_SIZE: usize = 8;

/// Default RSA public exponent (65537 = 0x010001).
/// A zero exponent in TPM2B_PUBLIC means this default value.
const RSA_DEFAULT_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

/// Read a big-endian u16 from a byte slice at the given offset.
fn read_be_u16(data: &[u8], offset: usize, field: &str) -> Result<u16> {
    data.get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
        .ok_or_else(|| AttestationError::QuoteParseFailed(format!("truncated at {field}")))
}

/// Read a big-endian u32 from a byte slice at the given offset.
fn read_be_u32(data: &[u8], offset: usize, field: &str) -> Result<u32> {
    data.get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| AttestationError::QuoteParseFailed(format!("truncated at {field}")))
}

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

fn check_tpm_attest_magic(message: &[u8]) -> Result<()> {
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

fn decode_pcr_bitmap(bitmap: &[u8]) -> Vec<usize> {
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

// --- HCL report parsing ---

/// HCL report header magic: "HCLA".
const HCL_MAGIC: [u8; 4] = *b"HCLA";

/// Offset of the TEE report within the HCL report.
const HCL_TEE_REPORT_OFFSET: usize = 0x20;

/// Size of the TEE report area (both SNP and TDX use 1184 bytes).
const HCL_TEE_REPORT_SIZE: usize = 1184;

/// Size of the var_data header after the TEE report (5 × u32 LE).
const HCL_VARDATA_HEADER_SIZE: usize = 20;

/// HCL report type: AMD SEV-SNP.
pub const HCL_REPORT_TYPE_SNP: u32 = 2;

/// HCL report type: Intel TDX.
pub const HCL_REPORT_TYPE_TDX: u32 = 4;

/// Verify HCL var_data binding: report_data[..32] == SHA-256(var_data).
///
/// Shared between Azure SNP and Azure TDX verification paths.
pub fn verify_hcl_var_data_binding(report_data: &[u8], var_data: &[u8]) -> Result<()> {
    let hash = sha256(var_data);
    let report_data_prefix = report_data.get(..32).ok_or_else(|| {
        AttestationError::QuoteParseFailed("report_data shorter than 32 bytes".to_string())
    })?;
    if !constant_time_eq(report_data_prefix, &hash) {
        return Err(AttestationError::SignatureVerificationFailed(
            "HCL var_data binding failed: report_data[..32] != SHA-256(var_data)".to_string(),
        ));
    }
    Ok(())
}

/// Parsed HCL report data.
pub struct HclReportData {
    /// Raw TEE report bytes (1184 bytes).
    pub tee_report: Vec<u8>,
    /// Report type (2=SNP, 4=TDX).
    pub report_type: u32,
    /// Null-trimmed var_data content (JSON with JWK keys).
    pub var_data: Vec<u8>,
}

/// Parse an HCL report blob into its raw `(tee_report, report_type, var_data)` slices.
fn parse_hcl_raw(hcl_report: &[u8]) -> Result<(&[u8], u32, &[u8])> {
    let tee_report_end = HCL_TEE_REPORT_OFFSET + HCL_TEE_REPORT_SIZE;
    let content_start = tee_report_end + HCL_VARDATA_HEADER_SIZE;

    if hcl_report.len() < content_start {
        return Err(AttestationError::QuoteParseFailed(format!(
            "HCL report too short: {} < {}",
            hcl_report.len(),
            content_start
        )));
    }

    if hcl_report[..4] != HCL_MAGIC {
        return Err(AttestationError::QuoteParseFailed(format!(
            "invalid HCL magic: {:02X}{:02X}{:02X}{:02X}",
            hcl_report[0], hcl_report[1], hcl_report[2], hcl_report[3]
        )));
    }

    let tee_report = &hcl_report[HCL_TEE_REPORT_OFFSET..tee_report_end];

    // Parse var_data header (all fields are little-endian u32)
    let header = &hcl_report[tee_report_end..content_start];
    let report_type = u32::from_le_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| AttestationError::QuoteParseFailed("HCL header slice".to_string()))?,
    );
    let content_length =
        u32::from_le_bytes(header[16..20].try_into().map_err(|_| {
            AttestationError::QuoteParseFailed("HCL content_length slice".to_string())
        })?) as usize;

    // Validate content_length against available data
    let available = hcl_report.len() - content_start;
    if content_length > available {
        return Err(AttestationError::QuoteParseFailed(format!(
            "HCL content_length ({content_length}) exceeds available data ({available})"
        )));
    }

    // Extract content and trim trailing nulls
    let content = &hcl_report[content_start..content_start + content_length];
    let trimmed_len = content.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);

    if trimmed_len == 0 {
        return Err(AttestationError::QuoteParseFailed(
            "HCL var_data is empty after null trimming".to_string(),
        ));
    }

    Ok((tee_report, report_type, &content[..trimmed_len]))
}

/// Parse an HCL report blob into its components.
///
/// The HCL report structure:
/// - Bytes 0x00..0x1F: Header (starts with "HCLA" magic)
/// - Bytes 0x20..0x4BF: TEE report (1184 bytes, SNP or TDX)
/// - Bytes 0x4C0..0x4D3: var_data header (20 bytes, 5 × LE u32)
///   - total_remaining, count, report_type, version, content_length
/// - Bytes 0x4D4..end: var_data content (JSON with JWK keys, null-padded)
pub fn parse_hcl_report(hcl_report: &[u8]) -> Result<HclReportData> {
    let (tee_report, report_type, var_data) = parse_hcl_raw(hcl_report)?;
    Ok(HclReportData {
        tee_report: tee_report.to_vec(),
        report_type,
        var_data: var_data.to_vec(),
    })
}

/// Null-trimmed HCL `var_data` validated for its expected TEE platform.
#[must_use]
pub(crate) struct HclVarData(Vec<u8>);

impl HclVarData {
    fn parse_for_type<'a>(hcl: &'a [u8], expected: u32, label: &str) -> Result<(&'a [u8], Self)> {
        let (tee_report, report_type, var_data) = parse_hcl_raw(hcl)?;
        if report_type != expected {
            return Err(AttestationError::QuoteParseFailed(format!(
                "HCL report_type is {report_type} (expected {expected} for {label})"
            )));
        }
        Ok((tee_report, Self(var_data.to_vec())))
    }

    #[cfg(any(feature = "az-snp", test))]
    pub(crate) fn parse_snp(hcl_report: &[u8]) -> Result<(Vec<u8>, Self)> {
        let (tee, var_data) = Self::parse_for_type(hcl_report, HCL_REPORT_TYPE_SNP, "SNP")?;
        Ok((tee.to_vec(), var_data))
    }

    #[cfg(any(feature = "az-tdx", test))]
    pub(crate) fn parse_tdx(hcl_report: &[u8]) -> Result<Self> {
        Ok(Self::parse_for_type(hcl_report, HCL_REPORT_TYPE_TDX, "TDX")?.1)
    }

    /// Verify `quote` against this AK and keep only its signed PCR selection.
    pub(crate) fn verify_tpm_quote(self, quote: &TpmQuote) -> Result<SignedTpmQuote> {
        let (sig, msg, raw_pcrs) = decode_tpm_quote(quote)?;
        verify_tpm_signature(&sig, &msg, &self.0)?;
        let quote = verify_and_extract_pcrs(&msg, &raw_pcrs)?;
        Ok(SignedTpmQuote {
            var_data: self.0,
            quote,
        })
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
        verify_hcl_var_data_binding(verified_tee_report_data, &self.var_data)?;
        Ok(BoundTpmQuote(self.quote))
    }
}

/// TEE-bound, AK-signed TPM quote holding only its signed `pcrSelect` PCRs.
#[must_use]
pub(crate) struct BoundTpmQuote(VerifiedQuoteData);

impl BoundTpmQuote {
    pub(crate) fn check_report_data(&self, expected: Option<&[u8]>) -> Result<Option<bool>> {
        check_nonce_matches(&self.0.nonce, expected)
    }

    pub(crate) fn check_init_data(&self, expected: Option<&[u8]>) -> Result<Option<bool>> {
        check_init_data_len(expected)?;
        let Some(expected) = expected else {
            return Ok(None);
        };
        Ok(Some(check_init_data_pcr(
            self.0.pcrs.get(&INIT_DATA_PCR).map(AsRef::as_ref),
            expected,
        )))
    }

    pub(crate) fn check_pcrs(&self, expected: &BTreeMap<u8, [u8; 32]>) -> Result<Option<bool>> {
        check_pcrs_with(expected, |idx| self.0.pcrs.get(&idx).map(AsRef::as_ref))
    }

    pub(crate) fn apply_claims(&self, base_claims: Claims) -> Claims {
        apply_tpm_claims(
            base_claims,
            self.0.pcrs.iter().map(|(&idx, pcr)| (idx, pcr.as_slice())),
            Some(&self.0.nonce),
        )
    }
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
    check_tpm_attest_magic(message)?;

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

/// Extract the AK public key (RSA modulus and exponent) from HCL var_data.
///
/// The var_data contains a TPM2B_PUBLIC structure. For Azure vTPM, the
/// key is RSA 2048 with exponent 65537.
///
/// TPM2B_PUBLIC layout:
/// - size: 2 bytes (BE)
/// - TPMT_PUBLIC:
///   - type: 2 bytes (BE) - TPM_ALG_RSA = 0x0001
///   - nameAlg: 2 bytes (BE) - TPM_ALG_SHA256 = 0x000B
///   - objectAttributes: 4 bytes
///   - authPolicy: 2 bytes size + data
///   - parameters (TPMS_RSA_PARMS):
///     - symmetric: 2 bytes (TPM_ALG_NULL = 0x0010)
///     - scheme: 2 bytes
///     - keyBits: 2 bytes (BE)
///     - exponent: 4 bytes (0 means 65537)
///   - unique (TPM2B_PUBLIC_KEY_RSA):
///     - size: 2 bytes
///     - modulus: size bytes
pub fn extract_ak_pub_from_var_data(var_data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if var_data.len() < 14 {
        return Err(AttestationError::QuoteParseFailed(
            "var_data too short for TPM2B_PUBLIC".to_string(),
        ));
    }

    let mut offset = 0;

    // TPM2B_PUBLIC.size
    let pub_size = read_be_u16(var_data, offset, "TPM2B_PUBLIC size")? as usize;
    offset += 2;

    if offset + pub_size > var_data.len() {
        return Err(AttestationError::QuoteParseFailed(format!(
            "TPM2B_PUBLIC declared size {} exceeds available data {}",
            pub_size,
            var_data.len() - offset
        )));
    }

    // TPMT_PUBLIC.type
    let alg_type = read_be_u16(var_data, offset, "TPM2B_PUBLIC type")?;
    offset += 2;

    if alg_type != TPM_ALG_RSA {
        return Err(AttestationError::SignatureVerificationFailed(format!(
            "AK key type 0x{alg_type:04x} is not RSA (expected 0x{TPM_ALG_RSA:04x})"
        )));
    }

    // TPMT_PUBLIC.nameAlg
    let _name_alg = read_be_u16(var_data, offset, "nameAlg")?;
    offset += 2;

    // objectAttributes
    offset += 4;

    // authPolicy (TPM2B_DIGEST): 2-byte size + data
    let auth_size = read_be_u16(var_data, offset, "authPolicy size")? as usize;
    offset = offset.checked_add(2 + auth_size).ok_or_else(|| {
        AttestationError::QuoteParseFailed("authPolicy size overflow".to_string())
    })?;

    // TPMS_RSA_PARMS
    if offset + 10 > var_data.len() {
        return Err(AttestationError::QuoteParseFailed(
            "var_data truncated at RSA params".to_string(),
        ));
    }

    // symmetric (TPM_ALG_ID)
    let sym_alg = read_be_u16(var_data, offset, "symmetric alg")?;
    offset += 2;

    // If symmetric is not NULL, skip the symmetric definition
    if sym_alg != TPM_ALG_NULL {
        // Skip symmetric algorithm, key bits, and mode (2 + 2 + 2 = 6 bytes)
        offset += 6;
    }

    // scheme (TPMT_RSA_SCHEME): algorithm (2 bytes) + optional hash (2 bytes)
    let scheme_alg = read_be_u16(var_data, offset, "scheme alg")?;
    offset += 2;
    if scheme_alg != TPM_ALG_NULL {
        offset += 2; // skip hash algorithm
    }

    // keyBits
    if offset + 6 > var_data.len() {
        return Err(AttestationError::QuoteParseFailed(
            "var_data truncated at keyBits".to_string(),
        ));
    }
    let _key_bits = read_be_u16(var_data, offset, "keyBits")?;
    offset += 2;

    // exponent (4 bytes, 0 means default 65537)
    let exp_val = read_be_u32(var_data, offset, "exponent")?;
    offset += 4;

    let exponent = if exp_val == 0 {
        RSA_DEFAULT_EXPONENT.to_vec()
    } else {
        exp_val.to_be_bytes().to_vec()
    };

    // TPM2B_PUBLIC_KEY_RSA (unique): 2-byte size + modulus
    let mod_size = read_be_u16(var_data, offset, "modulus size")? as usize;
    offset += 2;

    if offset + mod_size > var_data.len() {
        return Err(AttestationError::QuoteParseFailed(format!(
            "var_data truncated at modulus: need {} bytes at offset {}, have {}",
            mod_size,
            offset,
            var_data.len()
        )));
    }

    let modulus = var_data[offset..offset + mod_size].to_vec();

    Ok((modulus, exponent))
}

/// Extract the TPM nonce (extraData / qualifyingData) from a TPMS_ATTEST message.
///
/// Parses the TPMS_ATTEST structure to reach the extraData field:
///   magic (4) + type (2) + qualifiedSigner (TPM2B) + extraData (TPM2B) + ...
///
/// On Azure vTPM platforms the user's custom report_data is embedded here.
pub fn extract_tpm_nonce(message: &[u8]) -> Result<Vec<u8>> {
    let (header, _) = parse_attest_header(message)?;
    Ok(header.extra_data.to_vec())
}

/// Whether the TPM nonce equals the expected report_data.
pub fn tpm_nonce_matches(message: &[u8], expected: &[u8]) -> Result<bool> {
    let nonce = extract_tpm_nonce(message)?;
    Ok(constant_time_eq(&nonce, expected))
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

    let QuoteInfo {
        nonce,
        selected_pcrs,
        digest: expected_digest,
    } = parse_quote_info(message)?;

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

/// Parse TPMS_QUOTE_INFO from a TPMS_ATTEST message to extract the nonce,
/// PCR selection bitmap, and expected PCR digest.
fn parse_quote_info(message: &[u8]) -> Result<QuoteInfo<'_>> {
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

/// The parts of a SHA-256 `TPM2_Quote` message the verifier reads.
struct QuoteInfo<'a> {
    nonce: &'a [u8],
    selected_pcrs: Vec<usize>,
    digest: &'a [u8],
}

const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000B;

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

fn check_nonce_matches(nonce: &[u8], expected: Option<&[u8]>) -> Result<Option<bool>> {
    let Some(expected) = expected else {
        return Ok(None);
    };
    if expected.len() > 64 {
        return Err(AttestationError::ReportDataTooLarge { max: 64 });
    }
    Ok(Some(constant_time_eq(nonce, expected)))
}

/// Check TPM nonce against expected report_data, returning `None` if no expectation was provided.
pub fn check_report_data(tpm_msg: &[u8], expected: Option<&[u8]>) -> Result<Option<bool>> {
    let Some(expected) = expected else {
        return Ok(None);
    };
    if expected.len() > 64 {
        return Err(AttestationError::ReportDataTooLarge { max: 64 });
    }
    let nonce = extract_tpm_nonce(tpm_msg)?;
    check_nonce_matches(&nonce, Some(expected))
}

fn check_init_data_pcr(pcr8: Option<&[u8]>, expected: &[u8]) -> bool {
    let Some(pcr8) = pcr8 else {
        log::warn!(
            "init_data check requires PCR[{INIT_DATA_PCR}], but it is not in the quote's signed PCR selection"
        );
        return false;
    };
    let extended = sha256_two(&[0u8; 32], expected);
    constant_time_eq(pcr8, &extended)
}

/// Check TPM `PCR[8]` against expected init_data_hash, returning `None` if no expectation was provided.
///
/// TPM PCR extend semantics: `PCR[8] = SHA256(zeros_32 || init_data_hash)`.
/// The guest extends `PCR[8]` from its initial zero state with the init_data hash,
/// so we must replicate that extend operation before comparing.
///
/// `tpm_pcrs` is attacker-supplied data carried alongside the quote: a
/// `TPM2_Quote` signs only a `pcrDigest` over the PCRs named in its `pcrSelect`,
/// so `verify_tpm_pcrs` authenticates `tpm_pcrs[i]` only for `i` in that
/// selection. Any entry outside it is unauthenticated. We therefore re-derive
/// the signed selection from the (already signature-verified) quote message and
/// require index 8 to be present before trusting `tpm_pcrs[8]`; without it the
/// expected value cannot be confirmed and the result is `Some(false)`.
///
/// Callers MUST have verified the quote signature and called `verify_tpm_pcrs`
/// before calling this.
pub fn check_init_data(
    tpm_msg: &[u8],
    tpm_pcrs: &[Vec<u8>],
    expected: Option<&[u8]>,
) -> Result<Option<bool>> {
    check_init_data_len(expected)?;
    let Some(expected) = expected else {
        return Ok(None);
    };
    let selected_pcrs = parse_quote_info(tpm_msg)?.selected_pcrs;
    if !selected_pcrs.contains(&INIT_DATA_PCR) {
        return Ok(Some(check_init_data_pcr(None, expected)));
    }
    if tpm_pcrs.len() <= INIT_DATA_PCR {
        return Err(AttestationError::QuoteParseFailed(format!(
            "init_data check requires PCR[{INIT_DATA_PCR}], but only {} PCR values were supplied",
            tpm_pcrs.len()
        )));
    }
    Ok(Some(check_init_data_pcr(
        Some(&tpm_pcrs[INIT_DATA_PCR]),
        expected,
    )))
}

/// The init-data hash checked against `PCR[8]` must be exactly 32 bytes.
pub fn check_init_data_len(expected: Option<&[u8]>) -> Result<()> {
    match expected {
        Some(e) if e.len() != 32 => Err(AttestationError::InvalidParams(format!(
            "init data hash must be exactly 32 bytes on vTPM platforms, got {}",
            e.len()
        ))),
        _ => Ok(()),
    }
}

fn check_pcrs_with<'a>(
    expected: &BTreeMap<u8, [u8; 32]>,
    lookup: impl Fn(usize) -> Option<&'a [u8]>,
) -> Result<Option<bool>> {
    if expected.is_empty() {
        return Ok(None);
    }
    check_pcr_pin_indexes(expected)?;
    let mut all_match = true;
    for (&index, want) in expected {
        let index = usize::from(index);
        let Some(got) = lookup(index) else {
            log::warn!("PCR[{index}] is pinned but not in the quote's signed PCR selection");
            all_match = false;
            continue;
        };
        all_match &= constant_time_eq(got, want);
    }
    Ok(Some(all_match))
}

/// Compare expected PCR values (SHA-256 bank) with the quote. Returns `None`
/// if no expectation was provided, otherwise whether all of them matched.
///
/// Same trust rule as [`check_init_data`]: `tpm_pcrs[i]` is authenticated only
/// for `i` in the quote's signed `pcrSelect`, so an expected PCR outside that
/// selection cannot be confirmed and counts as a mismatch, whatever
/// `tpm_pcrs` says.
///
/// Callers MUST have verified the quote signature and called `verify_tpm_pcrs`
/// before calling this.
pub fn check_pcrs(
    tpm_msg: &[u8],
    tpm_pcrs: &[Vec<u8>],
    expected: &BTreeMap<u8, [u8; 32]>,
) -> Result<Option<bool>> {
    if expected.is_empty() {
        return Ok(None);
    }
    check_pcr_pin_indexes(expected)?;
    let selected_pcrs = parse_quote_info(tpm_msg)?.selected_pcrs;
    check_pcrs_with(expected, |idx| {
        if selected_pcrs.contains(&idx) {
            tpm_pcrs.get(idx).map(Vec::as_slice)
        } else {
            None
        }
    })
}

/// PCR pins name TPM PCRs 0..=23.
pub fn check_pcr_pin_indexes(expected: &BTreeMap<u8, [u8; 32]>) -> Result<()> {
    match expected.keys().find(|&&i| i > 23) {
        Some(i) => Err(AttestationError::InvalidParams(format!(
            "PCR index {i} is out of range (0-23)"
        ))),
        None => Ok(()),
    }
}

fn apply_tpm_claims<'a>(
    base_claims: Claims,
    pcrs: impl IntoIterator<Item = (usize, &'a [u8])>,
    nonce: Option<&[u8]>,
) -> Claims {
    let mut platform_data = base_claims.platform_data.clone();
    let pcr_map: serde_json::Value = pcrs
        .into_iter()
        .map(|(i, pcr)| {
            (
                format!("pcr{i:02}"),
                serde_json::Value::String(hex::encode(pcr)),
            )
        })
        .collect::<serde_json::Map<String, serde_json::Value>>()
        .into();
    platform_data["tpm"] = pcr_map;

    let mut signed_data = base_claims.signed_data.clone();
    if let Some(nonce) = nonce {
        platform_data["tpm"]["nonce"] = serde_json::Value::String(hex::encode(nonce));
        // Strip nulls only for display claims, after constant-time nonce checks.
        signed_data = strip_trailing_nulls(nonce).to_vec();
    }

    Claims {
        signed_data,
        platform_data,
        ..base_claims
    }
}

/// Add the TPM PCR values and nonce to the platform claims.
///
/// Same trust rule as [`check_pcrs`]: only the PCRs in the quote's signed
/// `pcrSelect` are published; the rest of `tpm_pcrs` is left out. A quote
/// that does not parse publishes no PCRs.
///
/// Callers MUST have verified the quote signature and called `verify_tpm_pcrs`
/// before calling this.
pub fn tpm_claims(base_claims: Claims, tpm_pcrs: &[Vec<u8>], tpm_msg: &[u8]) -> Claims {
    let selected_pcrs = parse_quote_info(tpm_msg)
        .map(|quote| quote.selected_pcrs)
        .unwrap_or_else(|e| {
            log::warn!("no PCR claims published, the quote's PCR selection is unreadable: {e}");
            Vec::new()
        });
    let nonce = match extract_tpm_nonce(tpm_msg) {
        Ok(nonce) => Some(nonce),
        Err(e) => {
            log::warn!("failed to extract TPM nonce for claims output: {e}");
            None
        }
    };
    apply_tpm_claims(
        base_claims,
        selected_pcrs
            .into_iter()
            .filter_map(|i| tpm_pcrs.get(i).map(|pcr| (i, pcr.as_slice()))),
        nonce.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Helper: build a synthetic TPMS_ATTEST message ---
    fn build_tpms_attest(nonce: &[u8], pcr_selection: &[u8], pcr_digest: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        // magic: 0xFF544347
        msg.extend_from_slice(&[0xFF, 0x54, 0x43, 0x47]);
        // type: TPM_ST_ATTEST_QUOTE = 0x8018
        msg.extend_from_slice(&[0x80, 0x18]);
        // qualifiedSigner: size=0
        msg.extend_from_slice(&[0x00, 0x00]);
        // extraData (nonce): size + data
        msg.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
        msg.extend_from_slice(nonce);
        // clockInfo: clock(8) + resetCount(4) + restartCount(4) + safe(1) = 17 bytes
        msg.extend_from_slice(&[0u8; 17]);
        // firmwareVersion: 8 bytes
        msg.extend_from_slice(&[0u8; 8]);
        // TPML_PCR_SELECTION: count=1
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        // TPMS_PCR_SELECTION: hash=SHA256(0x000B), sizeofSelect + bitmap
        msg.extend_from_slice(&[0x00, 0x0B]);
        msg.extend_from_slice(pcr_selection);
        // TPM2B_DIGEST: size + data
        msg.extend_from_slice(&(pcr_digest.len() as u16).to_be_bytes());
        msg.extend_from_slice(pcr_digest);
        msg
    }

    // --- Helper: build a minimal TPM2B_PUBLIC for RSA 2048 ---
    fn build_tpm2b_public_rsa(modulus: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        // Content (after size field)
        let mut content = Vec::new();
        // type: TPM_ALG_RSA = 0x0001
        content.extend_from_slice(&[0x00, 0x01]);
        // nameAlg: TPM_ALG_SHA256 = 0x000B
        content.extend_from_slice(&[0x00, 0x0B]);
        // objectAttributes: 4 bytes
        content.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // authPolicy: size=0
        content.extend_from_slice(&[0x00, 0x00]);
        // symmetric: TPM_ALG_NULL = 0x0010
        content.extend_from_slice(&[0x00, 0x10]);
        // scheme: TPM_ALG_NULL = 0x0010
        content.extend_from_slice(&[0x00, 0x10]);
        // keyBits: 2048 = 0x0800
        content.extend_from_slice(&[0x08, 0x00]);
        // exponent: 0 (default 65537)
        content.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // unique (TPM2B_PUBLIC_KEY_RSA): size + modulus
        content.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        content.extend_from_slice(modulus);

        // TPM2B_PUBLIC.size
        data.extend_from_slice(&(content.len() as u16).to_be_bytes());
        data.extend_from_slice(&content);
        data
    }

    // --- Nonce tests ---

    #[test]
    fn test_tpm_nonce_parse_bad_magic() {
        let msg = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(tpm_nonce_matches(&msg, b"test").is_err());
    }

    #[test]
    fn test_tpm_nonce_parse_too_short() {
        let msg = vec![0xFF, 0x54, 0x43, 0x47, 0x00];
        assert!(tpm_nonce_matches(&msg, b"test").is_err());
    }

    #[test]
    fn test_tpm_nonce_direct_match() {
        // Azure vTPM puts raw report_data as the TPM nonce (qualifyingData).
        // Verification uses direct byte comparison.
        let report_data = b"hello world test nonce";
        let pcr_digest = [0u8; 32];
        let msg = build_tpms_attest(report_data, &[3, 0xFF, 0xFF, 0xFF], &pcr_digest);
        assert!(
            tpm_nonce_matches(&msg, report_data).unwrap(),
            "nonce should match via direct comparison"
        );
    }

    #[test]
    fn test_tpm_nonce_mismatch() {
        let nonce = b"correct data nonce value";
        let pcr_digest = [0u8; 32];
        let msg = build_tpms_attest(nonce, &[3, 0xFF, 0xFF, 0xFF], &pcr_digest);
        assert!(
            !tpm_nonce_matches(&msg, b"wrong___data nonce value").unwrap(),
            "nonce should not match for different data"
        );
    }

    #[test]
    fn test_tpm_nonce_length_mismatch() {
        let nonce = b"short";
        let pcr_digest = [0u8; 32];
        let msg = build_tpms_attest(nonce, &[3, 0xFF, 0xFF, 0xFF], &pcr_digest);
        assert!(
            !tpm_nonce_matches(&msg, b"much longer expected data").unwrap(),
            "different length nonce must not match"
        );
    }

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

    // --- TPM2B_PUBLIC / AK extraction tests ---

    #[test]
    fn test_extract_ak_pub_rsa_2048() {
        let modulus = vec![0xAB; 256]; // 2048-bit modulus
        let var_data = build_tpm2b_public_rsa(&modulus);

        let (extracted_mod, extracted_exp) = extract_ak_pub_from_var_data(&var_data).unwrap();
        assert_eq!(extracted_mod, modulus, "modulus should match");
        assert_eq!(
            extracted_exp,
            vec![0x01, 0x00, 0x01],
            "exponent should be 65537"
        );
    }

    #[test]
    fn test_extract_ak_pub_custom_exponent() {
        let mut var_data = Vec::new();
        let mut content = Vec::new();
        content.extend_from_slice(&[0x00, 0x01]); // RSA
        content.extend_from_slice(&[0x00, 0x0B]); // SHA-256
        content.extend_from_slice(&[0x00; 4]); // objectAttributes
        content.extend_from_slice(&[0x00, 0x00]); // authPolicy size=0
        content.extend_from_slice(&[0x00, 0x10]); // symmetric=NULL
        content.extend_from_slice(&[0x00, 0x10]); // scheme=NULL
        content.extend_from_slice(&[0x08, 0x00]); // keyBits=2048
        content.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // exponent=65537 explicit
        let modulus = vec![0xCD; 256];
        content.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        content.extend_from_slice(&modulus);

        var_data.extend_from_slice(&(content.len() as u16).to_be_bytes());
        var_data.extend_from_slice(&content);

        let (extracted_mod, extracted_exp) = extract_ak_pub_from_var_data(&var_data).unwrap();
        assert_eq!(extracted_mod, modulus);
        // Non-zero exponent is returned as big-endian bytes of the u32
        assert_eq!(extracted_exp, vec![0x00, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn test_extract_ak_pub_too_short() {
        let var_data = vec![0u8; 10]; // Too short for TPM2B_PUBLIC
        assert!(extract_ak_pub_from_var_data(&var_data).is_err());
    }

    #[test]
    fn test_extract_ak_pub_not_rsa() {
        let mut var_data = Vec::new();
        let mut content = Vec::new();
        content.extend_from_slice(&[0x00, 0x23]); // TPM_ALG_ECC (not RSA)
        content.extend_from_slice(&[0x00, 0x0B]); // SHA-256
        content.extend_from_slice(&[0x00; 4]); // objectAttributes
        content.extend_from_slice(&[0x00, 0x00]); // authPolicy size=0
        content.extend_from_slice(&[0x00; 20]); // padding

        var_data.extend_from_slice(&(content.len() as u16).to_be_bytes());
        var_data.extend_from_slice(&content);

        let result = extract_ak_pub_from_var_data(&var_data);
        assert!(
            matches!(
                result,
                Err(AttestationError::SignatureVerificationFailed(_))
            ),
            "{result:?}"
        );
    }

    #[test]
    fn test_extract_ak_pub_truncated_at_auth_policy() {
        let mut var_data = Vec::new();
        let mut content = Vec::new();
        content.extend_from_slice(&[0x00, 0x01]); // RSA
        content.extend_from_slice(&[0x00, 0x0B]); // SHA-256
        content.extend_from_slice(&[0x00; 4]); // objectAttributes
                                               // No authPolicy follows

        var_data.extend_from_slice(&(content.len() as u16).to_be_bytes());
        var_data.extend_from_slice(&content);

        assert!(extract_ak_pub_from_var_data(&var_data).is_err());
    }

    #[test]
    fn test_extract_ak_pub_truncated_at_modulus() {
        let mut var_data = Vec::new();
        let mut content = Vec::new();
        content.extend_from_slice(&[0x00, 0x01]); // RSA
        content.extend_from_slice(&[0x00, 0x0B]); // SHA-256
        content.extend_from_slice(&[0x00; 4]); // objectAttributes
        content.extend_from_slice(&[0x00, 0x00]); // authPolicy size=0
        content.extend_from_slice(&[0x00, 0x10]); // symmetric=NULL
        content.extend_from_slice(&[0x00, 0x10]); // scheme=NULL
        content.extend_from_slice(&[0x08, 0x00]); // keyBits=2048
        content.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // exponent=0
        content.extend_from_slice(&[0x01, 0x00]); // modulus size=256 but no data

        var_data.extend_from_slice(&(content.len() as u16).to_be_bytes());
        var_data.extend_from_slice(&content);

        assert!(extract_ak_pub_from_var_data(&var_data).is_err());
    }

    #[test]
    fn test_extract_ak_pub_with_auth_policy_data() {
        // Test with non-empty authPolicy (32-byte SHA-256 digest)
        let modulus = vec![0xEF; 256];
        let mut var_data = Vec::new();
        let mut content = Vec::new();
        content.extend_from_slice(&[0x00, 0x01]); // RSA
        content.extend_from_slice(&[0x00, 0x0B]); // SHA-256
        content.extend_from_slice(&[0x00; 4]); // objectAttributes
        content.extend_from_slice(&[0x00, 0x20]); // authPolicy size=32
        content.extend_from_slice(&[0xAA; 32]); // authPolicy data
        content.extend_from_slice(&[0x00, 0x10]); // symmetric=NULL
        content.extend_from_slice(&[0x00, 0x10]); // scheme=NULL
        content.extend_from_slice(&[0x08, 0x00]); // keyBits=2048
        content.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // exponent=0
        content.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        content.extend_from_slice(&modulus);

        var_data.extend_from_slice(&(content.len() as u16).to_be_bytes());
        var_data.extend_from_slice(&content);

        let (extracted_mod, extracted_exp) = extract_ak_pub_from_var_data(&var_data).unwrap();
        assert_eq!(extracted_mod, modulus);
        assert_eq!(extracted_exp, vec![0x01, 0x00, 0x01]);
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

    // --- parse_quote_info tests ---

    #[test]
    fn test_parse_quote_info_valid() {
        let digest = [0xBB; 32];
        // Select PCRs 0, 1, 2 (bitmap byte 0 = 0b00000111 = 0x07)
        let msg = build_tpms_attest(&[0u8; 32], &[3, 0x07, 0x00, 0x00], &digest);

        let quote = parse_quote_info(&msg).unwrap();
        assert_eq!(quote.selected_pcrs, vec![0, 1, 2]);
        assert_eq!(quote.digest, digest.to_vec());
    }

    #[test]
    fn test_parse_quote_info_high_pcrs() {
        // Select PCRs 16, 17, 18 (byte 2, bits 0,1,2 = 0x07)
        let digest = [0xCC; 32];
        let msg = build_tpms_attest(&[0u8; 32], &[3, 0x00, 0x00, 0x07], &digest);

        let selected = parse_quote_info(&msg).unwrap().selected_pcrs;
        assert_eq!(selected, vec![16, 17, 18]);
    }

    #[test]
    fn test_parse_quote_info_all_24_pcrs() {
        let digest = [0xDD; 32];
        let msg = build_tpms_attest(&[0u8; 32], &[3, 0xFF, 0xFF, 0xFF], &digest);

        let selected = parse_quote_info(&msg).unwrap().selected_pcrs;
        assert_eq!(selected.len(), 24);
        assert_eq!(selected, (0..24).collect::<Vec<_>>());
    }

    #[test]
    fn test_parse_quote_info_truncated() {
        assert!(parse_quote_info(&[]).is_err());
        assert!(parse_quote_info(&[0xFF, 0x54, 0x43, 0x47, 0x80, 0x18]).is_err());
    }

    // --- HCL report parsing tests ---

    /// Build a minimal HCL report for testing.
    fn build_hcl_report(tee_report: &[u8], report_type: u32, content: &[u8]) -> Vec<u8> {
        let tee_end = 0x20 + 1184;
        let content_start = tee_end + 20;
        let mut hcl = vec![0u8; content_start + content.len()];

        hcl[0..4].copy_from_slice(b"HCLA");
        let copy_len = tee_report.len().min(1184);
        hcl[0x20..0x20 + copy_len].copy_from_slice(&tee_report[..copy_len]);

        let total = (20 + content.len()) as u32;
        hcl[tee_end..tee_end + 4].copy_from_slice(&total.to_le_bytes());
        hcl[tee_end + 4..tee_end + 8].copy_from_slice(&1u32.to_le_bytes());
        hcl[tee_end + 8..tee_end + 12].copy_from_slice(&report_type.to_le_bytes());
        hcl[tee_end + 12..tee_end + 16].copy_from_slice(&1u32.to_le_bytes());
        hcl[tee_end + 16..tee_end + 20].copy_from_slice(&(content.len() as u32).to_le_bytes());
        hcl[content_start..].copy_from_slice(content);
        hcl
    }

    #[test]
    fn test_parse_hcl_report_valid_snp() {
        let content = br#"{"keys":[]}"#;
        let hcl = build_hcl_report(&[0u8; 1184], HCL_REPORT_TYPE_SNP, content);

        let parsed = parse_hcl_report(&hcl).unwrap();
        assert_eq!(parsed.tee_report.len(), 1184);
        assert_eq!(parsed.report_type, HCL_REPORT_TYPE_SNP);
        assert_eq!(parsed.var_data, content);
    }

    #[test]
    fn test_parse_hcl_report_valid_tdx() {
        let content = br#"{"keys":[]}"#;
        let hcl = build_hcl_report(&[0u8; 1184], HCL_REPORT_TYPE_TDX, content);

        let parsed = parse_hcl_report(&hcl).unwrap();
        assert_eq!(parsed.report_type, HCL_REPORT_TYPE_TDX);
        assert_eq!(parsed.var_data, content);
    }

    #[test]
    fn test_parse_hcl_report_trims_nulls() {
        let content = b"test data";
        let mut hcl = build_hcl_report(&[0u8; 1184], HCL_REPORT_TYPE_SNP, content);
        // Extend with null padding
        hcl.extend_from_slice(&[0u8; 100]);

        let parsed = parse_hcl_report(&hcl).unwrap();
        assert_eq!(parsed.var_data, content);
    }

    #[test]
    fn test_parse_hcl_report_too_short() {
        let hcl = vec![0u8; 100];
        assert!(parse_hcl_report(&hcl).is_err());
    }

    #[test]
    fn test_parse_hcl_report_bad_magic() {
        let mut hcl = build_hcl_report(&[0u8; 1184], HCL_REPORT_TYPE_SNP, b"{}");
        hcl[0..4].copy_from_slice(b"BAAD");
        assert!(parse_hcl_report(&hcl).is_err());
    }

    // --- JWK JSON extraction tests ---

    #[test]
    fn test_extract_ak_pub_from_jwk_json_valid() {
        // 256 zero bytes = 342 base64url chars (all 'A')
        let n_b64 = "A".repeat(342);
        let json_str = format!(
            r#"{{"keys":[{{"kid":"HCLAkPub","key_ops":["sign"],"kty":"RSA","e":"AQAB","n":"{n_b64}"}}]}}"#,
        );

        let (modulus, exponent) = extract_ak_pub_from_jwk_json(json_str.as_bytes()).unwrap();
        assert_eq!(exponent, vec![0x01, 0x00, 0x01]); // 65537
        assert_eq!(modulus.len(), 256); // RSA 2048
    }

    #[test]
    fn test_extract_ak_pub_from_jwk_json_no_ak_key() {
        let json = br#"{"keys":[{"kid":"HCLEkPub","kty":"RSA","e":"AQAB","n":"AA"}]}"#;
        assert!(extract_ak_pub_from_jwk_json(json).is_err());
    }

    #[test]
    fn test_extract_ak_pub_from_jwk_json_not_json() {
        assert!(extract_ak_pub_from_jwk_json(b"not json at all").is_err());
    }

    #[test]
    fn test_extract_ak_pub_from_jwk_json_no_keys_array() {
        let json = br#"{"data": "test"}"#;
        assert!(extract_ak_pub_from_jwk_json(json).is_err());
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

    // --- Regression: TPM nonce must NOT be zero-padded ---
    // Azure vTPMs have a TPM2B_DATA max size smaller than 64 bytes.
    // Passing zero-padded report_data to vtpm::get_quote() causes TPM_RC_SIZE.
    // The attest path must pass unpadded data; the verify path must match
    // the original unpadded data against the unpadded nonce in the quote.

    #[test]
    fn test_check_report_data_unpadded_nonce_matches_original() {
        // Simulate: attester passes unpadded "hello" as TPM nonce.
        // Verifier checks with the same unpadded "hello" → should match.
        let nonce = b"hello";
        let pcr_digest = [0u8; 32];
        let msg = build_tpms_attest(nonce, &[3, 0xFF, 0xFF, 0xFF], &pcr_digest);

        let result = check_report_data(&msg, Some(b"hello"));
        assert!(
            result.is_ok(),
            "unpadded nonce should match: {:?}",
            result.err()
        );
        assert_eq!(result.unwrap(), Some(true));
    }

    #[test]
    fn test_check_report_data_unpadded_nonce_rejects_padded_expected() {
        // Simulate: attester passes unpadded "hello" (5 bytes) as TPM nonce.
        // Verifier checks with zero-padded 64-byte version → should fail
        // because lengths differ.
        let nonce = b"hello";
        let pcr_digest = [0u8; 32];
        let msg = build_tpms_attest(nonce, &[3, 0xFF, 0xFF, 0xFF], &pcr_digest);

        let mut padded_expected = vec![0u8; 64];
        padded_expected[..5].copy_from_slice(b"hello");

        let result = check_report_data(&msg, Some(&padded_expected)).unwrap();
        assert_eq!(
            result,
            Some(false),
            "padded expected should not match unpadded nonce"
        );
    }

    #[test]
    fn test_check_report_data_padded_nonce_rejects_unpadded_expected() {
        // Simulate the bug scenario: attester mistakenly passes zero-padded
        // 64-byte nonce to TPM. Verifier checks with original unpadded data.
        // This should fail because the nonce in the quote is 64 bytes but
        // the expected is 5 bytes.
        let mut padded_nonce = vec![0u8; 64];
        padded_nonce[..5].copy_from_slice(b"hello");
        let pcr_digest = [0u8; 32];
        let msg = build_tpms_attest(&padded_nonce, &[3, 0xFF, 0xFF, 0xFF], &pcr_digest);

        let result = check_report_data(&msg, Some(b"hello")).unwrap();
        assert_eq!(
            result,
            Some(false),
            "unpadded expected should not match padded nonce (length mismatch)"
        );
    }

    #[test]
    fn test_check_report_data_none_returns_none() {
        let msg = build_tpms_attest(b"any", &[3, 0xFF, 0xFF, 0xFF], &[0u8; 32]);
        let result = check_report_data(&msg, None).unwrap();
        assert_eq!(result, None, "no expected data should return None");
    }

    #[test]
    fn test_tpm_claims_sets_signed_data_to_nonce() {
        use crate::types::{Claims, TcbInfo};

        let nonce = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let pcr_sel = &[0x03, 0x00, 0x00, 0x00];
        let pcr_digest = vec![0u8; 32];
        let tpm_msg = build_tpms_attest(&nonce, pcr_sel, &pcr_digest);
        let tpm_pcrs: Vec<Vec<u8>> = (0..24).map(|_| vec![0u8; 32]).collect();

        let base_claims = Claims {
            launch_digest: "abcd".to_string(),
            report_data: vec![0xFF; 64],
            signed_data: vec![0xFF; 64],
            init_data: vec![0x00; 32],
            tcb: TcbInfo::Snp {
                bootloader: 1,
                tee: 0,
                snp: 1,
                microcode: 1,
                fmc: None,
            },
            platform_data: serde_json::json!({}),
        };

        let claims = tpm_claims(base_claims, &tpm_pcrs, &tpm_msg);

        assert_eq!(
            claims.signed_data, nonce,
            "signed_data should be the TPM nonce"
        );
        assert_eq!(
            claims.report_data,
            vec![0xFF; 64],
            "report_data should be unchanged"
        );
        assert_eq!(
            claims.platform_data["tpm"]["nonce"].as_str().unwrap(),
            hex::encode(&nonce),
        );
    }

    #[test]
    fn test_tpm_claims_strips_trailing_nulls_from_signed_data() {
        use crate::types::{Claims, TcbInfo};

        // Simulate a nonce that was zero-padded to 64 bytes (as attest does)
        let mut padded_nonce = vec![0u8; 64];
        padded_nonce[..5].copy_from_slice(b"hello");

        let pcr_sel = &[0x03, 0x00, 0x00, 0x00];
        let pcr_digest = vec![0u8; 32];
        let tpm_msg = build_tpms_attest(&padded_nonce, pcr_sel, &pcr_digest);
        let tpm_pcrs: Vec<Vec<u8>> = (0..24).map(|_| vec![0u8; 32]).collect();

        let base_claims = Claims {
            launch_digest: "abcd".to_string(),
            report_data: vec![0xFF; 64],
            signed_data: vec![0xFF; 64],
            init_data: vec![0x00; 32],
            tcb: TcbInfo::Snp {
                bootloader: 1,
                tee: 0,
                snp: 1,
                microcode: 1,
                fmc: None,
            },
            platform_data: serde_json::json!({}),
        };

        let claims = tpm_claims(base_claims, &tpm_pcrs, &tpm_msg);

        assert_eq!(
            claims.signed_data,
            b"hello".to_vec(),
            "signed_data should have trailing nulls stripped"
        );
        // platform_data nonce should still contain the full padded value
        assert_eq!(
            claims.platform_data["tpm"]["nonce"].as_str().unwrap(),
            hex::encode(&padded_nonce),
        );
    }

    #[test]
    fn test_tpm_claims_publishes_only_signed_selection() {
        use crate::types::{Claims, TcbInfo};
        use crate::utils::sha256;

        let base_claims = Claims {
            launch_digest: "abcd".to_string(),
            report_data: vec![0xFF; 64],
            signed_data: vec![0xFF; 64],
            init_data: vec![0x00; 32],
            tcb: TcbInfo::Snp {
                bootloader: 1,
                tee: 0,
                snp: 1,
                microcode: 1,
                fmc: None,
            },
            platform_data: serde_json::json!({}),
        };
        let nonce = b"nonce".to_vec();
        let mut pcrs: Vec<Vec<u8>> = (0..24).map(|_| vec![0u8; 32]).collect();
        pcrs[0] = vec![0xaa; 32];
        pcrs[4] = vec![0xbb; 32];
        pcrs[8] = vec![0x88; 32];
        let pcr_keys = |claims: &Claims| -> Vec<String> {
            claims.platform_data["tpm"]
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.starts_with("pcr"))
                .cloned()
                .collect()
        };

        let narrow = build_tpms_attest(&nonce, &[3, 0x00, 0x01, 0x00], &sha256(&pcrs[8]));
        verify_tpm_pcrs(&narrow, &pcrs).unwrap();
        let claims = tpm_claims(base_claims.clone(), &pcrs, &narrow);
        assert_eq!(pcr_keys(&claims), ["pcr08"], "narrow selection");
        assert_eq!(claims.platform_data["tpm"]["pcr08"], hex::encode(&pcrs[8]));
        assert_eq!(claims.platform_data["tpm"]["nonce"], hex::encode(&nonce));

        let full = build_tpms_attest(&nonce, &[3, 0xFF, 0xFF, 0xFF], &sha256(&pcrs.concat()));
        verify_tpm_pcrs(&full, &pcrs).unwrap();
        let claims = tpm_claims(base_claims.clone(), &pcrs, &full);
        assert_eq!(pcr_keys(&claims).len(), 24, "full selection");
        assert_eq!(claims.platform_data["tpm"]["pcr00"], hex::encode(&pcrs[0]));

        let empty = build_tpms_attest(&nonce, &[3, 0, 0, 0], &sha256(&[]));
        let claims = tpm_claims(base_claims.clone(), &pcrs, &empty);
        assert!(pcr_keys(&claims).is_empty(), "empty selection");
        assert_eq!(claims.platform_data["tpm"]["nonce"], hex::encode(&nonce));

        let claims = tpm_claims(base_claims, &pcrs, &[]);
        assert!(pcr_keys(&claims).is_empty(), "unparsable quote");
    }

    // --- check_init_data tests ---

    /// A quote message whose signed PCR selection covers PCRs 0-8.
    fn attest_selecting_pcr8() -> Vec<u8> {
        // sizeofSelect=3, bitmap [0xFF, 0x01, 0x00]: PCRs 0-7 plus PCR 8.
        build_tpms_attest(&[0u8; 32], &[3, 0xFF, 0x01, 0x00], &[0u8; 32])
    }

    #[test]
    fn test_check_init_data_none_expected() {
        let pcrs = vec![vec![0u8; 32]; 16];
        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, None);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), None);
    }

    #[test]
    fn test_check_init_data_pcr_extend_formula() {
        // Simulate TPM PCR extend: PCR[8] = SHA256(zeros_32 || init_data_hash)
        let init_data_hash = [0xAA; 32];
        let extended = crate::utils::sha256_two(&[0u8; 32], &init_data_hash);

        let mut pcrs = vec![vec![0u8; 32]; 16];
        pcrs[8] = extended;

        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, Some(&init_data_hash));
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), Some(true));
    }

    #[test]
    fn test_check_init_data_raw_hash_mismatch() {
        // If PCR[8] contains the raw hash (not extended), it should NOT match.
        let init_data_hash = [0xBB; 32];

        let mut pcrs = vec![vec![0u8; 32]; 16];
        pcrs[8] = init_data_hash.to_vec(); // raw, not extended

        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, Some(&init_data_hash));
        assert_eq!(
            result.unwrap(),
            Some(false),
            "raw hash should not match extended PCR value"
        );
    }

    #[test]
    fn test_check_init_data_wrong_hash() {
        let init_data_hash = [0xCC; 32];
        let wrong_hash = [0xDD; 32];
        let extended = crate::utils::sha256_two(&[0u8; 32], &wrong_hash);

        let mut pcrs = vec![vec![0u8; 32]; 16];
        pcrs[8] = extended;

        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, Some(&init_data_hash));
        assert_eq!(result.unwrap(), Some(false));
    }

    #[test]
    fn test_check_init_data_wrong_length() {
        let pcrs = vec![vec![0u8; 32]; 16];
        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, Some(&[0u8; 16]));
        assert!(result.is_err(), "non-32-byte hash should be rejected");
    }

    #[test]
    fn test_check_init_data_too_few_pcrs() {
        let pcrs = vec![vec![0u8; 32]; 8]; // only PCR[0..7]
        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, Some(&[0u8; 32]));
        assert!(result.is_err(), "should fail with too few PCRs");
    }

    /// Regression PoC: an unselected `PCR[8]` must never be trusted.
    ///
    /// An attacker on a genuine Azure CVM issues a real AK-signed TPM2_Quote
    /// whose selection excludes PCR 8, then appends a forged
    /// pcrs[8] = SHA-256(0^32 || attacker_init_data). verify_tpm_pcrs passes
    /// (it only hashes the selected PCRs), so before this fix check_init_data
    /// reported InitDataMatch=true for init-data the TEE never measured.
    #[test]
    fn test_check_init_data_rejects_unselected_pcr8() {
        let attacker_init_data = [0x42; 32];
        let forged = crate::utils::sha256_two(&[0u8; 32], &attacker_init_data);

        let mut pcrs = vec![vec![0u8; 32]; 24];
        pcrs[8] = forged;

        // The quote is genuine and internally consistent: its selection covers
        // PCRs 0-7, whose values are untouched, so the PCR digest check passes.
        let mut pcr_concat = Vec::new();
        for pcr in pcrs.iter().take(8) {
            pcr_concat.extend_from_slice(pcr);
        }
        let digest = crate::utils::sha256(&pcr_concat);
        let msg = build_tpms_attest(&[0u8; 32], &[3, 0xFF, 0x00, 0x00], &digest);

        assert!(
            verify_tpm_pcrs(&msg, &pcrs).is_ok(),
            "precondition: the quote's own PCR digest must verify, so that the \
             only thing standing between the forged PCR[8] and a true result is \
             the selection-membership check"
        );

        let result = check_init_data(&msg, &pcrs, Some(&attacker_init_data));
        assert_eq!(
            result.unwrap(),
            Some(false),
            "PCR[8] outside the signed selection is unauthenticated and must be \
             reported as a mismatch, never as a match"
        );
    }

    /// The same forged value is accepted once PCR 8 is genuinely in the signed
    /// selection — confirming the test above fails for the right reason.
    #[test]
    fn test_check_init_data_accepts_selected_pcr8() {
        let init_data = [0x42; 32];
        let extended = crate::utils::sha256_two(&[0u8; 32], &init_data);

        let mut pcrs = vec![vec![0u8; 32]; 24];
        pcrs[8] = extended;

        let result = check_init_data(&attest_selecting_pcr8(), &pcrs, Some(&init_data));
        assert_eq!(result.unwrap(), Some(true));
    }

    // --- check_pcrs tests (real Azure TDX vTPM quote from a confos v0.1.2 boot) ---

    /// PCR values confos predicts from the image build; this boot measured them.
    const CONFOS_PCR4: &str = "01a877a78619b163df80fb2cc469de09a74682efcc19b282e211285719cfa51a";
    const CONFOS_PCR9: &str = "aabf3cb9ccf46c2742a0358c5d8d6466c8b7798584dc985ba7dd1b417cd0c0a9";
    const CONFOS_PCR11: &str = "bb522ef6ca6baa0497820cc06c22c3c2ba9ec0c9055c00b758a05172b5ff3921";

    /// Load the real quote and check it the way az-tdx/az-snp verify does
    /// before `check_pcrs`: AK signature, then PCR digest.
    fn confos_quote() -> (Vec<u8>, Vec<Vec<u8>>) {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../test_data/az_tdx/confos-boot-evidence.json"
        ))
        .unwrap();
        let quote: TpmQuote = serde_json::from_value(fixture["tpm_quote"].clone()).unwrap();
        let hcl_bytes =
            crate::utils::decode_base64url(fixture["hcl_report"].as_str().unwrap()).unwrap();
        let hcl = parse_hcl_report(&hcl_bytes).unwrap();
        let (sig, msg, pcrs) = decode_tpm_quote(&quote).unwrap();
        verify_tpm_signature(&sig, &msg, &hcl.var_data).unwrap();
        verify_tpm_pcrs(&msg, &pcrs).unwrap();
        (msg, pcrs)
    }

    fn pins(entries: &[(u8, &str)]) -> BTreeMap<u8, [u8; 32]> {
        entries
            .iter()
            .map(|&(i, h)| (i, hex::decode(h).unwrap().try_into().unwrap()))
            .collect()
    }

    #[test]
    fn test_check_pcrs_against_real_quote() {
        let (msg, pcrs) = confos_quote();
        assert_eq!(check_pcrs(&msg, &pcrs, &BTreeMap::new()).unwrap(), None);

        let mut expected = pins(&[(4, CONFOS_PCR4), (9, CONFOS_PCR9), (11, CONFOS_PCR11)]);
        assert_eq!(check_pcrs(&msg, &pcrs, &expected).unwrap(), Some(true));

        expected.get_mut(&9).unwrap()[0] ^= 0x01;
        assert_eq!(check_pcrs(&msg, &pcrs, &expected).unwrap(), Some(false));
    }

    /// The real quote selects PCRs 0-23. A pin on PCR 24 is not covered by the
    /// signature, so a value appended to the attacker-supplied `pcrs` array must
    /// not count, even though the quote still verifies.
    #[test]
    fn test_check_pcrs_rejects_out_of_range_pin_real_quote() {
        let (msg, mut pcrs) = confos_quote();
        let forged = [0x42u8; 32];
        pcrs.push(forged.to_vec());
        assert!(verify_tpm_pcrs(&msg, &pcrs).is_ok());

        let mut expected = pins(&[(4, CONFOS_PCR4)]);
        expected.insert(24, forged);
        assert!(matches!(
            check_pcrs(&msg, &pcrs, &expected),
            Err(AttestationError::InvalidParams(_))
        ));
    }

    /// Same rule for an in-range index: a genuine quote that selects only PCRs
    /// 0-7, with `pcrs[11]` edited to equal the pin.
    #[test]
    fn test_check_pcrs_rejects_unselected_pcr_edited_to_pin() {
        let pin = pins(&[(11, CONFOS_PCR11)]);
        let mut pcrs = vec![vec![0u8; 32]; 24];
        pcrs[11] = pin[&11].to_vec();
        let digest = crate::utils::sha256(&pcrs[..8].concat());
        let msg = build_tpms_attest(&[0u8; 32], &[3, 0xFF, 0x00, 0x00], &digest);
        assert!(verify_tpm_pcrs(&msg, &pcrs).is_ok());

        assert_eq!(check_pcrs(&msg, &pcrs, &pin).unwrap(), Some(false));
    }

    #[test]
    fn test_check_pcrs_requires_a_sha256_quote() {
        let pin = BTreeMap::from([(0u8, [0u8; 32])]);
        let pcrs = vec![vec![0u8; 32]; 3];
        let quote = build_tpms_attest(&[0u8; 32], &[3, 0x07, 0x00, 0x00], &[0xBB; 32]);
        assert!(check_pcrs(&quote, &pcrs, &pin).is_ok());

        let mut certify = quote.clone();
        certify[4..6].copy_from_slice(&0x8017u16.to_be_bytes());
        let mut sha1_bank = quote.clone();
        let alg = 4 + 2 + 2 + 2 + 32 + 17 + 8 + 4;
        sha1_bank[alg..alg + 2].copy_from_slice(&0x0004u16.to_be_bytes());
        for msg in [certify, sha1_bank] {
            assert!(matches!(
                check_pcrs(&msg, &pcrs, &pin),
                Err(AttestationError::QuoteParseFailed(_))
            ));
        }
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
    fn test_bad_magic_rejected_by_quote_parsers() {
        let pcrs = vec![vec![0x11u8; 32]; 24];
        let digest = sha256(&pcrs.concat());
        let valid = build_tpms_attest(&digest, ALL_24_PCRS_SELECTION, &digest);
        let pin = BTreeMap::from([(0u8, [0x11u8; 32])]);

        for bad_magic in [0x0000_0000u32, 0xFF54_4346u32] {
            let mut forged = valid.clone();
            forged[0..4].copy_from_slice(&bad_magic.to_be_bytes());
            assert!(matches!(
                extract_tpm_nonce(&forged),
                Err(AttestationError::QuoteParseFailed(_))
            ));
            assert!(matches!(
                parse_quote_info(&forged),
                Err(AttestationError::QuoteParseFailed(_))
            ));
            assert!(matches!(
                verify_tpm_pcrs(&forged, &pcrs),
                Err(AttestationError::QuoteParseFailed(_))
            ));
            assert!(matches!(
                check_pcrs(&forged, &pcrs, &pin),
                Err(AttestationError::QuoteParseFailed(_))
            ));
            assert!(matches!(
                check_init_data(&forged, &pcrs, Some(&[0x55u8; 32])),
                Err(AttestationError::QuoteParseFailed(_))
            ));
        }

        let mut with_trailing = valid.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            parse_quote_info(&with_trailing),
            Err(AttestationError::QuoteParseFailed(_))
        ));

        let count_offset = 4 + 2 + 2 + 2 + 32 + TPM_CLOCK_INFO_SIZE + TPM_FIRMWARE_VERSION_SIZE;
        for bad_count in [0u32, 2u32] {
            let mut bad_sel = valid.clone();
            bad_sel[count_offset..count_offset + 4].copy_from_slice(&bad_count.to_be_bytes());
            assert!(matches!(
                parse_quote_info(&bad_sel),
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
        let hcl = build_hcl_report(&[0u8; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_TDX, &var_data);
        HclVarData::parse_tdx(&hcl)
            .unwrap()
            .verify_tpm_quote(&quote)
            .unwrap()
            .bind_to_tee(&sha256(&var_data))
            .unwrap()
    }

    #[test]
    fn test_hcl_var_data_parse_enforces_report_type() {
        let snp_hcl = build_hcl_report(&[0x11; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_SNP, b"{}");
        let tdx_hcl = build_hcl_report(&[0x22; HCL_TEE_REPORT_SIZE], HCL_REPORT_TYPE_TDX, b"{}");
        let unknown_hcl = build_hcl_report(&[0x33; HCL_TEE_REPORT_SIZE], 99, b"{}");

        let (tee, var_data) = HclVarData::parse_snp(&snp_hcl).unwrap();
        assert_eq!(tee, vec![0x11; HCL_TEE_REPORT_SIZE]);
        assert_eq!(var_data.0, b"{}");
        assert_eq!(HclVarData::parse_tdx(&tdx_hcl).unwrap().0, b"{}");

        for err in [
            HclVarData::parse_tdx(&snp_hcl).err(),
            HclVarData::parse_snp(&tdx_hcl).err(),
            HclVarData::parse_snp(&unknown_hcl).err(),
            HclVarData::parse_tdx(&unknown_hcl).err(),
        ] {
            assert!(matches!(err, Some(AttestationError::QuoteParseFailed(_))));
        }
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
        let hcl = build_hcl_report(
            &[0; HCL_TEE_REPORT_SIZE],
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

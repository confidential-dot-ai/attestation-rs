//! DCAP (Data Center Attestation Primitives) chain verification for TDX quotes.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use der::Decode;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use scroll::Pread;
use sha2::{Digest, Sha256};
use x509_parser::der_parser::ber::{BerObject, BerObjectContent};
use x509_parser::der_parser::der::parse_der_sequence;
use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

use crate::error::{AttestationError, Result};
use crate::types::{DcapVerificationStatus, TdxTcbStatus};

use super::verify::{QuoteVersion, QUOTE_HEADER_SIZE, REPORT_BODY_SIZE};

/// Intel SGX Root CA public key (ECDSA P-256, uncompressed SEC1).
///
/// This is the trust anchor for all DCAP attestation. Every legitimate
/// PCK certificate chain terminates at this root key.
const INTEL_SGX_ROOT_CA_PUB_DER: &[u8] = &[
    0x04, // SEC1 uncompressed point prefix
    // X coordinate (32 bytes)
    0x0b, 0xa9, 0xc4, 0xc0, 0xc0, 0xc8, 0x61, 0x93, 0xa3, 0xfe, 0x23, 0xd6, 0xb0, 0x2c, 0xda, 0x10,
    0xa8, 0xbb, 0xd4, 0xe8, 0x8e, 0x48, 0xb4, 0x45, 0x85, 0x61, 0xa3, 0x6e, 0x70, 0x55, 0x25, 0xf5,
    // Y coordinate (32 bytes)
    0x67, 0x91, 0x8e, 0x2e, 0xdc, 0x88, 0xe4, 0x0d, 0x86, 0x0b, 0xd0, 0xcc, 0x4e, 0xe2, 0x6a, 0xac,
    0xc9, 0x88, 0xe5, 0x05, 0xa9, 0x53, 0x55, 0x8c, 0x45, 0x3f, 0x6b, 0x09, 0x04, 0xae, 0x73, 0x94,
];

/// The Intel SGX Root CA certificate, from
/// <https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer>.
/// Its key is [`INTEL_SGX_ROOT_CA_PUB_DER`]; it issues the Root CA CRL.
pub(crate) const INTEL_SGX_ROOT_CA: &[u8] = include_bytes!("../../../certs/intel/sgx-root-ca.der");

/// QE (Quoting Enclave) report body size in bytes.
const QE_REPORT_BODY_SIZE: usize = 384;

/// Cert data type: ECDSA signature aux data (contains QE report + nested cert chain).
const CERT_DATA_TYPE_ECDSA_SIG_AUX: u16 = 6;

/// Cert data type: PCK certificate chain (PEM-encoded leaf + intermediate + root).
const CERT_DATA_TYPE_PCK_CHAIN: u16 = 5;

/// Parsed auth data from a TDX quote (v4+).
pub struct QuoteAuthData<'a> {
    /// ECDSA P-256 attestation public key (64 bytes: X || Y)
    pub attestation_pub_key: &'a [u8],
    /// QE report body (384 bytes)
    pub qe_report_body: &'a [u8],
    /// QE report ECDSA P-256 signature (64 bytes)
    pub qe_report_signature: &'a [u8],
    /// QE authentication data (variable length)
    pub qe_auth_data: &'a [u8],
    /// PEM-encoded PCK certificate chain
    pub pck_cert_chain_pem: &'a [u8],
}

/// Parse the full auth data section from a TDX quote.
///
/// Layout for v4+:
/// ```text
/// [body_end + 0]:  sig_data_len (4 bytes LE)
/// [body_end + 4]:  ECDSA signature (64 bytes) — already verified by verify_quote_signature
/// [body_end + 68]: attestation public key (64 bytes)
/// [body_end + 132]: cert_data_type (2 bytes LE) — must be 6 (EcdsaSigAuxData)
/// [body_end + 134]: cert_data_size (4 bytes LE)
/// [body_end + 138]: cert_data contents:
///     [+0]:   QE report body (384 bytes)
///     [+384]: QE report signature (64 bytes)
///     [+448]: qe_auth_data_size (2 bytes LE)
///     [+450]: qe_auth_data (variable)
///     [+450+auth_size]: nested cert_data_type (2 bytes LE) — must be 5 (PckCertChain)
///     [+452+auth_size]: nested cert_data_size (4 bytes LE)
///     [+456+auth_size]: PEM cert chain data
/// ```
pub fn parse_auth_data<'a>(quote_bytes: &'a [u8], body_end: usize) -> Result<QuoteAuthData<'a>> {
    let err = |msg: String| AttestationError::QuoteParseFailed(msg);

    let auth_bytes = quote_bytes
        .get(body_end..)
        .ok_or_else(|| err("quote too short for auth data".into()))?;

    // Skip past sig_data_len(4) + signature(64)
    let attest_key_offset = 4 + 64;
    if auth_bytes.len() < attest_key_offset + 64 {
        return Err(err("quote too short for attestation key".into()));
    }
    let attestation_pub_key = &auth_bytes[attest_key_offset..attest_key_offset + 64];

    // Read outer cert_data header (type 6)
    let cert_type_offset = attest_key_offset + 64;
    if auth_bytes.len() < cert_type_offset + 6 {
        return Err(err("quote too short for cert data header".into()));
    }
    let cert_data_type = auth_bytes
        .pread_with::<u16>(cert_type_offset, scroll::LE)
        .map_err(|e| err(format!("cert_data_type: {e}")))?;
    if cert_data_type != CERT_DATA_TYPE_ECDSA_SIG_AUX {
        return Err(err(format!(
            "expected cert_data_type {CERT_DATA_TYPE_ECDSA_SIG_AUX} (EcdsaSigAuxData), got {cert_data_type}"
        )));
    }
    let cert_data_size = auth_bytes
        .pread_with::<u32>(cert_type_offset + 2, scroll::LE)
        .map_err(|e| err(format!("cert_data_size: {e}")))? as usize;

    let cert_data_start = cert_type_offset + 6;
    let cert_data = bytes_at(auth_bytes, cert_data_start, cert_data_size).ok_or_else(|| {
        err(format!(
            "quote too short for cert data: need {} bytes at offset {}, have {}",
            cert_data_size,
            body_end + cert_data_start,
            quote_bytes.len()
        ))
    })?;

    // Parse QE report body (384 bytes)
    if cert_data.len() < QE_REPORT_BODY_SIZE + 64 {
        return Err(err("cert data too short for QE report + signature".into()));
    }
    let qe_report_body = &cert_data[..QE_REPORT_BODY_SIZE];
    let qe_report_signature = &cert_data[QE_REPORT_BODY_SIZE..QE_REPORT_BODY_SIZE + 64];

    // Parse QE auth data
    let auth_size_offset = QE_REPORT_BODY_SIZE + 64;
    if cert_data.len() < auth_size_offset + 2 {
        return Err(err("cert data too short for qe_auth_data_size".into()));
    }
    let qe_auth_data_size = cert_data
        .pread_with::<u16>(auth_size_offset, scroll::LE)
        .map_err(|e| err(format!("qe_auth_data_size: {e}")))? as usize;

    let qe_auth_data_start = auth_size_offset + 2;
    if cert_data.len() < qe_auth_data_start + qe_auth_data_size {
        return Err(err("cert data too short for qe_auth_data".into()));
    }
    let qe_auth_data = &cert_data[qe_auth_data_start..qe_auth_data_start + qe_auth_data_size];

    // Parse nested cert data (type 5 = PckCertChain)
    let nested_offset = qe_auth_data_start + qe_auth_data_size;
    if cert_data.len() < nested_offset + 6 {
        return Err(err("cert data too short for nested cert data header".into()));
    }
    let nested_type = cert_data
        .pread_with::<u16>(nested_offset, scroll::LE)
        .map_err(|e| err(format!("nested cert_data_type: {e}")))?;
    if nested_type != CERT_DATA_TYPE_PCK_CHAIN {
        return Err(err(format!(
            "expected nested cert_data_type {CERT_DATA_TYPE_PCK_CHAIN} (PckCertChain), got {nested_type}"
        )));
    }
    let nested_size = cert_data
        .pread_with::<u32>(nested_offset + 2, scroll::LE)
        .map_err(|e| err(format!("nested cert_data_size: {e}")))? as usize;

    let pem_start = nested_offset + 6;
    let pck_cert_chain_pem = bytes_at(cert_data, pem_start, nested_size)
        .ok_or_else(|| err("cert data too short for PEM cert chain".into()))?;

    Ok(QuoteAuthData {
        attestation_pub_key,
        qe_report_body,
        qe_report_signature,
        qe_auth_data,
        pck_cert_chain_pem,
    })
}

/// Verify that the attestation key is bound into the QE report.
///
/// The QE report's user_report_data must equal:
///   SHA-256(attestation_pub_key || qe_auth_data) || 32 zero bytes
pub fn verify_qe_report_binding(auth_data: &QuoteAuthData) -> Result<()> {
    let mut hasher = Sha256::new();
    hasher.update(auth_data.attestation_pub_key);
    hasher.update(auth_data.qe_auth_data);
    let digest = hasher.finalize();

    // user_report_data is at offset 320 in the QE report body (64 bytes)
    let user_report_data = &auth_data.qe_report_body[320..384];

    // First 32 bytes must match the hash
    if !crate::utils::constant_time_eq(&user_report_data[..32], &digest) {
        return Err(AttestationError::SignatureVerificationFailed(
            "QE report binding failed: SHA-256(attest_key || auth_data) != report_data[0:32]"
                .into(),
        ));
    }

    // Last 32 bytes must be zero
    if user_report_data[32..64].iter().any(|&b| b != 0) {
        return Err(AttestationError::SignatureVerificationFailed(
            "QE report binding failed: report_data[32:64] is not zero-padded".into(),
        ));
    }

    Ok(())
}

/// Verify the QE report signature using the PCK leaf certificate's public key.
///
/// The PCK leaf cert signs the 384-byte QE report body with ECDSA P-256.
pub fn verify_qe_report_signature(
    auth_data: &QuoteAuthData,
    pck_pub_key: &VerifyingKey,
) -> Result<()> {
    let sig = Signature::from_slice(auth_data.qe_report_signature).map_err(|e| {
        AttestationError::SignatureVerificationFailed(format!("QE report signature parse: {e}"))
    })?;

    pck_pub_key
        .verify(auth_data.qe_report_body, &sig)
        .map_err(|e| {
            AttestationError::SignatureVerificationFailed(format!(
                "QE report signature verification: {e}"
            ))
        })
}

/// Validate the PCK certificate chain and return the PCK leaf's public key.
///
/// Expects a PEM blob with 3 certificates:
///   `[0]` PCK leaf cert
///   `[1]` PCK Platform CA (intermediate)
///   `[2]` Intel SGX Root CA
///
/// Validates:
///   - Root CA public key matches hardcoded Intel trust anchor
///   - Root CA self-signs correctly
///   - Intermediate is signed by Root CA
///   - Leaf is signed by Intermediate
///
/// Returns the PCK leaf's ECDSA P-256 public key for QE report signature verification.
pub fn verify_pck_cert_chain(pem_data: &[u8], now: i64) -> Result<VerifyingKey> {
    let pem_str = std::str::from_utf8(pem_data).map_err(|e| {
        AttestationError::CertChainError(format!("PEM data is not valid UTF-8: {e}"))
    })?;

    // Split PEM into individual DER-encoded certificates
    let der_certs = split_pem_to_der(pem_str)?;

    if der_certs.len() < 3 {
        return Err(AttestationError::CertChainError(format!(
            "expected at least 3 certificates in PCK chain, got {}",
            der_certs.len()
        )));
    }

    // Parse certificates to extract TBS data and public keys
    let leaf_cert = parse_x509_cert(&der_certs[0], "PCK leaf")?;
    let intermediate_cert = parse_x509_cert(&der_certs[1], "PCK Platform CA")?;
    let root_cert = parse_x509_cert(&der_certs[2], "Intel SGX Root CA")?;

    // Step 1: Verify Root CA public key matches hardcoded Intel key
    let root_pub_key = extract_p256_pub_key(&root_cert.pub_key_bytes, "Root CA")?;
    let intel_root_key = VerifyingKey::from_sec1_bytes(INTEL_SGX_ROOT_CA_PUB_DER)
        .map_err(|e| AttestationError::CertChainError(format!("Intel Root CA key parse: {e}")))?;

    if root_pub_key.to_encoded_point(false) != intel_root_key.to_encoded_point(false) {
        return Err(AttestationError::CertChainError(
            "Root CA public key does not match Intel SGX Root CA".into(),
        ));
    }

    // Step 2: Verify Root CA self-signature (a test checks the bundled one)
    if der_certs[2] != INTEL_SGX_ROOT_CA {
        verify_cert_signature(&root_cert, &root_pub_key, "Root CA self-signature")?;
    }

    // Step 3: Verify Intermediate is signed by Root CA
    let intermediate_pub_key =
        extract_p256_pub_key(&intermediate_cert.pub_key_bytes, "Intermediate CA")?;
    verify_cert_signature(&intermediate_cert, &root_pub_key, "Intermediate cert")?;

    // Step 4: Verify Leaf is signed by Intermediate
    verify_cert_signature(&leaf_cert, &intermediate_pub_key, "PCK leaf cert")?;

    // Step 5: Verify certificate validity periods
    for (der, label) in [
        (&der_certs[0], "PCK leaf"),
        (&der_certs[1], "PCK Platform CA"),
        (&der_certs[2], "Intel SGX Root CA"),
    ] {
        verify_cert_validity_period(der, label, now)?;
    }

    extract_p256_pub_key(&leaf_cert.pub_key_bytes, "PCK leaf")
}

/// Validate a 2-cert signing chain (Signing Cert → Root CA) and return
/// the signing certificate's ECDSA P-256 public key.
///
/// Used for verifying Intel's ECDSA signatures on TCB Info and QE Identity
/// JSON. The signing chain is obtained from Intel PCS response headers
/// (`TCB-Info-Issuer-Chain` / `SGX-Enclave-Identity-Issuer-Chain`).
///
/// Validates:
///   - Root CA public key matches hardcoded Intel trust anchor
///   - Root CA self-signs correctly
///   - Signing cert is signed by Root CA and its common name is `signer`
///   - Both certificates are within their validity periods
pub fn verify_signing_cert_chain(pem_data: &[u8], now: i64, signer: &str) -> Result<VerifyingKey> {
    let pem_str = std::str::from_utf8(pem_data).map_err(|e| {
        AttestationError::CertChainError(format!("signing chain PEM not UTF-8: {e}"))
    })?;

    let mut der_certs = split_pem_to_der(pem_str)?;

    // A chain of only the signing certificate (as attached to evidence):
    // the bundled root completes it, after the signing certificate, and its
    // key is checked against the pin as a sent root's would be.
    if der_certs.len() == 1 {
        der_certs.push(INTEL_SGX_ROOT_CA.to_vec());
    }
    if der_certs.len() < 2 {
        return Err(AttestationError::CertChainError(format!(
            "expected at least 2 certificates in signing chain, got {}",
            der_certs.len()
        )));
    }

    let signing_cert = parse_x509_cert(&der_certs[0], "TCB Signing")?;
    let root_cert = parse_x509_cert(&der_certs[1], "Intel SGX Root CA")?;

    // Verify Root CA public key matches hardcoded Intel key
    let root_pub_key = extract_p256_pub_key(&root_cert.pub_key_bytes, "Root CA")?;
    let intel_root_key = VerifyingKey::from_sec1_bytes(INTEL_SGX_ROOT_CA_PUB_DER)
        .map_err(|e| AttestationError::CertChainError(format!("Intel Root CA key parse: {e}")))?;

    if root_pub_key.to_encoded_point(false) != intel_root_key.to_encoded_point(false) {
        return Err(AttestationError::CertChainError(
            "signing chain Root CA public key does not match Intel SGX Root CA".into(),
        ));
    }

    // Verify Root CA self-signature (a test checks the bundled one)
    if der_certs[1] != INTEL_SGX_ROOT_CA {
        verify_cert_signature(&root_cert, &root_pub_key, "signing chain Root CA")?;
    }

    // Verify signing cert is signed by Root CA
    verify_cert_signature(&signing_cert, &root_pub_key, "TCB Signing cert")?;
    check_signer(&der_certs[0], signer)?;

    // Verify validity periods
    for (der, label) in [
        (&der_certs[0], "TCB Signing"),
        (&der_certs[1], "Intel SGX Root CA"),
    ] {
        verify_cert_validity_period(der, label, now)?;
    }

    extract_p256_pub_key(&signing_cert.pub_key_bytes, "TCB Signing")
}

/// The Intel certificate that signs TCB Info and QE Identity.
pub const TCB_SIGNING: &str = "Intel SGX TCB Signing";

/// Refuse a signing certificate whose common name is not `signer`: any
/// certificate under the Intel root would otherwise do, including a single
/// CPU's PCK certificate.
fn check_signer(der: &[u8], signer: &str) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| AttestationError::CertChainError(format!("signer x509 parse: {e}")))?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok());
    if cn != Some(signer) {
        return Err(AttestationError::CertChainError(format!(
            "signer is {cn:?}, not {signer}"
        )));
    }
    Ok(())
}

/// Minimal X.509 certificate data needed for chain verification.
struct CertData {
    /// Raw TBS (To-Be-Signed) certificate bytes (the signed content)
    tbs_bytes: Vec<u8>,
    /// ECDSA signature on the TBS data
    signature_bytes: Vec<u8>,
    /// Subject public key bytes (SEC1 encoded)
    pub_key_bytes: Vec<u8>,
}

/// Parse a DER-encoded X.509 certificate and extract the fields we need.
fn parse_x509_cert(der: &[u8], label: &str) -> Result<CertData> {
    // X.509 Certificate structure (DER/ASN.1):
    //   SEQUENCE {
    //     tbsCertificate      TBSCertificate,        -- SEQUENCE
    //     signatureAlgorithm  AlgorithmIdentifier,   -- SEQUENCE
    //     signatureValue      BIT STRING
    //   }
    //
    // We need:
    //   - The raw bytes of tbsCertificate (for signature verification)
    //   - The signatureValue (the actual ECDSA signature)
    //   - The subjectPublicKeyInfo from tbsCertificate

    let cert = x509_cert::Certificate::from_der(der)
        .map_err(|e| AttestationError::CertChainError(format!("{label} cert DER parse: {e}")))?;

    // Extract TBS bytes: re-encode the TBS certificate to DER
    let tbs_bytes = der::Encode::to_der(&cert.tbs_certificate)
        .map_err(|e| AttestationError::CertChainError(format!("{label} TBS DER encode: {e}")))?;

    // Extract signature bytes (strip leading zero byte if present for ASN.1 BIT STRING)
    let sig_bits = cert.signature.raw_bytes();
    let signature_bytes = sig_bits.to_vec();

    // Extract subject public key bytes
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let pub_key_raw = spki.subject_public_key.raw_bytes();
    let pub_key_bytes = pub_key_raw.to_vec();

    Ok(CertData {
        tbs_bytes,
        signature_bytes,
        pub_key_bytes,
    })
}

/// Extract a P-256 verifying key from SEC1-encoded public key bytes.
fn extract_p256_pub_key(pub_key_bytes: &[u8], label: &str) -> Result<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(pub_key_bytes)
        .map_err(|e| AttestationError::CertChainError(format!("{label} public key parse: {e}")))
}

/// Verify a certificate's signature using the issuer's public key.
fn verify_cert_signature(cert: &CertData, issuer_key: &VerifyingKey, label: &str) -> Result<()> {
    // The signature in X.509 is DER-encoded (ASN.1 SEQUENCE of two INTEGERs)
    let sig = Signature::from_der(&cert.signature_bytes)
        .map_err(|e| AttestationError::CertChainError(format!("{label} signature parse: {e}")))?;

    issuer_key.verify(&cert.tbs_bytes, &sig).map_err(|e| {
        AttestationError::CertChainError(format!("{label} signature verification: {e}"))
    })
}

/// Verify a certificate's validity period (NotBefore/NotAfter) at `now` (Unix seconds).
pub(super) fn verify_cert_validity_period(der: &[u8], label: &str, now: i64) -> Result<()> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| {
        AttestationError::CertChainError(format!("{label} x509 parse for validity: {e}"))
    })?;

    let validity = cert.validity();
    let now = crate::utils::asn1_time(now)?;

    if now < validity.not_before {
        return Err(AttestationError::CertChainError(format!(
            "{} certificate is not yet valid (notBefore: {})",
            label, validity.not_before
        )));
    }
    if now > validity.not_after {
        return Err(AttestationError::CertChainError(format!(
            "{} certificate has expired (notAfter: {})",
            label, validity.not_after
        )));
    }

    Ok(())
}

/// Parse a PEM-encoded certificate chain into individual DER-encoded blobs.
///
/// Use this to preparse PEM data once, then pass the result to `_from_der`
/// variants of functions like [`extract_fmspc_from_pck_der`],
/// [`determine_ca_type_from_der`], etc.
pub fn parse_pem_to_der(pem_data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let pem_str = std::str::from_utf8(pem_data)
        .map_err(|e| AttestationError::CertChainError(format!("PEM not UTF-8: {e}")))?;
    split_pem_to_der(pem_str)
}

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";
const MAX_PEM_CERTS: usize = 16;

/// Split a PEM string into individual DER-encoded certificate blobs.
fn split_pem_to_der(pem_str: &str) -> Result<Vec<Vec<u8>>> {
    let mut certs = Vec::new();
    let mut current: Option<String> = None;

    for line in pem_str.trim_end_matches(['\0', '\r', '\n']).lines() {
        if line == PEM_CERT_BEGIN {
            if current.is_some() {
                return Err(AttestationError::CertChainError(
                    "nested BEGIN CERTIFICATE marker in PEM data".into(),
                ));
            }
            if certs.len() >= MAX_PEM_CERTS {
                return Err(AttestationError::CertChainError(format!(
                    "PEM certificate chain exceeds {MAX_PEM_CERTS} certificates"
                )));
            }
            current = Some(String::new());
        } else if line == PEM_CERT_END {
            let Some(encoded) = current.take() else {
                return Err(AttestationError::CertChainError(
                    "unexpected END CERTIFICATE marker in PEM data".into(),
                ));
            };
            if encoded.is_empty() {
                return Err(AttestationError::CertChainError(
                    "empty certificate block in PEM data".into(),
                ));
            }
            let der = BASE64
                .decode(&encoded)
                .map_err(|e| AttestationError::CertChainError(format!("PEM base64 decode: {e}")))?;
            certs.push(der);
        } else if line.contains("-----")
            && (line.contains("BEGIN CERTIFICATE") || line.contains("END CERTIFICATE"))
        {
            return Err(AttestationError::CertChainError(
                "malformed certificate boundary line in PEM data".into(),
            ));
        } else if let Some(buf) = &mut current {
            buf.push_str(line.trim());
        }
    }

    if current.is_some() {
        return Err(AttestationError::CertChainError(
            "unclosed BEGIN CERTIFICATE marker in PEM data".into(),
        ));
    }

    if certs.is_empty() {
        return Err(AttestationError::CertChainError(
            "PEM data contains no certificate blocks".into(),
        ));
    }

    Ok(certs)
}

/// Compute where the quote body ends (i.e., where auth data begins).
pub fn compute_body_end(quote_bytes: &[u8], quote_version: QuoteVersion) -> Result<usize> {
    match quote_version {
        QuoteVersion::V4 => Ok(QUOTE_HEADER_SIZE + REPORT_BODY_SIZE),
        QuoteVersion::V5Tdx10 | QuoteVersion::V5Tdx15 => {
            let body_size = quote_bytes
                .pread_with::<u32>(QUOTE_HEADER_SIZE + 2, scroll::LE)
                .map_err(|e| AttestationError::QuoteParseFailed(format!("v5 body size: {e}")))?
                as usize;
            (QUOTE_HEADER_SIZE + 6)
                .checked_add(body_size)
                .ok_or_else(|| AttestationError::QuoteParseFailed("v5 body size overflows".into()))
        }
    }
}

/// The `len` bytes of `data` from `start`, or `None` when `data` is shorter.
pub(super) fn bytes_at(data: &[u8], start: usize, len: usize) -> Option<&[u8]> {
    data.get(start..)?.get(..len)
}

/// Run the full DCAP chain verification on a TDX quote.
///
/// This is a convenience function that runs all Phase 1 DCAP checks:
/// 1. Parse auth data from the quote
/// 2. Validate PCK certificate chain to Intel Root CA
/// 3. Verify QE report signature with PCK leaf key
/// 4. Verify QE report binding (attestation key bound into QE report)
///
/// Revocation is collateral, checked separately (Intel's PCK and Root CA CRLs).
pub fn verify_dcap_chain(quote_bytes: &[u8], quote_version: QuoteVersion, now: i64) -> Result<()> {
    let body_end = compute_body_end(quote_bytes, quote_version)?;
    let auth = parse_auth_data(quote_bytes, body_end)?;
    let pck_pub_key = verify_pck_cert_chain(auth.pck_cert_chain_pem, now)?;
    verify_qe_report_signature(&auth, &pck_pub_key)?;
    verify_qe_report_binding(&auth)
}

// ---------------------------------------------------------------------------
// Phase 2: TCB status evaluation, FMSPC extraction, CRL checking
// ---------------------------------------------------------------------------

/// SGX Extensions OID: 1.2.840.113741.1.13.1
const SGX_EXTENSIONS_OID: &[u64] = &[1, 2, 840, 113741, 1, 13, 1];

const TCB_OID: &[u64] = &[1, 2, 840, 113741, 1, 13, 1, 2];
const PCE_ID_OID: &[u64] = &[1, 2, 840, 113741, 1, 13, 1, 3];

/// FMSPC OID: 1.2.840.113741.1.13.1.4
const FMSPC_OID: &[u64] = &[1, 2, 840, 113741, 1, 13, 1, 4];

/// Extract the FMSPC (Family-Model-Stepping-Platform-CustomSKU) from a PCK
/// chain: a 6-byte value in the leaf's SGX extensions (OID
/// 1.2.840.113741.1.13.1.4) that names the platform's TCB Info.
pub fn extract_fmspc_from_pck_der(der_certs: &[Vec<u8>]) -> Result<crate::collateral::Fmspc> {
    PckExtension::of(der_certs).map(|extension| extension.fmspc)
}

pub(super) struct PckExtension {
    pub(super) fmspc: crate::collateral::Fmspc,
    pce_id: [u8; 2],
    sgx_tcb_svns: [u8; 16],
    pce_svn: u16,
}

impl PckExtension {
    pub(super) fn of(der_certs: &[Vec<u8>]) -> Result<Self> {
        let leaf = der_certs
            .first()
            .ok_or_else(|| AttestationError::CertChainError("empty PCK chain".into()))?;
        let (_, cert) = X509Certificate::from_der(leaf)
            .map_err(|e| AttestationError::CertChainError(format!("PCK leaf x509 parse: {e}")))?;
        let sgx = oid(SGX_EXTENSIONS_OID)?;
        let extension = cert
            .extensions()
            .iter()
            .find(|ext| ext.oid == sgx)
            .ok_or_else(|| {
                AttestationError::CertChainError("missing SGX extension in PCK leaf".into())
            })?;
        let (_, fields) = parse_der_sequence(extension.value)
            .map_err(|e| AttestationError::CertChainError(format!("SGX extension parse: {e}")))?;
        let (sgx_tcb_svns, pce_svn) = parse_tcb_sequence(sgx_field(&fields, TCB_OID, "TCB")?)?;
        Ok(Self {
            fmspc: octets(sgx_field(&fields, FMSPC_OID, "FMSPC")?, "FMSPC")?,
            pce_id: octets(sgx_field(&fields, PCE_ID_OID, "PCE ID")?, "PCE ID")?,
            sgx_tcb_svns,
            pce_svn,
        })
    }
}

fn oid(arcs: &[u64]) -> Result<x509_parser::oid_registry::Oid<'static>> {
    x509_parser::oid_registry::Oid::from(arcs)
        .map_err(|e| AttestationError::CertChainError(format!("invalid OID: {e:?}")))
}

fn sgx_field<'a>(fields: &'a BerObject<'a>, id: &[u64], label: &str) -> Result<&'a BerObject<'a>> {
    let id = oid(id)?;
    fields
        .ref_iter()
        .find_map(|field| match &field.content {
            BerObjectContent::Sequence(pair)
                if pair.len() == 2
                    && matches!(&pair[0].content, BerObjectContent::OID(oid) if *oid == id) =>
            {
                Some(&pair[1])
            }
            _ => None,
        })
        .ok_or_else(|| AttestationError::CertChainError(format!("missing PCK {label}")))
}

fn octets<const N: usize>(value: &BerObject, label: &str) -> Result<[u8; N]> {
    let BerObjectContent::OctetString(bytes) = value.content else {
        return Err(AttestationError::CertChainError(format!(
            "PCK {label} is not an OCTET STRING"
        )));
    };
    bytes
        .try_into()
        .map_err(|_| AttestationError::CertChainError(format!("invalid PCK {label} length")))
}

/// Intel PCS v4 TCB Info JSON signed envelope.
///
/// Uses `RawValue` for the `tcbInfo` field to preserve the exact bytes
/// Intel signed — `serde_json` without `preserve_order` uses `BTreeMap`
/// which reorders keys alphabetically, breaking signature verification.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbInfoSignedEnvelope<'a> {
    #[serde(borrow)]
    tcb_info: &'a serde_json::value::RawValue,
    signature: String,
}

/// Intel PCS v4 TCB Info JSON structure (subset needed for evaluation).
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbInfoWrapper {
    tcb_info: TcbInfoJson,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TcbInfoJson {
    version: u32,
    tcb_type: u32,
    pce_id: String,
    tdx_module: TdxModule,
    tcb_levels: Vec<TcbLevelJson>,
    #[serde(default)]
    tdx_module_identities: Vec<TdxModuleIdentity>,
    /// ISO 8601 timestamp indicating when this TCB Info expires.
    #[serde(default)]
    next_update: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TdxModuleIdentity {
    #[serde(flatten)]
    module: TdxModule,
    id: String,
    tcb_levels: Vec<QeIdentityTcbLevel>,
}

#[derive(Debug, serde::Deserialize)]
struct TdxModule {
    mrsigner: String,
    attributes: String,
}

impl TdxModuleIdentity {
    fn status(&self, svn: u8) -> Result<(TdxTcbStatus, &[String])> {
        grade(&self.tcb_levels, svn.into())
    }
}

impl TcbInfoJson {
    /// TDX TCB Info version 3 of TCB type 0, each level graded as Intel grades it.
    pub(super) fn parse(raw: &[u8]) -> Result<Self> {
        let info = serde_json::from_slice::<TcbInfoWrapper>(raw)
            .map(|w| w.tcb_info)
            .map_err(|e| AttestationError::CertChainError(format!("TCB Info JSON parse: {e}")))?;
        if info.version != 3 || info.tcb_type != 0 {
            return Err(AttestationError::CertChainError(format!(
                "TCB Info version {} of tcbType {} is not version 3 of tcbType 0",
                info.version, info.tcb_type
            )));
        }
        Ok(info)
    }

    fn module_identity(&self, version: u8) -> Result<Option<&TdxModuleIdentity>> {
        if version == 0 {
            return Ok(None);
        }
        let id = format!("TDX_{version:02X}");
        self.tdx_module_identities
            .iter()
            .find(|m| m.id == id)
            .map(Some)
            .ok_or_else(|| {
                AttestationError::CertChainError(format!("TCB Info lacks module identity {id}"))
            })
    }

    pub(super) fn check_module_identity(&self, body: &super::verify::TdxReportBody) -> Result<()> {
        let module = self
            .module_identity(body.tee_tcb_svn[1])?
            .map_or(&self.tdx_module, |id| &id.module);
        if !module
            .mrsigner
            .eq_ignore_ascii_case(&hex::encode(body.mrsigner_seam))
        {
            return Err(AttestationError::CertChainError(
                "TDX module MRSIGNER mismatch".into(),
            ));
        }
        if body.seam_attributes != [0; 8] || module.attributes != "0000000000000000" {
            return Err(AttestationError::CertChainError(
                "unsupported TDX module SEAMATTRIBUTES".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbLevelJson {
    tcb: TcbComponentsJson,
    #[serde(deserialize_with = "intel_tcb_status")]
    tcb_status: TdxTcbStatus,
    #[serde(rename = "advisoryIDs", default)]
    advisory_ids: Vec<String>,
}

fn intel_tcb_status<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<TdxTcbStatus, D::Error> {
    let status = <String as serde::Deserialize>::deserialize(deserializer)?;
    parse_tcb_status(&status).map_err(serde::de::Error::custom)
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TcbComponentsJson {
    #[serde(default)]
    sgxtcbcomponents: Vec<SvnComponent>,
    pcesvn: u16,
    #[serde(default)]
    tdxtcbcomponents: Option<Vec<SvnComponent>>,
}

impl TcbComponentsJson {
    fn matches_platform(&self, sgx: &[u8; 16], pce: u16, tdx: &[u8; 16]) -> bool {
        // Intel grades the first two TEE SVNs against a separate identity for versioned modules.
        let first_tdx_svn = if tdx[1] == 0 { 0 } else { 2 };
        let meets = |components: &[SvnComponent], svns: &[u8; 16], first: usize| {
            components.len() == 16
                && components
                    .iter()
                    .zip(svns)
                    .skip(first)
                    .all(|(c, svn)| *svn >= c.svn)
        };
        pce >= self.pcesvn
            && meets(&self.sgxtcbcomponents, sgx, 0)
            && self
                .tdxtcbcomponents
                .as_ref()
                .is_some_and(|v| meets(v, tdx, first_tdx_svn))
    }
}

#[derive(Debug, serde::Deserialize)]
struct SvnComponent {
    svn: u8,
}

/// Parse TCB SEQUENCE containing 16 component SVNs and PCESVN.
fn parse_tcb_sequence(obj: &BerObject) -> Result<([u8; 16], u16)> {
    let items = match &obj.content {
        BerObjectContent::Sequence(items) => items,
        _ => {
            return Err(AttestationError::CertChainError(
                "TCB value is not a SEQUENCE".into(),
            ))
        }
    };

    let mut compsvn = [0u8; 16];
    let mut pcesvn: u16 = 0;

    for item in items {
        if let BerObjectContent::Sequence(ref inner) = item.content {
            if inner.len() >= 2 {
                if let BerObjectContent::OID(ref oid) = inner[0].content {
                    let oid_str = oid.to_id_string();
                    // Component SVNs: 1.2.840.113741.1.13.1.2.{1..16}
                    // PCESVN: 1.2.840.113741.1.13.1.2.17
                    if let Some(suffix) = oid_str.strip_prefix("1.2.840.113741.1.13.1.2.") {
                        if let Ok(idx) = suffix.parse::<usize>() {
                            let val = extract_integer_value(&inner[1])?;
                            if (1..=16).contains(&idx) {
                                compsvn[idx - 1] = val as u8;
                            } else if idx == 17 {
                                pcesvn = val as u16;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok((compsvn, pcesvn))
}

/// Extract an integer value from a BER object (handles INTEGER and OCTET STRING).
fn extract_integer_value(obj: &BerObject) -> Result<u64> {
    match &obj.content {
        BerObjectContent::Integer(bytes) => {
            let mut val: u64 = 0;
            for &b in *bytes {
                val = (val << 8) | b as u64;
            }
            Ok(val)
        }
        BerObjectContent::OctetString(bytes) => {
            let mut val: u64 = 0;
            for &b in *bytes {
                val = (val << 8) | b as u64;
            }
            Ok(val)
        }
        _ => Err(AttestationError::CertChainError(
            "unexpected ASN.1 type in TCB extension (expected INTEGER or OCTET STRING)".into(),
        )),
    }
}

/// Verify the ECDSA-P256 signature on the Intel PCS TCB Info response.
///
/// Intel PCS v4 returns TCB Info as a signed envelope:
/// ```json
/// { "tcbInfo": { ... }, "signature": "hex-encoded ECDSA-P256 signature" }
/// ```
///
/// The signature covers the raw JSON string of the `tcbInfo` field.
/// `signing_certs_pem`: PEM-encoded signing certificate chain from the
/// `TCB-Info-Issuer-Chain` response header, rooted to Intel SGX Root CA.
pub fn verify_tcb_info_signature(
    tcb_info_json: &[u8],
    signing_certs_pem: &[u8],
    now: i64,
) -> Result<()> {
    let envelope: TcbInfoSignedEnvelope<'_> = serde_json::from_slice(tcb_info_json)
        .map_err(|e| AttestationError::CertChainError(format!("TCB Info envelope parse: {e}")))?;

    let sig_bytes = hex::decode(&envelope.signature).map_err(|e| {
        AttestationError::CertChainError(format!("TCB Info signature hex decode: {e}"))
    })?;
    let signature = Signature::from_slice(&sig_bytes)
        .map_err(|e| AttestationError::CertChainError(format!("TCB Info signature parse: {e}")))?;

    // Verify the signing cert chain roots to Intel SGX Root CA (2-cert chain)
    let signing_key = verify_signing_cert_chain(signing_certs_pem, now, TCB_SIGNING)?;

    // RawValue preserves the exact bytes Intel signed — no re-serialization.
    signing_key
        .verify(envelope.tcb_info.get().as_bytes(), &signature)
        .map_err(|e| {
            AttestationError::CertChainError(format!("TCB Info signature verification failed: {e}"))
        })?;

    Ok(())
}

impl TcbInfoJson {
    /// Grades TCB levels only; the verifier checks the module identity, QE
    /// identity and a TDX 1.5 quote's current vector.
    pub(super) fn status(
        &self,
        tee_tcb_svn: &[u8; 16],
        pck: &PckExtension,
        now: i64,
    ) -> Result<DcapVerificationStatus> {
        // Check if collateral has expired (nextUpdate is in the past)
        let collateral_expired = self
            .next_update
            .as_deref()
            .and_then(|ts| {
                // Intel PCS uses ISO 8601: "2024-03-07T00:00:00Z"
                // Try common formats
                chrono_parse_is_past(ts, now)
            })
            .unwrap_or(false);
        if collateral_expired {
            log::warn!("TCB Info collateral has expired (nextUpdate in the past)");
        }

        let fmspc = hex::encode(pck.fmspc);
        if !self.pce_id.eq_ignore_ascii_case(&hex::encode(pck.pce_id)) {
            return Err(AttestationError::CertChainError(
                "TCB Info PCE ID does not match the quote".into(),
            ));
        }

        let (platform_status, mut advisory_ids) = self.platform_grade(tee_tcb_svn, pck);
        let module_tcb_status = match self.module_identity(tee_tcb_svn[1])? {
            Some(identity) => {
                let (status, module_advisory_ids) = identity.status(tee_tcb_svn[0])?;
                add_advisory_ids(&mut advisory_ids, module_advisory_ids);
                Some(status)
            }
            None => None,
        };
        Ok(DcapVerificationStatus {
            tcb_status: module_tcb_status.map_or(platform_status, |module| {
                combine_tcb_status(platform_status, module)
            }),
            module_tcb_status,
            fmspc,
            advisory_ids,
            collateral_expired,
            current_tcb_status: None,
            qe_tcb_status: None,
        })
    }

    /// The status and advisory IDs of the first level the platform meets, or
    /// `NoMatchingLevel`, left to the caller's accepted statuses.
    fn platform_grade(
        &self,
        tee_tcb_svn: &[u8; 16],
        pck: &PckExtension,
    ) -> (TdxTcbStatus, Vec<String>) {
        let level = self.tcb_levels.iter().find(|level| {
            level
                .tcb
                .matches_platform(&pck.sgx_tcb_svns, pck.pce_svn, tee_tcb_svn)
        });
        match level {
            Some(level) => (level.tcb_status, level.advisory_ids.clone()),
            None => {
                log::warn!("TDX TCB is below every level in the TCB Info");
                (TdxTcbStatus::NoMatchingLevel, Vec::new())
            }
        }
    }
}

/// Check if an ISO 8601 timestamp (e.g. "2024-03-07T00:00:00Z") is before
/// `now` (Unix seconds). Returns `None` if the timestamp cannot be parsed.
fn chrono_parse_is_past(ts: &str, now: i64) -> Option<bool> {
    let dt = chrono::DateTime::parse_from_rfc3339(ts.trim()).ok()?;
    Some(now > dt.timestamp())
}

/// Parse a TCB status string from Intel PCS into our enum.
fn parse_tcb_status(s: &str) -> Result<TdxTcbStatus> {
    match s {
        "UpToDate" => Ok(TdxTcbStatus::UpToDate),
        "SWHardeningNeeded" => Ok(TdxTcbStatus::SWHardeningNeeded),
        "ConfigurationNeeded" => Ok(TdxTcbStatus::ConfigurationNeeded),
        "ConfigurationAndSWHardeningNeeded" => Ok(TdxTcbStatus::ConfigurationAndSWHardeningNeeded),
        "OutOfDate" => Ok(TdxTcbStatus::OutOfDate),
        "OutOfDateConfigurationNeeded" => Ok(TdxTcbStatus::OutOfDateConfigurationNeeded),
        "Revoked" => Ok(TdxTcbStatus::Revoked),
        _ => Err(AttestationError::CertChainError(format!(
            "unknown TCB status in Intel collateral: {s}"
        ))),
    }
}

/// The Intel CA that issued the PCK leaf of `der_certs`, from its issuer
/// name ("Intel SGX PCK Platform CA" or "... Processor CA").
pub fn determine_ca_type_from_der(der_certs: &[Vec<u8>]) -> Result<crate::collateral::PckCa> {
    let leaf = der_certs
        .first()
        .ok_or_else(|| AttestationError::CertChainError("no certificates found".into()))?;
    let (_, cert) = X509Certificate::from_der(leaf)
        .map_err(|e| AttestationError::CertChainError(format!("PCK leaf x509 parse: {e}")))?;
    pck_ca(&cert.issuer().to_string())
}

fn pck_ca(name: &str) -> Result<crate::collateral::PckCa> {
    if name.contains("PCK Platform CA") {
        Ok(crate::collateral::PckCa::Platform)
    } else if name.contains("PCK Processor CA") {
        Ok(crate::collateral::PckCa::Processor)
    } else {
        Err(AttestationError::CertChainError(format!(
            "{name} is not an Intel PCK CA"
        )))
    }
}

// ---------------------------------------------------------------------------
// QE Identity verification
// ---------------------------------------------------------------------------

/// Intel PCS v4 QE Identity JSON signed envelope.
///
/// Uses `RawValue` for the `enclaveIdentity` field to preserve the exact bytes
/// Intel signed (see [`TcbInfoSignedEnvelope`] for rationale).
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct QeIdentityEnvelope<'a> {
    #[serde(borrow)]
    enclave_identity: &'a serde_json::value::RawValue,
    signature: String,
}

/// Parsed QE Identity fields needed for verification.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnclaveIdentityFields {
    version: u32,
    mrsigner: String,
    isvprodid: u16,
    miscselect: String,
    miscselect_mask: String,
    attributes: String,
    attributes_mask: String,
    tcb_levels: Vec<QeIdentityTcbLevel>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct QeIdentityTcbLevel {
    tcb: QeIdentityTcb,
    #[serde(deserialize_with = "intel_tcb_status")]
    tcb_status: TdxTcbStatus,
    #[serde(rename = "advisoryIDs", default)]
    advisory_ids: Vec<String>,
}

/// The status and advisory IDs of the first level whose ISVSVN `svn` meets,
/// which must carry one of the grades Intel gives a QE or TDX module identity.
fn grade(levels: &[QeIdentityTcbLevel], svn: u16) -> Result<(TdxTcbStatus, &[String])> {
    match levels.iter().find(|level| svn >= level.tcb.isvsvn) {
        Some(level) => match level.tcb_status {
            TdxTcbStatus::UpToDate | TdxTcbStatus::OutOfDate | TdxTcbStatus::Revoked => {
                Ok((level.tcb_status, &level.advisory_ids))
            }
            other => Err(AttestationError::CertChainError(format!(
                "identity level graded {other}, not UpToDate, OutOfDate or Revoked"
            ))),
        },
        None => Ok((TdxTcbStatus::NoMatchingLevel, &[])),
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
struct QeIdentityTcb {
    isvsvn: u16,
}

/// QE report field offsets within the 384-byte SGX report body.
/// See Intel SDM Vol. 3D, Table 38-21 (REPORTBODY structure).
const QE_MISCSELECT_OFFSET: usize = 16;
const QE_ATTRIBUTES_OFFSET: usize = 48;
const QE_MRSIGNER_OFFSET: usize = 128;
const QE_ISVPRODID_OFFSET: usize = 256;
const QE_ISVSVN_OFFSET: usize = 258;

/// Intel's published QE Identity, signature-checked and decoded.
#[derive(Debug, Clone)]
pub struct QeIdentity {
    mrsigner: [u8; 32],
    isvprodid: u16,
    miscselect: [u8; 4],
    miscselect_mask: [u8; 4],
    attributes: [u8; 16],
    attributes_mask: [u8; 16],
    tcb_levels: Vec<QeIdentityTcbLevel>,
}

/// Verify Intel's ECDSA signature on a QE Identity against its issuer chain
/// (the `SGX-Enclave-Identity-Issuer-Chain` response header), with the
/// chain's certificates valid at `at`.
pub fn verify_qe_identity_signature(
    qe_identity_json: &[u8],
    signing_certs_pem: &[u8],
    at: i64,
) -> Result<()> {
    let envelope: QeIdentityEnvelope<'_> =
        serde_json::from_slice(qe_identity_json).map_err(|e| {
            AttestationError::CertChainError(format!("QE Identity envelope parse: {e}"))
        })?;
    let sig_bytes = hex::decode(&envelope.signature).map_err(|e| {
        AttestationError::CertChainError(format!("QE Identity signature hex decode: {e}"))
    })?;
    let signature = Signature::from_slice(&sig_bytes).map_err(|e| {
        AttestationError::CertChainError(format!("QE Identity signature parse: {e}"))
    })?;
    let signing_key = verify_signing_cert_chain(signing_certs_pem, at, TCB_SIGNING)?;
    // RawValue preserves the exact bytes Intel signed — no re-serialization.
    signing_key
        .verify(envelope.enclave_identity.get().as_bytes(), &signature)
        .map_err(|e| {
            AttestationError::CertChainError(format!(
                "QE Identity signature verification failed: {e}"
            ))
        })
}

/// Parse Intel's QE Identity. Its signature is checked separately
/// ([`verify_qe_identity_signature`]).
pub fn parse_qe_identity(qe_identity_json: &[u8]) -> Result<QeIdentity> {
    let envelope: QeIdentityEnvelope<'_> =
        serde_json::from_slice(qe_identity_json).map_err(|e| {
            AttestationError::CertChainError(format!("QE Identity envelope parse: {e}"))
        })?;

    let identity: EnclaveIdentityFields = serde_json::from_str(envelope.enclave_identity.get())
        .map_err(|e| AttestationError::CertChainError(format!("QE Identity fields parse: {e}")))?;
    if identity.version != 2 {
        return Err(AttestationError::CertChainError(
            "unsupported TD QE Identity version".into(),
        ));
    }
    fn bytes<const N: usize>(hex_value: &str, name: &str) -> Result<[u8; N]> {
        hex::decode(hex_value)
            .ok()
            .and_then(|b| <[u8; N]>::try_from(b).ok())
            .ok_or_else(|| {
                AttestationError::CertChainError(format!("QE Identity {name} is not {N} hex bytes"))
            })
    }
    Ok(QeIdentity {
        mrsigner: bytes(&identity.mrsigner, "MRSIGNER")?,
        isvprodid: identity.isvprodid,
        miscselect: bytes(&identity.miscselect, "MISCSELECT")?,
        miscselect_mask: bytes(&identity.miscselect_mask, "MISCSELECT_MASK")?,
        attributes: bytes(&identity.attributes, "ATTRIBUTES")?,
        attributes_mask: bytes(&identity.attributes_mask, "ATTRIBUTES_MASK")?,
        tcb_levels: identity.tcb_levels,
    })
}

/// Check the quote's Quoting Enclave against Intel's QE Identity and return
/// the QE's TCB status, with the advisory IDs of the level that grades it.
///
/// MRSIGNER, ISVPRODID, MISCSELECT and ATTRIBUTES must match: a mismatch
/// means the quote was not produced by Intel's QE (`Err`). The ISVSVN only
/// grades the QE: its TCB status (`NoMatchingLevel` when below every level)
/// is a value for the caller's accepted statuses.
///
/// `qe_report_body`: 384-byte QE report body from the quote auth data.
pub(super) fn grade_qe_report<'a>(
    qe_report_body: &[u8],
    identity: &'a QeIdentity,
) -> Result<(TdxTcbStatus, &'a [String])> {
    if qe_report_body.len() < QE_REPORT_BODY_SIZE {
        return Err(AttestationError::QuoteParseFailed(format!(
            "QE report body too short: {} bytes, expected {}",
            qe_report_body.len(),
            QE_REPORT_BODY_SIZE
        )));
    }

    let qe_miscselect = &qe_report_body[QE_MISCSELECT_OFFSET..QE_MISCSELECT_OFFSET + 4];
    let qe_attributes = &qe_report_body[QE_ATTRIBUTES_OFFSET..QE_ATTRIBUTES_OFFSET + 16];
    let qe_mrsigner = &qe_report_body[QE_MRSIGNER_OFFSET..QE_MRSIGNER_OFFSET + 32];
    let qe_isvprodid = u16::from_le_bytes([
        qe_report_body[QE_ISVPRODID_OFFSET],
        qe_report_body[QE_ISVPRODID_OFFSET + 1],
    ]);
    let qe_isvsvn = u16::from_le_bytes([
        qe_report_body[QE_ISVSVN_OFFSET],
        qe_report_body[QE_ISVSVN_OFFSET + 1],
    ]);

    if !crate::utils::constant_time_eq(qe_mrsigner, &identity.mrsigner) {
        return Err(AttestationError::CertChainError(
            "QE MRSIGNER does not match Intel QE Identity".into(),
        ));
    }
    if qe_isvprodid != identity.isvprodid {
        return Err(AttestationError::CertChainError(format!(
            "QE ISVPRODID {} does not match expected {}",
            qe_isvprodid, identity.isvprodid
        )));
    }
    let masked_eq = |actual: &[u8], expected: &[u8], mask: &[u8]| {
        actual
            .iter()
            .zip(expected)
            .zip(mask)
            .all(|((a, e), m)| a & m == e & m)
    };
    if !masked_eq(
        qe_miscselect,
        &identity.miscselect,
        &identity.miscselect_mask,
    ) {
        return Err(AttestationError::CertChainError(
            "QE MISCSELECT does not match Intel QE Identity (masked)".into(),
        ));
    }
    if !masked_eq(
        qe_attributes,
        &identity.attributes,
        &identity.attributes_mask,
    ) {
        return Err(AttestationError::CertChainError(
            "QE ATTRIBUTES does not match Intel QE Identity (masked)".into(),
        ));
    }

    let (status, advisory_ids) = grade(&identity.tcb_levels, qe_isvsvn)?;
    if status == TdxTcbStatus::NoMatchingLevel {
        log::warn!("QE ISVSVN {qe_isvsvn} is below every level in the QE Identity");
    }
    Ok((status, advisory_ids))
}

/// The platform TCB status adjusted for the QE's TCB status, as Intel's QVL
/// combines them: `Revoked` on either side wins, then `NoMatchingLevel`, and
/// an out-of-date QE makes the platform out of date.
pub fn combine_tcb_status(platform: TdxTcbStatus, qe: TdxTcbStatus) -> TdxTcbStatus {
    use TdxTcbStatus::*;
    match (platform, qe) {
        (Revoked, _) | (_, Revoked) => Revoked,
        (NoMatchingLevel, _) | (_, NoMatchingLevel) => NoMatchingLevel,
        (UpToDate | SWHardeningNeeded, OutOfDate | OutOfDateConfigurationNeeded) => OutOfDate,
        (
            ConfigurationNeeded | ConfigurationAndSWHardeningNeeded,
            OutOfDate | OutOfDateConfigurationNeeded,
        ) => OutOfDateConfigurationNeeded,
        _ => platform,
    }
}

/// Appends the IDs in `more` that `ids` does not list yet, keeping their order.
pub(super) fn add_advisory_ids(ids: &mut Vec<String>, more: &[String]) {
    for id in more {
        if !ids.contains(id) {
            ids.push(id.clone());
        }
    }
}

/// Normalize CRL data to DER format.
///
/// Intel PCS v4 `pckcrl` endpoint returns PEM-encoded CRLs, while the
/// Root CA CRL endpoint returns raw DER. This function accepts either
/// format and always returns DER bytes.
fn normalize_crl_to_der(data: &[u8]) -> Result<Vec<u8>> {
    if crate::utils::is_pem(data) {
        crate::utils::decode_pem_to_der(data)
            .map_err(|_| AttestationError::CertChainError("CRL PEM decode failed".into()))
    } else {
        Ok(data.to_vec())
    }
}

/// True when the PCK chain's intermediate CA (Platform or Processor CA) is
/// listed in the Root CA CRL.
pub fn intermediate_ca_revoked_from_der(
    der_certs: &[Vec<u8>],
    root_ca_crl_der: &[u8],
) -> Result<bool> {
    let intermediate = der_certs.get(1).ok_or_else(|| {
        AttestationError::CertChainError(
            "need at least 2 certs to check intermediate CA revocation".into(),
        )
    })?;
    let crl = normalize_crl_to_der(root_ca_crl_der)?;
    cert_revoked(intermediate, &parse_crl(&crl)?)
}

/// True when the PCK leaf certificate is listed in the PCK CRL.
pub fn cert_revoked_from_der(der_certs: &[Vec<u8>], crl_der: &[u8]) -> Result<bool> {
    let cert = der_certs
        .first()
        .ok_or_else(|| AttestationError::CertChainError("no certificates found".into()))?;
    let crl = normalize_crl_to_der(crl_der)?;
    cert_revoked(cert, &parse_crl(&crl)?)
}

/// A DER CRL, parsed for any number of [`cert_revoked`] lookups.
pub(super) fn parse_crl(der: &[u8]) -> Result<CertificateRevocationList<'_>> {
    CertificateRevocationList::from_der(der)
        .map(|(_, crl)| crl)
        .map_err(|e| AttestationError::CertChainError(format!("CRL DER parse: {e}")))
}

pub(super) fn cert_revoked(cert: &[u8], crl: &CertificateRevocationList) -> Result<bool> {
    let (_, cert) = X509Certificate::from_der(cert)
        .map_err(|e| AttestationError::CertChainError(format!("certificate parse: {e}")))?;
    let serial = cert.raw_serial();
    Ok(crl
        .iter_revoked_certificates()
        .any(|revoked| revoked.raw_serial() == serial))
}

/// ecdsa-with-SHA256, the only algorithm Intel signs SGX/TDX CRLs with.
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";

/// Check an Intel CRL before its revocation entries are trusted: issued by
/// `issuer_der` (name and ECDSA P-256 signature), with a nextUpdate. Accepts
/// DER or PEM and returns the DER, so callers check revocation against the
/// exact bytes that were verified, with the CRL's thisUpdate, nextUpdate and
/// CRL Number.
pub(crate) fn check_crl(
    crl: &[u8],
    issuer_der: &[u8],
    label: &str,
) -> Result<(Vec<u8>, i64, i64, Option<u64>)> {
    let crl_der = normalize_crl_to_der(crl)?;
    let (rest, parsed) = CertificateRevocationList::from_der(&crl_der)
        .map_err(|e| AttestationError::CertChainError(format!("{label} parse: {e}")))?;
    if !rest.is_empty() {
        return Err(AttestationError::CertChainError(format!(
            "{label} has {} trailing bytes",
            rest.len()
        )));
    }
    let (_, issuer) = X509Certificate::from_der(issuer_der)
        .map_err(|e| AttestationError::CertChainError(format!("{label} issuer parse: {e}")))?;
    if parsed.issuer().as_raw() != issuer.subject().as_raw() {
        return Err(AttestationError::CertChainError(format!(
            "{label} is issued by {}, not {}",
            parsed.issuer(),
            issuer.subject()
        )));
    }

    let alg = parsed.signature_algorithm.algorithm.to_id_string();
    if alg != OID_ECDSA_WITH_SHA256 {
        return Err(AttestationError::CertChainError(format!(
            "{label} signature algorithm {alg} is not ecdsa-with-SHA256"
        )));
    }
    if parsed.signature_algorithm != parsed.tbs_cert_list.signature {
        return Err(AttestationError::CertChainError(format!(
            "{label} outer and signed signature algorithms differ"
        )));
    }
    let key = extract_p256_pub_key(&issuer.public_key().subject_public_key.data, label)?;
    let sig = Signature::from_der(parsed.signature_value.as_ref())
        .map_err(|e| AttestationError::CertChainError(format!("{label} signature parse: {e}")))?;
    key.verify(parsed.tbs_cert_list.as_ref(), &sig)
        .map_err(|e| {
            AttestationError::CertChainError(format!("{label} signature verification: {e}"))
        })?;
    let next = parsed.next_update().ok_or_else(|| {
        AttestationError::CertChainError(format!(
            "{label} has no nextUpdate; refusing a revocation list with no defined freshness"
        ))
    })?;
    let this_update = parsed.last_update().timestamp();
    let number = crate::collateral::crl_number(&parsed);
    Ok((crl_der, this_update, next.timestamp(), number))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    const V4_QUOTE: &[u8] = include_bytes!("../../../test_data/tdx_quote_4.dat");
    const V5_QUOTE: &[u8] = include_bytes!("../../../test_data/tdx_quote_5.dat");

    fn body_end_v4() -> usize {
        QUOTE_HEADER_SIZE + REPORT_BODY_SIZE
    }

    fn body_end_v5() -> usize {
        let body_size = V5_QUOTE
            .pread_with::<u32>(QUOTE_HEADER_SIZE + 2, scroll::LE)
            .unwrap() as usize;
        QUOTE_HEADER_SIZE + 6 + body_size
    }

    #[test]
    fn the_bundled_root_signs_itself_and_any_other_root_is_checked() {
        let root = parse_x509_cert(INTEL_SGX_ROOT_CA, "root").unwrap();
        let key = extract_p256_pub_key(&root.pub_key_bytes, "root").unwrap();
        verify_cert_signature(&root, &key, "root").unwrap();
        let auth = parse_auth_data(V5_QUOTE, body_end_v5()).unwrap();
        let der = parse_pem_to_der(auth.pck_cert_chain_pem).unwrap();
        assert_eq!(der[2], INTEL_SGX_ROOT_CA);
        let chain = |certs: [&Vec<u8>; 3]| {
            let pems = certs.map(|c| pem::Pem::new("CERTIFICATE", c.clone()));
            verify_pck_cert_chain(pem::encode_many(&pems).as_bytes(), now())
        };
        assert!(chain([&der[0], &der[1], &der[2]]).is_ok());
        // The root's key with another signature; a leaf as its own issuer.
        let mut other_root = der[2].clone();
        *other_root.last_mut().unwrap() ^= 1;
        assert!(chain([&der[0], &der[1], &other_root]).is_err());
        assert!(chain([&der[0], &der[0], &der[2]]).is_err());
        // The same in a TCB signing chain.
        let file = include_bytes!("../../../test_data/collateral/2026-10-14/tcb_signing_chain.pem");
        let signing = parse_pem_to_der(file).unwrap();
        let signed = |root: &Vec<u8>| {
            let pems = [&signing[0], root].map(|c| pem::Pem::new("CERTIFICATE", c.clone()));
            verify_signing_cert_chain(pem::encode_many(&pems).as_bytes(), now(), TCB_SIGNING)
        };
        assert!(signed(&signing[1]).is_ok() && signed(&other_root).is_err());
    }

    #[test]
    fn test_parse_auth_data_v4() {
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).expect("should parse v4 auth data");
        assert_eq!(auth.attestation_pub_key.len(), 64);
        assert_eq!(auth.qe_report_body.len(), QE_REPORT_BODY_SIZE);
        assert_eq!(auth.qe_report_signature.len(), 64);
        assert!(!auth.pck_cert_chain_pem.is_empty());
    }

    #[test]
    fn test_parse_auth_data_v5() {
        let body_end = body_end_v5();
        let auth = parse_auth_data(V5_QUOTE, body_end).expect("should parse v5 auth data");
        assert_eq!(auth.attestation_pub_key.len(), 64);
        assert_eq!(auth.qe_report_body.len(), QE_REPORT_BODY_SIZE);
        assert_eq!(auth.qe_report_signature.len(), 64);
        assert!(!auth.pck_cert_chain_pem.is_empty());
    }

    #[test]
    fn test_qe_report_binding_v4() {
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();
        assert!(
            verify_qe_report_binding(&auth).is_ok(),
            "v4 QE report binding should pass"
        );
    }

    #[test]
    fn test_qe_report_binding_v5() {
        let body_end = body_end_v5();
        let auth = parse_auth_data(V5_QUOTE, body_end).unwrap();
        assert!(
            verify_qe_report_binding(&auth).is_ok(),
            "v5 QE report binding should pass"
        );
    }

    #[test]
    fn test_pck_cert_chain_validation_v4() {
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();
        let result = verify_pck_cert_chain(auth.pck_cert_chain_pem, now());
        assert!(
            result.is_ok(),
            "v4 PCK cert chain should validate: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_qe_report_signature_v4() {
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();
        let pck_key = verify_pck_cert_chain(auth.pck_cert_chain_pem, now()).unwrap();
        let result = verify_qe_report_signature(&auth, &pck_key);
        assert!(
            result.is_ok(),
            "v4 QE report sig should verify: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_tampered_attestation_key_fails() {
        let mut tampered = V4_QUOTE.to_vec();
        let body_end = body_end_v4();
        // Attestation key starts at body_end + 4 + 64
        let key_offset = body_end + 4 + 64;
        tampered[key_offset] ^= 0xFF; // Flip a byte in the attestation key

        let auth = parse_auth_data(&tampered, body_end).unwrap();
        // QE binding should fail since we changed the key
        assert!(
            verify_qe_report_binding(&auth).is_err(),
            "tampered attestation key should fail QE binding"
        );
    }

    #[test]
    fn test_tampered_qe_signature_fails() {
        let mut tampered = V4_QUOTE.to_vec();
        let body_end = body_end_v4();
        let auth_orig = parse_auth_data(V4_QUOTE, body_end).unwrap();
        let pck_key = verify_pck_cert_chain(auth_orig.pck_cert_chain_pem, now()).unwrap();

        // QE report signature is inside the cert data, after the QE report body
        // Find the cert data start: body_end + 4 + 64 + 64 + 6
        let cert_data_start = body_end + 4 + 64 + 64 + 6;
        // QE sig is at cert_data_start + 384
        let qe_sig_offset = cert_data_start + QE_REPORT_BODY_SIZE;
        tampered[qe_sig_offset] ^= 0xFF;

        let auth = parse_auth_data(&tampered, body_end).unwrap();
        assert!(
            verify_qe_report_signature(&auth, &pck_key).is_err(),
            "tampered QE signature should fail verification"
        );
    }

    #[test]
    fn test_compute_body_end_v4() {
        let end = compute_body_end(V4_QUOTE, QuoteVersion::V4).unwrap();
        assert_eq!(end, QUOTE_HEADER_SIZE + REPORT_BODY_SIZE);
    }

    #[test]
    fn test_compute_body_end_v5() {
        let end = compute_body_end(V5_QUOTE, QuoteVersion::V5Tdx15).unwrap();
        assert_eq!(end, body_end_v5());
    }

    #[test]
    fn test_extract_fmspc_from_pck_v4() {
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();
        let result =
            extract_fmspc_from_pck_der(&parse_pem_to_der(auth.pck_cert_chain_pem).unwrap());
        assert!(
            result.is_ok(),
            "should extract FMSPC from v4 PCK cert: {:?}",
            result.err()
        );
        assert_eq!(result.unwrap().len(), 6);
    }

    #[test]
    fn test_extract_fmspc_from_pck_v5() {
        let body_end = body_end_v5();
        let auth = parse_auth_data(V5_QUOTE, body_end).unwrap();
        let result =
            extract_fmspc_from_pck_der(&parse_pem_to_der(auth.pck_cert_chain_pem).unwrap());
        assert!(
            result.is_ok(),
            "should extract FMSPC from v5 PCK cert: {:?}",
            result.err()
        );
        assert_eq!(result.unwrap().len(), 6);
    }

    #[test]
    fn test_extract_pck_tcb_components_v4() {
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();
        let result = PckExtension::of(&parse_pem_to_der(auth.pck_cert_chain_pem).unwrap());
        assert!(
            result.is_ok(),
            "should extract PCK TCB components: {:?}",
            result.err()
        );
        let pck = result.unwrap();
        // At least some components should be non-zero in a real cert
        assert!(
            pck.sgx_tcb_svns.iter().any(|&v| v != 0) || pck.pce_svn != 0,
            "TCB components should not all be zero"
        );
        assert_eq!(pck.pce_id, [0, 0]);
    }

    #[test]
    fn test_parse_tcb_status_strings() {
        assert_eq!(
            parse_tcb_status("UpToDate").unwrap(),
            TdxTcbStatus::UpToDate
        );
        assert_eq!(
            parse_tcb_status("SWHardeningNeeded").unwrap(),
            TdxTcbStatus::SWHardeningNeeded
        );
        assert_eq!(
            parse_tcb_status("ConfigurationNeeded").unwrap(),
            TdxTcbStatus::ConfigurationNeeded
        );
        assert_eq!(
            parse_tcb_status("OutOfDate").unwrap(),
            TdxTcbStatus::OutOfDate
        );
        assert_eq!(parse_tcb_status("Revoked").unwrap(), TdxTcbStatus::Revoked);
        assert!(parse_tcb_status("InvalidStatus").is_err());
    }

    #[test]
    fn test_intermediate_ca_revoked_needs_two_certs() {
        // A single-cert PEM should fail
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();

        // Extract just the first cert from the PEM chain
        let pem_str = std::str::from_utf8(auth.pck_cert_chain_pem).unwrap();
        let end_marker = "-----END CERTIFICATE-----";
        let first_cert_end = pem_str.find(end_marker).unwrap() + end_marker.len();
        let single_cert_pem = &pem_str[..first_cert_end];

        let root_crl = include_bytes!("../../../test_data/collateral/2026-10-14/root_ca_crl.der");
        let full_chain = parse_pem_to_der(auth.pck_cert_chain_pem).unwrap();
        assert!(intermediate_ca_revoked_from_der(&full_chain, root_crl).is_ok());
        let result = intermediate_ca_revoked_from_der(
            &parse_pem_to_der(single_cert_pem.as_bytes()).unwrap(),
            root_crl,
        );
        assert!(
            matches!(result, Err(AttestationError::CertChainError(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_chrono_parse_is_past() {
        // A date in the far past should return true (expired)
        assert_eq!(
            chrono_parse_is_past("2020-01-01T00:00:00Z", now()),
            Some(true)
        );
        // A date in the far future should return false (not expired)
        assert_eq!(
            chrono_parse_is_past("2099-12-31T23:59:59Z", now()),
            Some(false)
        );
        // Invalid format should return None
        assert_eq!(chrono_parse_is_past("invalid", now()), None);
        assert_eq!(chrono_parse_is_past("", now()), None);
    }

    #[test]
    fn test_verify_signing_cert_chain_wrong_key_rejected() {
        // A PEM chain where the root key doesn't match Intel's should be rejected
        let body_end = body_end_v4();
        let auth = parse_auth_data(V4_QUOTE, body_end).unwrap();

        // The PCK chain has 3 certs, not a signing chain, but let's
        // verify that verify_signing_cert_chain rejects it if the root
        // key doesn't match (the PCK chain root IS the Intel root, so
        // it would pass root key check but the chain is 3 certs).
        // With a 2-cert subset that's not a valid signing chain, it should
        // still reject if signatures don't verify.
        let pem_str = std::str::from_utf8(auth.pck_cert_chain_pem).unwrap();
        let end_marker = "-----END CERTIFICATE-----";

        // Extract leaf and intermediate only (2-cert chain)
        let first_end = pem_str.find(end_marker).unwrap() + end_marker.len();
        let second_end =
            pem_str[first_end + 1..].find(end_marker).unwrap() + first_end + 1 + end_marker.len();
        let two_cert_pem = &pem_str[..second_end];

        // This should fail because the 2nd cert (intermediate) is not the Root CA
        let result = verify_signing_cert_chain(two_cert_pem.as_bytes(), now(), TCB_SIGNING);
        assert!(
            result.is_err(),
            "intermediate CA should not be accepted as Intel Root CA"
        );
    }

    #[test]
    fn test_normalize_crl_to_der_passthrough() {
        let der = vec![0x30, 0x82, 0x01, 0x00];
        let result = normalize_crl_to_der(&der).unwrap();
        assert_eq!(result, der);
    }

    #[test]
    fn test_normalize_crl_to_der_decodes_pem() {
        let der_bytes = vec![0x30, 0x82, 0x01, 0x00, 0xAA, 0xBB];
        let b64 = BASE64.encode(&der_bytes);
        let pem = format!("-----BEGIN X509 CRL-----\n{b64}\n-----END X509 CRL-----\n");
        let result = normalize_crl_to_der(pem.as_bytes()).unwrap();
        assert_eq!(result, der_bytes);
    }

    /// The quote's QE report and Intel's TD-QE identity with its TCB levels
    /// replaced (unsigned: the signature is not what these tests check).
    fn qe_status_with_levels(levels: serde_json::Value) -> Result<TdxTcbStatus> {
        const QUOTE: &[u8] = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        const IDENTITY: &[u8] =
            include_bytes!("../../../test_data/collateral/2026-10-14/td_qe_identity.json");
        let quote = super::super::verify::parse_tdx_quote(QUOTE).unwrap();
        let auth =
            parse_auth_data(QUOTE, compute_body_end(QUOTE, quote.quote_version).unwrap()).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(IDENTITY).unwrap();
        json["enclaveIdentity"]["tcbLevels"] = levels;
        let identity = parse_qe_identity(&serde_json::to_vec(&json).unwrap())?;
        grade_qe_report(auth.qe_report_body, &identity).map(|(status, _)| status)
    }

    const TCB_INFO_00A06D080000: &[u8] =
        include_bytes!("../../../test_data/collateral/2026-10-14/tcb_info_00a06d080000.json");

    /// Intel's TCB Info for the 00a06d080000 quote, changed by `edit` (unsigned).
    fn tcb_info_with(edit: impl Fn(&mut serde_json::Value)) -> Result<TcbInfoJson> {
        let mut json: serde_json::Value = serde_json::from_slice(TCB_INFO_00A06D080000).unwrap();
        edit(&mut json["tcbInfo"]);
        TcbInfoJson::parse(&serde_json::to_vec(&json).unwrap())
    }

    /// The 00a06d080000 quote's TDX module graded by Intel's TCB Info with the
    /// module's identity levels replaced (unsigned).
    fn module_status_with_levels(levels: serde_json::Value) -> Result<TdxTcbStatus> {
        let quote = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let svn = super::super::verify::parse_tdx_quote(quote)
            .unwrap()
            .body
            .tee_tcb_svn;
        let info =
            tcb_info_with(|info| info["tdxModuleIdentities"][0]["tcbLevels"] = levels.clone())?;
        let module = info.module_identity(svn[1])?.unwrap();
        module.status(svn[0]).map(|(status, _)| status)
    }

    #[test]
    fn only_the_matched_qe_or_module_level_must_carry_an_identity_grade() {
        let level = |isvsvn: u16, status: &str| serde_json::json!({ "tcb": { "isvsvn": isvsvn }, "tcbStatus": status });
        // Level 999 is above the quote's QE and module; level 0 matches both.
        let unmatched =
            |status: &str| serde_json::json!([level(999, status), level(0, "UpToDate")]);
        let matched = |status: &str| serde_json::json!([level(0, status)]);
        for status in [
            TdxTcbStatus::UpToDate,
            TdxTcbStatus::OutOfDate,
            TdxTcbStatus::Revoked,
        ] {
            let name = status.to_string();
            assert_eq!(qe_status_with_levels(matched(&name)).unwrap(), status);
            assert_eq!(module_status_with_levels(matched(&name)).unwrap(), status);
        }
        for name in [
            "SWHardeningNeeded",
            "ConfigurationNeeded",
            "ConfigurationAndSWHardeningNeeded",
            "OutOfDateConfigurationNeeded",
        ] {
            assert_eq!(
                qe_status_with_levels(unmatched(name)).unwrap(),
                TdxTcbStatus::UpToDate,
                "{name}"
            );
            assert_eq!(
                module_status_with_levels(unmatched(name)).unwrap(),
                TdxTcbStatus::UpToDate,
                "{name}"
            );
            let qe = qe_status_with_levels(matched(name));
            assert!(
                matches!(qe, Err(AttestationError::CertChainError(_))),
                "{name}"
            );
            let module = module_status_with_levels(matched(name));
            assert!(
                matches!(module, Err(AttestationError::CertChainError(_))),
                "{name}"
            );
        }
    }

    #[test]
    fn platform_levels_keep_every_grade_intel_gives_them() {
        use TdxTcbStatus::*;
        let quote = include_bytes!("../../../test_data/tdx_quote_00a06d080000.dat");
        let parsed = super::super::verify::parse_tdx_quote(quote).unwrap();
        let body_end = compute_body_end(quote, parsed.quote_version).unwrap();
        let chain = parse_auth_data(quote, body_end).unwrap().pck_cert_chain_pem;
        let pck = PckExtension::of(&parse_pem_to_der(chain).unwrap()).unwrap();
        for (name, status) in [
            ("SWHardeningNeeded", SWHardeningNeeded),
            ("ConfigurationNeeded", ConfigurationNeeded),
            (
                "ConfigurationAndSWHardeningNeeded",
                ConfigurationAndSWHardeningNeeded,
            ),
            ("OutOfDateConfigurationNeeded", OutOfDateConfigurationNeeded),
        ] {
            let info = tcb_info_with(|info| {
                for level in info["tcbLevels"].as_array_mut().unwrap() {
                    level["tcbStatus"] = name.into();
                }
            });
            let tee_tcb_svn = &parsed.body.tee_tcb_svn;
            let graded = info.unwrap().platform_grade(tee_tcb_svn, &pck);
            assert_eq!(graded.0, status);
        }
    }

    #[test]
    fn tcb_info_is_refused_unless_every_part_reads_as_intel_publishes_it() {
        assert!(tcb_info_with(|_| {}).is_ok());
        let edits: [fn(&mut serde_json::Value); 6] = [
            |info| info["version"] = 2.into(),
            |info| info["tcbType"] = 1.into(),
            |info| info["tcbLevels"][1]["tcbStatus"] = "NoMatchingLevel".into(),
            |info| info["tcbLevels"][1]["tcbStatus"] = "Unknown".into(),
            |info| info["tdxModuleIdentities"][1]["tcbLevels"][0]["tcbStatus"] = "Unknown".into(),
            |info| drop(info.as_object_mut().unwrap().remove("tdxModule")),
        ];
        for (case, edit) in edits.into_iter().enumerate() {
            let refused = tcb_info_with(edit);
            assert!(
                matches!(refused, Err(AttestationError::CertChainError(_))),
                "case {case}"
            );
        }
    }

    #[test]
    fn a_qe_identity_mrsigner_is_32_bytes() {
        let identity: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../test_data/collateral/2026-10-14/td_qe_identity.json"
        ))
        .unwrap();
        let mrsigner = identity["enclaveIdentity"]["mrsigner"].as_str().unwrap();
        assert_eq!(mrsigner.len(), 64);
        for (case, other) in [&mrsigner[2..], &format!("{mrsigner}00")]
            .into_iter()
            .enumerate()
        {
            let mut json = identity.clone();
            json["enclaveIdentity"]["mrsigner"] = other.into();
            let refused = parse_qe_identity(&serde_json::to_vec(&json).unwrap());
            assert!(
                matches!(refused, Err(AttestationError::CertChainError(_))),
                "case {case}"
            );
        }
    }

    #[test]
    fn authenticated_tcb_info_grades_the_module_named_by_the_quote() {
        use TdxTcbStatus::*;
        let info = TcbInfoJson::parse(include_bytes!(
            "../../../test_data/collateral/2026-10-14/tcb_info_00a06d080000.json"
        ))
        .unwrap();
        let mut body = super::super::verify::parse_tdx_quote(include_bytes!(
            "../../../test_data/tdx_quote_00a06d080000.dat"
        ))
        .unwrap()
        .body;
        info.check_module_identity(&body).unwrap();
        let module = info.module_identity(body.tee_tcb_svn[1]).unwrap().unwrap();
        assert_eq!(module.status(5).unwrap().0, UpToDate);
        assert_eq!(module.status(4).unwrap().0, OutOfDate);
        assert_eq!(module.status(2).unwrap().0, NoMatchingLevel);
        body.seam_attributes[0] ^= 1;
        assert!(info.check_module_identity(&body).is_err());
        body.seam_attributes = [0; 8];
        body.mrsigner_seam[0] ^= 1;
        assert!(info.check_module_identity(&body).is_err());
        assert!(info.module_identity(0xff).is_err());
    }

    #[test]
    fn qe_tcb_status_is_a_value() {
        let level = |isvsvn: u16, status: &str| serde_json::json!({ "tcb": { "isvsvn": isvsvn }, "tcbStatus": status });
        assert_eq!(
            qe_status_with_levels(serde_json::json!([level(4, "UpToDate")])).unwrap(),
            TdxTcbStatus::UpToDate
        );
        assert_eq!(
            qe_status_with_levels(serde_json::json!([level(4, "Revoked")])).unwrap(),
            TdxTcbStatus::Revoked
        );
        assert_eq!(
            qe_status_with_levels(serde_json::json!([level(999, "UpToDate")])).unwrap(),
            TdxTcbStatus::NoMatchingLevel
        );
        assert!(matches!(
            qe_status_with_levels(serde_json::json!([level(4, "SomethingNew")])),
            Err(AttestationError::CertChainError(_))
        ));
    }

    #[test]
    fn qe_tcb_status_combines_with_the_platform() {
        use TdxTcbStatus::*;
        assert_eq!(combine_tcb_status(UpToDate, UpToDate), UpToDate);
        assert_eq!(combine_tcb_status(UpToDate, OutOfDate), OutOfDate);
        assert_eq!(
            combine_tcb_status(ConfigurationNeeded, OutOfDate),
            OutOfDateConfigurationNeeded
        );
        assert_eq!(combine_tcb_status(UpToDate, Revoked), Revoked);
        assert_eq!(
            combine_tcb_status(OutOfDate, NoMatchingLevel),
            NoMatchingLevel
        );
        assert_eq!(combine_tcb_status(Revoked, OutOfDate), Revoked);
        assert_eq!(combine_tcb_status(NoMatchingLevel, Revoked), Revoked);
    }

    #[test]
    fn a_certificate_is_valid_from_not_before_through_not_after() {
        let file = include_bytes!("../../../test_data/collateral/2026-10-14/tcb_signing_chain.pem");
        let signer = &parse_pem_to_der(file).unwrap()[0];
        let (_, cert) = X509Certificate::from_der(signer).unwrap();
        let start = cert.validity().not_before.timestamp();
        let end = cert.validity().not_after.timestamp();
        let check = |at| verify_cert_validity_period(signer, TCB_SIGNING, at);
        assert!(check(start - 1).is_err());
        assert!(check(start).is_ok());
        assert!(check(end).is_ok());
        assert!(check(end + 1).is_err());
    }

    #[test]
    fn split_pem_rejects_unexpected_end_markers() {
        let duplicate_end = format!("{PEM_CERT_BEGIN}\nAQID\n{PEM_CERT_END}\n{PEM_CERT_END}\n");
        for bad in [PEM_CERT_END, &duplicate_end] {
            assert!(matches!(
                split_pem_to_der(bad),
                Err(AttestationError::CertChainError(_))
            ));
        }
    }

    #[test]
    fn split_pem_rejects_malformed_and_excess_blocks() {
        let block = format!("{PEM_CERT_BEGIN}\nAQID\n{PEM_CERT_END}\n");
        for bad in [
            "",
            "not pem",
            &format!("{PEM_CERT_BEGIN}\n{PEM_CERT_END}\n"),
            &format!("{PEM_CERT_BEGIN}\n   \n{PEM_CERT_END}\n"),
            &format!("{PEM_CERT_BEGIN}\nAQID\n"),
            &format!("{PEM_CERT_BEGIN}\nAQID\n{PEM_CERT_BEGIN}\nAQID\n{PEM_CERT_END}\n"),
            &format!("  {PEM_CERT_BEGIN}\nAQID\n{PEM_CERT_END}\n"),
            &format!("{block}{PEM_CERT_END} junk\n"),
            &block.repeat(MAX_PEM_CERTS + 1),
        ] {
            assert!(
                matches!(
                    split_pem_to_der(bad),
                    Err(AttestationError::CertChainError(_))
                ),
                "expected rejection for malformed/excess PEM"
            );
        }
        let max_valid = split_pem_to_der(&block.repeat(MAX_PEM_CERTS)).unwrap();
        assert_eq!(max_valid.len(), MAX_PEM_CERTS);
    }

    #[test]
    fn split_pem_accepts_real_intel_chains_crlf_and_trailing_nul() {
        let file = include_str!("../../../test_data/collateral/2026-10-14/tcb_signing_chain.pem");
        let expected = split_pem_to_der(file).unwrap();
        assert_eq!(expected.len(), 2);

        let lf = file.replace("\r\n", "\n");
        let crlf = lf.replace('\n', "\r\n");
        let nul_after_lf = format!("{lf}\0");
        let nul_before_lf = format!("{}\0\n", lf.trim_end());
        let nul_inline = format!("{}\0\0", lf.trim_end());
        let with_comments = format!(
            "# preamble mentioning BEGIN CERTIFICATE\n{lf}\n# epilogue mentioning END CERTIFICATE\n"
        );
        for variant in [crlf, nul_after_lf, nul_before_lf, nul_inline, with_comments] {
            assert_eq!(split_pem_to_der(&variant).unwrap(), expected);
        }
    }
}

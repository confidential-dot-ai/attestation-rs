//! AMD CRL signature verification and ASK/ASVK issuer revocation checks.

use der::{Decode, Reader};
use signature::Verifier as _;
use spki::DecodePublicKey;
use x509_parser::prelude::{CertificateRevocationList, FromDer as X509FromDer, X509Certificate};

use crate::collateral::{AmdCrl, AmdKey};
use crate::error::{AttestationError, Result};
use crate::types::ProcessorGeneration;

use super::vek::{issuer_der, ParsedVek};

// OID constants for CRL signature algorithm identification.
// x509-parser's verify_signature does not support OID_RSA_PSS (rsaPSS with parameters),
// which Milan ARK uses for CRL signing. We dispatch on OID and verify with the `rsa`
// and `p384` crates directly.
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";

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

pub(super) fn issuer_revoked(
    key: AmdKey,
    crl: &AmdCrl,
    processor_gen: ProcessorGeneration,
) -> Result<bool> {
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

#[cfg(test)]
pub(super) fn mint_issuer(cn: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    (params.self_signed(&key).unwrap(), key)
}

#[cfg(test)]
pub(super) fn mint_crl(
    issuer: &(rcgen::Certificate, rcgen::KeyPair),
    revoked_serial: Option<&[u8]>,
    this_update: time::OffsetDateTime,
    next_update: time::OffsetDateTime,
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

#[cfg(test)]
pub(super) fn genoa_crl(der: Vec<u8>) -> AmdCrl {
    AmdCrl {
        der,
        generation: ProcessorGeneration::Genoa,
        key: AmdKey::Vcek,
        this_update: 0,
        next_update: 0,
        number: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platforms::snp::verify::tests::{valid_window, LIVE_VCEK_GENOA};
    use crate::testing;

    #[test]
    fn a_crl_listing_the_veks_ask_revokes_it() {
        // AMD CRLs list ASK/ASVK serials; a VEK is revoked through its issuer.
        let ask = crate::platforms::snp::certs::get_ask(ProcessorGeneration::Genoa);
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

    #[test]
    fn a_crl_for_another_generation_or_key_is_refused() {
        let mut crl = genoa_crl(Vec::new());
        crl.generation = ProcessorGeneration::Milan;
        assert!(vek_revoked(LIVE_VCEK_GENOA, &crl, ProcessorGeneration::Genoa).is_err());
        crl.generation = ProcessorGeneration::Genoa;
        crl.key = AmdKey::Vlek;
        assert!(vek_revoked(LIVE_VCEK_GENOA, &crl, ProcessorGeneration::Genoa).is_err());
    }
}

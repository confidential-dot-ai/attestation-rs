//! A GPU's certificate chain, checked against NVIDIA's device root before any
//! of the GPU's evidence reaches NVIDIA's SDK, whose parsers read the chain
//! before checking it.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use der::Decode;
use pem::{EncodeConfig, LineEnding, Pem};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::Certificate;

use super::status::unix_seconds;
use crate::collateral::refused;
use crate::error::Result;
use crate::platforms::nvidia_gpu::verify::verify_cert_signature;

/// A Hopper or Blackwell chain has 5 certificates, each under 1 KiB.
const MAX_CERTIFICATES: usize = 8;
const MAX_CERTIFICATE_BYTES: usize = 4096;
/// A B200's chain is 6.4 KiB of base64.
const MAX_CHAIN_BASE64_BYTES: usize = 64 * 1024;

/// NVIDIA's device root, as NVIDIA's SDK pins it (`DEVICE_ROOT_CERT`, the same
/// in 1.2.0 and 2.1.0). Check it again when the SDK is bumped.
const NVIDIA_DEVICE_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIICCzCCAZCgAwIBAgIQLTZwscoQBBHB/sDoKgZbVDAKBggqhkjOPQQDAzA1MSIw
IAYDVQQDDBlOVklESUEgRGV2aWNlIElkZW50aXR5IENBMQ8wDQYDVQQKDAZOVklE
SUEwIBcNMjExMTA1MDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMDUxIjAgBgNVBAMM
GU5WSURJQSBEZXZpY2UgSWRlbnRpdHkgQ0ExDzANBgNVBAoMBk5WSURJQTB2MBAG
ByqGSM49AgEGBSuBBAAiA2IABA5MFKM7+KViZljbQSlgfky/RRnEQScW9NDZF8SX
gAW96r6u/Ve8ZggtcYpPi2BS4VFu6KfEIrhN6FcHG7WP05W+oM+hxj7nyA1r1jkB
2Ry70YfThX3Ba1zOryOP+MJ9vaNjMGEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAQYwHQYDVR0OBBYEFFeF/4PyY8xlfWi3Olv0jUrL+0lfMB8GA1UdIwQY
MBaAFFeF/4PyY8xlfWi3Olv0jUrL+0lfMAoGCCqGSM49BAMDA2kAMGYCMQCPeFM3
TASsKQVaT+8S0sO9u97PVGCpE9d/I42IT7k3UUOLSR/qvJynVOD1vQKVXf0CMQC+
EY55WYoDBvs2wPAH1Gw4LbcwUN8QCff8bFmV4ZxjCRr4WXTLFHBKjbfneGSBWwA=
-----END CERTIFICATE-----";

/// `cert_chain_b64`, a GPU's chain as base64 of PEM certificates leaf first,
/// refused unless NVIDIA's device root issued it and every certificate began
/// by `now` (Unix seconds). Returned as the SDK is given it: re-encoded from
/// the certificates checked here.
pub(crate) fn checked(cert_chain_b64: &str, now: i64) -> Result<String> {
    let refuse = |why: String| refused(format!("GPU certificate chain: {why}"));
    let chain = certificates(cert_chain_b64).map_err(refuse)?;
    let root = pem::parse(NVIDIA_DEVICE_ROOT).map_err(|e| refuse(e.to_string()))?;
    issued_by(root.contents(), &chain, now).map_err(refuse)?;
    let lf = EncodeConfig::new().set_line_ending(LineEnding::LF);
    let pem: String = chain
        .iter()
        .map(|(der, _)| pem::encode_config(&Pem::new("CERTIFICATE", der.as_slice()), lf))
        .collect();
    Ok(STANDARD.encode(pem))
}

/// Each certificate in `cert_chain_b64`, as DER and parsed.
fn certificates(cert_chain_b64: &str) -> std::result::Result<Vec<(Vec<u8>, Certificate)>, String> {
    if cert_chain_b64.len() > MAX_CHAIN_BASE64_BYTES {
        return Err(format!("over {MAX_CHAIN_BASE64_BYTES} bytes of base64"));
    }
    let text = STANDARD
        .decode(cert_chain_b64)
        .map_err(|e| format!("not base64: {e}"))?;
    let blocks = pem::parse_many(text).map_err(|e| format!("unreadable PEM: {e}"))?;
    if blocks.len() > MAX_CERTIFICATES {
        return Err(format!("over {MAX_CERTIFICATES} certificates"));
    }
    blocks
        .into_iter()
        .map(|block| {
            if block.tag() != "CERTIFICATE" {
                return Err(format!("a PEM block of {}", block.tag()));
            }
            let der = block.into_contents();
            if der.len() > MAX_CERTIFICATE_BYTES {
                return Err(format!("a certificate over {MAX_CERTIFICATE_BYTES} bytes"));
            }
            let certificate =
                Certificate::from_der(&der).map_err(|e| format!("unreadable certificate: {e}"))?;
            Ok((der, certificate))
        })
        .collect()
}

/// Whether `chain`, leaf first, ends in `root` byte for byte, each other
/// certificate signed by the next, checked from the root down, under the
/// next's name, and the next a CA; and every certificate began by `now`.
fn issued_by(
    root: &[u8],
    chain: &[(Vec<u8>, Certificate)],
    now: i64,
) -> std::result::Result<(), String> {
    if chain.len() < 2 || chain.last().map(|(der, _)| der.as_slice()) != Some(root) {
        return Err("a chain that does not end in NVIDIA's device root".into());
    }
    for (index, pair) in chain.windows(2).enumerate().rev() {
        let (subject, issuer) = (&pair[0].1, &pair[1].1);
        verify_cert_signature(subject, issuer, index)
            .map_err(|_| format!("certificate {index} is not signed by the next"))?;
        if subject.tbs_certificate.issuer != issuer.tbs_certificate.subject {
            return Err(format!("certificate {index} names another issuer"));
        }
        let constraints = issuer.tbs_certificate.get::<BasicConstraints>();
        let constraints = constraints.map_err(|e| format!("unreadable basicConstraints: {e}"))?;
        if !constraints.is_some_and(|(_critical, constraints)| constraints.ca) {
            return Err(format!("certificate {} is not a CA", index + 1));
        }
    }
    for (index, (_, certificate)) in chain.iter().enumerate() {
        let began = certificate.tbs_certificate.validity.not_before;
        if unix_seconds(began.to_unix_duration()) > now {
            return Err(format!(
                "certificate {index} begins at {began}, after the verification time {now}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints::Unconstrained, CertificateParams, DnType, IsCa, KeyPair};

    use super::super::b200::{bundle, CAPTURED};
    use super::*;
    use crate::error::AttestationError;

    /// 2023-06-20T00:00:00Z, when the B200's own certificates began.
    const B200_CHAIN_BEGAN: i64 = 1_687_219_200;

    fn b200_chain() -> String {
        bundle().devices[0].cert_chain_b64.clone()
    }

    fn refusal(cert_chain_b64: &str, now: i64) -> String {
        let err = checked(cert_chain_b64, now).unwrap_err();
        assert!(
            matches!(err, AttestationError::CertChainError(_)),
            "not a certificate chain refusal"
        );
        err.to_string()
    }

    fn chain_b64(certificates: &[&rcgen::Certificate]) -> String {
        STANDARD.encode(certificates.iter().map(|c| c.pem()).collect::<String>())
    }

    #[test]
    fn the_b200_chain_passes_and_reaches_the_sdk_as_it_came() {
        assert_eq!(checked(&b200_chain(), CAPTURED).unwrap(), b200_chain());
        assert_eq!(
            checked(&b200_chain(), B200_CHAIN_BEGAN).unwrap(),
            b200_chain()
        );
    }

    #[test]
    fn a_self_signed_chain_is_refused() {
        let (root_key, leaf_key) = (KeyPair::generate().unwrap(), KeyPair::generate().unwrap());
        let root = issued("root", IsCa::Ca(Unconstrained), &root_key, None);
        let leaf = issued("leaf", IsCa::NoCa, &leaf_key, Some((&root, &root_key)));
        for (case, chain) in [chain_b64(&[&root]), chain_b64(&[&leaf, &root])]
            .iter()
            .enumerate()
        {
            let why = refusal(chain, CAPTURED);
            assert!(
                why.contains("does not end in NVIDIA's device root"),
                "case {case}"
            );
        }
    }

    #[test]
    fn a_chain_with_a_certificate_not_yet_begun_is_refused() {
        let why = refusal(&b200_chain(), B200_CHAIN_BEGAN - 1);
        assert!(
            why.contains("after the verification time"),
            "a chain not yet begun"
        );
    }

    #[test]
    fn a_chain_over_the_base64_limit_is_refused_before_decoding() {
        let over = "A".repeat(MAX_CHAIN_BASE64_BYTES + 4);
        assert!(refusal(&over, CAPTURED).contains("bytes of base64"));
        let at_limit = refusal(&"A".repeat(MAX_CHAIN_BASE64_BYTES), CAPTURED);
        assert!(!at_limit.contains("bytes of base64"), "the limit itself");
        assert!(refusal(&format!(" {}", b200_chain()), CAPTURED).contains("not base64"));
    }

    #[test]
    fn a_chain_short_of_the_root_or_out_of_order_is_refused() {
        let text = String::from_utf8(STANDARD.decode(b200_chain()).unwrap()).unwrap();
        let mut blocks: Vec<&str> = text
            .split_inclusive("-----END CERTIFICATE-----\n")
            .collect();
        let without_root = STANDARD.encode(blocks[..4].concat());
        assert!(refusal(&without_root, CAPTURED).contains("does not end"));
        blocks.swap(1, 2);
        let swapped = STANDARD.encode(blocks.concat());
        assert!(refusal(&swapped, CAPTURED).contains("certificate 2 is not signed by the next"));
    }

    /// A certificate named `name` under `key`, signed by `issuer` or itself.
    fn issued(
        name: &str,
        is_ca: IsCa,
        key: &KeyPair,
        issuer: Option<(&rcgen::Certificate, &KeyPair)>,
    ) -> rcgen::Certificate {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = is_ca;
        match issuer {
            Some((cert, issuer_key)) => params.signed_by(key, cert, issuer_key),
            None => params.self_signed(key),
        }
        .unwrap()
    }

    fn checked_under(root: &rcgen::Certificate, chain: &[&rcgen::Certificate]) -> String {
        let chain = certificates(&chain_b64(chain)).unwrap();
        issued_by(root.der(), &chain, CAPTURED).unwrap_err()
    }

    #[test]
    fn each_issuer_must_be_a_ca_under_the_name_its_subject_names() {
        let ca = || IsCa::Ca(Unconstrained);
        let (root_key, ca_key, leaf_key) = (
            KeyPair::generate().unwrap(),
            KeyPair::generate().unwrap(),
            KeyPair::generate().unwrap(),
        );
        let root = issued("root", ca(), &root_key, None);
        let named_a = issued("A", ca(), &ca_key, Some((&root, &root_key)));
        let named_b = issued("B", ca(), &ca_key, Some((&root, &root_key)));
        let leaf_under_b = issued("leaf", IsCa::NoCa, &leaf_key, Some((&named_b, &ca_key)));
        let chain = certificates(&chain_b64(&[&leaf_under_b, &named_b, &root])).unwrap();
        assert_eq!(issued_by(root.der(), &chain, CAPTURED), Ok(()));
        assert_eq!(
            checked_under(&root, &[&leaf_under_b, &named_a, &root]),
            "certificate 0 names another issuer"
        );

        let not_ca = issued("A", IsCa::ExplicitNoCa, &ca_key, Some((&root, &root_key)));
        let leaf = issued("leaf", IsCa::NoCa, &leaf_key, Some((&not_ca, &ca_key)));
        assert_eq!(
            checked_under(&root, &[&leaf, &not_ca, &root]),
            "certificate 1 is not a CA"
        );
    }
}

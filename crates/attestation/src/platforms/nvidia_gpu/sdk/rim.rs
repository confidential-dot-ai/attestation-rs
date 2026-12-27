//! A RIM as served to NVIDIA's SDK, accepted only when nothing but a signer
//! chain NVIDIA's RIM root issued can check its signature.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use der::oid::AssociatedOid;
use der::Decode;
use roxmltree::{Document, Node, ParsingOptions};
use serde::Deserialize;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
use x509_cert::Certificate;

use super::status::unix_seconds;
use crate::collateral::refused;
use crate::error::Result;
use crate::platforms::nvidia_gpu::verify::verify_cert_signature;

const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// A RIM service answer is about 28 KB.
pub(super) const MAX_RIM_BYTES: usize = 256 << 10;

/// A B200 RIM has about 170 nodes.
const MAX_NODES: u32 = 4096;

/// A B200 RIM declares 6 namespaces.
const MAX_NAMESPACES: usize = 16;

/// A B200 RIM has about 490 attributes, at most 13 on one element.
const MAX_ATTRIBUTES: usize = 2048;
const MAX_ELEMENT_ATTRIBUTES: usize = 32;

/// A B200 RIM's signer chain has 4 certificates, each under 1 KB.
const MAX_SIGNER_CERTIFICATES: usize = 5;
const MAX_CERTIFICATE_BYTES: usize = 4096;

/// The most of a RIM's id an error shows.
const MAX_ID_SHOWN: usize = 128;

const PLAIN_DECLARATION: &str = r#"<?xml version="1.0" encoding="UTF-8"?>"#;

/// Text in names roxmltree reads apart from libxml2. It reads a name starting
/// with `:`, which follows `<`, `</` or whitespace, as unprefixed, and any
/// attribute named `xmlns`, `p:xmlns` too, as the default namespace.
const MISREAD_NAMES: [&str; 7] = ["<:", "</:", " :", "\t:", "\r:", "\n:", ":xmlns"];

/// The algorithms of every NVIDIA RIM seen, and the only ones accepted.
const C14N_1_1: &str = "http://www.w3.org/2006/12/xml-c14n11";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// NVIDIA's RIM root, as NVIDIA's SDK pins it (`RIM_ROOT_CERT`, the same in
/// 1.2.0 and 2.1.0). Check it again when the SDK is bumped.
const NVIDIA_RIM_ROOT: &str = "-----BEGIN CERTIFICATE-----
MIICKTCCAbCgAwIBAgIQRdrjoA5QN73fh1N17LXicDAKBggqhkjOPQQDAzBFMQsw
CQYDVQQGEwJVUzEPMA0GA1UECgwGTlZJRElBMSUwIwYDVQQDDBxOVklESUEgQ29S
SU0gc2lnbmluZyBSb290IENBMCAXDTIzMDMxNjE1MzczNFoYDzIwNTMwMzA4MTUz
NzM0WjBFMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGTlZJRElBMSUwIwYDVQQDDBxO
VklESUEgQ29SSU0gc2lnbmluZyBSb290IENBMHYwEAYHKoZIzj0CAQYFK4EEACID
YgAEuECyi9vNM+Iw2lfUzyBldHAwaC1HF7TCgp12QcEyUTm3Tagxwr48d55+K2VI
lWYIDk7NlAIQdcV/Ff7euGLI+Qauj93HsSI4WX298PpW54RTgz9tC+Q684caR/BX
WEeZo2MwYTAdBgNVHQ4EFgQUpaXrOPK4ZDAk08DBskn594zeZjAwHwYDVR0jBBgw
FoAUpaXrOPK4ZDAk08DBskn594zeZjAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8B
Af8EBAMCAQYwCgYIKoZIzj0EAwMDZwAwZAIwHGDyscDP6ihHqRvZlI3eqZ4YkvjE
1duaN84tAHRVgxVMvNrp5Tnom3idHYGW/dskAjATvjIx6VzHm/4e2GiZAyZEIUBD
OKPzp5ei/A0iUZpdvngenDwV8Qa/wGdiTmJ7Bp4=
-----END CERTIFICATE-----";

/// A RIM as NVIDIA's RIM service answers with it: the XML in base64.
#[derive(Deserialize)]
struct RimServiceAnswer {
    id: String,
    rim: String,
}

/// A RIM whose signature only its signer chain, which NVIDIA's RIM root
/// issued, can check.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NvidiaSignedRim {
    signer_chain_began: i64,
}

impl NvidiaSignedRim {
    /// `rim`, a RIM service answer exactly as served to NVIDIA's SDK.
    pub(crate) fn of(rim: &[u8]) -> Result<Self> {
        Self::parse(rim, None)
    }

    /// `rim`, a RIM service answer whose `id` must equal `expected_id`.
    #[cfg(all(feature = "nvidia-gpu-attest", target_os = "linux"))]
    pub(super) fn of_expected_id(expected_id: &str, rim: &[u8]) -> Result<Self> {
        Self::parse(rim, Some(expected_id))
    }

    fn parse(rim: &[u8], expected_id: Option<&str>) -> Result<Self> {
        if rim.len() > MAX_RIM_BYTES {
            return Err(refused(format!("a RIM over {MAX_RIM_BYTES} bytes")));
        }
        let answer: RimServiceAnswer =
            serde_json::from_slice(rim).map_err(|e| refused(format!("unreadable RIM: {e}")))?;
        let id: String = answer.id.escape_default().take(MAX_ID_SHOWN).collect();
        let refuse = |why: String| refused(format!("RIM {id}: {why}"));
        if let Some(expected) = expected_id {
            if answer.id != expected {
                let shown: String = expected.escape_default().take(MAX_ID_SHOWN).collect();
                return Err(refuse(format!("expected id {shown}")));
            }
        }
        let xml = STANDARD
            .decode(&answer.rim)
            .map_err(|e| refuse(e.to_string()))?;
        let chain = signer_chain(&xml).map_err(refuse)?;
        let starts = chain
            .iter()
            .map(|certificate| certificate.tbs_certificate.validity.not_before)
            .map(|not_before| unix_seconds(not_before.to_unix_duration()));
        let signer_chain_began = starts
            .max()
            .ok_or_else(|| refuse("no signer certificate".into()))?;
        Ok(Self { signer_chain_began })
    }

    /// When the last certificate of its signer chain began (Unix seconds).
    pub(crate) fn signer_chain_began(&self) -> i64 {
        self.signer_chain_began
    }
}

/// The certificates the signature of `xml` names, leaf first and NVIDIA's RIM
/// root last, refused unless they alone can check it.
fn signer_chain(xml: &[u8]) -> std::result::Result<Vec<Certificate>, String> {
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        entity_resolver: None,
    };
    let document = Document::parse_with_options(plain_text(xml)?, options)
        .map_err(|e| format!("unreadable XML: {e}"))?;
    plain_markup(&document)?;
    issued_by_nvidia(&signature_certificates(the_signature(&document)?)?)
}

/// `xml` as text the SDK's libxml2 reads alike: UTF-8, without a byte order
/// mark, CDATA, [`MISREAD_NAMES`], or a declaration other than
/// [`PLAIN_DECLARATION`]. Every namespace declaration names `xmlns` and every
/// attribute holds an `=`, so counting them bounds both before parsing.
fn plain_text(xml: &[u8]) -> std::result::Result<&str, String> {
    let text = std::str::from_utf8(xml).map_err(|e| e.to_string())?;
    if text.starts_with('\u{feff}') {
        return Err("a byte order mark".into());
    }
    if text.starts_with("<?xml") && !text.starts_with(PLAIN_DECLARATION) {
        return Err("an XML declaration other than plain UTF-8".into());
    }
    if text.contains("<![CDATA[") {
        return Err("CDATA".into());
    }
    if let Some(misread) = MISREAD_NAMES.iter().find(|name| text.contains(*name)) {
        return Err(format!("a name libxml2 reads otherwise: {misread:?}"));
    }
    if text.matches("xmlns").count() > MAX_NAMESPACES {
        return Err(format!("over {MAX_NAMESPACES} namespace declarations"));
    }
    if text.matches('=').count() > MAX_ATTRIBUTES {
        return Err(format!("over {MAX_ATTRIBUTES} attributes"));
    }
    Ok(text)
}

/// Elements, with at most [`MAX_ELEMENT_ATTRIBUTES`] attributes each, and
/// text alone, with every prefix bound to a namespace and at most one default
/// namespace: libxml2 ignores `xmlns:prefix=""` and keeps the outer binding,
/// and refuses a second `xmlns` where roxmltree keeps the first.
fn plain_markup(document: &Document) -> std::result::Result<(), String> {
    for node in document.descendants() {
        if node.is_comment() || node.is_pi() {
            return Err(format!(
                "markup other than elements: {:?}",
                node.node_type()
            ));
        }
        if node.attributes().len() > MAX_ELEMENT_ATTRIBUTES {
            return Err(format!(
                "an element with over {MAX_ELEMENT_ATTRIBUTES} attributes"
            ));
        }
        if node
            .namespaces()
            .any(|ns| ns.name().is_some() && ns.uri().is_empty())
        {
            return Err("a prefix bound to no namespace".into());
        }
        if node.namespaces().filter(|ns| ns.name().is_none()).count() > 1 {
            return Err("two default namespaces".into());
        }
    }
    Ok(())
}

/// The one XML-DSig `Signature`, a child of the root element, holding every
/// other XML-DSig element in the document.
fn the_signature<'a, 'input>(
    document: &'a Document<'input>,
) -> std::result::Result<Node<'a, 'input>, String> {
    let dsig: Vec<Node> = document
        .descendants()
        .filter(|node| node.tag_name().namespace() == Some(DSIG))
        .collect();
    let signatures: Vec<Node> = dsig
        .iter()
        .copied()
        .filter(|node| node.tag_name().name() == "Signature")
        .collect();
    let [signature] = signatures[..] else {
        return Err(format!("{} signatures", signatures.len()));
    };
    if signature.parent() != Some(document.root_element()) {
        return Err("a signature not under the root element".into());
    }
    if let Some(outside) = dsig
        .iter()
        .find(|node| !node.ancestors().any(|a| a == signature))
    {
        return Err(format!(
            "{} outside the signature",
            outside.tag_name().name()
        ));
    }
    Ok(signature)
}

/// The certificates, as DER, in the `KeyInfo` of a signature over the whole
/// document, which names no key but theirs.
fn signature_certificates(signature: Node) -> std::result::Result<Vec<Vec<u8>>, String> {
    exact_attributes(signature)?;
    let [signed_info, value, key_info] =
        dsig_children(signature, ["SignedInfo", "SignatureValue", "KeyInfo"])?;
    signs_the_whole_document(signed_info)?;
    no_elements(value)?;
    let [x509_data] = dsig_children(key_info, ["X509Data"])?;
    let certificates: Vec<Node> = x509_data.children().filter(Node::is_element).collect();
    if certificates.len() > MAX_SIGNER_CERTIFICATES {
        return Err(format!(
            "over {MAX_SIGNER_CERTIFICATES} signer certificates"
        ));
    }
    certificates.into_iter().map(certificate).collect()
}

/// Every element of `signature`, itself included, with exactly the attributes
/// XML-DSig gives it here, unprefixed, since libxml2 reads an attribute by its
/// local name alone.
fn exact_attributes(signature: Node) -> std::result::Result<(), String> {
    for element in signature.descendants().filter(Node::is_element) {
        let name = element.tag_name().name();
        let expected: &[&str] = match name {
            "CanonicalizationMethod" | "SignatureMethod" | "Transform" | "DigestMethod" => {
                &["Algorithm"]
            }
            "Reference" => &["URI"],
            _ => &[],
        };
        if !has_exactly(element, expected) {
            return Err(format!("{name} with attributes other than {expected:?}"));
        }
    }
    Ok(())
}

/// The attributes of `element` are `expected`, unprefixed, in any order.
fn has_exactly(element: Node, expected: &[&str]) -> bool {
    element.attributes().len() == expected.len()
        && element
            .attributes()
            .all(|a| a.namespace().is_none() && expected.contains(&a.name()))
}

/// One reference, to the document without its signature, canonicalized and
/// digested by the accepted algorithms.
fn signs_the_whole_document(signed_info: Node) -> std::result::Result<(), String> {
    let [canonicalization, method, reference] = dsig_children(
        signed_info,
        ["CanonicalizationMethod", "SignatureMethod", "Reference"],
    )?;
    algorithm(canonicalization, C14N_1_1)?;
    algorithm(method, ECDSA_SHA384)?;
    if reference.attribute("URI") != Some("") {
        return Err("a reference to other than the whole document".into());
    }
    let [transforms, digest, digest_value] =
        dsig_children(reference, ["Transforms", "DigestMethod", "DigestValue"])?;
    let [enveloped, canonicalization] = dsig_children(transforms, ["Transform", "Transform"])?;
    algorithm(enveloped, ENVELOPED_SIGNATURE)?;
    algorithm(canonicalization, C14N_1_1)?;
    algorithm(digest, SHA384)?;
    no_elements(digest_value)
}

/// The element children of `node`, which must be the XML-DSig `names` in order.
fn dsig_children<'a, 'input, const N: usize>(
    node: Node<'a, 'input>,
    names: [&str; N],
) -> std::result::Result<[Node<'a, 'input>; N], String> {
    let other = || format!("{} holds other than {names:?}", node.tag_name().name());
    let children: [Node; N] = node
        .children()
        .filter(Node::is_element)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| other())?;
    if children
        .iter()
        .zip(names)
        .all(|(child, name)| is_dsig(child, name))
    {
        Ok(children)
    } else {
        Err(other())
    }
}

fn is_dsig(node: &Node, name: &str) -> bool {
    node.tag_name().namespace() == Some(DSIG) && node.tag_name().name() == name
}

fn no_elements(node: Node) -> std::result::Result<(), String> {
    match node.children().find(Node::is_element) {
        Some(child) => Err(format!(
            "{} holds {}",
            node.tag_name().name(),
            child.tag_name().name()
        )),
        None => Ok(()),
    }
}

fn algorithm(node: Node, allowed: &str) -> std::result::Result<(), String> {
    no_elements(node)?;
    match node.attribute("Algorithm") {
        Some(algorithm) if algorithm == allowed => Ok(()),
        other => Err(format!("{} {other:?}", node.tag_name().name())),
    }
}

fn certificate(node: Node) -> std::result::Result<Vec<u8>, String> {
    if !is_dsig(&node, "X509Certificate") {
        return Err(format!("X509Data holds {}", node.tag_name().name()));
    }
    no_elements(node)?;
    let base64: String = node
        .text()
        .unwrap_or_default()
        .split_ascii_whitespace()
        .collect();
    let der = STANDARD
        .decode(base64)
        .map_err(|e| format!("a signer certificate is not base64: {e}"))?;
    if der.len() > MAX_CERTIFICATE_BYTES {
        return Err(format!(
            "a signer certificate over {MAX_CERTIFICATE_BYTES} bytes"
        ));
    }
    Ok(der)
}

/// `chain`, leaf first, parsed: the last certificate is NVIDIA's RIM root,
/// byte for byte, no certificate appears twice, even signed anew, and each
/// other is issued by the next, checked from the root down, within X.509 path
/// constraints.
fn issued_by_nvidia(chain: &[Vec<u8>]) -> std::result::Result<Vec<Certificate>, String> {
    let root = pem::parse(NVIDIA_RIM_ROOT).map_err(|e| e.to_string())?;
    if chain.last().map(Vec::as_slice) != Some(root.contents()) {
        return Err("a signer chain that does not end in NVIDIA's RIM root".into());
    }
    let chain = chain
        .iter()
        .map(|der| Certificate::from_der(der))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("unreadable signer certificate: {e}"))?;
    let twice = (1..chain.len()).any(|index| {
        let tbs = &chain[index].tbs_certificate;
        chain[..index]
            .iter()
            .any(|earlier| earlier.tbs_certificate == *tbs)
    });
    if twice {
        return Err("a signer certificate twice in the chain".into());
    }
    for (index, pair) in chain.windows(2).enumerate().rev() {
        issued_by(&pair[0], &pair[1], index)?;
    }
    within_path_constraints(&chain)?;
    Ok(chain)
}

/// `certificate`, at `index` in its chain, issued by `issuer`: named as its
/// issuer, and signed by its key under the one algorithm `certificate` names.
fn issued_by(
    certificate: &Certificate,
    issuer: &Certificate,
    index: usize,
) -> std::result::Result<(), String> {
    if certificate.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(format!(
            "signer certificate {index} names an issuer other than the next"
        ));
    }
    if certificate.signature_algorithm != certificate.tbs_certificate.signature {
        return Err(format!(
            "signer certificate {index} names two signature algorithms"
        ));
    }
    // INVARIANT: the raw bytes `verify_cert_signature` checks are the whole signature.
    if certificate.signature.as_bytes().is_none() {
        return Err(format!(
            "signer certificate {index} has a signature with unused bits"
        ));
    }
    verify_cert_signature(certificate, issuer, index)
        .map_err(|_| format!("signer certificate {index} is not issued by the next"))
}

/// `chain`, leaf first, within X.509 path constraints: every issuer a CA that
/// may sign certificates, with no more CAs below it than its path length
/// allows, and the leaf a certificate that may sign and is not a CA.
fn within_path_constraints(chain: &[Certificate]) -> std::result::Result<(), String> {
    let [leaf, issuers @ ..] = chain else {
        return Err("no signer certificate".into());
    };
    for (cas_below, issuer) in issuers.iter().enumerate() {
        let index = cas_below + 1;
        let Some(constraints) = extension::<BasicConstraints>(issuer)? else {
            return Err(format!(
                "signer certificate {index} has no basicConstraints"
            ));
        };
        if !constraints.ca {
            return Err(format!("signer certificate {index} is not a CA"));
        }
        if let Some(most) = constraints.path_len_constraint {
            if usize::from(most) < cas_below {
                return Err(format!(
                    "signer certificate {index} allows {most} CAs below it, not {cas_below}"
                ));
            }
        }
        if extension::<KeyUsage>(issuer)?.is_some_and(|usage| !usage.key_cert_sign()) {
            return Err(format!(
                "signer certificate {index} has a keyUsage without keyCertSign"
            ));
        }
    }
    if !extension::<KeyUsage>(leaf)?.is_some_and(|usage| usage.digital_signature()) {
        return Err("a signing certificate without keyUsage digitalSignature".into());
    }
    if extension::<BasicConstraints>(leaf)?.is_some_and(|constraints| constraints.ca) {
        return Err("a signing certificate that is a CA".into());
    }
    Ok(())
}

/// `certificate`'s `T` extension, if any; more than one is refused.
fn extension<'a, T>(certificate: &'a Certificate) -> std::result::Result<Option<T>, String>
where
    T: Decode<'a> + AssociatedOid,
{
    let found = certificate.tbs_certificate.get::<T>();
    let found = found.map_err(|e| format!("unreadable or repeated extension {}: {e}", T::OID))?;
    Ok(found.map(|(_critical, value)| value))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use der::Encode;
    use rcgen::BasicConstraints::{Constrained, Unconstrained};
    use rcgen::DnType::{self, *};
    use rcgen::IsCa;
    use rcgen::KeyUsagePurpose::{self, CrlSign, DigitalSignature, KeyCertSign};
    use serde_json::Value;

    use super::super::b200::{read, RIMS};
    use super::*;
    use crate::error::AttestationError;

    /// 2026-04-24T05:42:55Z, when the driver RIM's signer certificate began.
    const DRIVER_RIM_SIGNER_START: i64 = 1_777_009_375;
    /// 2026-03-04T19:58:37Z, when the VBIOS RIM's signer certificate began.
    const VBIOS_RIM_SIGNER_START: i64 = 1_772_654_317;
    /// XML whose RIM service answer stays within [`MAX_RIM_BYTES`].
    const XML_WITHIN_THE_SIZE_LIMIT: usize = 196_000;

    const ROOT: &str = "<SoftwareIdentity";
    const X509_DATA: &str = "<ds:X509Data>";
    const X509_DATA_END: &str = "</ds:X509Data>";
    const CERTIFICATE: &str = "<ds:X509Certificate>";
    const SIGNED_INFO: &str = "<ds:SignedInfo>";
    const KEY_VALUE: &str = "<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus>\
        <ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>";

    fn driver_rim() -> Value {
        serde_json::from_slice(&read(&format!("rims/{}.json", RIMS[0]))).unwrap()
    }

    fn driver_rim_xml() -> String {
        let xml = STANDARD.decode(driver_rim()["rim"].as_str().unwrap());
        String::from_utf8(xml.unwrap()).unwrap()
    }

    /// The driver RIM's service answer, holding `xml`.
    fn answer(xml: &str) -> Vec<u8> {
        let mut answer = driver_rim();
        answer["rim"] = STANDARD.encode(xml).into();
        serde_json::to_vec(&answer).unwrap()
    }

    /// Whether `answer` is accepted; a refusal is a final error.
    fn accepted_answer(answer: &[u8]) -> bool {
        match NvidiaSignedRim::of(answer) {
            Ok(_) => true,
            Err(AttestationError::CertChainError(_)) => false,
            Err(_) => panic!("a refusal that is not final"),
        }
    }

    fn accepted(xml: &str) -> bool {
        accepted_answer(&answer(xml))
    }

    /// The driver RIM with its first `from` made `to`, for each `(what, from, to)`, is refused.
    fn assert_refused(edits: &[(&str, &str, &str)]) {
        let xml = driver_rim_xml();
        for (what, from, to) in edits {
            assert!(!accepted(&xml.replacen(from, to, 1)), "{what}");
        }
    }

    /// The text between the first `start` and the next `end` in `xml`.
    fn between<'a>(xml: &'a str, start: &str, end: &str) -> &'a str {
        let from = xml.find(start).unwrap() + start.len();
        &xml[from..from + xml[from..].find(end).unwrap()]
    }

    /// Whether the driver RIM is accepted with its `X509Data` holding `chain`.
    fn accepted_with(chain: &[&[u8]]) -> bool {
        accepted(&with_chain(chain))
    }

    /// The driver RIM with its `X509Data` holding `chain`.
    fn with_chain(chain: &[&[u8]]) -> String {
        let xml = driver_rim_xml();
        let encoded = chain.iter().map(|der| STANDARD.encode(der));
        let elements: String = encoded
            .map(|der| format!("{CERTIFICATE}{der}</ds:X509Certificate>"))
            .collect();
        xml.replacen(between(&xml, X509_DATA, X509_DATA_END), &elements, 1)
    }

    fn nvidia_chain() -> Vec<Vec<u8>> {
        let xml = driver_rim_xml();
        let texts = xml.split(CERTIFICATE).skip(1);
        let texts = texts.map(|text| text.split('<').next().unwrap().split_ascii_whitespace());
        texts
            .map(|text| STANDARD.decode(text.collect::<String>()).unwrap())
            .collect()
    }

    /// A certificate under a fresh key that names `issuer` as its issuer.
    fn issued_in_the_name_of(issuer: &[(DnType, &str)]) -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut issuer_params = rcgen::CertificateParams::default();
        for (kind, value) in issuer {
            issuer_params.distinguished_name.push(kind.clone(), *value);
        }
        let issuer = issuer_params.self_signed(&key).unwrap();
        let certificate = rcgen::CertificateParams::default().signed_by(&key, &issuer, &key);
        certificate.unwrap().der().to_vec()
    }

    #[test]
    fn the_b200_rims_are_signed_by_nvidia_and_began_with_their_last_certificate() {
        let began = |id: &str| {
            let rim = NvidiaSignedRim::of(&read(&format!("rims/{id}.json"))).unwrap();
            rim.signer_chain_began()
        };
        assert_eq!(began(RIMS[0]), DRIVER_RIM_SIGNER_START);
        assert_eq!(began(RIMS[1]), VBIOS_RIM_SIGNER_START);
    }

    #[test]
    fn the_signature_is_found_by_namespace_not_prefix() {
        let renamed = driver_rim_xml().replace("ds:", "dsig:");
        assert!(accepted(&renamed.replace("xmlns:ds=", "xmlns:dsig=")));
        assert_refused(&[("another URI", DSIG, "http://example.com/dsig#")]);
    }

    #[test]
    fn a_key_other_than_the_signer_chain_is_refused_anywhere() {
        let xml = driver_rim_xml();
        let attacker_value = STANDARD.encode([7; 256]);
        let attack = xml
            .replacen(
                between(&xml, "<ds:SignatureValue>", "<"),
                &attacker_value,
                1,
            )
            .replacen("ecdsa-sha384", "rsa-sha256", 1)
            .replacen(X509_DATA, &format!("{KEY_VALUE}{X509_DATA}"), 1);
        assert!(!accepted(&attack), "a KeyValue beside NVIDIA's chain");
        let declared = format!(r#"<ds:KeyValue xmlns:ds="{DSIG}">"#);
        let outside = KEY_VALUE.replacen("<ds:KeyValue>", &declared, 1) + "<ds:Signature ";
        let name = format!("<ds:KeyName>N</ds:KeyName>{X509_DATA}");
        let retrieval = format!(r##"<ds:RetrievalMethod URI="#k"/>{X509_DATA}"##);
        let ski = format!("<ds:X509SKI>AQAB</ds:X509SKI>{X509_DATA_END}");
        let issuer_serial = format!("<ds:X509IssuerSerial/>{X509_DATA_END}");
        let key_info = between(&xml, "</ds:SignatureValue>", "</ds:Signature>");
        assert_refused(&[
            ("KeyName", X509_DATA, &name),
            ("RetrievalMethod", X509_DATA, &retrieval),
            ("X509SKI", X509_DATA_END, &ski),
            ("X509IssuerSerial", X509_DATA_END, &issuer_serial),
            ("KeyValue outside", "<ds:Signature ", &outside),
            ("no KeyInfo", key_info, ""),
        ]);
    }

    #[test]
    fn a_signer_chain_other_than_nvidias_is_refused() {
        let nvidia = nvidia_chain();
        let [leaf, l3, ca, root] = [&nvidia[0][..], &nvidia[1], &nvidia[2], &nvidia[3]];
        assert!(accepted_with(&[leaf, l3, ca, root]));
        let self_signed = issued_in_the_name_of(&[]);
        let by_the_signer = issued_in_the_name_of(&[
            (CountryName, "US"),
            (StateOrProvinceName, "CA"),
            (LocalityName, "Santa Clara"),
            (OrganizationName, "NVIDIA Corporation"),
            (CommonName, "RIM L4 Signer"),
        ]);
        let by_the_root = issued_in_the_name_of(&[
            (CountryName, "US"),
            (OrganizationName, "NVIDIA"),
            (CommonName, "NVIDIA CoRIM signing Root CA"),
        ]);
        for (what, chain) in [
            ("without the root", vec![leaf, l3, ca]),
            ("self-signed last", vec![leaf, l3, ca, root, &self_signed]),
            ("self-signed first", vec![&self_signed, leaf, l3, ca, root]),
            ("signer's child", vec![leaf, l3, ca, root, &by_the_signer]),
            ("root's child", vec![root, &by_the_root]),
            ("out of order", vec![leaf, ca, l3, root]),
        ] {
            assert!(!accepted_with(&chain), "{what}");
        }
    }

    #[test]
    fn a_signer_chain_of_over_five_certificates_is_refused() {
        let nvidia = nvidia_chain();
        let [leaf, l3, ca, root] = [&nvidia[0][..], &nvidia[1], &nvidia[2], &nvidia[3]];
        let refusal = |chain: &[&[u8]]| {
            let refusal = NvidiaSignedRim::of(&answer(&with_chain(chain))).unwrap_err();
            refusal.to_string()
        };
        assert!(refusal(&[leaf, l3, ca, root, root]).contains("twice in the chain"));
        let too_many = refusal(&[leaf, l3, ca, root, root, root]);
        assert!(too_many.contains("over 5 signer certificates"));
    }

    #[test]
    fn a_signer_certificate_twice_is_refused() {
        let nvidia = nvidia_chain();
        let [leaf, l3, ca, root] = [&nvidia[0][..], &nvidia[1], &nvidia[2], &nvidia[3]];
        for (case, chain) in [vec![root, root], vec![leaf, l3, l3, ca, root]]
            .iter()
            .enumerate()
        {
            let refusal = NvidiaSignedRim::of(&answer(&with_chain(chain))).unwrap_err();
            let twice = refusal.to_string().contains("twice in the chain");
            assert!(twice, "case {case}");
        }
    }

    #[test]
    fn a_signer_certificate_naming_another_issuer_is_refused() {
        let key = rcgen::KeyPair::generate().unwrap();
        let named = |name: &str| {
            let mut params = rcgen::CertificateParams::default();
            params.distinguished_name.push(CommonName, name);
            params.self_signed(&key).unwrap()
        };
        let (issuer, other) = (named("issuer"), named("other"));
        let signed = rcgen::CertificateParams::default().signed_by(&key, &other, &key);
        let parsed = |der: &[u8]| Certificate::from_der(der).unwrap();
        let signed = parsed(signed.unwrap().der());
        assert_eq!(issued_by(&signed, &parsed(other.der()), 0), Ok(()));
        let refused = "signer certificate 0 names an issuer other than the next";
        assert_eq!(
            issued_by(&signed, &parsed(issuer.der()), 0),
            Err(refused.into())
        );
    }

    #[test]
    fn a_signer_certificate_signed_otherwise_than_it_states_is_refused() {
        let nvidia = nvidia_chain();
        let [leaf, l3, ca, root] = [&nvidia[0][..], &nvidia[1], &nvidia[2], &nvidia[3]];
        let parsed = |der: &[u8]| Certificate::from_der(der).unwrap();
        let (signer, issuer) = (parsed(leaf), parsed(l3));
        assert_eq!(issued_by(&signer, &issuer, 0), Ok(()));

        let mut two_algorithms = signer.clone();
        let null = der::Any::from_der(&[0x05, 0x00]).unwrap();
        two_algorithms.signature_algorithm.parameters = Some(null);
        let refused = "signer certificate 0 names two signature algorithms";
        assert_eq!(issued_by(&two_algorithms, &issuer, 0), Err(refused.into()));
        assert!(!accepted_with(&[
            &two_algorithms.to_der().unwrap(),
            l3,
            ca,
            root
        ]));

        let mut unused_bits = signer.clone();
        let signature = signer.signature.raw_bytes();
        unused_bits.signature = der::asn1::BitString::new(1, signature).unwrap();
        let refused = "signer certificate 0 has a signature with unused bits";
        assert_eq!(issued_by(&unused_bits, &issuer, 0), Err(refused.into()));
    }

    const CA_USAGES: &[KeyUsagePurpose] = &[KeyCertSign, CrlSign];

    /// A certificate under a fresh key with `is_ca` and `usages`.
    fn with_extensions(is_ca: IsCa, usages: &[KeyUsagePurpose]) -> Certificate {
        // rcgen 0.13 writes keyUsage only beside another extension, here a SAN.
        let mut params = rcgen::CertificateParams::new(vec!["signer".into()]).unwrap();
        params.is_ca = is_ca;
        params.key_usages = usages.to_vec();
        let certificate = params.self_signed(&rcgen::KeyPair::generate().unwrap());
        Certificate::from_der(certificate.unwrap().der()).unwrap()
    }

    /// A chain with the extensions of NVIDIA's RIM signer chains: a leaf that
    /// may sign, CAs allowing 0 and 1 CAs below them, and an unconstrained root.
    fn nvidia_shaped() -> Vec<Certificate> {
        vec![
            with_extensions(IsCa::ExplicitNoCa, &[DigitalSignature]),
            with_extensions(IsCa::Ca(Constrained(0)), CA_USAGES),
            with_extensions(IsCa::Ca(Constrained(1)), CA_USAGES),
            with_extensions(IsCa::Ca(Unconstrained), CA_USAGES),
        ]
    }

    fn path_refusal(chain: &[Certificate]) -> String {
        within_path_constraints(chain).unwrap_err()
    }

    #[test]
    fn the_b200_signer_chains_keep_x509_path_constraints() {
        for id in RIMS {
            let answer: Value = serde_json::from_slice(&read(&format!("rims/{id}.json"))).unwrap();
            let xml = STANDARD.decode(answer["rim"].as_str().unwrap()).unwrap();
            let document = Document::parse(std::str::from_utf8(&xml).unwrap()).unwrap();
            let der = signature_certificates(the_signature(&document).unwrap()).unwrap();
            let chain: Vec<Certificate> = der
                .iter()
                .map(|der| Certificate::from_der(der).unwrap())
                .collect();
            assert_eq!(within_path_constraints(&chain), Ok(()), "{id}");
        }
    }

    #[test]
    fn nvidias_rim_root_may_not_sign_a_rim() {
        let root = &nvidia_chain()[3][..];
        let refusal = NvidiaSignedRim::of(&answer(&with_chain(&[root]))).unwrap_err();
        let why = "a signing certificate without keyUsage digitalSignature";
        assert!(refusal.to_string().contains(why));
    }

    #[test]
    fn a_chain_shaped_like_nvidias_passes() {
        assert_eq!(within_path_constraints(&nvidia_shaped()), Ok(()));
        let mut chain = nvidia_shaped();
        chain[0] = with_extensions(IsCa::NoCa, &[DigitalSignature]);
        chain[1] = with_extensions(IsCa::Ca(Constrained(0)), &[]);
        let why = "a leaf without basicConstraints, an issuer without keyUsage";
        assert_eq!(within_path_constraints(&chain), Ok(()), "{why}");
    }

    #[test]
    fn an_issuer_that_is_not_a_ca_is_refused() {
        for index in 1..=3 {
            for (is_ca, why) in [
                (IsCa::NoCa, "has no basicConstraints"),
                (IsCa::ExplicitNoCa, "is not a CA"),
            ] {
                let mut chain = nvidia_shaped();
                chain[index] = with_extensions(is_ca, CA_USAGES);
                let expected = format!("signer certificate {index} {why}");
                assert_eq!(path_refusal(&chain), expected);
            }
        }
    }

    #[test]
    fn an_issuer_whose_key_usage_lacks_key_cert_sign_is_refused() {
        for index in 1..=3 {
            let mut chain = nvidia_shaped();
            chain[index] = with_extensions(IsCa::Ca(Unconstrained), &[DigitalSignature, CrlSign]);
            let expected = format!("signer certificate {index} has a keyUsage without keyCertSign");
            assert_eq!(path_refusal(&chain), expected);
        }
    }

    #[test]
    fn a_chain_longer_than_an_issuers_path_length_is_refused() {
        let mut chain = nvidia_shaped();
        chain.insert(1, with_extensions(IsCa::Ca(Unconstrained), CA_USAGES));
        let refused = "signer certificate 2 allows 0 CAs below it, not 1";
        assert_eq!(path_refusal(&chain), refused);
        chain[2] = with_extensions(IsCa::Ca(Constrained(1)), CA_USAGES);
        let refused = "signer certificate 3 allows 1 CAs below it, not 2";
        assert_eq!(path_refusal(&chain), refused);
        chain[3] = with_extensions(IsCa::Ca(Constrained(2)), CA_USAGES);
        assert_eq!(within_path_constraints(&chain), Ok(()));
    }

    #[test]
    fn a_signing_certificate_that_may_not_sign_is_refused() {
        for usages in [&[][..], &[KeyCertSign]] {
            let mut chain = nvidia_shaped();
            chain[0] = with_extensions(IsCa::ExplicitNoCa, usages);
            let refused = "a signing certificate without keyUsage digitalSignature";
            assert_eq!(path_refusal(&chain), refused, "{usages:?}");
        }
    }

    #[test]
    fn a_signing_certificate_that_is_a_ca_is_refused() {
        let mut chain = nvidia_shaped();
        chain[0] = with_extensions(IsCa::Ca(Unconstrained), &[DigitalSignature]);
        assert_eq!(path_refusal(&chain), "a signing certificate that is a CA");
    }

    #[test]
    fn a_signer_certificate_over_4_kib_is_refused_unread() {
        let nvidia = nvidia_chain();
        let [leaf, l3, ca, root] = [&nvidia[0][..], &nvidia[1], &nvidia[2], &nvidia[3]];
        let refusal = |size| {
            let junk = vec![0; size];
            let xml = with_chain(&[&junk, leaf, l3, ca, root]);
            NvidiaSignedRim::of(&answer(&xml)).unwrap_err().to_string()
        };
        assert!(refusal(MAX_CERTIFICATE_BYTES).contains("unreadable signer certificate"));
        let too_big = format!("over {MAX_CERTIFICATE_BYTES} bytes");
        assert!(refusal(MAX_CERTIFICATE_BYTES + 1).contains(&too_big));
    }

    #[test]
    fn a_signature_other_than_one_under_the_root_is_refused() {
        let xml = driver_rim_xml();
        let signature = between(&xml, "</ns0:Payload>", "</SoftwareIdentity>");
        let nested = format!("{signature}</ns0:Payload>");
        assert_refused(&[
            ("none", signature, ""),
            ("two", signature, &signature.repeat(2)),
            ("nested", &format!("</ns0:Payload>{signature}"), &nested),
        ]);
    }

    #[test]
    fn a_signature_libxml2_reads_in_xml_dsig_but_this_parser_does_not_is_refused() {
        let declared = format!(r#"{ROOT} xmlns:ds="{DSIG}""#);
        let hidden = r#"<Hide xmlns:ds=""><ds:Signature><ds:KeyInfo><ds:KeyValue/>"#;
        let hidden = format!("{hidden}</ds:KeyInfo></ds:Signature></Hide></ns0:Payload>");
        let xml = driver_rim_xml().replacen(ROOT, &declared, 1);
        assert!(!accepted(&xml.replacen("</ns0:Payload>", &hidden, 1)));
        let hidden = |hide: &str| {
            format!("{hide}<Signature><KeyInfo><KeyValue/></KeyInfo></Signature></Hide>")
        };
        let in_dsig = |hide| format!(r#"<ns0:In xmlns="{DSIG}">{}</ns0:In>"#, hidden(hide));
        for xml in [
            in_dsig(r#"<Hide :xmlns="urn:x">"#),
            in_dsig(r#"<Hide p:xmlns="urn:x" xmlns:p="urn:p">"#),
            hidden(&format!(r#"<Hide xmlns="urn:x" xmlns="{DSIG}">"#)),
        ] {
            assert!(!accepted(&padded(&xml, 1)), "{xml}");
        }
    }

    #[test]
    fn a_name_libxml2_reads_otherwise_is_refused() {
        for (misread, pad) in [
            ("<:", "<:Pad/>"),
            ("</:", "<Pad></:Pad>"),
            (" :", r#"<ns0:Pad :a=""/>"#),
            ("\t:", "<ns0:Pad\t:a=\"\"/>"),
            ("\r:", "<ns0:Pad\r:a=\"\"/>"),
            ("\n:", "<ns0:Pad\n:a=\"\"/>"),
            (":xmlns", r#"<ns0:Pad p:xmlns="urn:x" xmlns:p="urn:p"/>"#),
        ] {
            let refusal = NvidiaSignedRim::of(&answer(&padded(pad, 1))).unwrap_err();
            assert!(
                refusal.to_string().contains(&format!("{misread:?}")),
                "{misread:?}"
            );
        }
    }

    #[test]
    fn an_attribute_xml_dsig_does_not_give_an_element_is_refused() {
        let prefix = r#"xmlns:p="urn:x""#;
        let method = "<ds:SignatureMethod Algorithm=";
        let bogus_method =
            format!(r#"<ds:SignatureMethod {prefix} p:Algorithm="urn:bogus" Algorithm="#);
        let reference = r#"<ds:Reference URI="""#;
        let evil_reference = format!(r##"<ds:Reference {prefix} p:URI="#evil" URI="""##);
        let digest = "<ds:DigestMethod Algorithm=";
        let after_digest =
            format!(r#"<ds:DigestMethod Algorithm="{SHA384}" {prefix} p:Algorithm="#);
        assert_refused(&[
            ("prefixed Algorithm first", method, &bogus_method),
            ("prefixed URI first", reference, &evil_reference),
            ("a prefixed Algorithm after it", digest, &after_digest),
            ("an Id", "<ds:Signature ", r#"<ds:Signature Id="s" "#),
            (
                "a prefixed one",
                SIGNED_INFO,
                &format!("<ds:SignedInfo {prefix} p:a=\"\">"),
            ),
            (
                "one on a certificate",
                CERTIFICATE,
                r#"<ds:X509Certificate a="">"#,
            ),
            (
                "a second unprefixed one",
                reference,
                r#"<ds:Reference Type="t" URI="""#,
            ),
        ]);
    }

    #[test]
    fn expected_attributes_are_matched_in_any_order() {
        let expected = ["a", "b"];
        for (case, (xml, exact)) in [
            (r#"<e a="" b=""/>"#, true),
            (r#"<e b="" a=""/>"#, true),
            (r#"<e a=""/>"#, false),
            (r#"<e a="" c=""/>"#, false),
            (r#"<e a="" b="" c=""/>"#, false),
            (r#"<e xmlns:p="urn:x" p:a="" b=""/>"#, false),
        ]
        .into_iter()
        .enumerate()
        {
            let document = roxmltree::Document::parse(xml).unwrap();
            let element = document.root_element();
            assert_eq!(has_exactly(element, &expected), exact, "case {case}");
        }
    }

    #[test]
    fn a_signature_over_less_than_the_whole_rim_is_refused() {
        let xml = driver_rim_xml();
        let enveloped = between(
            &xml,
            "<ds:Transforms>",
            "<ds:Transform Algorithm=\"http://www.w3.org/2006",
        );
        assert_refused(&[
            ("part of the RIM", "URI=\"\"", "URI=\"#payload\""),
            ("not enveloped", enveloped, ""),
            ("HMAC", "ecdsa-sha384", "hmac-sha384"),
            ("SHA-1", "xmldsig-more#sha384", "xmldsig#sha1"),
            ("comments", "c14n11\"", "c14n11#WithComments\""),
        ]);
    }

    #[test]
    fn a_rim_with_a_dtd_is_refused() {
        let mut laughs = String::from(r#"<!DOCTYPE SoftwareIdentity [<!ENTITY l0 "lol">"#);
        for level in 1..10 {
            let previous = format!("&l{};", level - 1).repeat(10);
            laughs.push_str(&format!(r#"<!ENTITY l{level} "{previous}">"#));
        }
        let external = r#"<!DOCTYPE SoftwareIdentity [<!ENTITY l9 SYSTEM "file:///etc/passwd">"#;
        let xml = driver_rim_xml().replacen(SIGNED_INFO, &format!("{SIGNED_INFO}&l9;"), 1);
        for dtd in [laughs.as_str(), external, "<!DOCTYPE SoftwareIdentity ["] {
            assert!(!accepted(&format!("{dtd}]>{xml}")), "{dtd}");
        }
    }

    #[test]
    fn a_rim_with_markup_other_than_elements_and_text_is_refused() {
        assert!(accepted(&format!(
            "{PLAIN_DECLARATION}{}",
            driver_rim_xml()
        )));
        let latin1 = format!(r#"<?xml version="1.0" encoding="ISO-8859-1"?>{ROOT}"#);
        assert_refused(&[
            ("a comment", SIGNED_INFO, "<ds:SignedInfo><!---->"),
            ("an instruction", SIGNED_INFO, "<ds:SignedInfo><?pi x?>"),
            ("CDATA", CERTIFICATE, "<ds:X509Certificate><![CDATA[]]>"),
            ("a byte order mark", ROOT, "\u{feff}<SoftwareIdentity"),
            ("a Latin-1 declaration", ROOT, &latin1),
            ("an undeclared entity", SIGNED_INFO, "<ds:SignedInfo>&nv;"),
        ]);
    }

    /// The driver RIM with `count` copies of `element` ending its payload.
    fn padded(element: &str, count: usize) -> String {
        let end = format!("{}</ns0:Payload>", element.repeat(count));
        driver_rim_xml().replacen("</ns0:Payload>", &end, 1)
    }

    #[test]
    fn a_rim_over_the_size_or_node_limit_is_refused() {
        let answer = answer(&driver_rim_xml());
        let with_spaces = |count: usize| {
            let mut padded = answer.clone();
            padded.resize(answer.len() + count, b' ');
            accepted_answer(&padded)
        };
        assert!(with_spaces(MAX_RIM_BYTES - answer.len()));
        assert!(!with_spaces(MAX_RIM_BYTES - answer.len() + 1));
        let unreadable = NvidiaSignedRim::of(&[b'['; MAX_RIM_BYTES + 1]).unwrap_err();
        let too_big = format!("over {MAX_RIM_BYTES} bytes");
        assert!(unreadable.to_string().contains(&too_big));
        assert!(accepted(&padded("<ns0:Pad/>", 1000)));
        assert!(!accepted(&padded("<ns0:Pad/>", 5000)));
    }

    fn declarations(count: usize) -> String {
        (0..count)
            .map(|i| format!(r#" xmlns:p{i}="urn:p""#))
            .collect()
    }

    fn attributes(count: usize) -> String {
        (0..count).map(|i| format!(r#" a{i}="""#)).collect()
    }

    /// The driver RIM with `attributes` on its `KeyInfo`, and `children` first in it.
    fn on_key_info(attributes: &str, children: &str) -> String {
        let key_info = format!("<ds:KeyInfo{attributes}>{children}");
        driver_rim_xml().replacen("<ds:KeyInfo>", &key_info, 1)
    }

    #[test]
    fn a_rim_over_the_namespace_or_attribute_limits_is_refused() {
        let xml = driver_rim_xml();
        let declared = |count| accepted(&on_key_info(&declarations(count), ""));
        let attributed = |count| accepted(&padded(&format!("<ns0:Pad{}/>", attributes(count)), 1));
        let pads = |count| accepted(&padded(r#"<ns0:Pad a=""/>"#, count));
        let namespaces = MAX_NAMESPACES - xml.matches("xmlns").count();
        assert!(declared(namespaces) && !declared(namespaces + 1));
        assert!(attributed(MAX_ELEMENT_ATTRIBUTES) && !attributed(MAX_ELEMENT_ATTRIBUTES + 1));
        let equals = MAX_ATTRIBUTES - xml.matches('=').count();
        assert!(pads(equals) && !pads(equals + 1));
    }

    #[test]
    fn the_audits_hostile_rims_are_refused_within_a_second() {
        let rim = driver_rim_xml().len();
        let child = r#"<z xmlns:q="urn:v"/>"#;
        let declaring = |size: usize| {
            let declared = size - rim - 4000 * child.len();
            let count = declared / r#" xmlns:p99999="urn:p""#.len();
            on_key_info(&declarations(count), &child.repeat(4000))
        };
        let attributed = |size: usize| {
            let count = (size - rim) / r#" a99999="""#.len();
            padded(&format!("<ns0:A{}/>", attributes(count)), 1)
        };
        let leaf = &nvidia_chain()[0];
        let chain = |count| with_chain(&vec![&leaf[..]; count]);
        let refusal = |xml: String| {
            let answer = answer(&xml);
            let start = Instant::now();
            let refusal = NvidiaSignedRim::of(&answer).unwrap_err().to_string();
            assert!(start.elapsed() < Duration::from_secs(1), "slow");
            (answer.len() <= MAX_RIM_BYTES, refusal)
        };
        for xml in [declaring(1 << 20), attributed(1 << 20), chain(1900)] {
            let (within, why) = refusal(xml);
            assert!(!within && why.contains(&format!("over {MAX_RIM_BYTES} bytes")));
        }
        for (xml, expected) in [
            (
                declaring(XML_WITHIN_THE_SIZE_LIMIT),
                "namespace declarations",
            ),
            (attributed(XML_WITHIN_THE_SIZE_LIMIT), "attributes"),
            (chain(150), "signer certificates"),
        ] {
            let (within, why) = refusal(xml);
            assert!(within && why.contains(expected), "{expected}");
        }
    }

    #[test]
    fn a_refusal_shows_the_rims_id_escaped_and_cut_short() {
        let mut answer = driver_rim();
        answer["id"] = format!("\u{1b}[31m{}", "N".repeat(1000)).into();
        answer["rim"] = STANDARD.encode("<x/>").into();
        let refusal = NvidiaSignedRim::of(&serde_json::to_vec(&answer).unwrap()).unwrap_err();
        let shown = format!("RIM \\u{{1b}}[31m{}: ", "N".repeat(MAX_ID_SHOWN - 10));
        assert!(refusal.to_string().contains(&shown), "{refusal}");
    }
}

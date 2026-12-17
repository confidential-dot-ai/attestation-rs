//! NRAS answers shaped like NVIDIA's sample GPU and NVSwitch tokens, signed
//! under a test anchor, through the verification of a whole bundle.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p384::ecdsa::signature::Signer;
use p384::pkcs8::DecodePrivateKey;
use serde_json::{json, Value};
use sha2::Digest;
use x509_cert::der::{Decode, Encode};

use super::provider::{Jwks, JwksKey};
use super::verify::{verify_bundle, GpuCollateralSet};
use super::{gpu_nonce, switch_nonce};
use crate::collateral::NrasJwks;
use crate::error::AttestationError;
use crate::types::{
    NvidiaGpuArch, NvidiaGpuBinding, NvidiaGpuDeviceEvidence, NvidiaGpuEvidenceBundle,
    NvidiaGpuParams, NvidiaGpuResult,
};

const NOW: i64 = 1_792_022_400;
const KID: &str = "test-nras-signer";
const USER_NONCE: [u8; 32] = [7; 32];
const GPU_SAMPLE: &str =
    include_str!("../../../test_data/nvidia_gpu/nras-sample/hopperClaimsv3_detached_eat.json");
const SWITCH_SAMPLE: &str =
    include_str!("../../../test_data/nvidia_gpu/nras-sample/switch_detached_eat.json");
const GPU_NONCE_MATCH: &str = "x-nvidia-gpu-attestation-report-nonce-match";
const SWITCH_NONCE_MATCH: &str = "x-nvidia-switch-attestation-report-nonce-match";
const GPU_ARCH_CHECK: &str = "x-nvidia-gpu-arch-check";
const SWITCH_ARCH_CHECK: &str = "x-nvidia-switch-arch-check";

struct TestSigner {
    anchor_der: Vec<u8>,
    anchor_spki_sha256: String,
    anchor_key_der: Vec<u8>,
    leaf_der: Vec<u8>,
    key: p384::ecdsa::SigningKey,
}

fn anchor_params() -> rcgen::CertificateParams {
    let mut anchor = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    anchor.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    anchor
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test NRAS anchor");
    anchor
}

static SIGNER: LazyLock<TestSigner> = LazyLock::new(|| {
    let p384 = &rcgen::PKCS_ECDSA_P384_SHA384;
    let anchor_key = rcgen::KeyPair::generate_for(p384).unwrap();
    let anchor = anchor_params().self_signed(&anchor_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate_for(p384).unwrap();
    // Like NRAS's signing certificates: no basicConstraints, and a keyUsage
    // that allows digitalSignature. rcgen 0.13 writes keyUsage only beside
    // another extension, here a SAN.
    let mut leaf = rcgen::CertificateParams::new(vec!["nras-signer".into()]).unwrap();
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, "Test NRAS signer");
    leaf.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
        rcgen::KeyUsagePurpose::KeyAgreement,
    ];
    let leaf = leaf.signed_by(&leaf_key, &anchor, &anchor_key).unwrap();
    let key = p384::SecretKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
    TestSigner {
        anchor_der: anchor.der().to_vec(),
        anchor_spki_sha256: spki_sha256(anchor.der()),
        anchor_key_der: anchor_key.serialize_der(),
        leaf_der: leaf.der().to_vec(),
        key: key.into(),
    }
});

fn spki_sha256(cert_der: &[u8]) -> String {
    let cert = x509_cert::Certificate::from_der(cert_der).unwrap();
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    hex::encode(sha2::Sha256::digest(spki))
}

/// SHA-256 of the test anchor's SPKI.
pub(super) fn anchor_spki_sha256() -> &'static str {
    &SIGNER.anchor_spki_sha256
}

/// The pinned test anchor and its key, to issue certificates under it, and the
/// anchor's DER as it appears at the top of an x5c chain.
pub(super) fn test_anchor() -> (rcgen::Certificate, rcgen::KeyPair, &'static [u8]) {
    let key = rcgen::KeyPair::try_from(SIGNER.anchor_key_der.as_slice()).unwrap();
    let anchor = anchor_params().self_signed(&key).unwrap();
    (anchor, key, &SIGNER.anchor_der)
}

fn test_jwks() -> NrasJwks {
    NrasJwks {
        jwks: Jwks {
            keys: vec![JwksKey {
                kid: KID.into(),
                kty: "EC".into(),
                alg: Some("ES384".into()),
                crv: Some("P-384".into()),
                x: None,
                y: None,
                x5c: Some(vec![
                    STANDARD.encode(&SIGNER.leaf_der),
                    STANDARD.encode(&SIGNER.anchor_der),
                ]),
            }],
        },
    }
}

fn sign(claims: &Value) -> String {
    let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let input = format!(
        "{}.{}",
        part(&json!({ "alg": "ES384", "kid": KID })),
        part(claims)
    );
    let signature: p384::ecdsa::Signature = SIGNER.key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

/// The claims of an NVIDIA sample answer, issued at `NOW` for `nonce`: its
/// overall claims and each named device's claims.
struct Answer {
    overall: Value,
    devices: Vec<(String, Value)>,
}

impl Answer {
    fn from_sample(sample: &str, nonce: &[u8; 32]) -> Self {
        let sample: Value = serde_json::from_str(sample).unwrap();
        let mut overall = payload(sample[0][1].as_str().unwrap());
        reissue(&mut overall, nonce);
        let devices = sample[1]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, token)| {
                let mut claims = payload(token.as_str().unwrap());
                reissue(&mut claims, nonce);
                (name.clone(), claims)
            })
            .collect();
        Self { overall, devices }
    }

    fn first_device(&mut self) -> &mut Value {
        &mut self.devices[0].1
    }

    fn signed(&self) -> Value {
        let devices: serde_json::Map<String, Value> = self
            .devices
            .iter()
            .map(|(name, claims)| (name.clone(), Value::String(sign(claims))))
            .collect();
        json!([["JWT", sign(&self.overall)], devices])
    }
}

fn payload(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn reissue(claims: &mut Value, nonce: &[u8; 32]) {
    claims["eat_nonce"] = json!(hex::encode(nonce));
    claims["iat"] = json!(NOW - 60);
    claims["nbf"] = json!(NOW - 60);
    claims["exp"] = json!(NOW + 3600);
}

fn gpu_answer() -> Answer {
    Answer::from_sample(
        GPU_SAMPLE,
        &gpu_nonce(&USER_NONCE, &NvidiaGpuBinding::default()),
    )
}

fn switch_answer() -> Answer {
    Answer::from_sample(
        SWITCH_SAMPLE,
        &switch_nonce(&USER_NONCE, &NvidiaGpuBinding::default()),
    )
}

fn bundle(archs: &[NvidiaGpuArch]) -> NvidiaGpuEvidenceBundle {
    let device = |(index, arch): (usize, &NvidiaGpuArch)| NvidiaGpuDeviceEvidence {
        arch: *arch,
        uuid: format!("device-{index}"),
        evidence_b64: String::new(),
        cert_chain_b64: String::new(),
    };
    NvidiaGpuEvidenceBundle {
        devices: archs.iter().enumerate().map(device).collect(),
        binding: NvidiaGpuBinding::default(),
    }
}

/// Verify a GPU and an NVSwitch with `gpu` and `switch` as NRAS's answers.
fn verify(gpu: &Answer, switch: &Answer) -> crate::error::Result<NvidiaGpuResult> {
    let nras = BTreeMap::from([
        (NvidiaGpuArch::Hopper, gpu.signed()),
        (NvidiaGpuArch::Ls10, switch.signed()),
    ]);
    verify_answers(&[NvidiaGpuArch::Hopper, NvidiaGpuArch::Ls10], nras)
}

fn verify_answers(
    archs: &[NvidiaGpuArch],
    nras: BTreeMap<NvidiaGpuArch, Value>,
) -> crate::error::Result<NvidiaGpuResult> {
    let params = NvidiaGpuParams {
        user_nonce: Some(USER_NONCE.to_vec()),
        ..Default::default()
    };
    let collateral = GpuCollateralSet {
        nras,
        jwks: test_jwks(),
    };
    verify_bundle(&bundle(archs), &params, &collateral, NOW)
}

/// `claims` with its `own` claim missing, false, or true only under the
/// `other` kind's name.
fn without_own_passed_claim(claims: &Value, own: &str, other: &str) -> [Value; 3] {
    let mut missing = claims.clone();
    missing.as_object_mut().unwrap().remove(own);
    let mut failed = claims.clone();
    failed[own] = json!(false);
    let mut under_other_name = missing.clone();
    under_other_name[other] = json!(true);
    [missing, failed, under_other_name]
}

fn is_arch_check_failure(err: &AttestationError) -> bool {
    matches!(err, AttestationError::NvidiaGpuArchCheckFailed { .. })
}

fn is_submodule_nonce_mismatch(err: &AttestationError) -> bool {
    matches!(
        err,
        AttestationError::NvidiaGpuSubmoduleNonceMismatch { .. }
    )
}

#[test]
fn nvidia_shaped_gpu_and_switch_answers_verify_with_their_kind_and_raw_model() {
    let result = verify(&gpu_answer(), &switch_answer()).unwrap();
    assert!(result.passed(), "{result:?}");
    let wire = serde_json::to_value(&result.claims).unwrap();
    let [gpu, switch] = wire["devices"].as_array().unwrap().as_slice() else {
        panic!("{wire}");
    };
    assert_eq!(gpu["kind"], "gpu");
    assert_eq!(gpu["hwmodel"], "GH100 A01 GSP BROM");
    assert!(gpu["ueid"].is_string());
    assert_eq!(switch["kind"], "switch");
    assert_eq!(switch["hwmodel"], "LS_10 A01 FSP BROM");
    assert!(switch["ueid"].is_string());
    assert_eq!(switch["report_signature_verified"], true);
}

#[test]
fn a_switch_answer_with_a_bad_signature_fails_the_bundle() {
    let mut switch = switch_answer().signed();
    let token = switch[1]["SWITCH-0"].as_str().unwrap().to_string();
    let (signed_part, _) = token.rsplit_once('.').unwrap();
    let forged = format!("{signed_part}.{}", URL_SAFE_NO_PAD.encode([1u8; 96]));
    switch[1]["SWITCH-0"] = json!(forged);
    let nras = BTreeMap::from([
        (NvidiaGpuArch::Hopper, gpu_answer().signed()),
        (NvidiaGpuArch::Ls10, switch),
    ]);
    let err = verify_answers(&[NvidiaGpuArch::Hopper, NvidiaGpuArch::Ls10], nras).unwrap_err();
    assert!(
        matches!(err, AttestationError::JwsVerification(_)),
        "{err:?}"
    );
}

#[test]
fn an_answer_issued_for_the_other_kinds_nonce_fails_the_bundle() {
    let gpu = gpu_nonce(&USER_NONCE, &NvidiaGpuBinding::default());
    let switch = switch_nonce(&USER_NONCE, &NvidiaGpuBinding::default());
    let switch_under_gpu_nonce = Answer::from_sample(SWITCH_SAMPLE, &gpu);
    let gpu_under_switch_nonce = Answer::from_sample(GPU_SAMPLE, &switch);
    for err in [
        verify(&gpu_answer(), &switch_under_gpu_nonce).unwrap_err(),
        verify(&gpu_under_switch_nonce, &switch_answer()).unwrap_err(),
    ] {
        assert!(
            matches!(err, AttestationError::NvidiaGpuBindingMismatch),
            "{err:?}"
        );
    }
}

#[test]
fn a_switch_claim_issued_for_the_gpu_nonce_fails_the_bundle() {
    let gpu = gpu_nonce(&USER_NONCE, &NvidiaGpuBinding::default());
    let mut switch = switch_answer();
    switch.first_device()["eat_nonce"] = json!(hex::encode(gpu));
    let err = verify(&gpu_answer(), &switch).unwrap_err();
    assert!(is_submodule_nonce_mismatch(&err), "{err:?}");
}

#[test]
fn each_kind_needs_its_own_report_nonce_match() {
    let gpu_claims = gpu_answer().first_device().clone();
    for claims in without_own_passed_claim(&gpu_claims, GPU_NONCE_MATCH, SWITCH_NONCE_MATCH) {
        let mut gpu = gpu_answer();
        *gpu.first_device() = claims;
        let err = verify(&gpu, &switch_answer()).unwrap_err();
        assert!(is_submodule_nonce_mismatch(&err), "{err:?}");
    }
    let switch_claims = switch_answer().first_device().clone();
    for claims in without_own_passed_claim(&switch_claims, SWITCH_NONCE_MATCH, GPU_NONCE_MATCH) {
        let mut switch = switch_answer();
        *switch.first_device() = claims;
        let err = verify(&gpu_answer(), &switch).unwrap_err();
        assert!(is_submodule_nonce_mismatch(&err), "{err:?}");
    }
}

#[test]
fn each_kind_needs_its_own_passed_arch_check() {
    let gpu_claims = gpu_answer().first_device().clone();
    for claims in without_own_passed_claim(&gpu_claims, GPU_ARCH_CHECK, SWITCH_ARCH_CHECK) {
        let mut gpu = gpu_answer();
        *gpu.first_device() = claims;
        let err = verify(&gpu, &switch_answer()).unwrap_err();
        assert!(is_arch_check_failure(&err), "{err:?}");
    }
    let switch_claims = switch_answer().first_device().clone();
    for claims in without_own_passed_claim(&switch_claims, SWITCH_ARCH_CHECK, GPU_ARCH_CHECK) {
        let mut switch = switch_answer();
        *switch.first_device() = claims;
        let err = verify(&gpu_answer(), &switch).unwrap_err();
        assert!(is_arch_check_failure(&err), "{err:?}");
    }
}

#[test]
fn a_switch_claim_cannot_stand_in_for_a_gpu() {
    let verify_second_gpu = |hwmodel: &str| {
        let mut gpu = gpu_answer();
        let mut second = switch_answer().first_device().clone();
        second["eat_nonce"] = gpu.overall["eat_nonce"].clone();
        second["ueid"] = json!("1");
        second["hwmodel"] = json!(hwmodel);
        second[GPU_NONCE_MATCH] = json!(true);
        second[GPU_ARCH_CHECK] = json!(true);
        gpu.devices.push(("GPU-1".into(), second));
        let nras = BTreeMap::from([
            (NvidiaGpuArch::Hopper, gpu.signed()),
            (NvidiaGpuArch::Ls10, switch_answer().signed()),
        ]);
        let two_gpus_and_a_switch = [
            NvidiaGpuArch::Hopper,
            NvidiaGpuArch::Hopper,
            NvidiaGpuArch::Ls10,
        ];
        verify_answers(&two_gpus_and_a_switch, nras).unwrap()
    };
    let hopper = verify_second_gpu("GH100 A01 GSP BROM");
    assert!(hopper.passed(), "{hopper:?}");
    let switch = verify_second_gpu("LS_10 A01 FSP BROM");
    assert!(!switch.device_count_match && !switch.passed(), "{switch:?}");
}

//! The verifier's own judgment of what NVIDIA's SDK found about each GPU.
//! The SDK's overall verdict is not used: without a signed token it only
//! reports, and does not refuse, revoked certificates, an invalid status
//! signature or mismatched measurements. Certificate expiry, and the start of
//! every RIM signer's certificates, are judged at the verification time.

use chrono::DateTime;
use serde_json::Value;

use super::rim::NvidiaSignedRim;
use crate::error::Result;
use crate::platforms::nvidia_gpu::rules::{
    attested_device_claims, check_submodule_nonce, device_policy_holds, gpu_result,
    one_claim_per_device,
};
use crate::types::{
    NvidiaDeviceKind, NvidiaGpuClaims, NvidiaGpuEvidenceBundle, NvidiaGpuParams, NvidiaGpuResult,
};

/// A value a finding must have.
#[derive(Debug, Clone, Copy)]
enum Required {
    True,
    OneOf(&'static [&'static str]),
}

impl Required {
    fn holds(self, value: Option<&Value>) -> bool {
        match self {
            Required::True => value == Some(&Value::Bool(true)),
            Required::OneOf(allowed) => value
                .and_then(Value::as_str)
                .is_some_and(|text| allowed.contains(&text)),
        }
    }
}

/// What every GPU must show: its report signed by a certificate naming its
/// firmware, both of its RIMs signed and for the versions it reports, the
/// VBIOS RIM's indexes without conflict, and its measurements matching.
const REQUIRED: [(&str, Required); 8] = [
    (
        "x-nvidia-gpu-attestation-report-signature-verified",
        Required::True,
    ),
    (
        "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
        Required::True,
    ),
    ("x-nvidia-gpu-driver-rim-signature-verified", Required::True),
    ("x-nvidia-gpu-vbios-rim-signature-verified", Required::True),
    ("x-nvidia-gpu-driver-rim-version-match", Required::True),
    ("x-nvidia-gpu-vbios-rim-version-match", Required::True),
    ("x-nvidia-gpu-vbios-index-no-conflict", Required::True),
    ("measres", Required::OneOf(&["success"])),
];

const IDENTITY_CHAIN: &str = "x-nvidia-gpu-attestation-report-cert-chain";
const DRIVER_RIM_SIGNER_CHAIN: &str = "x-nvidia-gpu-driver-rim-cert-chain";
const VBIOS_RIM_SIGNER_CHAIN: &str = "x-nvidia-gpu-vbios-rim-cert-chain";

/// The certificate chains behind every GPU: its own identity and the signers
/// of its driver and VBIOS RIMs.
const CERT_CHAINS: [&str; 3] = [
    IDENTITY_CHAIN,
    DRIVER_RIM_SIGNER_CHAIN,
    VBIOS_RIM_SIGNER_CHAIN,
];

/// What each chain must show: a certificate state the verifier knows, and
/// every certificate's status "good" in a response NVIDIA signed. The SDK
/// judges "expired" by the guest clock; expiry is judged at the verification
/// time instead.
const REQUIRED_OF_CHAIN: [(&str, Required); 3] = [
    (
        "x-nvidia-cert-status",
        Required::OneOf(&["valid", "expired"]),
    ),
    ("x-nvidia-cert-ocsp-status", Required::OneOf(&["good"])),
    ("x-nvidia-cert-ocsp-response-valid", Required::True),
];

/// Judge the SDK's `findings` for `bundle`, and the `rims` it was served, at
/// `now` (Unix seconds), then apply the device rules in `params`. `nonce` is
/// the one the verifier derived and gave the SDK, which refuses evidence under
/// any other.
///
/// Findings made for another nonce, or without the SDK's passed report nonce
/// match and GPU architecture check, are an error. A device that fails any
/// other finding, or a RIM signer certificate that began after `now`, makes
/// `overall_ok` false.
pub(crate) fn judge(
    findings: &[Value],
    rims: &[NvidiaSignedRim],
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
    nonce: &[u8; 32],
    now: i64,
) -> Result<NvidiaGpuResult> {
    let rim_signers_began = rim_signers_began_by(rims, now);
    let mut devices = Vec::with_capacity(findings.len());
    let mut every_device_verified = true;
    let mut device_policy_met = true;
    for (index, finding) in findings.iter().enumerate() {
        let name = format!("GPU finding {index}");
        check_submodule_nonce(&name, finding, nonce)?;
        // INVARIANT: SdkInput refuses NVSwitch evidence, so every finding is a GPU's.
        let claims = attested_device_claims(&name, finding, NvidiaDeviceKind::Gpu)?;
        if let Some(unmet) = unmet_finding(finding, now) {
            log::warn!("{name} failed local verification: {unmet}");
            every_device_verified = false;
        }
        device_policy_met &= device_policy_holds(&name, &claims, &params.device_policy);
        devices.push(claims);
    }
    let device_count_match = one_claim_per_device(
        bundle.devices.iter().map(|device| device.arch),
        devices.iter().map(|claims| claims.arch),
    );
    let claims = NvidiaGpuClaims {
        overall_ok: every_device_verified && rim_signers_began,
        eat_nonce: Some(hex::encode(nonce)),
        devices,
        overall_raw: Value::Null,
    };
    Ok(gpu_result(
        claims,
        params,
        device_count_match,
        device_policy_met,
    ))
}

/// Whether every certificate in the signer chains of `rims` began by `now`;
/// false without any RIM.
fn rim_signers_began_by(rims: &[NvidiaSignedRim], now: i64) -> bool {
    let starts = rims.iter().map(NvidiaSignedRim::signer_chain_began);
    let Some(last_start) = starts.max() else {
        log::warn!("NVIDIA GPU local verification was served no RIM");
        return false;
    };
    if last_start > now {
        log::warn!(
            "a RIM signer certificate began at {last_start}, after the verification time {now}"
        );
    }
    last_start <= now
}

/// The first finding of [`REQUIRED`], or of a chain in [`CERT_CHAINS`], that
/// does not hold at `now`.
fn unmet_finding(finding: &Value, now: i64) -> Option<String> {
    let unmet_chain = || {
        CERT_CHAINS.iter().find_map(|chain| {
            unmet_in_chain(finding.get(chain), now).map(|unmet| format!("{chain}: {unmet}"))
        })
    };
    unmet_required(finding, &REQUIRED).or_else(unmet_chain)
}

fn unmet_in_chain(chain: Option<&Value>, now: i64) -> Option<String> {
    let Some(chain) = chain else {
        return Some("missing".into());
    };
    let expired = || (!valid_at(chain, now)).then(|| "expired at the verification time".into());
    unmet_required(chain, &REQUIRED_OF_CHAIN).or_else(expired)
}

fn unmet_required(finding: &Value, required: &[(&str, Required)]) -> Option<String> {
    required
        .iter()
        .find(|(key, value)| !value.holds(finding.get(key)))
        .map(|(key, _)| format!("{key} is {}", finding.get(key).unwrap_or(&Value::Null)))
}

/// Whether the chain's earliest certificate expiry is not before `now`.
fn valid_at(chain: &Value, now: i64) -> bool {
    chain_expiry(chain).is_some_and(|expiry| expiry >= now)
}

/// When the earliest certificate in the chain expires (Unix seconds).
fn chain_expiry(chain: &Value) -> Option<i64> {
    chain
        .get("x-nvidia-cert-expiration-date")
        .and_then(Value::as_str)
        .and_then(|date| DateTime::parse_from_rfc3339(date).ok())
        .map(|expiry| expiry.timestamp())
}

/// The earliest expiry among the RIM signers' chains in `findings` (Unix
/// seconds), which ends the validity of every RIM the verdict used.
pub(crate) fn earliest_rim_signer_expiry(findings: &[Value]) -> Option<i64> {
    let rim_signer_chains = findings.iter().flat_map(|finding| {
        [
            finding.get(DRIVER_RIM_SIGNER_CHAIN),
            finding.get(VBIOS_RIM_SIGNER_CHAIN),
        ]
    });
    rim_signer_chains.flatten().filter_map(chain_expiry).min()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::b200::{self, bundle, params, rims, CAPTURED};
    use super::*;
    use crate::error::AttestationError;
    use crate::platforms::nvidia_gpu::gpu_nonce;
    use crate::types::NvidiaGpuArch;

    fn read_json(file: &str) -> Value {
        serde_json::from_slice(&b200::read(file)).unwrap()
    }

    fn saved_findings() -> Vec<Value> {
        serde_json::from_value(read_json("sdk-findings.json")).unwrap()
    }

    fn nonce() -> [u8; 32] {
        gpu_nonce(params().user_nonce.as_deref().unwrap(), &bundle().binding)
    }

    fn judged(findings: &[Value], now: i64) -> NvidiaGpuResult {
        judge(findings, &rims(), &bundle(), &params(), &nonce(), now).unwrap()
    }

    #[test]
    fn the_saved_b200_findings_pass() {
        let result = judged(&saved_findings(), CAPTURED);
        assert!(result.passed(), "{result:?}");
        let [device] = result.claims.devices.as_slice() else {
            panic!("{:?}", result.claims.devices);
        };
        assert_eq!(device.kind, Some(NvidiaDeviceKind::Gpu));
        assert_eq!(device.arch, Some(NvidiaGpuArch::Blackwell));
        assert_eq!(device.hwmodel.as_deref(), Some("GB100 A01 GSP BROM"));
        assert_eq!(
            device.ueid.as_deref(),
            Some("429642830443261298946467304028136857378647582545")
        );
    }

    #[test]
    fn every_required_finding_must_hold() {
        let required = [
            "/x-nvidia-gpu-attestation-report-signature-verified",
            "/x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
            "/x-nvidia-gpu-driver-rim-signature-verified",
            "/x-nvidia-gpu-vbios-rim-signature-verified",
            "/x-nvidia-gpu-driver-rim-version-match",
            "/x-nvidia-gpu-vbios-rim-version-match",
            "/x-nvidia-gpu-vbios-index-no-conflict",
            "/measres",
        ];
        let chains = [
            "/x-nvidia-gpu-attestation-report-cert-chain",
            "/x-nvidia-gpu-driver-rim-cert-chain",
            "/x-nvidia-gpu-vbios-rim-cert-chain",
        ];
        let of_chain = [
            "/x-nvidia-cert-status",
            "/x-nvidia-cert-ocsp-status",
            "/x-nvidia-cert-ocsp-response-valid",
            "/x-nvidia-cert-expiration-date",
        ];
        let mut pointers: Vec<String> = required.iter().map(|p| p.to_string()).collect();
        for chain in chains {
            pointers.push(chain.to_string());
            pointers.extend(of_chain.iter().map(|key| format!("{chain}{key}")));
        }
        for pointer in pointers {
            for wrong in [
                json!(false),
                Value::Null,
                json!("true"),
                json!("unknown"),
                json!(1),
            ] {
                let mut findings = saved_findings();
                *findings[0].pointer_mut(&pointer).unwrap() = wrong.clone();
                let result = judged(&findings, CAPTURED);
                assert!(!result.claims.overall_ok, "{pointer} = {wrong}");
                assert!(!result.passed());
            }
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            let mut findings = saved_findings();
            let parent = findings[0].pointer_mut(parent).unwrap();
            parent.as_object_mut().unwrap().remove(key).unwrap();
            assert!(
                !judged(&findings, CAPTURED).claims.overall_ok,
                "{pointer} removed"
            );
        }
    }

    #[test]
    fn a_chain_the_sdk_judged_expired_by_the_guest_clock_is_judged_at_the_verification_time() {
        let mut findings = saved_findings();
        let chain = "x-nvidia-gpu-vbios-rim-cert-chain";
        findings[0][chain]["x-nvidia-cert-status"] = json!("expired");
        assert!(judged(&findings, CAPTURED).claims.overall_ok);
    }

    #[test]
    fn findings_with_a_status_signature_the_sdk_rejected_fail() {
        for file in [
            "sdk-findings-device-chain-signer-expired.json",
            "sdk-findings-all-signers-expired.json",
        ] {
            let findings: Vec<Value> = serde_json::from_value(read_json(file)).unwrap();
            assert!(!judged(&findings, CAPTURED).claims.overall_ok, "{file}");
        }
    }

    #[test]
    fn a_certificate_chain_is_judged_at_the_verification_time() {
        // The VBIOS RIM signer's chain ends first: 2028-03-03T19:58:37Z.
        let vbios_signer_expiry = 1_835_726_317;
        assert!(
            judged(&saved_findings(), vbios_signer_expiry)
                .claims
                .overall_ok
        );
        assert!(
            !judged(&saved_findings(), vbios_signer_expiry + 1)
                .claims
                .overall_ok
        );
    }

    #[test]
    fn every_rim_signer_certificate_must_have_begun_by_the_verification_time() {
        // The driver RIM signer's certificate begins last: 2026-04-24T05:42:55Z.
        let driver_signer_start = 1_777_009_375;
        let overall_ok = |rims: &[NvidiaSignedRim], now| {
            judge(&saved_findings(), rims, &bundle(), &params(), &nonce(), now)
                .unwrap()
                .claims
                .overall_ok
        };
        assert!(overall_ok(&rims(), driver_signer_start));
        assert!(!overall_ok(&rims(), driver_signer_start - 1));
        assert!(overall_ok(&rims()[1..], driver_signer_start - 1));
        assert!(!overall_ok(&[], CAPTURED));
    }

    #[test]
    fn the_rims_are_valid_until_the_first_rim_signer_expires() {
        // VBIOS RIM signer chain: 2028-03-03T19:58:37Z; driver: 2028-04-23T05:42:55Z.
        let findings = saved_findings();
        assert_eq!(earliest_rim_signer_expiry(&findings), Some(1_835_726_317));
        let mut driver_only = findings;
        driver_only[0]
            .as_object_mut()
            .unwrap()
            .remove(VBIOS_RIM_SIGNER_CHAIN);
        assert_eq!(
            earliest_rim_signer_expiry(&driver_only),
            Some(1_840_081_375)
        );
        assert_eq!(earliest_rim_signer_expiry(&[]), None);
    }

    #[test]
    fn every_gpu_must_pass() {
        let mut two = bundle();
        let mut second = two.devices[0].clone();
        second.uuid = "gpu-cert:second".into();
        two.devices.push(second);
        let good = saved_findings().remove(0);
        let mut other_good = good.clone();
        other_good["ueid"] = json!("1");
        let mut revoked = other_good.clone();
        revoked["x-nvidia-gpu-attestation-report-cert-chain"]["x-nvidia-cert-ocsp-status"] =
            json!("revoked");
        let verified = |findings: &[Value]| {
            let result = judge(findings, &rims(), &two, &params(), &nonce(), CAPTURED).unwrap();
            assert!(result.device_policy_met && result.device_count_match);
            result.claims.overall_ok
        };
        assert!(verified(&[good.clone(), other_good]));
        assert!(!verified(&[good.clone(), revoked.clone()]));
        assert!(!verified(&[revoked, good]));
    }

    /// The B200's evidence named for two GPUs.
    fn two_gpus() -> NvidiaGpuEvidenceBundle {
        let mut two = bundle();
        let mut second = two.devices[0].clone();
        second.uuid = "gpu-cert:second".into();
        two.devices.push(second);
        two
    }

    #[test]
    fn the_same_gpu_twice_counts_once() {
        let good = saved_findings().remove(0);
        let result = judge(
            &[good.clone(), good],
            &rims(),
            &two_gpus(),
            &params(),
            &nonce(),
            CAPTURED,
        );
        let result = result.unwrap();
        assert!(!result.device_count_match);
        assert!(!result.passed());
    }

    #[test]
    fn a_gpu_without_a_device_identity_does_not_count() {
        let mut nameless = saved_findings().remove(0);
        nameless.as_object_mut().unwrap().remove("ueid");
        let one = std::slice::from_ref(&nameless);
        assert!(!judged(one, CAPTURED).device_count_match);
        let twice = [nameless.clone(), nameless];
        let result = judge(&twice, &rims(), &two_gpus(), &params(), &nonce(), CAPTURED);
        assert!(!result.unwrap().device_count_match);
    }

    #[test]
    fn there_must_be_one_finding_per_device() {
        let good = saved_findings().remove(0);
        assert!(!judged(&[], CAPTURED).device_count_match);
        assert!(!judged(&[good.clone(), good.clone()], CAPTURED).device_count_match);
        let mut hopper = bundle();
        hopper.devices[0].arch = NvidiaGpuArch::Hopper;
        let one = std::slice::from_ref(&good);
        let result = judge(one, &rims(), &hopper, &params(), &nonce(), CAPTURED).unwrap();
        assert!(!result.device_count_match);
        let mut unknown_model = good;
        unknown_model["hwmodel"] = json!("unknown");
        assert!(!judged(&[unknown_model], CAPTURED).device_count_match);
    }

    #[test]
    fn findings_match_devices_in_any_order() {
        let blackwell = saved_findings().remove(0);
        let mut hopper = blackwell.clone();
        hopper["hwmodel"] = json!("GH100 A01 GSP BROM");
        hopper["ueid"] = json!("1");
        let mut mixed = bundle();
        let mut hopper_device = mixed.devices[0].clone();
        hopper_device.arch = NvidiaGpuArch::Hopper;
        mixed.devices.insert(0, hopper_device);
        let result = judge(
            &[blackwell, hopper],
            &rims(),
            &mixed,
            &params(),
            &nonce(),
            CAPTURED,
        )
        .unwrap();
        assert!(result.device_count_match);
    }

    #[test]
    fn findings_for_another_nonce_are_an_error() {
        let mismatch = |findings: &[Value], nonce: &[u8; 32]| {
            matches!(
                judge(findings, &rims(), &bundle(), &params(), nonce, CAPTURED),
                Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch { .. })
            )
        };
        let mut one_bit_off = nonce();
        one_bit_off[0] ^= 1;
        assert!(mismatch(&saved_findings(), &one_bit_off));
        let mut no_nonce = saved_findings();
        no_nonce[0].as_object_mut().unwrap().remove("eat_nonce");
        assert!(mismatch(&no_nonce, &nonce()));

        let key = "x-nvidia-gpu-attestation-report-nonce-match";
        let mut not_matched = saved_findings();
        not_matched[0][key] = json!(false);
        assert!(mismatch(&not_matched, &nonce()));
        let mut not_reported = saved_findings();
        not_reported[0].as_object_mut().unwrap().remove(key);
        assert!(mismatch(&not_reported, &nonce()));
    }

    #[test]
    fn findings_without_a_passed_gpu_arch_check_are_an_error() {
        let key = "x-nvidia-gpu-arch-check";
        let mut failed = saved_findings();
        failed[0][key] = json!(false);
        let mut missing = saved_findings();
        let check = missing[0].as_object_mut().unwrap().remove(key).unwrap();
        let mut switch_named = missing.clone();
        switch_named[0]["x-nvidia-switch-arch-check"] = check;
        for findings in [failed, missing, switch_named] {
            let err = judge(&findings, &rims(), &bundle(), &params(), &nonce(), CAPTURED);
            assert!(
                matches!(err, Err(AttestationError::NvidiaGpuArchCheckFailed { .. })),
                "{err:?}"
            );
        }
    }

    #[test]
    fn the_device_rules_in_the_params_apply() {
        let with = |params: NvidiaGpuParams, findings: &[Value]| {
            judge(findings, &rims(), &bundle(), &params, &nonce(), CAPTURED).unwrap()
        };
        let archs = |archs| NvidiaGpuParams {
            expected_archs: Some(archs),
            ..params()
        };
        let blackwell = with(archs(vec![NvidiaGpuArch::Blackwell]), &saved_findings());
        assert_eq!(blackwell.archs_allowed, Some(true));
        let hopper = with(archs(vec![NvidiaGpuArch::Hopper]), &saved_findings());
        assert_eq!(hopper.archs_allowed, Some(false));
        assert!(!hopper.passed());

        let ueids = |ueid: &str| NvidiaGpuParams {
            expected_ueids: Some(vec![ueid.into()]),
            ..params()
        };
        let b200 = "429642830443261298946467304028136857378647582545";
        assert!(with(ueids(b200), &saved_findings()).passed());
        assert!(!with(ueids("1"), &saved_findings()).device_count_match);

        let mut debug = saved_findings();
        debug[0]["dbgstat"] = json!("enabled");
        assert!(!with(params(), &debug).device_policy_met);
    }
}

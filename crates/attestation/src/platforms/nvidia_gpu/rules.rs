//! Rules for verifying NVIDIA GPU evidence: the bundle and params checked
//! before any verification, the nonce each device must carry, the device
//! rules in the params, and NRAS's per-architecture grouping.

use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::{gpu_nonce, switch_nonce};
use crate::types::{
    NvidiaDeviceKind, NvidiaGpuArch, NvidiaGpuBinding, NvidiaGpuClaims, NvidiaGpuDeviceClaims,
    NvidiaGpuEvidenceBundle, NvidiaGpuParams, NvidiaGpuResult,
};

pub(crate) fn arch_nonce(
    arch: NvidiaGpuArch,
    user_nonce: &[u8],
    bundle: &NvidiaGpuEvidenceBundle,
) -> [u8; 32] {
    arch.kind().nonce(user_nonce, &bundle.binding)
}

impl NvidiaDeviceKind {
    /// The SPDM nonce devices of this kind are challenged with.
    fn nonce(self, user_nonce: &[u8], binding: &NvidiaGpuBinding) -> [u8; 32] {
        match self {
            NvidiaDeviceKind::Gpu => gpu_nonce(user_nonce, binding),
            NvidiaDeviceKind::Switch => switch_nonce(user_nonce, binding),
        }
    }

    /// The name NRAS gives this kind's device claim `name`, such as
    /// `x-nvidia-switch-attestation-report-nonce-match`.
    fn claim_name(self, name: &str) -> String {
        let prefix = match self {
            NvidiaDeviceKind::Gpu => "x-nvidia-gpu-",
            NvidiaDeviceKind::Switch => "x-nvidia-switch-",
        };
        format!("{prefix}{name}")
    }
}

/// Whether NRAS's answer for the `arch` group attests that group: one
/// submodule per device, each signed as that architecture. Hopper and
/// Blackwell answers carry the same nonce, so without this an answer for one
/// group could be counted for the other's devices.
pub(crate) fn attests_group(
    arch: NvidiaGpuArch,
    devices: usize,
    claims: &[NvidiaGpuDeviceClaims],
) -> bool {
    let claimed = claims.iter().map(|claim| claim.arch);
    one_claim_per_device(std::iter::repeat_n(arch, devices), claimed)
}

/// Whether there is one claim for each of `devices`, of its architecture. A
/// claim whose architecture is unknown counts for no device.
pub(crate) fn one_claim_per_device(
    devices: impl IntoIterator<Item = NvidiaGpuArch>,
    claims: impl IntoIterator<Item = Option<NvidiaGpuArch>>,
) -> bool {
    let mut expected: Vec<_> = devices.into_iter().map(Some).collect();
    let mut claimed: Vec<_> = claims.into_iter().collect();
    expected.sort();
    claimed.sort();
    let matches = claimed == expected;
    if !matches {
        log::warn!("NVIDIA GPU attestation: claims for {claimed:?}, devices {expected:?}");
    }
    matches
}

pub(crate) fn gpu_result(
    claims: NvidiaGpuClaims,
    params: &NvidiaGpuParams,
    device_count_match: bool,
    device_policy_met: bool,
) -> NvidiaGpuResult {
    let archs_allowed = params
        .expected_archs
        .as_ref()
        .map(|allowed| archs_match(&claims, allowed));
    let devices = &claims.devices;
    NvidiaGpuResult {
        device_count_match: device_count_match
            && distinct_devices(devices)
            && match_expected_ueids(devices, params.expected_ueids.as_deref()),
        claims,
        archs_allowed,
        device_policy_met,
    }
}

fn archs_match(claims: &NvidiaGpuClaims, allowed: &[NvidiaGpuArch]) -> bool {
    claims
        .devices
        .iter()
        .all(|d| d.arch.is_some_and(|arch| allowed.contains(&arch)))
}

/// Every device claim names a device identity (UEID), not blank or padded
/// with whitespace, and none twice, so one device's evidence named twice in a
/// bundle does not count as two devices.
fn distinct_devices(devices: &[NvidiaGpuDeviceClaims]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    let distinct = devices.iter().all(|device| {
        let ueid = device.ueid.as_deref();
        ueid.is_some_and(|ueid| !ueid.is_empty() && ueid == ueid.trim() && seen.insert(ueid))
    });
    if !distinct {
        log::warn!("NVIDIA GPU attestation: a device identity is missing or appears twice");
    }
    distinct
}

/// With `expected` set, the device identities (UEIDs) are exactly those in it.
fn match_expected_ueids(devices: &[NvidiaGpuDeviceClaims], expected: Option<&[String]>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    if devices.len() != expected.len() {
        log::warn!(
            "NVIDIA GPU attestation: {} devices, {} expected",
            devices.len(),
            expected.len()
        );
        return false;
    }
    let verified: Option<Vec<&str>> = devices.iter().map(|d| d.ueid.as_deref()).collect();
    let Some(mut verified) = verified else {
        return false;
    };
    let mut expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    expected.sort_unstable();
    verified.sort_unstable();
    let matches = verified == expected;
    if !matches {
        log::warn!("NVIDIA GPU attestation: devices {verified:?}, expected {expected:?}");
    }
    matches
}

pub(crate) const MAX_GPU_DEVICES: usize = 32;

/// Validate bundle and params before any network or crypto work.
pub(crate) fn check_preconditions(
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
) -> Result<()> {
    if bundle.devices.is_empty() {
        return Err(AttestationError::NvidiaGpuBundleEmpty);
    }
    if bundle.devices.len() > MAX_GPU_DEVICES {
        return Err(AttestationError::NvidiaGpuTooManyDevices(
            bundle.devices.len(),
            MAX_GPU_DEVICES,
        ));
    }
    super::check_user_nonce_len(user_nonce(params)?)?;

    // Enforce allowed binding algorithms. Default: only Concat { Sha256 }.
    let default_allowed = [crate::types::NvidiaGpuBinding::default()];
    let allowed = params
        .allowed_bindings
        .as_deref()
        .unwrap_or(&default_allowed);
    if allowed.is_empty() {
        return Err(AttestationError::InvalidParams(
            "allowed_bindings: the allowed set is empty".into(),
        ));
    }
    if !allowed.contains(&bundle.binding) {
        return Err(AttestationError::NvidiaGpuBindingNotAllowed);
    }

    Ok(())
}

/// The caller's nonce, which every device's evidence is bound to.
pub(crate) fn user_nonce(params: &NvidiaGpuParams) -> Result<&[u8]> {
    params
        .user_nonce
        .as_deref()
        .ok_or(AttestationError::NvidiaGpuUserNonceMissing)
}

/// NRAS requires one request per arch. Group the bundle accordingly.
pub(crate) fn group_by_arch(
    bundle: &NvidiaGpuEvidenceBundle,
) -> std::collections::BTreeMap<NvidiaGpuArch, Vec<&crate::types::NvidiaGpuDeviceEvidence>> {
    let mut by_arch: std::collections::BTreeMap<
        NvidiaGpuArch,
        Vec<&crate::types::NvidiaGpuDeviceEvidence>,
    > = Default::default();
    for dev in &bundle.devices {
        by_arch.entry(dev.arch).or_default().push(dev);
    }
    by_arch
}

/// Bind one submodule to the attestation session by checking its `eat_nonce`
/// against the derived SPDM nonce. NRAS encodes `eat_nonce` as a hex string
/// (see the overall-token DEVIATION note); we hex-decode and compare in
/// constant time. A missing, non-string, non-hex, or mismatched nonce fails
/// closed — this is what stops a valid-but-foreign submodule from being spliced
/// into the response.
pub(crate) fn check_submodule_nonce(
    name: &str,
    sub_claims: &serde_json::Value,
    nonce_bytes: &[u8],
) -> Result<()> {
    let ok = sub_claims
        .get("eat_nonce")
        .and_then(|v| v.as_str())
        .and_then(|n| hex::decode(n).ok())
        .map(|decoded| {
            use subtle::ConstantTimeEq;
            decoded.ct_eq(nonce_bytes).into()
        })
        .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch {
            name: name.to_string(),
        })
    }
}

/// The claims of the device `name`, attested as a `kind` device by `body`,
/// the submodule claims already bound to this session's nonce. Its kind's
/// signed report nonce match and architecture check must both pass; only
/// then do the claims name their kind.
pub(crate) fn attested_device_claims(
    name: &str,
    body: &serde_json::Value,
    kind: NvidiaDeviceKind,
) -> Result<NvidiaGpuDeviceClaims> {
    let mut claims = device_claims_from_submodule(body, kind);
    check_device_report_nonce(name, &claims)?;
    check_device_arch(name, &claims)?;
    claims.kind = Some(kind);
    Ok(claims)
}

/// The device's SPDM report must have been produced for this session's nonce
/// (`x-nvidia-<kind>-attestation-report-nonce-match`); otherwise it could be
/// a replay, so the evidence is not genuine.
fn check_device_report_nonce(name: &str, dc: &NvidiaGpuDeviceClaims) -> Result<()> {
    if dc.nonce_match == Some(true) {
        Ok(())
    } else {
        Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch {
            name: name.to_string(),
        })
    }
}

/// The verifier must have found the device's evidence to be of its kind's
/// expected architecture (`x-nvidia-<kind>-arch-check`).
fn check_device_arch(name: &str, dc: &NvidiaGpuDeviceClaims) -> Result<()> {
    if dc.arch_check == Some(true) {
        Ok(())
    } else {
        Err(AttestationError::NvidiaGpuArchCheckFailed {
            name: name.to_string(),
        })
    }
}

/// Check per-device policy against a submodule's claims, independent of NRAS's
/// opaque overall boolean. Each gate fails closed by default (see
/// [`crate::types::NvidiaGpuDevicePolicy`]). A claim that is absent when its
/// gate is enabled counts as a failure — we do not trust a device whose state
/// we cannot read.
pub(crate) fn device_policy_holds(
    name: &str,
    dc: &NvidiaGpuDeviceClaims,
    policy: &crate::types::NvidiaGpuDevicePolicy,
) -> bool {
    let failed = if !policy.allow_debug && dc.dbgstat.as_deref() != Some("disabled") {
        Some("dbgstat is not \"disabled\"")
    } else if policy.require_secboot && dc.secboot != Some(true) {
        Some("secboot is not true")
    } else if policy.require_measres_success && dc.measres.as_deref() != Some("success") {
        Some("measres is not \"success\"")
    } else {
        None
    };
    if let Some(reason) = failed {
        log::warn!("GPU device {name} failed policy: {reason}");
    }
    failed.is_none()
}

/// Decode a device's submodule JWT body, reading its device claims under
/// `kind`'s names. The result does not name a kind.
fn device_claims_from_submodule(
    body: &serde_json::Value,
    kind: NvidiaDeviceKind,
) -> NvidiaGpuDeviceClaims {
    let s = |k: &str| body.get(k).and_then(|v| v.as_str()).map(String::from);
    let b = |k: &str| body.get(k).and_then(|v| v.as_bool());
    let device_b = |name: &str| b(&kind.claim_name(name));

    let gpu = match kind {
        NvidiaDeviceKind::Gpu => body,
        NvidiaDeviceKind::Switch => &serde_json::Value::Null,
    };
    NvidiaGpuDeviceClaims {
        kind: None,
        arch: body
            .get("hwmodel")
            .and_then(|v| v.as_str())
            .and_then(arch_from_hwmodel),
        ueid: s("ueid"),
        hwmodel: s("hwmodel"),
        measres: s("measres"),
        secboot: b("secboot"),
        dbgstat: s("dbgstat"),
        driver_version: gpu["x-nvidia-gpu-driver-version"]
            .as_str()
            .map(String::from),
        vbios_version: gpu["x-nvidia-gpu-vbios-version"].as_str().map(String::from),
        arch_check: device_b("arch-check"),
        nonce_match: device_b("attestation-report-nonce-match"),
        report_signature_verified: device_b("attestation-report-signature-verified"),
        driver_rim_fetched: gpu["x-nvidia-gpu-driver-rim-fetched"].as_bool(),
        vbios_rim_fetched: gpu["x-nvidia-gpu-vbios-rim-fetched"].as_bool(),
        raw: body.clone(),
    }
}

pub(crate) fn arch_from_hwmodel(s: &str) -> Option<NvidiaGpuArch> {
    let up = s.to_ascii_uppercase();
    if up.contains("HOPPER") || up.starts_with("GH100") {
        Some(NvidiaGpuArch::Hopper)
    } else if up.contains("BLACKWELL") || up.starts_with("GB") {
        Some(NvidiaGpuArch::Blackwell)
    } else if up.contains("LS10") || up.starts_with("LS_10") || up.contains("SWITCH") {
        Some(NvidiaGpuArch::Ls10)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_claims_use_switch_checks_and_omit_gpu_metadata() {
        let body = serde_json::json!({
            "hwmodel": "LS_10 A01 FSP BROM",
            "x-nvidia-switch-attestation-report-nonce-match": true,
            "x-nvidia-switch-arch-check": true,
            "x-nvidia-switch-attestation-report-signature-verified": true,
            "x-nvidia-gpu-driver-version": "driver",
            "x-nvidia-gpu-vbios-version": "vbios",
            "x-nvidia-gpu-driver-rim-fetched": true,
            "x-nvidia-gpu-vbios-rim-fetched": true
        });
        let claims = attested_device_claims("switch", &body, NvidiaDeviceKind::Switch).unwrap();
        assert_eq!(claims.kind, Some(NvidiaDeviceKind::Switch));
        assert_eq!(claims.arch, Some(NvidiaGpuArch::Ls10));
        assert_eq!(claims.report_signature_verified, Some(true));
        assert_eq!(claims.driver_version, None);
        assert_eq!(claims.vbios_version, None);
        assert_eq!(claims.driver_rim_fetched, None);
        assert_eq!(claims.vbios_rim_fetched, None);

        let gpu_checks = serde_json::json!({
            "x-nvidia-gpu-attestation-report-nonce-match": true,
            "x-nvidia-gpu-arch-check": true
        });
        assert!(matches!(
            attested_device_claims("switch", &gpu_checks, NvidiaDeviceKind::Switch),
            Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch { .. })
        ));
    }

    #[test]
    fn claims_without_a_device_kind_round_trip_without_one() {
        let old = serde_json::json!({"arch": "LS10"});
        let claims: NvidiaGpuDeviceClaims = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(claims.kind, None);
        assert_eq!(serde_json::to_value(claims).unwrap(), old);
    }

    #[test]
    fn every_device_names_its_identity_once() {
        let device = |ueid: Option<&str>| NvidiaGpuDeviceClaims {
            ueid: ueid.map(String::from),
            ..Default::default()
        };
        assert!(distinct_devices(&[device(Some("1")), device(Some("2"))]));
        assert!(!distinct_devices(&[device(Some("1")), device(Some("1"))]));
        assert!(!distinct_devices(&[
            device(Some("1")),
            device(None),
            device(Some("2"))
        ]));
        assert!(!distinct_devices(&[device(None), device(None)]));
        assert!(!distinct_devices(&[device(None)]));
        assert!(!distinct_devices(&[device(Some(""))]));
        assert!(!distinct_devices(&[device(Some("1")), device(Some(" \t"))]));
        for padded in ["GPU-1 ", " GPU-1", "GPU-1\n"] {
            let devices = [device(Some("GPU-1")), device(Some(padded))];
            assert!(!distinct_devices(&devices), "{padded:?}");
            assert!(!distinct_devices(&[device(Some(padded))]), "{padded:?}");
        }
    }

    #[test]
    fn with_expected_ueids_the_devices_are_exactly_those() {
        let device = |ueid: &str| NvidiaGpuDeviceClaims {
            ueid: Some(ueid.into()),
            ..Default::default()
        };
        let devices_match = |expected: Option<&[&str]>| {
            let claims = NvidiaGpuClaims {
                devices: vec![device("1"), device("2")],
                ..Default::default()
            };
            let expected = expected.map(|ueids| ueids.iter().map(|u| u.to_string()).collect());
            let params = NvidiaGpuParams {
                expected_ueids: expected,
                ..Default::default()
            };
            gpu_result(claims, &params, true, true).device_count_match
        };
        assert!(devices_match(None), "unset");
        assert!(
            devices_match(Some(&["2", "1"])),
            "the same, in another order"
        );
        assert!(!devices_match(Some(&["1", "2", "3"])), "one missing");
        assert!(!devices_match(Some(&["1"])), "one extra");
        assert!(!devices_match(Some(&["1", "3"])), "one substituted");
        assert!(!devices_match(Some(&["1", "1", "2"])), "one expected twice");
        assert!(!devices_match(Some(&[])), "none expected");
    }

    #[test]
    fn a_device_without_an_identity_never_matches_the_expected_ueids() {
        let device = |ueid: Option<&str>| NvidiaGpuDeviceClaims {
            ueid: ueid.map(String::from),
            ..Default::default()
        };
        let devices = [device(Some("1")), device(None)];
        for expected in [&["1", "2"][..], &["1", ""], &["1"]] {
            let expected: Vec<String> = expected.iter().map(|u| u.to_string()).collect();
            assert!(
                !match_expected_ueids(&devices, Some(&expected)),
                "{expected:?}"
            );
        }
    }

    #[test]
    fn architecture_policy_uses_signed_device_claims() {
        // Synthetic post-signature payloads through production extraction.
        // No bundle architecture enters this claims-construction path.
        let switch = device_claims_from_submodule(
            &serde_json::json!({"hwmodel": "LS_10 A01 FSP BROM"}),
            NvidiaDeviceKind::Switch,
        );
        assert_eq!(switch.arch, Some(NvidiaGpuArch::Ls10));
        for (payload, blackwell, hopper) in [
            (serde_json::json!({"hwmodel": "Blackwell"}), true, false),
            (serde_json::json!({"hwmodel": "Hopper"}), false, true),
            (serde_json::json!({"hwmodel": "unknown"}), false, false),
            (serde_json::json!({}), false, false),
        ] {
            let claims = NvidiaGpuClaims {
                overall_ok: true,
                eat_nonce: None,
                overall_raw: serde_json::Value::Null,
                devices: vec![device_claims_from_submodule(
                    &payload,
                    NvidiaDeviceKind::Gpu,
                )],
            };
            assert_eq!(archs_match(&claims, &[NvidiaGpuArch::Blackwell]), blackwell);
            assert_eq!(archs_match(&claims, &[NvidiaGpuArch::Hopper]), hopper);
        }
    }

    #[test]
    fn an_nras_answer_attests_only_its_own_arch_group() {
        let device = |arch| NvidiaGpuDeviceClaims {
            arch,
            ..Default::default()
        };
        let hopper = [
            device(Some(NvidiaGpuArch::Hopper)),
            device(Some(NvidiaGpuArch::Hopper)),
        ];
        assert!(attests_group(NvidiaGpuArch::Hopper, 2, &hopper));
        assert!(!attests_group(NvidiaGpuArch::Hopper, 1, &[device(None)]));
        assert!(!attests_group(NvidiaGpuArch::Hopper, 3, &hopper));
        assert!(!attests_group(NvidiaGpuArch::Hopper, 1, &hopper));
        assert!(!attests_group(NvidiaGpuArch::Blackwell, 2, &hopper));
    }

    #[test]
    fn submodule_nonce_matches_derived() {
        let nonce = [9u8; 32];
        let claims = serde_json::json!({ "eat_nonce": hex::encode(nonce) });
        check_submodule_nonce("GPU-0", &claims, &nonce).expect("matching nonce must pass");
    }

    #[test]
    fn submodule_nonce_mismatch_is_rejected() {
        let nonce = [9u8; 32];
        let other = [8u8; 32];
        let claims = serde_json::json!({ "eat_nonce": hex::encode(other) });
        match check_submodule_nonce("GPU-1", &claims, &nonce) {
            Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch { name }) => {
                assert_eq!(name, "GPU-1");
            }
            other => panic!("expected submodule nonce mismatch, got {other:?}"),
        }
    }

    #[test]
    fn submodule_missing_nonce_is_rejected() {
        let nonce = [9u8; 32];
        let claims = serde_json::json!({ "foo": 1 });
        assert!(matches!(
            check_submodule_nonce("GPU-2", &claims, &nonce),
            Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch { .. })
        ));
    }

    fn compliant_device() -> NvidiaGpuDeviceClaims {
        NvidiaGpuDeviceClaims {
            secboot: Some(true),
            dbgstat: Some("disabled".into()),
            measres: Some("success".into()),
            nonce_match: Some(true),
            ..Default::default()
        }
    }

    #[test]
    fn device_policy_accepts_compliant_device() {
        let policy = crate::types::NvidiaGpuDevicePolicy::default();
        assert!(
            device_policy_holds("GPU-0", &compliant_device(), &policy),
            "fully compliant device must pass default policy"
        );
    }

    /// Each default gate must reject a device that violates it (including the
    /// absent-claim case, which must fail closed). One mutation per gate.
    #[test]
    fn device_policy_rejects_each_gate_violation() {
        let policy = crate::types::NvidiaGpuDevicePolicy::default();
        let mutate: &[fn(&mut NvidiaGpuDeviceClaims)] = &[
            |dc| dc.dbgstat = Some("enabled".into()),
            |dc| dc.dbgstat = None,
            |dc| dc.secboot = Some(false),
            |dc| dc.secboot = None,
            |dc| dc.measres = Some("failure".into()),
            |dc| dc.measres = None,
        ];
        for (i, m) in mutate.iter().enumerate() {
            let mut dc = compliant_device();
            m(&mut dc);
            assert!(
                !device_policy_holds("GPU-0", &dc, &policy),
                "mutation #{i} should have been rejected by default policy"
            );
        }
    }

    #[test]
    fn device_report_nonce_mismatch_is_an_error() {
        check_device_report_nonce("GPU-0", &compliant_device()).expect("matching nonce");
        for nonce_match in [Some(false), None] {
            let dc = NvidiaGpuDeviceClaims {
                nonce_match,
                ..compliant_device()
            };
            assert!(matches!(
                check_device_report_nonce("GPU-0", &dc),
                Err(AttestationError::NvidiaGpuSubmoduleNonceMismatch { .. })
            ));
        }
    }

    #[test]
    fn device_arch_check_failure_is_an_error() {
        let checked = NvidiaGpuDeviceClaims {
            arch_check: Some(true),
            ..Default::default()
        };
        check_device_arch("GPU-0", &checked).expect("passed arch check");
        for arch_check in [Some(false), None] {
            let dc = NvidiaGpuDeviceClaims {
                arch_check,
                ..Default::default()
            };
            assert!(matches!(
                check_device_arch("GPU-0", &dc),
                Err(AttestationError::NvidiaGpuArchCheckFailed { .. })
            ));
        }
    }

    #[test]
    fn device_policy_allows_debug_when_opted_in() {
        let policy = crate::types::NvidiaGpuDevicePolicy {
            allow_debug: true,
            ..Default::default()
        };
        let mut dc = compliant_device();
        dc.dbgstat = Some("enabled".into());
        assert!(
            device_policy_holds("GPU-0", &dc, &policy),
            "debug-enabled device must pass when allow_debug is set"
        );
    }

    #[test]
    fn device_policy_gates_are_independently_disablable() {
        // With every gate off, even a fully non-compliant device passes.
        let policy = crate::types::NvidiaGpuDevicePolicy {
            allow_debug: true,
            require_secboot: false,
            require_measres_success: false,
        };
        let dc = NvidiaGpuDeviceClaims::default();
        assert!(
            device_policy_holds("GPU-0", &dc, &policy),
            "all-gates-off policy must accept any device"
        );
    }
}

//! The `/verify` contract of release v0.6.0: flat `params` in, and a
//! `result` that says `signature_valid` out.
//!
//! It is a second wire shape over the one verifier. `params` become the
//! [`Policies`] for the request's platform, and the answer is written from
//! the [`Verified`] those policies produce.
//!
//! In that contract a 200 meant every check the caller asked for held, and
//! any other outcome was an error. A result that did not pass is therefore a
//! 422 here, and one that passed on collateral past its nextUpdate a 502. Every
//! field a caller sends becomes the policy it stood for in v0.6.0, or the
//! request is refused.

use attestation::{
    AttestationError, AzSnpParams, AzTdxParams, Claims, DcapVerificationStatus, GcpSnpParams,
    GcpTdxParams, NvidiaGpuArch, NvidiaGpuClaims, NvidiaGpuParams, PlatformResult, PlatformType,
    Policies, SnpParams, SnpResult, SnpTcb, TdxParams, TdxResult, Verified,
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// The `params` object of a v0.6.0 request. Byte values are base64.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Params {
    pub expected_report_data: Option<String>,
    pub expected_init_data_hash: Option<String>,
    pub allow_debug: bool,
    pub min_tcb: Option<MinTcb>,
    pub nvidia_gpu_user_nonce: Option<String>,
    pub nvidia_gpu_required: bool,
    pub nvidia_gpu_expected_archs: Option<Vec<NvidiaGpuArch>>,
    /// The SEV-SNP launch measurement, 48 bytes.
    pub expected_launch_digest: Option<String>,
    /// The TDX MRTD and RTMR[0..4], 48 bytes each.
    pub expected_mrtd: Option<String>,
    pub expected_rtmr0: Option<String>,
    pub expected_rtmr1: Option<String>,
    pub expected_rtmr2: Option<String>,
    pub expected_rtmr3: Option<String>,
}

/// A minimum SEV-SNP TCB. v0.6.0 dropped `fmc`; here it is enforced.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinTcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    pub fmc: Option<u8>,
}

/// The policies `params` ask for: one entry, for `platform`, so evidence for
/// any other platform is refused.
pub fn policies(platform: PlatformType, params: Params) -> Result<Policies, ApiError> {
    // No `..`: a field added to `Params` must be given a meaning here.
    let Params {
        expected_report_data,
        expected_init_data_hash,
        allow_debug,
        min_tcb,
        nvidia_gpu_user_nonce,
        nvidia_gpu_required,
        nvidia_gpu_expected_archs,
        expected_launch_digest,
        expected_mrtd,
        expected_rtmr0,
        expected_rtmr1,
        expected_rtmr2,
        expected_rtmr3,
    } = params;
    let report_data = bytes(expected_report_data, "report_data")?;
    let init_data = bytes(expected_init_data_hash, "init_data_hash")?;
    let launch_digest = digest(expected_launch_digest, "expected_launch_digest")?;
    let mrtd = digest(expected_mrtd, "expected_mrtd")?;
    let rtmr0 = digest(expected_rtmr0, "expected_rtmr0")?;
    let rtmr1 = digest(expected_rtmr1, "expected_rtmr1")?;
    let rtmr2 = digest(expected_rtmr2, "expected_rtmr2")?;
    let rtmr3 = digest(expected_rtmr3, "expected_rtmr3")?;
    let min_tcb = min_tcb.map(|t| SnpTcb {
        bootloader: t.bootloader,
        tee: t.tee,
        snp: t.snp,
        microcode: t.microcode,
        fmc: t.fmc,
    });

    // A pin the platform has nothing to compare with is a refusal, never a pass.
    let uncheckable = |name: &str, sent: bool| match sent {
        true => Err(ApiError::Refused(format!(
            "{name} cannot be checked: {platform} evidence carries no such value"
        ))),
        false => Ok(()),
    };
    let tdx = || -> Result<TdxParams, ApiError> {
        uncheckable("expected_launch_digest", launch_digest.is_some())?;
        uncheckable("min_tcb", min_tcb.is_some())?;
        Ok(TdxParams {
            report_data: report_data.clone(),
            init_data: init_data.clone(),
            mrtd: mrtd.clone(),
            rtmr0: rtmr0.clone(),
            rtmr1: rtmr1.clone(),
            rtmr2: rtmr2.clone(),
            rtmr3: rtmr3.clone(),
            allow_debug,
            ..TdxParams::default()
        })
    };
    let snp = || -> Result<SnpParams, ApiError> {
        uncheckable("expected_mrtd", mrtd.is_some())?;
        uncheckable("expected_rtmr0", rtmr0.is_some())?;
        uncheckable("expected_rtmr1", rtmr1.is_some())?;
        uncheckable("expected_rtmr2", rtmr2.is_some())?;
        uncheckable("expected_rtmr3", rtmr3.is_some())?;
        Ok(SnpParams {
            report_data: report_data.clone(),
            host_data: init_data.clone(),
            launch_digest: launch_digest.clone(),
            allow_debug,
            min_tcb,
            ..SnpParams::default()
        })
    };

    let mut policies = Policies {
        // v0.6.0 applied these whether or not the evidence carried a bundle.
        gpu: Some(NvidiaGpuParams {
            user_nonce: bytes(nvidia_gpu_user_nonce, "nvidia_gpu_user_nonce")?,
            required: nvidia_gpu_required,
            expected_archs: nvidia_gpu_expected_archs,
            ..NvidiaGpuParams::default()
        }),
        ..Policies::default()
    };
    match platform {
        PlatformType::Tdx => policies.tdx = Some(tdx()?),
        PlatformType::AzTdx => {
            let tdx = tdx()?;
            policies.az_tdx = Some(AzTdxParams {
                tdx,
                ..AzTdxParams::default()
            });
        }
        PlatformType::GcpTdx => policies.gcp_tdx = Some(GcpTdxParams { tdx: tdx()? }),
        PlatformType::Snp => policies.snp = Some(snp()?),
        PlatformType::AzSnp => {
            let snp = snp()?;
            policies.az_snp = Some(AzSnpParams {
                snp,
                ..AzSnpParams::default()
            });
        }
        PlatformType::GcpSnp => policies.gcp_snp = Some(GcpSnpParams { snp: snp()? }),
        PlatformType::Dstack => {
            return Err(ApiError::BadRequest(format!(
                "params cannot name platform {platform}"
            )))
        }
    }
    Ok(policies)
}

fn bytes(value: Option<String>, name: &str) -> Result<Option<Vec<u8>>, ApiError> {
    value
        .map(|s| BASE64.decode(s))
        .transpose()
        .map_err(|e| ApiError::BadRequest(format!("invalid base64 {name}: {e}")))
}

/// A measurement to pin, exactly 48 bytes, as the one-value allowed set.
fn digest(value: Option<String>, name: &str) -> Result<Option<Vec<[u8; 48]>>, ApiError> {
    let Some(bytes) = bytes(value, name)? else {
        return Ok(None);
    };
    let digest: [u8; 48] = bytes.try_into().map_err(|b: Vec<u8>| {
        ApiError::BadRequest(format!("{name} must be 48 bytes, got {}", b.len()))
    })?;
    Ok(Some(vec![digest]))
}

/// The body of a 200 in the v0.6.0 contract.
#[derive(Debug, Serialize)]
pub struct Response {
    pub result: VerificationResult,
}

/// v0.6.0's result. Every `*_match` is `true` or absent: a mismatch is a 422.
#[derive(Debug, Serialize)]
pub struct VerificationResult {
    /// Always true: evidence that is not genuine is an error.
    pub signature_valid: bool,
    pub platform: PlatformType,
    pub claims: LegacyClaims,
    pub report_data_match: Option<bool>,
    pub init_data_match: Option<bool>,
    /// The revocation lists, and on TDX the TCB status, were evaluated and held.
    pub collateral_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcb_status: Option<DcapVerificationStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mrtd_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr0_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr1_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr2_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtmr3_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch_digest_match: Option<bool>,
}

/// v0.6.0 carried the GPU claims inside the platform claims.
#[derive(Debug, Serialize)]
pub struct LegacyClaims {
    #[serde(flatten)]
    pub claims: Claims,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvidia_gpu: Option<LegacyGpuClaims>,
}

#[derive(Debug, Serialize)]
pub struct LegacyGpuClaims {
    #[serde(flatten)]
    pub claims: NvidiaGpuClaims,
    /// Always true: a nonce that does not bind is an error.
    pub nonce_binding_ok: bool,
}

/// The TDX or SEV-SNP result inside whichever platform's result this is.
enum Family<'a> {
    Tdx(&'a TdxResult),
    Snp(&'a SnpResult),
}

fn family(platform: &PlatformResult) -> Option<Family<'_>> {
    // The wildcard is reachable when another crate in the build turns on a
    // library platform this service does not serve.
    #[allow(unreachable_patterns)]
    match platform {
        PlatformResult::Tdx(r) => Some(Family::Tdx(r)),
        PlatformResult::AzTdx(r) => Some(Family::Tdx(&r.tdx)),
        PlatformResult::GcpTdx(r) => Some(Family::Tdx(&r.tdx)),
        PlatformResult::Snp(r) => Some(Family::Snp(r)),
        PlatformResult::AzSnp(r) => Some(Family::Snp(&r.snp)),
        PlatformResult::GcpSnp(r) => Some(Family::Snp(&r.snp)),
        _ => None,
    }
}

impl Response {
    /// The v0.6.0 answer for `verified`: a body when it passed, else the 422
    /// that contract gave for evidence that did not satisfy the request.
    pub fn of(verified: Verified) -> Result<Self, ApiError> {
        if !verified.passed() {
            return Err(ApiError::Refused(failed_rules(&verified).join("; ")));
        }
        // No grace period in this contract: v0.6.0 refused a revocation list
        // past its nextUpdate, and `collateral_verified` cannot say one was used.
        // Not a verdict on the evidence: the store refetches a copy that is due.
        if let Some(stale) = verified.collateral.iter().find(|c| !c.current) {
            let unavailable = AttestationError::CollateralUnavailable {
                collateral: stale.name.clone(),
                retry_after: None,
                detail: "the copy on hand is past its nextUpdate".into(),
            };
            return Err(ApiError::Verification(unavailable));
        }
        let outside = || ApiError::Refused("the platform is outside the params contract".into());
        let platform = verified.platform.platform();
        let claims = verified.platform.claims().clone();
        let mut result = match family(&verified.platform).ok_or_else(outside)? {
            Family::Tdx(r) => VerificationResult {
                report_data_match: r.report_data_match,
                init_data_match: r.init_data_match,
                collateral_verified: r.crl_ok == Some(true) && r.tcb_status_accepted == Some(true),
                tcb_status: r.tcb_status.clone(),
                mrtd_match: r.mrtd_match,
                rtmr0_match: r.rtmr_match[0],
                rtmr1_match: r.rtmr_match[1],
                rtmr2_match: r.rtmr_match[2],
                rtmr3_match: r.rtmr_match[3],
                ..VerificationResult::genuine(platform, claims)
            },
            Family::Snp(r) => VerificationResult {
                report_data_match: r.report_data_match,
                init_data_match: r.host_data_match,
                collateral_verified: r.crl_ok == Some(true),
                launch_digest_match: r.launch_digest_match,
                ..VerificationResult::genuine(platform, claims)
            },
        };
        result.claims.nvidia_gpu = verified.gpu.map(|gpu| LegacyGpuClaims {
            claims: gpu.claims,
            nonce_binding_ok: true,
        });
        Ok(Self { result })
    }
}

impl VerificationResult {
    /// The result of genuine evidence, before any check is written into it.
    fn genuine(platform: PlatformType, claims: Claims) -> Self {
        Self {
            signature_valid: true,
            platform,
            claims: LegacyClaims {
                claims,
                nvidia_gpu: None,
            },
            report_data_match: None,
            init_data_match: None,
            collateral_verified: false,
            tcb_status: None,
            mrtd_match: None,
            rtmr0_match: None,
            rtmr1_match: None,
            rtmr2_match: None,
            rtmr3_match: None,
            launch_digest_match: None,
        }
    }
}

/// What to tell the caller about a result that did not pass. The decision is
/// [`Verified::passed`]'s; this only names the rules behind it.
fn failed_rules(verified: &Verified) -> Vec<String> {
    let mut failed = Vec::new();
    let mut rule = |held: bool, what: &str| {
        if !held {
            failed.push(what.to_string());
        }
    };
    let held = |check: Option<bool>| check != Some(false);
    match family(&verified.platform) {
        Some(Family::Tdx(r)) => {
            rule(held(r.report_data_match), "report_data mismatch");
            rule(held(r.init_data_match), "init_data mismatch");
            rule(held(r.mrtd_match), "expected_mrtd does not match");
            for (i, rtmr) in r.rtmr_match.into_iter().enumerate() {
                rule(held(rtmr), &format!("expected_rtmr{i} does not match"));
            }
            rule(!r.debug || r.allow_debug, "debug is enabled");
            rule(!r.migratable, "the TD allows migration");
            rule(held(r.crl_ok), "the PCK certificate chain is revoked");
            rule(
                held(r.tcb_status_accepted),
                "the TCB status is not accepted",
            );
        }
        Some(Family::Snp(r)) => {
            rule(held(r.report_data_match), "report_data mismatch");
            rule(held(r.host_data_match), "init_data mismatch");
            rule(
                held(r.launch_digest_match),
                "expected_launch_digest does not match",
            );
            rule(!r.debug || r.allow_debug, "debug is enabled");
            rule(held(r.min_tcb_met), "the TCB is below min_tcb");
            rule(held(r.crl_ok), "the report's certificate chain is revoked");
            rule(!r.migrate_ma, "the guest policy allows a migration agent");
            rule(
                held(r.measurement_registers_match),
                "the measurement registers do not match",
            );
            let (vmpl, max) = (r.vmpl, r.max_vmpl);
            rule(
                vmpl <= max,
                &format!("the report is from VMPL {vmpl}, above {max}"),
            );
        }
        None => {}
    }
    // The rule a GCP platform adds to its TDX or SEV-SNP part.
    let endorsed = match &verified.platform {
        PlatformResult::GcpTdx(r) => r.endorsement_match,
        PlatformResult::GcpSnp(r) => r.endorsement_match,
        _ => None,
    };
    rule(held(endorsed), "no Google firmware endorsement matches");
    if let Some(gpu) = &verified.gpu {
        rule(gpu.passed(), "the NVIDIA GPU evidence did not pass");
    }
    for piece in &verified.collateral {
        rule(
            piece.acceptable(),
            &format!("collateral {} is expired or below its floor", piece.name),
        );
    }
    if failed.is_empty() {
        failed.push("the evidence did not satisfy the request".to_string());
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const TDX: [PlatformType; 3] = [PlatformType::Tdx, PlatformType::AzTdx, PlatformType::GcpTdx];
    const SNP: [PlatformType; 3] = [PlatformType::Snp, PlatformType::AzSnp, PlatformType::GcpSnp];

    fn params(value: Value) -> Params {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn params_become_the_policy_of_the_named_platform_alone() {
        let d48 = BASE64.encode([7u8; 48]);
        let pin = Some(vec![[7u8; 48]]);
        for platform in TDX.into_iter().chain(SNP) {
            let got = policies(platform, params(json!({ "expected_report_data": "AQID" })));
            let claim = serde_json::to_value(got.unwrap()).unwrap();
            let keys: Vec<_> = claim.as_object().unwrap().keys().cloned().collect();
            let mut want = vec![
                "floors".to_string(),
                "nvidia_gpu".into(),
                platform.to_string(),
            ];
            want.sort();
            assert_eq!(keys, want);
            assert_eq!(claim[platform.to_string()]["report_data"], "AQID");
        }
        let all = json!({ "expected_init_data_hash": "BAUG", "expected_mrtd": d48,
            "expected_rtmr0": d48, "expected_rtmr3": d48, "allow_debug": true });
        let tdx = policies(PlatformType::Tdx, params(all))
            .unwrap()
            .tdx
            .unwrap();
        assert_eq!(tdx.init_data.as_deref(), Some(&[4, 5, 6][..]));
        assert_eq!((&tdx.mrtd, &tdx.rtmr0, &tdx.rtmr3), (&pin, &pin, &pin));
        assert_eq!((tdx.rtmr1, tdx.rtmr2, tdx.allow_debug), (None, None, true));
        let defaults = TdxParams::default().accepted_tcb_statuses;
        assert_eq!(tdx.accepted_tcb_statuses, defaults);

        let all = json!({ "expected_init_data_hash": "BAUG", "expected_launch_digest": d48,
            "min_tcb": { "bootloader": 1, "tee": 2, "snp": 3, "microcode": 4, "fmc": 5 } });
        let snp = policies(PlatformType::AzSnp, params(all)).unwrap();
        let snp = snp.az_snp.unwrap().snp;
        assert_eq!(snp.host_data.as_deref(), Some(&[4, 5, 6][..]));
        assert_eq!(
            (snp.launch_digest, snp.max_vmpl, snp.allow_debug),
            (pin, 0, false)
        );
        let floor = snp.min_tcb.unwrap();
        let floor = (
            floor.bootloader,
            floor.tee,
            floor.snp,
            floor.microcode,
            floor.fmc,
        );
        assert_eq!(floor, (1, 2, 3, 4, Some(5)));

        let gpu = json!({ "nvidia_gpu_user_nonce": "AQID", "nvidia_gpu_required": true,
            "nvidia_gpu_expected_archs": ["HOPPER"] });
        let gpu = policies(PlatformType::Tdx, params(gpu))
            .unwrap()
            .gpu
            .unwrap();
        assert_eq!(gpu.user_nonce.as_deref(), Some(&[1, 2, 3][..]));
        assert_eq!(gpu.expected_archs, Some(vec![NvidiaGpuArch::Hopper]));
        let policy = gpu.device_policy;
        assert!(gpu.required && !policy.allow_debug && policy.require_secboot);
    }

    #[test]
    fn a_param_that_cannot_be_enforced_is_refused() {
        let d48 = BASE64.encode([0u8; 48]);
        let floor = json!({ "bootloader": 0, "tee": 0, "snp": 0, "microcode": 0 });
        let mut cases = Vec::new();
        for platform in TDX {
            cases.push((platform, "expected_launch_digest", json!(d48)));
            cases.push((platform, "min_tcb", floor.clone()));
        }
        for platform in SNP {
            for pin in [
                "expected_mrtd",
                "expected_rtmr0",
                "expected_rtmr1",
                "expected_rtmr2",
                "expected_rtmr3",
            ] {
                cases.push((platform, pin, json!(d48)));
            }
        }
        for (platform, name, value) in cases {
            match policies(platform, params(json!({ name: value }))) {
                Err(ApiError::Refused(m)) => assert!(m.contains(name), "{platform}: {m}"),
                other => panic!("{platform} {name}: {other:?}"),
            }
        }
        for (value, want) in [
            (
                json!({ "expected_mrtd": "AAAA" }),
                "must be 48 bytes, got 3",
            ),
            (json!({ "expected_report_data": "!!" }), "invalid base64"),
            (json!({ "nvidia_gpu_user_nonce": "!!" }), "invalid base64"),
        ] {
            match policies(PlatformType::Tdx, params(value)) {
                Err(ApiError::BadRequest(m)) => assert!(m.contains(want), "{m}"),
                other => panic!("{other:?}"),
            }
        }
        let mut odd = floor;
        odd["x"] = json!(1);
        for unknown in [
            json!({ "expected_pcr8": "AAAA" }),
            json!({ "min_tcb": odd }),
        ] {
            assert!(serde_json::from_value::<Params>(unknown).is_err());
        }
        let dstack = policies(PlatformType::Dstack, Params::default());
        assert!(matches!(dstack, Err(ApiError::BadRequest(_))));
    }

    /// A passing result for `platform`, as the library serializes it.
    fn verified(platform: &str, edit: impl FnOnce(&mut Value)) -> Verified {
        let mut result = json!({ "platform": platform, "debug": false, "allow_debug": false,
            "crl_ok": true, "report_data_match": true,
            "claims": { "launch_digest": "ab", "report_data": "01", "signed_data": "01",
                "init_data": "", "tcb": { "type": "Tdx", "tcb_svn": "" }, "platform_data": {} },
            "gpu": { "claims": { "overall_ok": true, "devices": [{ "kind": "gpu", "arch": "HOPPER", "hwmodel": "GH100 A01 GSP BROM" }] },
                "archs_allowed": null, "device_count_match": true, "device_policy_met": true },
            "collateral": [{ "name": "x", "from": "held", "version": 2, "next_update": 9,
                "current": true, "floor": 2 }] });
        let own = match platform {
            "tdx" => json!({ "init_data_match": null, "mrtd_match": null, "tcb_status": null,
                "migratable": false, "rtmr_match": [null, true, null, null],
                "tcb_status_accepted": true }),
            _ => json!({ "host_data_match": true, "launch_digest_match": true,
                "migrate_ma": false, "vmpl": 0, "max_vmpl": 0, "min_tcb_met": null,
                "reported_tcb": { "bootloader": 0, "tee": 0, "snp": 0, "microcode": 0 },
                "measurement_registers": null, "measurement_registers_match": null }),
        };
        let fields = result.as_object_mut().unwrap();
        fields.extend(own.as_object().unwrap().clone());
        edit(&mut result);
        serde_json::from_value(result).unwrap()
    }

    #[test]
    fn a_passing_result_is_written_in_the_v0_6_0_shape() {
        let tdx = serde_json::to_value(Response::of(verified("tdx", |_| {})).unwrap()).unwrap();
        assert_eq!(tdx.as_object().unwrap().len(), 1, "no passed, no token");
        let result = &tdx["result"];
        for held in [
            "signature_valid",
            "collateral_verified",
            "report_data_match",
            "rtmr1_match",
        ] {
            assert_eq!(result[held], true, "{held}");
        }
        assert_eq!(result["platform"], "tdx");
        assert!(result["init_data_match"].is_null() && result.get("init_data_match").is_some());
        let absent = "mrtd_match rtmr0_match rtmr2_match rtmr3_match launch_digest_match \
            tcb_status gpu collateral debug";
        for absent in absent.split(' ') {
            assert!(result.get(absent).is_none(), "{absent}");
        }
        assert_eq!(result["claims"]["launch_digest"], "ab");
        let gpu = &result["claims"]["nvidia_gpu"];
        assert_eq!(gpu["overall_ok"], true);
        assert_eq!(gpu["nonce_binding_ok"], true);
        assert_eq!(gpu["devices"][0]["arch"], "HOPPER");
        assert_eq!(gpu["devices"][0]["kind"], "gpu");
        assert_eq!(gpu["devices"][0]["hwmodel"], "GH100 A01 GSP BROM");

        let snp = Response::of(verified("snp", |v| v["gpu"] = Value::Null)).unwrap();
        let snp = serde_json::to_value(snp).unwrap();
        let result = &snp["result"];
        for held in [
            "collateral_verified",
            "init_data_match",
            "launch_digest_match",
        ] {
            assert_eq!(result[held], true, "{held}");
        }
        assert_eq!(result["platform"], "snp");
        assert!(result["claims"].get("nvidia_gpu").is_none());
    }

    #[test]
    fn a_result_that_did_not_pass_is_refused_whatever_rule_failed() {
        let failing = "tdx/report_data_match tdx/init_data_match tdx/mrtd_match tdx/rtmr_match/0 \
            tdx/rtmr_match/3 tdx/crl_ok tdx/tcb_status_accepted snp/report_data_match \
            snp/host_data_match snp/launch_digest_match snp/min_tcb_met snp/crl_ok \
            snp/measurement_registers_match tdx/gpu/claims/overall_ok snp/gpu/device_policy_met \
            tdx/gpu/device_count_match snp/gpu/archs_allowed tdx/collateral/0/current";
        let mut cases: Vec<_> = failing
            .split_whitespace()
            .map(|c| (c, json!(false)))
            .collect();
        cases.extend([("tdx/debug", json!(true)), ("snp/debug", json!(true))]);
        cases.extend([
            ("tdx/migratable", json!(true)),
            ("snp/migrate_ma", json!(true)),
            ("snp/vmpl", json!(1)),
        ]);
        cases.push(("snp/collateral/0/version", json!(1)));
        for (case, value) in cases {
            let (platform, pointer) = case.split_at(3);
            let failed = verified(platform, |v| *v.pointer_mut(pointer).unwrap() = value);
            match Response::of(failed) {
                // The rule is named: the fallback message would hide it.
                Err(ApiError::Refused(m)) => assert!(!m.contains("did not satisfy"), "{case}"),
                other => panic!("{case}: {other:?}"),
            }
        }
        // Collateral in its grace period passes the verifier; here it is to retry.
        let stale = verified("snp", |v| {
            v["collateral"][0]["current"] = json!(false);
            v["collateral"][0]["stale"] = json!(true);
        });
        assert!(stale.passed());
        match Response::of(stale) {
            Err(ApiError::Verification(e)) => assert!(e.is_retryable(), "{e}"),
            other => panic!("{other:?}"),
        }
        for (family, platform) in [("tdx", "gcp-tdx"), ("snp", "gcp-snp")] {
            let unendorsed = verified(family, |v| {
                v["platform"] = json!(platform);
                v["endorsement_match"] = json!(false);
            });
            match Response::of(unendorsed) {
                Err(ApiError::Refused(m)) => assert!(m.contains("endorsement"), "{m}"),
                other => panic!("{platform}: {other:?}"),
            }
        }
    }
}

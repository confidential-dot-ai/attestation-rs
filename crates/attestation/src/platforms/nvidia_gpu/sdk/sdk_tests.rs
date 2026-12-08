//! Local verification through NVIDIA's SDK, on a B200's evidence, RIMs and
//! certificate status saved on 1 December 2026.

use std::ops::RangeBounds;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "tdx")]
use base64::Engine;
use serde_json::Value;

use super::b200::{
    bundle, cert_ids, params_with, read, selection, status_url, CAPTURED, DAY,
    DEVICE_CHAIN_STATUS_TIME, RIMS,
};
use super::rim_url;
use crate::collateral::{CollateralUsed, Store, VersionFloors};
use crate::context::{Context, HeldResponse};
use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::GpuVerification;
use crate::types::NvidiaGpuResult;

/// 2027-03-18T23:59:59Z, when the first of NVIDIA's status signers expires.
const FIRST_STATUS_SIGNER_EXPIRY: i64 = 1_805_414_399;
const VBIOS_SIGNER_STATUS: &str =
    "3982c62202e0f6e330f4429ab4359137b3f2c6af94ac1617029b74b8b8b305d4";

/// The SDK checks NVIDIA's status signers by the system clock.
fn require_clock(within: impl RangeBounds<i64>, faketime: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        within.contains(&now),
        "run under a fixed clock: FAKETIME='{faketime}' \
         FAKETIME_DONT_FAKE_MONOTONIC=1 LD_PRELOAD=.../libfaketime.so.1"
    );
}

/// The saved status verifies only while NVIDIA's status signers are valid.
fn require_capture_clock() {
    require_clock(
        DEVICE_CHAIN_STATUS_TIME..=FIRST_STATUS_SIGNER_EXPIRY,
        "@2026-12-01 05:00:00",
    );
}

fn without(url: &str) -> Vec<HeldResponse> {
    selection().into_iter().filter(|(u, ..)| u != url).collect()
}

async fn verify(
    store: &Store,
    nonce_file: &str,
    now: i64,
) -> Result<(NvidiaGpuResult, Vec<CollateralUsed>)> {
    GpuVerification::Sdk
        .verify(&bundle(), &params_with(nonce_file), store, now)
        .await
}

fn refusal(result: Result<(NvidiaGpuResult, Vec<CollateralUsed>)>) -> AttestationError {
    let err = result.map(|_| ()).unwrap_err();
    assert!(!err.is_retryable());
    err
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_saved_b200_evidence_passes_from_held_rims_and_status() {
    require_capture_clock();
    let ctx = Context::held(selection());
    let recording = ctx
        .store()
        .recording_view_with_attached(&[], &VersionFloors::default())
        .unwrap();
    let (result, used) = verify(&recording, "user-nonce.b64", CAPTURED)
        .await
        .unwrap();

    assert!(result.passed(), "{result:?}");
    let ueid = result.claims.devices[0].ueid.as_deref();
    assert_eq!(
        ueid,
        Some("429642830443261298946467304028136857378647582545")
    );

    let mut recorded: Vec<String> = recording.used().into_iter().map(|(url, ..)| url).collect();
    let mut expected: Vec<String> = selection().into_iter().map(|(url, ..)| url).collect();
    recorded.sort();
    expected.sort();
    assert_eq!(recorded, expected);

    assert_eq!(used.len(), 9);
    assert!(used.iter().all(CollateralUsed::acceptable));
    let rim_ends: Vec<_> = used
        .iter()
        .filter(|u| u.name.starts_with("https://rim.attestation.nvidia.com/"))
        .map(|u| u.next_update)
        .collect();
    // The VBIOS RIM signer's chain ends first: 2028-03-03T19:58:37Z.
    assert_eq!(rim_ends, [Some(1_835_726_317); 2]);
    let device_chain_end = used
        .iter()
        .filter(|u| u.name.starts_with("https://ocsp.ndis.nvidia.com#"))
        .filter_map(|u| u.next_update)
        .min();
    assert_eq!(device_chain_end, Some(DEVICE_CHAIN_STATUS_TIME + DAY));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_under_another_challenge_is_refused() {
    require_capture_clock();
    let ctx = Context::held(selection());
    refusal(verify(ctx.store(), "other-user-nonce.b64", CAPTURED).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_or_rim_the_caller_did_not_hold_is_refused_with_its_reason() {
    require_capture_clock();
    let missing_status = &cert_ids()[0];
    let ctx = Context::held(without(&status_url(missing_status)));
    let err = refusal(verify(ctx.store(), "user-nonce.b64", CAPTURED).await);
    assert!(err.to_string().contains(missing_status.as_str()));

    let ctx = Context::held(without(&rim_url(RIMS[1])));
    let err = refusal(verify(ctx.store(), "user-nonce.b64", CAPTURED).await);
    assert!(err.to_string().contains(RIMS[1]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_past_its_next_update_at_the_verification_time_is_refused() {
    require_capture_clock();
    let ctx = Context::held(selection());
    let too_late = DEVICE_CHAIN_STATUS_TIME + DAY + 1;
    let err = refusal(verify(ctx.store(), "user-nonce.b64", too_late).await);
    assert!(err.to_string().contains("past its nextUpdate"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_status_altered_after_nvidia_signed_it_fails() {
    require_capture_clock();
    let url = status_url(VBIOS_SIGNER_STATUS);
    let mut body = read(&format!("ocsp-responses/{VBIOS_SIGNER_STATUS}.der"));
    let good_then_this_update = b"\x80\x00\x18\x0f20261201041825Z";
    let at = body
        .windows(good_then_this_update.len())
        .position(|w| w == good_then_this_update)
        .unwrap();
    let last_second_digit = at + good_then_this_update.len() - 2;
    body[last_second_digit] = b'6';
    let mut held = without(&url);
    held.push((url, body, None));
    let ctx = Context::held(held);
    let (result, _) = verify(ctx.store(), "user-nonce.b64", CAPTURED)
        .await
        .unwrap();
    assert!(!result.claims.overall_ok);
}

#[test]
fn a_served_rim_is_current_only_once_its_signer_chain_began() {
    let (url, body) = (rim_url(RIMS[0]), read(&format!("rims/{}.json", RIMS[0])));
    let rim = super::rim::NvidiaSignedRim::of(&body).unwrap();
    let findings: Vec<serde_json::Value> =
        serde_json::from_slice(&read("sdk-findings.json")).unwrap();
    let current_at = |now| {
        let served = super::listener::Served {
            url: url.clone(),
            body: body.clone().into(),
            claims: super::listener::Claims::Rim(rim),
        };
        let record = super::listener::Record {
            served: vec![served],
            first_refusal: None,
        };
        let used = super::local::collateral_used(Context::held([]).store(), record, &findings, now);
        used[0].current
    };
    assert!(current_at(rim.signer_chain_began()));
    assert!(!current_at(rim.signer_chain_began() - 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_verifications_at_once_each_answer_from_their_own_caller() {
    require_capture_clock();
    let complete = Context::held(selection());
    let missing = Context::held(without(&rim_url(RIMS[0])));
    let (passing, refused) = tokio::join!(
        verify(complete.store(), "user-nonce.b64", CAPTURED),
        verify(missing.store(), "user-nonce.b64", CAPTURED),
    );
    assert!(passing.unwrap().0.passed());
    let err = refusal(refused);
    assert!(err.to_string().contains(RIMS[0]));
}

/// The limit of a saved generation: whatever the verification time, the SDK
/// finds the device chain's status invalid once its signers expire by the
/// guest clock, and finds nothing else different.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs a clock past FIRST_STATUS_SIGNER_EXPIRY; CI runs it"]
async fn the_sdk_refuses_the_device_chains_status_once_its_signers_expire() {
    require_clock(FIRST_STATUS_SIGNER_EXPIRY + 1.., "@2027-03-20 00:00:00");
    let ctx = Context::held(selection());
    let (result, _) = verify(ctx.store(), "user-nonce.b64", CAPTURED)
        .await
        .unwrap();
    assert!(!result.passed());

    let mut expected: Vec<Value> = serde_json::from_slice(&read("sdk-findings.json")).unwrap();
    let device_chain = &mut expected[0]["x-nvidia-gpu-attestation-report-cert-chain"];
    device_chain["x-nvidia-cert-ocsp-response-valid"] = false.into();
    let found: Vec<&Value> = result.claims.devices.iter().map(|d| &d.raw).collect();
    assert_eq!(found, expected.iter().collect::<Vec<_>>());
}

#[test]
fn local_verification_is_chosen_only_on_a_context_that_fetches_nothing() {
    assert!(Context::held([]).with_local_gpu_verification().is_ok());
    assert!(Context::offline().with_local_gpu_verification().is_ok());
    assert!(matches!(
        Context::new().with_local_gpu_verification(),
        Err(AttestationError::InvalidParams(_))
    ));
}

/// 2026-12-01T10:00:00Z: after Intel issued the B200 host's collateral and
/// before every NVIDIA status's nextUpdate.
#[cfg(feature = "tdx")]
const PREPARED_AT: i64 = 1_796_119_200;

/// The B200 guest's TDX evidence with its GPU bundle, both under one nonce.
#[cfg(feature = "tdx")]
fn site_evidence() -> Vec<u8> {
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&read("tdx-evidence.json")).unwrap();
    envelope["nvidia_gpu"] = serde_json::from_slice(&read("bundle.json")).unwrap();
    serde_json::to_vec(&envelope).unwrap()
}

/// The four Intel objects for the B200 host, fetched on 1 December 2026, and
/// the NVIDIA objects: what a site's generation would hold for this worker.
#[cfg(feature = "tdx")]
fn site_generation() -> Vec<HeldResponse> {
    let intel: Vec<serde_json::Value> =
        serde_json::from_slice(&read("site-intel-collateral.json")).unwrap();
    let intel = intel.into_iter().map(|object| {
        let body = base64::engine::general_purpose::STANDARD
            .decode(object["body"].as_str().unwrap())
            .unwrap();
        let chain = object["issuer_chain"].as_str().map(String::from);
        (object["url"].as_str().unwrap().to_string(), body, chain)
    });
    intel.chain(selection()).collect()
}

#[cfg(feature = "tdx")]
fn site_policies() -> crate::Policies {
    let gpu = crate::NvidiaGpuParams {
        required: true,
        ..super::b200::params()
    };
    crate::Policies {
        tdx: Some(crate::TdxParams {
            report_data: gpu.user_nonce.clone(),
            ..Default::default()
        }),
        gpu: Some(gpu),
        ..Default::default()
    }
}

#[cfg(feature = "tdx")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tdx_worker_and_its_gpu_verify_from_the_generation_alone() {
    require_capture_clock();
    let selection = crate::SiteSelection::new(site_generation(), PREPARED_AT).unwrap();
    let verified =
        crate::verify_with_site_selection(&site_evidence(), &site_policies(), &selection)
            .await
            .unwrap();
    assert!(verified.passed(), "{verified:?}");
    assert!(verified.gpu.as_ref().is_some_and(NvidiaGpuResult::passed));
    assert_eq!(verified.collateral.len(), 4 + RIMS.len() + cert_ids().len());

    let missing_status = &cert_ids()[0];
    let without_status: Vec<_> = site_generation()
        .into_iter()
        .filter(|(url, ..)| *url != status_url(missing_status))
        .collect();
    let selection = crate::SiteSelection::new(without_status, PREPARED_AT).unwrap();
    let err = crate::verify_with_site_selection(&site_evidence(), &site_policies(), &selection)
        .await
        .unwrap_err();
    assert!(err.to_string().contains(missing_status.as_str()));

    let too_late = DEVICE_CHAIN_STATUS_TIME + DAY + 1;
    let selection = crate::SiteSelection::new(site_generation(), too_late).unwrap();
    let err = crate::verify_with_site_selection(&site_evidence(), &site_policies(), &selection)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("past its nextUpdate"));
}

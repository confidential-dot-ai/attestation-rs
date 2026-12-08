//! The verifier's unit tests, against a TDX quote with held collateral.

use crate::testing::selected;
use crate::*;
use base64::Engine;
use std::sync::Arc;

const V5_QUOTE: &[u8] = include_bytes!("../../test_data/tdx_quote_00a06d080000.dat");

fn tdx_envelope() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "platform": "tdx",
        "evidence": {
            "quote": base64::engine::general_purpose::STANDARD.encode(V5_QUOTE),
        },
    }))
    .unwrap()
}

// Which `Policies` fields exist depends on the platform features.
#[allow(clippy::needless_update)]
fn tdx_policies(params: TdxParams) -> Policies {
    Policies {
        tdx: Some(params),
        ..Default::default()
    }
}

fn verifier() -> Verifier {
    Verifier::new(crate::testing::context(crate::testing::intel()))
}

/// The verdict and failures of a [`AttestationError::PolicyRejected`].
fn rejected(result: Result<Verified>) -> (Verified, Vec<String>) {
    match result {
        Err(AttestationError::PolicyRejected { verified, failures }) => (*verified, failures),
        other => panic!("not a policy rejection: {other:?}"),
    }
}

async fn verify_at_site(
    proof: &[u8],
    policies: &Policies,
    objects: Vec<HeldResponse>,
    prepared_at: i64,
) -> Result<Verified> {
    let selection = SiteSelection::new(objects, prepared_at)?;
    evaluate_with_site_selection(proof, policies, &selection).await
}

#[tokio::test]
async fn site_mode_checks_the_signed_quote_and_the_four_intel_objects_at_the_preparation_time() {
    let now = crate::testing::NOW;
    let policy = tdx_policies(TdxParams::default());
    let proof = tdx_envelope();
    let result = verify_at_site(&proof, &policy, selected(), now)
        .await
        .unwrap();
    #[allow(irrefutable_let_patterns)] // This build can enable only TDX.
    let PlatformResult::Tdx(tdx) = &result.platform
    else {
        panic!("wrong platform")
    };
    let grade = tdx.tcb_status.as_ref().unwrap();
    assert_eq!(grade.module_tcb_status, Some(TdxTcbStatus::UpToDate));
    assert_eq!(grade.qe_tcb_status, Some(TdxTcbStatus::UpToDate));
    assert_eq!(grade.tcb_status, TdxTcbStatus::UpToDate);
    assert!(result.passed());
    assert_eq!(result.collateral.len(), 4);
    assert!(result
        .collateral
        .iter()
        .all(|c| c.from == collateral::Source::Held));
    let next = result
        .collateral
        .iter()
        .filter_map(|c| c.next_update)
        .min()
        .unwrap();
    assert!(verify_at_site(&proof, &policy, selected(), next)
        .await
        .unwrap()
        .passed());
    for time in [next + 1, 1_700_000_000] {
        assert!(verify_at_site(&proof, &policy, selected(), time)
            .await
            .is_err());
    }
    let mut changed = selected();
    let signature = br#""signature":""#;
    let tcb = &mut changed[0].1;
    let start = tcb
        .windows(signature.len())
        .position(|part| part == signature)
        .unwrap()
        + signature.len();
    tcb[start] = if tcb[start] == b'0' { b'1' } else { b'0' };
    assert!(verify_at_site(&proof, &policy, changed, now).await.is_err());
    let mut missing = selected();
    missing.pop();
    assert!(verify_at_site(&proof, &policy, missing, now).await.is_err());
    let mut wrong = selected();
    wrong[0].0 += "00";
    let err = verify_at_site(&proof, &policy, wrong, now)
        .await
        .unwrap_err();
    assert!(!err.is_retryable(), "{err}");
    let mismatched = policy.with_report_data(b"wrong nonce");
    assert!(!verify_at_site(&proof, &mismatched, selected(), now)
        .await
        .unwrap()
        .passed());
}

#[tokio::test]
async fn one_selection_serves_every_verification_alike() {
    let selection = SiteSelection::new(selected(), crate::testing::NOW).unwrap();
    let policy = tdx_policies(TdxParams::default());
    let mismatched = policy.clone().with_report_data(b"wrong nonce");
    let mut garbled = tdx_envelope();
    garbled.truncate(40);
    for _ in 0..2 {
        let good = verify_with_site_selection(&tdx_envelope(), &policy, &selection).await;
        assert!(good.unwrap().passed());
        let refused = evaluate_with_site_selection(&tdx_envelope(), &mismatched, &selection).await;
        assert!(!refused.unwrap().passed());
        let refused = verify_with_site_selection(&tdx_envelope(), &mismatched, &selection).await;
        assert_eq!(rejected(refused).1, ["report_data_match"]);
        assert!(verify_with_site_selection(&garbled, &policy, &selection)
            .await
            .is_err());
    }
}

#[tokio::test]
async fn site_mode_requires_both_the_request_and_the_site_to_accept_the_grade() {
    let proof = tdx_envelope();
    let only = |statuses| {
        tdx_policies(TdxParams {
            accepted_tcb_statuses: statuses,
            ..Default::default()
        })
    };
    let result = verify_at_site(
        &proof,
        &only(vec![TdxTcbStatus::OutOfDate]),
        selected(),
        crate::testing::NOW,
    )
    .await
    .unwrap();
    assert!(!result.passed());
    let empty = verify_at_site(&proof, &only(vec![]), selected(), crate::testing::NOW)
        .await
        .unwrap_err();
    assert!(matches!(empty, AttestationError::InvalidParams(_)));
}

#[tokio::test]
async fn site_mode_refuses_attached_collateral() {
    let policies = tdx_policies(TdxParams::default());
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["collateral"] = serde_json::json!([{"url":"https://example.test", "body":""}]);
    let proof = serde_json::to_vec(&envelope).unwrap();
    let err = verify_at_site(&proof, &policies, selected(), crate::testing::NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AttestationError::InvalidParams(_)), "{err}");
}

#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn site_mode_refuses_a_weakened_gpu_device_policy() {
    let proof = tdx_envelope();
    let weakenings: [fn(&mut NvidiaGpuDevicePolicy); 3] = [
        |device| device.allow_debug = true,
        |device| device.require_secboot = false,
        |device| device.require_measres_success = false,
    ];
    for weaken in weakenings {
        let mut gpu = NvidiaGpuParams::default();
        weaken(&mut gpu.device_policy);
        let policies = Policies {
            gpu: Some(gpu),
            ..tdx_policies(TdxParams::default())
        };
        let err = verify_at_site(&proof, &policies, selected(), crate::testing::NOW)
            .await
            .unwrap_err();
        assert!(matches!(err, AttestationError::InvalidParams(_)), "{err}");
    }
}

#[cfg(not(feature = "nvidia-gpu-attest"))]
#[tokio::test]
async fn site_mode_refuses_gpu_evidence_in_a_build_without_the_sdk() {
    let policies = tdx_policies(TdxParams::default());
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["nvidia_gpu"] =
        serde_json::json!({"devices": [], "binding": {"kind": "concat", "algo": "sha256"}});
    let proof = serde_json::to_vec(&envelope).unwrap();
    let err = verify_at_site(&proof, &policies, selected(), crate::testing::NOW)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::PlatformNotEnabled(_)),
        "{err}"
    );
}

/// Warm, 8 threads: a byte changed in the body, quote signature, key, QE report
/// or signature, or PCK leaf fails; so does the quote outside the leaf's dates.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn warm_a_changed_byte_or_another_time_still_fails() {
    let body_end = 54 + u32::from_le_bytes(V5_QUOTE[50..54].try_into().unwrap()) as usize;
    let find = |marker: &[u8]| V5_QUOTE.windows(marker.len()).position(|w| w == marker);
    let leaf = find(b"-----BEGIN CERTIFICATE-----").unwrap() + 28;
    let leaf_end = find(b"-----END CERTIFICATE-----").unwrap();
    let (qe, body) = (body_end + 138, 100);
    let changed = [
        body,
        body_end + 4,
        body_end + 70,
        qe + 10,
        qe + 390,
        leaf + 300,
        leaf_end - 8,
    ];
    let tampered = Arc::new(changed.map(|at| {
        let mut quote = V5_QUOTE.to_vec();
        quote[at] ^= if quote[at] == b'A' { 3 } else { 1 };
        let quote = base64::engine::general_purpose::STANDARD.encode(quote);
        let evidence = serde_json::json!({ "platform": "tdx", "evidence": { "quote": quote } });
        serde_json::to_vec(&evidence).unwrap()
    }));
    let now = crate::testing::NOW;
    let verifier = Arc::new(Verifier::new(crate::testing::warm_tdx(now)));
    let tasks = (0..8).map(|t| {
        let (verifier, tampered) = (verifier.clone(), tampered.clone());
        tokio::spawn(async move {
            let all = Policies::all();
            for round in 0..50 {
                let genuine = verifier.verify_offline(&tdx_envelope(), &all, false).await;
                assert!(genuine.unwrap().passed());
                let quote = &tampered[(t + round) % tampered.len()];
                assert!(verifier.verify_offline(quote, &all, false).await.is_err());
            }
        })
    });
    for task in futures_util::future::join_all(tasks).await {
        task.unwrap();
    }
    for at in [4_102_444_800, 1_000_000_000] {
        let other_time = Verifier::new(crate::testing::warm_tdx(at));
        let err = other_time
            .verify_offline(&tdx_envelope(), &Policies::all(), false)
            .await;
        assert!(matches!(err, Err(AttestationError::CertChainError(_))));
    }
}

#[tokio::test]
async fn invalid_params_are_refused_before_any_fetch() {
    let verifier = verifier();
    let refused = |params| async {
        verifier
            .verify(&tdx_envelope(), &tdx_policies(params))
            .await
            .expect_err("invalid params")
    };
    let err = refused(TdxParams {
        report_data: Some(vec![0; 65]),
        ..Default::default()
    })
    .await;
    assert!(matches!(err, AttestationError::ReportDataTooLarge { .. }));
    let err = refused(TdxParams {
        accepted_tcb_statuses: vec![],
        ..Default::default()
    })
    .await;
    assert!(matches!(err, AttestationError::InvalidParams(_)));
    assert!(verifier.context().store().missing().is_empty());
}

#[cfg(not(feature = "nvidia-gpu"))]
#[tokio::test]
async fn a_gpu_bundle_without_the_gpu_feature_is_refused() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["nvidia_gpu"] = serde_json::json!({ "devices": [] });
    let err = verifier()
        .verify(
            &serde_json::to_vec(&envelope).unwrap(),
            &tdx_policies(TdxParams::default()),
        )
        .await
        .expect_err("a bundle that cannot be verified");
    assert!(matches!(err, AttestationError::PlatformNotEnabled(_)));
    let err = verifier()
        .attach_collateral(&serde_json::to_vec(&envelope).unwrap(), &[0; 64])
        .await
        .expect_err("a bundle that cannot be gathered for");
    assert!(matches!(err, AttestationError::PlatformNotEnabled(_)));
}

#[tokio::test]
async fn evidence_that_is_not_genuine_is_refused_before_any_fetch() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["evidence"]["cc_eventlog"] = base64::engine::general_purpose::STANDARD
        .encode([0u8; 64])
        .into();
    let err = verifier()
        .verify(
            &serde_json::to_vec(&envelope).unwrap(),
            &tdx_policies(TdxParams::default()),
        )
        .await
        .expect_err("an event log that does not replay");
    assert!(matches!(err, AttestationError::EventlogIntegrityFailed(_)));
}

#[tokio::test]
async fn the_result_lists_its_collateral_and_expired_collateral_does_not_pass() {
    let verified = verifier()
        .verify(&tdx_envelope(), &Policies::all())
        .await
        .unwrap();
    assert_eq!(verified.collateral.len(), 4);
    assert!(verified
        .collateral
        .iter()
        .all(|c| c.current && c.from == collateral::Source::Held));
    assert!(verified.passed());

    // 2026-12-01: past the nextUpdate of all but the Root CA CRL.
    let late = Context::offline()
        .with_held(crate::testing::intel())
        .at(1_796_083_200)
        .unwrap();
    let late = Verifier::new(late);
    let verified = late
        .evaluate(&tdx_envelope(), &Policies::all())
        .await
        .expect("expired collateral is a value");
    assert!(verified.platform.passed());
    let expired = verified.collateral.iter().filter(|c| !c.current);
    assert_eq!(expired.count(), 3);
    assert!(!verified.passed());

    let (_, failures) = rejected(late.verify(&tdx_envelope(), &Policies::all()).await);
    assert_eq!(failures.len(), 3, "{failures:?}");
    assert!(failures.iter().all(|f| f.starts_with("collateral ")));
}

#[tokio::test]
async fn evaluate_offline_keep_failing_preserves_held_and_attached_failures() {
    let late_now = 1_796_083_200;
    let policies = Policies::all();

    let held_verifier = Verifier::new(
        Context::offline()
            .with_held(crate::testing::intel())
            .at(late_now)
            .unwrap(),
    );
    let err = held_verifier
        .evaluate_offline(&tdx_envelope(), &policies, false)
        .await
        .unwrap_err();
    assert!(err.is_retryable(), "{err}");
    let kept = held_verifier
        .evaluate_offline(&tdx_envelope(), &policies, true)
        .await
        .unwrap();
    assert!(!kept.passed());
    assert!(kept
        .collateral
        .iter()
        .all(|c| c.from == collateral::Source::Held));
    let (_, failures) = rejected(
        held_verifier
            .verify_offline(&tdx_envelope(), &policies, true)
            .await,
    );
    assert_eq!(failures.len(), 3, "{failures:?}");

    let mut envelope: crate::AttestationEvidence = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope.attach(crate::testing::intel());
    let attached_bytes = serde_json::to_vec(&envelope).unwrap();
    let attached_verifier = Verifier::new(Context::offline().at(late_now).unwrap());
    let err = attached_verifier
        .evaluate_offline(&attached_bytes, &policies, false)
        .await
        .unwrap_err();
    assert!(err.is_retryable(), "{err}");
    let kept = attached_verifier
        .evaluate_offline(&attached_bytes, &policies, true)
        .await
        .unwrap();
    assert!(!kept.passed());
    assert!(kept
        .collateral
        .iter()
        .all(|c| c.from == collateral::Source::Attached));
    let (_, failures) = rejected(
        attached_verifier
            .verify_offline(&attached_bytes, &policies, true)
            .await,
    );
    assert_eq!(failures.len(), 3, "{failures:?}");
}

#[tokio::test]
async fn pure_verify_gives_the_same_answer_every_time() {
    let evidence = platforms::tdx::evidence::TdxEvidence {
        quote: base64::engine::general_purpose::STANDARD.encode(V5_QUOTE),
        cc_eventlog: None,
    };
    let ctx = crate::testing::context(crate::testing::intel());
    let now = crate::testing::NOW;
    let (collateral, _) = Tdx::gather(&evidence, ctx.store(), now).await.unwrap();
    let answer = || {
        serde_json::to_value(
            Tdx::evaluate(&evidence, &TdxParams::default(), &collateral, now).unwrap(),
        )
        .unwrap()
    };
    let first = answer();
    assert!((0..10).all(|_| answer() == first));
}

#[tokio::test]
async fn evidence_for_a_platform_without_policy_is_refused() {
    let err = verifier()
        .verify(&tdx_envelope(), &Policies::default())
        .await
        .expect_err("no policy for tdx");
    assert!(matches!(err, AttestationError::PlatformNotAllowed(_)));
}

#[tokio::test]
async fn verify_rejects_a_broken_rule_that_evaluate_answers() {
    let verifier = verifier();
    let mrtd = platforms::tdx::verify::parse_tdx_quote(V5_QUOTE)
        .unwrap()
        .body
        .mr_td;

    let verified = verifier
        .verify(
            &tdx_envelope(),
            &tdx_policies(TdxParams {
                mrtd: Some(vec![mrtd]),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
    assert_eq!(verified.platform.platform(), PlatformType::Tdx);
    assert!(verified.passed());

    let wrong = tdx_policies(TdxParams {
        mrtd: Some(vec![[0; 48]]),
        ..Default::default()
    });
    let verified = verifier
        .evaluate(&tdx_envelope(), &wrong)
        .await
        .expect("a pin mismatch is a value to evaluate");
    assert!(!verified.passed());
    assert_eq!(verified.failures(), ["mrtd_match"]);

    let (rejected_online, failures) = rejected(verifier.verify(&tdx_envelope(), &wrong).await);
    assert_eq!(failures, ["mrtd_match"]);
    assert_eq!(
        serde_json::to_value(rejected_online).unwrap(),
        serde_json::to_value(&verified).unwrap()
    );

    let envelope = tdx_envelope();
    let offline = verifier.evaluate_offline(&envelope, &wrong, false);
    assert_eq!(offline.await.unwrap().failures(), ["mrtd_match"]);
    let offline = verifier.verify_offline(&envelope, &wrong, false);
    assert_eq!(rejected(offline.await).1, ["mrtd_match"]);
}

#[tokio::test]
async fn all_accepts_any_platform_and_with_report_data_pins_the_nonce() {
    let verifier = verifier();
    let nonce = platforms::tdx::verify::parse_tdx_quote(V5_QUOTE)
        .unwrap()
        .body
        .report_data;

    let verified = verifier
        .verify(&tdx_envelope(), &Policies::all())
        .await
        .unwrap();
    assert!(verified.passed());

    let verified = verifier
        .verify(&tdx_envelope(), &Policies::all().with_report_data(&nonce))
        .await
        .unwrap();
    assert!(verified.passed());

    let other = Policies::all().with_report_data(b"another nonce");
    let verified = verifier
        .evaluate(&tdx_envelope(), &other)
        .await
        .expect("a nonce mismatch is a value to evaluate");
    assert!(!verified.passed());
    let (_, failures) = rejected(verifier.verify(&tdx_envelope(), &other).await);
    assert_eq!(failures, ["report_data_match"]);
}

#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn a_gpu_nonce_must_be_the_cpu_report_data_before_any_fetch() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["nvidia_gpu"] = serde_json::json!({
        "devices": [{
            "arch": "HOPPER",
            "uuid": "GPU-0",
            "evidence_b64": "",
            "cert_chain_b64": "",
        }],
        "binding": NvidiaGpuBinding::default(),
    });
    let envelope = serde_json::to_vec(&envelope).unwrap();
    let gpu = |nonce: &[u8]| NvidiaGpuParams {
        user_nonce: Some(nonce.to_vec()),
        ..Default::default()
    };
    let with = |report_data: Option<&[u8]>, gpu: Option<NvidiaGpuParams>| Policies {
        tdx: Some(TdxParams {
            report_data: report_data.map(<[u8]>::to_vec),
            ..Default::default()
        }),
        gpu,
        ..Default::default()
    };
    let verifier = Verifier::new(Context::held([]));
    let refused = |policies: Policies| {
        let verifier = &verifier;
        let envelope = &envelope;
        async move { verifier.verify(envelope, &policies).await.err().unwrap() }
    };
    let (cpu, other) = ([1; 32], [2; 32]);

    let err = refused(with(Some(&cpu), Some(gpu(&other)))).await;
    assert!(matches!(err, AttestationError::InvalidParams(_)), "{err}");
    let err = refused(with(None, Some(gpu(&cpu)))).await;
    assert!(
        matches!(err, AttestationError::NvidiaGpuReportDataRequired),
        "{err}"
    );
    let err = refused(with(Some(&cpu), None)).await;
    assert!(
        matches!(err, AttestationError::PlatformNotAllowed(_)),
        "{err}"
    );
    assert!(verifier.context().store().missing().is_empty());

    let err = refused(with(Some(&cpu), Some(gpu(&cpu)))).await;
    assert!(!verifier.context().store().missing().is_empty(), "{err}");
}

#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn a_gpu_bundle_without_devices_is_refused_before_any_fetch() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["nvidia_gpu"] = serde_json::json!({
        "devices": [],
        "binding": NvidiaGpuBinding::default(),
    });
    let nonce = vec![1; 32];
    let policies = Policies {
        tdx: Some(TdxParams {
            report_data: Some(nonce.clone()),
            ..Default::default()
        }),
        gpu: Some(NvidiaGpuParams {
            user_nonce: Some(nonce),
            ..Default::default()
        }),
        ..Default::default()
    };
    let verifier = Verifier::new(Context::held([]));
    let err = verifier
        .verify(&serde_json::to_vec(&envelope).unwrap(), &policies)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::NvidiaGpuBundleEmpty),
        "{err}"
    );
    assert!(verifier.context().store().missing().is_empty());
}

/// Attaching takes the report data as the GPU nonce, checked before any fetch.
#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn attaching_refuses_a_short_gpu_nonce_before_any_fetch() {
    let mut envelope: serde_json::Value = serde_json::from_slice(&tdx_envelope()).unwrap();
    envelope["nvidia_gpu"] = serde_json::json!({
        "devices": [{
            "arch": NvidiaGpuArch::Blackwell,
            "uuid": "GPU-0",
            "evidence_b64": "",
            "cert_chain_b64": "",
        }],
        "binding": NvidiaGpuBinding::default(),
    });
    let too_short = vec![1; crate::platforms::nvidia_gpu::MIN_GPU_USER_NONCE_LEN - 1];
    let verifier = Verifier::new(Context::held([]));
    let err = verifier
        .attach_collateral(&serde_json::to_vec(&envelope).unwrap(), &too_short)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AttestationError::NvidiaGpuNonceTooShort(n) if n == too_short.len()),
        "{err}"
    );
    assert!(verifier.context().store().missing().is_empty());
}

#[cfg(feature = "az-tdx")]
#[test]
fn with_report_data_reaches_the_cloud_platforms() {
    let policies = Policies::all().with_report_data(b"nonce");
    assert_eq!(
        policies.az_tdx.unwrap().tdx.report_data.as_deref(),
        Some(&b"nonce"[..])
    );
}

#[tokio::test]
async fn each_broken_rule_is_named_by_its_result_field() {
    let evidence = platforms::tdx::evidence::TdxEvidence {
        quote: base64::engine::general_purpose::STANDARD.encode(V5_QUOTE),
        cc_eventlog: None,
    };
    let ctx = crate::testing::context(crate::testing::intel());
    let now = crate::testing::NOW;
    let (collateral, used) = Tdx::gather(&evidence, ctx.store(), now).await.unwrap();
    let good = Tdx::evaluate(&evidence, &TdxParams::default(), &collateral, now).unwrap();
    assert!(good.failures().is_empty());

    type BreakRule = fn(&mut TdxResult);
    let cases: [(&str, BreakRule); 11] = [
        ("report_data_match", |r| r.report_data_match = Some(false)),
        ("init_data_match", |r| r.init_data_match = Some(false)),
        ("mrtd_match", |r| r.mrtd_match = Some(false)),
        ("rtmr_match[0]", |r| r.rtmr_match[0] = Some(false)),
        ("rtmr_match[1]", |r| r.rtmr_match[1] = Some(false)),
        ("rtmr_match[2]", |r| r.rtmr_match[2] = Some(false)),
        ("rtmr_match[3]", |r| r.rtmr_match[3] = Some(false)),
        ("crl_ok", |r| r.crl_ok = Some(false)),
        ("tcb_status_accepted", |r| {
            r.tcb_status_accepted = Some(false)
        }),
        ("debug", |r| (r.debug, r.allow_debug) = (true, false)),
        ("migratable", |r| r.migratable = true),
    ];
    for (rule, break_rule) in cases {
        let mut broken = good.clone();
        break_rule(&mut broken);
        assert_eq!(broken.failures(), [rule]);
        assert!(!broken.passed(), "{rule}");
        let verified = Verified::new(broken.into(), used.clone());
        assert_eq!(verified.failures(), [rule]);
    }

    #[cfg(feature = "az-tdx")]
    {
        let az = AzTdxResult {
            tdx: good.clone(),
            pcrs_match: Some(false),
        };
        assert_eq!(az.failures(), ["pcrs_match"]);
    }
    #[cfg(feature = "gcp-tdx")]
    {
        let gcp = GcpTdxResult {
            tdx: good.clone(),
            endorsement_match: Some(false),
        };
        assert_eq!(gcp.failures(), ["endorsement_match"]);
    }
    #[cfg(feature = "nvidia-gpu")]
    {
        let gpu = NvidiaGpuResult {
            claims: NvidiaGpuClaims::default(),
            archs_allowed: Some(false),
            device_count_match: false,
            device_policy_met: false,
        };
        let all = [
            "claims.overall_ok",
            "archs_allowed",
            "device_count_match",
            "device_policy_met",
        ];
        assert_eq!(gpu.failures(), all);
        let mut verified = Verified::new(good.clone().into(), used.clone());
        verified.gpu = Some(gpu);
        let prefixed: Vec<_> = all.iter().map(|f| format!("gpu.{f}")).collect();
        assert_eq!(verified.failures(), prefixed);
    }
    let mut stale = used.clone();
    stale[0].current = false;
    let verified = Verified::new(good.into(), stale);
    assert_eq!(
        verified.failures(),
        [format!("collateral {}", used[0].name)]
    );
}

#[tokio::test]
async fn a_platforms_gather_and_verify_rejects_what_it_evaluates() {
    let evidence = platforms::tdx::evidence::TdxEvidence {
        quote: base64::engine::general_purpose::STANDARD.encode(V5_QUOTE),
        cc_eventlog: None,
    };
    let ctx = crate::testing::context(crate::testing::intel());
    let (store, now) = (ctx.store(), crate::testing::NOW);
    let wrong = TdxParams {
        mrtd: Some(vec![[0; 48]]),
        ..Default::default()
    };
    let (evaluated, _) = Tdx::gather_and_evaluate(&evidence, &wrong, store, now)
        .await
        .unwrap();
    assert_eq!(evaluated.mrtd_match, Some(false));
    let verified = Tdx::gather_and_verify(&evidence, &wrong, store, now).await;
    let (_, failures) = rejected(verified.map(|(r, used)| Verified::new(r.into(), used)));
    assert_eq!(failures, ["mrtd_match"]);
    let good = TdxParams::default();
    assert!(Tdx::gather_and_verify(&evidence, &good, store, now)
        .await
        .is_ok());

    // 2026-12-01: past the nextUpdate of all but the Root CA CRL.
    let late = Context::offline()
        .with_held(crate::testing::intel())
        .at(1_796_083_200)
        .unwrap();
    let (store, at) = (late.store(), late.now());
    let (evaluated, used) = Tdx::gather_and_evaluate(&evidence, &good, store, at)
        .await
        .unwrap();
    assert!(evaluated.passed());
    assert_eq!(used.iter().filter(|c| !c.current).count(), 3);
    let verified = Tdx::gather_and_verify(&evidence, &good, store, at).await;
    let (_, failures) = rejected(verified.map(|(r, used)| Verified::new(r.into(), used)));
    assert_eq!(failures.len(), 3, "{failures:?}");
}

//! The SEV-SNP site profile against two genuine Genoa reports of one chip,
//! at TCB 10.0.27.28 (covered) and 10.0.27.27, and AMD's Genoa CRL.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use serde_json::{json, Value};

use super::stricter;
use crate::collateral::{Collateral, Source, Vcek, VersionFloors};
use crate::platforms::snp::verify::{parse_report, snp_tcb};
use crate::testing::{self, NOW};
use crate::types::{ProcessorGeneration, SnpTcb};
use crate::{
    evaluate_with_site_selection, verify_with_site_selection, AttestationError, HeldResponse,
    PlatformResult, Policies, Result, SiteSelection, SnpParams, SnpResult, SnpSiteFloors, Verified,
};

const COVERED: &[u8] = include_bytes!("../../../../test_data/snp/kmr-full-report.bin");
const COVERED_AT_VMPL1: &[u8] =
    include_bytes!("../../../../test_data/snp/kmr-vmpl/vmpl1.report.bin");
const OTHER_TCB: &[u8] = include_bytes!("../../../../test_data/snp/live-report-v5-genoa.bin");
const OTHER_TCB_VCEK: &[u8] = include_bytes!("../../../../test_data/snp/live-vcek-genoa.der");
const VLEK_SIGNED: &[u8] = include_bytes!("../../../../test_data/snp/test-vlek-report.bin");
const VERSION_2: &[u8] = include_bytes!("../../../../test_data/snp/test-report.bin");

/// 2026-11-09T01:00:00Z, the Genoa CRL's nextUpdate.
const CRL_NEXT_UPDATE: i64 = 1_794_186_000;
/// 2026-10-13T23:11:15Z, the covered VCEK's notBefore.
const VCEK_NOT_BEFORE: i64 = 1_791_933_075;

const COVERED_TCB: SnpTcb = SnpTcb {
    bootloader: 10,
    tee: 0,
    snp: 27,
    microcode: 28,
    fmc: None,
};

fn covered_vcek() -> Vec<u8> {
    testing::raw("2026-10-14/amd_vcek_genoa.der", None).0
}

fn held_vcek(report: &[u8], der: Vec<u8>) -> HeldResponse {
    let report = parse_report(report).unwrap();
    let id = (
        ProcessorGeneration::Genoa,
        report.chip_id,
        snp_tcb(&report.reported_tcb),
    );
    (Vcek::url(&id), der, None)
}

/// The covered report's VCEK and the Genoa CRL.
fn generation() -> Vec<HeldResponse> {
    vec![
        held_vcek(COVERED, covered_vcek()),
        testing::amd_crl(ProcessorGeneration::Genoa),
    ]
}

fn floors(family: &str, tcb: SnpTcb) -> SnpSiteFloors {
    let SnpTcb {
        bootloader,
        tee,
        snp,
        microcode,
        ..
    } = tcb;
    let floor = json!({ "bootloader": bootloader, "tee": tee, "snp": snp, "microcode": microcode });
    serde_json::from_value(json!({ family: floor })).unwrap()
}

fn envelope(report: &[u8], inline_vcek: Option<&[u8]>) -> Value {
    let mut evidence = json!({ "attestation_report": BASE64.encode(report) });
    if let Some(vcek) = inline_vcek {
        evidence["cert_chain"] = json!({ "vcek": BASE64.encode(vcek) });
    }
    json!({ "platform": "snp", "evidence": evidence })
}

// Which `Policies` fields exist depends on the platform features.
#[allow(clippy::needless_update)]
fn policies(params: SnpParams) -> Policies {
    Policies {
        snp: Some(params),
        ..Default::default()
    }
}

/// The challenge and launch digest the covered report carries.
fn bound_to(report: &[u8]) -> SnpParams {
    let report = parse_report(report).unwrap();
    SnpParams {
        report_data: Some(report.report_data.to_vec()),
        launch_digest: Some(vec![report.measurement]),
        ..Default::default()
    }
}

async fn evaluate_at(
    envelope: &Value,
    policies: &Policies,
    objects: Vec<HeldResponse>,
    site_floors: SnpSiteFloors,
    prepared_at: i64,
) -> Result<Verified> {
    let selection = SiteSelection::snp(objects, prepared_at, site_floors)?;
    evaluate_with_site_selection(envelope.to_string().as_bytes(), policies, &selection).await
}

async fn evaluate(envelope: &Value, policies: &Policies) -> Result<Verified> {
    let site_floors = floors("Genoa", COVERED_TCB);
    evaluate_at(envelope, policies, generation(), site_floors, NOW).await
}

fn snp(verified: &Verified) -> &SnpResult {
    #[allow(irrefutable_let_patterns)] // A build can enable only SNP.
    let PlatformResult::Snp(result) = &verified.platform
    else {
        panic!("not an SNP verdict");
    };
    result
}

fn is_final(error: &AttestationError) -> bool {
    !error.is_retryable() && matches!(error, AttestationError::CertChainError(_))
}

#[tokio::test]
async fn a_covered_report_passes_on_the_held_vcek_with_or_without_a_certificate_of_its_own() {
    let policies = policies(bound_to(COVERED));
    for inline in [None, Some(&covered_vcek()[..]), Some(OTHER_TCB_VCEK)] {
        let verified = evaluate(&envelope(COVERED, inline), &policies)
            .await
            .unwrap();
        assert!(
            verified.passed(),
            "inline certificate {:?}",
            inline.map(<[u8]>::len)
        );
        assert_eq!(snp(&verified).min_tcb_met, Some(true));
        let names: Vec<&str> = verified
            .collateral
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "vcek genoa b5f9a4c8280e63c9 tcb 10.0.27.28",
                "amd-crl genoa"
            ]
        );
        assert!(verified.collateral.iter().all(|c| c.from == Source::Held));
    }
}

#[tokio::test]
async fn a_covered_report_must_still_match_the_challenge_and_launch_digest() {
    let mut wrong_challenge = bound_to(COVERED);
    wrong_challenge.report_data = Some(vec![0xaa; 64]);
    let mut wrong_launch = bound_to(COVERED);
    wrong_launch.launch_digest = Some(vec![[0xbb; 48]]);
    let selection = SiteSelection::snp(generation(), NOW, floors("Genoa", COVERED_TCB)).unwrap();
    let evidence = envelope(COVERED, None).to_string();
    for (params, rule) in [
        (wrong_challenge, "report_data_match"),
        (wrong_launch, "launch_digest_match"),
    ] {
        let verified = evaluate(&envelope(COVERED, None), &policies(params.clone()))
            .await
            .unwrap();
        assert!(!verified.passed());
        let policies = policies(params);
        let error = verify_with_site_selection(evidence.as_bytes(), &policies, &selection).await;
        match error.unwrap_err() {
            AttestationError::PolicyRejected { failures, .. } => assert_eq!(failures, [rule]),
            other => panic!("not a policy rejection: {other}"),
        }
    }
    let mut tampered = COVERED.to_vec();
    tampered[0x50] ^= 1;
    let error = evaluate(&envelope(&tampered, None), &policies(SnpParams::default()))
        .await
        .unwrap_err();
    assert!(!error.is_retryable(), "{error}");
}

#[tokio::test]
async fn a_report_at_a_tcb_the_generation_does_not_hold_fails_even_with_its_own_vcek() {
    let policies = policies(SnpParams::default());
    let site_floors = || {
        floors(
            "Genoa",
            SnpTcb {
                microcode: 27,
                ..COVERED_TCB
            },
        )
    };
    for inline in [None, Some(OTHER_TCB_VCEK)] {
        let error = evaluate(&envelope(OTHER_TCB, inline), &policies)
            .await
            .unwrap_err();
        assert!(is_final(&error), "{error}");
    }
    let mut both = generation();
    both.push(held_vcek(OTHER_TCB, OTHER_TCB_VCEK.to_vec()));
    let verified = evaluate_at(
        &envelope(OTHER_TCB, None),
        &policies,
        both,
        site_floors(),
        NOW,
    )
    .await
    .unwrap();
    assert!(verified.passed());
}

#[tokio::test]
async fn a_report_from_a_chip_the_generation_does_not_hold_fails_even_with_its_own_vcek() {
    let policies = policies(SnpParams::default());
    let site_floors = || {
        floors(
            "Genoa",
            SnpTcb {
                microcode: 27,
                ..COVERED_TCB
            },
        )
    };
    let other_only = vec![
        held_vcek(OTHER_TCB, OTHER_TCB_VCEK.to_vec()),
        testing::amd_crl(ProcessorGeneration::Genoa),
    ];
    for inline in [None, Some(&covered_vcek()[..])] {
        let error = evaluate_at(
            &envelope(COVERED, inline),
            &policies,
            other_only.clone(),
            site_floors(),
            NOW,
        )
        .await
        .unwrap_err();
        assert!(is_final(&error), "{error}");
    }
}

#[tokio::test]
async fn every_tcb_component_must_reach_the_site_floor_and_the_request_cannot_lower_it() {
    let envelope = envelope(COVERED, None);
    let verdict = |site: SnpTcb, request: Option<SnpTcb>| {
        let policies = policies(SnpParams {
            min_tcb: request,
            ..Default::default()
        });
        let envelope = envelope.clone();
        async move {
            let verified = evaluate_at(
                &envelope,
                &policies,
                generation(),
                floors("Genoa", site),
                NOW,
            )
            .await
            .unwrap();
            assert_eq!(snp(&verified).min_tcb_met, Some(verified.passed()));
            verified.passed()
        }
    };
    assert!(verdict(COVERED_TCB, None).await);
    let one_above: [fn(&mut SnpTcb); 4] = [
        |t| t.bootloader += 1,
        |t| t.tee += 1,
        |t| t.snp += 1,
        |t| t.microcode += 1,
    ];
    let zero = SnpTcb {
        bootloader: 0,
        tee: 0,
        snp: 0,
        microcode: 0,
        fmc: None,
    };
    for (component, raise) in one_above.iter().enumerate() {
        let mut above = COVERED_TCB;
        raise(&mut above);
        assert!(
            !verdict(above, None).await,
            "site floor, component {component}"
        );
        assert!(
            !verdict(above, Some(zero)).await,
            "weaker request, component {component}"
        );
        assert!(
            !verdict(above, Some(COVERED_TCB)).await,
            "equal request, component {component}"
        );
        assert!(
            !verdict(COVERED_TCB, Some(above)).await,
            "stronger request, component {component}"
        );
    }
    assert!(verdict(COVERED_TCB, Some(COVERED_TCB)).await);
}

#[test]
fn the_fmc_floor_is_the_higher_of_the_site_and_the_request() {
    let floor = |fmc| SnpTcb { fmc, ..COVERED_TCB };
    let fmc = |site, request: Option<SnpTcb>| stricter(floor(site), request).fmc;
    assert_eq!(fmc(Some(3), None), Some(3));
    assert_eq!(fmc(Some(3), Some(floor(None))), Some(3));
    assert_eq!(fmc(Some(3), Some(floor(Some(2)))), Some(3));
    assert_eq!(fmc(Some(3), Some(floor(Some(4)))), Some(4));
    assert_eq!(fmc(None, Some(floor(Some(2)))), Some(2));
    assert_eq!(fmc(None, None), None);
}

#[tokio::test]
async fn a_request_fmc_floor_fails_a_genoa_report_which_has_no_fmc() {
    let policies = policies(SnpParams {
        min_tcb: Some(SnpTcb {
            fmc: Some(0),
            ..COVERED_TCB
        }),
        ..Default::default()
    });
    let verified = evaluate(&envelope(COVERED, None), &policies).await.unwrap();
    assert_eq!(snp(&verified).min_tcb_met, Some(false));
    assert!(!verified.passed());
}

#[tokio::test]
async fn site_mode_takes_production_guests_at_vmpl_0() {
    let refused = [
        SnpParams {
            allow_debug: true,
            ..Default::default()
        },
        SnpParams {
            max_vmpl: 1,
            ..Default::default()
        },
    ];
    for params in refused {
        let error = evaluate(&envelope(COVERED, None), &policies(params))
            .await
            .unwrap_err();
        assert!(
            matches!(error, AttestationError::InvalidParams(_)),
            "{error}"
        );
    }
    let verified = evaluate(
        &envelope(COVERED_AT_VMPL1, None),
        &policies(SnpParams::default()),
    )
    .await
    .unwrap();
    assert!(!verified.passed());
}

#[tokio::test]
async fn site_mode_takes_only_supported_reports_that_a_vcek_signed_for_a_named_chip() {
    let policies = policies(SnpParams::default());
    let mut masked = COVERED.to_vec();
    masked[0x1a0..0x1e0].fill(0);
    let mut vlek_selected = COVERED.to_vec();
    vlek_selected[0x48] |= 1 << 2;
    for (report, why) in [
        (VLEK_SIGNED, "signed by a VCEK"),
        (&vlek_selected[..], "signed by a VCEK"),
        (&masked[..], "name their chip"),
    ] {
        let error = evaluate(&envelope(report, None), &policies)
            .await
            .unwrap_err();
        assert!(
            is_final(&error) && error.to_string().contains(why),
            "{error}"
        );
    }
    let error = evaluate(&envelope(VERSION_2, None), &policies)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AttestationError::UnsupportedReportVersion { .. }),
        "{error}"
    );
}

#[tokio::test]
async fn a_report_from_a_family_without_a_site_floor_fails() {
    let policies = policies(SnpParams::default());
    let milan_only = floors("Milan", COVERED_TCB);
    let mut turin = COVERED.to_vec();
    (turin[0x188], turin[0x189]) = (0x1a, 0x00);
    let error = evaluate(&envelope(&turin, None), &policies)
        .await
        .unwrap_err();
    assert!(
        is_final(&error) && error.to_string().contains("Turin"),
        "{error}"
    );
    let error = evaluate_at(
        &envelope(COVERED, None),
        &policies,
        generation(),
        milan_only,
        NOW,
    )
    .await
    .unwrap_err();
    assert!(
        is_final(&error) && error.to_string().contains("Genoa"),
        "{error}"
    );
}

#[tokio::test]
async fn the_generation_is_judged_at_its_preparation_time_without_grace() {
    let envelope = envelope(COVERED, None);
    let policies = policies(SnpParams::default());
    let at = |prepared_at| {
        let site_floors = floors("Genoa", COVERED_TCB);
        evaluate_at(&envelope, &policies, generation(), site_floors, prepared_at)
    };
    assert!(at(VCEK_NOT_BEFORE).await.unwrap().passed());
    assert!(at(CRL_NEXT_UPDATE).await.unwrap().passed());
    for outside in [VCEK_NOT_BEFORE - 1, CRL_NEXT_UPDATE + 1] {
        assert!(at(outside).await.is_err(), "prepared at {outside}");
    }
}

#[tokio::test]
async fn the_crl_must_meet_its_version_floor_which_a_request_cannot_lower() {
    let envelope = envelope(COVERED, None);
    let mut raised = policies(SnpParams::default());
    raised.floors.amd_crl_genoa = VersionFloors::default().amd_crl_genoa + 1;
    assert!(evaluate(&envelope, &raised).await.is_err());
    let mut lowered = policies(SnpParams::default());
    lowered.floors.amd_crl_genoa -= 1;
    let error = evaluate(&envelope, &lowered).await.unwrap_err();
    assert!(
        matches!(error, AttestationError::InvalidParams(_)),
        "{error}"
    );
}

#[tokio::test]
async fn site_mode_refuses_attached_collateral_and_other_platforms() {
    let policies = policies(SnpParams::default());
    let mut attached = envelope(COVERED, None);
    let (url, body, _) = &generation()[0];
    attached["collateral"] = json!([{ "url": url, "body": BASE64.encode(body) }]);
    let error = evaluate(&attached, &policies).await.unwrap_err();
    assert!(
        matches!(error, AttestationError::InvalidParams(_)),
        "{error}"
    );
    let mut azure = envelope(COVERED, None);
    azure["platform"] = "az-snp".into();
    let error = evaluate(&azure, &policies).await.unwrap_err();
    assert!(
        matches!(error, AttestationError::PlatformNotAllowed(_)),
        "{error}"
    );
    let error = evaluate(&envelope(COVERED, None), &Policies::default())
        .await
        .unwrap_err();
    assert!(
        matches!(error, AttestationError::PlatformNotAllowed(_)),
        "{error}"
    );
}

#[cfg(feature = "tdx")]
#[tokio::test]
async fn a_tdx_generation_refuses_snp_evidence() {
    let selection = SiteSelection::new(testing::selected(), NOW).unwrap();
    let evidence = envelope(COVERED, None).to_string();
    let policies = policies(SnpParams::default());
    let error = verify_with_site_selection(evidence.as_bytes(), &policies, &selection)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AttestationError::PlatformNotAllowed(_)),
        "{error}"
    );
}

#[cfg(feature = "nvidia-gpu")]
#[tokio::test]
async fn a_required_gpu_does_not_pass_on_cpu_evidence_alone() {
    let mut policies = policies(bound_to(COVERED));
    policies.gpu = Some(crate::NvidiaGpuParams {
        required: true,
        ..Default::default()
    });
    let error = evaluate(&envelope(COVERED, None), &policies)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AttestationError::NvidiaGpuRequired),
        "{error}"
    );
}

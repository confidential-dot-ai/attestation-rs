//! Register freshness mode on genuine Genoa kernel fixtures, and on
//! constructed claims where no genuine report passes or breaks a rule.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

use super::*;
use crate::platforms::snp::measurement_registers::{replay, report_data as commitment, ENTRY_LEN};
use crate::platforms::snp::verify::{evaluate_report, parse_report};
use crate::testing;
use crate::types::ProcessorGeneration;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/");

/// 2026-10-20T00:00:00Z: the kernel fixtures' VCEK and the Genoa CRL are current.
const AT: i64 = 1_792_454_400;

/// A floor every fixture meets.
const ZERO_FLOOR: SnpTcb = SnpTcb {
    bootloader: 0,
    tee: 0,
    snp: 0,
    microcode: 0,
    fmc: None,
};

/// A Turin floor every fixture meets.
const TURIN_FLOOR: SnpTcb = SnpTcb {
    fmc: Some(0),
    ..ZERO_FLOOR
};

/// A floor no fixture meets, in every component.
const HIGH_FLOOR: SnpTcb = SnpTcb {
    bootloader: u8::MAX,
    tee: u8::MAX,
    snp: u8::MAX,
    microcode: u8::MAX,
    fmc: None,
};

fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{DATA}{file}")).unwrap()
}

/// A Genoa guest kernel's report, its event log and the caller data it answered.
struct Kernel {
    report: Vec<u8>,
    log: Vec<u8>,
    caller_data: [u8; 64],
}

/// The kernel fixture whose file names start with `prefix`.
fn kernel(prefix: &str, report: &str) -> Kernel {
    Kernel {
        report: read(&format!("snp/{prefix}{report}")),
        log: read(&format!("snp/{prefix}event-log.bin")),
        caller_data: read(&format!("snp/{prefix}caller-data.bin"))
            .try_into()
            .unwrap(),
    }
}

/// 4096 events across all 16 registers.
fn full_log_kernel() -> Kernel {
    kernel("kmr-full-", "report.bin")
}

/// `report` with its VCEK inline and `log` as its event log, and the Genoa
/// CRL attached.
fn envelope(report: &[u8], log: Option<&[u8]>) -> Vec<u8> {
    let mut evidence = serde_json::json!({
        "attestation_report": BASE64.encode(report),
        "cert_chain": { "vcek": BASE64.encode(read("snp/kmr-vcek.der")) },
    });
    if let Some(log) = log {
        evidence["event_log"] = BASE64.encode(log).into();
    }
    let json = serde_json::json!({ "platform": "snp", "evidence": evidence });
    let mut envelope: AttestationEvidence = serde_json::from_value(json).unwrap();
    envelope.attach(vec![testing::amd_crl(ProcessorGeneration::Genoa)]);
    serde_json::to_vec(&envelope).unwrap()
}

fn snp_only() -> Policies {
    Policies {
        snp: Some(SnpParams::default()),
        ..Policies::default()
    }
}

fn genoa_floor(min_tcb: SnpTcb) -> SnpFamilyFloors {
    SnpFamilyFloors {
        genoa: Some(min_tcb),
        ..Default::default()
    }
}

type Answer = Result<(Verified, UngroundedRegisters)>;

async fn verify_with(
    kernel: &Kernel,
    log: Option<&[u8]>,
    policies: &Policies,
    floors: &SnpFamilyFloors,
    at: i64,
) -> Answer {
    let evidence = envelope(&kernel.report, log);
    verify_attached_current_snp_registers(&evidence, policies, floors, &kernel.caller_data, at)
        .await
}

async fn verify_kernel(kernel: &Kernel, log: Option<&[u8]>) -> Answer {
    verify_with(kernel, log, &snp_only(), &genoa_floor(ZERO_FLOOR), AT).await
}

/// The rules a refused verdict broke.
fn failures(answer: Answer) -> Vec<String> {
    let Err(AttestationError::PolicyRejected { failures, .. }) = answer else {
        panic!("not a policy rejection");
    };
    failures
}

// attestation-spec@1d476b6e test-vectors/snp-reports.json case genoa_kmr_full:
// the commitment matches, registers 1 to 15 are nonzero.
#[tokio::test]
async fn a_genuine_commitment_extending_registers_1_to_15_is_refused() {
    let kernel = full_log_kernel();
    let report_data = parse_report(&kernel.report).unwrap().report_data;
    let committed = measurement_registers::verify(&report_data, &kernel.log, &kernel.caller_data);
    assert!(committed.unwrap().is_some());
    let answer = verify_kernel(&kernel, Some(&kernel.log)).await;
    assert_eq!(failures(answer), ["report_data_match"]);
}

// attestation-spec@1d476b6e test-vectors/snp-reports.json case genoa_kmr_vmpl1.
#[tokio::test]
async fn a_genuine_report_from_vmpl_1_is_refused() {
    let kernel = kernel("kmr-vmpl/", "vmpl1.report.bin");
    let answer = verify_kernel(&kernel, Some(&kernel.log)).await;
    assert!(failures(answer).contains(&"vmpl".to_string()));
}

// attestation-spec@1d476b6e test-vectors/snp-reports.json case genoa_kmr_forge.
#[tokio::test]
async fn a_forged_commitment_over_auxiliary_registers_is_refused() {
    let kernel = kernel("kmr-forge/", "report.bin");
    let answer = verify_kernel(&kernel, Some(&kernel.log)).await;
    assert_eq!(failures(answer), ["report_data_match"]);
}

#[tokio::test]
async fn a_missing_or_malformed_log_is_malformed_evidence() {
    let kernel = full_log_kernel();
    let ragged = [&kernel.log[..], &[0]].concat();
    for log in [None, Some(&ragged[..])] {
        let answer = verify_kernel(&kernel, log).await;
        assert!(matches!(
            answer,
            Err(AttestationError::EvidenceDeserialize(_))
        ));
    }
}

#[tokio::test]
async fn a_floor_above_the_report_or_an_expired_crl_is_refused() {
    let kernel = full_log_kernel();
    let log = Some(&kernel.log[..]);
    let mut high = ZERO_FLOOR;
    high.bootloader = u8::MAX;
    let answer = verify_with(&kernel, log, &snp_only(), &genoa_floor(high), AT).await;
    assert!(failures(answer).contains(&"min_tcb_met".to_string()));
    let after_the_crl_next_update = AT + 60 * 86_400;
    let answer = verify_with(
        &kernel,
        log,
        &snp_only(),
        &genoa_floor(ZERO_FLOOR),
        after_the_crl_next_update,
    )
    .await;
    assert!(matches!(
        answer,
        Err(AttestationError::CollateralOutsideValidity { ref collateral }) if collateral == "amd-crl"
    ));
}

#[tokio::test]
async fn a_genoa_report_is_judged_by_the_genoa_floor_alone() {
    let kernel = full_log_kernel();
    let log = Some(&kernel.log[..]);
    let others_high = SnpFamilyFloors {
        milan: Some(HIGH_FLOOR),
        genoa: Some(ZERO_FLOOR),
        turin: Some(SnpTcb {
            fmc: Some(u8::MAX),
            ..HIGH_FLOOR
        }),
    };
    let answer = verify_with(&kernel, log, &snp_only(), &others_high, AT).await;
    assert_eq!(failures(answer), ["report_data_match"]);
    let raised: [fn(&mut SnpTcb); 4] = [
        |t| t.bootloader = u8::MAX,
        |t| t.tee = u8::MAX,
        |t| t.snp = u8::MAX,
        |t| t.microcode = u8::MAX,
    ];
    for (case, raise) in raised.iter().enumerate() {
        let mut floors = others_high.clone();
        raise(floors.genoa.as_mut().unwrap());
        let answer = verify_with(&kernel, log, &snp_only(), &floors, AT).await;
        let broken = ["report_data_match", "min_tcb_met"];
        assert_eq!(failures(answer), broken, "case {case}");
    }
}

#[tokio::test]
async fn floors_the_mode_cannot_apply_are_invalid_params_before_collateral_is_judged() {
    let kernel = full_log_kernel();
    let log = Some(&kernel.log[..]);
    let milan_and_turin = SnpFamilyFloors {
        milan: Some(ZERO_FLOOR),
        genoa: None,
        turin: Some(TURIN_FLOOR),
    };
    let turin_without_fmc = SnpFamilyFloors {
        turin: Some(ZERO_FLOOR),
        ..genoa_floor(ZERO_FLOOR)
    };
    let refused = [
        (milan_and_turin, "the floors name no Genoa floor"),
        (SnpFamilyFloors::default(), "no family has a floor"),
        (turin_without_fmc, "the Turin floor names no FMC"),
        (genoa_floor(TURIN_FLOOR), "a Milan or Genoa floor names FMC"),
    ];
    let crl_expired = AT + 60 * 86_400;
    for (floors, why) in refused {
        let answer = verify_with(&kernel, log, &snp_only(), &floors, crl_expired).await;
        let Err(AttestationError::InvalidParams(text)) = answer else {
            panic!("not invalid params: {why}");
        };
        assert!(text.ends_with(why), "{text}");
    }
}

#[test]
fn each_family_takes_its_own_floor() {
    let floors = SnpFamilyFloors {
        milan: Some(ZERO_FLOOR),
        genoa: Some(HIGH_FLOOR),
        turin: Some(TURIN_FLOOR),
    };
    let floor = |family| family_floor(&floors, family).unwrap();
    assert_eq!(floor(ProcessorGeneration::Milan), ZERO_FLOOR);
    assert_eq!(floor(ProcessorGeneration::Genoa), HIGH_FLOOR);
    assert_eq!(floor(ProcessorGeneration::Turin), TURIN_FLOOR);
    let genoa_only = genoa_floor(ZERO_FLOOR);
    let refused = family_floor(&genoa_only, ProcessorGeneration::Turin).unwrap_err();
    assert!(matches!(refused, AttestationError::InvalidParams(_)));
}

fn family_of(kernel: &Kernel) -> ProcessorGeneration {
    let raw = envelope(&kernel.report, Some(&kernel.log));
    report_family(&serde_json::from_slice(&raw).unwrap()).unwrap()
}

#[tokio::test]
async fn a_report_claiming_another_family_is_refused() {
    let mut kernel = full_log_kernel();
    assert_eq!(family_of(&kernel), ProcessorGeneration::Genoa);
    kernel.report[0x189] = 0x01; // CPUID model: Genoa to Milan.
    assert_eq!(family_of(&kernel), ProcessorGeneration::Milan);
    let floors = SnpFamilyFloors {
        milan: Some(ZERO_FLOOR),
        genoa: Some(HIGH_FLOOR),
        turin: None,
    };
    let answer = verify_with(&kernel, Some(&kernel.log), &snp_only(), &floors, AT).await;
    assert!(matches!(answer, Err(AttestationError::CertChainError(_))));
}

#[tokio::test]
async fn a_malformed_report_is_refused_before_a_floor_is_chosen() {
    let mut kernel = full_log_kernel();
    kernel.report.truncate(100);
    let answer = verify_kernel(&kernel, Some(&kernel.log)).await;
    let error = answer.err().unwrap();
    assert!(!error.is_invalid_params(), "{error}");
}

#[tokio::test]
async fn params_that_set_or_weaken_what_this_mode_decides_are_refused() {
    let kernel = full_log_kernel();
    let changes: [fn(&mut SnpParams); 7] = [
        |p| p.report_data = Some(vec![0; 64]),
        |p| p.host_data = Some(vec![0; 32]),
        |p| {
            p.host_data_binding = Some(crate::runtime_measurement::BindingPin {
                anchor_digest: Some(vec![1; 32]),
                ..Default::default()
            })
        },
        |p| p.launch_digest = Some(vec![[0; 48]]),
        |p| p.allow_debug = true,
        |p| p.max_vmpl = 1,
        |p| p.min_tcb = Some(ZERO_FLOOR),
    ];
    for change in changes {
        let mut policies = snp_only();
        change(policies.snp.as_mut().unwrap());
        policies.snp.as_ref().unwrap().validate().unwrap();
        let floors = genoa_floor(ZERO_FLOOR);
        let answer = verify_with(&kernel, Some(&kernel.log), &policies, &floors, AT).await;
        assert!(matches!(answer, Err(AttestationError::InvalidParams(_))));
    }
}

#[test]
fn measurement_registers_are_refused_for_the_grounded_mode() {
    let mut policies = snp_only();
    policies.snp.as_mut().unwrap().measurement_registers = Some(vec![]);
    let refused = params_this_mode_accepts(&policies);
    assert!(matches!(refused, Err(AttestationError::InvalidParams(_))));
}

#[tokio::test]
async fn evidence_other_than_sev_snp_or_with_gpu_evidence_is_refused() {
    let kernel = full_log_kernel();
    let quote = BASE64.encode(read("tdx_quote_00a06d080000.dat"));
    let tdx = serde_json::json!({ "platform": "tdx", "evidence": { "quote": quote } });
    let snp = envelope(&kernel.report, Some(&kernel.log));
    let mut gpu: serde_json::Value = serde_json::from_slice(&snp).unwrap();
    gpu["nvidia_gpu"] = serde_json::json!({ "devices": [], "binding": { "kind": "concat" } });
    let mut all = Policies::all();
    all.snp = snp_only().snp;
    #[cfg(feature = "nvidia-gpu")]
    {
        all.gpu = Some(crate::NvidiaGpuParams::default());
    }
    let cases = [
        (serde_json::to_vec(&tdx).unwrap(), &all, "tdx"),
        (serde_json::to_vec(&gpu).unwrap(), &all, "nvidia-gpu"),
        (snp, &Policies::default(), "snp"),
    ];
    let no_genoa_floor = SnpFamilyFloors {
        milan: Some(ZERO_FLOOR),
        ..Default::default()
    };
    for (raw, policies, refused) in cases {
        let floors = &no_genoa_floor;
        let answer =
            verify_attached_current_snp_registers(&raw, policies, floors, &kernel.caller_data, AT)
                .await;
        assert!(matches!(
            answer,
            Err(AttestationError::PlatformNotAllowed(ref platform)) if platform == refused
        ));
    }
}

#[test]
fn this_mode_pins_host_data_to_zero_and_the_floor() {
    let params = mode_params(ZERO_FLOOR);
    assert_eq!(params.host_data, Some(vec![0; 32]));
    assert_eq!(params.min_tcb, Some(ZERO_FLOOR));
}

/// The SEV-SNP params this mode evaluates under `min_tcb`.
fn mode_params(min_tcb: SnpTcb) -> SnpParams {
    let policies = snp_only();
    let params = params_this_mode_accepts(&policies).unwrap();
    register_freshness_policies(&policies, params, min_tcb)
        .snp
        .unwrap()
}

#[test]
fn a_turin_floor_applies_its_fmc_to_each_tcb_of_constructed_claims() {
    let report = parse_report(&read("snp/kmr-full-report.bin")).unwrap();
    let met = |fmc: [u8; 3]| {
        let mut claims = report;
        claims.reported_tcb.fmc = Some(fmc[0]);
        claims.committed_tcb.fmc = Some(fmc[1]);
        claims.launch_tcb.fmc = Some(fmc[2]);
        let floor = SnpTcb {
            fmc: Some(1),
            ..ZERO_FLOOR
        };
        evaluate_report(&claims, &mode_params(floor), Some(true)).min_tcb_met
    };
    assert_eq!(met([1, 1, 1]), Some(true));
    for below in [[0, 1, 1], [1, 0, 1], [1, 1, 0]] {
        assert_eq!(met(below), Some(false), "{below:?}");
    }
}

const CALLER_DATA: [u8; 64] = [9; 64];

/// The verdict on the genuine full-log kernel report under this mode's
/// params, with `REPORT_DATA` constructed to commit to `log` and
/// [`CALLER_DATA`].
fn constructed_verdict(log: &[u8]) -> Verified {
    let report = parse_report(&read("snp/kmr-full-report.bin")).unwrap();
    let crl_ok = Some(true);
    let mut result = evaluate_report(&report, &mode_params(ZERO_FLOOR), crl_ok);
    let count = (log.len() / ENTRY_LEN) as u32;
    let registers = replay(log, count).unwrap().unwrap();
    result.claims.report_data = commitment(count, &registers, &CALLER_DATA).to_vec();
    Verified::new(PlatformResult::Snp(result), Vec::new())
}

/// `count` log entries extending register `index`, each with another digest.
fn log_of(index: u8, count: u8) -> Vec<u8> {
    (0..count)
        .flat_map(|i| [vec![index], vec![i; 48]].concat())
        .collect()
}

fn accept_constructed(verified: Verified, log: &[u8]) -> Answer {
    accept_fresh(verified, log, &CALLER_DATA, &ZERO_FLOOR)
}

// attestation-spec@1d476b6e test-vectors/kmr.json cases kmr-boot-omitted
// and kmr-counted-prefix-only.
#[test]
fn a_constructed_commitment_to_register_0_alone_is_accepted_ungrounded() {
    let log = log_of(0, 3);
    let appended = [log.clone(), log_of(0, 1)].concat();
    for presented in [&log, &appended] {
        let (mut verified, fresh) =
            accept_constructed(constructed_verdict(&log), presented).unwrap();
        assert!(snp_result_of(&mut verified).measurement_registers.is_none());
        assert_eq!(fresh.event_count, 3);
        assert_eq!(fresh.register_0, replay(&log, 3).unwrap().unwrap()[0]);
    }
}

/// `log` with its first two entries swapped.
fn first_two_swapped(log: &[u8]) -> Vec<u8> {
    [
        &log[ENTRY_LEN..2 * ENTRY_LEN],
        &log[..ENTRY_LEN],
        &log[2 * ENTRY_LEN..],
    ]
    .concat()
}

// attestation-spec@1d476b6e test-vectors/kmr.json cases kmr-truncated,
// kmr-commitment-corrupt and kmr-freshness-without-boot.
#[test]
fn another_caller_or_a_truncated_reordered_or_prefixed_log_breaks_a_constructed_commitment() {
    let log = log_of(0, 3);
    let truncated = log[..2 * ENTRY_LEN].to_vec();
    let prefixed = [log_of(0, 1), log.clone()].concat();
    for presented in [truncated, first_two_swapped(&log), prefixed] {
        let answer = accept_constructed(constructed_verdict(&log), &presented);
        assert_eq!(failures(answer), ["report_data_match"]);
    }
    let answer = accept_fresh(constructed_verdict(&log), &log, &[8; 64], &ZERO_FLOOR);
    assert_eq!(failures(answer), ["report_data_match"]);
}

fn snp_result_of(verified: &mut Verified) -> &mut SnpResult {
    snp_result(verified).unwrap()
}

type Break = (fn(&mut SnpResult), &'static str);

// attestation-spec@1d476b6e test-vectors/hardware.json cases snp-vmpl-nonzero,
// snp-debug-nonzero, snp-migrate_ma-nonzero; kmr.json kmr-nonzero-register-1.
#[test]
fn constructed_claims_breaking_a_rule_of_this_mode_fail_it() {
    let log = log_of(0, 3);
    let breaks: [Break; 3] = [
        (|r| r.vmpl = 1, "vmpl"),
        (|r| r.debug = true, "debug"),
        (|r| r.migrate_ma = true, "migrate_ma"),
    ];
    for (change, rule) in breaks {
        let mut verified = constructed_verdict(&log);
        change(snp_result_of(&mut verified));
        assert_eq!(failures(accept_constructed(verified, &log)), [rule]);
    }
    let register_1 = log_of(1, 1);
    let answer = accept_constructed(constructed_verdict(&register_1), &register_1);
    assert_eq!(failures(answer), ["report_data_match"]);
}

#[test]
fn accept_fresh_refuses_a_floor_without_fmc_for_a_report_with_one() {
    let log = log_of(0, 1);
    let mut verified = constructed_verdict(&log);
    snp_result_of(&mut verified).reported_tcb.fmc = Some(1);
    let answer = accept_constructed(verified, &log);
    assert!(matches!(answer, Err(AttestationError::InvalidParams(_))));
}

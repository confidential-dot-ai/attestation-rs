//! Register freshness mode: SEV-SNP evidence whose `REPORT_DATA` commits to
//! its measurement-register event log and the caller's 64 bytes, verified
//! without a pinned launch digest. The registers come back as
//! [`UngroundedRegisters`]; grounded ones need
//! [`SnpParams::measurement_registers`].

use super::{evaluate_attached_current, parse_envelope};
use crate::platforms::snp::evidence::SnpEvidence;
use crate::platforms::snp::measurement_registers::{self, MeasurementRegisters, Register};
use crate::platforms::snp::verify::parse_evidence;
use crate::types::{ProcessorGeneration, SnpTcb};
use crate::{
    AttestationError, AttestationEvidence, PlatformResult, PlatformType, Policies, Result,
    SnpFamilyFloors, SnpParams, SnpResult, Verified,
};

#[cfg(test)]
mod tests;

/// The event count a report commits to, and register 0 after replaying that
/// many log entries: the guest's claim, to compare with your own replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UngroundedRegisters {
    pub event_count: u32,
    pub register_0: Register,
}

/// As [`super::verify_attached_current`] for SEV-SNP evidence whose
/// authenticated `REPORT_DATA` commits to the first `event_count` entries of
/// its event log and to `caller_data`, with registers 1 to 15 zero. Entries
/// past `event_count` are not authenticated. The mode pins `HOST_DATA` to
/// zero; VMPL 0, no debug and no migration agent hold as in every verdict.
///
/// The report's reported, committed and launch TCB must meet the floor in
/// `floors` for the report's processor family, which `floors` must name. The
/// SEV-SNP params must not set `report_data`, `host_data`,
/// `host_data_binding`, `launch_digest`, `measurement_registers`, `min_tcb`,
/// `allow_debug` or a `max_vmpl` above 0.
///
/// # Errors
///
/// [`AttestationError::InvalidParams`] for params or floors this mode
/// refuses, or floors without one for the report's family;
/// [`AttestationError::EvidenceDeserialize`] for a missing or malformed log;
/// [`AttestationError::PolicyRejected`] with `report_data_match` when the
/// commitment does not hold or extends a register other than 0; every error
/// of [`super::verify_attached_current`].
pub async fn verify_attached_current_snp_registers(
    evidence_json: &[u8],
    policies: &Policies,
    floors: &SnpFamilyFloors,
    caller_data: &[u8; 64],
    eval_time: i64,
) -> Result<(Verified, UngroundedRegisters)> {
    let envelope = parse_envelope(evidence_json)?;
    refuse_other_than_snp(&envelope)?;
    let params = params_this_mode_accepts(policies)?;
    let min_tcb = floor_for_report(floors, &envelope)?;
    let policies = register_freshness_policies(policies, params, min_tcb);
    let log = event_log(&envelope)?;
    let verified = evaluate_attached_current(envelope, &policies, eval_time).await?;
    accept_fresh(verified, &log, caller_data, &min_tcb)
}

fn refuse_other_than_snp(envelope: &AttestationEvidence) -> Result<()> {
    if envelope.platform != PlatformType::Snp {
        return Err(AttestationError::PlatformNotAllowed(
            envelope.platform.to_string(),
        ));
    }
    if envelope.nvidia_gpu.is_some() {
        return Err(AttestationError::PlatformNotAllowed("nvidia-gpu".into()));
    }
    Ok(())
}

/// The SEV-SNP params, once they are as strict as this mode.
fn params_this_mode_accepts(policies: &Policies) -> Result<&SnpParams> {
    let params = policies
        .snp
        .as_ref()
        .ok_or_else(|| AttestationError::PlatformNotAllowed("snp".into()))?;
    refuse_values_this_mode_sets(params)?;
    refuse_weaker_than_this_mode(params)?;
    Ok(params)
}

fn refuse_values_this_mode_sets(params: &SnpParams) -> Result<()> {
    let set = params.report_data.is_some()
        || params.host_data.is_some()
        || params.host_data_binding.is_some()
        || params.launch_digest.is_some()
        || params.measurement_registers.is_some()
        || params.min_tcb.is_some();
    if set {
        return Err(invalid(
            "the snp params set report_data, host_data, host_data_binding, \
             launch_digest, measurement_registers or min_tcb",
        ));
    }
    Ok(())
}

fn refuse_weaker_than_this_mode(params: &SnpParams) -> Result<()> {
    if params.allow_debug || params.max_vmpl != 0 {
        return Err(invalid("the snp params allow debug or a VMPL above 0"));
    }
    Ok(())
}

fn invalid(why: &str) -> AttestationError {
    AttestationError::InvalidParams(format!("register freshness mode: {why}"))
}

/// The floor in `floors` for the family of the report in `envelope`. The
/// family is the report's CPUID, read here and authenticated by evaluation.
fn floor_for_report(floors: &SnpFamilyFloors, envelope: &AttestationEvidence) -> Result<SnpTcb> {
    floors.validate()?;
    family_floor(floors, report_family(envelope)?)
}

fn report_family(envelope: &AttestationEvidence) -> Result<ProcessorGeneration> {
    let report = envelope.evidence.get("attestation_report");
    let report = report.and_then(|r| r.as_str());
    let report = report.ok_or_else(|| malformed("the evidence carries no SNP report"))?;
    let report_only = SnpEvidence {
        attestation_report: report.into(),
        cert_chain: None,
        event_log: None,
    };
    let (_, _, family) = parse_evidence(&report_only)?;
    Ok(family)
}

fn family_floor(floors: &SnpFamilyFloors, family: ProcessorGeneration) -> Result<SnpTcb> {
    floors
        .for_family(family)
        .ok_or_else(|| invalid(&format!("the floors name no {family:?} floor")))
}

/// `policies` with `params`' `HOST_DATA` pinned to zero and `min_tcb` as
/// the floor.
fn register_freshness_policies(
    policies: &Policies,
    params: &SnpParams,
    min_tcb: SnpTcb,
) -> Policies {
    let pinned = SnpParams {
        host_data: Some(vec![0; 32]),
        min_tcb: Some(min_tcb),
        ..params.clone()
    };
    let mut strict = policies.clone();
    strict.snp = Some(pinned);
    strict
}

fn event_log(envelope: &AttestationEvidence) -> Result<Vec<u8>> {
    let log = envelope.evidence.get("event_log").and_then(|l| l.as_str());
    let log = log.ok_or_else(|| malformed("the evidence carries no SNP event log"))?;
    measurement_registers::decode_log(log).map_err(|_| malformed("the SNP event log is malformed"))
}

fn malformed(why: &str) -> AttestationError {
    AttestationError::EvidenceDeserialize(why.into())
}

/// Accept `verified`, a genuine SEV-SNP verdict under this mode's policies,
/// only if its `REPORT_DATA` commits to `log` and `caller_data` with only
/// register 0 extended.
fn accept_fresh(
    mut verified: Verified,
    log: &[u8],
    caller_data: &[u8; 64],
    min_tcb: &SnpTcb,
) -> Result<(Verified, UngroundedRegisters)> {
    let result = snp_result(&mut verified)?;
    refuse_floor_without_fmc(result, min_tcb)?;
    let fresh = fresh_registers(&report_data(result)?, log, caller_data)?;
    result.report_data_match = Some(fresh.is_some());
    let verified = verified.accept()?;
    // INVARIANT: `accept` refused the verdict unless `fresh` is `Some`.
    let fresh = fresh.ok_or_else(|| malformed("REPORT_DATA does not commit to the log"))?;
    Ok((verified, ungrounded(&fresh)))
}

fn snp_result(verified: &mut Verified) -> Result<&mut SnpResult> {
    #[allow(irrefutable_let_patterns)] // A build can enable only SEV-SNP.
    let PlatformResult::Snp(result) = &mut verified.platform
    else {
        return Err(AttestationError::PlatformNotAllowed(
            "register freshness mode takes only SEV-SNP".into(),
        ));
    };
    Ok(result)
}

/// A Turin report carries an FMC version, which needs a floor that names one.
fn refuse_floor_without_fmc(result: &SnpResult, min_tcb: &SnpTcb) -> Result<()> {
    if result.reported_tcb.fmc.is_some() && min_tcb.fmc.is_none() {
        return Err(invalid("the floor for a report with FMC names none"));
    }
    Ok(())
}

fn report_data(result: &SnpResult) -> Result<[u8; 64]> {
    let bytes = result.claims.report_data.as_slice();
    bytes
        .try_into()
        .map_err(|_| malformed("REPORT_DATA is not 64 bytes"))
}

/// The registers `reported` commits to with `log` and `caller_data`, if it
/// does and only register 0 was extended.
fn fresh_registers(
    reported: &[u8; 64],
    log: &[u8],
    caller_data: &[u8; 64],
) -> Result<Option<MeasurementRegisters>> {
    let committed = measurement_registers::verify(reported, log, caller_data)
        .map_err(|_| malformed("the SNP event log is malformed"))?;
    Ok(committed.filter(|c| c.registers[1..].iter().all(|r| *r == [0; 48])))
}

fn ungrounded(fresh: &MeasurementRegisters) -> UngroundedRegisters {
    UngroundedRegisters {
        event_count: fresh.event_count,
        register_0: fresh.registers[0],
    }
}

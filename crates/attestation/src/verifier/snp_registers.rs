//! Register freshness mode: SEV-SNP evidence whose `REPORT_DATA` commits to
//! its measurement-register event log and the caller's 64 bytes, verified
//! without a pinned launch digest. The registers come back as
//! [`UngroundedRegisters`]; grounded ones need
//! [`SnpParams::measurement_registers`].

use super::{evaluate_attached_current, parse_envelope};
use crate::platforms::snp::measurement_registers::{self, MeasurementRegisters, Register};
use crate::types::SnpTcb;
use crate::{
    AttestationError, AttestationEvidence, PlatformResult, PlatformType, Policies, Result,
    SnpParams, SnpResult, Verified,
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
/// The SEV-SNP params need a `min_tcb` for the processor family accepted:
/// naming FMC for Turin, whose reports carry it, and not for Milan or Genoa,
/// whose reports fail a floor that names it. They must not set
/// `report_data`, `host_data`, `host_data_binding`, `launch_digest`,
/// `measurement_registers`, `allow_debug` or a `max_vmpl` above 0.
///
/// # Errors
///
/// [`AttestationError::InvalidParams`] for params this mode refuses, or a
/// floor without FMC for a Turin report;
/// [`AttestationError::EvidenceDeserialize`] for a missing or malformed log;
/// [`AttestationError::PolicyRejected`] with `report_data_match` when the
/// commitment does not hold or extends a register other than 0; every error
/// of [`super::verify_attached_current`].
pub async fn verify_attached_current_snp_registers(
    evidence_json: &[u8],
    policies: &Policies,
    caller_data: &[u8; 64],
    eval_time: i64,
) -> Result<(Verified, UngroundedRegisters)> {
    let envelope = parse_envelope(evidence_json)?;
    refuse_other_than_snp(&envelope)?;
    let (policies, min_tcb) = register_freshness_policies(policies)?;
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

/// `policies` with `HOST_DATA` pinned to zero, and the SEV-SNP floor, once
/// the SEV-SNP params are as strict as this mode.
fn register_freshness_policies(policies: &Policies) -> Result<(Policies, SnpTcb)> {
    let params = policies
        .snp
        .as_ref()
        .ok_or_else(|| AttestationError::PlatformNotAllowed("snp".into()))?;
    refuse_values_this_mode_sets(params)?;
    let min_tcb = refuse_weaker_than_this_mode(params)?;
    let host_data_zero = SnpParams {
        host_data: Some(vec![0; 32]),
        ..params.clone()
    };
    let mut strict = policies.clone();
    strict.snp = Some(host_data_zero);
    Ok((strict, min_tcb))
}

fn refuse_values_this_mode_sets(params: &SnpParams) -> Result<()> {
    let set = params.report_data.is_some()
        || params.host_data.is_some()
        || params.host_data_binding.is_some()
        || params.launch_digest.is_some()
        || params.measurement_registers.is_some();
    if set {
        return Err(invalid(
            "set report_data, host_data, host_data_binding, launch_digest or measurement_registers",
        ));
    }
    Ok(())
}

/// The floor, for params that allow no debug, only VMPL 0 and set a floor.
fn refuse_weaker_than_this_mode(params: &SnpParams) -> Result<SnpTcb> {
    if params.allow_debug || params.max_vmpl != 0 {
        return Err(invalid("allow debug or a VMPL above 0"));
    }
    params.min_tcb.ok_or_else(|| invalid("set no min_tcb"))
}

fn invalid(why: &str) -> AttestationError {
    AttestationError::InvalidParams(format!("register freshness mode: the snp params {why}"))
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
        return Err(invalid("set a min_tcb without FMC for a report with one"));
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

//! SEV-SNP policy parameters, verdict types, and report rule evaluation.

use serde::{Deserialize, Serialize};
use sev::firmware::guest::AttestationReport;

use crate::error::{AttestationError, Result};
use crate::platforms::snp::claims::extract_claims;
use crate::platforms::snp::measurement_registers::{self, MeasurementRegisters};
use crate::types::{Claims, PlatformType, SnpTcb};
use crate::utils::b64;

/// What a caller can ask of SEV-SNP evidence. In JSON, byte values are
/// base64 and `launch_digest` is one value or an array.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnpParams {
    /// Expected `report_data` (at most 64 bytes, zero-padded). Result in
    /// [`SnpResult::report_data_match`]. On Azure (vTPM) this is checked
    /// against the vTPM quote nonce instead. With `measurement_registers`, the
    /// exact 64 bytes the requester passed, which `REPORT_DATA` must commit to.
    #[serde(with = "b64::bytes")]
    pub report_data: Option<Vec<u8>>,
    /// Expected HOST_DATA (at most 32 bytes, zero-padded). On Azure (vTPM) a
    /// 32-byte init-data hash checked against `PCR[8]`.
    #[serde(with = "b64::bytes")]
    pub host_data: Option<Vec<u8>>,
    /// Allowed launch digests (`report.measurement`): the measurement must
    /// equal one of them. Must not be empty.
    #[serde(with = "b64::digests")]
    pub launch_digest: Option<Vec<[u8; 48]>>,
    /// Accept a guest whose policy allows debug. Default: false.
    pub allow_debug: bool,
    /// Minimum TCB: each component of the reported, committed and launch
    /// TCB must be at least this.
    pub min_tcb: Option<SnpTcb>,
    /// Highest VMPL accepted. Default: 0.
    pub max_vmpl: u32,
    /// Bare-metal guest kernel measurement registers: the expected final values
    /// in index order, at most 16; registers past the list must be zero (`[]`:
    /// all zero). Setting it selects the mode: `REPORT_DATA` must commit to
    /// the evidence's event log and `report_data`. It needs a 64-byte
    /// `report_data`, `launch_digest` and VMPL 0. Azure and GCP refuse it
    /// (`InvalidParams`). On a provider image `REPORT_DATA` is always the
    /// commitment, so only this mode binds the requester's bytes there.
    ///
    /// **Every `launch_digest` value must be an image whose kernel has the
    /// measurement-register provider.** On an image without it, guest root
    /// chooses `REPORT_DATA` and can forge any registers; never pin such an
    /// image here, not even next to provider images.
    ///
    /// Even on a provider image the guest kernel holds the registers, not the
    /// platform: code running in that kernel can reset them and rewrite the
    /// log. Their history holds only while the pinned image's guest kernel is
    /// uncompromised; this is not equivalent to TDX `RTMR[3]`.
    ///
    /// With debug allowed, the host can read and change guest memory, so
    /// register values are not protected against the host. Likewise with
    /// `min_tcb` unset: a host on firmware with known bugs can forge
    /// registers, so production verifiers should set `min_tcb`.
    #[serde(
        with = "b64::digest_list::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub measurement_registers: Option<Vec<[u8; 48]>>,
    /// HOSTDATA must be the anchor's SHA-256 (attestation-go's
    /// `runtimemeasure.HostData`); `extends` must be empty. Result in
    /// [`SnpResult::host_data_binding_match`]. Refused on Azure, whose
    /// paravisor owns HOSTDATA. Pin a launch digest of an image that enforces
    /// the anchor too: HOSTDATA says what the launcher committed, not that the
    /// guest honours it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_data_binding: Option<crate::runtime_measurement::BindingPin>,
}

/// Validated `report_data` verification mode derived from [`SnpParams`].
pub(super) enum ReportDataMode<'a> {
    Direct(Option<&'a [u8]>),
    MeasurementRegisters {
        caller_data: &'a [u8; 64],
        expected: &'a [[u8; 48]],
    },
}

impl ReportDataMode<'_> {
    pub(super) fn evaluate(
        &self,
        result: &mut SnpResult,
        report_data: &[u8; 64],
        event_log: Option<&str>,
    ) -> Result<()> {
        match self {
            Self::Direct(expected) => {
                result.report_data_match = match_padded(*expected, &report_data[..])?;
                Ok(())
            }
            Self::MeasurementRegisters {
                caller_data,
                expected,
            } => measurement_registers::check_measurement_registers(
                result,
                report_data,
                event_log,
                caller_data,
                expected,
            ),
        }
    }
}

impl SnpParams {
    /// Reject params that cannot be applied. Runs before any collateral is
    /// fetched, so caller misuse is never reported as a retryable error.
    pub fn validate(&self) -> Result<()> {
        self.validate_mode().map(|_| ())
    }

    pub(super) fn validate_mode(&self) -> Result<ReportDataMode<'_>> {
        if self.report_data.as_ref().is_some_and(|d| d.len() > 64) {
            return Err(AttestationError::ReportDataTooLarge { max: 64 });
        }
        if self.host_data.as_ref().is_some_and(|d| d.len() > 32) {
            return Err(AttestationError::InvalidParams(
                "host_data exceeds 32 bytes".into(),
            ));
        }
        let mode = match &self.measurement_registers {
            Some(expected) => self.validate_measurement_registers(expected)?,
            None => ReportDataMode::Direct(self.report_data.as_deref()),
        };
        if let Some(pin) = &self.host_data_binding {
            pin.expected(PlatformType::Snp)
                .map_err(|e| AttestationError::InvalidParams(format!("host_data_binding: {e}")))?;
        }
        crate::utils::check_allowed_set("launch_digest", self.launch_digest.as_deref())?;
        Ok(mode)
    }

    fn validate_measurement_registers<'a>(
        &'a self,
        expected: &'a [[u8; 48]],
    ) -> Result<ReportDataMode<'a>> {
        let caller_data = self.report_data.as_deref().and_then(|d| d.try_into().ok());
        match caller_data {
            Some(caller_data)
                if expected.len() <= measurement_registers::REGISTER_COUNT
                    && self.launch_digest.is_some()
                    && self.max_vmpl == 0 =>
            {
                Ok(ReportDataMode::MeasurementRegisters {
                    caller_data,
                    expected,
                })
            }
            _ => Err(AttestationError::InvalidParams(
                "measurement_registers needs at most 16 values, a 64-byte report_data, \
                 launch_digest and VMPL 0"
                    .into(),
            )),
        }
    }
}

/// The answer for genuine SEV-SNP evidence. Every `*_match` is `None` when
/// the params did not ask, `Some(false)` on a mismatch.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[must_use]
pub struct SnpResult {
    pub claims: Claims,
    pub report_data_match: Option<bool>,
    pub host_data_match: Option<bool>,
    pub launch_digest_match: Option<bool>,
    /// The guest policy allows debug.
    pub debug: bool,
    /// The params allowed a debug guest.
    pub allow_debug: bool,
    /// The guest policy allows a migration agent (never accepted).
    #[serde(default)]
    pub migrate_ma: bool,
    /// VMPL the report was requested from.
    pub vmpl: u32,
    /// The highest VMPL the params accept.
    pub max_vmpl: u32,
    /// TCB the report was signed under.
    pub reported_tcb: SnpTcb,
    /// The reported, committed and launch TCB are each at or above `min_tcb`
    /// (`None` if no minimum given).
    pub min_tcb_met: Option<bool>,
    /// The AMD CRL does not revoke the VEK's issuing ASK/ASVK (`None` only on
    /// results not from [`super::Snp::evaluate`]).
    pub crl_ok: Option<bool>,
    /// The guest kernel's measurement registers that `REPORT_DATA` commits to;
    /// `None` unless the result [passed](Self::passed). The kernel holds them,
    /// so they are only as trustworthy as the pinned image's kernel.
    pub measurement_registers: Option<MeasurementRegisters>,
    /// `measurement_registers` equal the expected ones (`None` outside
    /// measurement-register mode).
    pub measurement_registers_match: Option<bool>,
    /// HOSTDATA is what `host_data_binding` requires (`None` when not pinned).
    #[serde(default)]
    pub host_data_binding_match: Option<bool>,
}

impl SnpResult {
    /// True when the evidence satisfied every rule in the params.
    pub fn passed(&self) -> bool {
        self.failures().is_empty()
    }

    /// The rules behind a `passed()` of false, named by their result field.
    pub fn failures(&self) -> Vec<String> {
        crate::platform::failed(&[
            ("report_data_match", self.report_data_match),
            ("host_data_match", self.host_data_match),
            ("launch_digest_match", self.launch_digest_match),
            ("min_tcb_met", self.min_tcb_met),
            ("crl_ok", self.crl_ok),
            (
                "measurement_registers_match",
                self.measurement_registers_match,
            ),
            ("host_data_binding_match", self.host_data_binding_match),
            ("debug", Some(!self.debug || self.allow_debug)),
            ("migrate_ma", Some(!self.migrate_ma)),
            ("vmpl", Some(self.vmpl <= self.max_vmpl)),
        ])
    }
}

/// Evaluate the params' report rules (launch digest, debug, VMPL, minimum
/// TCB) on a report whose signature has already been verified.
/// `report_data_match` and `host_data_match` are left `None`: where those
/// values live depends on the platform (report or vTPM).
pub fn evaluate_report(
    report: &AttestationReport,
    params: &SnpParams,
    crl_ok: Option<bool>,
) -> SnpResult {
    let reported_tcb = snp_tcb(&report.reported_tcb);
    SnpResult {
        claims: extract_claims(report),
        report_data_match: None,
        host_data_match: None,
        launch_digest_match: crate::utils::match_any(
            &report.measurement[..],
            params.launch_digest.as_deref(),
        ),
        debug: report.policy.debug_allowed(),
        allow_debug: params.allow_debug,
        migrate_ma: report.policy.migrate_ma_allowed(),
        vmpl: report.vmpl,
        max_vmpl: params.max_vmpl,
        min_tcb_met: params
            .min_tcb
            .as_ref()
            .map(|min| report_meets_min_tcb(report, min)),
        reported_tcb,
        crl_ok,
        measurement_registers: None,
        measurement_registers_match: None,
        host_data_binding_match: None,
    }
}

fn report_meets_min_tcb(report: &AttestationReport, min: &SnpTcb) -> bool {
    [
        &report.reported_tcb,
        &report.committed_tcb,
        &report.launch_tcb,
    ]
    .into_iter()
    .all(|tcb| min_tcb_met(&snp_tcb(tcb), min))
}

pub(crate) fn snp_tcb(tcb: &sev::firmware::host::TcbVersion) -> SnpTcb {
    SnpTcb {
        bootloader: tcb.bootloader,
        tee: tcb.tee,
        snp: tcb.snp,
        microcode: tcb.microcode,
        fmc: tcb.fmc,
    }
}

fn match_padded(expected: Option<&[u8]>, actual: &[u8]) -> Result<Option<bool>> {
    expected
        .map(|e| {
            let padded = crate::utils::pad_report_data(e, actual.len())?;
            Ok::<_, AttestationError>(crate::utils::constant_time_eq(actual, &padded))
        })
        .transpose()
}

pub(super) fn check_host_data_bindings(
    result: &mut SnpResult,
    report: &AttestationReport,
    params: &SnpParams,
) -> Result<()> {
    result.host_data_match = match_padded(params.host_data.as_deref(), &report.host_data[..])?;
    result.host_data_binding_match = params
        .host_data_binding
        .as_ref()
        .map(|pin| pin.matches(PlatformType::Snp, &report.host_data[..]));
    Ok(())
}

/// Compare the report's `report_data` and HOST_DATA with the params (each
/// zero-padded, constant-time), and HOST_DATA with the anchor pin, into
/// `result`.
pub fn check_report_bindings(
    result: &mut SnpResult,
    report: &AttestationReport,
    params: &SnpParams,
) -> Result<()> {
    result.report_data_match =
        match_padded(params.report_data.as_deref(), &report.report_data[..])?;
    check_host_data_bindings(result, report, params)
}

/// True when every component of `tcb` is at or above `min_tcb` (including FMC
/// when the minimum names one).
///
/// Shared between bare-metal SNP and Azure SNP verification paths.
pub fn min_tcb_met(tcb: &SnpTcb, min_tcb: &SnpTcb) -> bool {
    let fmc_below = match (min_tcb.fmc, tcb.fmc) {
        (Some(min_fmc), Some(report_fmc)) => report_fmc < min_fmc,
        (Some(_), None) => true, // min requires FMC but report doesn't have it
        _ => false,
    };
    !(tcb.bootloader < min_tcb.bootloader
        || tcb.tee < min_tcb.tee
        || tcb.snp < min_tcb.snp
        || tcb.microcode < min_tcb.microcode
        || fmc_below)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platforms::snp::verify::parse_report;
    use crate::platforms::snp::verify::tests::LIVE_REPORT_V5;

    #[test]
    fn each_broken_rule_is_named_by_its_result_field() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let good = evaluate_report(&report, &SnpParams::default(), Some(true));
        assert!(good.failures().is_empty());
        type BreakRule = fn(&mut SnpResult);
        let cases: [(&str, BreakRule); 9] = [
            ("report_data_match", |r| r.report_data_match = Some(false)),
            ("host_data_match", |r| r.host_data_match = Some(false)),
            ("launch_digest_match", |r| {
                r.launch_digest_match = Some(false)
            }),
            ("min_tcb_met", |r| r.min_tcb_met = Some(false)),
            ("crl_ok", |r| r.crl_ok = Some(false)),
            ("measurement_registers_match", |r| {
                r.measurement_registers_match = Some(false)
            }),
            ("debug", |r| (r.debug, r.allow_debug) = (true, false)),
            ("migrate_ma", |r| r.migrate_ma = true),
            ("vmpl", |r| (r.vmpl, r.max_vmpl) = (1, 0)),
        ];
        for (rule, break_rule) in cases {
            let mut broken = good.clone();
            break_rule(&mut broken);
            assert_eq!(broken.failures(), [rule]);
            assert!(!broken.passed(), "{rule}");
        }
        #[cfg(feature = "az-snp")]
        {
            let az = crate::AzSnpResult {
                snp: good.clone(),
                pcrs_match: Some(false),
            };
            assert_eq!(az.failures(), ["pcrs_match"]);
        }
        #[cfg(feature = "gcp-snp")]
        {
            let gcp = crate::GcpSnpResult {
                snp: good,
                endorsement_match: Some(false),
            };
            assert_eq!(gcp.failures(), ["endorsement_match"]);
        }
    }

    #[test]
    fn test_revoked_issuer_fails_passed() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let params = SnpParams::default();
        assert!(evaluate_report(&report, &params, Some(true)).passed());
        assert!(evaluate_report(&report, &params, None).passed());
        assert!(!evaluate_report(&report, &params, Some(false)).passed());
    }

    #[test]
    fn test_min_tcb_fmc_required_but_absent_not_met() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let tcb = &snp_tcb(&report.reported_tcb);
        assert!(tcb.fmc.is_none(), "Genoa reports carry no FMC");
        let floor = SnpTcb {
            bootloader: 0,
            tee: 0,
            snp: 0,
            microcode: 0,
            fmc: Some(1),
        };
        assert!(
            !min_tcb_met(tcb, &floor),
            "a floor requiring FMC must reject a report without it"
        );
    }

    #[test]
    fn a_migration_agent_fails() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        let params = SnpParams::default();
        assert!(evaluate_report(&report, &params, Some(true)).passed());
        report.policy.set_migrate_ma_allowed(true);
        let r = evaluate_report(&report, &params, Some(true));
        assert!(r.migrate_ma && !r.passed());
    }

    #[test]
    fn a_report_above_the_accepted_vmpl_fails() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        assert_eq!(report.vmpl, 0);
        let vmpl1 = SnpParams {
            max_vmpl: 1,
            ..Default::default()
        };
        assert!(evaluate_report(&report, &SnpParams::default(), Some(true)).passed());
        for (vmpl, passes_at_vmpl1) in [(1, true), (2, false), (0xFFFF_FFFF, false)] {
            report.vmpl = vmpl;
            assert!(!evaluate_report(&report, &SnpParams::default(), Some(true)).passed());
            assert_eq!(
                evaluate_report(&report, &vmpl1, Some(true)).passed(),
                passes_at_vmpl1,
                "VMPL {vmpl:#x}"
            );
        }
    }

    #[test]
    fn a_debug_guest_passes_only_when_allowed() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        let allow_debug = SnpParams {
            allow_debug: true,
            ..Default::default()
        };
        assert!(evaluate_report(&report, &SnpParams::default(), Some(true)).passed());
        report.policy.set_debug_allowed(true);
        let r = evaluate_report(&report, &SnpParams::default(), Some(true));
        assert!(r.debug && !r.passed());
        assert!(evaluate_report(&report, &allow_debug, Some(true)).passed());
    }

    #[test]
    fn the_tcb_floor_applies_to_the_reported_committed_and_launch_tcb() {
        let mut report = parse_report(LIVE_REPORT_V5).unwrap();
        report.committed_tcb = report.reported_tcb;
        report.launch_tcb = report.reported_tcb;
        let params = SnpParams {
            min_tcb: Some(snp_tcb(&report.reported_tcb)),
            ..Default::default()
        };
        let met =
            |report: &AttestationReport| evaluate_report(report, &params, Some(true)).min_tcb_met;
        assert_eq!(met(&report), Some(true));
        for field in 0..3 {
            let mut below = report;
            let tcb = [
                &mut below.reported_tcb,
                &mut below.committed_tcb,
                &mut below.launch_tcb,
            ]
            .into_iter()
            .nth(field)
            .unwrap();
            tcb.microcode -= 1;
            assert_eq!(met(&below), Some(false), "TCB {field}");
        }
    }

    #[test]
    fn a_result_without_migrate_ma_deserializes() {
        let report = parse_report(LIVE_REPORT_V5).unwrap();
        let mut json =
            serde_json::to_value(evaluate_report(&report, &SnpParams::default(), None)).unwrap();
        json.as_object_mut().unwrap().remove("migrate_ma").unwrap();
        let r: SnpResult = serde_json::from_value(json).unwrap();
        assert!(!r.migrate_ma);
    }
}

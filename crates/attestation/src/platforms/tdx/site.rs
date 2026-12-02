//! The grades site mode accepts in a TDX verdict.

use crate::error::{AttestationError, Result};
use crate::platform::PlatformResult;
use crate::types::{DcapVerificationStatus, TdxTcbStatus};

pub(crate) fn apply_site_grade(platform: &mut PlatformResult) -> Result<()> {
    #[allow(irrefutable_let_patterns)] // A build can enable only TDX.
    let PlatformResult::Tdx(result) = platform
    else {
        return Err(AttestationError::PlatformNotAllowed(
            "site mode takes only TDX".into(),
        ));
    };
    let status = result.tcb_status.as_ref().ok_or_else(|| {
        AttestationError::CertChainError("site mode requires a DCAP status".into())
    })?;
    result.tcb_status_accepted =
        Some(result.tcb_status_accepted == Some(true) && site_grade_ok(status));
    Ok(())
}

/// Site mode accepts only Intel's top grade for the platform, the QE, the TDX
/// module and, in a TDX 1.5 quote, the current platform.
fn site_grade_ok(status: &DcapVerificationStatus) -> bool {
    let up_to_date =
        |grade: Option<TdxTcbStatus>| grade.is_none_or(|g| g == TdxTcbStatus::UpToDate);
    status.tcb_status == TdxTcbStatus::UpToDate
        && status.qe_tcb_status == Some(TdxTcbStatus::UpToDate)
        && up_to_date(status.module_tcb_status)
        && up_to_date(status.current_tcb_status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_mode_accepts_only_up_to_date_grades() {
        use TdxTcbStatus::{ConfigurationNeeded, OutOfDate, UpToDate};
        let up_to_date = DcapVerificationStatus {
            tcb_status: UpToDate,
            qe_tcb_status: Some(UpToDate),
            module_tcb_status: Some(UpToDate),
            current_tcb_status: Some(UpToDate),
            fmspc: String::new(),
            advisory_ids: Vec::new(),
            collateral_expired: false,
        };
        assert!(site_grade_ok(&up_to_date));
        let without_optional_grades = DcapVerificationStatus {
            module_tcb_status: None,
            current_tcb_status: None,
            ..up_to_date.clone()
        };
        assert!(site_grade_ok(&without_optional_grades));
        let lower: [fn(&mut DcapVerificationStatus); 6] = [
            |s| s.tcb_status = OutOfDate,
            |s| s.qe_tcb_status = Some(OutOfDate),
            |s| s.qe_tcb_status = None,
            |s| s.module_tcb_status = Some(ConfigurationNeeded),
            |s| s.current_tcb_status = Some(OutOfDate),
            |s| s.current_tcb_status = Some(ConfigurationNeeded),
        ];
        for (i, lower) in lower.iter().enumerate() {
            let mut status = up_to_date.clone();
            lower(&mut status);
            assert!(!site_grade_ok(&status), "grade change #{i}");
        }
    }
}

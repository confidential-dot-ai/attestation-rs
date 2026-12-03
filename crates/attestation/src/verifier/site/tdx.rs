//! The TDX site profile: production evidence, Intel's top grades.

use super::SiteProfile;
use crate::platforms::tdx::site::apply_site_grade;
use crate::{AttestationError, AttestationEvidence, PlatformType, Policies, Result, Verified};

pub(super) struct TdxSite;

impl SiteProfile for TdxSite {
    fn platform(&self) -> PlatformType {
        PlatformType::Tdx
    }

    fn admit(
        &self,
        envelope: AttestationEvidence,
        policies: &Policies,
    ) -> Result<(AttestationEvidence, Policies)> {
        let params = policies
            .tdx
            .as_ref()
            .ok_or_else(|| AttestationError::PlatformNotAllowed("tdx".into()))?;
        if params.allow_debug {
            return Err(AttestationError::InvalidParams(
                "site mode requires production mode".into(),
            ));
        }
        Ok((envelope, policies.clone()))
    }

    fn grade(&self, verified: &mut Verified) -> Result<()> {
        apply_site_grade(&mut verified.platform)
    }
}

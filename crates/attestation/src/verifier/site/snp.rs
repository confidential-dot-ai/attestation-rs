//! The SEV-SNP site profile: a VCEK-signed report from an enrolled chip,
//! verified with the generation's VCEK for it, under the site's minimum TCB.

use sev::firmware::guest::AttestationReport;

use super::SiteProfile;
use crate::platforms::snp::evidence::SnpEvidence;
use crate::platforms::snp::verify::parse_evidence;
use crate::types::{ProcessorGeneration, SnpTcb};
use crate::{
    AttestationError, AttestationEvidence, PlatformType, Policies, Result, SnpParams,
    SnpSiteFloors, Verified,
};

#[cfg(test)]
mod tests;

/// The report's KEY_INFO.SIGNING_KEY for a VCEK.
const SIGNED_BY_VCEK: u32 = 0;

pub(super) struct SnpSite {
    floors: SnpSiteFloors,
}

impl SnpSite {
    pub(super) fn new(floors: SnpSiteFloors) -> Self {
        Self { floors }
    }

    /// The site's minimum TCB for the family of `report`'s chip.
    fn floor(&self, family: ProcessorGeneration) -> Result<SnpTcb> {
        self.floors.for_family(family).ok_or_else(|| {
            AttestationError::CertChainError(format!(
                "the site generation enrolls no {family:?} chips"
            ))
        })
    }
}

impl SiteProfile for SnpSite {
    fn platform(&self) -> PlatformType {
        PlatformType::Snp
    }

    /// The evidence without its own certificate, so the report is verified
    /// with the generation's VCEK for its chip and reported TCB, and the
    /// caller's params under the site's minimum TCB for the chip's family.
    fn admit(
        &self,
        mut envelope: AttestationEvidence,
        policies: &Policies,
    ) -> Result<(AttestationEvidence, Policies)> {
        let mut policies = policies.clone();
        let params = policies
            .snp
            .as_mut()
            .ok_or_else(|| AttestationError::PlatformNotAllowed("snp".into()))?;
        refuse_weaker_than_site(params)?;
        let mut evidence: SnpEvidence = serde_json::from_value(envelope.evidence)
            .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?;
        let (_, report, family) = parse_evidence(&evidence)?;
        refuse_unenrollable_signer(&report)?;
        params.min_tcb = Some(stricter(self.floor(family)?, params.min_tcb));
        evidence.cert_chain = None;
        envelope.evidence = serde_json::to_value(evidence)
            .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?;
        Ok((envelope, policies))
    }

    fn grade(&self, _: &mut Verified) -> Result<()> {
        Ok(())
    }
}

/// Site mode takes production guests at VMPL 0 only.
fn refuse_weaker_than_site(params: &SnpParams) -> Result<()> {
    if params.allow_debug || params.max_vmpl != 0 {
        return Err(AttestationError::InvalidParams(
            "site mode requires production mode and VMPL 0".into(),
        ));
    }
    Ok(())
}

/// A chip is enrolled by its VCEK: the report must be signed by one and
/// name its chip.
fn refuse_unenrollable_signer(report: &AttestationReport) -> Result<()> {
    if report.key_info.signing_key() != SIGNED_BY_VCEK {
        return Err(AttestationError::CertChainError(
            "site mode takes only reports signed by a VCEK".into(),
        ));
    }
    if report.chip_id.iter().all(|&b| b == 0) {
        return Err(AttestationError::CertChainError(
            "site mode takes only reports that name their chip".into(),
        ));
    }
    Ok(())
}

/// Each component at the higher of `site` and `request`; FMC as the request
/// names it, since Milan and Genoa floors have none.
fn stricter(site: SnpTcb, request: Option<SnpTcb>) -> SnpTcb {
    let Some(request) = request else {
        return site;
    };
    SnpTcb {
        bootloader: site.bootloader.max(request.bootloader),
        tee: site.tee.max(request.tee),
        snp: site.snp.max(request.snp),
        microcode: site.microcode.max(request.microcode),
        fmc: request.fmc,
    }
}

//! Site mode: evidence verified against a site's generation of vendor
//! objects at its preparation time. The generation is for one CPU platform,
//! whose profile adds that platform's site rules.

#[cfg(feature = "snp")]
mod snp;
#[cfg(feature = "tdx")]
mod tdx;

use super::{gpu, parse_envelope};
use crate::{
    collateral, AttestationError, AttestationEvidence, CollateralUsed, Context, HeldResponse,
    PlatformType, Policies, Result, Verified, Verifier,
};

/// What site mode adds for one CPU platform.
trait SiteProfile: Send + Sync {
    fn platform(&self) -> PlatformType;

    /// The evidence and policies to verify, refusing a request the profile
    /// does not admit.
    fn admit(
        &self,
        envelope: AttestationEvidence,
        policies: &Policies,
    ) -> Result<(AttestationEvidence, Policies)>;

    /// Apply the site's grade to a verdict.
    fn grade(&self, verified: &mut Verified) -> Result<()>;
}

/// A site's generation: the vendor objects prepared for the site, held once
/// and shared by every verification against it, their preparation time and
/// the CPU platform they are for.
pub struct SiteSelection {
    ctx: Context,
    prepared_at: i64,
    profile: Box<dyn SiteProfile>,
}

impl SiteSelection {
    /// Intel TDX `objects`, all judged at `prepared_at` (Unix seconds). A
    /// time outside years 1-9999 is [`AttestationError::InvalidParams`].
    #[cfg(feature = "tdx")]
    pub fn new(objects: impl IntoIterator<Item = HeldResponse>, prepared_at: i64) -> Result<Self> {
        Self::with_profile(objects, prepared_at, Box::new(tdx::TdxSite))
    }

    /// AMD SEV-SNP `objects`, all judged at `prepared_at` (Unix seconds),
    /// for chips at or above `floors` for their family. A time outside years
    /// 1-9999 is [`AttestationError::InvalidParams`].
    #[cfg(feature = "snp")]
    pub fn snp(
        objects: impl IntoIterator<Item = HeldResponse>,
        prepared_at: i64,
        floors: crate::SnpSiteFloors,
    ) -> Result<Self> {
        Self::with_profile(objects, prepared_at, Box::new(snp::SnpSite::new(floors)))
    }

    fn with_profile(
        objects: impl IntoIterator<Item = HeldResponse>,
        prepared_at: i64,
        profile: Box<dyn SiteProfile>,
    ) -> Result<Self> {
        Ok(Self {
            ctx: Context::held(objects).at(prepared_at)?,
            prepared_at,
            profile,
        })
    }

    /// The CPU platform whose evidence this generation verifies.
    pub fn platform(&self) -> PlatformType {
        self.profile.platform()
    }
}

/// Verify evidence, and the NVIDIA GPU evidence it carries, against a site's
/// generation, `selection`, at its preparation time. Its objects are the
/// CPU platform's objects and, for GPU evidence, NVIDIA's RIMs and
/// certificate status, which are verified locally
/// ([`Context::with_local_gpu_verification`]). Every object is verified anew
/// and nothing is fetched.
///
/// Besides the caller's policies, every object must be current through its
/// nextUpdate and not below its version floor, and:
/// - TDX: the Intel grades must be UpToDate, as Intel's QVL judges them;
/// - SEV-SNP: the report must be signed by a VCEK the generation holds for
///   its chip and reported TCB, whatever certificate the evidence carries;
///   VMPL 0 and no debug; and its reported, committed and launch TCB each at
///   or above the site's floor for its family and the caller's `min_tcb`.
///
/// Evidence the generation does not cover is an error, and so is evidence
/// that broke a rule ([`AttestationError::PolicyRejected`]).
pub async fn verify_with_site_selection(
    evidence_json: &[u8],
    policies: &Policies,
    selection: &SiteSelection,
) -> Result<Verified> {
    evaluate_with_site_selection(evidence_json, policies, selection)
        .await?
        .accept()
}

/// As [`verify_with_site_selection`], but genuine evidence that broke a rule
/// is `Ok` with `passed()` false: not an acceptance decision.
pub async fn evaluate_with_site_selection(
    evidence_json: &[u8],
    policies: &Policies,
    selection: &SiteSelection,
) -> Result<Verified> {
    let envelope = parse_envelope(evidence_json)?;
    refuse_outside_site_mode(&envelope, policies, selection.platform())?;
    let (envelope, policies) = selection.profile.admit(envelope, policies)?;
    let verifier = Verifier::new(gpu::for_site(selection.ctx.sharing_held(), &envelope)?);
    let store = verifier
        .context()
        .store()
        .view(&policies.floors, collateral::LookupPolicy::Standard);
    let mut verified = verifier
        .verify_envelope(envelope, &policies, &store)
        .await
        .map_err(missing_from_generation)?;
    selection.profile.grade(&mut verified)?;
    refuse_outside_validity(&verified, selection.prepared_at)?;
    Ok(verified)
}

/// Site mode takes evidence from the generation's platform without
/// collateral of its own, under the shipped version floors and the default
/// GPU device policy.
fn refuse_outside_site_mode(
    envelope: &AttestationEvidence,
    policies: &Policies,
    platform: PlatformType,
) -> Result<()> {
    if envelope.platform != platform {
        return Err(AttestationError::PlatformNotAllowed(
            envelope.platform.to_string(),
        ));
    }
    if !envelope.collateral.is_empty() {
        return Err(AttestationError::InvalidParams(
            "evidence must omit attached collateral in site mode".into(),
        ));
    }
    if policies
        .floors
        .lowers(&collateral::VersionFloors::default())
    {
        return Err(AttestationError::InvalidParams(
            "site mode requires the shipped version floors".into(),
        ));
    }
    gpu::check_site_policy(policies)
}

/// Something the evidence needs that the generation does not hold is final:
/// nothing else will be fetched.
fn missing_from_generation(error: AttestationError) -> AttestationError {
    if error.is_retryable() {
        AttestationError::CertChainError(format!(
            "the site generation does not cover this evidence: {error}"
        ))
    } else {
        error
    }
}

fn refuse_outside_validity(verified: &Verified, prepared_at: i64) -> Result<()> {
    let outside = verified
        .collateral
        .iter()
        .find(|piece| !within_validity(piece, prepared_at));
    match outside {
        Some(piece) => Err(AttestationError::CertChainError(format!(
            "{} is outside its validity or below its version floor at the preparation time",
            piece.name
        ))),
        None => Ok(()),
    }
}

/// Current, through its nextUpdate inclusive (QVL's `expirationDate >
/// nextUpdate` is expired), and not below its version floor.
fn within_validity(piece: &CollateralUsed, prepared_at: i64) -> bool {
    let through_end = piece.next_update.is_some_and(|end| prepared_at <= end);
    piece.current && through_end && piece.acceptable()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collateral::Source;

    fn piece(next_update: Option<i64>, current: bool) -> CollateralUsed {
        CollateralUsed {
            name: "tcb-info 00a06d080000".into(),
            from: Source::Held,
            version: Some(20),
            next_update,
            current,
            stale: false,
            floor: Some(20),
        }
    }

    #[test]
    fn validity_ends_at_next_update_inclusive() {
        let end = 1_000;
        assert!(within_validity(&piece(Some(end), true), end - 1));
        assert!(within_validity(&piece(Some(end), true), end));
        assert!(!within_validity(&piece(Some(end), true), end + 1));
        assert!(!within_validity(&piece(Some(end), false), end));
        assert!(!within_validity(&piece(None, true), end));
    }

    #[test]
    fn a_piece_below_its_version_floor_is_outside() {
        let below = CollateralUsed {
            floor: Some(21),
            ..piece(Some(1_000), true)
        };
        assert!(!within_validity(&below, 1_000));
    }
}

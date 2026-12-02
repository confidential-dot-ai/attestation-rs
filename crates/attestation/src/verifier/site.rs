//! Site mode: TDX evidence verified against a site's generation of vendor
//! objects at its preparation time.

use super::{gpu, parse_envelope};
use crate::platforms::tdx::site::apply_site_grade;
use crate::{
    collateral, AttestationError, AttestationEvidence, CollateralUsed, Context, HeldResponse,
    PlatformType, Policies, Result, Verified, Verifier,
};

/// A site's generation: the vendor objects prepared for the site, held once
/// and shared by every verification against it, and their preparation time.
pub struct SiteSelection {
    ctx: Context,
    prepared_at: i64,
}

impl SiteSelection {
    /// `objects`, all judged at `prepared_at` (Unix seconds). A time outside
    /// years 1-9999 is [`AttestationError::InvalidParams`].
    pub fn new(objects: impl IntoIterator<Item = HeldResponse>, prepared_at: i64) -> Result<Self> {
        Ok(Self {
            ctx: Context::held(objects).at(prepared_at)?,
            prepared_at,
        })
    }
}

/// Verify bare-metal TDX evidence, and the NVIDIA GPU evidence it carries,
/// against a site's generation, `selection`, at its preparation time. Its
/// objects are the four Intel objects for the quote and, for GPU evidence,
/// NVIDIA's RIMs and certificate status, which are verified locally
/// ([`Context::with_local_gpu_verification`]). Every object is verified anew.
/// Besides the caller's policies: the Intel grades must be UpToDate, and
/// every object current through its nextUpdate, as Intel's QVL judges it,
/// and not below its version floor; anything else is an error.
pub async fn verify_with_site_selection(
    evidence_json: &[u8],
    policies: &Policies,
    selection: &SiteSelection,
) -> Result<Verified> {
    let envelope = parse_envelope(evidence_json)?;
    refuse_outside_site_mode(&envelope, policies)?;
    let prepared_at = selection.prepared_at;
    let verifier = Verifier::new(gpu::for_site(selection.ctx.sharing_held(), &envelope)?);
    let store = verifier
        .context()
        .store()
        .view(Vec::new(), &policies.floors, false);
    let mut verified = verifier
        .verify_envelope(envelope, policies, &store)
        .await
        .map_err(missing_from_generation)?;
    apply_site_grade(&mut verified.platform)?;
    refuse_outside_validity(&verified, prepared_at)?;
    Ok(verified)
}

/// Site mode takes production TDX evidence without collateral of its own,
/// under the shipped version floors and the default GPU device policy.
fn refuse_outside_site_mode(envelope: &AttestationEvidence, policies: &Policies) -> Result<()> {
    if envelope.platform != PlatformType::Tdx {
        return Err(AttestationError::PlatformNotAllowed(
            envelope.platform.to_string(),
        ));
    }
    if !envelope.collateral.is_empty() {
        return Err(AttestationError::InvalidParams(
            "evidence must omit attached collateral in site mode".into(),
        ));
    }
    let params = policies
        .tdx
        .as_ref()
        .ok_or_else(|| AttestationError::PlatformNotAllowed("tdx".into()))?;
    if params.allow_debug
        || policies
            .floors
            .lowers(&collateral::VersionFloors::default())
    {
        return Err(AttestationError::InvalidParams(
            "site mode requires production mode and the shipped version floors".into(),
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

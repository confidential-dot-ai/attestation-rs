//! Site mode: TDX evidence verified against a site's generation of vendor
//! objects at its preparation time.

use super::{gpu, parse_envelope};
use crate::platforms::tdx::site::apply_site_grade;
use crate::{
    collateral, AttestationError, AttestationEvidence, CollateralUsed, Context, HeldResponse,
    PlatformType, Policies, Result, Verified, Verifier,
};

/// Verify bare-metal TDX evidence, and the NVIDIA GPU evidence it carries,
/// against a site's generation: the vendor objects prepared for the site, all
/// judged at their preparation time `prepared_at` (Unix seconds). The objects
/// are the four Intel objects for the quote and, for GPU evidence, NVIDIA's
/// RIMs and certificate status, which are verified locally
/// ([`Context::with_local_gpu_verification`]). Besides the caller's policies:
/// the Intel grades must be UpToDate, every Intel object current and strictly
/// before its nextUpdate, and every NVIDIA object within its own validity.
pub async fn verify_with_site_selection(
    evidence_json: &[u8],
    policies: &Policies,
    responses: impl IntoIterator<Item = HeldResponse>,
    prepared_at: i64,
) -> Result<Verified> {
    let envelope = parse_envelope(evidence_json)?;
    refuse_outside_site_mode(&envelope, policies)?;
    let verifier = Verifier::new(site_context(&envelope, responses, prepared_at)?);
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
/// under the shipped version floors.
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
    Ok(())
}

/// Only the generation's objects, at its preparation time, with GPU evidence
/// verified locally.
fn site_context(
    envelope: &AttestationEvidence,
    responses: impl IntoIterator<Item = HeldResponse>,
    prepared_at: i64,
) -> Result<Context> {
    let ctx = Context::held(responses).at(prepared_at)?;
    gpu::for_site(ctx, envelope)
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
            "{} is outside its validity at the preparation time",
            piece.name
        ))),
        None => Ok(()),
    }
}

/// An Intel object is current and strictly before its nextUpdate; an NVIDIA
/// object is current, its validity ending inclusively.
fn within_validity(piece: &CollateralUsed, prepared_at: i64) -> bool {
    let before_intel_end = || piece.next_update.is_some_and(|end| prepared_at < end);
    piece.current && (gpu::is_site_collateral(piece) || before_intel_end())
}

#[cfg(all(test, feature = "nvidia-gpu"))]
mod tests {
    use super::*;
    use crate::collateral::Source;

    fn piece(name: &str, next_update: Option<i64>, current: bool) -> CollateralUsed {
        CollateralUsed {
            name: name.into(),
            from: Source::Held,
            version: None,
            next_update,
            current,
            stale: false,
            floor: None,
        }
    }

    #[test]
    fn intel_validity_ends_before_next_update_and_nvidia_validity_at_it() {
        let (intel, end) = ("tcb-info 00a06d080000", 1_000);
        let status = format!("https://ocsp.ndis.nvidia.com#cert-id={}", "0".repeat(64));
        assert!(within_validity(&piece(intel, Some(end), true), end - 1));
        assert!(!within_validity(&piece(intel, Some(end), true), end));
        assert!(!within_validity(&piece(intel, None, true), end));
        assert!(within_validity(&piece(&status, Some(end), true), end));
        assert!(!within_validity(&piece(&status, Some(end), false), end + 1));
    }
}

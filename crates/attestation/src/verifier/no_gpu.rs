//! Without the `nvidia-gpu` feature an envelope carrying a GPU bundle is refused.

use crate::{
    collateral, AttestationError, AttestationEvidence, CollateralUsed, Context, HeldResponse,
    PlatformResult, Policies, Result, Verified,
};

pub(super) fn check_request(envelope: &AttestationEvidence, _policies: &Policies) -> Result<()> {
    refuse_gpu_bundle(envelope)
}

pub(super) fn check_attach(envelope: &AttestationEvidence, _report_data: &[u8]) -> Result<()> {
    refuse_gpu_bundle(envelope)
}

fn refuse_gpu_bundle(envelope: &AttestationEvidence) -> Result<()> {
    if envelope.nvidia_gpu.is_some() {
        return Err(AttestationError::PlatformNotEnabled("nvidia-gpu".into()));
    }
    Ok(())
}

pub(super) async fn verified(
    _ctx: &Context,
    platform: PlatformResult,
    used: Vec<CollateralUsed>,
    _bundle: Option<serde_json::Value>,
    _policies: &Policies,
    _store: &collateral::Store,
    _now: i64,
) -> Result<Verified> {
    Ok(Verified {
        platform,
        collateral: used,
    })
}

#[cfg(any(feature = "tdx", feature = "snp"))]
pub(super) fn for_site(ctx: Context, _envelope: &AttestationEvidence) -> Result<Context> {
    Ok(ctx)
}

#[cfg(any(feature = "tdx", feature = "snp"))]
pub(super) fn check_site_policy(_policies: &Policies) -> Result<()> {
    Ok(())
}

pub(super) async fn gather(
    _envelope: &AttestationEvidence,
    _report_data: &[u8],
    store: &collateral::Store,
    _now: i64,
) -> Result<Vec<HeldResponse>> {
    Ok(store.used())
}

pub(super) fn gathered_so_far(store: &collateral::Store) -> Vec<HeldResponse> {
    store.used()
}

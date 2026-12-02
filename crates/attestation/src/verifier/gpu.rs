//! The NVIDIA GPU bundle an envelope may carry, verified next to its CPU evidence.

use crate::{
    collateral, platforms, AttestationError, AttestationEvidence, CollateralUsed, HeldResponse,
    NvidiaGpuEvidenceBundle, NvidiaGpuParams, PlatformResult, PlatformType, Policies, Result,
    Verified,
};

pub(super) fn check_request(envelope: &AttestationEvidence, policies: &Policies) -> Result<()> {
    match (&envelope.nvidia_gpu, &policies.gpu) {
        (None, None) => Ok(()),
        (Some(_), None) => Err(AttestationError::PlatformNotAllowed("nvidia-gpu".into())),
        (None, Some(params)) if params.required => Err(AttestationError::NvidiaGpuRequired),
        (None, Some(params)) => check_nonce_is_report_data(envelope.platform, params, policies),
        (Some(bundle), Some(params)) => {
            platforms::nvidia_gpu::verify::check_preconditions(bundle, params)?;
            check_nonce_is_report_data(envelope.platform, params, policies)
        }
    }
}

// INVARIANT: the GPU nonce is the CPU report data, so one challenge binds both.
fn check_nonce_is_report_data(
    platform: PlatformType,
    params: &NvidiaGpuParams,
    policies: &Policies,
) -> Result<()> {
    let Some(user_nonce) = params.user_nonce.as_deref() else {
        return Ok(());
    };
    let report_data = policies
        .report_data(platform)
        .ok_or(AttestationError::NvidiaGpuReportDataRequired)?;
    if report_data != user_nonce {
        return Err(AttestationError::InvalidParams(
            "the GPU user_nonce differs from the platform report_data".into(),
        ));
    }
    Ok(())
}

pub(super) async fn verified(
    platform: PlatformResult,
    mut used: Vec<CollateralUsed>,
    bundle: Option<NvidiaGpuEvidenceBundle>,
    policies: &Policies,
    store: &collateral::Store,
    now: i64,
) -> Result<Verified> {
    let (Some(bundle), Some(params)) = (bundle, &policies.gpu) else {
        return Ok(Verified {
            platform,
            gpu: None,
            collateral: used,
        });
    };
    let (collateral, jwks) =
        platforms::nvidia_gpu::gather_bundle(&bundle, params, store, now).await?;
    let gpu = platforms::nvidia_gpu::verify_bundle(&bundle, params, &collateral, now)?;
    used.push(jwks);
    Ok(Verified {
        platform,
        gpu: Some(gpu),
        collateral: used,
    })
}

pub(super) async fn gather(
    envelope: &AttestationEvidence,
    report_data: &[u8],
    store: &collateral::Store,
    now: i64,
) -> Result<Vec<HeldResponse>> {
    let Some(bundle) = &envelope.nvidia_gpu else {
        return Ok(store.used());
    };
    let params = NvidiaGpuParams {
        user_nonce: Some(report_data.to_vec()),
        ..Default::default()
    };
    let (set, _) = platforms::nvidia_gpu::gather_bundle(bundle, &params, store, now).await?;
    let jwks_url = store.nras_jwks_url()?;
    let mut used = store.used();
    for (url, body, _) in &mut used {
        if *url == jwks_url {
            *body = platforms::nvidia_gpu::verify::keys_used(body, &set);
        }
    }
    Ok(used)
}

// INVARIANT: an incomplete GPU signing key set is never attached.
pub(super) fn gathered_so_far(store: &collateral::Store) -> Vec<HeldResponse> {
    let mut used = store.used();
    if let Ok(url) = store.nras_jwks_url() {
        used.retain(|(u, ..)| *u != url);
    }
    used
}

//! Dispatch on platform type: each platform's verifier, run on its own evidence.

#[cfg(any(feature = "snp", feature = "tdx"))]
use crate::platforms;
use crate::{
    collateral, AttestationError, CollateralUsed, Platform, PlatformResult, PlatformType, Policies,
    Result, Verifier,
};

impl Verifier {
    #[allow(unused_variables)]
    pub(crate) async fn verify_platform(
        &self,
        store: &collateral::Store,
        platform: PlatformType,
        evidence: serde_json::Value,
        policies: &Policies,
        now: i64,
    ) -> Result<(PlatformResult, Vec<CollateralUsed>)> {
        match platform {
            #[cfg(feature = "snp")]
            PlatformType::Snp => {
                run::<platforms::snp::Snp>(evidence, policies.snp.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::Snp(r), p))
            }
            #[cfg(feature = "tdx")]
            PlatformType::Tdx => {
                run::<platforms::tdx::Tdx>(evidence, policies.tdx.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::Tdx(r), p))
            }
            #[cfg(feature = "az-snp")]
            PlatformType::AzSnp => {
                run::<platforms::az_snp::AzSnp>(evidence, policies.az_snp.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::AzSnp(r), p))
            }
            #[cfg(feature = "az-tdx")]
            PlatformType::AzTdx => {
                run::<platforms::az_tdx::AzTdx>(evidence, policies.az_tdx.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::AzTdx(r), p))
            }
            #[cfg(feature = "gcp-snp")]
            PlatformType::GcpSnp => {
                run::<platforms::gcp_snp::GcpSnp>(evidence, policies.gcp_snp.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::GcpSnp(r), p))
            }
            #[cfg(feature = "gcp-tdx")]
            PlatformType::GcpTdx => {
                run::<platforms::gcp_tdx::GcpTdx>(evidence, policies.gcp_tdx.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::GcpTdx(r), p))
            }
            #[cfg(feature = "dstack")]
            PlatformType::Dstack => {
                run::<platforms::dstack::Dstack>(evidence, policies.dstack.as_ref(), store, now)
                    .await
                    .map(|(r, p)| (PlatformResult::Dstack(r), p))
            }
            #[cfg(not(all(
                feature = "snp",
                feature = "tdx",
                feature = "az-snp",
                feature = "az-tdx",
                feature = "gcp-snp",
                feature = "gcp-tdx",
                feature = "dstack"
            )))]
            other => Err(AttestationError::PlatformNotEnabled(other.to_string())),
        }
    }
}

/// Run one platform: refuse it when the caller gave no params for it, decode
/// its evidence, check the params, gather its collateral and verify, all at
/// `now`.
#[allow(dead_code)]
async fn run<P: Platform>(
    evidence: serde_json::Value,
    params: Option<&P::Params>,
    store: &collateral::Store,
    now: i64,
) -> Result<(P::Result, Vec<CollateralUsed>)> {
    let params = params.ok_or_else(|| AttestationError::PlatformNotAllowed(P::KIND.to_string()))?;
    let evidence: P::Evidence = serde_json::from_value(evidence)
        .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?;
    P::validate(params)?;
    P::gather_and_evaluate(&evidence, params, store, now).await
}

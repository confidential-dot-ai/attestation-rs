//! Evidence generation inside a TEE: detecting the platform and attesting.

use std::future::Future;
use std::sync::OnceLock;

use futures_util::future::BoxFuture;
use serde::Serialize;

#[cfg(feature = "nvidia-gpu-attest")]
use crate::types;
#[cfg(doc)]
use crate::Verifier;
use crate::{platforms, AttestationError, AttestationEvidence, PlatformType, Result};

pub(crate) type EvidenceFuture<'a> = BoxFuture<'a, Result<serde_json::Value>>;

pub(crate) trait Attester: Sync {
    fn platform(&self) -> PlatformType;
    fn is_available(&self) -> bool;
    fn evidence<'a>(&self, report_data: &'a [u8], options: &'a AttestOptions)
        -> EvidenceFuture<'a>;
    /// Evidence for a site verifier, which holds the collateral itself.
    fn site_evidence<'a>(
        &self,
        report_data: &'a [u8],
        options: &'a AttestOptions,
    ) -> EvidenceFuture<'a> {
        self.evidence(report_data, options)
    }
}

// INVARIANT: in detection order; a cloud overlay or dstack precedes the bare metal under it.
const ATTESTERS: &[&dyn Attester] = &[
    #[cfg(feature = "az-tdx")]
    &platforms::az_tdx::AzTdx,
    #[cfg(feature = "az-snp")]
    &platforms::az_snp::AzSnp,
    #[cfg(feature = "gcp-tdx")]
    &platforms::gcp_tdx::GcpTdx,
    #[cfg(feature = "gcp-snp")]
    &platforms::gcp_snp::GcpSnp,
    #[cfg(feature = "dstack")]
    &platforms::dstack::Dstack,
    #[cfg(feature = "tdx")]
    &platforms::tdx::Tdx,
    #[cfg(feature = "snp")]
    &platforms::snp::Snp,
];

pub(crate) fn json_value<'a, E: Serialize>(
    evidence: impl Future<Output = Result<E>> + Send + 'a,
) -> EvidenceFuture<'a> {
    Box::pin(async move {
        serde_json::to_value(&evidence.await?)
            .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
    })
}

/// Detect the current TEE platform.
/// Checks Azure variants first (they also have bare-metal device paths),
/// then bare-metal variants.
///
/// # Detection ordering invariant
///
/// Cloud-overlay platforms (Azure, GCP) are checked before their bare-metal
/// counterparts because they share the same underlying hardware device paths.
/// On a GCP Confidential VM, both `gcp-snp` and `snp` detection would succeed;
/// `gcp-snp` must win to produce the correct envelope tag.
///
/// Order: `az-tdx` → `az-snp` → `gcp-tdx` → `gcp-snp` → `dstack` → `tdx` → `snp`
///
/// The result is memoized: the underlying hardware probes (which open a vTPM
/// context on vTPM-backed platforms) run once for the process, so callers on
/// hot paths — `/health` probes, `/attest`, `/platform` — do not re-probe the
/// device on every request.
pub fn detect() -> Result<PlatformType> {
    // OnceLock holds Option: Some(platform) on detection, None when no platform
    // is present. Both outcomes are static for the process — hardware does not
    // appear or vanish at runtime — so caching either is sound. (Result is not
    // cached directly because AttestationError is not Clone.)
    static DETECTED: OnceLock<Option<PlatformType>> = OnceLock::new();
    match DETECTED.get_or_init(|| detect_uncached().ok()) {
        Some(platform) => Ok(*platform),
        None => Err(AttestationError::NoPlatformDetected),
    }
}

/// Probe the hardware for the current TEE platform. Uncached; [`detect`] wraps
/// this with process-lifetime memoization.
fn detect_uncached() -> Result<PlatformType> {
    ATTESTERS
        .iter()
        .find(|attester| attester.is_available())
        .map(|attester| attester.platform())
        .ok_or(AttestationError::NoPlatformDetected)
}

fn attester(platform: PlatformType) -> Result<&'static dyn Attester> {
    ATTESTERS
        .iter()
        .copied()
        .find(|attester| attester.platform() == platform)
        .ok_or_else(|| AttestationError::PlatformNotEnabled(platform.to_string()))
}

/// Platform-specific attestation options.
///
/// Pass to [`attest`] to control quote generation behavior.
/// Non-TDX platforms ignore TDX-specific fields.
#[derive(Debug, Clone, Default)]
pub struct AttestOptions {
    /// TDX quote generation method. Only used for TDX-based platforms
    /// (Tdx, AzTdx, GcpTdx). Ignored for SNP platforms.
    pub tdx_quote_method: platforms::tdx::attest::TdxQuoteMethod,
}

/// Generate attestation evidence and wrap it in a self-describing envelope.
///
/// Returns JSON bytes containing an [`AttestationEvidence`] envelope with
/// the platform tag and platform-specific evidence payload. This call does not
/// attach collateral; use [`Verifier::attach_collateral`] on the returned bytes
/// when the recipient needs it.
///
/// Pass `AttestOptions::default()` for standard behavior (auto-detects the
/// fastest available quote method for TDX platforms).
pub async fn attest(
    platform: PlatformType,
    report_data: &[u8],
    options: &AttestOptions,
) -> Result<Vec<u8>> {
    let evidence = attester(platform)?.evidence(report_data, options).await?;
    to_bytes(&envelope(platform, evidence))
}

/// As [`attest`], for a verifier that holds a site's generation: SEV-SNP
/// evidence is the bare report, without the certificates the host supplies.
pub async fn attest_for_site(
    platform: PlatformType,
    report_data: &[u8],
    options: &AttestOptions,
) -> Result<Vec<u8>> {
    let evidence = attester(platform)?
        .site_evidence(report_data, options)
        .await?;
    to_bytes(&envelope(platform, evidence))
}

/// Attest a CPU TEE quote and an attached NVIDIA GPU bundle in one shot.
///
/// Returns a self-describing envelope where the CPU TEE `report_data` carries
/// `user_nonce` directly and the `nvidia_gpu` field carries SPDM evidence for
/// every CC GPU on the host.
#[cfg(feature = "nvidia-gpu-attest")]
pub async fn attest_with_nvidia_gpu(
    platform: PlatformType,
    user_nonce: &[u8],
    options: &AttestOptions,
) -> Result<Vec<u8>> {
    let cpu = attester(platform)?.evidence(user_nonce, options);
    with_nvidia_gpu(platform, user_nonce, cpu).await
}

/// As [`attest_with_nvidia_gpu`], with the CPU evidence of [`attest_for_site`].
#[cfg(feature = "nvidia-gpu-attest")]
pub async fn attest_for_site_with_nvidia_gpu(
    platform: PlatformType,
    user_nonce: &[u8],
    options: &AttestOptions,
) -> Result<Vec<u8>> {
    let cpu = attester(platform)?.site_evidence(user_nonce, options);
    with_nvidia_gpu(platform, user_nonce, cpu).await
}

/// The envelope of the CPU evidence `cpu` yields and the GPU bundle for `user_nonce`.
#[cfg(feature = "nvidia-gpu-attest")]
async fn with_nvidia_gpu(
    platform: PlatformType,
    user_nonce: &[u8],
    cpu: EvidenceFuture<'_>,
) -> Result<Vec<u8>> {
    // The verifier's minimum, so callers cannot produce evidence it rejects.
    platforms::nvidia_gpu::check_user_nonce_len(user_nonce)?;
    let mut envelope = envelope(platform, cpu.await?);
    let bundle = platforms::nvidia_gpu::attest::collect_bundle(
        user_nonce,
        types::NvidiaGpuBinding::default(),
    )
    .await?;
    envelope.nvidia_gpu = Some(bundle);
    to_bytes(&envelope)
}

fn envelope(platform: PlatformType, evidence: serde_json::Value) -> AttestationEvidence {
    AttestationEvidence {
        platform,
        evidence,
        nvidia_gpu: None,
        collateral: Vec::new(),
    }
}

fn to_bytes(envelope: &AttestationEvidence) -> Result<Vec<u8>> {
    serde_json::to_vec(envelope).map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StockOnly;

    impl Attester for StockOnly {
        fn platform(&self) -> PlatformType {
            PlatformType::Tdx
        }

        fn is_available(&self) -> bool {
            true
        }

        fn evidence<'a>(&self, report_data: &'a [u8], _: &'a AttestOptions) -> EvidenceFuture<'a> {
            json_value(async move { Ok(report_data.to_vec()) })
        }
    }

    #[tokio::test]
    async fn a_platform_without_its_own_site_evidence_gives_its_stock_evidence() {
        let options = AttestOptions::default();
        let site = StockOnly.site_evidence(b"nonce", &options).await.unwrap();
        assert_eq!(site, StockOnly.evidence(b"nonce", &options).await.unwrap());
    }

    #[cfg(feature = "nvidia-gpu-attest")]
    #[tokio::test]
    async fn a_short_gpu_nonce_is_refused_before_any_cpu_evidence_is_collected() {
        let cpu: EvidenceFuture<'_> = Box::pin(async { panic!("CPU evidence was collected") });
        assert!(with_nvidia_gpu(PlatformType::Snp, b"short", cpu)
            .await
            .is_err());
    }
}

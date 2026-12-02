//! Evidence generation inside a TEE: detecting the platform and attesting.

use std::sync::OnceLock;

#[cfg(feature = "nvidia-gpu-attest")]
use crate::types;
#[cfg(doc)]
use crate::Verifier;
use crate::{platforms, AttestationError, AttestationEvidence, PlatformType, Result};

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
#[cfg(all(feature = "attest", target_os = "linux"))]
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
#[cfg(all(feature = "attest", target_os = "linux"))]
fn detect_uncached() -> Result<PlatformType> {
    #[cfg(feature = "az-tdx")]
    if platforms::az_tdx::attest::is_available() {
        return Ok(PlatformType::AzTdx);
    }

    #[cfg(feature = "az-snp")]
    if platforms::az_snp::attest::is_available() {
        return Ok(PlatformType::AzSnp);
    }

    #[cfg(feature = "gcp-tdx")]
    if platforms::gcp_tdx::attest::is_available() {
        return Ok(PlatformType::GcpTdx);
    }

    #[cfg(feature = "gcp-snp")]
    if platforms::gcp_snp::attest::is_available() {
        return Ok(PlatformType::GcpSnp);
    }

    // Check dstack before bare-metal TDX — on Phala CVM both may exist
    // but dstack is the correct interface for quote generation.
    #[cfg(feature = "dstack")]
    if platforms::dstack::attest::is_available() {
        return Ok(PlatformType::Dstack);
    }

    #[cfg(feature = "tdx")]
    if platforms::tdx::attest::is_available() {
        return Ok(PlatformType::Tdx);
    }

    #[cfg(feature = "snp")]
    if platforms::snp::attest::is_available() {
        return Ok(PlatformType::Snp);
    }

    Err(AttestationError::NoPlatformDetected)
}

/// Platform-specific attestation options.
///
/// Pass to [`attest`] to control quote generation behavior.
/// Non-TDX platforms ignore TDX-specific fields.
#[cfg(all(feature = "attest", target_os = "linux"))]
#[derive(Debug, Clone, Default)]
pub struct AttestOptions {
    /// TDX quote generation method. Only used for TDX-based platforms
    /// (Tdx, AzTdx, GcpTdx). Ignored for SNP platforms.
    #[cfg(feature = "tdx")]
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
#[cfg(all(feature = "attest", target_os = "linux"))]
pub async fn attest(
    platform: PlatformType,
    report_data: &[u8],
    options: &AttestOptions,
) -> Result<Vec<u8>> {
    let evidence_value = match platform {
        #[cfg(feature = "snp")]
        PlatformType::Snp => {
            let evidence = platforms::snp::attest::generate_evidence(report_data).await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
        }
        #[cfg(feature = "tdx")]
        PlatformType::Tdx => {
            let evidence = platforms::tdx::attest::generate_evidence_with(
                report_data,
                options.tdx_quote_method,
            )
            .await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
        }
        #[cfg(feature = "az-snp")]
        PlatformType::AzSnp => {
            let evidence = platforms::az_snp::attest::generate_evidence(report_data).await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
        }
        #[cfg(feature = "az-tdx")]
        PlatformType::AzTdx => {
            let evidence = platforms::az_tdx::attest::generate_evidence_with(
                report_data,
                options.tdx_quote_method,
            )
            .await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
        }
        #[cfg(feature = "gcp-snp")]
        PlatformType::GcpSnp => {
            let evidence = platforms::gcp_snp::attest::generate_evidence(report_data).await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
        }
        #[cfg(feature = "gcp-tdx")]
        PlatformType::GcpTdx => {
            let evidence = platforms::gcp_tdx::attest::generate_evidence_with(
                report_data,
                options.tdx_quote_method,
            )
            .await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
        }
        #[cfg(feature = "dstack")]
        PlatformType::Dstack => {
            let evidence = platforms::dstack::attest::generate_evidence(report_data).await?;
            serde_json::to_value(&evidence)
                .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?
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
        other => return Err(AttestationError::PlatformNotEnabled(other.to_string())),
    };

    let envelope = AttestationEvidence {
        platform,
        evidence: evidence_value,
        nvidia_gpu: None,
        collateral: Vec::new(),
    };

    serde_json::to_vec(&envelope).map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
}

/// Attest a CPU TEE quote and an attached NVIDIA GPU bundle in one shot.
///
/// Returns a self-describing envelope where the CPU TEE `report_data` carries
/// `user_nonce` directly and the `nvidia_gpu` field carries SPDM evidence for
/// every CC GPU on the host.
#[cfg(all(feature = "nvidia-gpu-attest", feature = "attest", target_os = "linux"))]
pub async fn attest_with_nvidia_gpu(
    platform: PlatformType,
    user_nonce: &[u8],
    options: &AttestOptions,
) -> Result<Vec<u8>> {
    // Enforce the same minimum nonce length the verifier requires so callers
    // can't produce evidence their own verifier will reject.
    platforms::nvidia_gpu::check_user_nonce_len(user_nonce)?;
    let cpu_envelope_bytes = attest(platform, user_nonce, options).await?;
    let mut envelope: AttestationEvidence = serde_json::from_slice(&cpu_envelope_bytes)
        .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))?;
    let bundle = platforms::nvidia_gpu::attest::collect_bundle(
        user_nonce,
        types::NvidiaGpuBinding::default(),
    )
    .await?;
    envelope.nvidia_gpu = Some(bundle);
    serde_json::to_vec(&envelope).map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
}

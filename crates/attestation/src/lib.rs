//! Unified TEE attestation evidence generation and verification.
//!
//! This library provides a single interface for generating and verifying
//! attestation evidence across multiple Trusted Execution Environment (TEE)
//! platforms: AMD SEV-SNP, Intel TDX, Azure SEV-SNP (vTPM), Azure TDX (vTPM),
//! GCP SEV-SNP (bare-metal), and GCP TDX (bare-metal).
//!
//! # Platform Support
//!
//! Each platform can be individually enabled via cargo features:
//! `snp`, `tdx`, `az-snp`, `az-tdx`, `gcp-snp`, `gcp-tdx` (all on by default).
//! Evidence generation requires the `attest` feature and Linux with TEE hardware.
//!
//! # Quick Start
//!
//! **Verifier** (any machine, including WASM): say which platforms you accept
//! and what each must satisfy.
//! ```no_run
//! # #[cfg(feature = "tdx")]
//! # mod example {
//! use attestation::{Policies, TdxParams};
//!
//! async fn check(evidence: &[u8], nonce: &[u8], mrtd: [u8; 48])
//!     -> attestation::Result<attestation::Verified>
//! {
//!     let policies = Policies {
//!         tdx: Some(TdxParams {
//!             report_data: Some(nonce.to_vec()),
//!             mrtd: Some(vec![mrtd]),
//!             ..Default::default()
//!         }),
//!         ..Default::default()
//!     };
//!     attestation::verify(evidence, &policies).await
//! }
//! # }
//! ```
//!
//! `Ok` means the evidence is genuine and every rule held. An `Err` means it
//! could not be verified (malformed, not genuine, platform not allowed,
//! invalid params), collateral could not be fetched
//! ([`AttestationError::CollateralUnavailable`], retryable), or it broke a
//! rule — a mismatch, debug, a TCB status not accepted
//! ([`AttestationError::PolicyRejected`], carrying the result and the rules
//! it broke). [`Verifier::evaluate`] returns that result as a value instead,
//! for reports.
//!
//! **Attester** (inside TEE, with `attest` feature):
//! ```rust,ignore
//! let platform = attestation::detect()?;
//! let evidence_json = attestation::attest(platform, b"nonce", &attestation::AttestOptions::default()).await?;
//! ```

#[cfg(all(feature = "test-vendor", not(debug_assertions)))]
compile_error!("the test-vendor feature is for tests and must not be built in release");

#[cfg(all(feature = "attest", target_os = "linux"))]
mod attest;
pub mod collateral;
pub mod context;
pub mod error;
pub mod platform;
pub mod platforms;
pub mod runtime_measurement;
pub mod types;
pub mod utils;
mod verifier;

#[cfg(all(test, any(feature = "snp", feature = "tdx")))]
mod testing;

#[cfg(all(
    test,
    feature = "tdx",
    feature = "snp",
    feature = "gcp-tdx",
    feature = "gcp-snp"
))]
mod attached_tests;

#[cfg(all(feature = "attest", target_os = "linux"))]
pub use attest::{attest, attest_for_site, detect, AttestOptions};
#[cfg(all(feature = "nvidia-gpu-attest", feature = "attest", target_os = "linux"))]
pub use attest::{attest_for_site_with_nvidia_gpu, attest_with_nvidia_gpu};
pub use collateral::CollateralUsed;
pub use context::{Context, HeldResponse};
pub use error::{AttestationError, Result};
pub use platform::{Platform, PlatformResult, Policies, Verified};
#[cfg(feature = "az-snp")]
pub use platforms::az_snp::{AzSnp, AzSnpParams, AzSnpResult};
#[cfg(feature = "az-tdx")]
pub use platforms::az_tdx::{AzTdx, AzTdxParams, AzTdxResult};
#[cfg(feature = "dstack")]
pub use platforms::dstack::{Dstack, DstackParams, DstackResult};
#[cfg(feature = "gcp-snp")]
pub use platforms::gcp_snp::{GcpSnp, GcpSnpParams, GcpSnpResult};
#[cfg(feature = "gcp-tdx")]
pub use platforms::gcp_tdx::{GcpTdx, GcpTdxParams, GcpTdxResult};
#[cfg(feature = "snp")]
pub use platforms::snp::{
    site::check_selected_snp_collateral, Snp, SnpFamilyFloors, SnpParams, SnpResult, SnpSiteFloors,
};
#[cfg(all(feature = "attest", feature = "tdx", target_os = "linux"))]
pub use platforms::tdx::attest::TdxQuoteMethod;
#[cfg(feature = "tdx")]
pub use platforms::tdx::{verify::check_selected_tdx_collateral, Tdx, TdxParams, TdxResult};
pub use types::*;
#[cfg(any(feature = "tdx", feature = "snp"))]
pub use verifier::{
    evaluate_with_site_selection, verify_attached_current, verify_with_site_selection,
    SiteSelection,
};
#[cfg(feature = "snp")]
pub use verifier::{verify_attached_current_snp_registers, UngroundedRegisters};
pub use verifier::{Verifier, MAX_EVIDENCE_SIZE};

/// Verify attestation evidence from a self-describing JSON envelope, and
/// accept it only if it passed every rule in `policies`.
///
/// Collateral comes from one store shared by every call in the process,
/// which fetches each piece from its vendor once and keeps it.
///
/// # Errors
///
/// See [`Verifier::verify`].
pub async fn verify(evidence_json: &[u8], policies: &Policies) -> Result<Verified> {
    static SHARED: std::sync::OnceLock<Verifier> = std::sync::OnceLock::new();
    SHARED
        .get_or_init(Verifier::default)
        .verify(evidence_json, policies)
        .await
}

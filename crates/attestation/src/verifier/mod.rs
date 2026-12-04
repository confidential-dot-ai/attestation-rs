//! Verifying evidence envelopes against the caller's policies.

mod attach;
mod envelope;
#[cfg(feature = "nvidia-gpu")]
mod gpu;
#[cfg(not(feature = "nvidia-gpu"))]
#[path = "no_gpu.rs"]
mod gpu;
#[cfg(any(feature = "tdx", feature = "snp"))]
mod site;
#[cfg(all(test, feature = "tdx"))]
mod tests;

use envelope::parse_envelope;
pub use envelope::MAX_EVIDENCE_SIZE;
#[cfg(any(feature = "tdx", feature = "snp"))]
pub use site::{evaluate_with_site_selection, verify_with_site_selection, SiteSelection};

#[cfg(doc)]
use crate::{AttestationError, AttestationEvidence, Platform};
use crate::{Context, Policies, Result, Verified};

/// Reusable verifier: reads the envelope's platform, takes that platform's
/// params from [`Policies`], and runs its [`Platform::evaluate`].
///
/// Construct once (e.g. at service startup), store, and call `.verify()`
/// for each request: it answers `Ok` only for evidence that passed.
///
/// ```rust,ignore
/// let verifier = Verifier::new(Context::new());
/// let verified = verifier.verify(&evidence_json, &policies).await?;
/// ```
pub struct Verifier {
    ctx: Context,
}

impl Verifier {
    #[must_use]
    pub fn new(ctx: Context) -> Self {
        Self { ctx }
    }

    /// The context passed to every platform verifier: its collateral store
    /// and evaluation time.
    pub fn context(&self) -> &Context {
        &self.ctx
    }

    /// Verify attestation evidence from a self-describing JSON envelope, and
    /// accept it only if it passed every rule in `policies`.
    ///
    /// The evidence JSON must be an [`AttestationEvidence`] envelope. Its
    /// `platform` picks the verifier, and only platforms with params in
    /// `policies` are accepted.
    ///
    /// # Errors
    ///
    /// [`AttestationError::PolicyRejected`] for genuine evidence that broke a
    /// rule, with the whole answer and the rules it broke; and every error of
    /// [`Self::evaluate`].
    pub async fn verify(&self, evidence_json: &[u8], policies: &Policies) -> Result<Verified> {
        self.evaluate(evidence_json, policies).await?.accept()
    }

    /// Verify the evidence and evaluate every rule in `policies`, as
    /// [`Self::verify`] does, but answer `Ok` for genuine evidence whatever
    /// the rules said. For reports: `Ok` here is not an acceptance decision;
    /// read [`Verified::passed`], or use [`Self::verify`].
    ///
    /// # Errors
    ///
    /// Evidence too large or malformed, a platform not compiled in or not in
    /// `policies`, invalid params, evidence that is not genuine, or
    /// collateral that could not be fetched.
    pub async fn evaluate(&self, evidence_json: &[u8], policies: &Policies) -> Result<Verified> {
        let envelope = parse_envelope(evidence_json)?;
        let store = self
            .ctx
            .store()
            .view(envelope.held_collateral(), &policies.floors, false);
        self.verify_envelope(envelope, policies, &store).await
    }

    /// As [`Self::verify`] with only attached, held or in-memory collateral;
    /// anything else is [`AttestationError::CollateralUnavailable`]. So is a
    /// copy that does not pass, unless `keep_failing` (for evidence from
    /// [`Self::attach_all_collateral`]: as [`Self::verify`] when a refetch
    /// found nothing better).
    pub async fn verify_offline(
        &self,
        evidence_json: &[u8],
        policies: &Policies,
        keep_failing: bool,
    ) -> Result<Verified> {
        let verified = self.evaluate_offline(evidence_json, policies, keep_failing);
        verified.await?.accept()
    }

    /// As [`Self::verify_offline`], answering as [`Self::evaluate`] does.
    pub async fn evaluate_offline(
        &self,
        evidence_json: &[u8],
        policies: &Policies,
        keep_failing: bool,
    ) -> Result<Verified> {
        let envelope = parse_envelope(evidence_json)?;
        let mut store = self
            .ctx
            .store()
            .view(envelope.held_collateral(), &policies.floors, false);
        (store.offline, store.keep_failing) = (true, keep_failing);
        self.verify_envelope(envelope, policies, &store).await
    }
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new(Context::new())
    }
}

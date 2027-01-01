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
#[cfg(feature = "snp")]
mod snp_registers;
#[cfg(all(test, feature = "tdx"))]
mod tests;

use envelope::parse_envelope;
pub use envelope::MAX_EVIDENCE_SIZE;
#[cfg(any(feature = "tdx", feature = "snp"))]
pub use site::{evaluate_with_site_selection, verify_with_site_selection, SiteSelection};
#[cfg(feature = "snp")]
pub use snp_registers::{verify_attached_current_snp_registers, UngroundedRegisters};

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
        self.evaluate_envelope(parse_envelope(evidence_json)?, policies)
            .await
    }

    /// [`Self::verify`], but with no 7-day grace past nextUpdate: every piece of
    /// collateral the verdict used must be within `thisUpdate..=nextUpdate` at
    /// the context's evaluation time.
    ///
    /// # Errors
    ///
    /// [`AttestationError::CollateralOutsideValidity`] for a piece outside its
    /// window or without a nextUpdate (NVIDIA's NRAS key set), and every error
    /// of [`Self::verify`].
    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub async fn verify_current(
        &self,
        evidence_json: &[u8],
        policies: &Policies,
    ) -> Result<Verified> {
        let eval_time = self.ctx.now();
        let verified = self.evaluate(evidence_json, policies).await?;
        refuse_outside_window(&verified, eval_time)?;
        verified.accept()
    }

    /// [`Self::evaluate`] of an envelope already parsed.
    async fn evaluate_envelope(
        &self,
        envelope: crate::AttestationEvidence,
        policies: &Policies,
    ) -> Result<Verified> {
        self.evaluate_with_policy(
            envelope,
            policies,
            crate::collateral::LookupPolicy::Standard,
        )
        .await
    }

    /// As [`Self::verify`] with only attached, held, in-memory, or cached disk
    /// collateral; anything else is [`AttestationError::CollateralUnavailable`].
    /// So is a copy that does not pass, unless `keep_failing` (for evidence from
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
        let policy = if keep_failing {
            crate::collateral::LookupPolicy::CachedKeepFailing
        } else {
            crate::collateral::LookupPolicy::CachedOnly
        };
        self.evaluate_with_policy(envelope, policies, policy).await
    }
}

impl Default for Verifier {
    fn default() -> Self {
        Self::new(Context::new())
    }
}

/// Verify bare TDX or SEV-SNP evidence at `eval_time` (Unix seconds) with
/// only the collateral attached to it, and accept it only if it passed every
/// rule in `policies` and every TDX collateral object and AMD CRL it used was
/// within `thisUpdate..=nextUpdate` at `eval_time`. Its VEK must be valid at
/// `eval_time`, as in [`Verifier::verify`].
///
/// # Errors
///
/// None is retryable:
/// - [`AttestationError::CollateralOutsideValidity`] for a TDX collateral
///   object, AMD CRL or VCEK outside its window;
/// - [`AttestationError::CertChainError`] for collateral the evidence does
///   not carry, or a VLEK outside its validity;
/// - [`AttestationError::PlatformNotAllowed`] for evidence other than bare
///   TDX or SEV-SNP, or evidence with GPU evidence;
/// - every other error of [`Verifier::verify`].
#[cfg(any(feature = "tdx", feature = "snp"))]
pub async fn verify_attached_current(
    evidence_json: &[u8],
    policies: &Policies,
    eval_time: i64,
) -> Result<Verified> {
    let envelope = parse_envelope(evidence_json)?;
    refuse_other_than_bare_tdx_or_snp(&envelope)?;
    evaluate_attached_current(envelope, policies, eval_time)
        .await?
        .accept()
}

/// [`verify_attached_current`] of an admitted envelope, but genuine evidence
/// that broke a rule of `policies` is `Ok`.
#[cfg(any(feature = "tdx", feature = "snp"))]
async fn evaluate_attached_current(
    envelope: crate::AttestationEvidence,
    policies: &Policies,
    eval_time: i64,
) -> Result<Verified> {
    let verified = verifier_of_attachments_only(eval_time)?
        .evaluate_envelope(envelope, policies)
        .await
        .map_err(missing_from_attachments)?;
    refuse_outside_window(&verified, eval_time)?;
    Ok(verified)
}

#[cfg(any(feature = "tdx", feature = "snp"))]
fn refuse_other_than_bare_tdx_or_snp(envelope: &crate::AttestationEvidence) -> Result<()> {
    if !matches!(
        envelope.platform,
        crate::PlatformType::Tdx | crate::PlatformType::Snp
    ) {
        return Err(crate::AttestationError::PlatformNotAllowed(
            envelope.platform.to_string(),
        ));
    }
    if envelope.nvidia_gpu.is_some() {
        return Err(crate::AttestationError::PlatformNotAllowed(
            "nvidia-gpu".into(),
        ));
    }
    Ok(())
}

/// A verifier at `eval_time` whose store holds nothing, so an envelope's
/// attachments are its only collateral.
#[cfg(any(feature = "tdx", feature = "snp"))]
fn verifier_of_attachments_only(eval_time: i64) -> Result<Verifier> {
    Ok(Verifier::new(Context::held([]).at(eval_time)?))
}

/// Collateral the evidence does not carry is final: nothing else is looked up.
#[cfg(any(feature = "tdx", feature = "snp"))]
fn missing_from_attachments(error: crate::AttestationError) -> crate::AttestationError {
    if error.is_retryable() {
        crate::AttestationError::CertChainError(
            "the evidence does not carry the collateral it needs".into(),
        )
    } else {
        error
    }
}

#[cfg(any(feature = "tdx", feature = "snp"))]
fn refuse_outside_window(verified: &Verified, eval_time: i64) -> Result<()> {
    let outside = verified
        .collateral
        .iter()
        .find(|piece| !piece.within_window(eval_time));
    match outside {
        Some(piece) => Err(crate::AttestationError::CollateralOutsideValidity {
            collateral: piece.kind().into(),
        }),
        None => Ok(()),
    }
}

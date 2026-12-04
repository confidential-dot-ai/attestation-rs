//! Attaching to evidence made here the collateral its verifier needs.

use super::{gpu, parse_envelope};
use crate::{
    collateral, context, AttestationError, AttestationEvidence, Policies, Result, Verifier,
};

impl Verifier {
    /// Evidence made here, with the collateral its verifier needs attached:
    /// every piece is gathered through this verifier's store (and checked)
    /// as a verification would. `report_data` is what the evidence was made
    /// with; it is the GPU nonce when the envelope carries a GPU bundle.
    ///
    /// The vendor client retries short outages once. When collateral remains
    /// unavailable, attaches the pieces gathered so far; the verifier fetches
    /// the rest. An incomplete GPU signing key set is never attached.
    ///
    /// # Errors
    ///
    /// As [`Self::evaluate`] (with `Policies::all()` for the CPU evidence),
    /// except that unavailable collateral is not an error.
    pub async fn attach_collateral(
        &self,
        evidence_json: &[u8],
        report_data: &[u8],
    ) -> Result<Vec<u8>> {
        self.attach(evidence_json, report_data, true).await
    }

    /// As [`Self::attach_collateral`], but collateral that stays unavailable
    /// is an error: everything is attached or nothing.
    pub async fn attach_all_collateral(
        &self,
        evidence_json: &[u8],
        report_data: &[u8],
    ) -> Result<Vec<u8>> {
        self.attach(evidence_json, report_data, false).await
    }

    async fn attach(
        &self,
        evidence_json: &[u8],
        report_data: &[u8],
        partial: bool,
    ) -> Result<Vec<u8>> {
        let mut envelope = parse_envelope(evidence_json)?;
        gpu::check_attach(&envelope, report_data)?;
        let policies = Policies::all();
        let store =
            self.ctx
                .store()
                .view_with_attached(&envelope.collateral, &policies.floors, true)?;
        let gathered = self.gather(&envelope, report_data, &policies, &store).await;
        let used = match gathered {
            Ok(used) => used,
            Err(e) if partial && e.is_retryable() => {
                log::warn!("attaching the collateral it got: {e}");
                gpu::gathered_so_far(&store)
            }
            Err(e) => return Err(e),
        };
        envelope.attach(used);
        crate::types::validate_attached_collateral(&envelope.collateral)?;
        serde_json::to_vec(&envelope)
            .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
    }

    /// The collateral a verifier of `envelope` uses, gathered through the
    /// recording `store`.
    async fn gather(
        &self,
        envelope: &AttestationEvidence,
        report_data: &[u8],
        policies: &Policies,
        store: &collateral::Store,
    ) -> Result<Vec<context::HeldResponse>> {
        let now = self.ctx.now();
        let _ = self
            .verify_platform(
                store,
                envelope.platform,
                envelope.evidence.clone(),
                policies,
                now,
            )
            .await?;
        gpu::gather(envelope, report_data, store, now).await
    }
}

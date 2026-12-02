//! Attaching to evidence made here the collateral its verifier needs.

use super::parse_envelope;
use crate::{
    collateral, context, AttestationError, AttestationEvidence, Policies, Result, Verifier,
};
#[cfg(feature = "nvidia-gpu")]
use crate::{platforms, NvidiaGpuParams};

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
    /// As [`Self::verify`] (with `Policies::all()` for the CPU evidence),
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
        let policies = Policies::all();
        let store = self
            .ctx
            .store()
            .view(envelope.held_collateral(), &policies.floors, true);
        let gathered = self.gather(&envelope, report_data, &policies, &store).await;
        let used = match gathered {
            Ok(used) => used,
            Err(e) if partial && e.is_retryable() => {
                log::warn!("attaching the collateral it got: {e}");
                #[allow(unused_mut)]
                let mut used = store.used();
                #[cfg(feature = "nvidia-gpu")]
                if let Ok(url) = store.nras_jwks_url() {
                    used.retain(|(u, ..)| *u != url);
                }
                used
            }
            Err(e) => return Err(e),
        };
        envelope.attach(used);
        serde_json::to_vec(&envelope)
            .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
    }

    /// The collateral a verifier of `envelope` uses, gathered through the
    /// recording `store`.
    #[cfg_attr(not(feature = "nvidia-gpu"), allow(unused_variables))]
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
        #[allow(unused_mut)]
        let mut used = store.used();
        #[cfg(feature = "nvidia-gpu")]
        if let Some(bundle) = &envelope.nvidia_gpu {
            let params = NvidiaGpuParams {
                user_nonce: Some(report_data.to_vec()),
                ..Default::default()
            };
            let (set, _) =
                platforms::nvidia_gpu::gather_bundle(bundle, &params, store, now).await?;
            let jwks_url = store.nras_jwks_url()?;
            used = store.used();
            for (url, body, _) in &mut used {
                if *url == jwks_url {
                    *body = platforms::nvidia_gpu::verify::keys_used(body, &set);
                }
            }
        }
        Ok(used)
    }
}

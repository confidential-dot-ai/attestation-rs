//! The evidence envelope: parsing it and verifying what it carries.

use super::gpu;
use crate::{
    collateral, AttestationError, AttestationEvidence, Policies, Result, Verified, Verifier,
};

/// Maximum accepted evidence size (10 MiB).
pub const MAX_EVIDENCE_SIZE: usize = 10 * 1024 * 1024;

pub(super) fn parse_envelope(evidence_json: &[u8]) -> Result<AttestationEvidence> {
    if evidence_json.len() > MAX_EVIDENCE_SIZE {
        return Err(AttestationError::EvidenceTooLarge {
            size: evidence_json.len(),
            max: MAX_EVIDENCE_SIZE,
        });
    }
    serde_json::from_slice(evidence_json)
        .map_err(|e| AttestationError::EvidenceDeserialize(e.to_string()))
}

fn check_request(envelope: &AttestationEvidence, policies: &Policies) -> Result<()> {
    policies.check_allowed(envelope.platform)?;
    gpu::check_request(envelope, policies)
}

impl Verifier {
    pub(super) async fn verify_with_attached(
        &self,
        envelope: AttestationEvidence,
        policies: &Policies,
        offline: bool,
        keep_failing: bool,
    ) -> Result<Verified> {
        check_request(&envelope, policies)?;
        let mut store =
            self.ctx
                .store()
                .view_with_attached(&envelope.collateral, &policies.floors, false)?;
        (store.offline, store.keep_failing) = (offline, keep_failing);
        self.verify_checked_envelope(envelope, policies, &store)
            .await
    }

    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub(super) async fn verify_envelope(
        &self,
        envelope: AttestationEvidence,
        policies: &Policies,
        store: &collateral::Store,
    ) -> Result<Verified> {
        // Rules that need no verification run first, so caller misuse is never
        // reported after (or as) a collateral fetch.
        check_request(&envelope, policies)?;
        self.verify_checked_envelope(envelope, policies, store)
            .await
    }

    async fn verify_checked_envelope(
        &self,
        envelope: AttestationEvidence,
        policies: &Policies,
        store: &collateral::Store,
    ) -> Result<Verified> {
        let now = self.ctx.now();
        let (platform, used) = self
            .verify_platform(store, envelope.platform, envelope.evidence, policies, now)
            .await?;
        gpu::verified(
            &self.ctx,
            platform,
            used,
            envelope.nvidia_gpu,
            policies,
            store,
            now,
        )
        .await
    }
}

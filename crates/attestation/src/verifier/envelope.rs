//! The evidence envelope: parsing it and verifying what it carries.

#[cfg(feature = "nvidia-gpu")]
use crate::platforms;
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

impl Verifier {
    pub(super) async fn verify_envelope(
        &self,
        envelope: AttestationEvidence,
        policies: &Policies,
        store: &collateral::Store,
    ) -> Result<Verified> {
        // Rules that need no verification run first, so caller misuse is never
        // reported after (or as) a collateral fetch.
        policies.check_allowed(envelope.platform)?;

        #[cfg(not(feature = "nvidia-gpu"))]
        if envelope.nvidia_gpu.is_some() {
            return Err(AttestationError::PlatformNotEnabled("nvidia-gpu".into()));
        }
        #[cfg(feature = "nvidia-gpu")]
        match (&envelope.nvidia_gpu, &policies.gpu) {
            (Some(_), None) => {
                return Err(AttestationError::PlatformNotAllowed("nvidia-gpu".into()))
            }
            (None, Some(params)) if params.required => {
                return Err(AttestationError::NvidiaGpuRequired)
            }
            (bundle, Some(params)) => {
                if let Some(bundle) = bundle {
                    platforms::nvidia_gpu::verify::check_preconditions(bundle, params)?;
                }
                // The GPU nonce must be the CPU report data, so one challenge
                // binds both.
                if let Some(un) = params.user_nonce.as_deref() {
                    let rd = policies
                        .report_data(envelope.platform)
                        .ok_or(AttestationError::NvidiaGpuReportDataRequired)?;
                    if rd != un {
                        return Err(AttestationError::InvalidParams(
                            "the GPU user_nonce differs from the platform report_data".into(),
                        ));
                    }
                }
            }
            (None, None) => {}
        }

        let now = self.ctx.now();
        let (platform, used) = self
            .verify_platform(store, envelope.platform, envelope.evidence, policies, now)
            .await?;

        #[cfg(feature = "nvidia-gpu")]
        let (gpu, used) = match (envelope.nvidia_gpu, &policies.gpu) {
            (Some(bundle), Some(params)) => {
                let (collateral, jwks) =
                    platforms::nvidia_gpu::gather_bundle(&bundle, params, store, now).await?;
                let gpu = platforms::nvidia_gpu::verify_bundle(&bundle, params, &collateral, now)?;
                (Some(gpu), [used, vec![jwks]].concat())
            }
            _ => (None, used),
        };

        Ok(Verified {
            platform,
            #[cfg(feature = "nvidia-gpu")]
            gpu,
            collateral: used,
        })
    }
}

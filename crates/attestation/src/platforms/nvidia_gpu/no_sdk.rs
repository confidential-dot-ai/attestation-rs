//! Without NVIDIA's SDK (`nvidia-gpu-attest` on Linux) local GPU verification is refused.

use crate::collateral::{CollateralUsed, Store};
use crate::context::HeldResponse;
use crate::error::{AttestationError, Result};
use crate::types::{NvidiaGpuEvidenceBundle, NvidiaGpuParams, NvidiaGpuResult};

pub(crate) fn check_ready(_store: &Store) -> Result<()> {
    Err(not_enabled())
}

pub fn init_sdk() -> Result<()> {
    Err(not_enabled())
}

pub(crate) async fn verify(
    _bundle: &NvidiaGpuEvidenceBundle,
    _params: &NvidiaGpuParams,
    _store: &Store,
    _now: i64,
) -> Result<(NvidiaGpuResult, Vec<CollateralUsed>)> {
    Err(not_enabled())
}

pub(crate) fn check_selected(_objects: &[HeldResponse], _at: i64) -> Result<()> {
    Err(not_enabled())
}

fn not_enabled() -> AttestationError {
    AttestationError::PlatformNotEnabled(
        "NVIDIA GPU local verification (build with nvidia-gpu-attest on Linux)".into(),
    )
}

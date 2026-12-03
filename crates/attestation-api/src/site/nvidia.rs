//! A site generation's NVIDIA objects: RIMs and certificate statuses, used
//! only by local GPU verification.

use std::collections::HashSet;

use anyhow::ensure;
use attestation::platforms::nvidia_gpu::is_site_gpu_collateral;
use attestation::HeldResponse;

/// Whether a generation may carry `url` as an NVIDIA object.
pub(super) fn is_nvidia(url: &str) -> bool {
    is_site_gpu_collateral(url)
}

pub(super) struct NvidiaObjects {
    pub(super) objects: Vec<HeldResponse>,
}

impl NvidiaObjects {
    /// Each object once.
    pub(super) fn new(objects: Vec<HeldResponse>) -> anyhow::Result<Self> {
        let mut urls = HashSet::new();
        for (url, ..) in &objects {
            ensure!(urls.insert(url.as_str()), "duplicate NVIDIA object");
        }
        Ok(Self { objects })
    }

    /// The RIMs and statuses at the preparation time.
    pub(super) fn check(&self, prepared_at: i64) -> attestation::Result<()> {
        attestation::platforms::nvidia_gpu::check_selected_gpu_collateral(
            &self.objects,
            prepared_at,
        )
    }
}

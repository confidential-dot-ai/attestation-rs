//! Everything a verifier gets from outside: the collateral store, the
//! evaluation time and the way NVIDIA GPU evidence is verified.

use crate::collateral::Store;
use crate::error::{AttestationError, Result};
#[cfg(feature = "nvidia-gpu")]
use crate::platforms::nvidia_gpu::{local, GpuVerification};

/// A vendor response the caller already has: the URL it came from, the body,
/// and the issuer chain Intel PCS sent in a header (PEM), if any.
pub type HeldResponse = (String, Vec<u8>, Option<String>);

/// The collateral store, evaluation time and way of verifying NVIDIA GPU
/// evidence shared by every verification. Construct once and reuse: the
/// store keeps what it fetched.
pub struct Context {
    store: Store,
    /// Fixed evaluation time in Unix seconds; `None` = the current time.
    time: Option<i64>,
    #[cfg(feature = "nvidia-gpu")]
    gpu_verification: GpuVerification,
}

impl Context {
    /// Collateral from memory and the vendors, evaluated at the current time.
    /// On wasm32 there is no network: only held responses ([`Self::with_held`]).
    #[must_use]
    pub fn new() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let store = Store::online();
        #[cfg(target_arch = "wasm32")]
        let store = Store::held_only();
        Self::from_store(store)
    }

    /// No network: collateral only from what is held, in memory or on disk. A
    /// piece held nowhere is
    /// [`CollateralUnavailable`](AttestationError::CollateralUnavailable).
    #[must_use]
    pub fn offline() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let store = Store::offline();
        #[cfg(target_arch = "wasm32")]
        let store = Store::held_only();
        Self::from_store(store)
    }

    /// Only `responses`: no memory, disk or network. The store records the
    /// URLs it was asked for and did not hold ([`Store::missing`]).
    #[must_use]
    pub fn held(responses: impl IntoIterator<Item = HeldResponse>) -> Self {
        Self::from_store(Store::held_only()).with_held(responses)
    }

    /// Keep collateral in `dir` across processes, and read it from there.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_cache_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        if let Some(native) = self.store.native_mut() {
            native.disk = Some(crate::collateral::disk::Disk::new(dir));
        }
        self
    }

    /// Use these vendor responses before any other source. Each is verified
    /// like a fetched one.
    #[must_use]
    pub fn with_held(mut self, responses: impl IntoIterator<Item = HeldResponse>) -> Self {
        for (url, body, issuer_chain) in responses {
            self.store.hold(url, body, issuer_chain);
        }
        self
    }

    /// Fetch collateral from an attestation-cache instead of the vendors:
    /// `https://{host}/{path}` is fetched as `{upstream}/{host}/{path}`, and
    /// checked like a vendor's answer. `upstream` is an `https://` base URL,
    /// plain `http://` only on loopback, or `vsock://CID:PORT` (the VM host
    /// is CID 2). Anything else is [`AttestationError::InvalidParams`].
    ///
    /// Without it, inside a confidential VM, this context looks for the
    /// host's cache (`GET /health` at vsock port
    /// [`VSOCK_PORT`](crate::collateral::VSOCK_PORT)), again every minute
    /// while nothing answers there, and uses the vendors until it does; once
    /// found, this context uses it for good. Each context looks on its own.
    /// With an upstream, the vendors are never asked directly. A cache's "not
    /// found" is never taken as the vendor's: it is
    /// [`AttestationError::CollateralUnavailable`]. On an offline context,
    /// which fetches nothing, the upstream has no effect.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_upstream(mut self, upstream: &str) -> Result<Self> {
        let parsed = crate::collateral::vendor::Upstream::parse(upstream).ok_or_else(|| {
            AttestationError::InvalidParams(format!("invalid collateral upstream {upstream:?}"))
        })?;
        if let Some(online) = self.store.native_mut().and_then(|n| n.fetcher_mut()) {
            online.vendor.upstream = parsed;
        }
        Ok(self)
    }

    /// Send `key` as a bearer token to an `https://` (or loopback) upstream
    /// cache that requires one.
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_upstream_key(mut self, key: Option<String>) -> Self {
        if let Some(online) = self.store.native_mut().and_then(|n| n.fetcher_mut()) {
            online.vendor.upstream_key = key;
        }
        self
    }

    /// Fetch collateral from the vendors themselves, without looking for a
    /// host cache (for an attestation-cache without an upstream).
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn with_vendors(mut self) -> Self {
        if let Some(online) = self.store.native_mut().and_then(|n| n.fetcher_mut()) {
            online.vendor.upstream = crate::collateral::vendor::Upstream::Vendors;
        }
        self
    }

    /// Fetch collateral from a fake vendor at `base` (`{base}/{host}/{path}`),
    /// whose answers count as the vendor's own. Only for tests.
    #[cfg(all(any(test, feature = "test-vendor"), not(target_arch = "wasm32")))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_vendor(mut self, base: &str) -> Self {
        if let Some(online) = self.store.native_mut().and_then(|n| n.fetcher_mut()) {
            online.vendor.upstream =
                crate::collateral::vendor::Upstream::TestVendor(base.trim_end_matches('/').into());
        }
        self
    }

    #[cfg(all(test, feature = "tdx", not(target_arch = "wasm32")))]
    pub(crate) fn with_recheck(mut self, recheck: std::time::Duration) -> Self {
        if let Some(online) = self.store.native_mut().and_then(|n| n.fetcher_mut()) {
            online.recheck = recheck;
        }
        self
    }

    /// Send NVIDIA GPU evidence to these NRAS endpoints instead of the
    /// default ones (or `NV_NRAS_GPU_URL` / `NV_NRAS_SWITCH_URL`). A URL
    /// that is not `https` with a host (or plain `http` on loopback) is
    /// [`AttestationError::InvalidParams`].
    #[cfg(all(feature = "nvidia-gpu", not(target_arch = "wasm32")))]
    pub fn with_nras_urls(mut self, gpu_url: String, switch_url: String) -> Result<Self> {
        for url in [&gpu_url, &switch_url] {
            if !crate::collateral::vendor::allowed(url) {
                return Err(AttestationError::InvalidParams(format!(
                    "invalid NRAS URL {url:?}"
                )));
            }
        }
        if let Some(online) = self.store.native_mut().and_then(|n| n.fetcher_mut()) {
            online.vendor.nras.gpu_url = gpu_url;
            online.vendor.nras.switch_url = switch_url;
        }
        Ok(self)
    }

    /// Evaluate certificate, CRL and token validity at a fixed time (Unix
    /// seconds) instead of the current time. A time outside years 1-9999 is
    /// [`AttestationError::InvalidParams`].
    pub fn at(mut self, unix_seconds: i64) -> Result<Self> {
        // 0001-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z, the X.509 time range.
        if !(-62_135_596_800..=253_402_300_799).contains(&unix_seconds) {
            return Err(AttestationError::InvalidParams(format!(
                "evaluation time {unix_seconds} is out of range"
            )));
        }
        self.time = Some(unix_seconds);
        Ok(self)
    }

    /// The evaluation time in Unix seconds.
    pub fn now(&self) -> i64 {
        self.time.unwrap_or_else(|| chrono::Utc::now().timestamp())
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    /// A context of the same held responses, shared rather than copied, at
    /// the same time, and nothing else of this one's.
    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub(crate) fn sharing_held(&self) -> Self {
        let mut ctx = Self::from_store(self.store.sharing_held());
        ctx.time = self.time;
        ctx
    }
}

#[cfg(feature = "nvidia-gpu")]
impl Context {
    fn from_store(store: Store) -> Self {
        Self {
            store,
            time: None,
            gpu_verification: GpuVerification::Nras,
        }
    }

    pub(crate) fn gpu_verification(&self) -> GpuVerification {
        self.gpu_verification
    }

    /// Verify NVIDIA GPU evidence in this process with NVIDIA's SDK instead
    /// of asking NRAS. The SDK gets RIMs and certificate status only from
    /// what this context holds. Needs a build with the SDK
    /// (`nvidia-gpu-attest`, Linux), else
    /// [`AttestationError::PlatformNotEnabled`]; a context that fetches
    /// nothing from vendors, and none of libcurl's proxy variables set, else
    /// [`AttestationError::InvalidParams`].
    pub fn with_local_gpu_verification(mut self) -> Result<Self> {
        local::check_ready(&self.store)?;
        self.gpu_verification = GpuVerification::Sdk;
        Ok(self)
    }
}

#[cfg(not(feature = "nvidia-gpu"))]
impl Context {
    fn from_store(store: Store) -> Self {
        Self { store, time: None }
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "nvidia-gpu")]
    #[test]
    fn an_nras_url_that_names_no_host_is_refused_when_configured() {
        let good = "https://nras.attestation.nvidia.com/v3/attest/gpu".to_string();
        assert!(Context::new()
            .with_nras_urls(good.clone(), good.clone())
            .is_ok());
        for (gpu, switch) in [
            ("nras", good.as_str()),
            (good.as_str(), "nras"),
            ("https://", good.as_str()),
            ("http://nras.example/x", good.as_str()),
            ("ftp://nras.example", good.as_str()),
            ("https://nras.example:notaport/x", good.as_str()),
        ] {
            assert!(matches!(
                Context::new().with_nras_urls(gpu.into(), switch.into()),
                Err(AttestationError::InvalidParams(_))
            ));
        }
    }

    #[cfg(all(feature = "nvidia-gpu", not(feature = "nvidia-gpu-attest")))]
    #[test]
    fn local_gpu_verification_needs_a_build_with_the_sdk() {
        assert!(matches!(
            Context::held([]).with_local_gpu_verification(),
            Err(AttestationError::PlatformNotEnabled(_))
        ));
    }

    #[test]
    fn an_evaluation_time_out_of_range_is_invalid_params() {
        assert!(Context::offline().at(1_791_244_800).is_ok());
        for t in [i64::MIN, i64::MAX, 253_402_300_800] {
            assert!(matches!(
                Context::offline().at(t),
                Err(AttestationError::InvalidParams(_))
            ));
        }
    }
}

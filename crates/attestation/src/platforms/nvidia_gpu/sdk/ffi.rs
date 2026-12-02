//! The calls into NVIDIA's SDK: initialize it, and verify GPU evidence in this
//! process with RIMs and certificate status asked only of a given address.

use std::ffi::{c_char, c_long, CStr, CString};
use std::ptr;
use std::sync::{Mutex, PoisonError};

use nv_attestation_sdk as nvat;
use serde_json::Value;

use super::SdkInput;
use crate::collateral::refused;
use crate::error::Result;
use crate::platforms::nvidia_gpu::attest::ensure_sdk_init;

/// An SDK error, naming the SDK and what failed.
type SdkResult<T> = std::result::Result<T, String>;

/// A request that takes longer than this on loopback has failed.
const REQUEST_TIMEOUT_MS: c_long = 10_000;
const CONNECTION_TIMEOUT_MS: c_long = 2_000;

/// Whether a verification has returned findings, so the SDK's HTTP client,
/// libcurl, has initialized its globals, which it does on first use.
static HTTP_INITIALIZED: Mutex<bool> = Mutex::new(false);

/// The SDK's findings, one JSON object per GPU in `input`, with every RIM
/// and status asked of `listener_url` and nowhere else. Any SDK error is an
/// error. Until one verification returns findings, each runs alone.
pub(crate) fn findings(input: &SdkInput, listener_url: &str) -> Result<Vec<Value>> {
    ensure_sdk_init()?;
    let mut initialized = HTTP_INITIALIZED
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if *initialized {
        drop(initialized);
        return verify(input, listener_url).map_err(refused);
    }
    let findings = verify(input, listener_url).map_err(refused);
    *initialized = findings.is_ok();
    findings
}

/// Initialize the SDK with a logger of warnings and errors only: at debug it
/// writes the evidence and certificate chains it reads to stderr.
pub(crate) fn init() -> SdkResult<()> {
    // SAFETY: `out` is the only argument.
    let options = Handle::create("options", nvat::nvat_sdk_opts_free, |out| unsafe {
        nvat::nvat_sdk_opts_create(out)
    })?;
    let warnings = nvat::nvat_log_level_t_NVAT_LOG_LEVEL_WARN;
    // SAFETY: the name is a static NUL-terminated string.
    let logger = Handle::create("logger", nvat::nvat_logger_free, |out| unsafe {
        nvat::nvat_logger_spdlog_create(out, c"nvat".as_ptr(), warnings)
    })?;
    // SAFETY: both are live; `options` keeps its own reference to the logger.
    unsafe { nvat::nvat_sdk_opts_set_logger(options.raw, logger.raw) };
    // SAFETY: `options` is live; the SDK keeps its own reference to them.
    check("init", unsafe { nvat::nvat_sdk_init(options.raw) })
}

fn verify(input: &SdkInput, listener_url: &str) -> SdkResult<Vec<Value>> {
    let evidence_json = c_string(&input.evidence_json)?;
    let nonce_hex = c_string(&hex::encode(input.nonce))?;
    let listener_url = c_string(listener_url)?;

    // SAFETY: `nonce_hex` is NUL-terminated and outlives the call.
    let nonce = Handle::create("nonce", nvat::nvat_nonce_free, |out| unsafe {
        nvat::nvat_nonce_from_hex(out, nonce_hex.as_ptr())
    })?;
    let source = Handle::create(
        "evidence source",
        nvat::nvat_gpu_evidence_source_free,
        // SAFETY: `evidence_json` is NUL-terminated and outlives the call.
        |out| unsafe {
            nvat::nvat_gpu_evidence_source_from_json_string(out, evidence_json.as_ptr())
        },
    )?;
    let evidence = Evidence::collect(&source, &nonce)?;
    // SAFETY: `out` is the only argument.
    let http = Handle::create("HTTP options", nvat::nvat_http_options_free, |out| unsafe {
        nvat::nvat_http_options_create_default(out)
    })?;
    // SAFETY: `http` is a live handle.
    unsafe {
        nvat::nvat_http_options_set_max_retry_count(http.raw, 0);
        nvat::nvat_http_options_set_connection_timeout_ms(http.raw, CONNECTION_TIMEOUT_MS);
        nvat::nvat_http_options_set_request_timeout_ms(http.raw, REQUEST_TIMEOUT_MS);
    }
    // SAFETY: `listener_url` is NUL-terminated and `http` live; the store copies both.
    let rims = Handle::create("RIM store", nvat::nvat_rim_store_free, |out| unsafe {
        nvat::nvat_rim_store_create_remote(out, listener_url.as_ptr(), ptr::null(), http.raw)
    })?;
    // SAFETY: `listener_url` is NUL-terminated and `http` live; the client copies both.
    let status = Handle::create("status client", nvat::nvat_ocsp_client_free, |out| unsafe {
        nvat::nvat_ocsp_client_create_default(out, listener_url.as_ptr(), ptr::null(), http.raw)
    })?;
    let policy = Handle::create(
        "evidence policy",
        nvat::nvat_evidence_policy_free,
        // SAFETY: `out` is the only argument.
        |out| unsafe { nvat::nvat_evidence_policy_create_default(out) },
    )?;
    // SAFETY: `policy` is a live handle.
    unsafe {
        nvat::nvat_evidence_policy_set_verify_rim_signature(policy.raw, true);
        nvat::nvat_evidence_policy_set_verify_rim_cert_chain(policy.raw, true);
    }
    // SAFETY: `policy` is a live handle.
    check("claims version", unsafe {
        nvat::nvat_evidence_policy_set_gpu_claims_version(
            policy.raw,
            nvat::NVAT_GPU_CLAIMS_VERSION_V3 as nvat::nvat_gpu_claims_version_t,
        )
    })?;
    let verifier = Handle::create(
        "local verifier",
        nvat::nvat_gpu_verifier_free,
        // SAFETY: `rims` and `status` are live; the SDK frees an upcast verifier as a verifier.
        |out| unsafe {
            let mut local = ptr::null_mut();
            let rc = nvat::nvat_gpu_local_verifier_create(
                &mut local,
                rims.raw,
                status.raw,
                ptr::null_mut(),
            );
            if u32::from(rc) == nvat::NVAT_RC_OK && !local.is_null() {
                *out = nvat::nvat_gpu_local_verifier_upcast(local);
            }
            rc
        },
    )?;
    let claims = Handle::create(
        "verification",
        nvat::nvat_claims_collection_free,
        // SAFETY: every handle is live and `evidence.count` is the array's length.
        |out| unsafe {
            let no_signed_token = ptr::null_mut();
            nvat::nvat_verify_gpu_evidence(
                verifier.raw,
                evidence.raw,
                evidence.count,
                policy.raw,
                no_signed_token,
                out,
            )
        },
    )?;
    // SAFETY: `claims` is a live handle.
    let json = Handle::create("findings", nvat::nvat_str_free, |out| unsafe {
        nvat::nvat_claims_collection_serialize_json(claims.raw, out)
    })?;
    let (mut data, mut length): (*mut c_char, usize) = (ptr::null_mut(), 0);
    // SAFETY: `json` is a live handle.
    check("findings", unsafe {
        nvat::nvat_str_get_data(json.raw, &mut data)
    })?;
    // SAFETY: `json` is a live handle.
    check("findings length", unsafe {
        nvat::nvat_str_length(json.raw, &mut length)
    })?;
    if data.is_null() {
        return Err("NVIDIA SDK findings: no text".into());
    }
    // SAFETY: `data` is non-null and the SDK gives it `length` bytes that `json` owns.
    let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length) };
    let text = std::str::from_utf8(bytes).map_err(|e| format!("NVIDIA SDK findings: {e}"))?;
    serde_json::from_str(text).map_err(|e| format!("NVIDIA SDK findings: {e}"))
}

fn c_string(text: &str) -> SdkResult<CString> {
    CString::new(text).map_err(|e| format!("NVIDIA SDK input: {e}"))
}

fn check(what: &str, rc: nvat::nvat_rc_t) -> SdkResult<()> {
    if u32::from(rc) == nvat::NVAT_RC_OK {
        return Ok(());
    }
    // SAFETY: the SDK returns a static NUL-terminated string for every code.
    let text = unsafe { CStr::from_ptr(nvat::nvat_rc_to_string(rc)) }.to_string_lossy();
    Err(format!("NVIDIA SDK {what}: {text} ({rc})"))
}

/// An SDK handle, freed when dropped.
struct Handle<T> {
    raw: *mut T,
    free: unsafe extern "C" fn(*mut *mut T),
}

impl<T> Handle<T> {
    /// The handle `create` writes, freed even when the SDK returns an error,
    /// and refused unless the SDK returns OK and a handle.
    fn create(
        what: &str,
        free: unsafe extern "C" fn(*mut *mut T),
        create: impl FnOnce(*mut *mut T) -> nvat::nvat_rc_t,
    ) -> SdkResult<Self> {
        let mut handle = Self {
            raw: ptr::null_mut(),
            free,
        };
        check(what, create(&mut handle.raw))?;
        if handle.raw.is_null() {
            return Err(format!("NVIDIA SDK {what}: no handle"));
        }
        Ok(handle)
    }
}

impl<T> Drop for Handle<T> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `raw` came from the call `free` belongs to.
            unsafe { (self.free)(&mut self.raw) }
        }
    }
}

/// The GPU evidence the SDK read from its input, freed when dropped.
struct Evidence {
    raw: *mut nvat::nvat_gpu_evidence_t,
    count: usize,
}

impl Evidence {
    /// The evidence `source` holds, refused unless it was collected under
    /// `nonce`.
    fn collect(
        source: &Handle<nvat::nvat_gpu_evidence_source_st>,
        nonce: &Handle<nvat::nvat_nonce_st>,
    ) -> SdkResult<Self> {
        let mut evidence = Self {
            raw: ptr::null_mut(),
            count: 0,
        };
        // SAFETY: both handles are live; the SDK writes the array and its
        // length once.
        let rc = unsafe {
            nvat::nvat_gpu_evidence_collect(
                source.raw,
                nonce.raw,
                &mut evidence.raw,
                &mut evidence.count,
            )
        };
        check("evidence", rc)?;
        if evidence.raw.is_null() {
            return Err("NVIDIA SDK evidence: none".into());
        }
        Ok(evidence)
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        // SAFETY: the array and its length came from `nvat_gpu_evidence_collect`
        // and are freed only here.
        unsafe { nvat::nvat_gpu_evidence_array_free(&mut self.raw, self.count) }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static FREED: AtomicUsize = AtomicUsize::new(0);

    /// Counts its calls and never reads the handle.
    unsafe extern "C" fn count_free(raw: *mut *mut u8) {
        FREED.fetch_add(1, Ordering::SeqCst);
        // SAFETY: `raw` points at the `Handle`'s own field.
        unsafe { *raw = ptr::null_mut() }
    }

    #[test]
    fn a_handle_is_freed_only_when_the_sdk_wrote_one() {
        let ok = nvat::NVAT_RC_OK as nvat::nvat_rc_t;
        let failed = nvat::NVAT_RC_BAD_ARGUMENT as nvat::nvat_rc_t;
        let written = ptr::NonNull::<u8>::dangling().as_ptr();
        for (case, (rc, raw, created, frees)) in [
            (ok, ptr::null_mut(), false, 0),
            (failed, ptr::null_mut(), false, 0),
            (failed, written, false, 1),
            (ok, written, true, 1),
        ]
        .into_iter()
        .enumerate()
        {
            let before = FREED.load(Ordering::SeqCst);
            let handle = Handle::create("test", count_free, |out| {
                // SAFETY: `out` points at the `Handle`'s own field.
                unsafe { *out = raw };
                rc
            });
            assert_eq!(handle.is_ok(), created, "case {case}");
            drop(handle);
            assert_eq!(FREED.load(Ordering::SeqCst) - before, frees, "case {case}");
        }
    }
}

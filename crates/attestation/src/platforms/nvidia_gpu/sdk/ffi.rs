//! The calls into NVIDIA's SDK: initialize it, and verify GPU evidence in this
//! process with RIMs and certificate status asked only of a given address.

#![deny(clippy::undocumented_unsafe_blocks, unsafe_op_in_unsafe_fn)]

use std::ffi::{c_char, c_long, CStr, CString};
use std::ptr;
use std::sync::OnceLock;

use nv_attestation_sdk as nvat;
use serde_json::Value;

use super::SdkInput;
use crate::collateral::refused;
use crate::error::{AttestationError, Result};

/// An SDK error, naming the SDK and what failed.
type SdkResult<T> = std::result::Result<T, String>;

/// A request that takes longer than this on loopback has failed.
const REQUEST_TIMEOUT_MS: c_long = 10_000;
const CONNECTION_TIMEOUT_MS: c_long = 2_000;

/// Far more than the findings for every GPU a bundle may hold.
const MAX_FINDINGS_BYTES: usize = 64 << 20;

/// INVARIANT: `init` runs at most once per process; a second run fails, as
/// the SDK's logger name is already registered.
static SDK_INIT: OnceLock<SdkResult<()>> = OnceLock::new();

/// Initialize NVIDIA's SDK once per process. Every call returns the first
/// call's outcome, failure included.
pub fn init_sdk() -> Result<()> {
    SDK_INIT
        .get_or_init(init)
        .clone()
        .map_err(|e| AttestationError::Other(anyhow::anyhow!(e)))
}

/// The SDK's findings, one JSON object per GPU in `input`, with every RIM
/// and status asked of `listener_url` and nowhere else. Any SDK error is an
/// error.
pub(crate) fn findings(input: &SdkInput, listener_url: &str) -> Result<Vec<Value>> {
    init_sdk()?;
    verify(input, listener_url).map_err(refused)
}

/// Initialize the SDK with a logger of warnings and errors only: at debug it
/// writes the evidence and certificate chains it reads to stderr.
fn init() -> SdkResult<()> {
    // SAFETY: `nvat_sdk_opts_free` frees what `nvat_sdk_opts_create` writes.
    let options = unsafe {
        Handle::create("options", nvat::nvat_sdk_opts_free, |out| {
            nvat::nvat_sdk_opts_create(out)
        })
    }?;
    let warnings = nvat::nvat_log_level_t_NVAT_LOG_LEVEL_WARN;
    // SAFETY: `nvat_logger_free` frees what `nvat_logger_spdlog_create` writes; the name is a static C string.
    let logger = unsafe {
        Handle::create("logger", nvat::nvat_logger_free, |out| {
            nvat::nvat_logger_spdlog_create(out, c"nvat".as_ptr(), warnings)
        })
    }?;
    // SAFETY: both are live; `options` keeps its own reference to the logger.
    unsafe { nvat::nvat_sdk_opts_set_logger(options.raw, logger.raw) };
    // SAFETY: `options` is live; the SDK keeps its own reference to them.
    check("init", unsafe { nvat::nvat_sdk_init(options.raw) })
}

/// Whether `url` is `http://127.0.0.1:<port>/...`, so its authority is
/// loopback alone. Given no URL, the SDK asks NVIDIA's servers.
fn on_loopback(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://127.0.0.1:") else {
        return false;
    };
    let port = rest.bytes().take_while(u8::is_ascii_digit).count();
    port > 0 && rest[port..].starts_with('/')
}

fn verify(input: &SdkInput, listener_url: &str) -> SdkResult<Vec<Value>> {
    if !on_loopback(listener_url) {
        return Err("NVIDIA SDK listener: not on loopback".into());
    }
    let evidence_json = c_string(&input.evidence_json)?;
    let nonce_hex = c_string(&hex::encode(input.nonce))?;
    let listener_url = c_string(listener_url)?;

    // SAFETY: `nvat_nonce_free` frees what `nvat_nonce_from_hex` writes; `nonce_hex` is a live C string.
    let nonce = unsafe {
        Handle::create("nonce", nvat::nvat_nonce_free, |out| {
            nvat::nvat_nonce_from_hex(out, nonce_hex.as_ptr())
        })
    }?;
    // SAFETY: `nvat_gpu_evidence_source_free` frees the source written; `evidence_json` is a live C string.
    let source = unsafe {
        Handle::create(
            "evidence source",
            nvat::nvat_gpu_evidence_source_free,
            |out| nvat::nvat_gpu_evidence_source_from_json_string(out, evidence_json.as_ptr()),
        )
    }?;
    let evidence = Evidence::collect(&source, &nonce)?;
    // SAFETY: `nvat_http_options_free` frees what `nvat_http_options_create_default` writes.
    let http = unsafe {
        Handle::create("HTTP options", nvat::nvat_http_options_free, |out| {
            nvat::nvat_http_options_create_default(out)
        })
    }?;
    // SAFETY: `http` is a live handle.
    unsafe {
        nvat::nvat_http_options_set_max_retry_count(http.raw, 0);
        nvat::nvat_http_options_set_connection_timeout_ms(http.raw, CONNECTION_TIMEOUT_MS);
        nvat::nvat_http_options_set_request_timeout_ms(http.raw, REQUEST_TIMEOUT_MS);
    }
    // SAFETY: `nvat_rim_store_free` frees the store written; it copies the live `listener_url` and `http`.
    let rims = unsafe {
        Handle::create("RIM store", nvat::nvat_rim_store_free, |out| {
            nvat::nvat_rim_store_create_remote(out, listener_url.as_ptr(), ptr::null(), http.raw)
        })
    }?;
    // SAFETY: `nvat_ocsp_client_options_free` frees what `nvat_ocsp_client_options_create_default` writes.
    let status_options = unsafe {
        Handle::create(
            "status client options",
            nvat::nvat_ocsp_client_options_free,
            |out| nvat::nvat_ocsp_client_options_create_default(out),
        )
    }?;
    // SDK 2.x names certificates in status requests by SHA-256 unless told
    // otherwise. Held statuses are keyed by the SHA-1 CertID that SDK 1.2.0
    // sent, so keep SHA-1 and both SDKs ask for the same statuses.
    // SAFETY: `status_options` is a live handle.
    check("status client options", unsafe {
        nvat::nvat_ocsp_client_options_set_cert_id_hash_algorithm(
            status_options.raw,
            nvat::nvat_ocsp_cert_id_hash_algorithm_t_NVAT_OCSP_CERT_ID_HASH_SHA1,
        )
    })?;
    // SAFETY: `nvat_ocsp_client_free` frees the client written; it copies the live `listener_url`, `http` and `status_options`.
    let status = unsafe {
        Handle::create("status client", nvat::nvat_ocsp_client_free, |out| {
            nvat::nvat_ocsp_client_create_default_with_options(
                out,
                listener_url.as_ptr(),
                ptr::null(),
                http.raw,
                status_options.raw,
            )
        })
    }?;
    // SAFETY: `nvat_evidence_policy_free` frees what `nvat_evidence_policy_create_default` writes.
    let policy = unsafe {
        Handle::create("evidence policy", nvat::nvat_evidence_policy_free, |out| {
            nvat::nvat_evidence_policy_create_default(out)
        })
    }?;
    // SAFETY: `policy` is a live handle.
    unsafe {
        nvat::nvat_evidence_policy_set_verify_rim_signature(policy.raw, true);
        nvat::nvat_evidence_policy_set_verify_rim_cert_chain(policy.raw, true);
    }
    // SAFETY: `policy` is a live handle.
    check("claims version", unsafe {
        nvat::nvat_evidence_policy_set_gpu_claims_version(
            policy.raw,
            nvat::NVAT_GPU_CLAIMS_VERSION_V4 as nvat::nvat_gpu_claims_version_t,
        )
    })?;
    // SAFETY: `nvat_gpu_verifier_free` frees an upcast local verifier (a pointer cast); `rims` and `status` are live.
    let verifier = unsafe {
        Handle::create("local verifier", nvat::nvat_gpu_verifier_free, |out| {
            let mut local = ptr::null_mut();
            let rc = nvat::nvat_gpu_local_verifier_create(
                &mut local,
                rims.raw,
                status.raw,
                ptr::null_mut(),
            );
            if !local.is_null() {
                *out = nvat::nvat_gpu_local_verifier_upcast(local);
            }
            rc
        })
    }?;
    // SAFETY: `nvat_claims_collection_free` frees the claims written; every handle is live and `evidence.count` is the array's length.
    let claims = unsafe {
        Handle::create("verification", nvat::nvat_claims_collection_free, |out| {
            let no_signed_token = ptr::null_mut();
            nvat::nvat_verify_gpu_evidence(
                verifier.raw,
                evidence.raw,
                evidence.count,
                policy.raw,
                no_signed_token,
                out,
            )
        })
    }?;
    // SAFETY: `nvat_str_free` frees the string written; `claims` is a live handle.
    let json = unsafe {
        Handle::create("findings", nvat::nvat_str_free, |out| {
            nvat::nvat_claims_collection_serialize_json(claims.raw, out)
        })
    }?;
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
    if length > MAX_FINDINGS_BYTES || isize::try_from(length).is_err() {
        return Err(format!("NVIDIA SDK findings: {length} bytes"));
    }
    // SAFETY: `data` is non-null, and `json` owns its `length` bytes, which fit an `isize`.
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
    // SAFETY: the SDK returns null or a static C string for any code.
    let text = unsafe { rc_text(nvat::nvat_rc_to_string(rc)) };
    Err(format!("NVIDIA SDK {what}: {text} ({rc})"))
}

/// The SDK's text for a code, or a fallback when it gave none.
///
/// # Safety
///
/// `text` is null or a NUL-terminated string live for the call.
unsafe fn rc_text(text: *const c_char) -> String {
    if text.is_null() {
        return "unknown SDK error".into();
    }
    // SAFETY: the caller passes a live NUL-terminated string.
    unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned()
}

/// An SDK handle, freed when dropped.
struct Handle<T> {
    raw: *mut T,
    free: unsafe extern "C" fn(*mut *mut T),
}

impl<T> Handle<T> {
    /// The handle `create` writes, freed even when the SDK returns an error,
    /// and refused unless the SDK returns OK and a handle.
    ///
    /// # Safety
    ///
    /// `free` is the SDK's destructor for whatever `create` writes to its
    /// argument.
    unsafe fn create(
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
            // SAFETY: `create`'s caller made `free` the destructor for `raw`.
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
    /// `nonce` and holds at least one GPU's.
    fn collect(
        source: &Handle<nvat::nvat_gpu_evidence_source_st>,
        nonce: &Handle<nvat::nvat_nonce_st>,
    ) -> SdkResult<Self> {
        let mut evidence = Self {
            raw: ptr::null_mut(),
            count: 0,
        };
        // SAFETY: both handles are live; the SDK writes the array and its length once.
        let rc = unsafe {
            nvat::nvat_gpu_evidence_collect(
                source.raw,
                nonce.raw,
                &mut evidence.raw,
                &mut evidence.count,
            )
        };
        check("evidence", rc)?;
        if evidence.raw.is_null() || evidence.count == 0 {
            return Err("NVIDIA SDK evidence: none".into());
        }
        Ok(evidence)
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: the array and its length came from `nvat_gpu_evidence_collect` and are freed only here.
            unsafe { nvat::nvat_gpu_evidence_array_free(&mut self.raw, self.count) }
        }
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
            // SAFETY: `count_free` never reads the handle, and `out` points at the `Handle`'s own field.
            let handle = unsafe {
                Handle::create("test", count_free, |out| {
                    *out = raw;
                    rc
                })
            };
            assert_eq!(handle.is_ok(), created, "case {case}");
            drop(handle);
            assert_eq!(FREED.load(Ordering::SeqCst) - before, frees, "case {case}");
        }
    }

    #[test]
    fn evidence_the_sdk_never_wrote_is_not_freed() {
        drop(Evidence {
            raw: ptr::null_mut(),
            count: 1,
        });
    }

    #[test]
    fn the_sdk_reading_no_evidence_is_refused() {
        init_sdk().unwrap();
        let nonce_hex = c_string(&hex::encode([0u8; 32])).unwrap();
        // SAFETY: `nvat_nonce_free` frees what `nvat_nonce_from_hex` writes; `nonce_hex` is a live C string.
        let nonce = unsafe {
            Handle::create("nonce", nvat::nvat_nonce_free, |out| {
                nvat::nvat_nonce_from_hex(out, nonce_hex.as_ptr())
            })
        }
        .unwrap();
        // SAFETY: `nvat_gpu_evidence_source_free` frees the source written; the JSON is a static C string.
        let source = unsafe {
            Handle::create(
                "evidence source",
                nvat::nvat_gpu_evidence_source_free,
                |out| nvat::nvat_gpu_evidence_source_from_json_string(out, c"[]".as_ptr()),
            )
        }
        .unwrap();
        let refused = Evidence::collect(&source, &nonce).map(|_| ());
        assert_eq!(refused, Err("NVIDIA SDK evidence: none".into()));
    }

    #[test]
    fn only_a_loopback_listener_reaches_the_sdk() {
        assert!(on_loopback("http://127.0.0.1:41234/0123abcd"));
        let input = SdkInput {
            evidence_json: String::new(),
            nonce: [0; 32],
        };
        for url in [
            "",
            "https://rim.attestation.nvidia.com",
            "http://127.0.0.1:41234",
            "http://127.0.0.1:/0123abcd",
            "http://127.0.0.10:41234/0123abcd",
            "http://localhost:41234/0123abcd",
            "http://127.0.0.1:41234@rim.attestation.nvidia.com/0123abcd",
        ] {
            let refused = verify(&input, url).map(|_| ()).unwrap_err();
            assert_eq!(refused, "NVIDIA SDK listener: not on loopback", "{url}");
        }
    }

    #[test]
    fn an_sdk_code_without_text_is_still_described() {
        // SAFETY: each is null or a static C string.
        let (none, some) = unsafe { (rc_text(ptr::null()), rc_text(c"Bad Argument".as_ptr())) };
        assert_eq!(none, "unknown SDK error");
        assert_eq!(some, "Bad Argument");
    }
}

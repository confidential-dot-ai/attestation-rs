//! The one call into NVIDIA's SDK: verify GPU evidence in this process, with
//! RIMs and certificate status asked only of a given address.

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use nv_attestation_sdk as nvat;
use serde_json::Value;

use super::SdkInput;
use crate::collateral::refused;
use crate::error::Result;
use crate::platforms::nvidia_gpu::attest::ensure_sdk_init;

/// A request that takes longer than this on loopback has failed.
const REQUEST_TIMEOUT_MS: i64 = 10_000;
const CONNECTION_TIMEOUT_MS: i64 = 2_000;

/// The SDK's findings, one JSON object per GPU in `input`, with every RIM
/// and status asked of `listener_url` and nowhere else. Any SDK error is an
/// error.
pub(crate) fn findings(input: &SdkInput, listener_url: &str) -> Result<Vec<Value>> {
    ensure_sdk_init()?;
    let evidence_json = c_string(&input.evidence_json)?;
    let nonce_hex = c_string(&hex::encode(input.nonce))?;
    let listener_url = c_string(listener_url)?;

    // SAFETY, for each `unsafe` call below: every pointer passed is either a
    // NUL-terminated string that outlives the call, an out-parameter the SDK
    // writes once, or a live handle created by the SDK and freed only by its
    // `Handle` or `Evidence` guard, after its last use.
    let nonce = Handle::create("nonce", nvat::nvat_nonce_free, |out| unsafe {
        nvat::nvat_nonce_from_hex(out, nonce_hex.as_ptr())
    })?;
    let source = Handle::create(
        "evidence source",
        nvat::nvat_gpu_evidence_source_free,
        |out| unsafe {
            nvat::nvat_gpu_evidence_source_from_json_string(out, evidence_json.as_ptr())
        },
    )?;
    let evidence = Evidence::collect(&source, &nonce)?;
    let http = Handle::create("HTTP options", nvat::nvat_http_options_free, |out| unsafe {
        nvat::nvat_http_options_create_default(out)
    })?;
    unsafe {
        nvat::nvat_http_options_set_max_retry_count(http.raw, 0);
        nvat::nvat_http_options_set_connection_timeout_ms(http.raw, CONNECTION_TIMEOUT_MS);
        nvat::nvat_http_options_set_request_timeout_ms(http.raw, REQUEST_TIMEOUT_MS);
    }
    let rims = Handle::create("RIM store", nvat::nvat_rim_store_free, |out| unsafe {
        nvat::nvat_rim_store_create_remote(out, listener_url.as_ptr(), ptr::null(), http.raw)
    })?;
    let status = Handle::create("status client", nvat::nvat_ocsp_client_free, |out| unsafe {
        nvat::nvat_ocsp_client_create_default(out, listener_url.as_ptr(), ptr::null(), http.raw)
    })?;
    let policy = Handle::create(
        "evidence policy",
        nvat::nvat_evidence_policy_free,
        |out| unsafe { nvat::nvat_evidence_policy_create_default(out) },
    )?;
    unsafe {
        nvat::nvat_evidence_policy_set_verify_rim_signature(policy.raw, true);
        nvat::nvat_evidence_policy_set_verify_rim_cert_chain(policy.raw, true);
    }
    check("claims version", unsafe {
        nvat::nvat_evidence_policy_set_gpu_claims_version(
            policy.raw,
            nvat::NVAT_GPU_CLAIMS_VERSION_V3 as nvat::nvat_gpu_claims_version_t,
        )
    })?;
    let mut local = ptr::null_mut();
    check("local verifier", unsafe {
        nvat::nvat_gpu_local_verifier_create(&mut local, rims.raw, status.raw, ptr::null_mut())
    })?;
    let verifier = Handle {
        raw: unsafe { nvat::nvat_gpu_local_verifier_upcast(local) },
        free: nvat::nvat_gpu_verifier_free,
    };
    let claims = Handle::create(
        "verification",
        nvat::nvat_claims_collection_free,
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
    let json = Handle::create("findings", nvat::nvat_str_free, |out| unsafe {
        nvat::nvat_claims_collection_serialize_json(claims.raw, out)
    })?;
    let mut data: *mut c_char = ptr::null_mut();
    check("findings", unsafe {
        nvat::nvat_str_get_data(json.raw, &mut data)
    })?;
    // SAFETY: on success the SDK points `data` at a NUL-terminated string
    // owned by `json`, which is still alive here.
    let text = unsafe { CStr::from_ptr(data) }
        .to_str()
        .map_err(|e| refused(format!("NVIDIA SDK findings: {e}")))?;
    serde_json::from_str(text).map_err(|e| refused(format!("NVIDIA SDK findings: {e}")))
}

fn c_string(text: &str) -> Result<CString> {
    CString::new(text).map_err(|e| refused(format!("NVIDIA SDK input: {e}")))
}

fn check(what: &str, rc: nvat::nvat_rc_t) -> Result<()> {
    if u32::from(rc) == nvat::NVAT_RC_OK {
        return Ok(());
    }
    // SAFETY: the SDK returns a static NUL-terminated string for every code.
    let text = unsafe { CStr::from_ptr(nvat::nvat_rc_to_string(rc)) }.to_string_lossy();
    Err(refused(format!("NVIDIA SDK {what}: {text} ({rc})")))
}

/// An SDK handle, freed when dropped.
struct Handle<T> {
    raw: *mut T,
    free: unsafe extern "C" fn(*mut *mut T),
}

impl<T> Handle<T> {
    fn create(
        what: &str,
        free: unsafe extern "C" fn(*mut *mut T),
        create: impl FnOnce(*mut *mut T) -> nvat::nvat_rc_t,
    ) -> Result<Self> {
        let mut raw = ptr::null_mut();
        check(what, create(&mut raw))?;
        Ok(Self { raw, free })
    }
}

impl<T> Drop for Handle<T> {
    fn drop(&mut self) {
        // SAFETY: `raw` came from the SDK call that `free` belongs to, and is
        // freed only here.
        unsafe { (self.free)(&mut self.raw) }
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
    ) -> Result<Self> {
        let (mut raw, mut count) = (ptr::null_mut(), 0);
        // SAFETY: both handles are live; the SDK writes the array and its
        // length once.
        let rc =
            unsafe { nvat::nvat_gpu_evidence_collect(source.raw, nonce.raw, &mut raw, &mut count) };
        check("evidence", rc)?;
        Ok(Self { raw, count })
    }
}

impl Drop for Evidence {
    fn drop(&mut self) {
        // SAFETY: the array and its length came from `nvat_gpu_evidence_collect`
        // and are freed only here.
        unsafe { nvat::nvat_gpu_evidence_array_free(&mut self.raw, self.count) }
    }
}

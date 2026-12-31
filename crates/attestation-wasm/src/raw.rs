//! The verifiers for a WebAssembly host without JS, such as Go's wazero, in a
//! build that imports nothing: integers and linear memory in, one JSON
//! response out. The README's "Hosts without JS" section is the host contract.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use super::{
    attached_current, attached_current_snp_registers, replay_rtlog_json, unix_seconds, Failure,
};

getrandom::register_custom_getrandom!(no_randomness);

/// The build's only source of randomness. Verification needs none, so any
/// request for it fails closed.
fn no_randomness(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

/// The largest buffer a host may allocate: the evidence size limit.
const MAX_BUFFER: u32 = attestation::MAX_EVIDENCE_SIZE as u32;

/// Every buffer handed to the host and not yet freed, by address.
static BUFFERS: Mutex<BTreeMap<u32, Box<[u8]>>> = Mutex::new(BTreeMap::new());

fn buffers() -> MutexGuard<'static, BTreeMap<u32, Box<[u8]>>> {
    BUFFERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// A zeroed buffer of `len` bytes for an argument; 0 for an empty or
/// oversized one. The host frees it with [`attestation_free`].
#[no_mangle]
pub extern "C" fn attestation_alloc(len: u32) -> u32 {
    if len == 0 || len > MAX_BUFFER {
        return 0;
    }
    keep(vec![0; len as usize].into_boxed_slice())
}

/// Free the buffer at `ptr` of exactly `len` bytes, from [`attestation_alloc`]
/// or a response. Anything else is ignored.
#[no_mangle]
pub extern "C" fn attestation_free(ptr: u32, len: u32) {
    let mut buffers = buffers();
    if buffers.get(&ptr).is_some_and(|b| b.len() == len as usize) {
        buffers.remove(&ptr);
    }
}

/// `verify_attached_current` on the envelope and policies JSON at the two
/// buffers. Returns the response: `(ptr << 32) | len`.
#[no_mangle]
pub extern "C" fn attestation_verify_attached_current(
    envelope_ptr: u32,
    envelope_len: u32,
    policies_ptr: u32,
    policies_len: u32,
    eval_time: u64,
) -> u64 {
    let (envelope, policies) = ((envelope_ptr, envelope_len), (policies_ptr, policies_len));
    respond(attached_current_answer(envelope, policies, eval_time))
}

/// `verify_attached_current_snp_registers` on the envelope, policies and
/// floors JSON, with the caller data as the 64 bytes at `caller_data_ptr`.
#[no_mangle]
pub extern "C" fn attestation_verify_attached_current_snp_registers(
    envelope_ptr: u32,
    envelope_len: u32,
    policies_ptr: u32,
    policies_len: u32,
    floors_ptr: u32,
    floors_len: u32,
    caller_data_ptr: u32,
    eval_time: u64,
) -> u64 {
    let (envelope, policies) = ((envelope_ptr, envelope_len), (policies_ptr, policies_len));
    respond(snp_registers_answer(
        envelope,
        policies,
        (floors_ptr, floors_len),
        caller_data_ptr,
        eval_time,
    ))
}

/// `replay_rtlog` on the events JSON at the buffer; `ok` is the hex string.
#[no_mangle]
pub extern "C" fn attestation_replay_rtlog(events_ptr: u32, events_len: u32) -> u64 {
    let register = input((events_ptr, events_len)).and_then(|events| replay_rtlog_json(&events));
    respond(register.map(|hex| serde_json::to_string(&hex).expect("a string serializes")))
}

/// A buffer argument: its address and the length of its bytes to read.
type Argument = (u32, u32);

fn attached_current_answer(
    envelope: Argument,
    policies: Argument,
    eval_time: u64,
) -> Result<String, Failure> {
    let (envelope, policies) = (input(envelope)?, input(policies)?);
    let eval_time = unix_seconds(eval_time as f64)?;
    ready(attached_current(&envelope, &policies, eval_time))?
}

fn snp_registers_answer(
    envelope: Argument,
    policies: Argument,
    floors: Argument,
    caller_data_ptr: u32,
    eval_time: u64,
) -> Result<String, Failure> {
    let (envelope, policies, floors) = (input(envelope)?, input(policies)?, input(floors)?);
    let caller_data: [u8; 64] = input((caller_data_ptr, 64))?
        .try_into()
        .expect("input returns exactly the length asked for");
    let eval_time = unix_seconds(eval_time as f64)?;
    let verdict =
        attached_current_snp_registers(&envelope, &policies, &floors, &caller_data, eval_time);
    ready(verdict)?
}

/// A copy of the first `len` bytes of the live buffer at `ptr`.
fn input((ptr, len): Argument) -> Result<Vec<u8>, Failure> {
    let buffers = buffers();
    let bytes = buffers.get(&ptr).and_then(|b| b.get(..len as usize));
    let bytes = bytes.ok_or_else(|| {
        Failure::bad_request("an argument is not within a buffer from attestation_alloc".into())
    })?;
    Ok(bytes.to_vec())
}

/// `future`'s output if it is ready on the first poll. The verifiers do no
/// I/O here, so `Pending` is a fault.
fn ready<T>(future: impl Future<Output = T>) -> Result<T, Failure> {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Ok(output),
        Poll::Pending => Err(Failure {
            kind: "internal",
            message: "the verifier did not finish in one step".into(),
            failures: Vec::new(),
            result: None,
        }),
    }
}

impl Failure {
    /// The error as JSON, in the shape JS sees: `kind`, `message`, and for
    /// `policy_rejected` `failures` and the verdict `result`, verbatim.
    fn into_json(self) -> String {
        let head = serde_json::json!({ "kind": self.kind, "message": self.message }).to_string();
        let Some(result) = self.result else {
            return head;
        };
        let failures = serde_json::to_string(&self.failures).expect("strings serialize");
        let head = head.strip_suffix('}').expect("a JSON object");
        format!(r#"{head},"failures":{failures},"result":{result}}}"#)
    }
}

/// `{"ok": <what the JS export returns, verbatim>}` or
/// `{"error": <what it throws>}`, kept for the host to read and free.
fn respond(answer: Result<String, Failure>) -> u64 {
    let response = match answer {
        Ok(json) => format!(r#"{{"ok":{json}}}"#),
        Err(failure) => format!(r#"{{"error":{}}}"#, failure.into_json()),
    };
    let bytes = response.into_bytes().into_boxed_slice();
    let len = bytes.len() as u64;
    (u64::from(keep(bytes)) << 32) | len
}

/// Hand `buffer` to the host, which frees it with [`attestation_free`].
fn keep(buffer: Box<[u8]>) -> u32 {
    let ptr = buffer.as_ptr() as usize as u32;
    buffers().insert(ptr, buffer);
    ptr
}

//! The verifiers for a WebAssembly host without JS, such as Go's wazero, in a
//! build that imports nothing: integers and linear memory in, one JSON
//! response out. The README's "Hosts without JS" section is the host contract.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Mutex, MutexGuard};
use std::task::{self, Poll, Waker};

use attestation::{runtime_measurement, AttachedCollateral, Context, Verified, Verifier};

use super::{
    attached_current, attached_current_snp_registers, boundary_failure, collateral_needed_in,
    host_data_hex, launch_file_digest_hex, parse_json, policies, replay_rtlog_json,
    rtmr3_expected_hex, unix_seconds, verdict, Failure,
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

/// `collateral_needed` on the envelope JSON at the buffer, judged at
/// `eval_time`: the URLs to fetch for [`attestation_verify_current`].
#[no_mangle]
pub extern "C" fn attestation_collateral_needed(
    envelope_ptr: u32,
    envelope_len: u32,
    eval_time: u64,
) -> u64 {
    let envelope = (envelope_ptr, envelope_len);
    respond(collateral_needed_answer(envelope, eval_time))
}

/// [`Verifier::verify_current`] on the envelope, policies and collateral JSON at
/// the three buffers, judged at `eval_time`.
#[no_mangle]
pub extern "C" fn attestation_verify_current(
    envelope_ptr: u32,
    envelope_len: u32,
    policies_ptr: u32,
    policies_len: u32,
    collateral_ptr: u32,
    collateral_len: u32,
    eval_time: u64,
) -> u64 {
    let (envelope, policies) = ((envelope_ptr, envelope_len), (policies_ptr, policies_len));
    let collateral = (collateral_ptr, collateral_len);
    respond(verify_answer(envelope, policies, collateral, eval_time))
}

/// `host_data` of the anchor bytes at the buffer; `ok` is the hex string.
#[no_mangle]
pub extern "C" fn attestation_host_data(anchor_ptr: u32, anchor_len: u32) -> u64 {
    let digest = input((anchor_ptr, anchor_len)).map(|anchor| host_data_hex(&anchor));
    respond(digest.map(json_string))
}

/// `launch_file_digest` of the platform name and the anchor bytes at the two
/// buffers; `ok` is the hex string.
#[no_mangle]
pub extern "C" fn attestation_launch_file_digest(
    platform_ptr: u32,
    platform_len: u32,
    anchor_ptr: u32,
    anchor_len: u32,
) -> u64 {
    let (platform, anchor) = ((platform_ptr, platform_len), (anchor_ptr, anchor_len));
    respond(launch_file_digest_answer(platform, anchor).map(json_string))
}

/// `rtmr3_expected` of the anchor bytes and the digests JSON at the two
/// buffers; `ok` is the hex string.
#[no_mangle]
pub extern "C" fn attestation_rtmr3_expected(
    anchor_ptr: u32,
    anchor_len: u32,
    digests_ptr: u32,
    digests_len: u32,
) -> u64 {
    let (anchor, digests) = ((anchor_ptr, anchor_len), (digests_ptr, digests_len));
    respond(rtmr3_expected_answer(anchor, digests).map(json_string))
}

/// `match_binding_prefix` of the verdict JSON, the anchor bytes and the claimed
/// journal JSON at the three buffers; `ok` is the prefix length.
#[no_mangle]
pub extern "C" fn attestation_match_binding_prefix(
    verified_ptr: u32,
    verified_len: u32,
    anchor_ptr: u32,
    anchor_len: u32,
    claimed_ptr: u32,
    claimed_len: u32,
) -> u64 {
    let (verified, anchor) = ((verified_ptr, verified_len), (anchor_ptr, anchor_len));
    let claimed = (claimed_ptr, claimed_len);
    let matcher = runtime_measurement::match_binding_prefix;
    respond(prefix_answer(verified, anchor, claimed, matcher))
}

/// [`attestation_match_binding_prefix`] for a guest pinned by the launch file
/// digest bytes at the second buffer rather than the anchor.
#[no_mangle]
pub extern "C" fn attestation_match_launch_file_digest_prefix(
    verified_ptr: u32,
    verified_len: u32,
    digest_ptr: u32,
    digest_len: u32,
    claimed_ptr: u32,
    claimed_len: u32,
) -> u64 {
    let (verified, digest) = ((verified_ptr, verified_len), (digest_ptr, digest_len));
    let claimed = (claimed_ptr, claimed_len);
    let matcher = runtime_measurement::match_launch_file_digest_prefix;
    respond(prefix_answer(verified, digest, claimed, matcher))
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

fn collateral_needed_answer(envelope: Argument, eval_time: u64) -> Result<String, Failure> {
    let (envelope, context) = (input(envelope)?, held_at(Vec::new(), eval_time)?);
    let urls = ready(collateral_needed_in(&envelope, context))?;
    urls.map_err(boundary_failure)
}

fn verify_answer(
    envelope: Argument,
    policies: Argument,
    collateral: Argument,
    eval_time: u64,
) -> Result<String, Failure> {
    let (envelope, policies, collateral) = (input(envelope)?, input(policies)?, input(collateral)?);
    let context = held_at(fetched_pieces(&collateral)?, eval_time)?;
    ready(verify_current(&envelope, &policies, context))?
}

/// The verdict of [`Verifier::verify_current`] on `envelope`.
async fn verify_current(
    envelope: &[u8],
    policies_json: &[u8],
    context: Context,
) -> Result<String, Failure> {
    let policies = policies(policies_json)?;
    let verified = Verifier::new(context)
        .verify_current(envelope, &policies)
        .await
        .map_err(boundary_failure)?;
    Ok(verdict(&verified))
}

/// The collateral JSON the caller fetched; another shape is refused with fixed text.
fn fetched_pieces(collateral_json: &[u8]) -> Result<Vec<AttachedCollateral>, Failure> {
    let shape = "collateral must be a JSON array of { url, body, issuer_chain }";
    serde_json::from_slice(collateral_json).map_err(|_| Failure::bad_request(shape.into()))
}

/// A context that holds `pieces` and judges at `eval_time`.
fn held_at(pieces: Vec<AttachedCollateral>, eval_time: u64) -> Result<Context, Failure> {
    let pieces = pieces.into_iter().map(|p| (p.url, p.body, p.issuer_chain));
    let context = Context::held(pieces).at(unix_seconds(eval_time as f64)?);
    context.map_err(boundary_failure)
}

fn launch_file_digest_answer(platform: Argument, anchor: Argument) -> Result<String, Failure> {
    let platform = String::from_utf8(input(platform)?)
        .map_err(|_| Failure::bad_request("platform must be UTF-8".into()))?;
    launch_file_digest_hex(&platform, &input(anchor)?)
}

fn rtmr3_expected_answer(anchor: Argument, digests: Argument) -> Result<String, Failure> {
    rtmr3_expected_hex(input(anchor)?, &input(digests)?)
}

/// The length of the journal prefix `matcher` proves from the verdict, the
/// anchor or launch file digest, and the claimed journal.
fn prefix_answer(
    verified: Argument,
    anchor_or_digest: Argument,
    claimed: Argument,
    matcher: fn(&Verified, &[u8], &[String]) -> runtime_measurement::Result<usize>,
) -> Result<String, Failure> {
    let verified: Verified = parse_json("verified", input(verified)?)?;
    let anchor_or_digest = input(anchor_or_digest)?;
    let claimed: Vec<String> = parse_json("claimed", input(claimed)?)?;
    Ok(matcher(&verified, &anchor_or_digest, &claimed)?.to_string())
}

/// A hex answer as the JSON string JS returns.
fn json_string(hex: String) -> String {
    serde_json::to_string(&hex).expect("a string serializes")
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
    let mut context = task::Context::from_waker(Waker::noop());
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

//! The verifier for browsers and other JS runtimes. Evidence normally
//! carries its own collateral, which is used first. WASM does no network or
//! disk I/O, so for anything the evidence lacks the caller fetches the vendor
//! URLs [`collateral_needed`] lists and hands the responses to [`verify`] (or
//! [`evaluate`]), which verifies each piece exactly as the native verifier
//! does. [`verify_attached_current`] and its SEV-SNP register variant use only
//! the collateral the evidence carries.

use wasm_bindgen::prelude::*;

use attestation::{
    runtime_measurement, AttachedCollateral, AttestationError, Context, PlatformType, Policies,
    SnpFamilyFloors, UngroundedRegisters, Verified, Verifier,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

/// Why a call failed. Thrown as a JS `Error` with this `kind`, named like
/// the API's error keys:
/// - `collateral_unavailable`: a piece of collateral is missing; fetch and
///   retry.
/// - `bad_request`: the call's arguments or params cannot be applied.
/// - `platform_not_allowed`: the evidence is for a platform not accepted.
/// - `policy_rejected`: genuine evidence broke a rule ([`verify`] and the
///   attached-collateral exports). The Error also has `failures`, the rules it
///   broke, and `result`, the whole verdict as [`evaluate`] returns it.
/// - `verification_failed`: the evidence, or its collateral, is not genuine.
/// - `collateral_outside_validity`: collateral the verdict used was outside
///   its validity window at the evaluation time ([`verify_attached_current`]
///   and its SEV-SNP register variant).
/// - `binding_mismatch`: a runtime-measurement binding is not the expected one.
/// - `not_passed`: a binding was asked of a result that did not pass.
#[derive(Debug)]
struct Failure {
    kind: &'static str,
    message: String,
    failures: Vec<String>,
    /// The verdict JSON, for `policy_rejected`.
    result: Option<String>,
}

impl Failure {
    fn bad_request(message: String) -> Self {
        Self {
            kind: "bad_request",
            message,
            failures: Vec::new(),
            result: None,
        }
    }
}

impl From<AttestationError> for Failure {
    fn from(e: AttestationError) -> Self {
        let message = e.to_string();
        let kind = match e {
            AttestationError::PolicyRejected { verified, failures } => {
                return Self {
                    kind: "policy_rejected",
                    message,
                    failures,
                    result: Some(verdict(&verified)),
                }
            }
            AttestationError::CollateralOutsideValidity { .. } => "collateral_outside_validity",
            _ if e.is_retryable() => "collateral_unavailable",
            _ if e.is_invalid_params() => "bad_request",
            AttestationError::PlatformNotAllowed(_) => "platform_not_allowed",
            _ => "verification_failed",
        };
        Self {
            kind,
            message,
            failures: Vec::new(),
            result: None,
        }
    }
}

impl From<Failure> for JsValue {
    fn from(f: Failure) -> Self {
        let error = js_sys::Error::new(&f.message);
        let set = |key: &str, value: &JsValue| {
            js_sys::Reflect::set(&error, &key.into(), value)
                .expect("setting a property on a new Error");
        };
        set("kind", &f.kind.into());
        if let Some(result) = &f.result {
            let failures: js_sys::Array = f.failures.iter().map(JsValue::from).collect();
            set("failures", &failures);
            set(
                "result",
                &js_sys::JSON::parse(result).expect("verdicts are JSON"),
            );
        }
        error.into()
    }
}

/// The vendor URLs to fetch to verify `envelope_json` (an `{ platform,
/// evidence }` envelope), as a JSON array of strings. Fetch each and pass the
/// responses to [`verify`] or [`evaluate`] as `{ url, body (base64),
/// issuer_chain }`.
///
/// Evidence that is malformed or not genuine throws a JS Error with `kind`: it
/// never names collateral to fetch. The exception is SNP evidence without a
/// VEK: its VCEK is named from the unverified report and checked once held.
#[wasm_bindgen]
pub async fn collateral_needed(envelope_json: String) -> Result<String, JsValue> {
    Ok(collateral_needed_impl(&envelope_json).await?)
}

async fn collateral_needed_impl(envelope_json: &str) -> Result<String, Failure> {
    let verifier = Verifier::new(Context::held([]));
    match verifier
        .evaluate(envelope_json.as_bytes(), &Policies::all())
        .await
    {
        Err(e) if !e.is_retryable() => return Err(e.into()),
        _ => {}
    }
    let needed = verifier.context().store().missing();
    Ok(serde_json::to_string(&needed).expect("URLs serialize"))
}

/// Verify attestation evidence from a self-describing envelope with the
/// collateral the caller fetched, and accept it only if every rule held.
///
/// - `envelope_json`: `{ platform, evidence }` envelope JSON
/// - `policies_json`: the accepted platforms and their params, in the shape
///   of the attestation-api `/verify` `policies` (`{ "snp": { "report_data":
///   "<base64>" } }`); evidence for a platform without an entry throws
/// - `collateral_json`: the responses for the URLs [`collateral_needed`]
///   listed
///
/// Returns the `Verified` result as JSON, with `passed` true. Throws a JS
/// Error with `kind` otherwise: `policy_rejected` for genuine evidence that
/// broke a rule (a mismatch, a policy flag, expired collateral), with its
/// `failures` and `result`; else as [`evaluate`] throws.
#[wasm_bindgen]
pub async fn verify(
    envelope_json: String,
    policies_json: String,
    collateral_json: String,
) -> Result<String, JsValue> {
    Ok(verify_impl(&envelope_json, &policies_json, &collateral_json, None).await?)
}

/// As [`verify`], but genuine evidence that broke a rule is a result with
/// `passed` false, not an error: for reports, not an acceptance decision.
///
/// Throws a JS Error with `kind` when the evidence cannot be evaluated:
/// malformed, not genuine, platform not accepted, invalid params, needed
/// collateral missing, or collateral that is not the vendor's.
#[wasm_bindgen]
pub async fn evaluate(
    envelope_json: String,
    policies_json: String,
    collateral_json: String,
) -> Result<String, JsValue> {
    Ok(evaluate_impl(&envelope_json, &policies_json, &collateral_json, None).await?)
}

/// `now` fixes the evaluation time (Unix seconds); `None` is the clock.
async fn verify_impl(
    envelope_json: &str,
    policies_json: &str,
    collateral_json: &str,
    now: Option<i64>,
) -> Result<String, Failure> {
    let verified = evaluated(envelope_json, policies_json, collateral_json, now).await?;
    Ok(verdict(&verified.accept()?))
}

async fn evaluate_impl(
    envelope_json: &str,
    policies_json: &str,
    collateral_json: &str,
    now: Option<i64>,
) -> Result<String, Failure> {
    let verified = evaluated(envelope_json, policies_json, collateral_json, now).await?;
    Ok(verdict(&verified))
}

async fn evaluated(
    envelope_json: &str,
    policies_json: &str,
    collateral_json: &str,
    now: Option<i64>,
) -> Result<Verified, Failure> {
    let policies: Policies = serde_json::from_str(policies_json)
        .map_err(|e| Failure::bad_request(format!("policies deserialize: {e}")))?;
    let held: Vec<AttachedCollateral> = serde_json::from_str(collateral_json)
        .map_err(|e| Failure::bad_request(format!("collateral deserialize: {e}")))?;
    let ctx = Context::held(held.into_iter().map(|h| (h.url, h.body, h.issuer_chain)));
    let ctx = match now {
        Some(t) => ctx.at(t)?,
        None => ctx,
    };
    let verifier = Verifier::new(ctx);
    Ok(verifier
        .evaluate(envelope_json.as_bytes(), &policies)
        .await?)
}

/// `verified` as JSON, with `passed`.
fn verdict(verified: &Verified) -> String {
    serde_json::to_string_pretty(&verdict_json(verified)).expect("JSON serializes")
}

fn verdict_json(verified: &Verified) -> serde_json::Value {
    let mut json = serde_json::to_value(verified).expect("verdicts serialize");
    json["passed"] = verified.passed().into();
    json
}

/// [`verify`] for bare TDX or SEV-SNP evidence that carries its collateral,
/// judged at `eval_time` (Unix seconds, a JS number holding an integer up to
/// 2^53 − 1; the library accepts up to 253402300799) with no grace: every TDX
/// collateral object and AMD CRL it used must be within
/// `thisUpdate..=nextUpdate` then. Returns the result with `passed` true.
/// Throws as [`verify`] does, and `collateral_outside_validity` for such a
/// piece outside its window. Error messages quote no evidence bytes.
#[wasm_bindgen]
pub async fn verify_attached_current(
    envelope_json: String,
    policies_json: String,
    #[wasm_bindgen(unchecked_param_type = "number")] eval_time: JsValue,
) -> Result<String, JsValue> {
    let eval_time = js_unix_seconds(&eval_time)?;
    let answer = attached_current(
        envelope_json.as_bytes(),
        policies_json.as_bytes(),
        eval_time,
    );
    Ok(answer.await?)
}

/// As [`verify_attached_current`] for SEV-SNP evidence whose `REPORT_DATA`
/// commits to the first `event_count` entries of its event log and to
/// `caller_data_b64` (64 bytes, base64); later entries are not authenticated.
/// `floors_json` is a floor per processor family, as the library takes it.
/// Returns `{ result, ungrounded_registers: { event_count, register_0 } }`:
/// the result with `passed` true, and the entry count and register 0 (hex)
/// the report commits to. These are the guest's claim, not a measurement
/// tied to a trusted boot: compare them with [`replay_rtlog`] over the events
/// you expect, which the log does not carry. `result` never carries them.
#[wasm_bindgen]
pub async fn verify_attached_current_snp_registers(
    envelope_json: String,
    policies_json: String,
    floors_json: String,
    caller_data_b64: String,
    #[wasm_bindgen(unchecked_param_type = "number")] eval_time: JsValue,
) -> Result<String, JsValue> {
    let eval_time = js_unix_seconds(&eval_time)?;
    let caller_data = decode_caller_data(&caller_data_b64)?;
    let answer = attached_current_snp_registers(
        envelope_json.as_bytes(),
        policies_json.as_bytes(),
        floors_json.as_bytes(),
        &caller_data,
        eval_time,
    );
    Ok(answer.await?)
}

/// The `confos-rtlog/v1` register (hex) after `events_json`, a JSON array
/// of `{ kind, value }` in log order.
#[wasm_bindgen]
pub fn replay_rtlog(events_json: String) -> Result<String, JsValue> {
    Ok(replay_rtlog_json(events_json.as_bytes())?)
}

async fn attached_current(
    envelope: &[u8],
    policies_json: &[u8],
    eval_time: i64,
) -> Result<String, Failure> {
    let policies = policies(policies_json)?;
    let verified = attestation::verify_attached_current(envelope, &policies, eval_time)
        .await
        .map_err(boundary_failure)?;
    Ok(verdict(&verified))
}

async fn attached_current_snp_registers(
    envelope: &[u8],
    policies_json: &[u8],
    floors_json: &[u8],
    caller_data: &[u8; 64],
    eval_time: i64,
) -> Result<String, Failure> {
    let policies = policies(policies_json)?;
    let floors: SnpFamilyFloors = serde_json::from_slice(floors_json)
        .map_err(|_| Failure::bad_request("floors must be SEV-SNP floors JSON".into()))?;
    let fresh = attestation::verify_attached_current_snp_registers(
        envelope,
        &policies,
        &floors,
        caller_data,
        eval_time,
    );
    let (verified, registers) = fresh.await.map_err(boundary_failure)?;
    Ok(verdict_with_ungrounded_registers(&verified, &registers))
}

/// The verdict and, beside it and never inside it, the ungrounded registers.
fn verdict_with_ungrounded_registers(
    verified: &Verified,
    registers: &UngroundedRegisters,
) -> String {
    let json = serde_json::json!({
        "result": verdict_json(verified),
        "ungrounded_registers": {
            "event_count": registers.event_count,
            "register_0": to_hex(&registers.register_0),
        },
    });
    serde_json::to_string_pretty(&json).expect("JSON serializes")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RtlogEvent {
    kind: String,
    value: String,
}

fn replay_rtlog_json(events_json: &[u8]) -> Result<String, Failure> {
    let events: Vec<RtlogObject> = serde_json::from_slice(events_json).map_err(|_| {
        Failure::bad_request("events must be a JSON array of { kind, value }".into())
    })?;
    let pairs: Vec<(&str, &str)> = events
        .iter()
        .map(|RtlogObject(e)| (&*e.kind, &*e.value))
        .collect();
    Ok(to_hex(&runtime_measurement::replay_rtlog(&pairs)?))
}

/// An event as a JSON object only: the derived `RtlogEvent` also takes `[kind, value]`,
/// and its visitor refuses duplicate and unknown keys.
struct RtlogObject(RtlogEvent);

impl<'de> serde::Deserialize<'de> for RtlogObject {
    fn deserialize<D: serde::Deserializer<'de>>(json: D) -> Result<Self, D::Error> {
        json.deserialize_map(RtlogObjectVisitor)
    }
}

struct RtlogObjectVisitor;

impl<'de> serde::de::Visitor<'de> for RtlogObjectVisitor {
    type Value = RtlogObject;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a { kind, value } object")
    }

    fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<RtlogObject, M::Error> {
        let fields = serde::de::value::MapAccessDeserializer::new(map);
        <RtlogEvent as serde::Deserialize>::deserialize(fields).map(RtlogObject)
    }
}

/// The caller's policies, refused with fixed text, and with version floors
/// JS can carry exactly, so every host reads the same verdict.
fn policies(policies_json: &[u8]) -> Result<Policies, Failure> {
    let policies: Policies = serde_json::from_slice(policies_json)
        .map_err(|_| Failure::bad_request("policies must be Policies JSON".into()))?;
    if floors(&policies).any(|floor| floor > MAX_JSON_INTEGER) {
        return Err(Failure::bad_request(
            "policies floors must be at most 2^53 - 1".into(),
        ));
    }
    Ok(policies)
}

fn floors(policies: &Policies) -> impl Iterator<Item = u64> {
    let f = &policies.floors;
    [
        f.amd_crl_milan,
        f.amd_crl_genoa,
        f.amd_crl_turin,
        f.intel_tcb_info,
        f.intel_qe_identity,
    ]
    .into_iter()
}

/// The largest integer a JS number holds exactly: 2^53 − 1.
const MAX_JSON_INTEGER: u64 = (1 << 53) - 1;

/// A JS number, uncoerced: a string, `null` or `true` is not a time.
fn js_unix_seconds(eval_time: &JsValue) -> Result<i64, Failure> {
    let number = eval_time.as_f64().ok_or_else(eval_time_out_of_range)?;
    unix_seconds(number)
}

fn unix_seconds(eval_time: f64) -> Result<i64, Failure> {
    if eval_time.fract() != 0.0 || !(0.0..=MAX_JSON_INTEGER as f64).contains(&eval_time) {
        return Err(eval_time_out_of_range());
    }
    Ok(eval_time as i64)
}

fn eval_time_out_of_range() -> Failure {
    Failure::bad_request("eval_time must be an integer from 0 to 2^53 - 1".into())
}

fn decode_caller_data(caller_data_b64: &str) -> Result<[u8; 64], Failure> {
    let bytes = BASE64.decode(caller_data_b64).ok();
    bytes
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Failure::bad_request("caller_data must be 64 bytes of base64".into()))
}

/// The failure for the attached-collateral exports: a message that could
/// quote the evidence or its collateral becomes fixed text. `failures` and
/// `result` of `policy_rejected` are the verdict, kept as `verify` keeps them.
fn boundary_failure(e: AttestationError) -> Failure {
    let fixed_message = fixed_message(&e);
    let mut failure = Failure::from(e);
    if let Some(message) = fixed_message {
        failure.message = message.into();
    }
    failure
}

/// Text in place of a message that could quote evidence or the caller's
/// inputs. Messages of the variants left out hold only a collateral kind, a
/// platform name or a size.
fn fixed_message(e: &AttestationError) -> Option<&'static str> {
    match e {
        AttestationError::CollateralOutsideValidity { .. }
        | AttestationError::PlatformNotAllowed(_)
        | AttestationError::ReportDataTooLarge { .. }
        | AttestationError::EvidenceTooLarge { .. } => None,
        AttestationError::PolicyRejected { .. } => {
            Some("genuine evidence broke a rule: see failures")
        }
        AttestationError::InvalidParams(_) => Some("the policies or arguments cannot be applied"),
        _ => Some("the evidence or its collateral is malformed or not genuine"),
    }
}

impl From<runtime_measurement::Error> for Failure {
    fn from(e: runtime_measurement::Error) -> Self {
        let kind = match e {
            runtime_measurement::Error::Mismatch(_) => "binding_mismatch",
            runtime_measurement::Error::NotPassed => "not_passed",
            _ => "bad_request",
        };
        Self {
            kind,
            message: e.to_string(),
            failures: Vec::new(),
            result: None,
        }
    }
}

fn decode_b64(name: &str, value: &str) -> Result<Vec<u8>, Failure> {
    BASE64
        .decode(value)
        .map_err(|e| Failure::bad_request(format!("{name} base64: {e}")))
}

/// Lowercase hex, as claims carry register values.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_json<T: serde::de::DeserializeOwned>(name: &str, json: &str) -> Result<T, Failure> {
    serde_json::from_str(json).map_err(|e| Failure::bad_request(format!("{name}: {e}")))
}

/// The canonical `"sha256:<hex>"` form of an image digest or a digest-pinned
/// reference (`name@sha256:<hex>`). Throws (`bad_request`) on a tag,
/// uppercase hex or another algorithm.
#[wasm_bindgen]
pub fn canonical_digest(reference: String) -> Result<String, JsValue> {
    Ok(runtime_measurement::canonical_digest(&reference).map_err(Failure::from)?)
}

/// The RTMR[3] value (hex) of a TDX guest launched with `anchor_b64` (the
/// exact anchor bytes, base64) that measured `digests_json` (a JSON array of
/// canonical digests) in order.
#[wasm_bindgen]
pub fn rtmr3_expected(anchor_b64: String, digests_json: String) -> Result<String, JsValue> {
    Ok(rtmr3_expected_impl(&anchor_b64, &digests_json)?)
}

fn rtmr3_expected_impl(anchor_b64: &str, digests_json: &str) -> Result<String, Failure> {
    let pin = runtime_measurement::BindingPin {
        anchor: Some(decode_b64("anchor", anchor_b64)?),
        extends: parse_json("digests", digests_json)?,
        ..Default::default()
    };
    Ok(to_hex(&pin.expected(PlatformType::Tdx)?))
}

/// The SEV-SNP HOSTDATA (hex) a launcher commits for `anchor_b64`.
#[wasm_bindgen]
pub fn host_data(anchor_b64: String) -> Result<String, JsValue> {
    let anchor = decode_b64("anchor", &anchor_b64)?;
    Ok(to_hex(&runtime_measurement::host_data(&anchor)))
}

/// Lowercase hex, the inverse of [`to_hex`].
fn from_hex(name: &str, value: &str) -> Result<Vec<u8>, Failure> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Failure::bad_request(format!("{name} is not lowercase hex")));
    }
    Ok((0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("checked hex"))
        .collect())
}

fn decode_register(name: &str, value: &str) -> Result<[u8; runtime_measurement::SIZE], Failure> {
    from_hex(name, value)?.try_into().map_err(|_| {
        Failure::bad_request(format!(
            "{name} must be {} bytes",
            runtime_measurement::SIZE
        ))
    })
}

/// `seed(anchor)`: RTMR[3] (hex) on a TDX guest launched with `anchor_b64`
/// and nothing measured yet.
#[wasm_bindgen]
pub fn rtmr3_seed(anchor_b64: String) -> Result<String, JsValue> {
    let anchor = decode_b64("anchor", &anchor_b64)?;
    Ok(to_hex(&runtime_measurement::seed(&anchor)))
}

/// `event(digest)`: the event (hex) a measurer extends for one workload,
/// SHA-384 of the canonical digest string as given.
#[wasm_bindgen]
pub fn rtmr3_event(canonical_digest: String) -> String {
    to_hex(&runtime_measurement::event(&canonical_digest))
}

/// `extend(reg, event)`: the register (hex) after one extend. Both inputs
/// are 48 bytes of hex.
#[wasm_bindgen]
pub fn rtmr3_extend(reg_hex: String, event_hex: String) -> Result<String, JsValue> {
    let reg = decode_register("reg", &reg_hex)?;
    let event = decode_register("event", &event_hex)?;
    Ok(to_hex(&runtime_measurement::extend(&reg, &event)))
}

/// `from_digests_seeded(seed, digests)`: the register (hex) after measuring
/// `digests_json` (a JSON array of canonical digests) in order from
/// `seed_hex`.
#[wasm_bindgen]
pub fn rtmr3_from_digests_seeded(
    seed_hex: String,
    digests_json: String,
) -> Result<String, JsValue> {
    let seed = decode_register("seed", &seed_hex)?;
    let digests: Vec<String> = parse_json("digests", &digests_json)?;
    Ok(to_hex(&runtime_measurement::from_digests_seeded(
        &seed, &digests,
    )))
}

fn family(platform: &str) -> Result<runtime_measurement::Family, Failure> {
    let platform: PlatformType = serde_json::from_value(platform.into())
        .map_err(|e| Failure::bad_request(format!("platform: {e}")))?;
    Ok(runtime_measurement::Family::of(platform)?)
}

/// The digest (hex) `platform`'s binding commits for the launch file
/// `anchor_b64`: SHA-384 on TDX flavours, SHA-256 (HOSTDATA) on SNP ones.
#[wasm_bindgen]
pub fn launch_file_digest(platform: String, anchor_b64: String) -> Result<String, JsValue> {
    Ok(launch_file_digest_impl(&platform, &anchor_b64)?)
}

fn launch_file_digest_impl(platform: &str, anchor_b64: &str) -> Result<String, Failure> {
    let anchor = decode_b64("anchor", anchor_b64)?;
    Ok(to_hex(&runtime_measurement::launch_file_digest(
        family(platform)?,
        &anchor,
    )?))
}

/// Parse a runtime-measurement journal file: `{ digests, skipped }`, the
/// canonical digests in extend order and the malformed lines skipped.
#[wasm_bindgen]
pub fn parse_journal(journal: String) -> Result<String, JsValue> {
    let parsed = runtime_measurement::parse_journal(journal.as_bytes()).map_err(Failure::from)?;
    Ok(serde_json::json!({ "digests": parsed.digests, "skipped": parsed.skipped }).to_string())
}

/// Check that the guest behind `verified_json` (what [`verify`] or
/// [`evaluate`] returned) was launched with `anchor_b64` and measured exactly
/// `digests_json`. Throws `binding_mismatch` when it was not. The result is
/// read as given, not verified again: pass only what `verify` or `evaluate`
/// returned. Prefer the `rtmr3_binding` and `host_data_binding` policy pins,
/// which check the same thing inside `verify`.
#[wasm_bindgen]
pub fn verify_binding(
    verified_json: String,
    anchor_b64: String,
    digests_json: String,
) -> Result<(), JsValue> {
    Ok(verify_binding_impl(
        &verified_json,
        &anchor_b64,
        &digests_json,
    )?)
}

fn verify_binding_impl(
    verified_json: &str,
    anchor_b64: &str,
    digests_json: &str,
) -> Result<(), Failure> {
    let verified: Verified = parse_json("verified", verified_json)?;
    let anchor = decode_b64("anchor", anchor_b64)?;
    let digests: Vec<String> = parse_json("digests", digests_json)?;
    Ok(runtime_measurement::verify_binding(
        &verified, &anchor, &digests,
    )?)
}

/// How many entries of `claimed_json` (the guest's journal, which may run
/// ahead of the quote) the binding in `verified_json` proves. Throws
/// `binding_mismatch` when no prefix matches. As for [`verify_binding`],
/// pass only what `verify` or `evaluate` returned.
#[wasm_bindgen]
pub fn match_binding_prefix(
    verified_json: String,
    anchor_b64: String,
    claimed_json: String,
) -> Result<u32, JsValue> {
    Ok(match_binding_prefix_impl(
        &verified_json,
        &anchor_b64,
        &claimed_json,
    )?)
}

fn match_binding_prefix_impl(
    verified_json: &str,
    anchor_b64: &str,
    claimed_json: &str,
) -> Result<u32, Failure> {
    let verified: Verified = parse_json("verified", verified_json)?;
    let anchor = decode_b64("anchor", anchor_b64)?;
    let claimed: Vec<String> = parse_json("claimed", claimed_json)?;
    let k = runtime_measurement::match_binding_prefix(&verified, &anchor, &claimed)?;
    Ok(k as u32)
}

/// [`match_binding_prefix`] for a guest pinned by its anchor's
/// [`launch_file_digest`] (hex) rather than the anchor.
#[wasm_bindgen]
pub fn match_launch_file_digest_prefix(
    verified_json: String,
    digest_hex: String,
    claimed_json: String,
) -> Result<u32, JsValue> {
    Ok(match_launch_file_digest_prefix_impl(
        &verified_json,
        &digest_hex,
        &claimed_json,
    )?)
}

fn match_launch_file_digest_prefix_impl(
    verified_json: &str,
    digest_hex: &str,
    claimed_json: &str,
) -> Result<u32, Failure> {
    let verified: Verified = parse_json("verified", verified_json)?;
    let digest = from_hex("digest", digest_hex)?;
    let claimed: Vec<String> = parse_json("claimed", claimed_json)?;
    let k = runtime_measurement::match_launch_file_digest_prefix(&verified, &digest, &claimed)?;
    Ok(k as u32)
}

// Native tests for the entry points (`cargo test -p attestation-wasm`): each
// entry point's body lives in an `_impl` function because JsError exposes no
// readable message off-wasm.
#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../attestation/test_data/");
    /// 2026-10-16T00:00:00Z: the fixture collateral is current.
    const NOW: i64 = 1_792_108_800;

    fn read(file: &str) -> Vec<u8> {
        std::fs::read(format!("{DATA}{file}")).unwrap()
    }

    fn tdx_envelope() -> String {
        serde_json::json!({
            "platform": "tdx",
            "evidence": { "quote": BASE64.encode(read("tdx_quote_00a06d080000.dat")) },
        })
        .to_string()
    }

    fn snp_envelope() -> String {
        String::from_utf8(read("snp/live-evidence-genoa.json")).unwrap()
    }

    /// `platform` accepted with its default params.
    fn request(platform: &str) -> String {
        serde_json::json!({ platform: {} }).to_string()
    }

    /// Fetch what `collateral_needed` lists from the fixtures, by URL.
    async fn fetch(envelope: &str) -> String {
        let needed: Vec<String> =
            serde_json::from_str(&collateral_needed_impl(envelope).await.unwrap()).unwrap();
        let file = |url: &str| -> (&str, Option<&str>) {
            match url {
                u if u.ends_with("/vcek/v1/Genoa/crl") => ("amd_crl_genoa.der", None),
                u if u.ends_with("fmspc=00a06d080000") => {
                    ("tcb_info_00a06d080000.json", Some("tcb_signing_chain.pem"))
                }
                u if u.ends_with("/qe/identity") => {
                    ("td_qe_identity.json", Some("tcb_signing_chain.pem"))
                }
                u if u.ends_with("pckcrl?ca=platform") => {
                    ("pck_crl_platform.pem", Some("pck_crl_platform_chain.pem"))
                }
                u if u.ends_with("IntelSGXRootCA.der") => ("root_ca_crl.der", None),
                other => panic!("unexpected URL {other}"),
            }
        };
        let held: Vec<serde_json::Value> = needed
            .iter()
            .map(|url| {
                let (body, chain) = file(url);
                let dir = "collateral/2026-10-14/";
                serde_json::json!({
                    "url": url,
                    "body": BASE64.encode(read(&format!("{dir}{body}"))),
                    "issuer_chain": chain.map(|c| String::from_utf8(read(&format!("{dir}{c}"))).unwrap()),
                })
            })
            .collect();
        serde_json::Value::from(held).to_string()
    }

    async fn evaluate(envelope: &str, policies: &str) -> Result<serde_json::Value, Failure> {
        let collateral = fetch(envelope).await;
        evaluate_impl(envelope, policies, &collateral, Some(NOW))
            .await
            .map(|json| serde_json::from_str(&json).unwrap())
    }

    #[tokio::test]
    async fn tdx_needs_four_intel_pieces_and_passes_with_them() {
        let needed: Vec<serde_json::Value> =
            serde_json::from_str(&collateral_needed_impl(&tdx_envelope()).await.unwrap()).unwrap();
        assert_eq!(needed.len(), 4);
        let r = evaluate(&tdx_envelope(), &request("tdx")).await.unwrap();
        assert_eq!(r["passed"], true);
        assert_eq!(r["tcb_status"]["tcb_status"], "UpToDate");
        assert_eq!(r["crl_ok"], true);
    }

    #[tokio::test]
    async fn dstack_passes_with_the_tdx_pieces() {
        let mut envelope: serde_json::Value = serde_json::from_str(&tdx_envelope()).unwrap();
        envelope["platform"] = "dstack".into();
        let r = evaluate(&envelope.to_string(), &request("dstack"))
            .await
            .unwrap();
        assert_eq!(r["passed"], true);
        assert_eq!(r["platform"], "dstack");
    }

    #[tokio::test]
    async fn snp_with_an_inline_vcek_needs_only_the_crl() {
        let needed: Vec<serde_json::Value> =
            serde_json::from_str(&collateral_needed_impl(&snp_envelope()).await.unwrap()).unwrap();
        assert_eq!(needed.len(), 1);
        let r = evaluate(&snp_envelope(), &request("snp")).await.unwrap();
        assert_eq!(r["passed"], true);
        assert_eq!(r["crl_ok"], true);
    }

    #[tokio::test]
    async fn snp_measurement_registers_are_checked() {
        use sha2::{Digest, Sha384};
        let report = read("snp/kmr-full-report.bin");
        let envelope = serde_json::json!({
            "platform": "snp",
            "evidence": {
                "attestation_report": BASE64.encode(&report),
                "cert_chain": { "vcek": BASE64.encode(read("snp/kmr-vcek.der")) },
                "event_log": BASE64.encode(read("snp/kmr-full-event-log.bin")),
            },
        })
        .to_string();
        let held = fetch(&envelope).await;
        // The registers after the whole log, replayed with sha2 directly.
        let mut replayed = [[0u8; 48]; 16];
        for entry in read("snp/kmr-full-event-log.bin").chunks(49) {
            let r = &mut replayed[entry[0] as usize];
            *r = Sha384::new()
                .chain_update(*r)
                .chain_update(&entry[1..])
                .finalize()
                .into();
        }
        let registers: Vec<String> = replayed.iter().map(|r| BASE64.encode(r)).collect();
        let evaluate = |registers: &[String]| {
            let policies = serde_json::json!({ "snp": {
                "report_data": BASE64.encode(read("snp/kmr-full-caller-data.bin")),
                "launch_digest": BASE64.encode(&report[0x90..0xC0]),
                "measurement_registers": registers,
            } })
            .to_string();
            let (envelope, held) = (envelope.clone(), held.clone());
            // 2026-10-20, inside the kernel guest VCEK's window.
            async move {
                let r = evaluate_impl(&envelope, &policies, &held, Some(1_792_454_400));
                serde_json::from_str::<serde_json::Value>(&r.await.unwrap()).unwrap()
            }
        };
        let r = evaluate(&registers).await;
        assert_eq!(r["measurement_registers"]["event_count"], 4096);
        assert_eq!(r["measurement_registers_match"], true);
        assert_eq!(r["passed"], true);

        let r = evaluate(&registers[..15]).await;
        assert_eq!(r["measurement_registers_match"], false);
        assert_eq!(r["passed"], false);
    }

    #[tokio::test]
    async fn missing_or_forged_collateral_throws() {
        let err = evaluate_impl(&tdx_envelope(), &request("tdx"), "[]", Some(NOW))
            .await
            .unwrap_err();
        assert_eq!(err.kind, "collateral_unavailable", "{err:?}");

        let mut held: Vec<serde_json::Value> =
            serde_json::from_str(&fetch(&snp_envelope()).await).unwrap();
        let mut crl = BASE64.decode(held[0]["body"].as_str().unwrap()).unwrap();
        *crl.last_mut().unwrap() ^= 1;
        held[0]["body"] = BASE64.encode(crl).into();
        let err = evaluate_impl(
            &snp_envelope(),
            &request("snp"),
            &serde_json::Value::from(held).to_string(),
            Some(NOW),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind, "verification_failed", "{err:?}");
    }

    #[tokio::test]
    async fn forged_evidence_throws_and_names_no_collateral() {
        let mut quote = read("tdx_quote_00a06d080000.dat");
        quote[48 + 520] ^= 1;
        let forged = serde_json::json!({
            "platform": "tdx",
            "evidence": { "quote": BASE64.encode(quote) },
        })
        .to_string();
        let err = collateral_needed_impl(&forged).await.unwrap_err();
        assert_eq!(err.kind, "verification_failed", "{err:?}");
    }

    #[tokio::test]
    async fn evaluate_answers_broken_rules_as_values_and_verify_throws() {
        let policies = serde_json::json!({
            "tdx": { "rtmr3": BASE64.encode([0; 48]), "report_data": BASE64.encode("another nonce") },
        })
        .to_string();
        let r = evaluate(&tdx_envelope(), &policies).await.unwrap();
        assert_eq!(r["passed"], false);
        assert_eq!(r["rtmr_match"][3], false);
        assert_eq!(r["report_data_match"], false);

        let collateral = fetch(&tdx_envelope()).await;
        let err = verify_impl(&tdx_envelope(), &policies, &collateral, Some(NOW))
            .await
            .unwrap_err();
        assert_eq!(err.kind, "policy_rejected", "{err:?}");
        assert_eq!(err.failures, ["report_data_match", "rtmr_match[3]"]);
        let result: serde_json::Value = serde_json::from_str(&err.result.unwrap()).unwrap();
        assert_eq!(result, r);
    }

    #[tokio::test]
    async fn verify_answers_as_evaluate_when_every_rule_held() {
        for (envelope, platform) in [(tdx_envelope(), "tdx"), (snp_envelope(), "snp")] {
            let (collateral, policies) = (fetch(&envelope).await, request(platform));
            let verified = verify_impl(&envelope, &policies, &collateral, Some(NOW));
            let evaluated = evaluate_impl(&envelope, &policies, &collateral, Some(NOW));
            assert_eq!(verified.await.unwrap(), evaluated.await.unwrap());
        }
    }

    #[tokio::test]
    async fn bad_requests_throw_before_verification() {
        let short_pin = serde_json::json!({ "tdx": { "rtmr3": BASE64.encode([0; 47]) } });
        let bad_tcb = serde_json::json!({ "snp": { "min_tcb": { "tee": 1 } } });
        let empty_set = serde_json::json!({ "tdx": { "accepted_tcb_statuses": [] } });
        for policies in [
            "{".to_string(),
            request("nope"),
            short_pin.to_string(),
            bad_tcb.to_string(),
            empty_set.to_string(),
        ] {
            let err = evaluate_impl(&tdx_envelope(), &policies, "[]", Some(NOW))
                .await
                .unwrap_err();
            assert_eq!(err.kind, "bad_request", "{err:?}");
        }
    }

    #[tokio::test]
    async fn the_answer_is_the_librarys() {
        for (envelope, platform) in [(tdx_envelope(), "tdx"), (snp_envelope(), "snp")] {
            let collateral = fetch(&envelope).await;
            let wasm = evaluate_impl(&envelope, &request(platform), &collateral, Some(NOW))
                .await
                .unwrap();
            let held: Vec<AttachedCollateral> = serde_json::from_str(&collateral).unwrap();
            let ctx = Context::held(held.into_iter().map(|h| (h.url, h.body, h.issuer_chain)))
                .at(NOW)
                .unwrap();
            let policies = serde_json::from_str(&request(platform)).unwrap();
            let lib = Verifier::new(ctx)
                .evaluate(envelope.as_bytes(), &policies)
                .await
                .unwrap();
            let mut lib_json = serde_json::to_value(&lib).unwrap();
            lib_json["passed"] = lib.passed().into();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&wasm).unwrap(),
                lib_json
            );
        }
    }

    /// The shared TDX RTMR[3] hardware vector, with the collateral recorded
    /// at its capture time.
    mod rtmr3 {
        use super::*;

        const HW: &str = "tdx-rtmr3-hw/";
        /// 2026-12-04T09:15:19Z, the capture time.
        const CAPTURED: i64 = 1_796_375_719;
        const EXPECTED: &str = "7026a45a1a338edb2fdcb89baefa136bc60707d5b8088332308110b56afcaa13211079090fc49fd762359b0c4f932852";

        fn lines(file: &str) -> Vec<String> {
            String::from_utf8(read(&format!("{HW}{file}")))
                .unwrap()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        fn anchor() -> String {
            BASE64.encode(read(&format!("{HW}anchor.pem")))
        }

        /// The cache files are `{ url, body, issuer_chain }`, the shape
        /// `evaluate` takes.
        fn collateral() -> String {
            let dir = format!("{DATA}{HW}collateral/rs-cache/attestation");
            let held: Vec<serde_json::Value> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| {
                    serde_json::from_slice(&std::fs::read(e.unwrap().path()).unwrap()).unwrap()
                })
                .collect();
            serde_json::Value::from(held).to_string()
        }

        async fn evaluate(binding: Option<Vec<String>>) -> serde_json::Value {
            let mut tdx = serde_json::json!({
                "report_data": BASE64.encode(read(&format!("{HW}nonce.bin"))),
            });
            if let Some(extends) = binding {
                tdx["rtmr3_binding"] =
                    serde_json::json!({ "anchor": anchor(), "extends": extends });
            }
            let policies = serde_json::json!({ "tdx": tdx }).to_string();
            let envelope = String::from_utf8(read(&format!("{HW}evidence.json"))).unwrap();
            let json = evaluate_impl(&envelope, &policies, &collateral(), Some(CAPTURED))
                .await
                .unwrap();
            serde_json::from_str(&json).unwrap()
        }

        #[tokio::test]
        async fn the_rtmr3_binding_pin_is_a_rule() {
            let r = evaluate(Some(lines("digests.txt"))).await;
            assert_eq!(r["rtmr3_binding_match"], true);
            assert_eq!(r["passed"], true);
            let r = evaluate(Some(lines("journal.txt"))).await;
            assert_eq!(r["rtmr3_binding_match"], false);
            assert_eq!(r["passed"], false);
        }

        #[tokio::test]
        async fn bindings_are_checked_on_an_evaluated_result() {
            let verified = evaluate(None).await.to_string();
            let digests = serde_json::to_string(&lines("digests.txt")).unwrap();
            let journal = serde_json::to_string(&lines("journal.txt")).unwrap();
            verify_binding_impl(&verified, &anchor(), &digests).unwrap();
            let err = verify_binding_impl(&verified, &anchor(), &journal).unwrap_err();
            assert_eq!(err.kind, "binding_mismatch", "{err:?}");
            assert_eq!(
                match_binding_prefix_impl(&verified, &anchor(), &journal).unwrap(),
                4
            );
            let err = match_binding_prefix_impl(&verified, &BASE64.encode("other"), &journal)
                .unwrap_err();
            assert_eq!(err.kind, "binding_mismatch", "{err:?}");
            for (verified, anchor, list) in [
                ("{", anchor(), digests.clone()),
                (verified.as_str(), "!".into(), digests.clone()),
                (verified.as_str(), String::new(), digests.clone()),
            ] {
                let err = verify_binding_impl(verified, &anchor, &list).unwrap_err();
                assert_eq!(err.kind, "bad_request", "{err:?}");
            }
            // A result that did not pass binds nothing.
            let mut failed: serde_json::Value = serde_json::from_str(&verified).unwrap();
            failed["report_data_match"] = false.into();
            let err = verify_binding_impl(&failed.to_string(), &anchor(), &digests).unwrap_err();
            assert_eq!(err.kind, "not_passed", "{err:?}");
            let mut stale: serde_json::Value = serde_json::from_str(&verified).unwrap();
            stale["collateral"][0]["current"] = false.into();
            stale["collateral"][0]["stale"] = false.into();
            let err =
                match_binding_prefix_impl(&stale.to_string(), &anchor(), &journal).unwrap_err();
            assert_eq!(err.kind, "not_passed", "{err:?}");
            // A journal holds canonical digests only.
            let err =
                match_binding_prefix_impl(&verified, &anchor(), "[\"nginx:latest\"]").unwrap_err();
            assert_eq!(err.kind, "bad_request", "{err:?}");
        }

        #[test]
        fn the_conventions_match_the_hardware() {
            let digests = serde_json::to_string(&lines("digests.txt")).unwrap();
            assert_eq!(rtmr3_expected_impl(&anchor(), &digests).unwrap(), EXPECTED);
            let err = rtmr3_expected_impl(&anchor(), "[\"sha256:AB\"]").unwrap_err();
            assert_eq!(err.kind, "bad_request", "{err:?}");
            let journal = String::from_utf8(read(&format!("{HW}journal.txt"))).unwrap();
            let parsed: serde_json::Value =
                serde_json::from_str(&parse_journal(journal).unwrap()).unwrap();
            assert_eq!(parsed["digests"].as_array().unwrap().len(), 5);
            assert_eq!(
                canonical_digest(format!("app@{}", lines("digests.txt")[0])).unwrap(),
                lines("digests.txt")[0]
            );
            assert_eq!(host_data(BASE64.encode("anchor bytes")).unwrap().len(), 64);
        }

        #[test]
        fn the_primitives_fold_to_the_quoted_register() {
            let seed = rtmr3_seed(anchor()).unwrap();
            let digests = lines("digests.txt");
            let folded = digests.iter().fold(seed.clone(), |reg, d| {
                rtmr3_extend(reg, rtmr3_event(d.clone())).unwrap()
            });
            assert_eq!(folded, EXPECTED);
            let digests_json = serde_json::to_string(&digests).unwrap();
            assert_eq!(
                rtmr3_from_digests_seeded(seed, digests_json).unwrap(),
                EXPECTED
            );
            for (name, reg, event) in [
                ("short register", "00".repeat(47), "00".repeat(48)),
                ("uppercase event", "00".repeat(48), "AA".repeat(48)),
                ("odd length", "0".repeat(95), "00".repeat(48)),
            ] {
                let err = decode_register("reg", &reg)
                    .and_then(|_| decode_register("event", &event))
                    .unwrap_err();
                assert_eq!(err.kind, "bad_request", "{name}");
            }
        }

        #[tokio::test]
        async fn a_launch_file_digest_pins_like_its_anchor() {
            let digest = launch_file_digest_impl("tdx", &anchor()).unwrap();
            assert_eq!(digest.len(), 96);
            assert_eq!(
                launch_file_digest_impl("gcp-snp", &anchor()).unwrap().len(),
                64
            );
            for (name, platform, anchor) in [
                ("dstack has no convention", "dstack", anchor()),
                ("unknown platform", "sgx", anchor()),
                ("empty anchor", "tdx", String::new()),
            ] {
                let err = launch_file_digest_impl(platform, &anchor).unwrap_err();
                assert_eq!(err.kind, "bad_request", "{name}");
            }

            let verified = evaluate(None).await.to_string();
            let journal = serde_json::to_string(&lines("journal.txt")).unwrap();
            assert_eq!(
                match_launch_file_digest_prefix_impl(&verified, &digest, &journal).unwrap(),
                4
            );
            let snp_width = launch_file_digest_impl("snp", &anchor()).unwrap();
            for (name, digest, kind) in [
                ("wrong width", snp_width.as_str(), "bad_request"),
                ("not hex", "zz", "bad_request"),
                ("other anchor", &"ab".repeat(48), "binding_mismatch"),
            ] {
                let err =
                    match_launch_file_digest_prefix_impl(&verified, digest, &journal).unwrap_err();
                assert_eq!(err.kind, kind, "{name}: {err:?}");
            }
        }
    }

    #[tokio::test]
    async fn evidence_for_a_platform_not_listed_throws() {
        let err = evaluate(&tdx_envelope(), &request("snp"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, "platform_not_allowed", "{err:?}");
    }

    #[test]
    fn eval_time_is_a_json_exact_integer() {
        let max = MAX_JSON_INTEGER as f64;
        assert_eq!(unix_seconds(0.0).unwrap(), 0);
        assert_eq!(unix_seconds(max).unwrap(), (1 << 53) - 1);
        for bad in [-1.0, 1.5, max + 1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(unix_seconds(bad).unwrap_err().kind, "bad_request");
        }
    }

    #[test]
    fn caller_data_is_64_bytes_and_never_quoted() {
        let exact = BASE64.encode([7; 64]);
        assert_eq!(decode_caller_data(&exact).unwrap(), [7; 64]);
        for bad in [
            BASE64.encode([7; 63]),
            BASE64.encode([7; 65]),
            "canary!".into(),
        ] {
            let failure = decode_caller_data(&bad).unwrap_err();
            assert_eq!(failure.kind, "bad_request");
            assert!(!failure.message.contains("canary"));
        }
    }

    #[test]
    fn only_messages_that_cannot_quote_evidence_are_kept() {
        let failure = boundary_failure(AttestationError::CertChainError("canary".into()));
        assert_eq!(failure.kind, "verification_failed");
        assert!(!failure.message.contains("canary"));
        let outside = AttestationError::CollateralOutsideValidity {
            collateral: "pck-crl".into(),
        };
        let failure = boundary_failure(outside);
        assert_eq!(failure.kind, "collateral_outside_validity");
        assert!(failure.message.contains("pck-crl"));
    }

    #[tokio::test]
    async fn ungrounded_registers_sit_beside_the_result_never_in_it() {
        let envelope = snp_envelope();
        let collateral = fetch(&envelope).await;
        let verified = evaluated(&envelope, &request("snp"), &collateral, Some(NOW))
            .await
            .unwrap();
        let registers = UngroundedRegisters {
            event_count: 3,
            register_0: [0xab; 48],
        };
        let text = verdict_with_ungrounded_registers(&verified, &registers);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["ungrounded_registers"]["event_count"], 3);
        assert_eq!(json["ungrounded_registers"]["register_0"], "ab".repeat(48));
        assert_eq!(json["result"]["passed"], verified.passed());
        assert!(json["result"]["measurement_registers"].is_null());
        assert!(json["result"].get("ungrounded_registers").is_none());
    }

    // attestation-spec@0f0b7b2 test-vectors/rtlog.json, first case.
    #[test]
    fn rtlog_replay_matches_the_public_vector() {
        let events = r#"[{"kind":"app","value":"café <>&"}]"#;
        assert_eq!(
            replay_rtlog_json(events.as_bytes()).unwrap(),
            "a3504066c7dbc10cd2f4cebb3825f41834a05ecd676ceea43b533a504dc244230086ac3e816628ee814913a00e8c36dd"
        );
        for bad in [
            r#"{"kind":"app"}"#,
            r#"[{"kind":"app","value":"x","more":1}]"#,
            r#"[["app","x"]]"#,
            r#"[{"kind":"app","kind":"b","value":"x"}]"#,
        ] {
            let failure = replay_rtlog_json(bad.as_bytes()).unwrap_err();
            assert_eq!(failure.kind, "bad_request");
        }
    }

    #[test]
    fn rtlog_events_are_objects_with_each_key_once() {
        let reordered = r#" [ { "value" : "café <>&" , "kind" : "app" } ] "#;
        assert_eq!(
            replay_rtlog_json(reordered.as_bytes()).unwrap(),
            replay_rtlog_json(r#"[{"kind":"app","value":"café <>&"}]"#.as_bytes()).unwrap()
        );
        assert_eq!(
            replay_rtlog_json(b"[]").unwrap(),
            to_hex(&runtime_measurement::replay_rtlog(&[]).unwrap())
        );
        for bad in [
            r#"[{"kind":"CANARY","kind":"CANARY","value":"x"}]"#,
            r#"[{"kind":"app","value":"CANARY","value":"CANARY"}]"#,
            r#"[{"kind":"app","value":"x","CANARY":1}]"#,
            r#"[{"kind":"app","value":"x"},["CANARY","x"]]"#,
            r#"[{"kind":"app"}]"#,
            r#"[{"kind":"app","value":1}]"#,
            r#"["CANARY"]"#,
            r#"[null]"#,
            r#"[{"kind":"app","value":"x"}] CANARY"#,
        ] {
            let failure = replay_rtlog_json(bad.as_bytes()).unwrap_err();
            assert_eq!(failure.kind, "bad_request");
            assert_eq!(
                failure.message,
                "events must be a JSON array of { kind, value }"
            );
        }
    }
}

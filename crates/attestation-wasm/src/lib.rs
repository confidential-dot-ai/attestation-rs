//! The verifier for browsers and other JS runtimes. Evidence normally
//! carries its own collateral, which is used first. WASM does no network or
//! disk I/O, so for anything the evidence lacks the caller fetches the vendor
//! URLs [`collateral_needed`] lists and hands the responses to [`verify`] (or
//! [`evaluate`]), which verifies each piece exactly as the native verifier
//! does. [`verify_attached_current`] and its SEV-SNP register variant use only
//! the collateral the evidence carries.

// A raw build off wasm32 has no exports (`raw.rs` is wasm32-only), so the
// shared verifier helpers have no caller there.
#![cfg_attr(
    not(any(feature = "js", all(feature = "raw", target_arch = "wasm32"))),
    allow(dead_code)
)]

#[cfg(all(feature = "js", feature = "raw"))]
compile_error!("the js and raw builds are separate artifacts: enable one");

#[cfg(all(feature = "raw", target_arch = "wasm32"))]
mod raw;

#[cfg(feature = "js")]
mod js;
#[cfg(feature = "js")]
pub use js::*;

use attestation::{
    runtime_measurement, AttestationError, Context, PlatformType, Policies, SnpFamilyFloors,
    UngroundedRegisters, Verified, Verifier,
};
use serde::de::DeserializeOwned;

/// Why a call failed. Thrown as a JS `Error` with this `kind` (in the raw
/// build, answered as JSON), named like the API's error keys:
/// - `collateral_unavailable`: a piece of collateral is missing; fetch and
///   retry.
/// - `bad_request`: the call's arguments or params cannot be applied.
/// - `platform_not_allowed`: the evidence is for a platform not accepted.
/// - `policy_rejected`: genuine evidence broke a rule ([`verify`], the
///   attached-collateral exports and the raw build's `attestation_verify_current`).
///   The Error also has `failures`, the rules it broke, and `result`, the whole
///   verdict as [`evaluate`] returns it.
/// - `verification_failed`: the evidence, or its collateral, is not genuine.
/// - `collateral_outside_validity`: collateral the verdict used was outside
///   its validity window at the evaluation time ([`verify_attached_current`],
///   its SEV-SNP register variant, and the raw build's `attestation_verify_current`).
/// - `internal`: a verifier did not finish in one step (the raw build only).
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

/// `verified` as JSON, with `passed`.
fn verdict(verified: &Verified) -> String {
    serde_json::to_string_pretty(&verdict_json(verified)).expect("JSON serializes")
}

fn verdict_json(verified: &Verified) -> serde_json::Value {
    let mut json = serde_json::to_value(verified).expect("verdicts serialize");
    json["passed"] = verified.passed().into();
    json
}

/// The vendor URLs `ctx` lacks to verify `envelope`, as a JSON array.
/// Evidence that is malformed or not genuine is the error, except SEV-SNP
/// evidence without a VEK: its VCEK is named from the unverified report.
async fn collateral_needed_in(envelope: &[u8], ctx: Context) -> Result<String, AttestationError> {
    let verifier = Verifier::new(ctx);
    match verifier.evaluate(envelope, &Policies::all()).await {
        Ok(_) | Err(AttestationError::CollateralUnavailable { .. }) => {}
        Err(e) => return Err(e),
    }
    let needed = verifier.context().store().missing();
    Ok(serde_json::to_string(&needed).expect("URLs serialize"))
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

fn unix_seconds(eval_time: f64) -> Result<i64, Failure> {
    if eval_time.fract() != 0.0 || !(0.0..=MAX_JSON_INTEGER as f64).contains(&eval_time) {
        return Err(eval_time_out_of_range());
    }
    Ok(eval_time as i64)
}

fn eval_time_out_of_range() -> Failure {
    Failure::bad_request("eval_time must be an integer from 0 to 2^53 - 1".into())
}

/// The failure for the exports that judge at `eval_time`: a message that could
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
        AttestationError::CollateralUnavailable { .. } => {
            Some("collateral the evidence needs is not held")
        }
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

/// The SEV-SNP HOSTDATA (hex) a launcher commits for `anchor`.
fn host_data_hex(anchor: &[u8]) -> String {
    to_hex(&runtime_measurement::host_data(anchor))
}

/// The digest (hex) `platform`'s binding commits for the launch file
/// `anchor`: SHA-384 on TDX flavours, SHA-256 (HOSTDATA) on SNP ones.
fn launch_file_digest_hex(platform: &str, anchor: &[u8]) -> Result<String, Failure> {
    let digest = runtime_measurement::launch_file_digest(family(platform)?, anchor)?;
    Ok(to_hex(&digest))
}

fn family(platform: &str) -> Result<runtime_measurement::Family, Failure> {
    let platform: PlatformType = serde_json::from_value(platform.into())
        .map_err(|e| Failure::bad_request(format!("platform: {e}")))?;
    Ok(runtime_measurement::Family::of(platform)?)
}

/// The RTMR[3] value (hex) of a TDX guest launched with `anchor` that
/// measured `digests_json` (a JSON array of canonical digests) in order.
fn rtmr3_expected_hex(anchor: Vec<u8>, digests_json: &[u8]) -> Result<String, Failure> {
    let pin = runtime_measurement::BindingPin {
        anchor: Some(anchor),
        extends: parse_json("digests", digests_json)?,
        ..Default::default()
    };
    Ok(to_hex(&pin.expected(PlatformType::Tdx)?))
}

fn parse_json<T: DeserializeOwned>(name: &str, json: impl AsRef<[u8]>) -> Result<T, Failure> {
    serde_json::from_slice(json.as_ref()).map_err(|e| Failure::bad_request(format!("{name}: {e}")))
}

/// Lowercase hex, as claims carry register values.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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

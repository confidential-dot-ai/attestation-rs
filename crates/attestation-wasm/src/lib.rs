//! The verifier for browsers and other JS runtimes. Evidence normally
//! carries its own collateral, which is used first. WASM does no network or
//! disk I/O, so for anything the evidence lacks the caller fetches the vendor
//! URLs [`collateral_needed`] lists and hands the responses to [`verify`] (or
//! [`evaluate`]), which verifies each piece exactly as the native verifier
//! does.

use wasm_bindgen::prelude::*;

use attestation::{AttachedCollateral, AttestationError, Context, Policies, Verified, Verifier};

/// Why a call failed. Thrown as a JS `Error` with this `kind`, named like
/// the API's error keys:
/// - `collateral_unavailable`: a piece of collateral is missing; fetch and
///   retry.
/// - `bad_request`: the call's arguments or params cannot be applied.
/// - `platform_not_allowed`: the evidence is for a platform not accepted.
/// - `policy_rejected`: genuine evidence broke a rule ([`verify`] only). The
///   Error also has `failures`, the rules it broke, and `result`, the whole
///   verdict as [`evaluate`] returns it.
/// - `verification_failed`: the evidence, or its collateral, is not genuine.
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
    let mut json = serde_json::to_value(verified).expect("verdicts serialize");
    json["passed"] = verified.passed().into();
    serde_json::to_string_pretty(&json).expect("JSON serializes")
}

// Native tests for the entry points (`cargo test -p attestation-wasm`): each
// entry point's body lives in an `_impl` function because JsError exposes no
// readable message off-wasm.
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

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

    #[tokio::test]
    async fn evidence_for_a_platform_not_listed_throws() {
        let err = evaluate(&tdx_envelope(), &request("snp"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, "platform_not_allowed", "{err:?}");
    }
}

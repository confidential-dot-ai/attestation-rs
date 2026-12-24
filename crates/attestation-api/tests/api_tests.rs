use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tower::ServiceExt;

use attestation_api::config::Config;
use attestation_api::mode::Mode;
use attestation_api::server::{build_api_router, build_router};
use attestation_api::site::{Site, SiteConfig};
use attestation_api::AppState;

/// Build a test state with no auth and attestation enabled (default).
fn test_state() -> AppState {
    test_state_with(|_| {})
}

/// Build a test state, applying the given customisation closure to the config.
fn test_state_with(f: impl FnOnce(&mut Config)) -> AppState {
    let mut config = Config::default();
    f(&mut config);
    AppState {
        admission: Arc::new(attestation_api::admission::Admission::new(&config.verify)),
        config: Arc::new(config),
        token_issuer: None,
        mode: Mode::Stock(Arc::new(attestation::Verifier::new(
            attestation::Context::new(),
        ))),
    }
}

/// A verifier that holds Intel's collateral for the TDX fixtures and Google's
/// endorsement of the GCP TDX quote's firmware, evaluated while they are
/// current, and fetches nothing.
fn held_verifier(endorsement_body: &[u8]) -> Arc<attestation::Verifier> {
    let ctx = attestation::Context::offline();
    Arc::new(held_in(ctx, Some(endorsement_body)))
}

/// As [`held_verifier`], on `ctx`.
fn held_in(ctx: attestation::Context, endorsement: Option<&[u8]>) -> attestation::Verifier {
    use attestation::collateral::*;
    const DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../attestation/test_data/collateral/2026-10-14/"
    );
    let held = |url: String, file: &str, chain: Option<&str>| {
        let body = std::fs::read(format!("{DIR}{file}")).unwrap();
        let chain = chain.map(|c| std::fs::read_to_string(format!("{DIR}{c}")).unwrap());
        (url, body, chain)
    };
    let signing = Some("tcb_signing_chain.pem");
    let tcb_info = |fmspc: &str| {
        let url = TcbInfo::url(&hex::decode(fmspc).unwrap().try_into().unwrap());
        held(url, &format!("tcb_info_{fmspc}.json"), signing)
    };
    let mrtd = hex::decode("c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5").unwrap();
    let mut held = vec![
        tcb_info("00a06d080000"),
        tcb_info("50806f000000"),
        tcb_info("00806f050000"),
        held(QeIdentity::url(&()), "td_qe_identity.json", signing),
        held(
            PckCrl::url(&PckCa::Platform),
            "pck_crl_platform.der",
            Some("pck_crl_platform_chain.pem"),
        ),
        held(
            PckCrl::url(&PckCa::Processor),
            "pck_crl_processor.pem",
            Some("pck_crl_processor_chain.pem"),
        ),
        held(RootCrl::url(&()), "root_ca_crl.der", None),
    ];
    if let Some(body) = endorsement {
        let url = GceEndorsement::url(&(attestation::PlatformType::GcpTdx, mrtd));
        held.push((url, body.to_vec(), None));
    }
    // 2026-10-16T00:00:00Z.
    attestation::Verifier::new(ctx.with_held(held).at(1_792_108_800).unwrap())
}

const GCP_ENDORSEMENT: &[u8] =
    include_bytes!("../../attestation/test_data/gcp_tdx/endorsement-c1ee9c16.binarypb");

/// A verifier that holds the fixtures' collateral, with a token issuer.
fn offline_state_with(f: impl FnOnce(&mut Config)) -> AppState {
    let mut state = test_state_with(f);
    state.mode = Mode::Stock(held_verifier(GCP_ENDORSEMENT));
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
    let issuer = attestation_api::token::issuer::TokenIssuer::new(
        signing_key,
        "test-issuer".to_string(),
        std::time::Duration::from_secs(300),
    )
    .unwrap();
    state.token_issuer = Some(Arc::new(issuer));
    state
}

/// A TDX v4 quote minted with the TD debug attribute set.
const TDX_V4_QUOTE: &[u8] = include_bytes!("../../attestation/test_data/tdx_quote_4.dat");

/// The quote's `report_data`: TD report body offset 520, after the 48-byte header.
fn tdx_v4_report_data() -> String {
    BASE64.encode(&TDX_V4_QUOTE[568..632])
}

fn tdx_v4_evidence() -> serde_json::Value {
    serde_json::json!({ "quote": BASE64.encode(TDX_V4_QUOTE) })
}

async fn post_verify(state: AppState, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let (status, _, json) = post_verify_with_retry_after(state, body).await;
    (status, json)
}

/// `post_verify`, with the answer's `Retry-After` header.
async fn post_verify_with_retry_after(
    state: AppState,
    body: serde_json::Value,
) -> (StatusCode, Option<String>, serde_json::Value) {
    let resp = build_api_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/verify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, retry_after, serde_json::from_slice(&body).unwrap())
}

fn has_tee() -> bool {
    #[cfg(target_os = "linux")]
    {
        attestation::detect().is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

// --- Basic endpoint tests (no auth) ---

#[tokio::test]
async fn health_returns_ok() {
    let state = test_state();
    let app = build_api_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["mode"], "stock");
    assert!(json.get("generation").is_none());
    assert_eq!(json["token_issuer"], false);
}

#[tokio::test]
async fn platform_endpoint() {
    let state = test_state();
    let app = build_api_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/platform")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    if has_tee() {
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["platform"].is_string());
    } else {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test]
async fn verify_rejects_invalid_evidence() {
    let state = test_state();
    let app = build_api_router(state);

    let body = serde_json::json!({
        "platform": "snp",
        "evidence": {},
        "policies": { "snp": {} }
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/verify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "verification_failed");
}

#[tokio::test]
async fn verify_rejects_expected_measurement_of_wrong_length() {
    let state = test_state();
    let app = build_api_router(state);

    let body = serde_json::json!({
        "platform": "snp",
        "evidence": {},
        "policies": { "snp": { "launch_digest": "AAAA" } }
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/verify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "bad_request");
}

#[tokio::test]
async fn verify_refuses_evidence_for_a_platform_without_policy() {
    for policies in [
        serde_json::json!({"snp": {}}),
        serde_json::json!({"tdx": null}),
        serde_json::json!({}),
    ] {
        let (status, json) = post_verify(
            offline_state_with(|_| {}),
            serde_json::json!({
                "platform": "tdx",
                "evidence": tdx_v4_evidence(),
                "policies": policies
            }),
        )
        .await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["error"], "platform_not_allowed");
    }
}

#[tokio::test]
async fn verify_passes_the_tdx_fixture_offline() {
    let (status, json) = post_verify(
        offline_state_with(|c| c.attestation.allow_debug = true),
        serde_json::json!({
            "platform": "tdx",
            "evidence": tdx_v4_evidence(),
            "policies": { "tdx": { "allow_debug": true, "report_data": tdx_v4_report_data(),
                "accepted_tcb_statuses": ["UpToDate", "OutOfDate"] } }
        }),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["passed"], true);
    assert!(json.get("token").is_none());
}

#[tokio::test]
async fn policies_accept_only_an_up_to_date_tcb_unless_listed() {
    let post = |tdx: serde_json::Value| {
        let body =
            json!({ "platform": "tdx", "evidence": tdx_v4_evidence(), "policies": { "tdx": tdx } });
        post_verify(
            offline_state_with(|c| c.attestation.allow_debug = true),
            body,
        )
    };
    let (status, json) = post(json!({ "allow_debug": true })).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["passed"], false);
    assert_eq!(json["result"]["tcb_status_accepted"], false);
    assert_eq!(json["result"]["tcb_status"]["tcb_status"], "OutOfDate");

    let listed = json!({ "allow_debug": true, "accepted_tcb_statuses": ["UpToDate", "OutOfDate"] });
    let (status, json) = post(listed).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["passed"], true);
}

#[tokio::test]
async fn verify_applies_the_rtmr3_binding_pin() {
    let (status, json) = post_verify(
        offline_state_with(|c| c.attestation.allow_debug = true),
        serde_json::json!({
            "platform": "tdx",
            "evidence": tdx_v4_evidence(),
            "policies": { "tdx": {
                "allow_debug": true,
                "accepted_tcb_statuses": ["UpToDate", "OutOfDate"],
                "report_data": tdx_v4_report_data(),
                "rtmr3_binding": { "anchor": BASE64.encode("anchor bytes\n") },
            } }
        }),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["result"]["tcb_status_accepted"], true, "{json}");
    assert_eq!(json["result"]["rtmr3_binding_match"], false, "{json}");
    assert_eq!(json["passed"], false);
}

#[tokio::test]
async fn verify_returns_400_on_invalid_params() {
    let state = offline_state_with(|c| c.attestation.allow_debug = true);
    for tdx in [
        serde_json::json!({ "allow_debug": true, "accepted_tcb_statuses": [] }),
        serde_json::json!({ "allow_debug": true, "report_data": BASE64.encode([0u8; 65]) }),
        serde_json::json!({ "allow_debug": true, "rtmr3_binding": { "anchor": "" } }),
        serde_json::json!({
            "allow_debug": true,
            "rtmr3_binding": { "anchor": "AQI=", "extends": ["nginx:latest"] },
        }),
    ] {
        let (status, json) = post_verify(
            state.clone(),
            serde_json::json!({
                "platform": "tdx",
                "evidence": tdx_v4_evidence(),
                "policies": { "tdx": tdx }
            }),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"], "bad_request");
    }
}

fn enable_all_floors(c: &mut Config) {
    c.attestation.allow_debug = true;
    c.attestation.allow_revoked_or_unlisted_tcb = true;
    c.attestation.allow_nonzero_vmpl = true;
}

/// `policies` is refused when only `close_floor` is off, and accepted when
/// every floor is open.
async fn assert_floor(close_floor: fn(&mut Config), policies: serde_json::Value) {
    let body = serde_json::json!({
        "platform": "tdx",
        "evidence": tdx_v4_evidence(),
        "policies": policies
    });
    let refusing = offline_state_with(|c| {
        enable_all_floors(c);
        close_floor(c);
    });
    let (status, json) = post_verify(refusing, body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{policies}");
    assert_eq!(json["error"], "bad_request");

    let (status, _) = post_verify(offline_state_with(enable_all_floors), body).await;
    assert_eq!(status, StatusCode::OK, "{policies}");
}

#[tokio::test]
async fn verify_refuses_policies_below_the_server_floors_unless_enabled() {
    assert_floor(
        |c| c.attestation.allow_debug = false,
        serde_json::json!({ "tdx": { "allow_debug": true } }),
    )
    .await;
    assert_floor(
        |c| c.attestation.allow_revoked_or_unlisted_tcb = false,
        serde_json::json!({ "tdx": { "accepted_tcb_statuses": ["UpToDate", "Revoked"] } }),
    )
    .await;
    assert_floor(
        |c| c.attestation.allow_revoked_or_unlisted_tcb = false,
        serde_json::json!({ "tdx": { "accepted_tcb_statuses": ["NoMatchingLevel"] } }),
    )
    .await;
    assert_floor(
        |c| c.attestation.allow_nonzero_vmpl = false,
        serde_json::json!({ "tdx": {}, "snp": { "max_vmpl": 1 } }),
    )
    .await;
    assert_floor(
        |c| c.attestation.allow_debug = false,
        serde_json::json!({ "tdx": { "allow_debug": true }, "nvidia_gpu": { "device_policy": { "allow_debug": true } } }),
    )
    .await;
}

#[tokio::test]
async fn verify_refuses_collateral_floors_or_gpu_checks_below_the_defaults() {
    let shipped = attestation::collateral::VersionFloors::default().intel_tcb_info;
    for (policies, status) in [
        (
            serde_json::json!({ "floors": { "intel_tcb_info": shipped - 1 } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({ "nvidia_gpu": { "device_policy": { "require_secboot": false } } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({ "nvidia_gpu": { "device_policy": { "min_vbios_versions": [] } } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({ "nvidia_gpu": { "device_policy": { "min_vbios_versions": ["not-a-vbios"] } } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({ "nvidia_gpu": { "device_policy": { "min_driver_versions": ["570"] } } }),
            StatusCode::BAD_REQUEST,
        ),
        (
            serde_json::json!({ "nvidia_gpu": { "device_policy": { "min_vbios_versions": ["97.00.E4.00.17"], "min_driver_versions": ["595.71.05"] } } }),
            StatusCode::OK,
        ),
        (
            serde_json::json!({ "floors": { "intel_tcb_info": shipped + 1 } }),
            StatusCode::OK,
        ),
    ] {
        let mut policies = policies;
        policies["tdx"] = serde_json::json!({ "allow_debug": true });
        let (got, json) = post_verify(
            offline_state_with(enable_all_floors),
            serde_json::json!({ "platform": "tdx", "evidence": tdx_v4_evidence(), "policies": policies }),
        )
        .await;
        assert_eq!(got, status, "{policies}: {json}");
    }
}

#[tokio::test]
async fn verify_refuses_a_token_request_without_report_data() {
    for policies in [
        serde_json::json!({ "tdx": { "allow_debug": true }, "snp": { "report_data": "AA==" } }),
        serde_json::json!({ "tdx": { "allow_debug": true, "report_data": "" } }),
    ] {
        let (status, json) = post_verify(
            offline_state_with(|c| c.attestation.allow_debug = true),
            serde_json::json!({
                "platform": "tdx",
                "evidence": tdx_v4_evidence(),
                "policies": policies,
                "issue_token": true
            }),
        )
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "{policies}");
        assert_eq!(json["error"], "bad_request");
    }
}

#[tokio::test]
async fn token_carries_the_policy_it_was_issued_under() {
    let (status, json) = post_verify(
        offline_state_with(|c| c.attestation.allow_debug = true),
        serde_json::json!({
            "platform": "tdx",
            "evidence": tdx_v4_evidence(),
            "policies": { "tdx": { "allow_debug": true, "report_data": tdx_v4_report_data(),
                "accepted_tcb_statuses": ["UpToDate", "OutOfDate"] } },
            "issue_token": true
        }),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["passed"], true);
    let token = json["token"].as_str().expect("token issued");
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["platform"], "tdx");
    assert_eq!(claims["result"], json["result"]);
    let policy = &claims["policy"]["tdx"];
    assert_eq!(policy["report_data"], tdx_v4_report_data());
    assert_eq!(policy["allow_debug"], true);
    assert_eq!(
        policy["accepted_tcb_statuses"],
        json!(["UpToDate", "OutOfDate"])
    );
}

#[tokio::test]
async fn verify_does_not_issue_a_token_when_verification_did_not_pass() {
    let (status, json) = post_verify(
        offline_state_with(|c| c.attestation.allow_debug = true),
        serde_json::json!({
            "platform": "tdx",
            "evidence": tdx_v4_evidence(),
            "policies": { "tdx": { "allow_debug": true, "report_data": "AA==" } },
            "issue_token": true
        }),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["passed"], false);
    assert!(json.get("token").is_none());
}

// The real GCP TDX quote with Google's endorsement of its OVMF build, and
// with another build's endorsement in its place.
#[tokio::test]
async fn verify_checks_gcp_launch_endorsement() {
    const QUOTE: &[u8] = include_bytes!("../../attestation/test_data/gcp_tdx/boot-quote.dat");
    const OTHER_BUILD: &[u8] =
        include_bytes!("../../attestation/test_data/gcp_snp/endorsement-0e017d2f.binarypb");
    let body = serde_json::json!({
        "platform": "gcp-tdx",
        "evidence": { "quote": BASE64.encode(QUOTE) },
        "policies": { "gcp-tdx": {} },
    });
    let mut state = test_state();
    state.mode = Mode::Stock(held_verifier(GCP_ENDORSEMENT));
    let (status, json) = post_verify(state.clone(), body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["result"]["endorsement_match"], true);
    assert_eq!(json["passed"], true);

    state.mode = Mode::Stock(held_verifier(OTHER_BUILD));
    let (status, json) = post_verify(state.clone(), body.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json["error"], "verification_failed");

    // The v0.6.0 shape has no field for the endorsement: it is in the status.
    let mut params = body;
    params.as_object_mut().unwrap().remove("policies");
    params["params"] =
        serde_json::json!({ "expected_report_data": BASE64.encode(&QUOTE[568..632]) });
    let (status, json) = post_verify(state, params.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(json["message"].as_str().unwrap().contains("endorsement"));
    let mut state = test_state();
    state.mode = Mode::Stock(held_verifier(GCP_ENDORSEMENT));
    let (status, json) = post_verify(state, params).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["result"]["platform"], "gcp-tdx");
    assert_eq!(json["result"]["report_data_match"], true);
    assert!(json["result"].get("endorsement_match").is_none());
}

#[tokio::test]
async fn collateral_held_nowhere_is_a_502() {
    let mut state = test_state();
    state.mode = Mode::Stock(Arc::new(attestation::Verifier::new(
        attestation::Context::offline(),
    )));
    let (status, json) = post_verify(
        state,
        serde_json::json!({
            "platform": "tdx",
            "evidence": tdx_v4_evidence(),
            "policies": { "tdx": { "allow_debug": false } },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(json["error"], "collateral_unavailable");
}

/// A vendor on localhost: each request gets the reply of the first route
/// whose path fragment its request line contains, else 404.
async fn vendor(routes: Vec<(&'static str, u16, Vec<u8>)>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0; 1024];
            while !buf.windows(2).any(|w| w == b"\r\n") {
                match sock.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let line = String::from_utf8_lossy(&buf);
            let line = line.lines().next().unwrap_or_default();
            let (status, body) = routes
                .iter()
                .find(|(path, _, _)| line.contains(path))
                .map_or((404, &[][..]), |(_, s, b)| (*s, &b[..]));
            let head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });
    base
}

const SNP_REPORT: &[u8] =
    include_bytes!("../../attestation/test_data/snp/live-report-v5-genoa.bin");
const SNP_VCEK: &[u8] = include_bytes!("../../attestation/test_data/snp/live-vcek-genoa.der");
const GENOA_CRL: &[u8] =
    include_bytes!("../../attestation/test_data/collateral/2026-10-14/amd_crl_genoa.der");

/// A state whose verifier fetches from the vendor at `base`, at a time the
/// fixture CRL is current.
fn online_state(base: &str) -> AppState {
    let mut state = test_state();
    let ctx = attestation::Context::new()
        .with_test_vendor(base)
        .at(1_792_108_800)
        .unwrap();
    state.mode = Mode::Stock(Arc::new(attestation::Verifier::new(ctx)));
    state
}

/// The Genoa SEV-SNP evidence, with or without its VCEK inline.
fn snp_body(with_vcek: bool) -> serde_json::Value {
    let mut evidence = serde_json::json!({ "attestation_report": BASE64.encode(SNP_REPORT) });
    if with_vcek {
        evidence["cert_chain"] = serde_json::json!({ "vcek": BASE64.encode(SNP_VCEK) });
    }
    serde_json::json!({
        "platform": "snp",
        "evidence": evidence,
        "policies": { "snp": {} },
    })
}

/// The kernel guest's full measurement-register log (4096 events) through
/// `/verify` with a token: the body fits the 1 MiB limit, the token carries
/// the registers and the policy, and another nonce gets no token.
#[tokio::test]
async fn a_measurement_register_token_carries_the_full_log_registers() {
    use attestation::collateral::{AmdCrl, AmdKey, Collateral};
    use sha2::{Digest, Sha384};
    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../attestation/test_data/snp/");
    let read = |file: &str| std::fs::read(format!("{DIR}{file}")).unwrap();
    let report = read("kmr-full-report.bin");
    let caller_data = read("kmr-full-caller-data.bin");
    // The registers after the whole log, replayed with sha2 directly.
    let mut replayed = [[0u8; 48]; 16];
    for entry in read("kmr-full-event-log.bin").chunks(49) {
        let r = &mut replayed[entry[0] as usize];
        *r = Sha384::new()
            .chain_update(*r)
            .chain_update(&entry[1..])
            .finalize()
            .into();
    }
    let registers: Vec<String> = replayed.iter().map(|r| BASE64.encode(r)).collect();
    let body = |report_data: &[u8]| {
        serde_json::json!({
            "platform": "snp",
            "evidence": {
                "attestation_report": BASE64.encode(&report),
                "cert_chain": { "vcek": BASE64.encode(read("kmr-vcek.der")) },
                "event_log": BASE64.encode(read("kmr-full-event-log.bin")),
            },
            "policies": { "snp": {
                "report_data": BASE64.encode(report_data),
                "launch_digest": BASE64.encode(&report[0x90..0xC0]),
                "measurement_registers": registers,
            } },
            "issue_token": true,
        })
    };
    let state = || {
        let mut state = offline_state_with(|_| {});
        let crl = AmdCrl::url(&(attestation::ProcessorGeneration::Genoa, AmdKey::Vcek));
        // 2026-10-20, inside the kernel guest VCEK's window.
        let ctx = attestation::Context::offline()
            .with_held(vec![(crl, GENOA_CRL.to_vec(), None)])
            .at(1_792_454_400)
            .unwrap();
        state.mode = Mode::Stock(Arc::new(attestation::Verifier::new(ctx)));
        state
    };

    let (status, json) = post_verify(state(), body(&caller_data)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["passed"], true);
    let token = json["token"].as_str().expect("token issued");
    let claims: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["result"], json["result"]);
    let attested = &claims["result"]["measurement_registers"];
    assert_eq!(attested["event_count"], 4096);
    assert_eq!(attested["registers"], serde_json::json!(registers));
    assert_eq!(
        claims["policy"]["snp"]["measurement_registers"],
        serde_json::json!(registers)
    );

    let mut other = caller_data.clone();
    other[0] ^= 1;
    let (status, json) = post_verify(state(), body(&other)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["passed"], false);
    assert!(json["result"]["measurement_registers"].is_null());
    assert!(json.get("token").is_none());
}

#[tokio::test]
async fn collateral_that_is_not_the_vendors_is_a_422() {
    let mut crl = GENOA_CRL.to_vec();
    *crl.last_mut().unwrap() ^= 1;
    let base = vendor(vec![("/crl", 200, crl)]).await;
    let (status, json) = post_verify(online_state(&base), snp_body(true)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json["error"], "verification_failed");
}

#[tokio::test]
async fn a_vcek_the_vendor_does_not_publish_is_a_422() {
    let base = vendor(vec![("/crl", 200, GENOA_CRL.to_vec())]).await;
    let (status, json) = post_verify(online_state(&base), snp_body(false)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json["error"], "verification_failed");
}

#[tokio::test]
async fn the_answer_is_the_librarys() {
    const QUOTE: &[u8] = include_bytes!("../../attestation/test_data/gcp_tdx/boot-quote.dat");
    let evidence = serde_json::json!({ "quote": BASE64.encode(QUOTE) });
    let mut state = test_state();
    state.mode = Mode::Stock(held_verifier(GCP_ENDORSEMENT));
    let (status, json) = post_verify(
        state,
        serde_json::json!({
            "platform": "gcp-tdx",
            "evidence": evidence,
            "policies": { "gcp-tdx": {} },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let envelope = serde_json::json!({ "platform": "gcp-tdx", "evidence": evidence });
    let policies = attestation::Policies {
        gcp_tdx: Some(Default::default()),
        ..Default::default()
    };
    let lib = held_verifier(GCP_ENDORSEMENT)
        .evaluate(envelope.to_string().as_bytes(), &policies)
        .await
        .unwrap();
    assert_eq!(json["result"], serde_json::to_value(&lib).unwrap());
    assert_eq!(json["passed"], lib.passed());
}

#[tokio::test]
async fn verify_accepts_mrtd_in_allowed_set() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    // A real GCP TDX quote; it verifies offline (no collateral fetch).
    const QUOTE: &[u8] = include_bytes!("../../attestation/test_data/gcp_tdx/boot-quote.dat");
    const MRTD: &str = "c1ee9c16e3afc506cfe042c5b846a368528f3b37618eafb27469bc114cf914e9222c91618470e7f2b28ac360968270a5";
    let mut state = test_state();
    state.mode = Mode::Stock(held_verifier(GCP_ENDORSEMENT));

    for (allowed, passed) in [
        (vec![[0xAA; 48].to_vec(), hex::decode(MRTD).unwrap()], true),
        (vec![[0xAA; 48].to_vec(), [0xBB; 48].to_vec()], false),
    ] {
        let allowed: Vec<String> = allowed.iter().map(|v| BASE64.encode(v)).collect();
        let body = serde_json::json!({
            "platform": "tdx",
            "evidence": { "quote": BASE64.encode(QUOTE) },
            "policies": { "tdx": { "mrtd": allowed } },
        });
        let resp = build_api_router(state.clone())
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/verify")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["result"]["mrtd_match"], passed);
        assert_eq!(json["passed"], passed);
    }
}

#[tokio::test]
async fn verify_rejects_full_envelope_evidence() {
    let state = test_state();
    let app = build_api_router(state);

    let body = serde_json::json!({
        "platform": "snp",
        "evidence": {"platform": "snp", "evidence": {}},
        "policies": { "snp": {} }
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/verify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "bad_request");
}

#[tokio::test]
#[ignore = "requires an accessible TEE attestation device"]
async fn attest_endpoint() {
    let state = test_state();
    let app = build_api_router(state);

    let body = serde_json::json!({
        "platform": "auto"
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/attest")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    if has_tee() {
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["platform"].is_string());
        assert!(json["evidence"].is_object());
    } else {
        assert!(resp.status().is_client_error() || resp.status().is_server_error());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn attest_rejects_disallowed_platform_before_hardware_access() {
    let state = test_state_with(|c| {
        c.attestation.platforms = vec!["tdx".to_string()];
    });
    let app = build_router(state);

    let body = serde_json::json!({
        "platform": "snp"
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/attest")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "bad_request");
}

// --- Attestation disabled tests ---

#[tokio::test]
async fn attest_rejected_when_disabled() {
    let state = test_state_with(|c| {
        c.attestation.enabled = false;
    });
    let app = build_router(state);

    let body = serde_json::json!({
        "platform": "auto"
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/attest")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "attest_not_available");
}

// --- Auth tests ---

#[tokio::test]
async fn health_does_not_require_api_key() {
    let state = test_state_with(|c| {
        c.auth.api_keys = vec!["test-key-123".to_string()];
    });
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn rejects_without_api_key() {
    let state = test_state_with(|c| {
        c.auth.api_keys = vec!["test-key-123".to_string()];
    });
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/platform")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "unauthorized");
}

#[tokio::test]
async fn accepts_valid_api_key() {
    let state = test_state_with(|c| {
        c.auth.api_keys = vec!["test-key-123".to_string()];
    });
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/platform")
                .header("authorization", "Bearer test-key-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_invalid_api_key() {
    let state = test_state_with(|c| {
        c.auth.api_keys = vec!["test-key-123".to_string()];
    });
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/platform")
                .header("authorization", "Bearer wrong-key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "unauthorized");
}

#[tokio::test]
async fn no_auth_allows_all_requests() {
    let state = test_state();
    let app = build_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/platform")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
}

// --- Input validation tests ---

#[tokio::test]
async fn verify_rejects_non_json_body() {
    let state = test_state();
    let app = build_api_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/verify")
                .header("content-type", "application/json")
                .body(Body::from("not json"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "bad_request");
}

async fn post_verify_raw(
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder().method("POST").uri("/verify");
    if let Some(content_type) = content_type {
        req = req.header("content-type", content_type);
    }
    let resp = build_api_router(test_state())
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn verify_refuses_an_oversized_body_as_payload_too_large() {
    let (status, json) =
        post_verify_raw(Some("application/json"), vec![b' '; 2 * 1024 * 1024]).await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json["error"], "payload_too_large");
}

#[tokio::test]
async fn verify_refuses_a_body_that_is_not_declared_json_as_unsupported_media_type() {
    for content_type in [None, Some("text/plain")] {
        let (status, json) = post_verify_raw(content_type, b"{}".to_vec()).await;

        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type:?}"
        );
        assert_eq!(json["error"], "unsupported_media_type");
    }
}

#[tokio::test]
async fn verify_refuses_json_of_the_wrong_shape_as_a_bad_request() {
    let (status, json) = post_verify_raw(
        Some("application/json"),
        br#"{"evidence": 1, "nope": 1}"#.to_vec(),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "bad_request");
}

#[tokio::test]
async fn verify_rejects_a_pin_the_platform_does_not_have() {
    let (status, json) = post_verify(
        test_state(),
        serde_json::json!({
            "platform": "snp",
            "evidence": {},
            "policies": { "snp": { "mrtd": BASE64.encode([0u8; 48]) } }
        }),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "bad_request");
}

// --- Token issuer tests ---

#[tokio::test]
async fn health_reflects_token_issuer_configured() {
    let mut state = test_state();
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
    let issuer = attestation_api::token::issuer::TokenIssuer::new(
        signing_key,
        "test-issuer".to_string(),
        std::time::Duration::from_secs(300),
    )
    .unwrap();
    state.token_issuer = Some(Arc::new(issuer));

    let app = build_api_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["token_issuer"], true);
}

// --- JWKS endpoint tests ---

#[tokio::test]
async fn jwks_returns_keys_when_token_configured() {
    let mut state = test_state();
    let signing_key = p256::ecdsa::SigningKey::random(&mut rand::thread_rng());
    let issuer = attestation_api::token::issuer::TokenIssuer::new(
        signing_key,
        "test-issuer".to_string(),
        std::time::Duration::from_secs(300),
    )
    .unwrap();
    state.token_issuer = Some(Arc::new(issuer));

    let app = build_api_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/token/jwks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["keys"].is_array());
    let keys = json["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "EC");
    assert_eq!(keys[0]["crv"], "P-256");
    assert_eq!(keys[0]["alg"], "ES256");
    assert!(keys[0]["kid"].is_string());
    assert!(keys[0]["x"].is_string());
    assert!(keys[0]["y"].is_string());
}

#[tokio::test]
async fn jwks_returns_error_when_token_not_configured() {
    let state = test_state();
    let app = build_api_router(state);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/token/jwks")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["error"], "token_not_configured");
}

// Captured evidence and a local vendor isolate API logic from AMD availability.
#[tokio::test]
async fn snp_fixture_verify_accepts_valid_evidence_and_rejects_bad_signature() {
    let base = vendor(vec![
        ("/crl", 200, GENOA_CRL.to_vec()),
        ("/Genoa/", 200, SNP_VCEK.to_vec()),
    ])
    .await;
    for corrupt in [false, true] {
        let mut body = snp_body(false);
        if corrupt {
            let mut report = SNP_REPORT.to_vec();
            report[672] ^= 1; // First byte of the SNP report signature.
            body["evidence"]["attestation_report"] = BASE64.encode(report).into();
        }
        let (status, json) = post_verify(online_state(&base), body).await;
        if corrupt {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
            assert_eq!(json["error"], "verification_failed");
        } else {
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["passed"], true);
        }
    }
}

#[tokio::test]
async fn snp_vendor_rate_limit_is_unavailable_not_verification_success() {
    let base = vendor(vec![
        ("/crl", 200, GENOA_CRL.to_vec()),
        ("/Genoa/", 429, Vec::new()),
    ])
    .await;
    let (status, json) = post_verify(online_state(&base), snp_body(false)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{json}");
    assert_eq!(json["error"], "collateral_unavailable");
}

// --- End-to-end test: attest then verify ---

/// The longest wait the live gate honours before it asks `/verify` again.
const LIVE_VENDOR_WAIT_MAX: u64 = 30;

/// The wait an answer of `/verify` asks for before the same request is sent
/// again: its `Retry-After`, when the answer is `collateral_unavailable` and
/// the wait is at most `LIVE_VENDOR_WAIT_MAX` seconds. The verifier waits out
/// a vendor's short `Retry-After` itself and hands a longer one to its caller.
fn vendor_wait(status: StatusCode, error: &str, retry_after: Option<&str>) -> Option<Duration> {
    if status != StatusCode::BAD_GATEWAY || error != "collateral_unavailable" {
        return None;
    }
    let seconds: u64 = retry_after?.parse().ok()?;
    (seconds <= LIVE_VENDOR_WAIT_MAX).then(|| Duration::from_secs(seconds))
}

#[test]
fn only_unavailable_collateral_with_a_bounded_retry_after_is_waited_out() {
    let unavailable = |retry_after| {
        vendor_wait(
            StatusCode::BAD_GATEWAY,
            "collateral_unavailable",
            retry_after,
        )
    };
    assert_eq!(unavailable(Some("10")), Some(Duration::from_secs(10)));
    assert_eq!(unavailable(Some("30")), Some(Duration::from_secs(30)));
    assert_eq!(unavailable(Some("31")), None);
    assert_eq!(unavailable(Some("soon")), None);
    assert_eq!(unavailable(None), None);
    for (status, error) in [
        (StatusCode::BAD_GATEWAY, "cert_fetch_failed"),
        (StatusCode::UNPROCESSABLE_ENTITY, "verification_failed"),
        (StatusCode::SERVICE_UNAVAILABLE, "overloaded"),
        (StatusCode::OK, ""),
    ] {
        assert_eq!(vendor_wait(status, error, Some("10")), None, "{status}");
    }
}

#[tokio::test]
async fn a_rate_limited_vendor_gets_an_answer_the_live_gate_waits_out() {
    let base = vendor(vec![
        ("/crl", 200, GENOA_CRL.to_vec()),
        ("/Genoa/", 429, Vec::new()),
    ])
    .await;
    let (status, retry_after, json) =
        post_verify_with_retry_after(online_state(&base), snp_body(false)).await;
    let error = json["error"].as_str().unwrap_or_default();
    assert!(
        vendor_wait(status, error, retry_after.as_deref()).is_some(),
        "{status} {retry_after:?} {json}"
    );
}

#[tokio::test]
#[ignore = "live vendor check: requires a TEE and available vendor collateral"]
async fn live_vendor_attest_then_verify_roundtrip() {
    assert!(has_tee(), "live vendor gate requires an accessible TEE");

    let state = test_state();

    // Step 1: Attest
    let app = build_api_router(state.clone());
    let attest_body = serde_json::json!({
        "platform": "auto",
        "report_data": "AQIDBA=="  // [1,2,3,4] in base64
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/attest")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&attest_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let attest_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let platform = &attest_json["platform"];
    let evidence = &attest_json["evidence"];

    // Step 2: Verify
    // This checks the round trip, on hosts whatever their TCB grade.
    let platform_name = platform.as_str().unwrap();
    let policy = if platform_name.ends_with("tdx") {
        json!({ "accepted_tcb_statuses": attestation::TdxTcbStatus::VALID })
    } else {
        json!({})
    };
    let verify_body = serde_json::json!({
        "platform": platform,
        "evidence": evidence,
        "policies": { platform_name: policy }
    });

    let (mut status, retry_after, mut verify_json) =
        post_verify_with_retry_after(state.clone(), verify_body.clone()).await;
    // The vendors rate-limit their collateral endpoints. Wait as the answer
    // says and ask once more, with the same evidence and the same verifier.
    // This helps when a vendor named the wait, as a rate limit does. For a
    // failure without one the answer says 1 s while the verifier repeats its
    // held failure for longer, so the second ask fails the same way.
    let error = verify_json["error"].as_str().unwrap_or_default();
    if let Some(wait) = vendor_wait(status, error, retry_after.as_deref()) {
        let wait = wait + Duration::from_secs(1);
        eprintln!(
            "verify returned {status}: {verify_json}; asking again in {}s",
            wait.as_secs()
        );
        tokio::time::sleep(wait).await;
        (status, verify_json) = post_verify(state, verify_body).await;
    }
    assert_eq!(
        status,
        StatusCode::OK,
        "verify returned {status}: {verify_json}"
    );
    assert_eq!(verify_json["passed"], true);
}

#[tokio::test]
async fn verify_refuses_unsupported_policy_keys_even_with_open_server_rules() {
    for value in [
        serde_json::json!({}),
        serde_json::Value::Null,
        serde_json::json!({"allow_debug": true}),
    ] {
        let (status, json) = post_verify(
            offline_state_with(enable_all_floors),
            serde_json::json!({"platform": "tdx", "evidence": tdx_v4_evidence(), "policies": {"tdx": {}, "dstack": value}}),
        ).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["error"], "bad_request");
    }
}

#[tokio::test]
async fn verify_requires_a_gpu_bundle_when_policy_requires_it() {
    let (status, json) = post_verify(
        offline_state_with(enable_all_floors),
        serde_json::json!({"platform": "tdx", "evidence": tdx_v4_evidence(), "policies": {"tdx": {}, "nvidia_gpu": {"required": true}}}),
    ).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json["error"], "verification_failed");
}

// --- Admission, the fetch phase, and parity with the library ---

const NRAS_JWKS: &[u8] =
    include_bytes!("../../attestation/test_data/collateral/2026-10-14/nras_jwks.json");

/// A fake vendor and NRAS: the fixture key set at once; else `status` after
/// `kds` (GETs) or `nras` (POSTs, with a token naming `kid`, not validly
/// signed). Also the POST bodies it got.
async fn fake(
    status: StatusCode,
    kds: Duration,
    nras: Duration,
    kid: &str,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let part = |v: serde_json::Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let header = part(json!({ "alg": "ES384", "kid": kid }));
    let token = format!("{header}.{}.c2ln", part(json!({ "exp": 4e9 as i64 })));
    let answer = json!([["JWT", token], { "GPU-0": token }]).to_string();
    let posts = Arc::new(Mutex::new(Vec::new()));
    let log = posts.clone();
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: String| {
        let (log, answer) = (log.clone(), answer.clone());
        async move {
            if uri.path().ends_with("jwks.json") {
                return (StatusCode::OK, NRAS_JWKS.to_vec());
            }
            tokio::time::sleep(if body.is_empty() { kds } else { nras }).await;
            if !body.is_empty() {
                log.lock().unwrap().push(body);
            }
            (status, answer.into_bytes())
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (base, posts)
}

fn nras_kid() -> String {
    let jwks: serde_json::Value = serde_json::from_slice(NRAS_JWKS).unwrap();
    jwks["keys"][0]["kid"].as_str().unwrap().into()
}

/// SNP evidence for a chip whose VCEK no one holds.
fn forged_snp(chip: u8) -> serde_json::Value {
    let mut report = SNP_REPORT.to_vec();
    report[0x1A0] = chip; // CHIP_ID
    let mut body = snp_body(false);
    body["evidence"]["attestation_report"] = BASE64.encode(report).into();
    body
}

/// A state that holds the TDX collateral and asks the vendors and NRAS at `base`.
fn online_held_state(base: &str, f: impl FnOnce(&mut Config)) -> AppState {
    let mut state = test_state_with(|c| {
        c.attestation.allow_debug = true;
        f(c);
    });
    let nras = format!("{base}/v3/attest/gpu");
    let ctx = attestation::Context::new().with_test_vendor(base);
    let ctx = ctx.with_nras_urls(nras.clone(), nras).unwrap();
    state.mode = Mode::Stock(Arc::new(held_in(ctx, None)));
    state
}

fn tdx_body() -> serde_json::Value {
    json!({ "platform": "tdx", "evidence": tdx_v4_evidence(), "policies": { "tdx": { "allow_debug": true } } })
}

/// The TDX fixture with a GPU bundle of one device per arch in `archs`.
fn gpu_body(archs: &[&str]) -> serde_json::Value {
    let devices: Vec<_> = archs
        .iter()
        .enumerate()
        .map(|(i, arch)| json!({ "arch": arch, "uuid": format!("GPU-{i}"), "evidence_b64": format!("EVIDENCE-{i}"), "cert_chain_b64": "" }))
        .collect();
    let mut body = tdx_body();
    body["nvidia_gpu"] =
        json!({ "devices": devices, "binding": attestation::NvidiaGpuBinding::default() });
    body["policies"]["tdx"]["report_data"] = tdx_v4_report_data().into();
    body["policies"]["nvidia_gpu"] = json!({ "user_nonce": tdx_v4_report_data() });
    body
}

/// NRAS answers after 400 ms: each arch group is sent once with its own evidence,
/// the fake tokens are refused; an unknown kid is a 502 after one POST.
#[tokio::test]
async fn gpu_groups_go_to_nras_once_each_and_the_answer_is_the_librarys() {
    let nras = Duration::from_millis(400);
    let (base, posts) = fake(StatusCode::OK, Duration::ZERO, nras, &nras_kid()).await;
    let archs = ["HOPPER", "BLACKWELL", "LS10"];
    let (status, json) = post_verify(online_held_state(&base, |_| {}), gpu_body(&archs)).await;
    assert_eq!(json["error"], "verification_failed", "{status}");
    let posts = posts.lock().unwrap().clone();
    assert_eq!(posts.len(), 3);
    for (i, arch) in archs.into_iter().enumerate() {
        let arch = format!("\"arch\":\"{arch}\"");
        let post = posts.iter().find(|p| p.contains(&arch)).unwrap();
        assert!(post.contains(&format!("EVIDENCE-{i}")) && post.matches("EVIDENCE-").count() == 1);
    }

    let (base, posts) = fake(StatusCode::OK, Duration::ZERO, Duration::ZERO, "next").await;
    let (status, _) = post_verify(online_held_state(&base, |_| {}), gpu_body(&["HOPPER"])).await;
    assert_eq!(
        (status, posts.lock().unwrap().len()),
        (StatusCode::BAD_GATEWAY, 1)
    );
}

#[tokio::test]
async fn an_endorsement_google_does_not_publish_is_a_verdict() {
    const QUOTE: &[u8] = include_bytes!("../../attestation/test_data/gcp_tdx/boot-quote.dat");
    let mut state = test_state();
    let ctx = attestation::Context::new().with_test_vendor(&vendor(vec![]).await);
    state.mode = Mode::Stock(Arc::new(held_in(ctx, None)));
    let body = json!({ "platform": "gcp-tdx", "evidence": { "quote": BASE64.encode(QUOTE) }, "policies": { "gcp-tdx": {} } });
    let (status, json) = post_verify(state, body).await;
    assert_eq!(json["result"]["endorsement_match"], false, "{status}");
}

/// A flood of 40 forged SNP reports on a silent KDS and 20 junk GPU bundles
/// (default config): warm evidence gets 200 and GPU evidence NRAS's verdict;
/// the forged reports get 502 by the fetch deadline, the hung fetches too.
#[tokio::test]
async fn a_forged_flood_on_a_silent_vendor_holds_up_neither_warm_nor_gpu_evidence() {
    let (kds, nras) = (Duration::from_secs(60), Duration::from_millis(300));
    let (base, _) = fake(StatusCode::OK, kds, nras, &nras_kid()).await;
    // Debug builds are slow.
    let state = online_held_state(&base, |c| {
        (c.verify.queue_deadline_ms, c.verify.fetch_deadline_ms) = (5000, 1500);
    });
    let start = std::time::Instant::now();
    let forged: Vec<_> = (0..40)
        .map(|chip| tokio::spawn(post_verify(state.clone(), forged_snp(chip))))
        .collect();
    for _ in 0..20 {
        tokio::spawn(post_verify(state.clone(), gpu_body(&["HOPPER"])));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (status, json) = post_verify(state.clone(), tdx_body()).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (status, json) = post_verify(state, gpu_body(&["HOPPER", "BLACKWELL"])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    for task in forged {
        let (status, json) = task.await.unwrap();
        assert_eq!(json["error"], "collateral_unavailable", "{status}");
    }
    assert!((1500..5000).contains(&start.elapsed().as_millis()));
}

/// Vendor and NRAS answering 500: each GPU request and forged SNP report gets
/// 502 after at most one vendor round, and warm evidence still gets 200.
#[tokio::test]
async fn a_failing_vendor_costs_one_round_per_request_and_spares_warm_evidence() {
    let error = StatusCode::INTERNAL_SERVER_ERROR;
    let (base, posts) = fake(error, Duration::ZERO, Duration::ZERO, "").await;
    let state = online_held_state(&base, |_| {});
    for i in 0..3 {
        let (status, json) = post_verify(state.clone(), gpu_body(&["HOPPER"])).await;
        assert_eq!(json["error"], "collateral_unavailable", "{status}");
        assert_eq!(posts.lock().unwrap().len(), i + 1);
        let (status, _) = post_verify(state.clone(), forged_snp(i as u8)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            post_verify(state.clone(), tdx_body()).await.0,
            StatusCode::OK
        );
    }
    // A request its policies refuse is refused before any vendor call.
    let mut body = gpu_body(&["HOPPER"]);
    body["policies"]["nvidia_gpu"]["user_nonce"] = json!(BASE64.encode([7; 32]));
    assert_eq!(post_verify(state, body).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(posts.lock().unwrap().len(), 3);
}

/// Connections past the cap wait in the backlog until a slow client is cut off.
#[tokio::test]
async fn slow_headers_are_cut_off_and_connections_past_the_cap_wait() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_api_router(test_state());
    let timeout = Duration::from_millis(500);
    let server =
        attestation_api::server::serve(listener, router, 1, timeout, std::future::pending());
    tokio::spawn(server);
    let start = std::time::Instant::now();
    let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut next = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    next.write_all(request).await.unwrap();
    let mut answer = Vec::new();
    next.read_to_end(&mut answer).await.unwrap();
    assert!((450..2000).contains(&start.elapsed().as_millis()));
    assert!(String::from_utf8_lossy(&answer).starts_with("HTTP/1.1 200"));
    let cut_off = slow.read(&mut [0; 64]).await.unwrap_or(0) == 0;
    assert!(cut_off, "the slow client is cut off");
}

// --- The v0.6.0 `params` contract ---

/// A TDX quote whose TCB is UpToDate at the held collateral's time.
const TDX_UP_TO_DATE_QUOTE: &[u8] =
    include_bytes!("../../attestation/test_data/tdx_quote_00a06d080000.dat");

/// `quote`'s pins in the v0.6.0 request shape, all of them correct.
fn tdx_params_of(quote: &[u8]) -> serde_json::Value {
    let pin = |at: usize| BASE64.encode(&quote[at..at + 48]);
    json!({ "allow_debug": true, "expected_report_data": BASE64.encode(&quote[568..632]),
        "expected_init_data_hash": pin(232), "expected_mrtd": pin(184), "expected_rtmr0": pin(376),
        "expected_rtmr1": pin(424), "expected_rtmr2": pin(472), "expected_rtmr3": pin(520) })
}

fn tdx_v4_params() -> serde_json::Value {
    tdx_params_of(TDX_V4_QUOTE)
}

async fn post_params_for(
    quote: &[u8],
    params: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let state = offline_state_with(|c| c.attestation.allow_debug = true);
    let evidence = json!({ "quote": BASE64.encode(quote) });
    let body = json!({ "platform": "tdx", "evidence": evidence, "params": params });
    post_verify(state, body).await
}

async fn post_tdx_params(params: serde_json::Value) -> (StatusCode, serde_json::Value) {
    post_params_for(TDX_V4_QUOTE, params).await
}

/// The v0.6.0 shape cannot list TCB statuses, so it accepts only UpToDate.
#[tokio::test]
async fn params_accept_only_an_up_to_date_tcb() {
    let (status, json) = post_tdx_params(tdx_v4_params()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert_eq!(
        json["message"],
        "verification failed: the TCB status is not accepted"
    );
}

#[tokio::test]
async fn params_get_the_v0_6_0_answer_from_the_same_verifier() {
    let quote = TDX_UP_TO_DATE_QUOTE;
    let (status, json) = post_params_for(quote, tdx_params_of(quote)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json.as_object().unwrap().len(), 1, "{json}");
    let result = &json["result"];
    for held in [
        "signature_valid",
        "collateral_verified",
        "report_data_match",
        "init_data_match",
        "mrtd_match",
        "rtmr0_match",
        "rtmr1_match",
        "rtmr2_match",
        "rtmr3_match",
    ] {
        assert_eq!(result[held], true, "{held}");
    }
    assert_eq!(result["platform"], "tdx");
    assert_eq!(result["tcb_status"]["tcb_status"], "UpToDate");

    let state = offline_state_with(|c| c.attestation.allow_debug = true);
    let policies = json!({ "tdx": { "allow_debug": true } });
    let evidence = json!({ "quote": BASE64.encode(quote) });
    let body = json!({ "platform": "tdx", "evidence": evidence, "policies": policies });
    let (_, current) = post_verify(state, body).await;
    assert_eq!(result["claims"], current["result"]["claims"]);
    assert_eq!(result["tcb_status"], current["result"]["tcb_status"]);
}

#[tokio::test]
async fn params_that_do_not_hold_are_a_422_not_a_result() {
    let wrong = BASE64.encode([0x5au8; 48]);
    let mut cases = Vec::new();
    for pin in [
        "expected_report_data",
        "expected_init_data_hash",
        "expected_mrtd",
        "expected_rtmr0",
        "expected_rtmr1",
        "expected_rtmr2",
        "expected_rtmr3",
        "expected_launch_digest",
    ] {
        cases.push((pin, json!(wrong)));
    }
    cases.push((
        "min_tcb",
        json!({ "bootloader": 0, "tee": 0, "snp": 0, "microcode": 0 }),
    ));
    cases.push(("nvidia_gpu_required", json!(true)));
    let quote = TDX_UP_TO_DATE_QUOTE;
    let (status, json) = post_params_for(quote, tdx_params_of(quote)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    for (name, value) in cases {
        let mut params = tdx_params_of(quote);
        params[name] = value;
        let (status, json) = post_params_for(quote, params).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}: {json}");
        assert_eq!(json["error"], "verification_failed", "{name}");
        assert!(json.get("result").is_none(), "{name}");
    }
    // Only the v4 fixture is a debug TD.
    let mut params = tdx_v4_params();
    params["allow_debug"] = json!(false);
    let (status, json) = post_tdx_params(params).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(json["message"]
        .as_str()
        .unwrap()
        .contains("debug is enabled"));
}

#[tokio::test]
async fn params_are_refused_where_the_contract_does_not_reach() {
    let body = |extra: serde_json::Value| {
        let mut body =
            json!({ "platform": "tdx", "evidence": tdx_v4_evidence(), "params": tdx_v4_params() });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let allow_debug = |c: &mut Config| c.attestation.allow_debug = true;
    for (extra, state, want) in [
        (
            json!({ "policies": { "tdx": {} } }),
            offline_state_with(allow_debug),
            "not both",
        ),
        (
            json!({ "params": null, "policies": { "tdx": { "allow_debug": true } } }),
            offline_state_with(allow_debug),
            "params: invalid type: null",
        ),
        (
            json!({ "params": [] }),
            offline_state_with(allow_debug),
            "params: invalid type: sequence",
        ),
        (
            json!({ "request_id": "1" }),
            offline_state_with(allow_debug),
            "unknown field `request_id`",
        ),
        (
            json!({ "issue_token": true }),
            offline_state_with(allow_debug),
            "issue_token requires policies",
        ),
        (
            json!({ "collateral": [] }),
            offline_state_with(allow_debug),
            "collateral requires policies",
        ),
        (
            json!({}),
            offline_state_with(|_| {}),
            "allow_debug is disabled by server configuration",
        ),
        (
            json!({}),
            offline_state_with(|c| c.attestation.allow_legacy_params = false),
            "params is disabled by server configuration",
        ),
    ] {
        let (status, json) = post_verify(state, body(extra)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{want}: {json}");
        assert_eq!(json["error"], "bad_request", "{want}");
        assert!(json["message"].as_str().unwrap().contains(want), "{json}");
    }
    let (status, json) =
        post_tdx_params(json!({ "allow_debug": true, "expected_pcr8": "AA==" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
}

#[tokio::test]
async fn snp_params_get_the_v0_6_0_answer() {
    let base = vendor(vec![
        ("/crl", 200, GENOA_CRL.to_vec()),
        ("/Genoa/", 200, SNP_VCEK.to_vec()),
    ])
    .await;
    let pin = |at: std::ops::Range<usize>| BASE64.encode(&SNP_REPORT[at]);
    let params = json!({ "expected_report_data": pin(0x50..0x90), "expected_init_data_hash": pin(0xc0..0xe0),
        "expected_launch_digest": pin(0x90..0xc0),
        "min_tcb": { "bootloader": 0, "tee": 0, "snp": 0, "microcode": 0 } });
    let post = |params: serde_json::Value| {
        let mut body = snp_body(false);
        body.as_object_mut().unwrap().remove("policies");
        body["params"] = params;
        post_verify(online_state(&base), body)
    };
    let (status, json) = post(params.clone()).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let result = &json["result"];
    for held in [
        "signature_valid",
        "collateral_verified",
        "report_data_match",
        "init_data_match",
        "launch_digest_match",
    ] {
        assert_eq!(result[held], true, "{held}");
    }
    assert_eq!(result["platform"], "snp");
    assert_eq!(result["claims"]["tcb"]["type"], "Snp");

    let wrong = BASE64.encode([0x5au8; 48]);
    for (name, value) in [
        ("expected_report_data", json!(wrong)),
        (
            "expected_init_data_hash",
            json!(BASE64.encode([0x5au8; 32])),
        ),
        ("expected_launch_digest", json!(wrong)),
        ("expected_mrtd", json!(wrong)),
        ("expected_rtmr3", json!(wrong)),
        (
            "min_tcb",
            json!({ "bootloader": 255, "tee": 0, "snp": 0, "microcode": 0 }),
        ),
        (
            "min_tcb",
            json!({ "bootloader": 0, "tee": 0, "snp": 0, "microcode": 0, "fmc": 1 }),
        ),
    ] {
        let mut params = params.clone();
        params[name] = value;
        let (status, json) = post(params).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}: {json}");
        assert_eq!(json["error"], "verification_failed", "{name}");
    }
}

/// A revocation list a day past its nextUpdate passes for `policies`, marked
/// stale; `params` cannot say so, and answers that the caller is to retry.
#[tokio::test]
async fn params_take_no_collateral_past_its_next_update() {
    let base = vendor(vec![
        ("/crl", 200, GENOA_CRL.to_vec()),
        ("/Genoa/", 200, SNP_VCEK.to_vec()),
    ])
    .await;
    let state = || {
        let mut state = test_state();
        // 2026-11-10 01:00Z; the list's nextUpdate is 2026-11-09 01:00Z.
        let ctx = attestation::Context::new().with_test_vendor(&base);
        state.mode = Mode::Stock(Arc::new(attestation::Verifier::new(
            ctx.at(1_794_272_400).unwrap(),
        )));
        state
    };
    let (status, json) = post_verify(state(), snp_body(false)).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["passed"], true, "{json}");
    let stale = |c: &serde_json::Value| c["stale"] == true && c["current"] == false;
    let used = json["result"]["collateral"].as_array().unwrap();
    assert!(used.iter().any(stale), "{json}");

    let mut body = snp_body(false);
    body.as_object_mut().unwrap().remove("policies");
    body["params"] = json!({});
    let (status, json) = post_verify(state(), body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{json}");
    assert_eq!(json["error"], "cert_fetch_failed");
    assert!(json["message"].as_str().unwrap().contains("nextUpdate"));
}

/// The request a node sends for its GPUs: the bundle and its nonce reach
/// NRAS, and an upstream that cannot be fetched from keeps its v0.6.0 code.
#[tokio::test]
async fn gpu_params_reach_nras_and_an_upstream_failure_keeps_its_code() {
    let body = || {
        let mut body = gpu_body(&["HOPPER"]);
        body.as_object_mut().unwrap().remove("policies");
        let nonce = tdx_v4_report_data();
        body["params"] = json!({ "allow_debug": true, "expected_report_data": nonce,
            "nvidia_gpu_user_nonce": nonce, "nvidia_gpu_required": true });
        body
    };
    let (base, posts) = fake(StatusCode::OK, Duration::ZERO, Duration::ZERO, &nras_kid()).await;
    let (status, json) = post_verify(online_held_state(&base, |_| {}), body()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert_eq!(json["error"], "verification_failed");
    let posts = posts.lock().unwrap().clone();
    assert!(
        posts.len() == 1 && posts[0].contains("EVIDENCE-0"),
        "{posts:?}"
    );

    let (base, _) = fake(StatusCode::OK, Duration::ZERO, Duration::ZERO, "next").await;
    let (status, json) = post_verify(online_held_state(&base, |_| {}), body()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{json}");
    assert_eq!(json["error"], "cert_fetch_failed");
    let (_, json) = post_verify(online_held_state(&base, |_| {}), gpu_body(&["HOPPER"])).await;
    assert_eq!(json["error"], "collateral_unavailable");
}

/// A generation of Intel's four objects for the TDX fixture and two NVIDIA objects.
fn generation() -> serde_json::Value {
    use attestation::collateral::{Collateral, PckCa, PckCrl, QeIdentity, RootCrl, TcbInfo};
    let fixture = |name: &str| {
        std::fs::read(format!(
            "{}/../attestation/test_data/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let intel = |name: &str| fixture(&format!("collateral/2026-10-14/{name}"));
    let object = |url: String, body: Vec<u8>, chain: Option<&str>| json!({"url":url,"body":BASE64.encode(body), "issuer_chain":chain.map(|name| String::from_utf8(intel(name)).unwrap())});
    let chain = Some("tcb_signing_chain.pem");
    const CERT_ID: &str = "09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9";
    const RIM: &str = "NV_GPU_CC_DRIVER_GB100_595.71.05";
    let objects = [
        object(
            TcbInfo::url(&[0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00]),
            intel("tcb_info_00a06d080000.json"),
            chain,
        ),
        object(QeIdentity::url(&()), intel("td_qe_identity.json"), chain),
        object(
            format!("{}&encoding=der", PckCrl::url(&PckCa::Platform)),
            intel("pck_crl_platform.der"),
            Some("pck_crl_platform_chain.pem"),
        ),
        object(RootCrl::url(&()), intel("root_ca_crl.der"), None),
        object(
            format!("https://rim.attestation.nvidia.com/v1/rim/{RIM}"),
            fixture(&format!("nvidia_gpu/b200/rims/{RIM}.json")),
            None,
        ),
        object(
            format!("https://ocsp.ndis.nvidia.com#cert-id={CERT_ID}"),
            fixture(&format!("nvidia_gpu/b200/ocsp-responses/{CERT_ID}.der")),
            None,
        ),
    ];
    json!({"prepared_at":"2026-10-16T00:00:00Z","objects":objects})
}

/// `generation` written to `dir/generation.json`, and a `[verify.site]` naming it.
fn site_config(
    dir: &std::path::Path,
    generation: &serde_json::Value,
    local_gpu_verification: bool,
) -> SiteConfig {
    let path = dir.join("generation.json");
    std::fs::write(&path, generation.to_string()).unwrap();
    SiteConfig {
        generation: path,
        local_gpu_verification,
    }
}

async fn site_state(config: &SiteConfig) -> AppState {
    let mut state = test_state();
    state.mode = Mode::Site(Arc::new(Site::load(config).await.unwrap()));
    state
}

const SITE_QUOTE: &[u8] = include_bytes!("../../attestation/test_data/tdx_quote_00a06d080000.dat");

/// The generation is read once, at startup: removing its file changes no verdict.
/// Its Intel objects are past their nextUpdate by the clock, so a pass is judged
/// at its preparation time.
#[tokio::test]
async fn site_mode_verifies_against_the_generation_loaded_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let config = site_config(dir.path(), &generation(), false);
    let state = site_state(&config).await;
    std::fs::remove_file(&config.generation).unwrap();
    let quote = SITE_QUOTE;
    let request =
        json!({"platform":"tdx","evidence":{"quote":BASE64.encode(quote)},"policies":{"tdx":{}}});
    let (status, reply) = post_verify(state.clone(), request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["passed"], true, "{reply}");
    assert!(reply.get("token").is_none());
    // The v0.6.0 shape meets the same generation and is answered in its own shape.
    let in_params = |params: serde_json::Value| {
        let quote = BASE64.encode(quote);
        let request = json!({"platform":"tdx","evidence":{"quote":quote},"params":params});
        post_verify(state.clone(), request)
    };
    let report_data = BASE64.encode(&quote[568..632]);
    let (status, reply) = in_params(json!({"expected_report_data":report_data})).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["result"]["report_data_match"], true, "{reply}");
    assert_eq!(reply["result"]["collateral_verified"], true, "{reply}");
    for refused in [
        json!({"expected_report_data":BASE64.encode([0; 64])}),
        json!({"nvidia_gpu_required":true}),
        json!({"nvidia_gpu_user_nonce":report_data}),
        json!({"nvidia_gpu_expected_archs":["HOPPER"]}),
    ] {
        let (status, reply) = in_params(refused).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
    }
}

#[tokio::test]
async fn health_reports_site_mode_and_the_generation_it_loaded() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let config = site_config(dir.path(), &generation(), false);
    let digest = hex::encode(Sha256::digest(std::fs::read(&config.generation).unwrap()));
    let resp = build_api_router(site_state(&config).await)
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["mode"], "site");
    assert_eq!(json["generation"], digest);
    assert_eq!(json["cache"]["collateral"], 6);
}

/// GPU requests need local GPU verification, and tokens and attachments are refused.
#[tokio::test]
async fn site_mode_refuses_what_it_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let state = site_state(&site_config(dir.path(), &generation(), false)).await;
    let report_data = BASE64.encode(&SITE_QUOTE[568..632]);
    let gpu_policy = json!({"platform":"tdx","evidence":{"quote":BASE64.encode(SITE_QUOTE)},
        "policies":{"tdx":{"report_data":report_data},"nvidia_gpu":{"user_nonce":report_data}}});
    let mut gpu_evidence = gpu_policy.clone();
    gpu_evidence["nvidia_gpu"] = json!({"devices":[]});
    for request in [&gpu_policy, &gpu_evidence] {
        let (status, reply) = post_verify(state.clone(), request.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
        assert_eq!(reply["error"], "platform_not_allowed", "{reply}");
    }
    let mut token = gpu_policy.clone();
    token["policies"] = json!({"tdx":{"report_data":report_data}});
    token["issue_token"] = true.into();
    let mut attached = token.clone();
    attached["issue_token"] = false.into();
    attached["collateral"] = json!([]);
    for request in [token, attached] {
        let (status, reply) = post_verify(state.clone(), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert!(
            reply["message"].as_str().unwrap().contains("site mode"),
            "{reply}"
        );
    }
}

/// A config file for a site verifier listening on `dir/api.sock`.
#[cfg(unix)]
fn service_config(dir: &std::path::Path, site: &SiteConfig) -> std::path::PathBuf {
    let config = dir.join("service.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nbind='unix:{}/api.sock'\n[verify.site]\ngeneration='{}'\nlocal_gpu_verification={}\n",
            dir.display(),
            site.generation.display(),
            site.local_gpu_verification,
        ),
    )
    .unwrap();
    config
}

/// The service binary, started on `config`.
#[cfg(unix)]
fn start_service(config: &std::path::Path) -> tokio::process::Child {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_attestation-api"))
        .arg("--config")
        .arg(config)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
}

/// The stderr of a service that must exit unsuccessfully without listening on `dir/api.sock`.
#[cfg(unix)]
async fn refused_start(dir: &std::path::Path, service: tokio::process::Child) -> String {
    let output = tokio::time::timeout(Duration::from_secs(10), service.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    assert!(!dir.join("api.sock").exists());
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[cfg(unix)]
#[tokio::test]
async fn the_service_listens_only_on_a_config_and_generation_it_loaded() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    let stderr = refused_start(dir.path(), start_service(&missing)).await;
    assert!(stderr.contains("missing.toml"), "{stderr}");

    let site = site_config(dir.path(), &generation(), false);
    let config = service_config(dir.path(), &site);
    let mut with_expiry = generation();
    with_expiry["expires_at"] = with_expiry["prepared_at"].clone();
    std::fs::write(&site.generation, with_expiry.to_string()).unwrap();
    let stderr = refused_start(dir.path(), start_service(&config)).await;
    assert!(stderr.contains("unknown field `expires_at`"), "{stderr}");
    std::fs::remove_file(&site.generation).unwrap();
    let stderr = refused_start(dir.path(), start_service(&config)).await;
    assert!(stderr.contains("generation.json"), "{stderr}");

    std::fs::write(&site.generation, generation().to_string()).unwrap();
    let mut service = start_service(&config);
    let socket = dir.path().join("api.sock");
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::UnixStream::connect(&socket).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the service listens");
    service.kill().await.unwrap();
}

#[cfg(all(unix, not(feature = "nvidia-gpu-attest")))]
#[tokio::test]
async fn a_build_without_nvidias_sdk_refuses_to_start_for_local_gpu_verification() {
    let dir = tempfile::tempdir().unwrap();
    let site = site_config(dir.path(), &generation(), true);
    let service = start_service(&service_config(dir.path(), &site));
    let stderr = refused_start(dir.path(), service).await;
    assert!(stderr.contains("nvidia-gpu-attest"), "{stderr}");
}

/// A generation whose Intel objects fail their own checks at its preparation
/// time stops the service before it listens.
#[cfg(unix)]
#[tokio::test]
async fn the_service_refuses_to_start_on_intel_objects_that_fail_their_checks() {
    let dir = tempfile::tempdir().unwrap();
    let mut corrupt = generation();
    corrupt["objects"][2]["body"] = BASE64.encode(b"not a CRL").into();
    // A second past the Platform PCK CRL's nextUpdate.
    let mut late = generation();
    late["prepared_at"] = "2026-11-13T22:31:41Z".into();
    for refused in [corrupt, late] {
        let site = site_config(dir.path(), &refused, false);
        let service = start_service(&service_config(dir.path(), &site));
        let stderr = refused_start(dir.path(), service).await;
        assert!(
            stderr.contains("the Intel objects of the generation"),
            "{stderr}"
        );
        assert!(stderr.contains("pck-crl platform"), "{stderr}");
    }
}

/// A generation of AMD's Genoa VCEK for the live report's chip and CRL, with
/// Genoa's minimum at that VCEK's reported TCB.
fn amd_generation() -> serde_json::Value {
    let fixture = |name: &str| {
        let path = format!(
            "{}/../attestation/test_data/collateral/2026-10-14/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        BASE64.encode(std::fs::read(path).unwrap())
    };
    let vcek_url = concat!(
        "https://kdsintf.amd.com/vcek/v1/Genoa/",
        "b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0",
        "d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce",
        "?blSPL=10&teeSPL=00&snpSPL=27&ucodeSPL=28"
    );
    json!({
        "prepared_at": "2026-10-16T00:00:00Z",
        "snp_min_tcb": {"Genoa": {"bootloader": 10, "tee": 0, "snp": 27, "microcode": 28}},
        "objects": [
            {"url": vcek_url, "body": fixture("amd_vcek_genoa.der")},
            {"url": "https://kdsintf.amd.com/vcek/v1/Genoa/crl", "body": fixture("amd_crl_genoa.der")},
        ],
    })
}

/// A generation whose AMD objects fail their own checks at its preparation
/// time stops the service before it listens.
#[cfg(unix)]
#[tokio::test]
async fn the_service_refuses_to_start_on_amd_objects_that_fail_their_checks() {
    let dir = tempfile::tempdir().unwrap();
    let mut corrupt = amd_generation();
    corrupt["objects"][0]["body"] = BASE64.encode(b"not a VCEK").into();
    // A second past the Genoa CRL's nextUpdate.
    let mut late = amd_generation();
    late["prepared_at"] = "2026-11-09T01:00:01Z".into();
    let mut raised = amd_generation();
    raised["snp_min_tcb"]["Genoa"]["microcode"] = 29.into();
    for (refused, reason) in [
        (corrupt, "vcek genoa"),
        (late, "amd-crl genoa"),
        (raised, "snp_min_tcb"),
    ] {
        let site = site_config(dir.path(), &refused, false);
        let service = start_service(&service_config(dir.path(), &site));
        let stderr = refused_start(dir.path(), service).await;
        assert!(
            stderr.contains("the AMD objects of the generation"),
            "{stderr}"
        );
        assert!(stderr.contains(reason), "{stderr}");
    }
}

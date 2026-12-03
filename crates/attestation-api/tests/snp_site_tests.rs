//! Site mode on an AMD SEV-SNP generation: one Genoa chip enrolled at TCB
//! 10.0.27.28, judged on 2026-10-16.

use std::sync::Arc;
use std::time::Duration;

use attestation::collateral::{AmdCrl, AmdKey, Collateral, Vcek};
use attestation::{ProcessorGeneration, SnpTcb};
use attestation_api::config::Config;
use attestation_api::mode::Mode;
use attestation_api::server::build_api_router;
use attestation_api::site::{Site, SiteConfig};
use attestation_api::AppState;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use tower::ServiceExt;

const COVERED: &[u8] = include_bytes!("../../attestation/test_data/snp/kmr-full-report.bin");
const OTHER_TCB: &[u8] = include_bytes!("../../attestation/test_data/snp/live-report-v5-genoa.bin");
const OTHER_TCB_VCEK: &[u8] = include_bytes!("../../attestation/test_data/snp/live-vcek-genoa.der");
const TDX_QUOTE: &[u8] = include_bytes!("../../attestation/test_data/tdx_quote_00a06d080000.dat");

fn collateral(name: &str) -> Vec<u8> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../attestation/test_data/collateral/2026-10-14"
    );
    std::fs::read(format!("{dir}/{name}")).unwrap()
}

/// The covered report's VCEK and AMD's Genoa CRL, under the covered TCB as the Genoa floor.
fn generation() -> Value {
    let tcb = SnpTcb {
        bootloader: 10,
        tee: 0,
        snp: 27,
        microcode: 28,
        fmc: None,
    };
    let chip_id = COVERED[0x1a0..0x1e0].try_into().unwrap();
    let vcek = Vcek::url(&(ProcessorGeneration::Genoa, chip_id, tcb));
    let crl = AmdCrl::url(&(ProcessorGeneration::Genoa, AmdKey::Vcek));
    json!({
        "prepared_at": "2026-10-16T00:00:00Z",
        "snp_min_tcb": { "Genoa": { "bootloader": 10, "tee": 0, "snp": 27, "microcode": 28 } },
        "objects": [
            { "url": vcek, "body": BASE64.encode(collateral("amd_vcek_genoa.der")) },
            { "url": crl, "body": BASE64.encode(collateral("amd_crl_genoa.der")) },
        ],
    })
}

fn site_config(dir: &std::path::Path) -> SiteConfig {
    let path = dir.join("generation.json");
    std::fs::write(&path, generation().to_string()).unwrap();
    SiteConfig {
        generation: path,
        local_gpu_verification: false,
    }
}

async fn site_state(config: &SiteConfig) -> AppState {
    let config_file = Config::default();
    AppState {
        admission: Arc::new(attestation_api::admission::Admission::new(
            &config_file.verify,
        )),
        config: Arc::new(config_file),
        token_issuer: None,
        mode: Mode::Site(Arc::new(Site::load(config).await.unwrap())),
    }
}

/// A `/verify` request for `report` bound to its own challenge.
fn verify_request(report: &[u8], inline_vcek: Option<&[u8]>) -> Value {
    let mut evidence = json!({ "attestation_report": BASE64.encode(report) });
    if let Some(vcek) = inline_vcek {
        evidence["cert_chain"] = json!({ "vcek": BASE64.encode(vcek) });
    }
    let report_data = BASE64.encode(&report[0x50..0x90]);
    json!({ "platform": "snp", "evidence": evidence, "policies": { "snp": { "report_data": report_data } } })
}

async fn post(state: AppState, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::post(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = build_api_router(state).oneshot(request).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn a_covered_report_passes_with_or_without_a_certificate_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let state = site_state(&site_config(dir.path())).await;
    let covered_vcek = collateral("amd_vcek_genoa.der");
    for inline in [None, Some(&covered_vcek[..]), Some(OTHER_TCB_VCEK)] {
        let (status, reply) = post(state.clone(), "/verify", verify_request(COVERED, inline)).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        assert_eq!(reply["passed"], true, "{reply}");
        assert!(reply.get("token").is_none());
    }
    let mut wrong_challenge = verify_request(COVERED, None);
    wrong_challenge["policies"]["snp"]["report_data"] = BASE64.encode([0xaa; 64]).into();
    let (status, reply) = post(state, "/verify", wrong_challenge).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["passed"], false, "{reply}");
}

#[tokio::test]
async fn a_report_the_generation_does_not_cover_fails_even_with_its_own_vcek() {
    let dir = tempfile::tempdir().unwrap();
    let state = site_state(&site_config(dir.path())).await;
    for inline in [None, Some(OTHER_TCB_VCEK)] {
        let (status, reply) =
            post(state.clone(), "/verify", verify_request(OTHER_TCB, inline)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
        assert_eq!(reply["error"], "verification_failed", "{reply}");
    }
}

#[tokio::test]
async fn an_snp_site_refuses_what_it_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let state = site_state(&site_config(dir.path())).await;
    let tdx = json!({ "platform": "tdx", "evidence": { "quote": BASE64.encode(TDX_QUOTE) }, "policies": { "tdx": {} } });
    let mut gpu_policy = verify_request(COVERED, None);
    gpu_policy["policies"]["nvidia_gpu"] = json!({ "required": true });
    for request in [tdx, gpu_policy] {
        let (status, reply) = post(state.clone(), "/verify", request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{reply}");
        assert_eq!(reply["error"], "platform_not_allowed", "{reply}");
    }
    let mut debug = verify_request(COVERED, None);
    debug["policies"]["snp"]["allow_debug"] = true.into();
    let mut vmpl = verify_request(COVERED, None);
    vmpl["policies"]["snp"]["max_vmpl"] = 1.into();
    let mut token = verify_request(COVERED, None);
    token["issue_token"] = true.into();
    let mut attached = verify_request(COVERED, None);
    attached["collateral"] = json!([]);
    for request in [debug, vmpl, token, attached] {
        let (status, reply) = post(state.clone(), "/verify", request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn site_attestation_is_limited_to_the_generations_platform() {
    let dir = tempfile::tempdir().unwrap();
    let state = site_state(&site_config(dir.path())).await;
    let (status, error) = post(state.clone(), "/attest", json!({"platform": "tdx"})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"], "platform_not_allowed");

    let resp = build_api_router(state)
        .oneshot(Request::get("/platform").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    if attestation::platforms::snp::attest::is_available() {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["platform"], "snp");
    } else {
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["error"], "no_platform");
    }
}

#[tokio::test]
async fn health_reports_the_snp_generation() {
    use sha2::{Digest, Sha256};
    let dir = tempfile::tempdir().unwrap();
    let config = site_config(dir.path());
    let digest = hex::encode(Sha256::digest(std::fs::read(&config.generation).unwrap()));
    let resp = build_api_router(site_state(&config).await)
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["mode"], "site");
    assert_eq!(json["generation"], digest);
    assert_eq!(json["cache"]["collateral"], 2);
}

/// The service binary verifies SNP evidence while every HTTP proxy variable
/// points at a listener that records connections, and nothing connects.
#[cfg(unix)]
#[tokio::test]
async fn the_service_verifies_snp_evidence_without_egress() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    let site = site_config(dir.path());
    let config = dir.path().join("service.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nbind='unix:{}/api.sock'\n[verify.site]\ngeneration='{}'\nlocal_gpu_verification=false\n",
            dir.path().display(),
            site.generation.display(),
        ),
    )
    .unwrap();
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", trap.local_addr().unwrap());
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_attestation-api"));
    for var in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env(var, &proxy);
    }
    command.env_remove("NO_PROXY").env_remove("no_proxy");
    let mut service = command
        .arg("--config")
        .arg(&config)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let socket = dir.path().join("api.sock");
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::UnixStream::connect(&socket).await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the service listens");

    for (request, passed) in [
        (verify_request(COVERED, None), "\"passed\":true"),
        (
            verify_request(OTHER_TCB, Some(OTHER_TCB_VCEK)),
            "verification_failed",
        ),
    ] {
        let body = request.to_string();
        let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let head = format!(
            "POST /verify HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(body.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.contains(passed), "{response}");
    }
    let accepted = tokio::time::timeout(Duration::from_millis(200), trap.accept()).await;
    assert!(accepted.is_err(), "the service connected to the proxy");
    service.kill().await.unwrap();
}

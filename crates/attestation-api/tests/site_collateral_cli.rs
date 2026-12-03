#![cfg(all(feature = "nvidia-gpu-attest", target_os = "linux"))]

use std::process::Command;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

const B200_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../attestation/test_data/nvidia_gpu/b200/"
);

fn read_b200(file: &str) -> Vec<u8> {
    std::fs::read(format!("{B200_DIR}{file}")).unwrap()
}

fn write_b200_case(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let mut env: Value = serde_json::from_slice(&read_b200("tdx-evidence.json")).unwrap();
    env["nvidia_gpu"] = serde_json::from_slice(&read_b200("bundle.json")).unwrap();

    let mut objects: Vec<Value> =
        serde_json::from_slice(&read_b200("site-intel-collateral.json")).unwrap();
    for obj in &mut objects {
        if let Some(u) = obj["url"].as_str().filter(|u| u.contains("/pckcrl?")) {
            obj["url"] = json!(format!("{u}&encoding=der"));
        }
    }
    for rim in [
        "NV_GPU_CC_DRIVER_GB100_595.71.05",
        "NV_GPU_VBIOS_G525_0225_886_9700E40017",
    ] {
        objects.push(json!({
            "url": format!("https://rim.attestation.nvidia.com/v1/rim/{rim}"),
            "body": STANDARD.encode(read_b200(&format!("rims/{rim}.json"))),
        }));
    }
    for entry in std::fs::read_dir(format!("{B200_DIR}ocsp-responses")).unwrap() {
        let path = entry.unwrap().path();
        let id = path.file_stem().unwrap().to_str().unwrap();
        objects.push(json!({
            "url": format!("https://ocsp.ndis.nvidia.com#cert-id={id}"),
            "body": STANDARD.encode(std::fs::read(&path).unwrap()),
        }));
    }

    let gen_path = dir.join("generation.json");
    let ev_path = dir.join("evidence.json");
    std::fs::write(
        &gen_path,
        json!({ "prepared_at": "2026-12-01T10:00:00Z", "objects": objects }).to_string(),
    )
    .unwrap();
    std::fs::write(&ev_path, serde_json::to_vec(&env).unwrap()).unwrap();
    (gen_path, ev_path)
}

#[test]
fn cli_check_prints_ueids_and_refuses_proxy_variables() {
    let start = chrono::DateTime::parse_from_rfc3339("2026-12-01T04:18:25Z").unwrap();
    let expiry = chrono::DateTime::parse_from_rfc3339("2027-03-18T23:59:59Z").unwrap();
    assert!(
        (start..=expiry).contains(&chrono::Utc::now()),
        "run under FAKETIME='@2026-12-01 05:00:00' with FAKETIME_DONT_FAKE_MONOTONIC=1"
    );

    let dir = tempfile::tempdir().unwrap();
    let (gen_path, ev_path) = write_b200_case(dir.path());
    let bin = env!("CARGO_BIN_EXE_attestation-site-collateral");

    let ok = Command::new(bin)
        .args(["check", "--"])
        .arg(&gen_path)
        .arg(&ev_path)
        .env_remove("http_proxy")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(
        parsed,
        json!({ "ueids": ["429642830443261298946467304028136857378647582545"] })
    );

    for var in ["http_proxy", "all_proxy", "ALL_PROXY"] {
        let refused = Command::new(bin)
            .args(["check", "--"])
            .arg(&gen_path)
            .arg(&ev_path)
            .env(var, "http://127.0.0.1:1")
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{var} was not refused");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains(var),
            "{var}: {}",
            String::from_utf8_lossy(&refused.stderr)
        );
    }
}

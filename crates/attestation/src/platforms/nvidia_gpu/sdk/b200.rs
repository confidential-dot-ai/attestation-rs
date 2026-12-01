//! What NVIDIA's SDK exchanged for a B200 in CC mode on 1 December 2026.

use base64::Engine;

use super::rim::NvidiaSignedRim;
use crate::types::{NvidiaGpuEvidenceBundle, NvidiaGpuParams};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/nvidia_gpu/b200/");

/// 2026-12-01T05:00:00Z, shortly after the capture.
pub(super) const CAPTURED: i64 = 1_796_101_200;
/// 2026-12-01T04:18:24Z, when NVIDIA made the device chain's statuses.
/// It made the RIM signers' statuses one second later.
pub(super) const DEVICE_CHAIN_STATUS_TIME: i64 = 1_796_098_704;
pub(super) const DAY: i64 = 24 * 3600;

/// The driver and VBIOS RIMs the SDK used.
pub(super) const RIMS: [&str; 2] = [
    "NV_GPU_CC_DRIVER_GB100_595.71.05",
    "NV_GPU_VBIOS_G525_0225_886_9700E40017",
];

pub(super) fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{file}")).unwrap()
}

pub(super) fn bundle() -> NvidiaGpuEvidenceBundle {
    serde_json::from_slice(&read("bundle.json")).unwrap()
}

/// Params with the user nonce the evidence was collected under.
pub(super) fn params() -> NvidiaGpuParams {
    params_with("user-nonce.b64")
}

pub(super) fn params_with(nonce_file: &str) -> NvidiaGpuParams {
    let user_nonce = base64::engine::general_purpose::STANDARD
        .decode(read(nonce_file))
        .unwrap();
    NvidiaGpuParams {
        user_nonce: Some(user_nonce),
        ..Default::default()
    }
}

/// The names of the seven certificates whose status the SDK asked for.
pub(super) fn cert_ids() -> Vec<String> {
    let mut ids: Vec<String> = std::fs::read_dir(format!("{DIR}ocsp-responses"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            path.file_stem().unwrap().to_str().unwrap().to_string()
        })
        .collect();
    ids.sort();
    assert_eq!(ids.len(), 7);
    ids
}

/// [`RIMS`], checked from the bodies NVIDIA's RIM service answered with.
pub(super) fn rims() -> Vec<NvidiaSignedRim> {
    let bodies = RIMS.iter().map(|id| read(&format!("rims/{id}.json")));
    bodies
        .map(|body| NvidiaSignedRim::of(&body).unwrap())
        .collect()
}

#[cfg(target_os = "linux")]
pub(super) fn status_url(cert_id: &str) -> String {
    format!("https://ocsp.ndis.nvidia.com#cert-id={cert_id}")
}

/// The two RIMs and seven statuses, as a site's generation supplies them.
#[cfg(target_os = "linux")]
pub(super) fn selection() -> Vec<crate::context::HeldResponse> {
    let rims = RIMS.iter().map(|id| {
        let body = read(&format!("rims/{id}.json"));
        (super::listener::rim_url(id), body, None)
    });
    let statuses = cert_ids().into_iter().map(|id| {
        let body = read(&format!("ocsp-responses/{id}.der"));
        (status_url(&id), body, None)
    });
    rims.chain(statuses).collect()
}

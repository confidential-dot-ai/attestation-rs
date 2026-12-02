//! What NVIDIA's SDK exchanged for a B200 in CC mode on 1 December 2026.

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/nvidia_gpu/b200/");

/// 2026-12-01T04:18:24Z, when NVIDIA made the device chain's statuses.
/// It made the RIM signers' statuses one second later.
pub(super) const DEVICE_CHAIN_STATUS_TIME: i64 = 1_796_098_704;
pub(super) const DAY: i64 = 24 * 3600;

pub(super) fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}{file}")).unwrap()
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

//! Azure vTPM device detection on Linux guests.

use std::sync::Once;

/// The vTPM device path `az_cvm_vtpm` opens (`TctiNameConf::Device` default).
const VTPM_DEVICE_PATH: &str = "/dev/tpm0";

/// Azure sets this fixed value on all its VMs.
const AZURE_CHASSIS_ASSET_TAG: &str = "7783-7084-3265-9085-8269-3286-77";

static WARN_FOUND: Once = Once::new();

/// Whether an Azure vTPM is present and usable for SNP/TDX detection.
///
/// For mysterious reasons, Azure offers TEE attestation via a vTPM,
/// at device `/dev/tpm0`, exactly like a real bare metal machine with
/// a real TPM. To avoid sending Azure TEE messages to the real TPMs and
/// causing ERROR log lines, we see if we are on an Azure VM first.
pub fn azure_vtpm_available() -> bool {
    is_azure_cvm() && vtpm_device_accessible()
}

fn is_azure_cvm() -> bool {
    std::fs::read_to_string("/sys/class/dmi/id/chassis_asset_tag")
        .map(|tag| tag.trim() == AZURE_CHASSIS_ASSET_TAG)
        .unwrap_or(false)
}

/// Whether the vTPM device exists and is readable/writable.
/// Warns once if the device exists without permissions.
fn vtpm_device_accessible() -> bool {
    let access = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(VTPM_DEVICE_PATH);
    let access_ok = access.is_ok();

    if access.is_err() {
        let exists = std::fs::exists(VTPM_DEVICE_PATH).unwrap_or(false);
        if exists {
            WARN_FOUND.call_once(|| {
                let e = access.unwrap_err();
                eprintln!(
                    "WARNING: found TPM device {} with error {}",
                    VTPM_DEVICE_PATH, e
                )
            });
        }
    }

    access_ok
}

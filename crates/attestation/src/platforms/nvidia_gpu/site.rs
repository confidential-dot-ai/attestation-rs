//! Where a site stores NVIDIA's RIMs and certificate status for local
//! verification.

/// NVIDIA's RIM service, which the SDK asks by default.
pub(crate) const NVIDIA_RIM_SERVICE: &str = "https://rim.attestation.nvidia.com";
/// The path NVIDIA's RIM service, and the loopback listener, serve RIMs under.
pub(crate) const RIM_PATH: &str = "/v1/rim/";
/// Where a site stores NVIDIA's status for a certificate: the responder the
/// SDK asks by default, then the certificate's id.
pub(crate) const STATUS_URL_PREFIX: &str = "https://ocsp.ndis.nvidia.com#cert-id=";

/// NVIDIA's RIM ids are letters, digits, dots, underscores and hyphens.
pub(crate) fn is_rim_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Whether `url` names a RIM or a certificate status as a site stores them
/// for local verification.
pub fn is_site_gpu_collateral(url: &str) -> bool {
    let rim_id = url
        .strip_prefix(NVIDIA_RIM_SERVICE)
        .and_then(|path| path.strip_prefix(RIM_PATH));
    let cert_id = url.strip_prefix(STATUS_URL_PREFIX);
    rim_id.is_some_and(is_rim_id) || cert_id.is_some_and(is_lowercase_sha256_hex)
}

fn is_lowercase_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::super::sdk::rim_url;
    use super::*;

    #[test]
    fn only_the_site_addresses_of_rims_and_statuses_are_gpu_collateral() {
        let cert_id = "09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9";
        assert!(is_site_gpu_collateral(&rim_url(
            "NV_GPU_CC_DRIVER_GB100_595.71.05"
        )));
        assert!(is_site_gpu_collateral(&format!(
            "https://ocsp.ndis.nvidia.com#cert-id={cert_id}"
        )));
        let not_gpu_collateral = [
            rim_url(""),
            rim_url("NV_GPU/../x"),
            rim_url("NV?x"),
            rim_url("NV#x"),
            rim_url("NV%2Fx"),
            format!(
                "https://ocsp.ndis.nvidia.com#cert-id={}",
                cert_id.to_uppercase()
            ),
            format!("https://ocsp.ndis.nvidia.com#cert-id={}", &cert_id[1..]),
            format!("https://ocsp.ndis.nvidia.com/#cert-id={cert_id}"),
            "https://rim.attestation.nvidia.com.example/v1/rim/NV".into(),
            "https://nras.attestation.nvidia.com/v3/attest/gpu#arch=HOPPER&nonce=00".into(),
            "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity".into(),
        ];
        for (case, url) in not_gpu_collateral.iter().enumerate() {
            assert!(!is_site_gpu_collateral(url), "case {case}");
        }
    }
}

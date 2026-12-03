//! Verifying NVIDIA GPU evidence in this process with NVIDIA's SDK, from
//! RIMs and certificate status a site stored in advance.

#[cfg(test)]
mod b200;
mod device_chain;
#[cfg(all(feature = "nvidia-gpu-attest", target_os = "linux"))]
pub(crate) mod ffi;
pub(crate) mod findings;
#[cfg(target_os = "linux")]
pub(crate) mod listener;
#[cfg(all(feature = "nvidia-gpu-attest", target_os = "linux"))]
pub(super) mod record;
mod rim;
mod selection;
pub(crate) mod status;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::site::{NVIDIA_RIM_SERVICE, RIM_PATH};
use crate::types::{NvidiaGpuArch, NvidiaGpuEvidenceBundle};

/// Where a site stores the RIM NVIDIA publishes as `id`.
pub(crate) fn rim_url(id: &str) -> String {
    format!("{NVIDIA_RIM_SERVICE}{RIM_PATH}{id}")
}

/// libcurl's proxy variables for an `http://` address (it reads only the
/// lower-case `http_proxy`), any of which would send the SDK's requests
/// somewhere other than the loopback listener.
const PROXY_VARIABLES: [&str; 3] = ["http_proxy", "all_proxy", "ALL_PROXY"];

/// Refuse local verification while any of [`PROXY_VARIABLES`] is set, even
/// empty.
pub(crate) fn refuse_proxy_variables(is_set: impl Fn(&str) -> bool) -> Result<()> {
    match PROXY_VARIABLES.iter().find(|name| is_set(name)) {
        Some(name) => Err(AttestationError::InvalidParams(format!(
            "NVIDIA GPU local verification refuses to run while {name} is set"
        ))),
        None => Ok(()),
    }
}

/// A B200's evidence is 4,140 bytes.
const MAX_EVIDENCE_BYTES: usize = 48 * 1024;
/// INVARIANT: canonical base64 this long or shorter decodes to at most
/// [`MAX_EVIDENCE_BYTES`], a multiple of 3.
const MAX_EVIDENCE_BASE64_BYTES: usize = MAX_EVIDENCE_BYTES / 3 * 4;

/// What the SDK is given: each GPU's evidence and certificate chain, and the
/// one nonce the verifier derived, both in the evidence and as the nonce the
/// SDK must find in it.
pub(crate) struct SdkInput {
    evidence_json: String,
    nonce: [u8; 32],
}

impl SdkInput {
    /// `bundle`'s GPUs under `nonce`, each with evidence in standard base64
    /// of at most [`MAX_EVIDENCE_BYTES`] and a certificate chain NVIDIA's
    /// device root issued and that began by `now` (Unix seconds). An empty
    /// bundle and NVSwitch evidence are refused.
    pub(crate) fn new(bundle: &NvidiaGpuEvidenceBundle, nonce: [u8; 32], now: i64) -> Result<Self> {
        if bundle.devices.is_empty() {
            return Err(AttestationError::NvidiaGpuBundleEmpty);
        }
        Ok(Self {
            evidence_json: evidence_json(bundle, &nonce, now)?,
            nonce,
        })
    }
}

fn evidence_json(bundle: &NvidiaGpuEvidenceBundle, nonce: &[u8; 32], now: i64) -> Result<String> {
    if bundle.devices.iter().any(|d| d.arch == NvidiaGpuArch::Ls10) {
        return Err(AttestationError::PlatformNotEnabled(
            "local verification of NVIDIA NVSwitch evidence".into(),
        ));
    }
    let entries = bundle.devices.iter().map(|device| {
        check_evidence(&device.evidence_b64)?;
        Ok(json!({
            "arch": device.arch.to_string(),
            "certificate": device_chain::checked(&device.cert_chain_b64, now)?,
            "evidence": device.evidence_b64,
            "nonce": hex::encode(nonce),
        }))
    });
    Ok(Value::Array(entries.collect::<Result<_>>()?).to_string())
}

/// Refuse `evidence_b64` unless it is canonical standard base64 of at most
/// [`MAX_EVIDENCE_BYTES`].
fn check_evidence(evidence_b64: &str) -> Result<()> {
    let refuse = |why| AttestationError::EvidenceDeserialize(format!("GPU evidence: {why}"));
    if evidence_b64.len() > MAX_EVIDENCE_BASE64_BYTES {
        return Err(refuse(format!("over {MAX_EVIDENCE_BYTES} bytes")));
    }
    STANDARD
        .decode(evidence_b64)
        .map_err(|e| refuse(format!("not base64: {e}")))?;
    Ok(())
}

#[cfg(all(feature = "nvidia-gpu-attest", target_os = "linux"))]
pub(crate) mod local {
    use serde_json::Value;

    pub use super::ffi::init_sdk;
    use super::findings::{earliest_rim_signer_expiry, judge};
    use super::listener::{answer_during, Claims, Record};
    use super::rim::NvidiaSignedRim;
    pub(crate) use super::selection::check_selected;
    use super::{ffi, refuse_proxy_variables, SdkInput};
    use crate::collateral::{refused, CollateralUsed, Source, Store};
    use crate::error::{AttestationError, Result};
    use crate::platforms::nvidia_gpu::gpu_nonce;
    use crate::platforms::nvidia_gpu::rules::user_nonce;
    use crate::types::{NvidiaGpuEvidenceBundle, NvidiaGpuParams, NvidiaGpuResult};

    pub(crate) fn check_ready(store: &Store) -> Result<()> {
        if store.vendor().is_some() {
            return Err(AttestationError::InvalidParams(
                "local GPU verification needs a context that fetches nothing from vendors".into(),
            ));
        }
        refuse_proxy_variables(is_set)
    }

    fn is_set(variable: &str) -> bool {
        std::env::var_os(variable).is_some()
    }

    /// Verify GPU evidence in this process with NVIDIA's SDK, which gets RIMs
    /// and certificate status only from a loopback listener answering from
    /// what the caller supplied. Refused while a proxy variable is set.
    pub(crate) async fn verify(
        bundle: &NvidiaGpuEvidenceBundle,
        params: &NvidiaGpuParams,
        store: &Store,
        now: i64,
    ) -> Result<(NvidiaGpuResult, Vec<CollateralUsed>)> {
        refuse_proxy_variables(is_set)?;
        let nonce = gpu_nonce(user_nonce(params)?, &bundle.binding);
        let input = SdkInput::new(bundle, nonce, now)?;
        let (findings, record) = answer_during(store, now, move |listener_url| {
            ffi::findings(&input, listener_url)
        })
        .await?;
        if let Some(refusal) = &record.first_refusal {
            return Err(refused(refusal));
        }
        let findings = findings?;
        let rims = served_rims(&record);
        let result = judge(&findings, &rims, bundle, params, &nonce, now)?;
        Ok((result, collateral_used(store, record, &findings, now)))
    }

    pub(super) fn served_rims(record: &Record) -> Vec<NvidiaSignedRim> {
        let claims = record.served.iter().map(|served| &served.claims);
        let rims = claims.filter_map(|claims| match claims {
            Claims::Rim(rim) => Some(*rim),
            Claims::Status(_) => None,
        });
        rims.collect()
    }

    /// One entry per object the listener served, each recorded in `store`
    /// as a fetched piece would be: a status until its validity end, a RIM
    /// from when its signer chain began until the first RIM signer in
    /// `findings` expires.
    pub(super) fn collateral_used(
        store: &Store,
        record: Record,
        findings: &[Value],
        now: i64,
    ) -> Vec<CollateralUsed> {
        let rims_end = earliest_rim_signer_expiry(findings);
        record
            .served
            .into_iter()
            .map(|served| {
                let (began, end) = match served.claims {
                    Claims::Rim(rim) => (rim.signer_chain_began() <= now, rims_end),
                    Claims::Status(status) => (true, Some(status.validity_end())),
                };
                store.record(served.url.clone(), served.body.to_vec(), None);
                CollateralUsed {
                    name: served.url,
                    from: Source::Held,
                    version: None,
                    next_update: end,
                    current: began && end.is_some_and(|end| now <= end),
                    stale: false,
                    floor: None,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::b200::{bundle, read, CAPTURED};
    use super::*;

    fn read_json(file: &str) -> Value {
        serde_json::from_slice(&read(file)).unwrap()
    }

    /// The nonce the B200's evidence was collected under.
    fn captured_nonce() -> [u8; 32] {
        let evidence = read_json("sdk-evidence.json");
        let nonce = hex::decode(evidence[0]["nonce"].as_str().unwrap()).unwrap();
        nonce.try_into().unwrap()
    }

    #[test]
    fn the_sdk_gets_the_evidence_it_collected_under_the_derived_nonce() {
        let expected = read_json("sdk-evidence.json");
        let nonce = captured_nonce();
        let input = SdkInput::new(&bundle(), nonce, CAPTURED).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&input.evidence_json).unwrap(),
            expected
        );
        assert_eq!(input.nonce, nonce);
    }

    #[test]
    fn nvswitch_evidence_is_not_verified_locally() {
        let mut with_switch = bundle();
        let mut switch = with_switch.devices[0].clone();
        switch.arch = NvidiaGpuArch::Ls10;
        with_switch.devices.push(switch);
        assert!(matches!(
            SdkInput::new(&with_switch, captured_nonce(), CAPTURED),
            Err(AttestationError::PlatformNotEnabled(_))
        ));
    }

    #[test]
    fn an_empty_bundle_never_reaches_the_sdk() {
        let mut empty = bundle();
        empty.devices.clear();
        assert!(matches!(
            SdkInput::new(&empty, captured_nonce(), CAPTURED),
            Err(AttestationError::NvidiaGpuBundleEmpty)
        ));
    }

    #[test]
    fn evidence_not_in_strict_base64_or_too_large_never_reaches_the_sdk() {
        let captured = bundle().devices[0].evidence_b64.clone();
        let oversized = STANDARD.encode(vec![0; MAX_EVIDENCE_BYTES + 1]);
        for (case, evidence_b64) in [
            ("not base64", "not base64!".to_string()),
            (
                "URL-safe",
                captured.replacen('+', "-", 1).replacen('/', "_", 1),
            ),
            (
                "a line break",
                format!("{}\n{}", &captured[..76], &captured[76..]),
            ),
            (
                "unpadded",
                STANDARD.encode([1, 2]).trim_end_matches('=').into(),
            ),
            ("trailing bits", "AB==".into()),
            ("oversized", oversized),
        ] {
            let mut refused = bundle();
            refused.devices[0].evidence_b64 = evidence_b64;
            let result = SdkInput::new(&refused, captured_nonce(), CAPTURED).map(|_| ());
            assert!(
                matches!(&result, Err(AttestationError::EvidenceDeserialize(_))),
                "{case}: {result:?}"
            );
        }
        let mut at_limit = bundle();
        at_limit.devices[0].evidence_b64 = STANDARD.encode(vec![0; MAX_EVIDENCE_BYTES]);
        SdkInput::new(&at_limit, captured_nonce(), CAPTURED).unwrap();
    }

    /// The SDK reads nothing but an [`SdkInput`].
    #[test]
    fn a_gpu_whose_chain_nvidia_did_not_issue_never_reaches_the_sdk() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let self_signed = params.self_signed(&key).unwrap().pem();
        let mut forged = bundle();
        forged.devices[0].cert_chain_b64 = STANDARD.encode(self_signed);
        let refused = SdkInput::new(&forged, captured_nonce(), CAPTURED).map(|_| ());
        assert!(
            matches!(&refused, Err(AttestationError::CertChainError(why)) if why.contains("device root")),
            "{refused:?}"
        );
    }

    #[test]
    fn each_proxy_variable_refuses_local_verification() {
        refuse_proxy_variables(|_| false).unwrap();
        for variable in ["http_proxy", "all_proxy", "ALL_PROXY"] {
            let err = refuse_proxy_variables(|name| name == variable).unwrap_err();
            assert!(err.to_string().contains(variable), "{err}");
        }
    }
}

#[cfg(all(test, feature = "nvidia-gpu-attest", target_os = "linux"))]
mod sdk_tests;

//! Site mode: bare-metal TDX verified against one generation of vendor
//! objects, loaded once at startup and judged at its preparation time.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{ensure, Context as _};
use attestation::collateral::{Collateral, Fmspc, PckCa, PckCrl, QeIdentity, RootCrl, TcbInfo};
use attestation::platforms::nvidia_gpu::is_site_gpu_collateral;
use attestation::{AttachedCollateral, AttestationError, HeldResponse, PlatformType};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::admission::Admission;
use crate::api::verify::{Verification, VerifyResponse};
use crate::error::ApiError;

/// `[verify.site]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    /// The generation file.
    pub generation: PathBuf,
    /// Accept NVIDIA GPU evidence and verify it locally with NVIDIA's SDK.
    pub local_gpu_verification: bool,
}

/// One generation, loaded at startup, and how site mode verifies with it.
pub struct Site {
    local_gpu_verification: bool,
    /// Lowercase hex SHA-256 of the generation file's bytes.
    digest: String,
    generation: Generation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationFile {
    prepared_at: DateTime<Utc>,
    objects: Vec<AttachedCollateral>,
}

/// A generation's objects as the verifier holds them, and the platform its
/// Intel objects are for.
struct Generation {
    prepared_at: DateTime<Utc>,
    fmspc: Fmspc,
    ca: PckCa,
    intel: Vec<HeldResponse>,
    nvidia: Vec<HeldResponse>,
}

pub(crate) fn only_tdx(platform: PlatformType) -> attestation::Result<()> {
    if platform == PlatformType::Tdx {
        Ok(())
    } else {
        Err(AttestationError::PlatformNotAllowed(format!(
            "{platform} (site mode takes bare-metal TDX only)"
        )))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn detect_tdx() -> Result<PlatformType, ApiError> {
    static TDX: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    TDX.get_or_init(attestation::platforms::tdx::attest::is_available)
        .then_some(PlatformType::Tdx)
        .ok_or(ApiError::NoPlatform)
}

impl Site {
    /// Load the generation file named in `config`, refusing a missing or
    /// invalid one, one whose Intel objects fail their own checks at its
    /// preparation time, or local GPU verification this build cannot do.
    pub async fn load(config: &SiteConfig) -> anyhow::Result<Self> {
        if config.local_gpu_verification {
            attestation::Context::held([]).with_local_gpu_verification()?;
        }
        let path = &config.generation;
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading the generation {}", path.display()))?;
        let generation = Generation::parse(&bytes)
            .with_context(|| format!("the generation {}", path.display()))?;
        generation
            .check_intel()
            .await
            .with_context(|| format!("the Intel objects of the generation {}", path.display()))?;
        let site = Self {
            local_gpu_verification: config.local_gpu_verification,
            digest: hex::encode(Sha256::digest(&bytes)),
            generation,
        };
        tracing::info!(
            generation = %site.digest,
            prepared_at = %site.generation.prepared_at,
            "site mode: generation loaded"
        );
        Ok(site)
    }

    /// Lowercase hex SHA-256 of the generation file's bytes.
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    pub(crate) fn held_objects(&self) -> u64 {
        (self.generation.intel.len() + self.generation.nvidia.len()) as u64
    }

    pub(crate) fn admit_verify(&self, request: &Verification) -> Result<(), ApiError> {
        only_tdx(request.platform)?;
        if request.asks_for_gpu() && !self.local_gpu_verification {
            return Err(AttestationError::PlatformNotAllowed(
                "nvidia-gpu (this verifier is not configured for local GPU verification)".into(),
            )
            .into());
        }
        if request.issue_token || request.attached_collateral {
            return Err(ApiError::BadRequest(
                "site mode requires evidence without attachments and issue_token=false".into(),
            ));
        }
        Ok(())
    }

    /// Verify `request` on a worker against the generation at its preparation time.
    pub(crate) async fn verify(
        self: Arc<Self>,
        admission: &Admission,
        request: Verification,
    ) -> Result<VerifyResponse, ApiError> {
        let runtime = tokio::runtime::Handle::current();
        let verified = admission
            .run(move || {
                let generation = &self.generation;
                runtime.block_on(attestation::verify_with_site_selection(
                    &request.evidence,
                    &request.policies,
                    generation.intel.iter().chain(&generation.nvidia).cloned(),
                    generation.prepared_at.timestamp(),
                ))
            })
            .await??;
        Ok(VerifyResponse::without_token(verified))
    }
}

impl Generation {
    fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        let file: GenerationFile = serde_json::from_slice(bytes).context("malformed")?;
        let (mut intel, mut nvidia) = (Vec::with_capacity(INTEL_KINDS), Vec::new());
        let (mut intel_kinds, mut nvidia_urls) = (HashSet::new(), HashSet::new());
        let (mut fmspc, mut ca) = (None, None);
        for object in file.objects {
            let (kind, response) = held(object)?;
            if matches!(kind, Kind::Nvidia) {
                ensure!(
                    nvidia_urls.insert(response.0.clone()),
                    "duplicate NVIDIA object"
                );
                nvidia.push(response);
                continue;
            }
            ensure!(
                intel_kinds.insert(std::mem::discriminant(&kind)),
                "duplicate Intel object"
            );
            match kind {
                Kind::TcbInfo(id) => fmspc = Some(id),
                Kind::PckCrl(issuer) => ca = Some(issuer),
                _ => {}
            }
            intel.push(response);
        }
        ensure!(intel_kinds.len() == INTEL_KINDS, "missing Intel object");
        Ok(Self {
            prepared_at: file.prepared_at,
            fmspc: fmspc.context("missing TCB Info")?,
            ca: ca.context("missing PCK CRL")?,
            intel,
            nvidia,
        })
    }

    /// Intel's four objects, their signers and CRLs, at the preparation time.
    async fn check_intel(&self) -> attestation::Result<()> {
        let prepared_at = self.prepared_at.timestamp();
        attestation::check_selected_tdx_collateral(
            self.fmspc,
            self.ca,
            self.intel.clone(),
            prepared_at,
        )
        .await
    }
}

/// `object` as the verifier holds it, and its kind, if a generation may carry it.
fn held(object: AttachedCollateral) -> anyhow::Result<(Kind, HeldResponse)> {
    let Some((kind, url)) = classify(&object.url) else {
        anyhow::bail!("unexpected URL {}", object.url);
    };
    ensure!(!object.body.is_empty(), "empty body for {url}");
    ensure!(
        kind.issuer_chain_is_valid(object.issuer_chain.as_deref()),
        "missing or unexpected issuer chain for {url}"
    );
    Ok((kind, (url, object.body, object.issuer_chain)))
}

const INTEL_KINDS: usize = 4;

#[derive(Clone, Copy)]
enum Kind {
    TcbInfo(Fmspc),
    QeIdentity,
    PckCrl(PckCa),
    RootCrl,
    Nvidia,
}

impl Kind {
    fn issuer_chain_is_valid(self, chain: Option<&str>) -> bool {
        match self {
            Kind::TcbInfo(_) | Kind::QeIdentity | Kind::PckCrl(_) => {
                chain.is_some_and(|chain| !chain.is_empty())
            }
            Kind::RootCrl | Kind::Nvidia => chain.is_none(),
        }
    }
}

/// The kind `url` names and the URL the store holds it under, which omits `&encoding=der`.
fn classify(url: &str) -> Option<(Kind, String)> {
    if is_site_gpu_collateral(url) {
        return Some((Kind::Nvidia, url.to_string()));
    }
    if let Some((_, id)) = url.rsplit_once("?fmspc=") {
        let id = hex::decode(id).ok()?.try_into().ok()?;
        let expected = TcbInfo::url(&id);
        return (url == expected).then_some((Kind::TcbInfo(id), expected));
    }
    if url == QeIdentity::url(&()) {
        return Some((Kind::QeIdentity, url.to_string()));
    }
    for ca in [PckCa::Platform, PckCa::Processor] {
        let expected = PckCrl::url(&ca);
        if url.strip_suffix("&encoding=der") == Some(&expected) {
            return Some((Kind::PckCrl(ca), expected));
        }
    }
    (url == RootCrl::url(&())).then(|| (Kind::RootCrl, url.to_string()))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const RIM: &str = "https://rim.attestation.nvidia.com/v1/rim/NV_GPU_CC_DRIVER_GB100_595.71.05";
    const CERT_ID: &str = "09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9";
    const CHAIN: Option<&str> = Some("-----BEGIN CERTIFICATE-----");
    const PREPARED_AT: &str = "2026-10-16T00:00:00Z";

    fn status(cert_id: &str) -> String {
        format!("https://ocsp.ndis.nvidia.com#cert-id={cert_id}")
    }

    fn object(url: &str, issuer_chain: Option<&str>) -> Value {
        json!({ "url": url, "body": "AQ==", "issuer_chain": issuer_chain })
    }

    fn intel() -> Vec<Value> {
        let pck_crl = format!("{}&encoding=der", PckCrl::url(&PckCa::Platform));
        vec![
            object(&TcbInfo::url(&[0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00]), CHAIN),
            object(&QeIdentity::url(&()), CHAIN),
            object(&pck_crl, CHAIN),
            object(&RootCrl::url(&()), None),
        ]
    }

    fn with_intel(nvidia: Vec<Value>) -> Vec<Value> {
        intel().into_iter().chain(nvidia).collect()
    }

    fn parse(file: Value) -> anyhow::Result<Generation> {
        Generation::parse(file.to_string().as_bytes())
    }

    fn refusal(objects: Vec<Value>) -> String {
        match parse(json!({ "prepared_at": PREPARED_AT, "objects": objects })) {
            Ok(_) => panic!("the generation was accepted"),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn a_generation_splits_intel_and_nvidia_objects() {
        let objects = with_intel(vec![object(RIM, None), object(&status(CERT_ID), None)]);
        let generation = parse(json!({ "prepared_at": PREPARED_AT, "objects": objects })).unwrap();
        assert_eq!(generation.prepared_at.timestamp(), 1_792_108_800);
        assert_eq!(generation.fmspc, [0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00]);
        assert_eq!(generation.ca, PckCa::Platform);
        let intel: Vec<&str> = generation
            .intel
            .iter()
            .map(|(url, ..)| url.as_str())
            .collect();
        assert_eq!(intel[2], PckCrl::url(&PckCa::Platform));
        assert_eq!(intel.len(), 4);
        let nvidia: Vec<&str> = generation
            .nvidia
            .iter()
            .map(|(url, ..)| url.as_str())
            .collect();
        assert_eq!(nvidia, [RIM.to_string(), status(CERT_ID)]);
    }

    #[test]
    fn a_generation_names_its_preparation_time_and_objects_only() {
        let refused = [
            json!({ "prepared_at": PREPARED_AT, "expires_at": PREPARED_AT, "objects": intel() }),
            json!({ "time": PREPARED_AT, "objects": intel() }),
            json!({ "prepared_at": "1 December 2026", "objects": intel() }),
            json!({ "prepared_at": PREPARED_AT }),
        ];
        for (case, file) in refused.into_iter().enumerate() {
            let error = parse(file).err().unwrap();
            assert!(format!("{error:#}").contains("malformed"), "case {case}");
        }
        let mut extra = intel();
        extra[0]["number"] = 1.into();
        assert!(refusal(extra).contains("unknown field"));
    }

    #[test]
    fn a_generation_holds_each_intel_object_once() {
        assert!(refusal(intel()[..3].to_vec()).contains("missing Intel object"));
        let mut twice = intel();
        twice[3] = twice[1].clone();
        assert!(refusal(twice).contains("duplicate Intel object"));
        let mut root_with_chain = intel();
        root_with_chain[3]["issuer_chain"] = CHAIN.into();
        assert!(refusal(root_with_chain).contains("issuer chain"));
        let mut empty = intel();
        empty[0]["body"] = "".into();
        assert!(refusal(empty).contains("empty body"));
    }

    #[test]
    fn a_generation_refuses_any_other_url() {
        let unexpected = [
            "https://api.trustedservices.intel.com/sgx/certification/v4/pckcert".to_string(),
            "https://rim.attestation.nvidia.com/v1/rim/../ocsp".to_string(),
            status(&CERT_ID.to_uppercase()),
        ];
        for (case, url) in unexpected.iter().enumerate() {
            let refused = refusal(with_intel(vec![object(url, None)]));
            assert!(refused.contains("unexpected URL"), "case {case}");
        }
    }

    #[test]
    fn nvidia_objects_carry_no_issuer_chain_and_appear_once() {
        let chained = object(&status(CERT_ID), CHAIN);
        assert!(refusal(with_intel(vec![chained])).contains("issuer chain"));
        let mut empty = object(RIM, None);
        empty["body"] = "".into();
        assert!(refusal(with_intel(vec![empty])).contains("empty body"));
        let twice = vec![object(RIM, None), object(RIM, None)];
        assert!(refusal(with_intel(twice)).contains("duplicate NVIDIA object"));
    }

    #[test]
    fn gpu_requests_need_local_gpu_verification() {
        let site = |local_gpu_verification| Site {
            local_gpu_verification,
            digest: String::new(),
            generation: Generation {
                prepared_at: DateTime::UNIX_EPOCH,
                fmspc: [0; 6],
                ca: PckCa::Platform,
                intel: Vec::new(),
                nvidia: Vec::new(),
            },
        };
        let request = Verification {
            platform: PlatformType::Tdx,
            policies: attestation::Policies {
                gpu: Some(attestation::NvidiaGpuParams::default()),
                ..Default::default()
            },
            in_params: false,
            issue_token: false,
            gpu_evidence: true,
            attached_collateral: false,
            evidence: Vec::new(),
        };
        site(true).admit_verify(&request).unwrap();
        let refused = site(false).admit_verify(&request).unwrap_err();
        assert!(matches!(
            refused,
            ApiError::Verification(AttestationError::PlatformNotAllowed(_))
        ));
    }
}

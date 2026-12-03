//! Site mode: bare-metal TDX or SEV-SNP verified against one generation of vendor
//! objects, loaded once at startup and judged at its preparation time.

mod amd;

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{ensure, Context as _};
use attestation::collateral::{Collateral, Fmspc, PckCa, PckCrl, QeIdentity, RootCrl, TcbInfo};
use attestation::platforms::nvidia_gpu::is_site_gpu_collateral;
use attestation::{
    AttachedCollateral, AttestationError, HeldResponse, PlatformType, SiteSelection, SnpSiteFloors,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use self::amd::{AmdKind, AmdObjects};
use crate::admission::Admission;
use crate::api::verify::{Verification, VerifyResponse};
use crate::error::ApiError;

/// About 100 KB for Intel's objects and a GPU model's RIMs, and 1.5 KB a status.
const MAX_GENERATION_BYTES: u64 = 16 << 20;
const MAX_OBJECTS: usize = 8192;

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
    held_objects: u64,
    selection: SiteSelection,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationFile {
    prepared_at: DateTime<Utc>,
    /// Present exactly when the objects are AMD's.
    #[serde(default, deserialize_with = "present")]
    snp_min_tcb: Option<SnpSiteFloors>,
    objects: Vec<AttachedCollateral>,
}

/// An optional key is either absent or holds a value, never `null`.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<SnpSiteFloors>, D::Error> {
    SnpSiteFloors::deserialize(deserializer).map(Some)
}

/// A generation's objects as the verifier holds them.
struct Generation {
    prepared_at: DateTime<Utc>,
    cpu: CpuObjects,
    nvidia: Vec<HeldResponse>,
}

/// The objects of the one CPU vendor a generation is for.
enum CpuObjects {
    Intel(IntelObjects),
    Amd(AmdObjects),
}

/// Intel's four objects, and the platform they are for.
struct IntelObjects {
    fmspc: Fmspc,
    ca: PckCa,
    objects: Vec<HeldResponse>,
}

/// Whether this guest can attest as `platform`, probed once per process and platform.
#[cfg(target_os = "linux")]
fn can_attest_as(platform: PlatformType) -> bool {
    static TDX: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    static SNP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    match platform {
        PlatformType::Tdx => *TDX.get_or_init(attestation::platforms::tdx::attest::is_available),
        PlatformType::Snp => *SNP.get_or_init(attestation::platforms::snp::attest::is_available),
        _ => false,
    }
}

impl Site {
    /// Load the generation file named in `config`, refusing a missing or
    /// invalid one, one whose Intel or AMD objects, or with local GPU verification
    /// NVIDIA objects, fail their own checks at its preparation time, or
    /// local GPU verification this build cannot do or whose SDK fails to
    /// initialize.
    pub async fn load(config: &SiteConfig) -> anyhow::Result<Self> {
        if config.local_gpu_verification {
            attestation::Context::held([]).with_local_gpu_verification()?;
            attestation::platforms::nvidia_gpu::init_sdk()
                .context("initializing NVIDIA's attestation SDK")?;
        }
        let path = &config.generation;
        let bytes = read_generation(path)
            .with_context(|| format!("reading the generation {}", path.display()))?;
        let generation = Generation::parse(&bytes)
            .with_context(|| format!("the generation {}", path.display()))?;
        let prepared_at = generation.prepared_at;
        generation.cpu.check(prepared_at.timestamp(), path).await?;
        if config.local_gpu_verification {
            generation.check_nvidia().with_context(|| {
                format!("the NVIDIA objects of the generation {}", path.display())
            })?;
        }
        let site = Self {
            local_gpu_verification: config.local_gpu_verification,
            digest: hex::encode(Sha256::digest(&bytes)),
            held_objects: (generation.cpu.objects().len() + generation.nvidia.len()) as u64,
            selection: generation.selection()?,
        };
        tracing::info!(
            generation = %site.digest,
            prepared_at = %prepared_at,
            "site mode: generation loaded"
        );
        Ok(site)
    }

    /// Lowercase hex SHA-256 of the generation file's bytes.
    pub(crate) fn digest(&self) -> &str {
        &self.digest
    }

    pub(crate) fn held_objects(&self) -> u64 {
        self.held_objects
    }

    /// The generation's platform, when this guest can attest as it.
    #[cfg(target_os = "linux")]
    pub(crate) fn detect_platform(&self) -> Result<PlatformType, ApiError> {
        let platform = self.selection.platform();
        if can_attest_as(platform) {
            Ok(platform)
        } else {
            Err(ApiError::NoPlatform)
        }
    }

    /// Site mode takes evidence only from the generation's bare-metal platform.
    pub(crate) fn admit_platform(&self, platform: PlatformType) -> attestation::Result<()> {
        let own = self.selection.platform();
        if platform == own {
            Ok(())
        } else {
            Err(AttestationError::PlatformNotAllowed(format!(
                "{platform} (site mode takes bare-metal {own} only)"
            )))
        }
    }

    pub(crate) fn admit_verify(&self, request: &Verification) -> Result<(), ApiError> {
        self.admit_platform(request.platform)?;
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
                runtime.block_on(attestation::verify_with_site_selection(
                    &request.evidence,
                    &request.policies,
                    &self.selection,
                ))
            })
            .await??;
        Ok(VerifyResponse::without_token(verified))
    }
}

/// The bytes of the regular file at `path`, refused over [`MAX_GENERATION_BYTES`].
fn read_generation(path: &Path) -> anyhow::Result<Vec<u8>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "not a regular file");
    let over = || format!("over {MAX_GENERATION_BYTES} bytes");
    ensure!(metadata.len() <= MAX_GENERATION_BYTES, over());
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len())?);
    file.take(MAX_GENERATION_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_GENERATION_BYTES, over());
    Ok(bytes)
}

impl Generation {
    fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        let file: GenerationFile = serde_json::from_slice(bytes).context("malformed")?;
        ensure!(
            file.objects.len() <= MAX_OBJECTS,
            "over {MAX_OBJECTS} objects"
        );
        let (mut intel, mut amd, mut nvidia) = (Vec::new(), Vec::new(), Vec::new());
        let mut nvidia_urls = HashSet::new();
        for object in file.objects {
            let (kind, response) = held(object)?;
            match kind {
                Kind::Intel(kind) => intel.push((kind, response)),
                Kind::Amd(kind) => amd.push((kind, response)),
                Kind::Nvidia => {
                    ensure!(
                        nvidia_urls.insert(response.0.clone()),
                        "duplicate NVIDIA object"
                    );
                    nvidia.push(response);
                }
            }
        }
        Ok(Self {
            prepared_at: file.prepared_at,
            cpu: CpuObjects::select(intel, amd, file.snp_min_tcb, file.prepared_at)?,
            nvidia,
        })
    }

    /// NVIDIA's RIMs and statuses, at the preparation time.
    fn check_nvidia(&self) -> attestation::Result<()> {
        let prepared_at = self.prepared_at.timestamp();
        attestation::platforms::nvidia_gpu::check_selected_gpu_collateral(&self.nvidia, prepared_at)
    }

    /// Every object, held once for every verification.
    fn selection(self) -> attestation::Result<SiteSelection> {
        let prepared_at = self.prepared_at.timestamp();
        match self.cpu {
            CpuObjects::Intel(intel) => {
                SiteSelection::new(intel.objects.into_iter().chain(self.nvidia), prepared_at)
            }
            CpuObjects::Amd(amd) => {
                let objects = amd.objects.into_iter().chain(self.nvidia);
                SiteSelection::snp(objects, prepared_at, amd.floors)
            }
        }
    }
}

impl CpuObjects {
    /// The objects of the one CPU vendor present, with AMD's firmware floors.
    /// An AMD generation is prepared at a whole second, as its verifiers compare it.
    fn select(
        intel: Vec<(IntelKind, HeldResponse)>,
        amd: Vec<(AmdKind, HeldResponse)>,
        snp_min_tcb: Option<SnpSiteFloors>,
        prepared_at: DateTime<Utc>,
    ) -> anyhow::Result<Self> {
        match (intel.is_empty(), amd.is_empty()) {
            (false, true) => {
                ensure!(snp_min_tcb.is_none(), "snp_min_tcb with Intel objects");
                Ok(Self::Intel(IntelObjects::new(intel)?))
            }
            (true, false) => {
                let floors = snp_min_tcb.context("AMD objects without snp_min_tcb")?;
                ensure!(
                    prepared_at.timestamp_subsec_nanos() == 0,
                    "an AMD generation's prepared_at is not whole seconds"
                );
                Ok(Self::Amd(AmdObjects::new(amd, floors)?))
            }
            (false, false) => anyhow::bail!("both Intel and AMD objects"),
            (true, true) => anyhow::bail!("missing Intel or AMD objects"),
        }
    }

    /// The objects and their signers at the preparation time.
    async fn check(&self, prepared_at: i64, path: &Path) -> anyhow::Result<()> {
        match self {
            Self::Intel(intel) => intel
                .check(prepared_at)
                .await
                .with_context(|| format!("the Intel objects of the generation {}", path.display())),
            Self::Amd(amd) => amd
                .check(prepared_at)
                .with_context(|| format!("the AMD objects of the generation {}", path.display())),
        }
    }

    fn objects(&self) -> &[HeldResponse] {
        match self {
            Self::Intel(intel) => &intel.objects,
            Self::Amd(amd) => &amd.objects,
        }
    }
}

impl IntelObjects {
    /// Each of Intel's four kinds of object exactly once.
    fn new(objects: Vec<(IntelKind, HeldResponse)>) -> anyhow::Result<Self> {
        let mut kinds = HashSet::new();
        let (mut fmspc, mut ca) = (None, None);
        for (kind, _) in &objects {
            ensure!(
                kinds.insert(std::mem::discriminant(kind)),
                "duplicate Intel object"
            );
            match *kind {
                IntelKind::TcbInfo(id) => fmspc = Some(id),
                IntelKind::PckCrl(issuer) => ca = Some(issuer),
                IntelKind::QeIdentity | IntelKind::RootCrl => {}
            }
        }
        ensure!(kinds.len() == INTEL_KINDS, "missing Intel object");
        Ok(Self {
            fmspc: fmspc.context("missing TCB Info")?,
            ca: ca.context("missing PCK CRL")?,
            objects: objects.into_iter().map(|(_, response)| response).collect(),
        })
    }

    /// Intel's four objects, their signers and CRLs, at the preparation time.
    async fn check(&self, prepared_at: i64) -> attestation::Result<()> {
        attestation::check_selected_tdx_collateral(
            self.fmspc,
            self.ca,
            self.objects.clone(),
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
    Intel(IntelKind),
    Amd(AmdKind),
    Nvidia,
}

#[derive(Clone, Copy)]
enum IntelKind {
    TcbInfo(Fmspc),
    QeIdentity,
    PckCrl(PckCa),
    RootCrl,
}

impl Kind {
    fn issuer_chain_is_valid(self, chain: Option<&str>) -> bool {
        match self {
            Kind::Intel(IntelKind::TcbInfo(_) | IntelKind::QeIdentity | IntelKind::PckCrl(_)) => {
                chain.is_some_and(|chain| !chain.is_empty())
            }
            Kind::Intel(IntelKind::RootCrl) | Kind::Amd(_) | Kind::Nvidia => chain.is_none(),
        }
    }
}

/// The kind `url` names and the URL the store holds it under.
fn classify(url: &str) -> Option<(Kind, String)> {
    if is_site_gpu_collateral(url) {
        return Some((Kind::Nvidia, url.to_string()));
    }
    if let Some(kind) = amd::classify(url) {
        return Some((Kind::Amd(kind), url.to_string()));
    }
    let (kind, url) = classify_intel(url)?;
    Some((Kind::Intel(kind), url))
}

/// The Intel kind `url` names and the URL the store holds it under, which
/// omits `&encoding=der`.
fn classify_intel(url: &str) -> Option<(IntelKind, String)> {
    if let Some((_, id)) = url.rsplit_once("?fmspc=") {
        let id = hex::decode(id).ok()?.try_into().ok()?;
        let expected = TcbInfo::url(&id);
        return (url == expected).then_some((IntelKind::TcbInfo(id), expected));
    }
    if url == QeIdentity::url(&()) {
        return Some((IntelKind::QeIdentity, url.to_string()));
    }
    for ca in [PckCa::Platform, PckCa::Processor] {
        let expected = PckCrl::url(&ca);
        if url.strip_suffix("&encoding=der") == Some(&expected) {
            return Some((IntelKind::PckCrl(ca), expected));
        }
    }
    (url == RootCrl::url(&())).then(|| (IntelKind::RootCrl, url.to_string()))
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
        let CpuObjects::Intel(intel) = &generation.cpu else {
            panic!("not an Intel generation");
        };
        assert_eq!(intel.fmspc, [0x00, 0xa0, 0x6d, 0x08, 0x00, 0x00]);
        assert_eq!(intel.ca, PckCa::Platform);
        let intel: Vec<&str> = intel.objects.iter().map(|(url, ..)| url.as_str()).collect();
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
    fn a_generation_holds_at_most_max_objects() {
        let at_most = with_intel(vec![object(RIM, None); MAX_OBJECTS - 4]);
        assert!(refusal(at_most).contains("duplicate NVIDIA object"));
        let over = with_intel(vec![object(RIM, None); MAX_OBJECTS - 3]);
        assert!(refusal(over).contains("over 8192 objects"));
    }

    const GENOA_CHIP: &str = "b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0\
                              d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce";
    const GENOA_CRL: &str = "https://kdsintf.amd.com/vcek/v1/Genoa/crl";
    const MILAN_CRL: &str = "https://kdsintf.amd.com/vcek/v1/Milan/crl";

    fn vcek(family: &str, chip_id: &str, snp: u8) -> String {
        format!(
            "https://kdsintf.amd.com/vcek/v1/{family}/{chip_id}?blSPL=10&teeSPL=00&snpSPL={snp:02}&ucodeSPL=28"
        )
    }

    fn floor() -> Value {
        json!({ "bootloader": 10, "tee": 0, "snp": 27, "microcode": 28 })
    }

    fn genoa() -> Vec<Value> {
        vec![
            object(&vcek("Genoa", GENOA_CHIP, 27), None),
            object(GENOA_CRL, None),
        ]
    }

    fn milan() -> Vec<Value> {
        vec![
            object(&vcek("Milan", &"ab".repeat(64), 27), None),
            object(MILAN_CRL, None),
        ]
    }

    fn amd_file(objects: Vec<Value>, snp_min_tcb: Value) -> Value {
        json!({ "prepared_at": PREPARED_AT, "snp_min_tcb": snp_min_tcb, "objects": objects })
    }

    fn amd_refusal(objects: Vec<Value>, snp_min_tcb: Value) -> String {
        match parse(amd_file(objects, snp_min_tcb)) {
            Ok(_) => panic!("the generation was accepted"),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn an_amd_generation_holds_its_vceks_crls_and_floors() {
        let mut objects = [genoa(), milan()].concat();
        objects.push(object(&vcek("Genoa", GENOA_CHIP, 28), None));
        objects.push(object(RIM, None));
        let floors = json!({ "Genoa": floor(), "Milan": floor() });
        let generation = parse(amd_file(objects, floors)).unwrap();
        let CpuObjects::Amd(amd) = &generation.cpu else {
            panic!("not an AMD generation");
        };
        let urls: Vec<&str> = amd.objects.iter().map(|(url, ..)| url.as_str()).collect();
        assert_eq!(urls.len(), 5);
        assert_eq!(urls[1], GENOA_CRL);
        assert_eq!(generation.nvidia.len(), 1);
    }

    #[test]
    fn an_amd_generation_is_prepared_at_a_whole_second() {
        let floors = json!({ "Genoa": floor() });
        for prepared_at in ["2026-10-16T00:00:00Z", "2026-10-16T00:00:00.000Z"] {
            let mut file = amd_file(genoa(), floors.clone());
            file["prepared_at"] = prepared_at.into();
            let generation = parse(file).unwrap();
            assert_eq!(generation.prepared_at.timestamp(), 1_792_108_800);
        }
        for prepared_at in ["2026-10-16T00:00:00.5Z", "2026-10-16T00:00:00.000000001Z"] {
            let mut file = amd_file(genoa(), floors.clone());
            file["prepared_at"] = prepared_at.into();
            let refused = format!("{:#}", parse(file).err().unwrap());
            assert!(
                refused.contains("not whole seconds"),
                "{prepared_at}: {refused}"
            );
        }
        let intel_fraction = json!({ "prepared_at": "2026-10-16T00:00:00.5Z", "objects": intel() });
        parse(intel_fraction).unwrap();
    }

    #[test]
    fn a_generation_holds_one_cpu_vendors_objects() {
        let floors = json!({ "Genoa": floor() });
        let both: Vec<Value> = intel().into_iter().chain(genoa()).collect();
        assert!(amd_refusal(both, floors.clone()).contains("both Intel and AMD objects"));
        let gpu_only = vec![object(RIM, None)];
        assert!(amd_refusal(gpu_only, floors.clone()).contains("missing Intel or AMD objects"));
        assert!(refusal(vec![]).contains("missing Intel or AMD objects"));
        assert!(amd_refusal(intel(), floors).contains("snp_min_tcb with Intel objects"));
        assert!(refusal(genoa()).contains("AMD objects without snp_min_tcb"));
        let null = amd_refusal(genoa(), Value::Null);
        assert!(null.contains("malformed"), "{null}");
    }

    #[test]
    fn each_enrolled_family_has_a_vcek_crl_and_floor() {
        let genoa_floor = json!({ "Genoa": floor() });
        let cases = [
            (
                genoa()[..1].to_vec(),
                genoa_floor.clone(),
                "missing the Genoa VCEK CRL",
            ),
            (
                genoa()[1..].to_vec(),
                genoa_floor.clone(),
                "a Genoa VCEK CRL without a Genoa VCEK",
            ),
            (
                [genoa(), vec![object(MILAN_CRL, None)]].concat(),
                genoa_floor,
                "a Milan VCEK CRL without a Milan VCEK",
            ),
            (
                [genoa(), milan()].concat(),
                json!({ "Milan": floor() }),
                "missing the Genoa snp_min_tcb",
            ),
            (
                genoa(),
                json!({ "Genoa": floor(), "Milan": floor() }),
                "a Milan snp_min_tcb without a Milan VCEK",
            ),
        ];
        for (case, (objects, floors, reason)) in cases.into_iter().enumerate() {
            let refused = amd_refusal(objects, floors);
            assert!(refused.contains(reason), "case {case}: {refused}");
        }
    }

    #[test]
    fn amd_objects_appear_once_without_an_issuer_chain() {
        let floors = json!({ "Genoa": floor() });
        let mut twice = genoa();
        twice.push(twice[0].clone());
        assert!(amd_refusal(twice, floors.clone()).contains("duplicate AMD object"));
        let mut crl_twice = genoa();
        crl_twice.push(object(GENOA_CRL, None));
        assert!(amd_refusal(crl_twice, floors.clone()).contains("duplicate AMD object"));
        let mut chained = genoa();
        chained[0]["issuer_chain"] = CHAIN.into();
        assert!(amd_refusal(chained, floors.clone()).contains("issuer chain"));
        let mut empty = genoa();
        empty[1]["body"] = "".into();
        assert!(amd_refusal(empty, floors).contains("empty body"));
    }

    #[test]
    fn only_canonical_milan_and_genoa_urls_are_amd_objects() {
        let floors = json!({ "Genoa": floor() });
        let unexpected = [
            vcek("Genoa", &GENOA_CHIP.to_uppercase(), 27),
            vcek("Genoa", GENOA_CHIP, 27).replace("snpSPL=27", "snpSPL=027"),
            format!("{}&fmcSPL=00", vcek("Turin", &GENOA_CHIP[..16], 27)),
            "https://kdsintf.amd.com/vcek/v1/Turin/crl".to_string(),
            "https://kdsintf.amd.com/vlek/v1/Genoa/crl".to_string(),
        ];
        for (case, url) in unexpected.iter().enumerate() {
            let mut objects = genoa();
            objects.push(object(url, None));
            let refused = amd_refusal(objects, floors.clone());
            assert!(refused.contains("unexpected URL"), "case {case}: {refused}");
        }
        let turin_floor = json!({ "Genoa": floor(), "Turin": floor() });
        assert!(amd_refusal(genoa(), turin_floor).contains("unknown field `Turin`"));
    }

    /// The Genoa VCEK and CRL as AMD served them, under `floor`.
    fn genuine_genoa(floor: Value) -> Generation {
        use base64::Engine as _;
        let body = |name: &str| {
            let path = format!(
                "{}/../attestation/test_data/collateral/2026-10-14/{name}",
                env!("CARGO_MANIFEST_DIR")
            );
            base64::engine::general_purpose::STANDARD.encode(std::fs::read(path).unwrap())
        };
        let mut objects = genoa();
        objects[0]["body"] = body("amd_vcek_genoa.der").into();
        objects[1]["body"] = body("amd_crl_genoa.der").into();
        parse(amd_file(objects, json!({ "Genoa": floor }))).unwrap()
    }

    fn check_amd(generation: &Generation) -> attestation::Result<()> {
        let CpuObjects::Amd(amd) = &generation.cpu else {
            panic!("not an AMD generation");
        };
        amd.check(generation.prepared_at.timestamp())
    }

    #[test]
    fn genuine_amd_objects_are_checked_against_their_floors_at_the_preparation_time() {
        check_amd(&genuine_genoa(floor())).unwrap();
        let raised = json!({ "bootloader": 10, "tee": 0, "snp": 28, "microcode": 28 });
        let refused = check_amd(&genuine_genoa(raised)).unwrap_err();
        assert!(refused.to_string().contains("snp_min_tcb"), "{refused}");
    }

    #[test]
    fn only_a_regular_file_within_the_size_limit_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let refusal = |path: &Path| format!("{:#}", read_generation(path).unwrap_err());
        assert!(refusal(dir.path()).contains("not a regular file"));
        assert!(refusal(Path::new("/dev/zero")).contains("not a regular file"));
        let path = dir.path().join("generation.json");
        let file = File::create(&path).unwrap();
        file.set_len(MAX_GENERATION_BYTES).unwrap();
        assert_eq!(
            read_generation(&path).unwrap().len() as u64,
            MAX_GENERATION_BYTES
        );
        file.set_len(MAX_GENERATION_BYTES + 1).unwrap();
        assert!(refusal(&path).contains("over 16777216 bytes"));
    }

    #[test]
    fn gpu_requests_need_local_gpu_verification() {
        let site = |local_gpu_verification| Site {
            local_gpu_verification,
            digest: String::new(),
            held_objects: 0,
            selection: SiteSelection::new([], 0).unwrap(),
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

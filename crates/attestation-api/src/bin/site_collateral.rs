//! Record NVIDIA GPU collateral for an offline site generation, and verify
//! a generation file against enrolled evidence using the service's exact
//! startup checks and site-mode verifier with no network.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{bail, ensure, Context as _};
use attestation::platforms::tdx::{
    dcap::verify_dcap_chain,
    evidence::TdxEvidence,
    verify::{parse_tdx_quote, verify_quote_signature, TdxQuote},
};
use attestation::{
    AttachedCollateral, NvidiaGpuEvidenceBundle, NvidiaGpuParams, NvidiaGpuResult, PlatformType,
    Policies, TdxParams, MAX_EVIDENCE_SIZE,
};
use attestation_api::site::{Site, SiteConfig};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;

const MAX_QUOTE_BASE64_BYTES: usize = 1 << 20;

#[derive(Parser)]
#[command(
    name = "attestation-site-collateral",
    about = "Record NVIDIA GPU objects and verify site generations offline"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch NVIDIA RIMs and certificate statuses the SDK asks for and verify them offline
    Record {
        /// Enrolled /attest JSON response (TDX quote + NVIDIA GPU bundle)
        evidence: PathBuf,
    },
    /// Load a generation as the service does in site mode and verify enrolled evidence offline
    Check {
        /// Generation JSON file
        generation: PathBuf,
        /// Enrolled /attest JSON response (TDX quote + NVIDIA GPU bundle)
        evidence: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrolledEnvelope {
    platform: PlatformType,
    evidence: serde_json::Value,
    nvidia_gpu: Option<NvidiaGpuEvidenceBundle>,
}

#[derive(Debug, Serialize)]
struct RecordOutput {
    objects: Vec<AttachedCollateral>,
    ueids: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CheckOutput {
    ueids: Vec<String>,
}

struct EnrolledEvidence {
    raw: Vec<u8>,
    quote_bytes: Vec<u8>,
    quote: TdxQuote,
    challenge: [u8; 32],
    #[cfg(target_os = "linux")]
    gpu: NvidiaGpuEvidenceBundle,
}

impl EnrolledEvidence {
    fn read(path: &Path) -> anyhow::Result<Self> {
        let raw = read_regular_file(path, MAX_EVIDENCE_SIZE as u64)
            .with_context(|| format!("reading enrolled evidence {}", path.display()))?;
        Self::parse(raw)
    }

    fn parse(raw: Vec<u8>) -> anyhow::Result<Self> {
        let envelope: EnrolledEnvelope = serde_json::from_slice(&raw)
            .context("enrolled evidence is not a bare /attest JSON envelope")?;
        ensure!(
            envelope.platform == PlatformType::Tdx,
            "enrolled evidence platform is {}, expected tdx",
            envelope.platform
        );
        let gpu = envelope
            .nvidia_gpu
            .context("enrolled evidence carries no nvidia_gpu bundle")?;
        ensure!(
            !gpu.devices.is_empty(),
            "enrolled evidence nvidia_gpu bundle lists no devices"
        );
        let tdx: TdxEvidence = serde_json::from_value(envelope.evidence)
            .context("enrolled evidence carries malformed TDX evidence")?;
        ensure!(
            tdx.quote.len() <= MAX_QUOTE_BASE64_BYTES,
            "enrolled TDX quote exceeds {MAX_QUOTE_BASE64_BYTES} bytes"
        );
        let quote_bytes = STANDARD
            .decode(&tdx.quote)
            .context("enrolled TDX quote is not valid standard base64")?;
        let quote = parse_tdx_quote(&quote_bytes).context("parsing enrolled TDX quote")?;
        let challenge = extract_challenge(&quote)?;
        ensure!(
            !quote.body.is_debug(),
            "enrolled TDX quote has debug enabled"
        );
        ensure!(
            !quote.body.is_migratable(),
            "enrolled TDX quote allows migration"
        );
        Ok(Self {
            raw,
            quote_bytes,
            quote,
            challenge,
            #[cfg(target_os = "linux")]
            gpu,
        })
    }

    /// Authenticate the TDX quote signature and PCK chain offline before
    /// sending anything derived from it to NVIDIA's SDK or services.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn verify_genuine_quote(&self, now: i64) -> anyhow::Result<()> {
        verify_quote_signature(&self.quote_bytes, &self.quote)
            .context("enrolled TDX quote signature failed")?;
        verify_dcap_chain(&self.quote_bytes, self.quote.quote_version, now)
            .context("enrolled TDX quote PCK chain failed")?;
        Ok(())
    }

    fn site_policies(&self) -> Policies {
        Policies {
            tdx: Some(TdxParams {
                report_data: Some(self.challenge.to_vec()),
                ..Default::default()
            }),
            gpu: Some(NvidiaGpuParams {
                required: true,
                user_nonce: Some(self.challenge.to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

/// First 32 bytes of `report_data`, requiring zero padding in the upper
/// 32 bytes and refusing an all-zero challenge.
fn extract_challenge(quote: &TdxQuote) -> anyhow::Result<[u8; 32]> {
    let (low, high) = quote.body.report_data.split_at(32);
    ensure!(
        high.iter().all(|&b| b == 0),
        "enrolled TDX quote report_data upper 32 bytes must be zero"
    );
    ensure!(
        low.iter().any(|&b| b != 0),
        "enrolled TDX quote challenge must not be all zeros"
    );
    let mut challenge = [0u8; 32];
    challenge.copy_from_slice(low);
    Ok(challenge)
}

fn read_regular_file(path: &Path, max_bytes: u64) -> anyhow::Result<Vec<u8>> {
    // Check metadata before open so a FIFO path cannot block.
    ensure!(std::fs::metadata(path)?.is_file(), "not a regular file");
    let file = File::open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "not a regular file");
    ensure!(meta.len() <= max_bytes, "over {max_bytes} bytes");
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len())?);
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= max_bytes, "over {max_bytes} bytes");
    Ok(bytes)
}

fn verified_ueids(gpu: &NvidiaGpuResult) -> anyhow::Result<Vec<String>> {
    ensure!(
        !gpu.claims.devices.is_empty(),
        "verified GPU claims list no devices"
    );
    let mut ueids: Vec<String> = gpu
        .claims
        .devices
        .iter()
        .map(|d| {
            let ueid = d
                .ueid
                .as_deref()
                .context("verified GPU claim is missing a UEID")?;
            ensure!(
                !ueid.is_empty() && ueid.bytes().all(|b| b.is_ascii_graphic()),
                "verified GPU claim has an invalid UEID"
            );
            Ok(ueid.to_string())
        })
        .collect::<anyhow::Result<_>>()?;
    ueids.sort();
    ueids.dedup();
    ensure!(
        ueids.len() == gpu.claims.devices.len(),
        "verified GPU claims do not have distinct UEIDs"
    );
    Ok(ueids)
}

#[cfg(target_os = "linux")]
async fn run_record(evidence_path: &Path) -> anyhow::Result<RecordOutput> {
    let enrolled = EnrolledEvidence::read(evidence_path)?;
    enrolled.verify_genuine_quote(chrono::Utc::now().timestamp())?;
    let recorded = attestation::platforms::nvidia_gpu::record_site_gpu_collateral(
        &enrolled.gpu,
        &enrolled.challenge,
    )
    .await
    .context("recording NVIDIA GPU collateral")?;
    Ok(RecordOutput {
        objects: recorded.objects,
        ueids: recorded.ueids,
    })
}

#[cfg(not(target_os = "linux"))]
async fn run_record(_evidence_path: &Path) -> anyhow::Result<RecordOutput> {
    bail!("recording NVIDIA GPU collateral requires Linux with NVIDIA's attestation SDK");
}

async fn run_check(generation: PathBuf, evidence_path: &Path) -> anyhow::Result<CheckOutput> {
    let enrolled = EnrolledEvidence::read(evidence_path)?;
    let site = Site::load(&SiteConfig {
        generation,
        local_gpu_verification: true,
    })
    .await?;
    let verified = site
        .evaluate_evidence(&enrolled.raw, &enrolled.site_policies())
        .await
        .context("verifying enrolled evidence against the generation")?;
    if !verified.passed() {
        let bad: Vec<_> = verified
            .collateral
            .iter()
            .filter(|c| !c.acceptable())
            .map(|c| &c.name)
            .collect();
        bail!(
            "enrolled evidence failed verification (platform={}, gpu={:?}, bad_collateral={bad:?})",
            verified.platform.passed(),
            verified.gpu.as_ref().map(|g| g.passed()),
        );
    }
    let gpu = verified
        .gpu
        .as_ref()
        .context("verification produced no GPU result")?;
    Ok(CheckOutput {
        ueids: verified_ueids(gpu)?,
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();
    let json = match Cli::parse().command {
        Command::Record { evidence } => serde_json::to_string(&run_record(&evidence).await?)?,
        Command::Check {
            generation,
            evidence,
        } => serde_json::to_string(&run_check(generation, &evidence).await?)?,
    };
    println!("{json}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use attestation::platforms::tdx::verify::QuoteVersion;
    use serde_json::{json, Value};

    use super::*;

    const B200_DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../attestation/test_data/nvidia_gpu/b200/"
    );
    const PREPARED_AT: &str = "2026-12-01T10:00:00Z";
    const VBIOS_SIGNER_STATUS: &str =
        "3982c62202e0f6e330f4429ab4359137b3f2c6af94ac1617029b74b8b8b305d4";

    /// Saved B200 status signers expire 2027-03-18T23:59:59Z; SDK checks system clock.
    #[cfg(target_os = "linux")]
    fn require_capture_clock() {
        let start = chrono::DateTime::parse_from_rfc3339("2026-12-01T04:18:25Z").unwrap();
        let expiry = chrono::DateTime::parse_from_rfc3339("2027-03-18T23:59:59Z").unwrap();
        let now = chrono::Utc::now();
        assert!(
            (start..=expiry).contains(&now),
            "run under FAKETIME='@2026-12-01 05:00:00' with FAKETIME_DONT_FAKE_MONOTONIC=1"
        );
    }

    fn read_b200(file: &str) -> Vec<u8> {
        std::fs::read(format!("{B200_DIR}{file}")).unwrap()
    }

    fn b200_evidence() -> Vec<u8> {
        let mut env: Value = serde_json::from_slice(&read_b200("tdx-evidence.json")).unwrap();
        env["nvidia_gpu"] = serde_json::from_slice(&read_b200("bundle.json")).unwrap();
        serde_json::to_vec(&env).unwrap()
    }

    #[cfg(target_os = "linux")]
    fn b200_generation(prepared_at: &str) -> Value {
        let mut objects: Vec<Value> =
            serde_json::from_slice(&read_b200("site-intel-collateral.json")).unwrap();
        // Fixture holds store URLs; generation files carry Intel's `&encoding=der`.
        for obj in &mut objects {
            if let Some(u) = obj["url"].as_str().filter(|u| u.contains("/pckcrl?")) {
                obj["url"] = json!(format!("{u}&encoding=der"));
            }
        }
        let rims = [
            "NV_GPU_CC_DRIVER_GB100_595.71.05",
            "NV_GPU_VBIOS_G525_0225_886_9700E40017",
        ];
        objects.extend(rims.into_iter().map(|rim| {
            json!({
                "url": format!("https://rim.attestation.nvidia.com/v1/rim/{rim}"),
                "body": STANDARD.encode(read_b200(&format!("rims/{rim}.json"))),
            })
        }));
        let mut ocsp: Vec<_> = std::fs::read_dir(format!("{B200_DIR}ocsp-responses"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        ocsp.sort();
        objects.extend(ocsp.into_iter().map(|p| {
            let id = p.file_stem().unwrap().to_str().unwrap();
            json!({
                "url": format!("https://ocsp.ndis.nvidia.com#cert-id={id}"),
                "body": STANDARD.encode(std::fs::read(&p).unwrap()),
            })
        }));
        json!({ "prepared_at": prepared_at, "objects": objects })
    }

    #[cfg(target_os = "linux")]
    fn write_case(dir: &Path, gen_val: &Value, evidence: &[u8]) -> (PathBuf, PathBuf) {
        let (gen_path, ev_path) = (dir.join("generation.json"), dir.join("evidence.json"));
        std::fs::write(&gen_path, gen_val.to_string()).unwrap();
        std::fs::write(&ev_path, evidence).unwrap();
        (gen_path, ev_path)
    }

    /// Mutate DER `thisUpdate` so ASN.1 status stays `Good` while its signature breaks.
    #[cfg(target_os = "linux")]
    fn tamper_ocsp_this_update(der: &mut [u8]) {
        const THIS_UPDATE: &[u8] = b"\x80\x00\x18\x0f20261201041825Z";
        let at = der
            .windows(THIS_UPDATE.len())
            .position(|w| w == THIS_UPDATE)
            .unwrap();
        der[at + THIS_UPDATE.len() - 2] = b'6';
    }

    #[test]
    fn enrolled_evidence_validates_envelope_quote_and_challenge() {
        let enrolled = EnrolledEvidence::parse(b200_evidence()).unwrap();
        assert_eq!(
            enrolled.challenge.as_slice(),
            STANDARD.decode(read_b200("user-nonce.b64")).unwrap()
        );
        assert_eq!(enrolled.quote.quote_version, QuoteVersion::V4);
        let at = chrono::DateTime::parse_from_rfc3339(PREPARED_AT)
            .unwrap()
            .timestamp();
        enrolled.verify_genuine_quote(at).unwrap();

        let base: Value = serde_json::from_slice(&b200_evidence()).unwrap();
        let bad_env = [
            |v: &mut Value| v["platform"] = json!("snp"),
            |v: &mut Value| v["collateral"] = json!([]),
            |v: &mut Value| v["extra"] = json!(true),
            |v: &mut Value| {
                v.as_object_mut().unwrap().remove("nvidia_gpu");
            },
            |v: &mut Value| v["nvidia_gpu"]["devices"] = json!([]),
        ];
        for f in bad_env {
            let mut v = base.clone();
            f(&mut v);
            assert!(EnrolledEvidence::parse(serde_json::to_vec(&v).unwrap()).is_err());
        }

        // V4 TD quote body starts at byte 48: td_attributes at +120, report_data at +520.
        let mutate_quote = |f: fn(&mut [u8])| {
            let mut q = enrolled.quote_bytes.clone();
            f(&mut q);
            let mut v = base.clone();
            v["evidence"]["quote"] = json!(STANDARD.encode(&q));
            serde_json::to_vec(&v).unwrap()
        };
        const V4_TD_ATTRIBUTES_OFFSET: usize = 48 + 120;
        const DEBUG_BIT_0: u64 = 1 << 0;
        const MIGRATABLE_BIT_29: u64 = 1 << 29;
        fn set_td_attr(q: &mut [u8], mask: u64) {
            let range = V4_TD_ATTRIBUTES_OFFSET..V4_TD_ATTRIBUTES_OFFSET + 8;
            let attrs = u64::from_le_bytes(q[range.clone()].try_into().unwrap()) | mask;
            q[range].copy_from_slice(&attrs.to_le_bytes());
        }
        for f in [
            (|q: &mut [u8]| q[48 + 520 + 63] = 1) as fn(&mut [u8]),
            |q| q[48 + 520..48 + 520 + 32].fill(0),
        ] {
            assert!(EnrolledEvidence::parse(mutate_quote(f)).is_err());
        }
        let debug_err = EnrolledEvidence::parse(mutate_quote(|q| set_td_attr(q, DEBUG_BIT_0)))
            .err()
            .unwrap()
            .to_string();
        assert!(debug_err.contains("debug"), "{debug_err}");
        let mig_err = EnrolledEvidence::parse(mutate_quote(|q| set_td_attr(q, MIGRATABLE_BIT_29)))
            .err()
            .unwrap()
            .to_string();
        assert!(mig_err.contains("migration"), "{mig_err}");
        let tampered = EnrolledEvidence::parse(mutate_quote(|q| q[48 + 520] ^= 0x01)).unwrap();
        assert!(tampered.verify_genuine_quote(at).is_err());
    }

    #[cfg(target_os = "linux")]
    async fn check_err(dir: &Path, gen_val: &Value, evidence: &[u8]) -> String {
        let (gen_path, ev_path) = write_case(dir, gen_val, evidence);
        run_check(gen_path, &ev_path).await.unwrap_err().to_string()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn check_verifies_b200_generation_offline_and_refuses_tampered_or_stale_ones() {
        require_capture_clock();
        let dir = tempfile::tempdir().unwrap();
        let ev = b200_evidence();

        let (gen_path, ev_path) = write_case(dir.path(), &b200_generation(PREPARED_AT), &ev);
        let ok = run_check(gen_path.clone(), &ev_path).await.unwrap();
        assert_eq!(
            ok.ueids,
            vec!["429642830443261298946467304028136857378647582545"]
        );

        let cpu_only = Site::load(&SiteConfig {
            generation: gen_path,
            local_gpu_verification: false,
        })
        .await
        .unwrap();
        let enrolled = EnrolledEvidence::parse(ev.clone()).unwrap();
        assert!(cpu_only
            .evaluate_evidence(&enrolled.raw, &enrolled.site_policies())
            .await
            .is_err());

        for (bad_time, stage) in [
            ("2026-12-01T04:18:23Z", "Intel objects"),
            ("2026-12-02T04:18:25Z", "NVIDIA objects"),
        ] {
            let err = check_err(dir.path(), &b200_generation(bad_time), &ev).await;
            assert!(err.contains(stage), "{bad_time}: {err}");
        }

        let mut missing = b200_generation(PREPARED_AT);
        missing["objects"]
            .as_array_mut()
            .unwrap()
            .retain(|o| !o["url"].as_str().unwrap().ends_with(VBIOS_SIGNER_STATUS));
        assert!(check_err(dir.path(), &missing, &ev)
            .await
            .contains("verifying enrolled evidence"));

        let mut extra_bad = b200_generation(PREPARED_AT);
        extra_bad["objects"].as_array_mut().unwrap().push(json!({
            "url": "https://rim.attestation.nvidia.com/v1/rim/EXTRA_INVALID",
            "body": STANDARD.encode(b"not a rim"),
        }));
        assert!(check_err(dir.path(), &extra_bad, &ev)
            .await
            .contains("NVIDIA objects"));

        let mut tampered = b200_generation(PREPARED_AT);
        for obj in tampered["objects"].as_array_mut().unwrap() {
            if obj["url"].as_str().unwrap().ends_with(VBIOS_SIGNER_STATUS) {
                let mut der = STANDARD.decode(obj["body"].as_str().unwrap()).unwrap();
                tamper_ocsp_this_update(&mut der);
                obj["body"] = json!(STANDARD.encode(der));
            }
        }
        assert!(check_err(dir.path(), &tampered, &ev)
            .await
            .contains("gpu=Some(false)"));
    }
}

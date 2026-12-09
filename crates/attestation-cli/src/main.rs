#[cfg(all(feature = "attest", target_os = "linux"))]
use std::io::Write;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process;
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};

use attestation::{PlatformType, Policies, SnpParams, TdxParams, TdxTcbStatus};

#[cfg(all(feature = "test-vendor", not(debug_assertions)))]
compile_error!("the test-vendor feature is for debug builds only");

const EXIT_CODES: &str = "\
Exit codes:
  0  passed: genuine, and every rule in the flags held
  1  did not pass, or the evidence is not genuine
  2  usage error or invalid params
  3  collateral unavailable (AMD KDS, Intel PCS, NRAS); retrying may help";

#[derive(Parser)]
#[command(
    name = "attestation-cli",
    about = "TEE attestation evidence generation and verification",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

// Parsed once at startup; boxing the larger variant would buy nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Commands {
    /// Generate attestation evidence from TEE hardware (Linux only).
    #[cfg(all(feature = "attest", target_os = "linux"))]
    Attest(AttestArgs),
    /// Verify attestation evidence.
    #[command(after_help = EXIT_CODES)]
    Verify(VerifyArgs),
    /// Detect the current TEE platform (Linux only).
    #[cfg(all(feature = "attest", target_os = "linux"))]
    Detect,
}

#[cfg(all(feature = "attest", target_os = "linux"))]
#[derive(clap::Args)]
#[group(multiple = false)]
struct ReportDataGroup {
    /// Custom report data as a UTF-8 string.
    #[arg(long)]
    report_data: Option<String>,

    /// Custom report data as hex-encoded bytes.
    #[arg(long)]
    report_data_hex: Option<String>,

    /// Read custom report data from a file.
    #[arg(long)]
    report_data_file: Option<PathBuf>,
}

#[cfg(all(feature = "attest", target_os = "linux"))]
#[derive(clap::Args)]
struct AttestArgs {
    /// Platform to attest with. Auto-detects if not specified.
    #[arg(short, long)]
    platform: Option<PlatformArg>,

    #[command(flatten)]
    data: ReportDataGroup,

    /// Also collect NVIDIA GPU attestation evidence (CC-mode Hopper/Blackwell).
    /// The report data is used as the GPU user nonce, so it must be non-empty.
    #[cfg(feature = "nvidia-gpu-attest")]
    #[arg(long)]
    nvidia_gpu: bool,

    /// Write evidence JSON to a file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(clap::Args)]
struct VerifyArgs {
    /// Path to evidence JSON file. Reads from stdin if not specified.
    #[arg(short, long)]
    evidence: Option<PathBuf>,

    /// Platform to accept; repeat to accept several. Without it, the
    /// platform-specific flags decide (--expected-mrtd/--expected-rtmrN and
    /// --rtmr3-anchor: the TDX platforms, --expected-launch-digest: the SNP
    /// platforms, --host-data-anchor: bare-metal and GCP SNP, --expected-mr:
    /// bare-metal SNP). Evidence
    /// for any other platform is refused.
    #[arg(short, long)]
    platform: Vec<PlatformArg>,

    /// Verify without network access, with the collateral saved by earlier
    /// runs. Collateral not saved yet exits 3.
    #[arg(long)]
    offline: bool,

    /// Evaluate at this time (Unix seconds) instead of now. For tests; not
    /// in release builds.
    #[cfg(debug_assertions)]
    #[arg(long, hide = true)]
    at: Option<i64>,

    /// Expected report data (hex-encoded) for nonce binding verification.
    /// With --expected-mr, the 64 bytes the requester gave the SNP kernel.
    #[arg(long)]
    expected_report_data: Option<String>,

    /// Expected init data hash (hex-encoded): TDX MRCONFIGID, SNP HOST_DATA,
    /// or the vTPM `PCR[8]` init-data hash on Azure.
    #[arg(long)]
    expected_init_data: Option<String>,

    /// Allowed MRTD (hex-encoded, 48 bytes). TDX-only. Repeatable: the MRTD
    /// must equal one of the given values.
    #[arg(long)]
    expected_mrtd: Vec<String>,

    /// Allowed `RTMR[0]` (hex-encoded, 48 bytes). TDX-only. Repeatable, as for
    /// --expected-mrtd.
    #[arg(long)]
    expected_rtmr0: Vec<String>,

    /// Allowed `RTMR[1]`, as for --expected-rtmr0.
    #[arg(long)]
    expected_rtmr1: Vec<String>,

    /// Allowed `RTMR[2]`, as for --expected-rtmr0.
    #[arg(long)]
    expected_rtmr2: Vec<String>,

    /// Allowed `RTMR[3]`, as for --expected-rtmr0.
    #[arg(long)]
    expected_rtmr3: Vec<String>,

    /// Also accept this TDX TCB status (UpToDate always is): SWHardeningNeeded,
    /// ConfigurationNeeded, ConfigurationAndSWHardeningNeeded, OutOfDate,
    /// OutOfDateConfigurationNeeded, Revoked or NoMatchingLevel. TDX-only.
    /// Repeatable.
    #[arg(long, value_name = "STATUS")]
    accept_tcb_status: Vec<String>,

    /// File holding the exact anchor bytes the TDX guest seeded RTMR[3] with.
    /// RTMR[3] must then equal that seed extended with every --rtmr3-extends,
    /// in order (attestation-go's runtimemeasure convention). TDX-only.
    #[arg(long, value_name = "FILE", conflicts_with = "rtmr3_anchor_digest")]
    rtmr3_anchor: Option<PathBuf>,

    /// The RTMR[3] anchor as its SHA-384 (hex-encoded, 48 bytes), instead of
    /// --rtmr3-anchor.
    #[arg(long, value_name = "HEX")]
    rtmr3_anchor_digest: Option<String>,

    /// Image digest measured into RTMR[3] after the anchor ("sha256:<hex>" or
    /// "name@sha256:<hex>"). Repeat in extend order. Needs an anchor.
    #[arg(long, value_name = "DIGEST")]
    rtmr3_extends: Vec<String>,

    /// File holding the exact anchor bytes whose SHA-256 the launcher
    /// committed as HOST_DATA. Bare-metal and GCP SNP.
    #[arg(long, value_name = "FILE", conflicts_with = "host_data_anchor_digest")]
    host_data_anchor: Option<PathBuf>,

    /// The HOST_DATA anchor as its SHA-256 (hex-encoded, 32 bytes), instead
    /// of --host-data-anchor.
    #[arg(long, value_name = "HEX")]
    host_data_anchor_digest: Option<String>,

    /// Allowed SNP launch digest (hex-encoded, 48 bytes). SNP-only.
    /// Repeatable, as for --expected-mrtd.
    #[arg(long)]
    expected_launch_digest: Vec<String>,

    /// Expected vTPM PCR as INDEX=HEX (SHA-256 bank, 32 bytes). Repeatable.
    /// Azure vTPM only (az-snp, az-tdx).
    #[arg(long, value_name = "INDEX=HEX")]
    expected_pcr: Vec<String>,

    /// Expected SNP kernel measurement register as INDEX=HEX (index 0-15,
    /// 48 bytes). Repeatable. Bare-metal SNP only. Any --expected-mr selects
    /// measurement-register mode: --expected-report-data (the requester's 64
    /// bytes) and --expected-launch-digest are required, and registers not
    /// given must be zero.
    #[arg(long, value_name = "INDEX=HEX")]
    expected_mr: Vec<String>,

    /// NVIDIA GPU user nonce (hex) that seeded the GPU SPDM nonce. Enables GPU
    /// bundle verification via NRAS. If --expected-report-data is not given, it
    /// is set to this value (the GPU binding requires them to be equal).
    #[cfg(feature = "nvidia-gpu")]
    #[arg(long)]
    nvidia_gpu_user_nonce: Option<String>,

    /// Fail verification if the evidence carries no NVIDIA GPU bundle.
    #[cfg(feature = "nvidia-gpu")]
    #[arg(long)]
    nvidia_gpu_required: bool,

    /// Comma-separated whitelist of acceptable GPU/switch archs
    /// (HOPPER,BLACKWELL,LS10). If omitted, all known archs are accepted.
    #[cfg(feature = "nvidia-gpu")]
    #[arg(long, value_delimiter = ',')]
    nvidia_gpu_expected_archs: Option<Vec<String>>,

    /// Comma-separated minimum NVIDIA GPU VBIOS version floors, one per VBIOS
    /// line (XX.XX.XX.XX.XX hex, e.g. 96.00.89.00.01,97.00.E4.00.17).
    #[cfg(feature = "nvidia-gpu")]
    #[arg(long, value_delimiter = ',')]
    nvidia_gpu_min_vbios_version: Option<Vec<String>>,

    /// Comma-separated minimum NVIDIA GPU driver version floors, one per major
    /// driver branch (e.g. 570.124.06,595.71.05).
    #[cfg(feature = "nvidia-gpu")]
    #[arg(long, value_delimiter = ',')]
    nvidia_gpu_min_driver_version: Option<Vec<String>>,
}

#[derive(Clone, Copy, ValueEnum)]
enum PlatformArg {
    Snp,
    Tdx,
    AzSnp,
    AzTdx,
    GcpSnp,
    GcpTdx,
}

impl PlatformArg {
    fn to_platform_type(self) -> attestation::PlatformType {
        match self {
            PlatformArg::Snp => attestation::PlatformType::Snp,
            PlatformArg::Tdx => attestation::PlatformType::Tdx,
            PlatformArg::AzSnp => attestation::PlatformType::AzSnp,
            PlatformArg::AzTdx => attestation::PlatformType::AzTdx,
            PlatformArg::GcpSnp => attestation::PlatformType::GcpSnp,
            PlatformArg::GcpTdx => attestation::PlatformType::GcpTdx,
        }
    }
}

#[cfg(all(feature = "attest", target_os = "linux"))]
fn resolve_report_data(group: &ReportDataGroup) -> Result<Vec<u8>, String> {
    if let Some(s) = &group.report_data {
        Ok(s.as_bytes().to_vec())
    } else if let Some(h) = &group.report_data_hex {
        hex::decode(h).map_err(|e| format!("invalid hex for --report-data-hex: {e}"))
    } else if let Some(path) = &group.report_data_file {
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
    } else {
        Ok(Vec::new())
    }
}

fn read_evidence(args: &VerifyArgs) -> Result<Vec<u8>, String> {
    let max_size = attestation::MAX_EVIDENCE_SIZE;

    if let Some(path) = &args.evidence {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.len() > max_size as u64 {
            return Err(format!(
                "evidence file too large: {} bytes (max {} bytes)",
                meta.len(),
                max_size
            ));
        }
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))
    } else {
        let mut buf = Vec::new();
        io::stdin()
            .take(max_size as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        if buf.len() > max_size {
            return Err(format!(
                "evidence from stdin too large: {} bytes (max {} bytes)",
                buf.len(),
                max_size
            ));
        }
        Ok(buf)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();

    match cli.command {
        #[cfg(all(feature = "attest", target_os = "linux"))]
        Commands::Detect => cmd_detect(),
        #[cfg(all(feature = "attest", target_os = "linux"))]
        Commands::Attest(args) => cmd_attest(args).await,
        Commands::Verify(args) => cmd_verify(args).await,
    }
}

#[cfg(all(feature = "attest", target_os = "linux"))]
fn cmd_detect() {
    match attestation::detect() {
        Ok(platform) => {
            println!("{}", platform);
        }
        Err(_) => {
            eprintln!("No TEE platform detected.");
            process::exit(1);
        }
    }
}

#[cfg(all(feature = "attest", target_os = "linux"))]
async fn cmd_attest(args: AttestArgs) {
    let report_data = match resolve_report_data(&args.data) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    };

    let platform = if let Some(p) = &args.platform {
        p.to_platform_type()
    } else {
        match attestation::detect() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        }
    };

    eprintln!("Platform: {}", platform);
    if report_data.is_empty() {
        eprintln!("Report data: (empty)");
    } else {
        eprintln!("Report data: {} bytes", report_data.len());
    }

    let t0 = Instant::now();
    let opts = attestation::AttestOptions::default();

    #[cfg(feature = "nvidia-gpu-attest")]
    let evidence_result = if args.nvidia_gpu {
        eprintln!("Collecting NVIDIA GPU evidence...");
        attestation::attest_with_nvidia_gpu(platform, &report_data, &opts).await
    } else {
        attestation::attest(platform, &report_data, &opts).await
    };
    #[cfg(not(feature = "nvidia-gpu-attest"))]
    let evidence_result = attestation::attest(platform, &report_data, &opts).await;

    let evidence_json = match evidence_result {
        Ok(json) => json,
        Err(e) => {
            eprintln!("Attestation failed: {e}");
            process::exit(1);
        }
    };
    // The verifier then needs nothing but its roots. Without collateral the
    // evidence still verifies where the verifier may fetch.
    let verifier = attestation::Verifier::new(context(attestation::Context::new()));
    let evidence_json = match verifier
        .attach_collateral(&evidence_json, &report_data)
        .await
    {
        Ok(json) => json,
        Err(e) => {
            eprintln!("Collateral not attached: {e}");
            evidence_json
        }
    };
    let elapsed = t0.elapsed();

    eprintln!(
        "Evidence generated in {:?} ({} bytes)",
        elapsed,
        evidence_json.len()
    );

    if let Some(path) = &args.output {
        if let Err(e) = std::fs::write(path, &evidence_json) {
            eprintln!("Failed to write {}: {e}", path.display());
            process::exit(1);
        }
        eprintln!("Written to {}", path.display());
    } else {
        if let Err(e) = io::stdout().write_all(&evidence_json) {
            eprintln!("Failed to write to stdout: {e}");
            process::exit(1);
        }
        // Ensure trailing newline for terminal readability
        if !evidence_json.ends_with(b"\n") {
            if let Err(e) = writeln!(io::stdout()) {
                eprintln!("Failed to write to stdout: {e}");
                process::exit(1);
            }
        }
    }
}

/// Print `msg` and exit 2, the exit code clap uses for usage errors.
fn usage_error(msg: &str) -> ! {
    eprintln!("Error: {msg}");
    process::exit(2);
}

fn parse_hex(hex_str: &str, flag: &str) -> Vec<u8> {
    hex::decode(hex_str).unwrap_or_else(|e| usage_error(&format!("invalid hex for --{flag}: {e}")))
}

fn parse_digest(hex_str: &str, flag: &str) -> [u8; 48] {
    let bytes = parse_hex(hex_str, flag);
    <[u8; 48]>::try_from(bytes.as_slice()).unwrap_or_else(|_| {
        usage_error(&format!(
            "--{flag} must be 48 bytes (96 hex chars), got {} bytes",
            bytes.len()
        ))
    })
}

const ALL_PLATFORMS: [PlatformType; 6] = [
    PlatformType::Tdx,
    PlatformType::AzTdx,
    PlatformType::GcpTdx,
    PlatformType::Snp,
    PlatformType::AzSnp,
    PlatformType::GcpSnp,
];
const TDX_PLATFORMS: [PlatformType; 3] =
    [PlatformType::Tdx, PlatformType::AzTdx, PlatformType::GcpTdx];
const SNP_PLATFORMS: [PlatformType; 3] =
    [PlatformType::Snp, PlatformType::AzSnp, PlatformType::GcpSnp];
const AZURE_PLATFORMS: [PlatformType; 2] = [PlatformType::AzTdx, PlatformType::AzSnp];

/// The platforms to accept: `--platform`, or else the platforms every
/// platform-specific pin applies to. Never the evidence's own tag, which is
/// an attester claim. A pin that does not apply to an accepted platform is a
/// usage error.
fn accepted_platforms(args: &VerifyArgs) -> Vec<PlatformType> {
    let mut pins: Vec<(&str, &[PlatformType])> = Vec::new();
    let rtmr_pinned = [
        &args.expected_rtmr0,
        &args.expected_rtmr1,
        &args.expected_rtmr2,
        &args.expected_rtmr3,
    ]
    .iter()
    .any(|r| !r.is_empty());
    if !args.expected_mrtd.is_empty() || rtmr_pinned {
        pins.push(("--expected-mrtd/--expected-rtmrN", &TDX_PLATFORMS));
    }
    // It relaxes a TDX default rather than pinning a value, so it only needs
    // one accepted TDX platform; without --platform it selects them.
    let accepts_tcb_status = !args.accept_tcb_status.is_empty();
    if accepts_tcb_status && args.platform.is_empty() {
        pins.push(("--accept-tcb-status", &TDX_PLATFORMS));
    }
    if !args.expected_launch_digest.is_empty() {
        pins.push(("--expected-launch-digest", &SNP_PLATFORMS));
    }
    if !args.expected_pcr.is_empty() {
        pins.push(("--expected-pcr", &AZURE_PLATFORMS));
    }
    if !args.expected_mr.is_empty() {
        pins.push(("--expected-mr", &[PlatformType::Snp]));
    }
    if args.rtmr3_anchor.is_some()
        || args.rtmr3_anchor_digest.is_some()
        || !args.rtmr3_extends.is_empty()
    {
        pins.push(("--rtmr3-anchor/--rtmr3-extends", &TDX_PLATFORMS));
    }
    if args.host_data_anchor.is_some() || args.host_data_anchor_digest.is_some() {
        pins.push((
            "--host-data-anchor",
            &[PlatformType::Snp, PlatformType::GcpSnp],
        ));
    }

    let platforms: Vec<PlatformType> = if args.platform.is_empty() {
        if pins.is_empty() {
            usage_error(
                "say which platform the evidence must come from with --platform \
                 (or pin a platform-specific value such as --expected-mrtd)",
            );
        }
        ALL_PLATFORMS
            .into_iter()
            .filter(|p| pins.iter().all(|(_, applies)| applies.contains(p)))
            .collect()
    } else {
        args.platform.iter().map(|p| p.to_platform_type()).collect()
    };
    if platforms.is_empty() {
        usage_error("the pins given do not all apply to any one platform");
    }
    if accepts_tcb_status && !platforms.iter().any(|p| TDX_PLATFORMS.contains(p)) {
        usage_error("--accept-tcb-status needs a TDX platform");
    }
    for platform in &platforms {
        for (flag, applies) in &pins {
            if !applies.contains(platform) {
                usage_error(&format!("{flag} does not apply to {platform} evidence"));
            }
        }
    }
    platforms
}

/// Build one policy per accepted platform from the flags. A pin an accepted
/// platform cannot answer (`--expected-mrtd` with `--platform snp`) is a usage
/// error.
fn build_policies(args: &VerifyArgs) -> Policies {
    let platforms = accepted_platforms(args);
    let report_data = args
        .expected_report_data
        .as_deref()
        .map(|h| parse_hex(h, "expected-report-data"));
    let init_data = args
        .expected_init_data
        .as_deref()
        .map(|h| parse_hex(h, "expected-init-data"));
    let digests = |values: &[String], flag: &str| -> Option<Vec<[u8; 48]>> {
        (!values.is_empty()).then(|| values.iter().map(|h| parse_digest(h, flag)).collect())
    };
    let mrtd = digests(&args.expected_mrtd, "expected-mrtd");
    let rtmr0 = digests(&args.expected_rtmr0, "expected-rtmr0");
    let rtmr1 = digests(&args.expected_rtmr1, "expected-rtmr1");
    let rtmr2 = digests(&args.expected_rtmr2, "expected-rtmr2");
    let rtmr3 = digests(&args.expected_rtmr3, "expected-rtmr3");
    let launch_digest = digests(&args.expected_launch_digest, "expected-launch-digest");
    let mut accepted_tcb_statuses = vec![TdxTcbStatus::UpToDate];
    for status in &args.accept_tcb_status {
        let status = serde_json::from_value(status.as_str().into()).unwrap_or_else(|_| {
            usage_error(&format!(
                "unknown TDX TCB status for --accept-tcb-status: {status} \
                 (see --help for the statuses)"
            ))
        });
        if !accepted_tcb_statuses.contains(&status) {
            accepted_tcb_statuses.push(status);
        }
    }
    let pcrs = parse_index_pins::<32>(&args.expected_pcr, "expected-pcr", 23);
    // Unlisted registers below the highest pinned one are zero; the library
    // requires every register past the list to be zero.
    let measurement_registers = (!args.expected_mr.is_empty()).then(|| {
        let pins = parse_index_pins::<48>(&args.expected_mr, "expected-mr", 15);
        let len = pins.keys().last().map_or(0, |i| *i as usize + 1);
        (0..len)
            .map(|i| pins.get(&(i as u8)).copied().unwrap_or([0; 48]))
            .collect()
    });

    let rtmr3_binding = binding_pin(
        args.rtmr3_anchor.as_deref(),
        args.rtmr3_anchor_digest.as_deref(),
        &args.rtmr3_extends,
        "rtmr3-anchor",
    );
    let host_data_binding = binding_pin(
        args.host_data_anchor.as_deref(),
        args.host_data_anchor_digest.as_deref(),
        &[],
        "host-data-anchor",
    );

    #[allow(unused_mut)]
    let mut policies = Policies::default();

    #[cfg(feature = "nvidia-gpu")]
    let report_data = {
        let mut report_data = report_data;
        let gpu_flags_given = args.nvidia_gpu_user_nonce.is_some()
            || args.nvidia_gpu_required
            || args.nvidia_gpu_expected_archs.is_some()
            || args.nvidia_gpu_min_vbios_version.is_some()
            || args.nvidia_gpu_min_driver_version.is_some();
        if gpu_flags_given {
            let user_nonce = args
                .nvidia_gpu_user_nonce
                .as_deref()
                .map(|h| parse_hex(h, "nvidia-gpu-user-nonce"));
            // The GPU nonce binding requires report_data == user_nonce;
            // default the former to the nonce when the caller did not pin it.
            if report_data.is_none() {
                report_data.clone_from(&user_nonce);
            }
            let expected_archs = args.nvidia_gpu_expected_archs.as_ref().map(|archs| {
                archs
                    .iter()
                    .map(|a| match a.to_ascii_uppercase().as_str() {
                        "HOPPER" => attestation::NvidiaGpuArch::Hopper,
                        "BLACKWELL" => attestation::NvidiaGpuArch::Blackwell,
                        "LS10" => attestation::NvidiaGpuArch::Ls10,
                        other => usage_error(&format!(
                            "unknown arch for --nvidia-gpu-expected-archs: {other} \
                             (want HOPPER, BLACKWELL, or LS10)"
                        )),
                    })
                    .collect()
            });
            let device_policy = attestation::NvidiaGpuDevicePolicy {
                min_vbios_versions: args.nvidia_gpu_min_vbios_version.clone(),
                min_driver_versions: args.nvidia_gpu_min_driver_version.clone(),
                ..Default::default()
            };
            if let Err(err) = device_policy.validate() {
                usage_error(&err.to_string());
            }
            policies.gpu = Some(attestation::NvidiaGpuParams {
                user_nonce,
                required: args.nvidia_gpu_required,
                expected_archs,
                device_policy,
                ..Default::default()
            });
        }
        report_data
    };

    let tdx = || TdxParams {
        report_data: report_data.clone(),
        init_data: init_data.clone(),
        mrtd: mrtd.clone(),
        rtmr0: rtmr0.clone(),
        rtmr1: rtmr1.clone(),
        rtmr2: rtmr2.clone(),
        rtmr3: rtmr3.clone(),
        accepted_tcb_statuses: accepted_tcb_statuses.clone(),
        rtmr3_binding: rtmr3_binding.clone(),
        ..Default::default()
    };
    let snp = || SnpParams {
        report_data: report_data.clone(),
        host_data: init_data.clone(),
        launch_digest: launch_digest.clone(),
        measurement_registers: measurement_registers.clone(),
        host_data_binding: host_data_binding.clone(),
        ..Default::default()
    };
    for platform in platforms {
        match platform {
            PlatformType::Tdx => policies.tdx = Some(tdx()),
            PlatformType::AzTdx => {
                policies.az_tdx = Some(attestation::AzTdxParams {
                    tdx: tdx(),
                    pcrs: pcrs.clone(),
                })
            }
            PlatformType::GcpTdx => {
                policies.gcp_tdx = Some(attestation::GcpTdxParams { tdx: tdx() })
            }
            PlatformType::Snp => policies.snp = Some(snp()),
            PlatformType::AzSnp => {
                policies.az_snp = Some(attestation::AzSnpParams {
                    snp: snp(),
                    pcrs: pcrs.clone(),
                })
            }
            PlatformType::GcpSnp => {
                policies.gcp_snp = Some(attestation::GcpSnpParams { snp: snp() })
            }
            // Not a --platform value.
            PlatformType::Dstack => {}
        }
    }
    policies
}

/// The binding pin `--{flag}` and its `-digest` form describe, `None` when
/// neither is given. Extends are canonicalized; the library refuses the rest.
fn binding_pin(
    anchor: Option<&std::path::Path>,
    digest: Option<&str>,
    extends: &[String],
    flag: &str,
) -> Option<attestation::runtime_measurement::BindingPin> {
    if anchor.is_none() && digest.is_none() {
        if !extends.is_empty() {
            usage_error(&format!(
                "--rtmr3-extends needs --{flag} or --{flag}-digest"
            ));
        }
        return None;
    }
    let anchor = anchor.map(|path| {
        std::fs::read(path)
            .unwrap_or_else(|e| usage_error(&format!("failed to read {}: {e}", path.display())))
    });
    let extends = extends
        .iter()
        .map(|d| {
            attestation::runtime_measurement::canonical_digest(d)
                .unwrap_or_else(|e| usage_error(&format!("invalid --rtmr3-extends: {e}")))
        })
        .collect();
    Some(attestation::runtime_measurement::BindingPin {
        anchor,
        anchor_digest: digest.map(|h| parse_hex(h, &format!("{flag}-digest"))),
        extends,
    })
}

/// Exit for a verification error: 2 for invalid params, 3 when retrying may
/// help, 1 otherwise.
fn exit_for_error(e: &attestation::AttestationError) -> ! {
    if e.is_invalid_params() {
        usage_error(&e.to_string());
    }
    if e.is_retryable() {
        eprintln!("Verification could not complete: {e}");
        process::exit(3);
    }
    eprintln!("Verification failed: {e}");
    process::exit(1);
}

async fn cmd_verify(args: VerifyArgs) {
    let evidence_json = read_evidence(&args).unwrap_or_else(|e| usage_error(&e));
    let policies = build_policies(&args);
    let ctx = if args.offline {
        attestation::Context::offline()
    } else {
        attestation::Context::new()
    };
    #[cfg(debug_assertions)]
    let ctx = match args.at {
        Some(t) => ctx.at(t).unwrap_or_else(|e| usage_error(&e.to_string())),
        None => ctx,
    };
    #[cfg(feature = "test-vendor")]
    let ctx = match std::env::var("ATTESTATION_TEST_VENDOR") {
        Ok(base) => ctx.with_test_vendor(&base),
        Err(_) => ctx,
    };
    let verifier = attestation::Verifier::new(context(ctx));

    eprintln!("Verifying evidence...");

    let t0 = Instant::now();
    // A rejected verdict is still printed in full before exiting 1.
    let verified = match verifier.verify(&evidence_json, &policies).await {
        Ok(verified) => verified,
        Err(attestation::AttestationError::PolicyRejected { verified, .. }) => *verified,
        Err(e) => exit_for_error(&e),
    };
    let elapsed = t0.elapsed();
    let passed = verified.passed();

    let mut json = serde_json::to_value(&verified).expect("failed to serialize result");
    json["passed"] = passed.into();

    // Human-readable summary to stderr
    eprintln!("Verified in {elapsed:?}");
    eprintln!("  Platform: {}", verified.platform.platform());
    eprintln!(
        "  Launch digest: {}",
        verified.platform.claims().launch_digest
    );
    if let Some(fields) = json.as_object() {
        for (name, value) in fields {
            let is_rule =
                name.ends_with("_match") || name.ends_with("_met") || name.ends_with("_accepted");
            if is_rule && !value.is_null() {
                eprintln!("  {name}: {value}");
            }
        }
    }
    #[cfg(feature = "nvidia-gpu")]
    if let Some(gpu) = &verified.gpu {
        eprintln!(
            "  NVIDIA GPU: overall_ok={} passed={} devices={}",
            gpu.claims.overall_ok,
            gpu.passed(),
            gpu.claims.devices.len()
        );
    }
    for c in &verified.collateral {
        let version = c.version.map(|v| format!(" v{v}")).unwrap_or_default();
        let current = if c.current { "current" } else { "not current" };
        eprintln!("  Collateral: {}{version}, {current} ({})", c.name, c.from);
    }
    eprintln!("  Passed: {passed}");

    // Structured JSON to stdout
    println!(
        "{}",
        serde_json::to_string_pretty(&json).expect("failed to serialize result")
    );

    // Exit non-zero when any rule failed, so CI/deploy gates fail closed when
    // a pinned reference drifts.
    if !passed {
        process::exit(1);
    }
}

/// `ctx` keeping collateral between runs in the user's cache directory.
fn context(ctx: attestation::Context) -> attestation::Context {
    match cache_dir() {
        Some(dir) => ctx.with_cache_dir(dir),
        None => ctx,
    }
}

/// Where verified collateral is kept between runs: the user's cache
/// directory.
fn cache_dir() -> Option<PathBuf> {
    use etcetera::BaseStrategy;
    let dir = etcetera::choose_base_strategy().ok()?.cache_dir();
    Some(dir.join("attestation"))
}

/// Parse `--{flag}` values of the form `INDEX=HEX` (index 0 to `max`, `N`
/// bytes), each index at most once; anything else is a usage error.
fn parse_index_pins<const N: usize>(
    pins: &[String],
    flag: &str,
    max: u8,
) -> std::collections::BTreeMap<u8, [u8; N]> {
    let mut values = std::collections::BTreeMap::new();
    for pin in pins {
        let (index, value) = parse_index_pin(pin, max)
            .unwrap_or_else(|e| usage_error(&format!("invalid --{flag} {pin:?}: {e}")));
        if values.insert(index, value).is_some() {
            usage_error(&format!("--{flag} pins index {index} more than once"));
        }
    }
    values
}

fn parse_index_pin<const N: usize>(pin: &str, max: u8) -> Result<(u8, [u8; N]), String> {
    let (index, value) = pin.split_once('=').ok_or("expected INDEX=HEX")?;
    let index: u8 = index
        .parse()
        .ok()
        .filter(|i| *i <= max)
        .ok_or_else(|| format!("index {index:?} is not 0-{max}"))?;
    let bytes = hex::decode(value).map_err(|e| format!("bad hex: {e}"))?;
    let value = <[u8; N]>::try_from(bytes.as_slice())
        .map_err(|_| format!("value must be {N} bytes, got {}", bytes.len()))?;
    Ok((index, value))
}

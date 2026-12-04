//! `attestation-cli verify` with runtime-measurement pins: the shared TDX
//! RTMR[3] hardware vector, run offline at its capture time with the
//! collateral recorded then.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const DIR: &str = "../attestation/test_data/tdx-rtmr3-hw";
/// 2026-12-04T09:15:19Z, the capture time.
const AT: &str = "1796375719";

fn read(file: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{file}")).unwrap()
}

fn lines(file: &str) -> Vec<String> {
    String::from_utf8(read(file))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn anchor() -> PathBuf {
    Path::new(DIR).join("anchor.pem")
}

/// Run `verify` on `evidence` with the vector's collateral as the cache.
fn run(evidence: &Path, args: &[&str]) -> Output {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cli-rtmr3-{}-{n}", std::process::id()));
    let cache = dir.join("attestation");
    std::fs::create_dir_all(&cache).unwrap();
    for entry in std::fs::read_dir(format!("{DIR}/collateral/rs-cache/attestation")).unwrap() {
        let path = entry.unwrap().path();
        std::fs::copy(&path, cache.join(path.file_name().unwrap())).unwrap();
    }
    let out = Command::new(env!("CARGO_BIN_EXE_attestation-cli"))
        .env("XDG_CACHE_HOME", &dir)
        .args(["verify", "--offline", "--at", AT, "--evidence"])
        .arg(evidence)
        .args(["--expected-report-data", &hex::encode(read("nonce.bin"))])
        .args(args)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    out
}

fn verify(args: &[&str]) -> Output {
    run(&Path::new(DIR).join("evidence.json"), args)
}

/// `--rtmr3-anchor` with every digest as `--rtmr3-extends`.
fn bound_to(anchor: &Path, digests: &[String]) -> Output {
    let mut args = vec!["--rtmr3-anchor", anchor.to_str().unwrap()];
    for d in digests {
        args.extend(["--rtmr3-extends", d]);
    }
    verify(&args)
}

fn stdout_json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).expect("result JSON on stdout")
}

#[test]
fn the_quoted_workloads_bind_and_exit_zero() {
    let out = bound_to(&anchor(), &lines("digests.txt"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = stdout_json(&out);
    assert_eq!(json["rtmr3_binding_match"], true);
    assert_eq!(json["passed"], true);

    // A digest-pinned reference names the same image.
    let refs: Vec<String> = lines("digests.txt")
        .iter()
        .map(|d| format!("ghcr.io/example/app@{d}"))
        .collect();
    assert_eq!(bound_to(&anchor(), &refs).status.code(), Some(0));

    let sha384 = {
        use sha2::{Digest, Sha384};
        hex::encode(Sha384::digest(read("anchor.pem")))
    };
    let mut args = vec!["--rtmr3-anchor-digest", &sha384];
    let digests = lines("digests.txt");
    for d in &digests {
        args.extend(["--rtmr3-extends", d]);
    }
    assert_eq!(verify(&args).status.code(), Some(0));
}

#[test]
fn a_binding_mismatch_prints_the_result_and_exits_one() {
    let dir = tempfile_dir("mismatch");
    let wrong = dir.join("wrong.pem");
    std::fs::write(&wrong, b"wrong anchor\n").unwrap();
    for (name, out) in [
        (
            "the journal, one ahead",
            bound_to(&anchor(), &lines("journal.txt")),
        ),
        ("no workloads", bound_to(&anchor(), &[])),
        ("wrong anchor", bound_to(&wrong, &lines("digests.txt"))),
    ] {
        assert_eq!(out.status.code(), Some(1), "{name}");
        let json = stdout_json(&out);
        assert_eq!(json["rtmr3_binding_match"], false, "{name}");
        assert_eq!(json["passed"], false, "{name}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

fn tempfile_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cli-rtmr3-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn unusable_binding_flags_exit_two() {
    let dir = tempfile_dir("usage");
    let empty = dir.join("empty");
    std::fs::write(&empty, b"").unwrap();
    let anchor = anchor();
    let anchor = anchor.to_str().unwrap();
    let digest = &lines("digests.txt")[0];
    let cases: [&[&str]; 8] = [
        &["--rtmr3-extends", digest],
        &["--rtmr3-anchor", anchor, "--rtmr3-extends", "nginx:latest"],
        &[
            "--rtmr3-anchor",
            anchor,
            "--rtmr3-anchor-digest",
            &"aa".repeat(48),
        ],
        &["--rtmr3-anchor-digest", &"00".repeat(48)],
        &["--rtmr3-anchor", empty.to_str().unwrap()],
        &["--rtmr3-anchor", "/nonexistent/anchor"],
        &["--platform", "snp", "--rtmr3-anchor", anchor],
        &["--platform", "az-snp", "--host-data-anchor", anchor],
    ];
    for args in cases {
        let out = verify(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "nothing was verified: {args:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// The HOSTDATA pin selects the SNP platforms, so TDX evidence is refused.
#[test]
fn a_host_data_anchor_accepts_only_snp() {
    let out = verify(&["--host-data-anchor", anchor().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

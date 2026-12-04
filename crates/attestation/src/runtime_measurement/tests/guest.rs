//! The in-guest register and journal, against a file standing in for the TSM
//! node (ported from attestation-go journal_test.go and register_test.go).

use std::cell::Cell;
use std::path::{Path, PathBuf};

use super::*;

/// Gives a temp-file register the kernel's fold: the node folds a write into
/// the current value, a plain file replaces it.
struct FoldingNode {
    file: Rtmr3Register,
    extends: Cell<usize>,
    fail: Cell<bool>,
}

impl FoldingNode {
    fn new(path: &Path, initial: [u8; SIZE]) -> Self {
        std::fs::write(path, initial).unwrap();
        Self {
            file: Rtmr3Register::new(path),
            extends: Cell::new(0),
            fail: Cell::new(false),
        }
    }

    fn value(&self) -> [u8; SIZE] {
        self.file.read().unwrap()
    }
}

impl Register for FoldingNode {
    fn extend(&self, event: &[u8; SIZE]) -> Result<()> {
        if self.fail.get() {
            return Err(Error::Io("sysfs write failed".into()));
        }
        self.file
            .extend(&super::extend(&self.file.read()?, event))?;
        self.extends.set(self.extends.get() + 1);
        Ok(())
    }

    fn read(&self) -> Result<[u8; SIZE]> {
        self.file.read()
    }
}

/// A register node and a journal path (in a directory not created yet)
/// under one temp dir, so a test can reopen the pair as a restart.
fn paths() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let node = dir.path().join("rtmr3:sha384");
    let journal = dir.path().join("state").join("measured");
    (dir, node, journal)
}

fn write_journal(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn open_clean<'a>(path: &Path, node: &'a FoldingNode) -> Journal<&'a FoldingNode> {
    let (journal, problems) = Journal::open(path, node).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    journal
}

#[test]
fn open_maps_platforms_like_go() {
    let cases = [
        (PlatformType::Tdx, "ok"),
        (PlatformType::AzTdx, "ok"),
        (PlatformType::GcpTdx, "ok"),
        (PlatformType::Snp, "no register"),
        (PlatformType::AzSnp, "no register"),
        (PlatformType::GcpSnp, "no register"),
        (PlatformType::Dstack, "unknown"),
    ];
    for (platform, want) in cases {
        let got = match open(platform) {
            Ok(_) => "ok",
            Err(Error::NoRegister(_)) => "no register",
            Err(Error::UnknownPlatform(_)) => "unknown",
            Err(e) => panic!("{platform}: {e}"),
        };
        assert_eq!(got, want, "{platform}");
    }
}

#[test]
fn the_register_writes_raw_events_and_checks_widths() {
    let (_dir, path, _) = paths();
    std::fs::write(&path, ZERO).unwrap();
    let reg = Rtmr3Register::new(&path);
    let event = super::event("x");
    reg.extend(&event).unwrap();
    assert_eq!(reg.read().unwrap(), event);
    assert_eq!(std::fs::read(&path).unwrap(), event);

    std::fs::write(&path, b"short").unwrap();
    assert!(matches!(reg.read(), Err(Error::Io(_))));

    // A missing node is never created: the write would measure nothing.
    let missing = Rtmr3Register::new(path.with_file_name("absent"));
    assert!(missing.read().is_err());
    assert!(missing.extend(&ZERO).is_err());
    assert!(!path.with_file_name("absent").exists());
}

#[test]
fn a_fresh_boot_creates_the_journal_and_measures() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    let mut journal = open_clean(&journal_path, &node);
    assert!(journal.digests().is_empty());
    assert_eq!(node.extends.get(), 0);

    assert!(journal.measure_once(DIGEST_A).unwrap());
    assert_eq!(node.value(), from_digests(&[DIGEST_A]));
    assert_eq!(journal.digests(), [DIGEST_A]);
    assert_eq!(
        std::fs::read_to_string(&journal_path).unwrap(),
        format!("{DIGEST_A}\n")
    );
}

#[test]
fn a_restart_dedups_every_spelling() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    let mut first = open_clean(&journal_path, &node);
    assert!(first.measure_once(DIGEST_A).unwrap());
    assert!(first.measure_once(DIGEST_B).unwrap());

    let mut second = open_clean(&journal_path, &node);
    assert_eq!(second.digests(), [DIGEST_A, DIGEST_B]);
    assert!(!second.measure_once(DIGEST_A).unwrap());
    assert!(!second
        .measure_once(&format!("ghcr.io/example/app@{DIGEST_B}"))
        .unwrap());
    assert_eq!(node.extends.get(), 2);
    assert_eq!(node.value(), from_digests(&[DIGEST_A, DIGEST_B]));
}

/// A crash after recording but before the extend: opening finishes it.
#[test]
fn an_interrupted_extend_is_finished_once() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    write_journal(&journal_path, &format!("{DIGEST_A}\n"));
    let mut journal = open_clean(&journal_path, &node);
    assert_eq!(node.extends.get(), 1);
    assert_eq!(node.value(), from_digests(&[DIGEST_A]));
    assert!(!journal.measure_once(DIGEST_A).unwrap());
    assert_eq!(node.extends.get(), 1);
}

/// Running on one extend behind the journal would measure every later
/// workload onto a value no verifier reproduces.
#[test]
fn a_failed_repair_is_fatal() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    node.fail.set(true);
    write_journal(&journal_path, &format!("{DIGEST_A}\n"));
    assert!(matches!(
        Journal::open(&journal_path, &node),
        Err(Error::Io(_))
    ));
}

#[test]
fn a_diverged_register_is_never_extended() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, from_digests(&[DIGEST_B]));
    write_journal(&journal_path, &format!("{DIGEST_A}\n"));
    let (mut journal, problems) = Journal::open(&journal_path, &node).unwrap();
    assert!(
        matches!(problems[..], [Error::RegisterDiverged(_)]),
        "{problems:?}"
    );
    for reference in [DIGEST_A, DIGEST_B] {
        assert!(matches!(
            journal.measure_once(reference),
            Err(Error::RegisterDiverged(_))
        ));
    }
    assert_eq!(node.extends.get(), 0);
}

#[test]
fn malformed_lines_are_skipped_and_reported() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, from_digests(&[DIGEST_A]));
    let upper_b = format!("sha256:{}", "B".repeat(64));
    let lines = [
        DIGEST_A,
        "not-a-digest",
        "sha256:tooshort",
        "",
        &upper_b,
        &format!("ghcr.io/example/app@{DIGEST_B}"),
        DIGEST_A,
    ];
    write_journal(&journal_path, &(lines.join("\n") + "\n"));
    let (journal, problems) = Journal::open(&journal_path, &node).unwrap();
    assert!(
        matches!(problems[..], [Error::MalformedEntry(_)]),
        "{problems:?}"
    );
    assert_eq!(journal.digests(), [DIGEST_A]);
    assert_eq!(node.extends.get(), 0);
}

/// A digest recorded after a partial last line gets its own line, so the
/// journal still explains the register on the next open.
#[test]
fn a_record_after_a_partial_line_survives_a_restart() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, from_digests(&[DIGEST_A]));
    write_journal(&journal_path, &format!("{DIGEST_A}\n{}", &DIGEST_B[..20]));
    let (mut journal, problems) = Journal::open(&journal_path, &node).unwrap();
    assert!(
        matches!(problems[..], [Error::MalformedEntry(_)]),
        "{problems:?}"
    );
    assert!(journal.measure_once(DIGEST_B).unwrap());

    let (journal, problems) = Journal::open(&journal_path, &node).unwrap();
    assert!(
        matches!(problems[..], [Error::MalformedEntry(_)]),
        "{problems:?}"
    );
    assert_eq!(journal.digests(), [DIGEST_A, DIGEST_B]);
    assert_eq!(node.value(), from_digests(&[DIGEST_A, DIGEST_B]));
}

#[test]
fn a_failed_extend_rolls_the_record_back() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    let mut journal = open_clean(&journal_path, &node);
    node.fail.set(true);
    assert!(matches!(journal.measure_once(DIGEST_A), Err(Error::Io(_))));
    assert!(journal.digests().is_empty());
    assert_eq!(std::fs::read(&journal_path).unwrap(), b"");

    node.fail.set(false);
    assert!(journal.measure_once(DIGEST_A).unwrap());
    assert_eq!(node.value(), from_digests(&[DIGEST_A]));
}

#[test]
fn an_unpinned_reference_writes_nothing() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    let mut journal = open_clean(&journal_path, &node);
    assert!(matches!(
        journal.measure_once("ghcr.io/example/app:latest"),
        Err(Error::Invalid(_))
    ));
    assert_eq!(node.extends.get(), 0);
    assert!(journal.digests().is_empty());
}

/// A seeded guest folds from its seed, or every restart reads as divergence.
#[test]
fn a_seeded_register_folds_from_its_seed() {
    let (_dir, node_path, journal_path) = paths();
    let s = seed(ANCHOR);
    let node = FoldingNode::new(&node_path, s);
    let (mut journal, problems) = Journal::open_seeded(&journal_path, &node, s).unwrap();
    assert!(problems.is_empty());
    assert!(journal.measure_once(DIGEST_A).unwrap());
    assert_eq!(node.value(), from_digests_seeded(&s, &[DIGEST_A]));

    let (_, problems) = Journal::open_seeded(&journal_path, &node, s).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    let (_, problems) = Journal::open(&journal_path, &node).unwrap();
    assert!(
        matches!(problems[..], [Error::RegisterDiverged(_)]),
        "{problems:?}"
    );
}

/// An unreadable register cannot arbitrate: the journal stays the truth.
#[test]
fn an_unreadable_register_is_reported_not_diverged() {
    let (dir, _, journal_path) = paths();
    write_journal(&journal_path, &format!("{DIGEST_A}\n"));
    let missing = Rtmr3Register::new(dir.path().join("absent"));
    let (journal, problems) = Journal::open(&journal_path, missing).unwrap();
    assert!(matches!(problems[..], [Error::Io(_)]), "{problems:?}");
    assert_eq!(journal.digests(), [DIGEST_A]);
}

#[test]
fn an_oversized_journal_is_refused() {
    let (_dir, node_path, journal_path) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    write_journal(&journal_path, &"\n".repeat(MAX_LOG_LEN + 1));
    assert!(matches!(
        Journal::open(&journal_path, &node),
        Err(Error::TooLarge { .. })
    ));
    assert!(matches!(
        read_journal(&journal_path),
        Err(Error::TooLarge { .. })
    ));
}

#[test]
fn read_journal_reads_without_creating() {
    let (dir, _, journal_path) = paths();
    assert!(read_journal(&journal_path).unwrap().is_empty());
    assert!(!journal_path.parent().unwrap().exists());
    write_journal(
        &journal_path,
        &format!("{DIGEST_B}\n{DIGEST_A}\n{DIGEST_B}\n"),
    );
    assert_eq!(read_journal(&journal_path).unwrap(), [DIGEST_B, DIGEST_A]);
    drop(dir);
}

/// Go's journal file is this journal's: a guest can switch libraries.
#[test]
fn the_hardware_journal_reopens_against_its_register() {
    let (_dir, node_path, journal_path) = paths();
    let hw = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/tdx-rtmr3-hw/");
    let anchor = std::fs::read(format!("{hw}anchor.pem")).unwrap();
    let file = std::fs::read_to_string(format!("{hw}journal.txt")).unwrap();
    let digests: Vec<&str> = file.lines().collect();
    let s = seed(&anchor);
    let node = FoldingNode::new(&node_path, from_digests_seeded(&s, &digests));
    write_journal(&journal_path, &file);
    let (mut journal, problems) = Journal::open_seeded(&journal_path, &node, s).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
    assert_eq!(journal.digests(), digests);
    assert!(!journal.measure_once(digests[4]).unwrap());
    assert_eq!(node.extends.get(), 0);
}

/// The writer refuses what its own reader would refuse on the next open.
#[test]
fn a_full_journal_refuses_a_new_digest_and_keeps_working() {
    let (_dir, node_path, journal_path) = paths();
    let digests: Vec<String> = (0..MAX_EXTENDS)
        .map(|i| format!("sha256:{i:064x}"))
        .collect();
    let node = FoldingNode::new(&node_path, from_digests(&digests));
    write_journal(&journal_path, &(digests.join("\n") + "\n"));
    let before = std::fs::read(&journal_path).unwrap();
    let mut journal = open_clean(&journal_path, &node);

    assert!(matches!(
        journal.measure_once(DIGEST_A),
        Err(Error::TooLarge { .. })
    ));
    assert!(!journal.measure_once(&digests[7]).unwrap());
    assert_eq!(std::fs::read(&journal_path).unwrap(), before);
    assert_eq!(node.extends.get(), 0);
    assert_eq!(
        open_clean(&journal_path, &node).digests().len(),
        MAX_EXTENDS
    );
}

#[test]
fn an_append_past_the_byte_cap_is_refused() {
    let line = DIGEST_A.len() + 1;
    for (name, junk, want_measured) in [
        ("lands on the cap", MAX_LOG_LEN - line, true),
        ("one byte past the cap", MAX_LOG_LEN - line + 1, false),
    ] {
        let (_dir, node_path, journal_path) = paths();
        let node = FoldingNode::new(&node_path, ZERO);
        // A long malformed line, newline-terminated, fills the file.
        write_journal(&journal_path, &format!("{}\n", "x".repeat(junk - 1)));
        let before = std::fs::read(&journal_path).unwrap();
        let (mut journal, _) = Journal::open(&journal_path, &node).unwrap();
        let got = journal.measure_once(DIGEST_A);
        if want_measured {
            assert!(got.unwrap(), "{name}");
            assert_eq!(
                std::fs::metadata(&journal_path).unwrap().len() as usize,
                MAX_LOG_LEN
            );
            let (reopened, _) = Journal::open(&journal_path, &node).unwrap();
            assert_eq!(reopened.digests(), [DIGEST_A], "{name}");
        } else {
            assert!(
                matches!(got, Err(Error::TooLarge { .. })),
                "{name}: {got:?}"
            );
            assert_eq!(std::fs::read(&journal_path).unwrap(), before, "{name}");
            assert_eq!(node.extends.get(), 0, "{name}");
        }
    }
}

#[test]
fn an_extend_is_one_whole_write() {
    /// Takes at most `accept` bytes per write, or fails.
    struct Node {
        accept: Option<usize>,
    }
    impl std::io::Write for Node {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.accept
                .map(|n| n.min(buf.len()))
                .ok_or_else(|| std::io::Error::other("EINVAL"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    use crate::runtime_measurement::guest::write_event;
    for (name, accept, ok) in [
        ("whole", Some(SIZE), true),
        ("short", Some(SIZE - 1), false),
        ("none", Some(0), false),
        ("error", None, false),
    ] {
        let got = write_event(&mut Node { accept }, &ZERO);
        assert_eq!(got.is_ok(), ok, "{name}: {got:?}");
    }
}

#[test]
fn an_unusable_journal_path_is_an_io_error() {
    let (dir, node_path, _) = paths();
    let node = FoldingNode::new(&node_path, ZERO);
    let under_a_file = node_path.join("measured");
    let a_directory = dir.path().to_path_buf();
    for (name, path) in [
        ("parent is a file", &under_a_file),
        ("a directory", &a_directory),
    ] {
        let got = Journal::open(path, &node).map(|_| ());
        assert!(matches!(got, Err(Error::Io(_))), "{name}: {got:?}");
    }
    assert!(matches!(read_journal(&a_directory), Err(Error::Io(_))));
}

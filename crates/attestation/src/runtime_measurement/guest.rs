//! The in-guest side: RTMR[3] over the kernel TSM node, and a journal that
//! makes its extends exactly-once across restarts. The journal file is
//! attestation-go's, so a guest may switch measurers between the libraries.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::{
    canonical_digest, event, from_digests_seeded, parse_journal, Error, Family, Result,
    MAX_EXTENDS, MAX_LOG_LEN, SIZE, ZERO,
};
use crate::types::PlatformType;

/// The kernel TSM node backing RTMR[3] (Linux 6.16 or later). Writing 48
/// bytes performs TDG.MR.RTMR.EXTEND; reading returns the register.
pub const RTMR3_PATH: &str = "/sys/devices/virtual/misc/tdx_guest/measurements/rtmr3:sha384";

/// A guest's own runtime measurement register. Extends are append-only in
/// hardware: extending an event twice yields a different register than once,
/// so deduplication is the caller's job ([`Journal`]).
pub trait Register {
    /// Fold one event into the register: `new = SHA384(reg || event)`.
    fn extend(&self, event: &[u8; SIZE]) -> Result<()>;
    /// The register's current value.
    fn read(&self) -> Result<[u8; SIZE]>;
}

impl<R: Register + ?Sized> Register for &R {
    fn extend(&self, event: &[u8; SIZE]) -> Result<()> {
        (**self).extend(event)
    }
    fn read(&self) -> Result<[u8; SIZE]> {
        (**self).read()
    }
}

/// The local register for `platform`: RTMR[3] on TDX, [`Error::NoRegister`]
/// on SNP (HOSTDATA is fixed at launch), [`Error::UnknownPlatform`] for a tag
/// with no rules, so skipping SNP never skips it.
pub fn open(platform: PlatformType) -> Result<Rtmr3Register> {
    match Family::of(platform)? {
        Family::Tdx => Ok(Rtmr3Register::new(RTMR3_PATH)),
        Family::Snp => Err(Error::NoRegister(platform.to_string())),
    }
}

/// RTMR[3] over a TSM sysfs node; [`RTMR3_PATH`] outside tests.
#[derive(Debug, Clone)]
pub struct Rtmr3Register {
    path: PathBuf,
}

impl Rtmr3Register {
    /// The register behind the node at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn io(&self, what: &str, e: impl std::fmt::Display) -> Error {
        Error::Io(format!(
            "{what} {}: {e} (is this a TDX guest with runtime measurement?)",
            self.path.display()
        ))
    }
}

impl Register for Rtmr3Register {
    fn extend(&self, event: &[u8; SIZE]) -> Result<()> {
        // Never create: a missing node would take the write and measure nothing.
        let mut node = fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| self.io("extend", e))?;
        write_event(&mut node, event).map_err(|e| self.io("extend", e))
    }

    fn read(&self) -> Result<[u8; SIZE]> {
        let bytes = fs::read(&self.path).map_err(|e| self.io("read", e))?;
        let len = bytes.len();
        bytes
            .try_into()
            .map_err(|_| self.io("read", format!("got {len} bytes, want {SIZE}")))
    }
}

/// One write of the whole event: sysfs runs the extend inside write(), so
/// its error comes back here, and a short write extended nothing whole.
pub(super) fn write_event(node: &mut impl Write, event: &[u8; SIZE]) -> std::io::Result<()> {
    match node.write(event)? {
        SIZE => Ok(()),
        n => Err(std::io::Error::other(format!("short write of {n} bytes"))),
    }
}

/// Makes register extends exactly-once across process restarts: the
/// measured set lives on disk, one canonical digest per line in extend order.
///
/// The order is record, then extend: a crash between them leaves the
/// register one extend behind, which [`Journal::open_seeded`] repairs. The
/// opposite order would leave an extend no record explains. Run one journal
/// per register.
#[derive(Debug)]
pub struct Journal<R: Register> {
    path: PathBuf,
    reg: R,
    seed: [u8; SIZE],
    measured: HashSet<String>,
    order: Vec<String>,
    diverged: bool,
}

impl<R: Register> Journal<R> {
    /// [`Journal::open_seeded`] for a register that starts at [`ZERO`].
    pub fn open(path: impl Into<PathBuf>, reg: R) -> Result<(Self, Vec<Error>)> {
        Self::open_seeded(path, reg, ZERO)
    }

    /// Load the journal at `path` and reconcile it with `reg`, which held
    /// `seed` before any journaled extend (`seed(anchor)` on a guest launched
    /// with an anchor). A missing file is a fresh boot.
    ///
    /// - The fold matches: a clean restart.
    /// - The fold without the last entry matches: a crash between record and
    ///   extend. The extend is finished here; failing that is `Err`.
    /// - Neither: the journal is diverged and [`Journal::measure_once`]
    ///   refuses to extend. [`Error::RegisterDiverged`] comes back in the
    ///   problems.
    ///
    /// Problems that leave the journal usable (skipped lines, an unreadable
    /// register, divergence) come back beside it. To fail closed, treat any
    /// problem as fatal.
    pub fn open_seeded(
        path: impl Into<PathBuf>,
        reg: R,
        seed: [u8; SIZE],
    ) -> Result<(Self, Vec<Error>)> {
        let path = path.into();
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| Error::Io(format!("create journal dir {}: {e}", dir.display())))?;
        }
        let parsed = parse_journal(&read_bounded(&path)?)?;
        let mut problems = Vec::new();
        if let Some(first) = parsed.skipped.first() {
            problems.push(Error::MalformedEntry(format!(
                "journal {}: skipped {} line(s), first {first:?}",
                path.display(),
                parsed.skipped.len()
            )));
        }
        let mut journal = Self {
            path,
            reg,
            seed,
            measured: parsed.digests.iter().cloned().collect(),
            order: parsed.digests,
            diverged: false,
        };
        journal.reconcile(&mut problems)?;
        Ok((journal, problems))
    }

    /// Repair the one recoverable difference between register and journal.
    fn reconcile(&mut self, problems: &mut Vec<Error>) -> Result<()> {
        let current = match self.reg.read() {
            Ok(v) => v,
            // The journal stays the record; re-extending because the register
            // is unreadable is the one mistake nothing can undo.
            Err(e) => {
                problems.push(Error::Io(format!(
                    "cannot read the register to cross-check the journal: {e}"
                )));
                return Ok(());
            }
        };
        if current == from_digests_seeded(&self.seed, &self.order) {
            return Ok(());
        }
        if let Some((last, done)) = self.order.split_last() {
            if current == from_digests_seeded(&self.seed, done) {
                return self.reg.extend(&event(last)).map_err(|e| {
                    Error::Io(format!("finish the interrupted extend of {last}: {e}"))
                });
            }
        }
        self.diverged = true;
        problems.push(Error::RegisterDiverged(format!(
            "{} journaled digest(s) do not fold to the register's current value {}",
            self.order.len(),
            hex::encode(current)
        )));
        Ok(())
    }

    /// Extend the register with `event(reference)` unless already journaled,
    /// and report whether it extended. `reference` is canonicalized first, so
    /// two spellings of one image measure once. A failed extend rolls the
    /// record back so a later call retries. Refuses with
    /// [`Error::RegisterDiverged`] once the register is known diverged, and
    /// with [`Error::TooLarge`] a digest past [`MAX_EXTENDS`] or
    /// [`MAX_LOG_LEN`], which [`parse_journal`] would refuse on the next open.
    pub fn measure_once(&mut self, reference: &str) -> Result<bool> {
        let digest = canonical_digest(reference)?;
        if self.diverged {
            return Err(Error::RegisterDiverged(format!(
                "refusing to extend {digest}"
            )));
        }
        if self.measured.contains(&digest) {
            return Ok(false);
        }
        if self.order.len() >= MAX_EXTENDS {
            return Err(Error::TooLarge {
                what: "journal digest count",
                len: self.order.len() + 1,
                max: MAX_EXTENDS,
            });
        }
        self.record(&digest)?;
        if let Err(e) = self.reg.extend(&event(&digest)) {
            let rollback = self
                .unrecord_last(&digest)
                .err()
                .map(|r| format!("; {r}"))
                .unwrap_or_default();
            return Err(Error::Io(format!("extend {digest}: {e}{rollback}")));
        }
        self.measured.insert(digest);
        Ok(true)
    }

    /// The journaled digests in extend order.
    pub fn digests(&self) -> &[String] {
        &self.order
    }

    /// Append and sync one digest before its extend: a record only in the
    /// page cache could vanish after the extend landed, which nothing repairs.
    fn record(&mut self, digest: &str) -> Result<()> {
        let io = |e: std::io::Error| Error::Io(format!("record {digest} before extending: {e}"));
        let mut file = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(io)?;
        // A partial last line from an interrupted append would swallow this
        // digest, and the next open could no longer explain the register.
        let len = file.metadata().map_err(io)?.len();
        let mut last = *b"\n";
        if len > 0 {
            file.read_exact_at(&mut last, len - 1).map_err(io)?;
        }
        let separator = if last[0] == b'\n' { "" } else { "\n" };
        let line = format!("{separator}{digest}\n");
        let new_len = len.saturating_add(line.len() as u64);
        if new_len > MAX_LOG_LEN as u64 {
            return Err(Error::TooLarge {
                what: "journal length",
                len: usize::try_from(new_len).unwrap_or(usize::MAX),
                max: MAX_LOG_LEN,
            });
        }
        file.write_all(line.as_bytes()).map_err(io)?;
        file.sync_all().map_err(io)?;
        self.order.push(digest.to_owned());
        Ok(())
    }

    /// Rewrite the journal without the digest whose extend failed. Atomic, so
    /// a crash mid-rollback leaves the shape [`Journal::open_seeded`] repairs.
    fn unrecord_last(&mut self, digest: &str) -> Result<()> {
        if self.order.last().is_some_and(|d| d == digest) {
            self.order.pop();
        }
        let content: String = self.order.iter().map(|d| format!("{d}\n")).collect();
        write_atomic(&self.path, content.as_bytes())
            .map_err(|e| Error::Io(format!("roll back journal {}: {e}", self.path.display())))
    }
}

/// The digests the journal at `path` records, in extend order, without a
/// register or any repair: for a reader beside the measurer. A missing file
/// is empty; malformed lines are skipped.
pub fn read_journal(path: impl AsRef<Path>) -> Result<Vec<String>> {
    Ok(parse_journal(&read_bounded(path.as_ref())?)?.digests)
}

/// The file's bytes, empty when missing, at most one past [`MAX_LOG_LEN`] so
/// the parser refuses an oversized file without reading it whole.
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(Error::Io(format!("read journal {}: {e}", path.display()))),
    };
    let mut bytes = Vec::new();
    file.take(MAX_LOG_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::Io(format!("read journal {}: {e}", path.display())))?;
    Ok(bytes)
}

/// Replace `path` through a synced temp file in its directory and a rename,
/// then sync the directory, so a reader sees the old file or the new one and
/// the replacement survives power loss.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    fs::File::open(dir)?.sync_all()
}

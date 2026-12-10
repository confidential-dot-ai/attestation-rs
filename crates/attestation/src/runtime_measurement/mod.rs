//! Runtime measurement: what a confidential guest commits after launch, and
//! in what order. The conventions are attestation-go's `runtimemeasure`,
//! byte for byte, so either library verifies what the other's guests measure,
//! with one open difference: for KMR this library refuses an anchor
//! ([`SeedKind::None`]), while attestation-go seeds `SHA384(anchor)` into a
//! register.
//!
//! An anchor is whatever bytes distinguish one launch from another (a public
//! key, a policy document, a configuration digest). It is hashed, never
//! interpreted, and must be passed as the exact bytes the guest committed.
//!
//! - Intel TDX has RTMR[3]. The measured initrd seeds it with the anchor
//!   digest ([`seed`]), then a measurer chains one extend per workload image
//!   ([`event`], [`extend`]), recorded in a journal ([`parse_journal`]).
//! - AMD SEV-SNP commits the anchor digest in HOSTDATA at launch
//!   ([`host_data`]) and has no runtime extends.
//! - A bare-metal SEV-SNP guest kernel with measurement registers (KMR)
//!   commits 16 registers and its event log in `REPORT_DATA`. The kernel
//!   holds them, so unlike `RTMR[3]` their history holds only while that
//!   kernel is uncompromised ([`Holder`]).
//!
//! [`verify_binding`] and [`match_binding_prefix`] check a verified result
//! against an anchor without the caller branching on platform; [`Backend`]
//! describes each mechanism. Policies pin the same check with
//! [`BindingPin`] (`TdxParams::rtmr3_binding`, `SnpParams::host_data_binding`).

mod backend;
mod binding;
#[cfg(all(feature = "attest", target_os = "linux"))]
mod guest;
mod journal;

#[cfg(feature = "snp")]
pub use backend::SnpKmr;
pub use backend::{
    for_platform, Backend, Binding, Capability, Extension, Holder, SeedKind, SnpHostData, TdxRtmr3,
};
pub use binding::{
    binding, match_binding_prefix, match_launch_file_digest_prefix, verify_binding, BindingPin,
};
#[cfg(all(feature = "attest", target_os = "linux"))]
pub use guest::{open, read_journal, Journal, Register, Rtmr3Register, RTMR3_PATH};
pub use journal::{parse_journal, ParsedJournal};

use sha2::{Digest, Sha256, Sha384};

use crate::types::PlatformType;

/// Byte length of RTMR[3] and of every event (SHA-384).
pub const SIZE: usize = 48;

/// Byte length of SEV-SNP HOSTDATA, the SNP binding (SHA-256).
pub const HOST_DATA_SIZE: usize = 32;

/// The register's value at guest boot.
pub const ZERO: [u8; SIZE] = [0; SIZE];

/// Most digests a journal, a claimed list or a pin may hold. Each costs a
/// SHA-384 and usually comes from the peer.
pub const MAX_EXTENDS: usize = 4096;

/// Largest journal file or event log read, in bytes; the evidence field cap.
pub const MAX_LOG_LEN: usize = 1 << 20;

/// Why a runtime-measurement check failed. Callers match on the variant the
/// way attestation-go callers use `errors.Is`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The platform has no runtime measurement register, or its binding
    /// carries no anchor (az-snp). A caller gating an extend on this must
    /// treat it as a hard stop, not a skip.
    #[error("{0}: platform has no runtime measurement register")]
    NoRegister(String),
    /// A platform this module has no rules for. Distinct from `NoRegister`,
    /// so skipping SNP never skips an unmapped TDX flavour.
    #[error("unknown platform {0}")]
    UnknownPlatform(String),
    /// The verified binding is not the expected one. Both values are digests,
    /// so the message may be logged.
    #[error("guest is not bound to the expected launch binding: {0}")]
    Mismatch(String),
    /// The result did not pass (wrong nonce, debug guest, TCB not accepted,
    /// stale collateral, ...), so the binding it carries proves nothing.
    #[error("the result did not pass, so its binding proves nothing")]
    NotPassed,
    /// Caller input that cannot be checked: an empty anchor, a digest of the
    /// wrong width, all zero or of the empty file, a non-canonical digest.
    #[error("{0}")]
    Invalid(String),
    /// A list or file over its cap.
    #[error("{what} is {len}, over the limit of {max}")]
    TooLarge {
        what: &'static str,
        len: usize,
        max: usize,
    },
    /// The register folds to neither the journal nor the journal without its
    /// last entry: something outside the journal extended it.
    #[error("runtime measurement register does not match the journal: {0}")]
    RegisterDiverged(String),
    /// A journal line that is not a canonical digest was skipped.
    #[error("journal line is not a canonical digest: {0}")]
    MalformedEntry(String),
    /// The local register or journal could not be read or written.
    #[error("{0}")]
    Io(String),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, Error>;

/// The processor family a binding belongs to; it picks the field and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Intel TDX: RTMR[3], SHA-384.
    Tdx,
    /// AMD SEV-SNP: HOSTDATA, SHA-256.
    Snp,
}

impl Family {
    /// The family of `platform`. dstack is not mapped: its RTMR[3] holds
    /// dstack's own event chain, not this convention.
    pub fn of(platform: PlatformType) -> Result<Self> {
        match platform {
            PlatformType::Tdx | PlatformType::AzTdx | PlatformType::GcpTdx => Ok(Self::Tdx),
            PlatformType::Snp | PlatformType::AzSnp | PlatformType::GcpSnp => Ok(Self::Snp),
            PlatformType::Dstack => Err(Error::UnknownPlatform(platform.to_string())),
        }
    }

    /// Width of the family's launch-file digest.
    pub fn digest_size(self) -> usize {
        match self {
            Self::Tdx => SIZE,
            Self::Snp => HOST_DATA_SIZE,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Tdx => Sha384::digest(data).to_vec(),
            Self::Snp => Sha256::digest(data).to_vec(),
        }
    }
}

impl std::fmt::Display for Family {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tdx => "tdx",
            Self::Snp => "snp",
        })
    }
}

/// The measurement event for one workload image: SHA-384 of its canonical
/// digest string `"sha256:<64-hex>"` (see [`canonical_digest`]).
pub fn event(canonical_digest: &str) -> [u8; SIZE] {
    Sha384::digest(canonical_digest.as_bytes()).into()
}

/// Fold one event into a register value, as TDG.MR.RTMR.EXTEND does:
/// `new = SHA384(reg || event)`.
pub fn extend(reg: &[u8; SIZE], event: &[u8; SIZE]) -> [u8; SIZE] {
    Sha384::new()
        .chain_update(reg)
        .chain_update(event)
        .finalize()
        .into()
}

/// The register after measuring `canonical_digests` in order from [`ZERO`].
/// A guest launched with an anchor needs [`from_digests_seeded`].
pub fn from_digests<S: AsRef<str>>(canonical_digests: &[S]) -> [u8; SIZE] {
    from_digests_seeded(&ZERO, canonical_digests)
}

/// The register after measuring `canonical_digests` in order from `seed`,
/// usually `seed(anchor)`.
pub fn from_digests_seeded<S: AsRef<str>>(
    seed: &[u8; SIZE],
    canonical_digests: &[S],
) -> [u8; SIZE] {
    canonical_digests
        .iter()
        .fold(*seed, |reg, d| extend(&reg, &event(d.as_ref())))
}

/// RTMR[3] on a TDX guest launched with `anchor` and nothing measured yet:
/// `SHA384(0x00*48 || SHA384(anchor))`. A re-encoded anchor or a stripped
/// trailing newline is a different anchor.
pub fn seed(anchor: &[u8]) -> [u8; SIZE] {
    extend(&ZERO, &Sha384::digest(anchor).into())
}

/// The SEV-SNP HOSTDATA a launcher commits for `anchor`: `SHA256(anchor)`.
///
/// It proves which anchor the launcher committed, not that the guest honours
/// it: the verifier must also pin a launch digest of an image that reads
/// HOSTDATA and refuses any other anchor.
pub fn host_data(anchor: &[u8]) -> [u8; HOST_DATA_SIZE] {
    Sha256::digest(anchor).into()
}

/// Canonicalize an image reference to the `"sha256:<64-lowercase-hex>"` form
/// [`event`] hashes. Accepts a bare canonical digest or `name@sha256:<hex>`;
/// refuses tags, uppercase hex, wrong lengths and other algorithms, since any
/// laxness lets two verifiers disagree about one image.
pub fn canonical_digest(reference: &str) -> Result<String> {
    let digest = match reference.rfind('@') {
        Some(0) => {
            return Err(Error::Invalid(format!(
                "image ref {reference:?} has an empty name before \"@\""
            )))
        }
        Some(i) => &reference[i + 1..],
        None => reference,
    };
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        Error::Invalid(format!(
            "{reference:?} is not digest-pinned: want \"sha256:<64-hex>\" or \
             \"name@sha256:<64-hex>\" (tags and non-sha256 algorithms are rejected)"
        ))
    })?;
    if hex.len() != 64 {
        return Err(Error::Invalid(format!(
            "{reference:?}: digest is {} hex chars, want 64",
            hex.len()
        )));
    }
    if !hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error::Invalid(format!(
            "{reference:?}: digest is not 64 lowercase hex chars"
        )));
    }
    Ok(format!("sha256:{hex}"))
}

/// True when `digest` is already canonical: what a guest extends and a
/// journal holds.
fn is_canonical(digest: &str) -> bool {
    canonical_digest(digest).is_ok_and(|c| c == digest)
}

/// The digest `family`'s binding commits for a launch file (the anchor):
/// SHA-384 on TDX, SHA-256 (HOSTDATA) on SNP. An empty file is refused: its
/// digest is a public constant.
pub fn launch_file_digest(family: Family, file: &[u8]) -> Result<Vec<u8>> {
    if file.is_empty() {
        return Err(Error::Invalid(
            "launch file is empty; a binding to no file proves nothing".into(),
        ));
    }
    Ok(family.hash(file))
}

/// Refuse a launch-file digest not of `family`'s width, all zero (a launch
/// with no init data), or of the empty file.
pub fn check_launch_file_digest(family: Family, digest: &[u8]) -> Result<()> {
    let width = family.digest_size();
    if digest.len() != width {
        return Err(Error::Invalid(format!(
            "launch file digest is {} bytes, want {width} on {family}",
            digest.len()
        )));
    }
    if digest.iter().all(|b| *b == 0) {
        return Err(Error::Invalid(
            "launch file digest is all zero, which equals a launch with no init data".into(),
        ));
    }
    if digest == family.hash(&[]) {
        return Err(Error::Invalid(
            "launch file digest is the digest of the empty file, which binds nothing".into(),
        ));
    }
    Ok(())
}

/// Decode a lowercase-hex [`launch_file_digest`] for `family`, refusing what
/// [`check_launch_file_digest`] refuses.
pub fn parse_launch_file_digest(family: Family, hex_digest: &str) -> Result<Vec<u8>> {
    let lowercase = hex_digest
        .bytes()
        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    let digest = lowercase
        .then(|| hex::decode(hex_digest).ok())
        .flatten()
        .ok_or_else(|| {
            Error::Invalid(format!(
                "launch file digest {hex_digest:?} is not lowercase hex"
            ))
        })?;
    check_launch_file_digest(family, &digest)?;
    Ok(digest)
}

#[cfg(test)]
mod tests;

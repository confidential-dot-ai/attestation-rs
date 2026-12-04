//! Checking a verified result's post-launch binding against an anchor.

use serde::{Deserialize, Serialize};

use super::{
    check_launch_file_digest, extend, from_digests_seeded, is_canonical, launch_file_digest, Error,
    Family, Result, HOST_DATA_SIZE, MAX_EXTENDS, SIZE, ZERO,
};
use crate::platform::Verified;
use crate::types::{Claims, PlatformType};
use crate::utils::b64;

/// The post-launch binding `result` carries: RTMR[3] on TDX ([`SIZE`] bytes),
/// HOSTDATA on SNP ([`HOST_DATA_SIZE`] bytes). The widths are never
/// interchangeable, so compare with [`verify_binding`], not by hand.
///
/// `result` must come from a verifier and have passed
/// ([`Error::NotPassed`] otherwise): a result with a wrong nonce, a debug
/// guest, an unaccepted TCB or stale collateral proves nothing about its
/// registers. az-snp is
/// refused ([`Error::NoRegister`]): the Azure paravisor owns its HOSTDATA.
pub fn binding(result: &Verified) -> Result<Vec<u8>> {
    check_passed(result)?;
    binding_of(result.platform.platform(), result.platform.claims())
}

pub(super) fn check_passed(result: &Verified) -> Result<()> {
    if !result.passed() {
        return Err(Error::NotPassed);
    }
    Ok(())
}

pub(super) fn binding_of(platform: PlatformType, claims: &Claims) -> Result<Vec<u8>> {
    match check_binding_platform(platform)? {
        Family::Tdx => {
            let rtmr3 = claims
                .platform_data
                .get("rtmr_3")
                .and_then(|v| v.as_str())
                .ok_or_else(|| Error::Invalid("claims carry no rtmr_3".into()))?;
            let bytes = hex::decode(rtmr3)
                .ok()
                .filter(|b| b.len() == SIZE && !rtmr3.bytes().any(|c| c.is_ascii_uppercase()))
                .ok_or_else(|| {
                    Error::Invalid(format!("rtmr_3 claim is not {SIZE} lowercase hex bytes"))
                })?;
            Ok(bytes)
        }
        // On TDX the same claim is the 48-byte MRCONFIGID, hence the gate.
        Family::Snp if claims.init_data.len() != HOST_DATA_SIZE => Err(Error::Invalid(format!(
            "HOSTDATA claim is {} bytes, want {HOST_DATA_SIZE}",
            claims.init_data.len()
        ))),
        Family::Snp => Ok(claims.init_data.clone()),
    }
}

/// Refuse platforms whose evidence carries no launcher-chosen binding.
fn check_binding_platform(platform: PlatformType) -> Result<Family> {
    let family = Family::of(platform)?;
    if platform == PlatformType::AzSnp {
        return Err(Error::NoRegister(format!(
            "platform {platform}: HOSTDATA is set by the Azure paravisor, not the launcher, \
             so it carries no anchor binding"
        )));
    }
    Ok(family)
}

/// The value [`binding`] must equal for a guest launched with `anchor` that
/// measured `workload_digests`. An empty anchor is refused: its digest is a
/// public constant.
pub(super) fn expected_binding<S: AsRef<str>>(
    platform: PlatformType,
    anchor: &[u8],
    workload_digests: &[S],
) -> Result<Vec<u8>> {
    if anchor.is_empty() {
        return Err(Error::Invalid(
            "anchor is empty; a binding to no anchor proves nothing".into(),
        ));
    }
    let digest = launch_file_digest(Family::of(platform)?, anchor)?;
    binding_from_digest(platform, &digest, workload_digests)
}

/// The value [`binding`] must equal for a guest launched with a file of this
/// [`launch_file_digest`]: on TDX, RTMR[3] seeded with the digest then
/// extended with each workload; on SNP, the digest itself, and a workload is
/// [`Error::NoRegister`].
pub(super) fn binding_from_digest<S: AsRef<str>>(
    platform: PlatformType,
    digest: &[u8],
    workload_digests: &[S],
) -> Result<Vec<u8>> {
    let family = check_binding_platform(platform)?;
    check_launch_file_digest(family, digest)?;
    match family {
        Family::Tdx => {
            let digest: [u8; SIZE] = digest.try_into().expect("checked width");
            Ok(from_digests_seeded(&extend(&ZERO, &digest), workload_digests).to_vec())
        }
        Family::Snp if !workload_digests.is_empty() => Err(Error::NoRegister(format!(
            "platform {platform} has no runtime extends, so {} workload digest(s) cannot be \
             measured into its binding",
            workload_digests.len()
        ))),
        Family::Snp => Ok(digest.to_vec()),
    }
}

/// Check that the guest behind `result` was launched with `anchor` and then
/// measured exactly `workload_digests` (canonical, deduplicated, in extend
/// order; empty for a guest running no measurer). Resolves the TDX/SNP
/// difference, so callers never branch on platform.
///
/// A mismatch is [`Error::Mismatch`] naming both values. A result that did
/// not pass is [`Error::NotPassed`].
pub fn verify_binding<S: AsRef<str>>(
    result: &Verified,
    anchor: &[u8],
    workload_digests: &[S],
) -> Result<()> {
    check_passed(result)?;
    verify_binding_of(
        result.platform.platform(),
        result.platform.claims(),
        anchor,
        workload_digests,
    )
}

pub(super) fn verify_binding_of<S: AsRef<str>>(
    platform: PlatformType,
    claims: &Claims,
    anchor: &[u8],
    workload_digests: &[S],
) -> Result<()> {
    check_count(workload_digests.len())?;
    check_canonical(workload_digests)?;
    let got = binding_of(platform, claims)?;
    let want = expected_binding(platform, anchor, workload_digests)?;
    if got != want {
        return Err(mismatch(platform, &got, &want));
    }
    Ok(())
}

fn check_canonical<S: AsRef<str>>(digests: &[S]) -> Result<()> {
    match digests
        .iter()
        .enumerate()
        .find(|(_, d)| !is_canonical(d.as_ref()))
    {
        Some((i, d)) => Err(Error::Invalid(format!(
            "claimed extension {i} ({:?}) is not a canonical sha256 digest",
            d.as_ref()
        ))),
        None => Ok(()),
    }
}

fn check_count(len: usize) -> Result<()> {
    if len > MAX_EXTENDS {
        return Err(Error::TooLarge {
            what: "digest list length",
            len,
            max: MAX_EXTENDS,
        });
    }
    Ok(())
}

fn mismatch(platform: PlatformType, got: &[u8], want: &[u8]) -> Error {
    Error::Mismatch(format!(
        "{} carries {}, expected {}",
        field_name(platform),
        hex::encode(got),
        hex::encode(want)
    ))
}

fn field_name(platform: PlatformType) -> &'static str {
    match Family::of(platform) {
        Ok(Family::Tdx) => "RTMR[3]",
        _ => "HOSTDATA",
    }
}

/// The `k` for which `result`'s binding equals the anchor's seed extended
/// with `claimed[..k]`.
///
/// `claimed` is the guest's own journal, which may run ahead of the quote:
/// only `claimed[..k]` is proven. Every entry must be canonical. On SNP a
/// well-formed list yields 0; az-snp is refused as by [`verify_binding`].
/// A list over [`MAX_EXTENDS`] is refused before any hashing, and a result
/// that did not pass is [`Error::NotPassed`].
pub fn match_binding_prefix<S: AsRef<str>>(
    result: &Verified,
    anchor: &[u8],
    claimed: &[S],
) -> Result<usize> {
    check_passed(result)?;
    match_prefix_of(
        result.platform.platform(),
        result.platform.claims(),
        claimed,
        |p| expected_binding::<&str>(p, anchor, &[]),
    )
}

/// [`match_binding_prefix`] for a guest pinned by its anchor's
/// [`launch_file_digest`] rather than the anchor. The digest must be of the
/// width `result`'s family commits; all-zero and empty-file digests are
/// refused.
pub fn match_launch_file_digest_prefix<S: AsRef<str>>(
    result: &Verified,
    digest: &[u8],
    claimed: &[S],
) -> Result<usize> {
    check_passed(result)?;
    match_prefix_of(
        result.platform.platform(),
        result.platform.claims(),
        claimed,
        |p| binding_from_digest::<&str>(p, digest, &[]),
    )
}

pub(super) fn match_prefix_of<S: AsRef<str>>(
    platform: PlatformType,
    claims: &Claims,
    claimed: &[S],
    expected: impl FnOnce(PlatformType) -> Result<Vec<u8>>,
) -> Result<usize> {
    check_count(claimed.len())?;
    check_canonical(claimed)?;
    let got = binding_of(platform, claims)?;
    let want = expected(platform)?;
    if got == want {
        return Ok(0);
    }
    if Family::of(platform)? != Family::Tdx || claimed.is_empty() {
        return Err(mismatch(platform, &got, &want));
    }
    // SHA-384 chaining folds every prefix to a distinct value, so the first
    // hit is the only one.
    let mut reg: [u8; SIZE] = want.as_slice().try_into().expect("TDX binding width");
    for (i, d) in claimed.iter().enumerate() {
        reg = extend(&reg, &super::event(d.as_ref()));
        if got == reg {
            return Ok(i + 1);
        }
    }
    Err(Error::Mismatch(format!(
        "RTMR[3] carries {}, which is neither the expected seed {} nor that seed extended \
         with a prefix of the {} claimed digest(s)",
        hex::encode(&got),
        hex::encode(&want),
        claimed.len()
    )))
}

/// A policy pin on a guest's launch binding: the anchor it was launched with
/// and, on TDX, the workloads measured since, in order. It passes when the
/// hardware-signed binding equals exactly that (`TdxParams::rtmr3_binding`,
/// `SnpParams::host_data_binding`). A journal running ahead of the quote does
/// not match; use [`match_binding_prefix`] for that.
///
/// In JSON, `anchor` and `anchor_digest` are base64 and `extends` a list of
/// `"sha256:<hex>"` strings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BindingPin {
    /// The exact anchor bytes. Set this or `anchor_digest`.
    #[serde(with = "b64::bytes", skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Vec<u8>>,
    /// The anchor's [`launch_file_digest`]: SHA-384 on TDX, SHA-256 on SNP.
    #[serde(with = "b64::bytes", skip_serializing_if = "Option::is_none")]
    pub anchor_digest: Option<Vec<u8>>,
    /// Canonical workload digests extended after the seed, in order, at most
    /// [`MAX_EXTENDS`]. Must be empty on SNP.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
}

impl BindingPin {
    /// The binding value the pin requires on `platform`, or why it cannot be
    /// checked there.
    pub fn expected(&self, platform: PlatformType) -> Result<Vec<u8>> {
        check_count(self.extends.len())?;
        if let Some(d) = self.extends.iter().find(|d| !is_canonical(d)) {
            return Err(Error::Invalid(format!(
                "extend {d:?} is not a canonical sha256 digest"
            )));
        }
        match (&self.anchor, &self.anchor_digest) {
            (Some(anchor), None) => expected_binding(platform, anchor, &self.extends),
            (None, Some(digest)) => binding_from_digest(platform, digest, &self.extends),
            _ => Err(Error::Invalid(
                "set exactly one of anchor and anchor_digest".into(),
            )),
        }
    }

    /// Whether `actual` (the signed binding field) is what the pin requires
    /// on `platform`. A pin that cannot be checked never matches.
    pub fn matches(&self, platform: PlatformType, actual: &[u8]) -> bool {
        self.expected(platform)
            .is_ok_and(|want| crate::utils::constant_time_eq(&want, actual))
    }
}

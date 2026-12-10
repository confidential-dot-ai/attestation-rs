//! One backend per runtime-measurement mechanism, so a caller asks what a
//! platform offers instead of branching on its tag.

use super::binding::{binding_of, check_passed};
use super::{
    event, extend, is_canonical, seed, Error, Family, Result, HOST_DATA_SIZE, MAX_EXTENDS, SIZE,
};
use crate::platform::Verified;
use crate::types::PlatformType;

/// How the anchor reaches the binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedKind {
    /// The guest extends `SHA384(anchor)` into a zero register ([`seed`]).
    Extend,
    /// The launcher commits `SHA256(anchor)` as HOSTDATA.
    HostData,
    /// No anchor convention.
    None,
}

/// Who holds a mechanism's registers, and so who enforces that they only
/// extend. There is deliberately no default: a backend must name its holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Holder {
    /// The value is fixed at launch and nothing extends it (HOSTDATA).
    Launch,
    /// The TEE platform holds the register and the guest can only extend it,
    /// so its history survives a guest-kernel compromise (TDX `RTMR[3]`).
    Platform,
    /// The guest kernel holds the registers, so their history holds only
    /// while that kernel is uncompromised (SEV-SNP KMR).
    GuestKernel,
}

/// What a mechanism offers. Build one outside this crate with
/// [`Capability::new`], which takes the holder explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capability {
    /// Registers a guest extends at runtime: 1 (RTMR[3]), 0 (HOSTDATA), 16 (KMR).
    pub registers: usize,
    /// How the anchor reaches the binding.
    pub seed: SeedKind,
    /// The evidence carries a log [`Backend::replay`] replays.
    pub log_in_evidence: bool,
    /// Who holds the registers. Select on this, not on `registers`, when
    /// the guarantee must survive a guest-kernel compromise.
    pub holder: Holder,
}

impl Capability {
    /// A capability for a backend written outside this crate.
    ///
    /// ```
    /// use attestation::runtime_measurement::{Capability, Holder, SeedKind};
    /// let c = Capability::new(1, SeedKind::None, true, Holder::GuestKernel);
    /// assert_eq!(c.holder, Holder::GuestKernel);
    /// ```
    ///
    /// Outside this crate a struct literal does not compile:
    ///
    /// ```compile_fail,E0639
    /// use attestation::runtime_measurement::{Capability, Holder, SeedKind};
    /// let c = Capability { registers: 1, seed: SeedKind::None, log_in_evidence: true, holder: Holder::GuestKernel };
    /// ```
    pub const fn new(
        registers: usize,
        seed: SeedKind,
        log_in_evidence: bool,
        holder: Holder,
    ) -> Self {
        Self {
            registers,
            seed,
            log_in_evidence,
            holder,
        }
    }
}

/// One extend: the register index and the event folded into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    pub index: u8,
    pub event: [u8; SIZE],
}

impl Extension {
    /// The RTMR[3] extend of a canonical workload digest, as a measurer does it.
    pub fn workload(canonical_digest: &str) -> Result<Self> {
        if !is_canonical(canonical_digest) {
            return Err(Error::Invalid(format!(
                "{canonical_digest:?} is not a canonical sha256 digest"
            )));
        }
        Ok(Self {
            index: 3,
            event: event(canonical_digest),
        })
    }
}

/// A binding value, tagged by where it lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// TDX RTMR[3].
    Rtmr3([u8; SIZE]),
    /// SEV-SNP HOSTDATA.
    HostData([u8; HOST_DATA_SIZE]),
    /// SEV-SNP kernel measurement registers 0 to 15.
    Registers(Vec<[u8; SIZE]>),
}

/// A runtime-measurement mechanism.
pub trait Backend: Sync {
    /// What the mechanism offers.
    fn capability(&self) -> Capability;

    /// The binding a verified result carries. Only a result from a verifier
    /// is hardware-signed, and only a passing one is accepted
    /// ([`Error::NotPassed`]).
    fn binding(&self, result: &Verified) -> Result<Binding>;

    /// The binding a guest launched with `anchor` reaches after `extends`.
    fn expect(&self, anchor: Option<&[u8]>, extends: &[Extension]) -> Result<Binding>;

    /// The binding an evidence-carried log replays to. Only KMR has one.
    fn replay(&self, _log: &[u8]) -> Result<Binding> {
        Err(Error::Invalid("this mechanism carries no event log".into()))
    }
}

/// The default backend for `platform`: RTMR[3] on TDX, HOSTDATA on SNP. KMR
/// is never a default: it needs a provider kernel, so it is chosen
/// explicitly ([`SnpKmr`]). az-snp is [`Error::NoRegister`] (the paravisor
/// owns HOSTDATA), dstack [`Error::UnknownPlatform`].
pub fn for_platform(platform: PlatformType) -> Result<&'static dyn Backend> {
    match (Family::of(platform)?, platform) {
        (_, PlatformType::AzSnp) => Err(Error::NoRegister(format!(
            "platform {platform}: HOSTDATA is set by the Azure paravisor"
        ))),
        (Family::Tdx, _) => Ok(&TdxRtmr3),
        (Family::Snp, _) => Ok(&SnpHostData),
    }
}

fn check_extends(extends: &[Extension], max_index: u8, only: Option<u8>) -> Result<()> {
    if extends.len() > MAX_EXTENDS {
        return Err(Error::TooLarge {
            what: "extend count",
            len: extends.len(),
            max: MAX_EXTENDS,
        });
    }
    match extends
        .iter()
        .find(|e| e.index > max_index || only.is_some_and(|i| e.index != i))
    {
        Some(e) => Err(Error::Invalid(format!(
            "extend names register {}, which this mechanism does not have",
            e.index
        ))),
        None => Ok(()),
    }
}

fn require_anchor(anchor: Option<&[u8]>) -> Result<&[u8]> {
    anchor.filter(|a| !a.is_empty()).ok_or_else(|| {
        Error::Invalid("anchor is empty; a binding to no anchor proves nothing".into())
    })
}

/// A passing result of `family`'s evidence.
fn require_family(result: &Verified, family: Family) -> Result<()> {
    check_passed(result)?;
    if Family::of(result.platform.platform())? != family {
        return Err(Error::Invalid(format!(
            "{} evidence has no {family} binding",
            result.platform.platform()
        )));
    }
    Ok(())
}

/// Intel TDX RTMR[3]: seeded with the anchor, then one extend per workload.
pub struct TdxRtmr3;

impl Backend for TdxRtmr3 {
    fn capability(&self) -> Capability {
        Capability {
            registers: 1,
            seed: SeedKind::Extend,
            log_in_evidence: false,
            holder: Holder::Platform,
        }
    }

    fn binding(&self, result: &Verified) -> Result<Binding> {
        require_family(result, Family::Tdx)?;
        let value = binding_of(result.platform.platform(), result.platform.claims())?;
        Ok(Binding::Rtmr3(value.try_into().expect("RTMR[3] width")))
    }

    fn expect(&self, anchor: Option<&[u8]>, extends: &[Extension]) -> Result<Binding> {
        let anchor = require_anchor(anchor)?;
        check_extends(extends, 3, Some(3))?;
        let reg = extends
            .iter()
            .fold(seed(anchor), |reg, e| extend(&reg, &e.event));
        Ok(Binding::Rtmr3(reg))
    }
}

/// SEV-SNP HOSTDATA: the anchor digest, committed at launch; no extends.
pub struct SnpHostData;

impl Backend for SnpHostData {
    fn capability(&self) -> Capability {
        Capability {
            registers: 0,
            seed: SeedKind::HostData,
            log_in_evidence: false,
            holder: Holder::Launch,
        }
    }

    fn binding(&self, result: &Verified) -> Result<Binding> {
        require_family(result, Family::Snp)?;
        let value = binding_of(result.platform.platform(), result.platform.claims())?;
        Ok(Binding::HostData(value.try_into().expect("HOSTDATA width")))
    }

    fn expect(&self, anchor: Option<&[u8]>, extends: &[Extension]) -> Result<Binding> {
        let anchor = require_anchor(anchor)?;
        if !extends.is_empty() {
            return Err(Error::NoRegister(format!(
                "HOSTDATA has no runtime extends, so {} extend(s) cannot be measured into it",
                extends.len()
            )));
        }
        Ok(Binding::HostData(super::host_data(anchor)))
    }
}

/// Bare-metal SEV-SNP guest kernel measurement registers (KMR): 16
/// registers from zero, committed with their log in `REPORT_DATA` (see
/// `SnpParams::measurement_registers`). There is no anchor convention.
///
/// The guest kernel holds them ([`Holder::GuestKernel`]): code running in
/// that kernel can reset the registers and rewrite the log, and still gets
/// genuine reports with a matching commitment. Their history holds only
/// while the guest kernel of the pinned image is uncompromised; KMR is not
/// equivalent to `RTMR[3]`.
#[cfg(feature = "snp")]
pub struct SnpKmr;

#[cfg(feature = "snp")]
impl Backend for SnpKmr {
    fn capability(&self) -> Capability {
        Capability {
            registers: crate::platforms::snp::measurement_registers::REGISTER_COUNT,
            seed: SeedKind::None,
            log_in_evidence: true,
            holder: Holder::GuestKernel,
        }
    }

    /// The registers `REPORT_DATA` commits to. Only a bare-metal SNP result
    /// verified in measurement-register mode, and passing, carries them.
    fn binding(&self, result: &Verified) -> Result<Binding> {
        check_passed(result)?;
        #[allow(unreachable_patterns)]
        match &result.platform {
            crate::platform::PlatformResult::Snp(r) => r
                .measurement_registers
                .as_ref()
                .map(|m| Binding::Registers(m.registers.clone()))
                .ok_or_else(|| {
                    Error::Invalid(
                        "the result carries no verified measurement registers: set \
                         SnpParams::measurement_registers"
                            .into(),
                    )
                }),
            other => Err(Error::NoRegister(format!(
                "platform {}: kernel measurement registers are bare-metal SNP only",
                other.platform()
            ))),
        }
    }

    fn expect(&self, anchor: Option<&[u8]>, extends: &[Extension]) -> Result<Binding> {
        use crate::platforms::snp::measurement_registers::REGISTER_COUNT;
        if anchor.is_some() {
            return Err(Error::Invalid(
                "kernel measurement registers define no anchor seed".into(),
            ));
        }
        check_extends(extends, (REGISTER_COUNT - 1) as u8, None)?;
        let mut registers = vec![super::ZERO; REGISTER_COUNT];
        for e in extends {
            let reg = &mut registers[e.index as usize];
            *reg = extend(reg, &e.event);
        }
        Ok(Binding::Registers(registers))
    }

    /// Replay a whole KMR event log (49-byte entries). This shows what the
    /// log claims, not what hardware signed: the commitment check is the
    /// verifier's ([`crate::Verifier`] in measurement-register mode).
    fn replay(&self, log: &[u8]) -> Result<Binding> {
        use crate::platforms::snp::measurement_registers::{replay, ENTRY_LEN};
        if log.len() > super::MAX_LOG_LEN {
            return Err(Error::TooLarge {
                what: "event log length",
                len: log.len(),
                max: super::MAX_LOG_LEN,
            });
        }
        let count = (log.len() / ENTRY_LEN) as u32;
        let registers = replay(log, count)
            .map_err(|e| Error::Invalid(e.to_string()))?
            .expect("count is the log's own length");
        Ok(Binding::Registers(registers.to_vec()))
    }
}

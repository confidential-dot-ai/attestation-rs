//! The store: the only place collateral is fetched, verified and kept.
//!
//! Every piece comes in through its `verify` (signature against the
//! compiled-in roots, binding to what the evidence names), whatever the
//! source: held by the caller, memory, disk, or the vendor. The cache is keyed
//! by the vendor URL. In memory a piece is kept until a newer valid copy
//! replaces it; a failed refetch keeps the old copy.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::{Collateral, Dates, VersionFloors, GRACE};
use crate::context::HeldResponse;
use crate::error::{AttestationError, Result, Unavailable};
use crate::types::{resolve_attached_collateral, AttachedCollateral};

/// Where a piece of collateral used for a verdict came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Supplied by the caller (WASM, tests).
    Held,
    /// Attached to the evidence by the attester.
    Attached,
    /// This process already held it.
    Memory,
    /// The disk cache.
    Disk,
    /// Fetched from the vendor by this call, or by a concurrent call it
    /// waited for.
    Vendor,
    /// Fetched, as [`Source::Vendor`], from an upstream collateral cache.
    Cache,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Source::Held => "held",
            Source::Attached => "attached",
            Source::Memory => "memory",
            Source::Disk => "disk",
            Source::Vendor => "vendor",
            Source::Cache => "cache",
        })
    }
}

/// A piece of collateral a verdict used: which, from where, its version and
/// nextUpdate, whether it was current at the evaluation time, and the lowest
/// version the policies accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollateralUsed {
    /// For example `amd-crl genoa`, `tcb-info 70a06d070000`.
    pub name: String,
    pub from: Source,
    pub version: Option<u64>,
    pub next_update: Option<i64>,
    pub current: bool,
    /// Past its nextUpdate, but by less than [`GRACE`]: it still passes.
    #[serde(default)]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<u64>,
}

impl CollateralUsed {
    fn new(name: String, from: Source, dates: Dates, floor: Option<u64>, now: i64) -> Self {
        let current = dates.current(now);
        let in_grace = Dates {
            next_update: dates.next_update.map(|n| n.saturating_add(GRACE)),
            ..dates
        };
        Self {
            name,
            from,
            version: dates.version,
            next_update: dates.next_update,
            current,
            stale: !current && in_grace.current(now),
            floor,
        }
    }

    /// True when the piece is current or stale, and not below its floor.
    pub fn acceptable(&self) -> bool {
        (self.current || self.stale)
            && self
                .floor
                .is_none_or(|f| self.version.is_some_and(|v| v >= f))
    }

    /// Current, and `at` (the verdict's evaluation time) at or before a nextUpdate it has.
    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub(crate) fn within_window(&self, at: i64) -> bool {
        let through_end = self.next_update.is_some_and(|end| at <= end);
        self.current && through_end
    }

    /// The first word of its name, such as `tcb-info`.
    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub(crate) fn kind(&self) -> &str {
        self.name
            .split_once(' ')
            .map_or(self.name.as_str(), |(kind, _)| kind)
    }
}

type IssuerChain = Option<Arc<str>>;

#[derive(Clone)]
pub(super) enum Failure {
    Unavailable(Unavailable),
    /// Why the piece does not verify.
    Refused(String),
    /// The vendor does not publish the piece the evidence names.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    NotPublished(String),
}

impl Failure {
    fn refused(e: AttestationError) -> Self {
        Failure::Refused(match e {
            AttestationError::CertChainError(why) => why,
            e => e.to_string(),
        })
    }

    fn into_error(self, name: &str) -> AttestationError {
        match self {
            Failure::Unavailable(e) => e.into_error(name),
            Failure::Refused(why) | Failure::NotPublished(why) => {
                AttestationError::CertChainError(format!("{name} refused: {why}"))
            }
        }
    }
}

/// Vendor responses by URL: body and issuer chain.
type Responses = HashMap<String, (Vec<u8>, IssuerChain)>;

fn attached_map(attached: &[AttachedCollateral]) -> Result<Responses> {
    Ok(resolve_attached_collateral(attached)?
        .into_iter()
        .map(|(url, body, chain)| (url, (body, chain)))
        .collect())
}

/// The vendor responses a caller supplied, by URL.
#[cfg(all(
    feature = "nvidia-gpu",
    target_os = "linux",
    any(test, feature = "nvidia-gpu-attest")
))]
#[derive(Clone)]
pub(crate) struct HeldBodies(Arc<Responses>);

#[cfg(all(
    feature = "nvidia-gpu",
    target_os = "linux",
    any(test, feature = "nvidia-gpu-attest")
))]
impl HeldBodies {
    pub(crate) fn get(&self, url: &str) -> Option<&[u8]> {
        self.0.get(url).map(|(body, _)| body.as_slice())
    }

    /// The bodies held under URLs that start with `prefix`.
    pub(crate) fn under<'a>(
        &'a self,
        prefix: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        let held = self
            .0
            .iter()
            .filter(move |(url, _)| url.starts_with(prefix));
        held.map(|(url, (body, _))| (url.as_str(), body.as_slice()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LookupPolicy {
    #[default]
    Standard,
    CachedOnly,
    CachedKeepFailing,
}

impl LookupPolicy {
    fn keeps_failing(self) -> bool {
        match self {
            Self::Standard | Self::CachedKeepFailing => true,
            Self::CachedOnly => false,
        }
    }
}

#[derive(Clone)]
enum StoreBackend {
    HeldOnly {
        missing: Arc<Mutex<Vec<String>>>,
    },
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Native(native::Handle),
}

impl StoreBackend {
    fn held_only() -> Self {
        Self::HeldOnly {
            missing: Arc::default(),
        }
    }
}

#[derive(Default)]
struct VerdictView {
    attached: Responses,
    floors: VersionFloors,
    policy: LookupPolicy,
    recorded: Option<Arc<Mutex<Vec<HeldResponse>>>>,
}

struct VerifiedCopy<C> {
    piece: C,
    body: Vec<u8>,
    chain: IssuerChain,
    from: Source,
}

pub(super) struct LookupHit<C> {
    pub piece: C,
    pub url: String,
    pub body: Vec<u8>,
    pub chain: IssuerChain,
    pub used: CollateralUsed,
}

fn keep_or_err<C>(
    on_hand: Option<VerifiedCopy<C>>,
    policy: LookupPolicy,
    err: Failure,
) -> std::result::Result<VerifiedCopy<C>, Failure> {
    match on_hand {
        Some(kept) if policy.keeps_failing() => Ok(kept),
        _ => Err(err),
    }
}

fn record_missing(missing: &Mutex<Vec<String>>, url: &str) {
    let mut missing = missing.lock().unwrap_or_else(|e| e.into_inner());
    if !missing.iter().any(|u| u == url) {
        missing.push(url.to_string());
    }
}

/// Collateral for verifiers, from held copies, memory, disk and the vendors.
pub struct Store {
    held: Arc<Responses>,
    backend: StoreBackend,
    view: VerdictView,
}

impl Store {
    /// Holds only what the caller supplies: no memory, disk or network.
    pub(crate) fn held_only() -> Self {
        Self {
            held: Arc::default(),
            backend: StoreBackend::held_only(),
            view: VerdictView::default(),
        }
    }

    /// Held-only on wasm32.
    pub(crate) fn online() -> Self {
        Self {
            held: Arc::default(),
            backend: native::online_backend(),
            view: VerdictView::default(),
        }
    }

    /// Held-only on wasm32.
    pub(crate) fn offline() -> Self {
        Self {
            held: Arc::default(),
            backend: native::offline_backend(),
            view: VerdictView::default(),
        }
    }

    /// A held-only store of the same held responses, shared rather than copied.
    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub(crate) fn sharing_held(&self) -> Self {
        Self {
            held: self.held.clone(),
            ..Self::held_only()
        }
    }

    #[cfg(any(feature = "tdx", feature = "snp"))]
    pub(crate) fn view(&self, floors: &VersionFloors, policy: LookupPolicy) -> Self {
        self.view_map(HashMap::new(), floors, policy, None)
    }

    /// As [`Self::view`], with the `attached` pieces validated and carried
    /// issuer chains shared across entries.
    pub(crate) fn view_with_attached(
        &self,
        attached: &[AttachedCollateral],
        floors: &VersionFloors,
        policy: LookupPolicy,
    ) -> Result<Self> {
        Ok(self.view_map(attached_map(attached)?, floors, policy, None))
    }

    /// As [`Self::view_with_attached`], recording every response a lookup uses.
    pub(crate) fn recording_view_with_attached(
        &self,
        attached: &[AttachedCollateral],
        floors: &VersionFloors,
    ) -> Result<Self> {
        Ok(self.view_map(
            attached_map(attached)?,
            floors,
            LookupPolicy::Standard,
            Some(Arc::default()),
        ))
    }

    fn view_map(
        &self,
        attached: Responses,
        floors: &VersionFloors,
        policy: LookupPolicy,
        recorded: Option<Arc<Mutex<Vec<HeldResponse>>>>,
    ) -> Self {
        Self {
            held: self.held.clone(),
            backend: self.backend.clone(),
            view: VerdictView {
                attached,
                floors: floors.clone(),
                policy,
                recorded,
            },
        }
    }

    /// Keep `url`'s response in what a recording view used.
    pub(crate) fn record(&self, url: String, body: Vec<u8>, chain: IssuerChain) {
        if let Some(record) = &self.view.recorded {
            let mut record = record.lock().unwrap_or_else(|e| e.into_inner());
            if !record.iter().any(|(u, _, _)| *u == url) {
                record.push((url, body, chain.map(|c| c.to_string())));
            }
        }
    }

    /// The held or attached body for `url`, if any.
    #[cfg(feature = "nvidia-gpu")]
    pub(crate) fn held_or_attached_body(&self, url: &str) -> Option<&[u8]> {
        self.held
            .get(url)
            .or_else(|| self.view.attached.get(url))
            .map(|(body, _)| body.as_slice())
    }

    /// The bodies the caller supplied, without attached or cached copies.
    #[cfg(all(
        feature = "nvidia-gpu",
        target_os = "linux",
        any(test, feature = "nvidia-gpu-attest")
    ))]
    pub(crate) fn held_bodies(&self) -> HeldBodies {
        HeldBodies(self.held.clone())
    }

    /// The responses a recording view used, in the order first used.
    pub(crate) fn used(&self) -> Vec<HeldResponse> {
        self.view.recorded.as_ref().map_or_else(Vec::new, |u| {
            u.lock().unwrap_or_else(|e| e.into_inner()).clone()
        })
    }

    pub(crate) fn hold(&mut self, url: String, body: Vec<u8>, issuer_chain: Option<String>) {
        Arc::make_mut(&mut self.held).insert(url, (body, issuer_chain.map(Arc::from)));
    }

    /// The vendor URLs a held-only store was asked for and did not hold,
    /// each once. A store with memory or a network records nothing.
    pub fn missing(&self) -> Vec<String> {
        match &self.backend {
            StoreBackend::HeldOnly { missing } => {
                missing.lock().unwrap_or_else(|e| e.into_inner()).clone()
            }
            StoreBackend::Native(_) => Vec::new(),
        }
    }

    /// The piece `id` names, verified, and what the verdict should say about
    /// it at `now` (Unix seconds). Any copy on hand that does not verify
    /// refuses the piece, even when another copy is good: a bad attached
    /// piece makes the evidence not genuine.
    pub async fn get<C: Collateral>(&self, id: &C::Id, now: i64) -> Result<(C, CollateralUsed)> {
        let hit = self
            .lookup_in::<C>(
                id,
                now,
                &self.view.attached,
                &self.view.floors,
                self.view.policy,
            )
            .await
            .map_err(|e| e.into_error(&C::name(id)))?;
        Ok(self.finish_lookup(hit))
    }

    /// As [`Self::get`], but `None` when the vendor publishes no such piece
    /// (a GCE endorsement for a measurement Google never built).
    #[cfg(any(feature = "gcp-tdx", feature = "gcp-snp"))]
    pub(crate) async fn get_if_published<C: Collateral>(
        &self,
        id: &C::Id,
        now: i64,
    ) -> Result<Option<(C, CollateralUsed)>> {
        match self
            .lookup_in::<C>(
                id,
                now,
                &self.view.attached,
                &self.view.floors,
                self.view.policy,
            )
            .await
        {
            Ok(hit) => Ok(Some(self.finish_lookup(hit))),
            Err(Failure::Unavailable(e)) if e.not_found() => Ok(None),
            Err(Failure::NotPublished(_)) => Ok(None),
            Err(e) => Err(e.into_error(&C::name(id))),
        }
    }

    fn finish_lookup<C>(&self, hit: LookupHit<C>) -> (C, CollateralUsed) {
        if self.view.recorded.is_some() {
            self.record(hit.url, hit.body, hit.chain);
        }
        (hit.piece, hit.used)
    }

    async fn lookup_in<C: Collateral>(
        &self,
        id: &C::Id,
        now: i64,
        attached: &Responses,
        floors: &VersionFloors,
        policy: LookupPolicy,
    ) -> std::result::Result<LookupHit<C>, Failure> {
        let url = C::url(id);
        let floor = C::floor(id, floors);
        let on_hand = self.best_on_hand::<C>(&url, id, attached).await?;
        let acceptable = |p: &C| {
            CollateralUsed::new(String::new(), Source::Held, p.dates(), floor, now).acceptable()
        };
        let chosen = match on_hand {
            Some(copy) if acceptable(&copy.piece) => copy,
            on_hand => match &self.backend {
                StoreBackend::Native(native) => {
                    match native.entry::<C>(url.clone(), id, now, floor, policy).await {
                        Ok((entry, from)) => match on_hand {
                            Some(kept) if kept.piece.dates().not_older_than(&entry.dates()) => kept,
                            _ => entry.into_verified_copy::<C>(id, from)?,
                        },
                        Err(e) => keep_or_err(on_hand, policy, e)?,
                    }
                }
                StoreBackend::HeldOnly { missing } => {
                    record_missing(missing, &url);
                    keep_or_err(
                        on_hand,
                        policy,
                        Failure::Unavailable(Unavailable::offline()),
                    )?
                }
            },
        };
        let used = CollateralUsed::new(C::name(id), chosen.from, chosen.piece.dates(), floor, now);
        Ok(LookupHit {
            piece: chosen.piece,
            url,
            body: chosen.body,
            chain: chosen.chain,
            used,
        })
    }

    /// INVARIANT: every on-hand copy is verified so a forged attached copy refuses the piece.
    async fn best_on_hand<C: Collateral>(
        &self,
        url: &str,
        id: &C::Id,
        attached: &Responses,
    ) -> std::result::Result<Option<VerifiedCopy<C>>, Failure> {
        let mut best: Option<VerifiedCopy<C>> = None;
        let mut consider = |candidate: VerifiedCopy<C>| {
            if best
                .as_ref()
                .is_none_or(|b| !b.piece.dates().not_older_than(&candidate.piece.dates()))
            {
                best = Some(candidate);
            }
        };
        if let Some((body, chain)) = self.held.get(url) {
            let piece = C::verify(body, chain.as_deref(), id).map_err(Failure::refused)?;
            consider(VerifiedCopy {
                piece,
                body: body.clone(),
                chain: chain.clone(),
                from: Source::Held,
            });
        }
        if let Some((body, chain)) = attached.get(url) {
            if let StoreBackend::Native(native) = &self.backend {
                if let Some((entry, from)) = native.cached::<C>(url, id).await {
                    consider(entry.into_verified_copy::<C>(id, from)?);
                }
            }
            let piece = C::verify(body, chain.as_deref(), id).map_err(Failure::refused)?;
            consider(VerifiedCopy {
                piece,
                body: body.clone(),
                chain: chain.clone(),
                from: Source::Attached,
            });
        }
        Ok(best)
    }

    /// Where NRAS publishes its key set, from the configured NRAS URL.
    #[cfg(feature = "nvidia-gpu")]
    pub(crate) fn nras_jwks_url(&self) -> Result<String> {
        let gpu_url = match &self.backend {
            StoreBackend::Native(native) => native.nras_gpu_url(),
            StoreBackend::HeldOnly { .. } => None,
        }
        .unwrap_or(crate::platforms::nvidia_gpu::provider::NRAS_GPU_URL);
        crate::platforms::nvidia_gpu::jwks_url_for_endpoint(gpu_url)
            .map_err(|_| AttestationError::InvalidParams(format!("invalid NRAS URL {gpu_url:?}")))
    }

    /// NRAS's answer for `request`, asked now unless offline.
    #[cfg(feature = "nvidia-gpu")]
    pub(crate) async fn nras_attest(
        &self,
        request: &crate::platforms::nvidia_gpu::provider::NrasRequest,
    ) -> Result<Vec<u8>> {
        if let (StoreBackend::Native(native), LookupPolicy::Standard) =
            (&self.backend, self.view.policy)
        {
            if let Some(result) = native.nras_attest(request).await {
                return result;
            }
        }
        Err(Unavailable::offline().into_error("NRAS attestation"))
    }

    /// Refetch the piece `id` names (the NRAS key set when a token names an
    /// unknown key), unless it was checked with the vendor in the last few
    /// minutes; replace the copy in memory only with a valid copy that is
    /// not older. `Err` says why the refetch failed (the old copy, if any,
    /// is kept). An offline or held-only store returns
    /// [`AttestationError::CollateralUnavailable`]; on an online store, a piece
    /// not in memory is left alone.
    pub async fn refresh<C: Collateral>(&self, id: &C::Id, now: i64) -> Result<()> {
        if let (StoreBackend::Native(native), LookupPolicy::Standard) =
            (&self.backend, self.view.policy)
        {
            if let Some(result) = native.refresh_piece::<C>(id, now).await {
                return result;
            }
        }
        Err(Failure::Unavailable(Unavailable::offline()).into_error(&C::name(id)))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Store {
    pub(super) async fn lookup_for_serve<C: Collateral>(
        &self,
        id: &C::Id,
        now: i64,
    ) -> std::result::Result<LookupHit<C>, Failure> {
        let empty = HashMap::new();
        self.lookup_in::<C>(
            id,
            now,
            &empty,
            &VersionFloors::default(),
            LookupPolicy::Standard,
        )
        .await
    }

    fn native(&self) -> Option<&native::Native> {
        match &self.backend {
            StoreBackend::Native(native) => Some(native.as_native()),
            StoreBackend::HeldOnly { .. } => None,
        }
    }

    /// Only while the context is being built, before any view shares it.
    pub(crate) fn native_mut(&mut self) -> Option<&mut native::Native> {
        match &mut self.backend {
            StoreBackend::Native(native) => native.as_native_mut(),
            StoreBackend::HeldOnly { .. } => None,
        }
    }

    #[cfg(all(feature = "nvidia-gpu-attest", target_os = "linux"))]
    pub(crate) fn has_vendor(&self) -> bool {
        self.native().is_some_and(|n| n.fetcher().is_some())
    }

    /// Keep `response` in memory as the vendor's answer for `id`.
    #[cfg(all(test, feature = "tdx"))]
    pub(crate) async fn keep<C: Collateral>(&self, id: &C::Id, response: HeldResponse) {
        let (url, body, chain) = response;
        let entry = native::check::<C>(id, body, chain, Source::Vendor)
            .ok()
            .unwrap();
        self.native().unwrap().mem.insert(url, entry).await;
    }

    /// Whether the piece at vendor `url` is in memory.
    pub fn holds(&self, url: &str) -> bool {
        self.native().is_some_and(|n| n.mem.contains_key(url))
    }

    /// About how many pieces are held in memory.
    pub fn count(&self) -> u64 {
        self.native().map_or(0, |n| n.mem.entry_count())
    }
}

#[cfg(target_arch = "wasm32")]
mod native {
    use std::convert::Infallible;

    use super::*;

    #[derive(Clone)]
    pub(super) struct Handle(Infallible);

    pub(super) struct Entry(Infallible);

    pub(super) fn online_backend() -> StoreBackend {
        StoreBackend::held_only()
    }

    pub(super) fn offline_backend() -> StoreBackend {
        StoreBackend::held_only()
    }

    impl Entry {
        pub(super) fn dates(&self) -> Dates {
            match self.0 {}
        }

        pub(super) fn into_verified_copy<C: Collateral>(
            self,
            _id: &C::Id,
            _from: Source,
        ) -> std::result::Result<VerifiedCopy<C>, Failure> {
            match self.0 {}
        }
    }

    impl Handle {
        pub(super) async fn entry<C: Collateral>(
            &self,
            _url: String,
            _id: &C::Id,
            _now: i64,
            _floor: Option<u64>,
            _policy: LookupPolicy,
        ) -> std::result::Result<(Entry, Source), Failure> {
            match self.0 {}
        }

        pub(super) async fn cached<C: Collateral>(
            &self,
            _url: &str,
            _id: &C::Id,
        ) -> Option<(Entry, Source)> {
            match self.0 {}
        }

        pub(super) async fn refresh_piece<C: Collateral>(
            &self,
            _id: &C::Id,
            _now: i64,
        ) -> Option<Result<()>> {
            match self.0 {}
        }

        #[cfg(feature = "nvidia-gpu")]
        pub(super) fn nras_gpu_url(&self) -> Option<&str> {
            match self.0 {}
        }

        #[cfg(feature = "nvidia-gpu")]
        pub(super) async fn nras_attest(
            &self,
            _request: &crate::platforms::nvidia_gpu::provider::NrasRequest,
        ) -> Option<Result<Vec<u8>>> {
            match self.0 {}
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::any::Any;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use moka::ops::compute::{CompResult, Op};
    use tokio::sync::{OwnedSemaphorePermit as Permit, Semaphore};

    #[cfg(feature = "nvidia-gpu")]
    use crate::platforms::nvidia_gpu::provider::NrasRequest;

    use super::*;
    use crate::collateral::disk::Disk;
    use crate::collateral::vendor::Vendor;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum RefreshSchedule {
        /// Unix seconds.
        At(i64),
        Periodic,
    }

    impl RefreshSchedule {
        /// Jittered time in the last quarter of the lifetime, at least a day before `next_update`.
        pub(super) fn for_dates(dates: &Dates) -> Self {
            const DAY: i64 = 24 * 3600;
            let Some(next) = dates.next_update else {
                return Self::Periodic;
            };
            let latest = next - DAY;
            let earliest = dates
                .this_update
                .map_or(latest, |this| this + (next - this) / 4 * 3);
            if earliest >= latest {
                return Self::At(latest);
            }
            let random = std::hash::BuildHasher::hash_one(&std::hash::RandomState::new(), next);
            Self::At(earliest + (random % (latest - earliest) as u64) as i64)
        }

        pub(super) fn is_due(self, now: i64, age: Duration, max_age: Duration) -> bool {
            match self {
                Self::At(at) => now >= at,
                Self::Periodic => age >= max_age,
            }
        }
    }

    #[derive(Clone)]
    pub(super) struct Entry {
        body: Vec<u8>,
        issuer_chain: IssuerChain,
        dates: Dates,
        origin: Source,
        /// `(id, piece)`: what `body` verified as, and for which id.
        parsed: Arc<dyn Any + Send + Sync>,
        refresh: RefreshSchedule,
        checked_at: Instant,
        /// This process has asked the vendor about this copy (always true
        /// unless it was read from disk and not checked since).
        vendor_checked: bool,
        /// A background refresh of this copy is running.
        refreshing: Arc<AtomicBool>,
    }

    impl Entry {
        pub(super) fn dates(&self) -> Dates {
            self.dates
        }

        /// The piece `self` holds: as verified when stored if for this type and id,
        /// else verified now (`Collateral::verify` is pure in body, chain and id).
        pub(super) fn into_verified_copy<C: Collateral>(
            self,
            id: &C::Id,
            from: Source,
        ) -> std::result::Result<VerifiedCopy<C>, Failure> {
            let piece = match self.parsed.downcast_ref::<(C::Id, C)>() {
                Some((verified_for, piece)) if verified_for == id => piece.clone(),
                _ => C::verify(&self.body, self.issuer_chain.as_deref(), id)
                    .map_err(Failure::refused)?,
            };
            Ok(VerifiedCopy {
                piece,
                body: self.body,
                chain: self.issuer_chain,
                from,
            })
        }
    }

    pub(super) fn check<C: Collateral>(
        id: &C::Id,
        body: Vec<u8>,
        issuer_chain: Option<String>,
        origin: Source,
    ) -> std::result::Result<Entry, Failure> {
        let piece = C::verify(&body, issuer_chain.as_deref(), id).map_err(Failure::refused)?;
        let dates = piece.dates();
        Ok(Entry {
            body,
            issuer_chain: issuer_chain.map(Arc::from),
            refresh: RefreshSchedule::for_dates(&dates),
            dates,
            origin,
            parsed: Arc::new((id.clone(), piece)),
            refreshing: Arc::default(),
            checked_at: Instant::now(),
            vendor_checked: origin != Source::Disk,
        })
    }

    #[derive(Clone)]
    pub(super) struct Handle(Arc<Native>);

    pub(super) fn online_backend() -> StoreBackend {
        StoreBackend::Native(Handle(Arc::new(Native::online())))
    }

    pub(super) fn offline_backend() -> StoreBackend {
        StoreBackend::Native(Handle(Arc::new(Native::offline())))
    }

    /// How long a failed fetch stands before the upstream is asked again
    /// (never longer than `recheck`).
    const OUTAGE: Duration = Duration::from_secs(10);
    /// Refetch a piece without a nextUpdate (the NRAS key set) this often.
    const MAX_AGE: Duration = Duration::from_secs(3600);
    /// After a 429 or 503 without a Retry-After, leave that vendor host
    /// alone this long (never longer than `recheck`).
    const HOST_PAUSE: Duration = Duration::from_secs(10);
    /// At most this many pieces not held anywhere are fetched from one
    /// vendor host per second.
    pub(crate) const COLD_PER_SECOND: u32 = 10;
    /// At most this many fetches and NRAS POSTs in flight to one vendor host.
    pub(crate) const IN_FLIGHT_PER_HOST: usize = 32;
    /// At most this many callers wait for fetches from one vendor host.
    pub(crate) const WAITERS_PER_HOST: usize = 256;
    /// At most this many NRAS POSTs a second to one NRAS host.
    #[cfg(feature = "nvidia-gpu")]
    pub(crate) const NRAS_PER_SECOND: u32 = 100;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum RefreshTrigger {
        Scheduled,
        Forced,
    }

    pub(super) enum RefreshOutcome {
        Replaced(Entry),
        Kept(Entry),
        Failed {
            kept: Option<Entry>,
            failure: Failure,
        },
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum HostPause {
        Active,
        PausedUntil(Instant),
    }

    impl HostPause {
        pub(super) fn check(&mut self, now: Instant) -> std::result::Result<(), Failure> {
            match *self {
                Self::Active => Ok(()),
                Self::PausedUntil(until) if until > now => {
                    Err(wait((until - now).as_secs(), "the vendor asked to wait"))
                }
                Self::PausedUntil(_) => {
                    *self = Self::Active;
                    Ok(())
                }
            }
        }

        pub(super) fn pause_for(&mut self, duration: Duration, now: Instant) -> Duration {
            if duration.is_zero() {
                return match *self {
                    Self::PausedUntil(existing) => existing.saturating_duration_since(now),
                    Self::Active => Duration::ZERO,
                };
            }
            let until = now + duration;
            let effective = match *self {
                Self::PausedUntil(existing) if existing >= until => existing,
                _ => until,
            };
            *self = Self::PausedUntil(effective);
            effective.saturating_duration_since(now)
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum RateWindow {
        Idle,
        Counting { started: Instant, count: u32 },
    }

    impl RateWindow {
        pub(super) fn admit(
            &mut self,
            limit: u32,
            why: &str,
            now: Instant,
        ) -> std::result::Result<(), Failure> {
            match self {
                Self::Counting { started, count }
                    if now.saturating_duration_since(*started) < Duration::from_secs(1) =>
                {
                    if *count >= limit {
                        return Err(wait(1, why));
                    }
                    *count += 1;
                }
                _ => {
                    *self = Self::Counting {
                        started: now,
                        count: 1,
                    };
                }
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub(super) enum SlotKind {
        InFlight,
        Waiter,
    }

    #[derive(Debug, Clone, Copy)]
    enum RateBudget {
        None,
        Cold,
        #[cfg(feature = "nvidia-gpu")]
        Nras,
    }

    enum RefreshDisposition {
        Replaced,
        Kept,
        Failed(Failure),
    }

    struct HostLimiter {
        pause: HostPause,
        cold: RateWindow,
        #[cfg(feature = "nvidia-gpu")]
        nras: RateWindow,
        in_flight: Arc<Semaphore>,
        waiting: Arc<Semaphore>,
    }

    impl HostLimiter {
        fn new() -> Self {
            Self {
                pause: HostPause::Active,
                cold: RateWindow::Idle,
                #[cfg(feature = "nvidia-gpu")]
                nras: RateWindow::Idle,
                in_flight: Arc::new(Semaphore::new(IN_FLIGHT_PER_HOST)),
                waiting: Arc::new(Semaphore::new(WAITERS_PER_HOST)),
            }
        }

        fn acquire_slot(&self, kind: SlotKind) -> std::result::Result<Permit, Failure> {
            let (slots, why) = match kind {
                SlotKind::InFlight => (&self.in_flight, "in flight to"),
                SlotKind::Waiter => (&self.waiting, "waiting for"),
            };
            slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| wait(1, &format!("too many requests {why} this vendor")))
        }
    }

    /// The vendor host of `url`.
    fn host(url: &str) -> &str {
        let rest = url.strip_prefix("https://").unwrap_or(url);
        rest.split(['/', '?']).next().unwrap_or(rest)
    }

    fn wait(seconds: u64, detail: &str) -> Failure {
        Failure::Unavailable(Unavailable {
            status: None,
            retry_after: Some(seconds.max(1)),
            detail: detail.into(),
        })
    }

    pub(crate) enum Network {
        Offline,
        Online(Box<OnlineFetcher>),
    }

    pub(crate) struct OnlineFetcher {
        pub(crate) vendor: Vendor,
        failed: moka::future::Cache<String, (Instant, Failure)>,
        pub(crate) recheck: Duration,
        hosts: Mutex<HashMap<String, HostLimiter>>,
    }

    impl OnlineFetcher {
        fn new() -> Self {
            Self {
                vendor: Vendor::new(),
                failed: moka::future::Cache::new(4096),
                recheck: Duration::from_secs(300),
                hosts: Mutex::default(),
            }
        }

        fn due(&self, entry: &Entry, now: i64, trigger: RefreshTrigger) -> bool {
            let age = entry.checked_at.elapsed();
            // A copy read from disk was never checked against the vendor by
            // this process, so a forced refresh asks once even within `recheck`.
            let unchecked = matches!(trigger, RefreshTrigger::Forced) && !entry.vendor_checked;
            if age < self.recheck && !unchecked {
                return false;
            }
            match trigger {
                RefreshTrigger::Forced => true,
                RefreshTrigger::Scheduled => entry.refresh.is_due(now, age, MAX_AGE),
            }
        }

        async fn fetch<C: Collateral>(
            &self,
            url: &str,
            id: &C::Id,
            cold: bool,
        ) -> std::result::Result<Entry, Failure> {
            if let Some((at, failure)) = self.failed.get(url).await {
                let stands = match &failure {
                    Failure::Unavailable(e) => self.recheck.min(
                        e.retry_after
                            .map_or(OUTAGE, |s| Duration::from_secs(s.max(1))),
                    ),
                    _ => self.recheck,
                };
                if at.elapsed() < stands {
                    return Err(failure);
                }
            }
            let budget = if cold {
                RateBudget::Cold
            } else {
                RateBudget::None
            };
            let _slot = self.admit(url, budget)?;
            let (direct, mut fetched) = Box::pin(self.vendor.fetch(url)).await;
            if let Err(e) = &mut fetched {
                if direct && matches!(e.status, Some(429 | 503)) {
                    let pause = self.pause(url, e.retry_after);
                    e.retry_after = Some(e.retry_after.map_or(pause, |s| s.max(pause)));
                }
            }
            let (body, chain) = match fetched {
                Ok(fetched) => fetched,
                Err(e) if e.not_found() || (C::NAMED_BY_EVIDENCE && e.status == Some(400)) => {
                    if !C::NAMED_BY_EVIDENCE || !direct {
                        return Err(Failure::Unavailable(e));
                    }
                    let failure = Failure::NotPublished(format!(
                        "the vendor does not publish it ({})",
                        e.detail
                    ));
                    self.failed
                        .insert(url.to_string(), (Instant::now(), failure.clone()))
                        .await;
                    return Err(failure);
                }
                Err(e) => {
                    let outage = e.status.is_none_or(|s| s >= 500 || matches!(s, 408 | 429));
                    let failure = Failure::Unavailable(e);
                    if outage {
                        self.failed
                            .insert(url.to_string(), (Instant::now(), failure.clone()))
                            .await;
                    }
                    return Err(failure);
                }
            };
            let from = if direct {
                Source::Vendor
            } else {
                Source::Cache
            };
            check::<C>(id, body, chain, from)
        }

        fn with_limiter<R>(&self, url: &str, f: impl FnOnce(&mut HostLimiter) -> R) -> R {
            let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            let limiter = hosts
                .entry(host(url).to_string())
                .or_insert_with(HostLimiter::new);
            f(limiter)
        }

        fn admit(&self, url: &str, budget: RateBudget) -> std::result::Result<Permit, Failure> {
            let now = Instant::now();
            self.with_limiter(url, |limiter| {
                limiter.pause.check(now)?;
                let permit = limiter.acquire_slot(SlotKind::InFlight)?;
                match budget {
                    RateBudget::None => {}
                    RateBudget::Cold => limiter.cold.admit(
                        COLD_PER_SECOND,
                        "too many new pieces from this vendor at once",
                        now,
                    )?,
                    #[cfg(feature = "nvidia-gpu")]
                    RateBudget::Nras => limiter.nras.admit(
                        NRAS_PER_SECOND,
                        "too many NRAS requests this second",
                        now,
                    )?,
                }
                Ok(permit)
            })
        }

        pub(super) fn slot(
            &self,
            url: &str,
            kind: SlotKind,
        ) -> std::result::Result<Permit, Failure> {
            self.with_limiter(url, |limiter| limiter.acquire_slot(kind))
        }

        fn pause(&self, url: &str, retry_after: Option<u64>) -> u64 {
            let pause = retry_after.map_or(HOST_PAUSE, |s| Duration::from_secs(s.max(1)));
            let pause = self.recheck.min(pause);
            let effective = self.with_limiter(url, |limiter| {
                limiter.pause.pause_for(pause, Instant::now())
            });
            let ceil_secs = effective.as_secs() + u64::from(effective.subsec_nanos() > 0);
            ceil_secs.max(1)
        }
    }

    pub(crate) struct Native {
        pub(super) mem: moka::future::Cache<String, Entry>,
        pub(crate) disk: Option<Disk>,
        pub(crate) network: Network,
    }

    impl Native {
        pub(crate) fn online() -> Self {
            Self {
                mem: moka::future::Cache::new(4096),
                disk: None,
                network: Network::Online(Box::new(OnlineFetcher::new())),
            }
        }

        pub(crate) fn offline() -> Self {
            Self {
                mem: moka::future::Cache::new(4096),
                disk: None,
                network: Network::Offline,
            }
        }

        pub(super) fn fetcher(&self) -> Option<&OnlineFetcher> {
            match &self.network {
                Network::Online(online) => Some(online),
                Network::Offline => None,
            }
        }

        pub(crate) fn fetcher_mut(&mut self) -> Option<&mut OnlineFetcher> {
            match &mut self.network {
                Network::Online(online) => Some(online),
                Network::Offline => None,
            }
        }

        async fn insert_disk_if_newer(&self, url: String, candidate: Entry) -> (Entry, Source) {
            match self
                .mem
                .entry(url)
                .and_compute_with(|current| async move {
                    match current.map(|e| e.into_value()) {
                        Some(existing) if existing.dates.not_older_than(&candidate.dates) => {
                            Op::Nop
                        }
                        _ => Op::Put(candidate),
                    }
                })
                .await
            {
                CompResult::Unchanged(entry) => (entry.into_value(), Source::Memory),
                CompResult::Inserted(entry) | CompResult::ReplacedWith(entry) => {
                    (entry.into_value(), Source::Disk)
                }
                CompResult::StillNone(_) | CompResult::Removed(_) => {
                    unreachable!("only Op::Put or Op::Nop on an existing entry is returned")
                }
            }
        }

        /// Refresh `entry` at `url` in the background, once at a time, if
        /// there is a runtime. True when a refresh is running.
        fn refresh_later<C: Collateral>(
            self: &Arc<Self>,
            entry: &Entry,
            url: &str,
            id: &C::Id,
            now: i64,
        ) -> bool {
            let Ok(runtime) = tokio::runtime::Handle::try_current() else {
                return false;
            };
            /// Clears the flag when the refresh ends, even by a panic.
            struct Done(Arc<AtomicBool>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.store(false, Ordering::Release);
                }
            }
            if !entry.refreshing.swap(true, Ordering::AcqRel) {
                let done = Done(entry.refreshing.clone());
                let (native, url, id) = (self.clone(), url.to_string(), id.clone());
                runtime.spawn(async move {
                    let _done = done;
                    if let Some(online) = native.fetcher() {
                        let _ = native
                            .refresh::<C>(online, &url, &id, RefreshTrigger::Scheduled, now)
                            .await;
                    }
                });
            }
            true
        }

        fn read_disk<C: Collateral>(&self, url: &str, id: &C::Id) -> Option<Entry> {
            let (body, chain) = self.disk.as_ref()?.read(url)?;
            match check::<C>(id, body, chain, Source::Disk) {
                Ok(entry) => Some(entry),
                Err(_) => {
                    log::warn!(
                        "collateral cache: ignoring {}: it does not verify",
                        C::name(id)
                    );
                    None
                }
            }
        }
        fn store(&self, url: &str, entry: &Entry) {
            if let Some(disk) = &self.disk {
                disk.write(url, &entry.body, entry.issuer_chain.as_deref());
            }
        }

        /// A miss: the disk copy if it is current, else the vendor's, else
        /// the disk copy anyway.
        async fn load<C: Collateral>(
            &self,
            online: &OnlineFetcher,
            url: &str,
            id: &C::Id,
            now: i64,
        ) -> std::result::Result<Entry, Failure> {
            let on_disk = self.read_disk::<C>(url, id);
            if let Some(e) = &on_disk {
                if e.dates.current(now) {
                    return Ok(e.clone());
                }
            }
            let fetched = online.fetch::<C>(url, id, on_disk.is_none()).await;
            let checked = |mut old: Entry| {
                old.vendor_checked = true;
                old
            };
            match (fetched, on_disk) {
                (Ok(new), Some(old)) if !new.dates.not_older_than(&old.dates) => Ok(checked(old)),
                (Ok(new), _) => {
                    self.store(url, &new);
                    Ok(new)
                }
                (Err(_), Some(old)) => Ok(checked(old)),
                (Err(e), None) => Err(e),
            }
        }

        /// Concurrent refreshes of one piece run one at a time.
        pub(super) async fn refresh<C: Collateral>(
            &self,
            online: &OnlineFetcher,
            url: &str,
            id: &C::Id,
            trigger: RefreshTrigger,
            now: i64,
        ) -> RefreshOutcome {
            let mut disposition = None;
            let result = self
                .mem
                .entry(url.to_string())
                .and_compute_with(|current| {
                    let disposition = &mut disposition;
                    async move {
                        match current.map(|e| e.into_value()) {
                            Some(existing) if !online.due(&existing, now, trigger) => {
                                *disposition = Some(RefreshDisposition::Kept);
                                Op::Nop
                            }
                            Some(existing) => match online.fetch::<C>(url, id, false).await {
                                Ok(new) if new.dates.not_older_than(&existing.dates) => {
                                    self.store(url, &new);
                                    *disposition = Some(RefreshDisposition::Replaced);
                                    Op::Put(new)
                                }
                                Ok(_) => {
                                    let mut kept = existing;
                                    kept.checked_at = Instant::now();
                                    kept.vendor_checked = true;
                                    *disposition = Some(RefreshDisposition::Kept);
                                    Op::Put(kept)
                                }
                                Err(failure) => {
                                    let mut kept = existing;
                                    kept.checked_at = Instant::now();
                                    kept.vendor_checked = true;
                                    *disposition = Some(RefreshDisposition::Failed(failure));
                                    Op::Put(kept)
                                }
                            },
                            None => match online.fetch::<C>(url, id, false).await {
                                Ok(new) => {
                                    self.store(url, &new);
                                    *disposition = Some(RefreshDisposition::Replaced);
                                    Op::Put(new)
                                }
                                Err(failure) => {
                                    *disposition = Some(RefreshDisposition::Failed(failure));
                                    Op::Nop
                                }
                            },
                        }
                    }
                })
                .await;
            let entry = result.into_entry().map(|e| e.into_value());
            match disposition.expect("and_compute_with invokes its closure once") {
                RefreshDisposition::Replaced => {
                    RefreshOutcome::Replaced(entry.expect("Op::Put stores the new entry"))
                }
                RefreshDisposition::Kept => {
                    RefreshOutcome::Kept(entry.expect("existing entry remains stored"))
                }
                RefreshDisposition::Failed(failure) => RefreshOutcome::Failed {
                    kept: entry,
                    failure,
                },
            }
        }
    }

    impl Handle {
        pub(super) fn as_native(&self) -> &Native {
            &self.0
        }

        pub(super) fn as_native_mut(&mut self) -> Option<&mut Native> {
            Arc::get_mut(&mut self.0)
        }

        #[cfg(feature = "nvidia-gpu")]
        pub(super) fn nras_gpu_url(&self) -> Option<&str> {
            self.0.fetcher().map(|o| o.vendor.nras.gpu_url.as_str())
        }

        #[cfg(feature = "nvidia-gpu")]
        pub(super) async fn nras_attest(&self, request: &NrasRequest) -> Option<Result<Vec<u8>>> {
            let online = self.0.fetcher()?;
            let refused = |f: Failure| f.into_error("NRAS attestation");
            let url = online.vendor.nras_url(request.arch);
            let _slot = match online.admit(url, RateBudget::Nras) {
                Ok(slot) => slot,
                Err(f) => return Some(Err(refused(f))),
            };
            let mut answer = online.vendor.nras_attest(request).await;
            if let Err(AttestationError::CollateralUnavailable {
                retry_after: Some(s),
                ..
            }) = &mut answer
            {
                let pause = online.pause(url, Some(*s));
                *s = (*s).max(pause);
            }
            Some(answer)
        }

        pub(super) async fn refresh_piece<C: Collateral>(
            &self,
            id: &C::Id,
            now: i64,
        ) -> Option<Result<()>> {
            let online = self.0.fetcher()?;
            let url = C::url(id);
            if self.0.mem.contains_key(&url) {
                return Some(
                    match self
                        .0
                        .refresh::<C>(online, &url, id, RefreshTrigger::Forced, now)
                        .await
                    {
                        RefreshOutcome::Replaced(_) | RefreshOutcome::Kept(_) => Ok(()),
                        RefreshOutcome::Failed { failure, .. } => {
                            Err(failure.into_error(&C::name(id)))
                        }
                    },
                );
            }
            Some(Ok(()))
        }

        /// The copy in memory, else a valid copy on disk.
        pub(super) async fn cached<C: Collateral>(
            &self,
            url: &str,
            id: &C::Id,
        ) -> Option<(Entry, Source)> {
            if let Some(entry) = self.0.mem.get(url).await {
                return Some((entry, Source::Memory));
            }
            self.0.read_disk::<C>(url, id).map(|e| (e, Source::Disk))
        }

        pub(super) async fn entry<C: Collateral>(
            &self,
            url: String,
            id: &C::Id,
            now: i64,
            floor: Option<u64>,
            policy: LookupPolicy,
        ) -> std::result::Result<(Entry, Source), Failure> {
            let acceptable = |e: &Entry| {
                CollateralUsed::new(String::new(), Source::Memory, e.dates, floor, now).acceptable()
            };
            let online = match &self.0.network {
                Network::Offline => {
                    if let Some(entry) = self.0.mem.get(&url).await {
                        if !acceptable(&entry) && !policy.keeps_failing() {
                            return Err(Failure::Unavailable(Unavailable::offline()));
                        }
                        return Ok((entry, Source::Memory));
                    }
                    if let Some(on_disk) = self.0.read_disk::<C>(&url, id) {
                        let ok = acceptable(&on_disk);
                        if !ok && !policy.keeps_failing() {
                            return Err(Failure::Unavailable(Unavailable::offline()));
                        }
                        if ok || policy == LookupPolicy::Standard {
                            return Ok(self.0.insert_disk_if_newer(url, on_disk).await);
                        }
                        return Ok((on_disk, Source::Disk));
                    }
                    return Err(Failure::Unavailable(Unavailable::offline()));
                }
                Network::Online(online) => online.as_ref(),
            };
            match self.0.mem.get(&url).await {
                Some(entry) if online.due(&entry, now, RefreshTrigger::Scheduled) => {
                    if acceptable(&entry) && self.0.refresh_later::<C>(&entry, &url, id, now) {
                        return Ok((entry, Source::Memory));
                    }
                    match policy {
                        LookupPolicy::CachedOnly => {
                            return Err(Failure::Unavailable(Unavailable::offline()));
                        }
                        LookupPolicy::CachedKeepFailing => return Ok((entry, Source::Memory)),
                        LookupPolicy::Standard => {}
                    }
                    match self
                        .0
                        .refresh::<C>(online, &url, id, RefreshTrigger::Scheduled, now)
                        .await
                    {
                        RefreshOutcome::Replaced(new) => {
                            let origin = new.origin;
                            Ok((new, origin))
                        }
                        RefreshOutcome::Kept(kept) => Ok((kept, Source::Memory)),
                        RefreshOutcome::Failed { kept, .. } => {
                            Ok((kept.unwrap_or(entry), Source::Memory))
                        }
                    }
                }
                Some(entry) => Ok((entry, Source::Memory)),
                None => match policy {
                    LookupPolicy::CachedOnly | LookupPolicy::CachedKeepFailing => {
                        if let Some(on_disk) = self.0.read_disk::<C>(&url, id) {
                            if acceptable(&on_disk) {
                                return Ok(self.0.insert_disk_if_newer(url, on_disk).await);
                            }
                            if policy.keeps_failing() {
                                // Keep failing disk copies out of mem so online lookups still refetch.
                                return Ok((on_disk, Source::Disk));
                            }
                        }
                        if let Some((at, f @ Failure::NotPublished(_))) =
                            online.failed.get(&url).await
                        {
                            if at.elapsed() < online.recheck {
                                return Err(f);
                            }
                        }
                        Err(Failure::Unavailable(Unavailable::offline()))
                    }
                    LookupPolicy::Standard => {
                        if let Some(on_disk) = self
                            .0
                            .read_disk::<C>(&url, id)
                            .filter(|e| e.dates.current(now))
                        {
                            return Ok(self.0.insert_disk_if_newer(url, on_disk).await);
                        }
                        let _waiting = online.slot(&url, SlotKind::Waiter)?;
                        let loaded = self
                            .0
                            .mem
                            .try_get_with(url.clone(), self.0.load::<C>(online, &url, id, now));
                        loaded
                            .await
                            .map(|e| (e.clone(), e.origin))
                            .map_err(|e| (*e).clone())
                    }
                },
            }
        }
    }
}

#[cfg(all(test, feature = "tdx", not(target_arch = "wasm32")))]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::native::RefreshSchedule;
    use super::*;
    use crate::collateral::{PckCa, PckCrl, QeIdentity, Source, TcbInfo};
    use crate::context::Context;
    use crate::testing::{raw, NOW};

    /// One scripted response: status, extra headers, body.
    type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

    /// A vendor on localhost that answers each request with the next scripted
    /// reply (repeating the last), after `delay`, and counts requests.
    struct Vendor {
        base: String,
        hits: Arc<AtomicUsize>,
    }

    async fn vendor(replies: Vec<Reply>, delay: Duration) -> Vendor {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let replies = replies.clone();
                let counter = counter.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0; 8192];
                    let _ = sock.read(&mut buf).await;
                    counter.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let (status, headers, body) = {
                        let mut q = replies.lock().unwrap();
                        if q.len() > 1 {
                            q.pop_front().unwrap()
                        } else {
                            q.front().cloned().unwrap()
                        }
                    };
                    let mut head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    for (k, v) in headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    head.push_str("\r\n");
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });
        Vendor { base, hits }
    }

    const CHAIN: &str = "2026-10-14/tcb_signing_chain.pem";

    /// A PCS reply for a TCB Info or QE Identity fixture: body plus its
    /// issuer chain header.
    fn pcs(file: &str) -> Reply {
        let (body, chain) = raw(file, Some(CHAIN));
        let header = chain.unwrap().replace('\n', "%0A").replace(' ', "%20");
        (
            200,
            vec![
                ("TCB-Info-Issuer-Chain", header.clone()),
                ("SGX-Enclave-Identity-Issuer-Chain", header),
            ],
            body,
        )
    }

    fn status(code: u16, headers: Vec<(&'static str, String)>) -> Reply {
        (code, headers, Vec::new())
    }

    const FMSPC: crate::collateral::Fmspc = [0x70, 0xa0, 0x6d, 0x07, 0x00, 0x00];

    /// TCB Info for [`FMSPC`]: its version and source.
    async fn tcb_info(ctx: &Context, now: i64) -> Result<(Option<u64>, Source)> {
        let (_, used) = ctx.store().get::<TcbInfo>(&FMSPC, now).await?;
        Ok((used.version, used.from))
    }

    async fn qe_identity(ctx: &Context) -> Result<(Option<u64>, Source)> {
        let (_, used) = ctx.store().get::<QeIdentity>(&(), NOW).await?;
        Ok((used.version, used.from))
    }

    fn tcb_info_url() -> String {
        TcbInfo::url(&FMSPC)
    }

    /// A store fetching from `v` that may ask it about a piece any time.
    fn ctx(v: &Vendor) -> Context {
        Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::ZERO)
    }

    #[test]
    fn refresh_is_random_in_the_last_quarter_and_a_day_before_next_update() {
        let day = 24 * 3600;
        let dates = Dates::window(0, 40 * day, None);
        let times: Vec<i64> = (0..50)
            .map(|_| match RefreshSchedule::for_dates(&dates) {
                RefreshSchedule::At(at) => at,
                RefreshSchedule::Periodic => panic!("bounded dates must schedule a timestamp"),
            })
            .collect();
        assert!(times.iter().all(|t| (30 * day..39 * day).contains(t)));
        assert!(times.iter().any(|t| *t != times[0]));
        assert_eq!(
            RefreshSchedule::for_dates(&Dates::window(0, 2 * day, None)),
            RefreshSchedule::At(day)
        );
        assert_eq!(
            RefreshSchedule::for_dates(&Dates::default()),
            RefreshSchedule::Periodic
        );
    }

    #[test]
    fn refresh_schedule_periodic_is_due_only_at_max_age() {
        let max_age = Duration::from_secs(3600);
        assert!(!RefreshSchedule::Periodic.is_due(
            i64::MAX,
            max_age - Duration::from_secs(1),
            max_age
        ));
        assert!(RefreshSchedule::Periodic.is_due(0, max_age, max_age));
    }

    #[test]
    fn host_pause_transitions_monotonically_and_recovers_after_expiry() {
        let base = Instant::now();
        let mut pause = native::HostPause::Active;
        assert!(pause.check(base).is_ok());

        assert_eq!(pause.pause_for(Duration::ZERO, base), Duration::ZERO);
        assert_eq!(pause, native::HostPause::Active);

        assert_eq!(
            pause.pause_for(Duration::from_secs(10), base),
            Duration::from_secs(10)
        );
        assert!(pause.check(base + Duration::from_secs(5)).is_err());

        assert_eq!(
            pause.pause_for(Duration::from_secs(2), base + Duration::from_secs(5)),
            Duration::from_secs(5)
        );
        assert!(pause.check(base + Duration::from_secs(9)).is_err());

        assert!(pause.check(base + Duration::from_secs(10)).is_ok());
        assert_eq!(pause, native::HostPause::Active);
    }

    #[test]
    fn rate_window_caps_and_resets_after_one_second() {
        let base = Instant::now();
        let mut window = native::RateWindow::Idle;

        assert!(window.admit(2, "capped", base).is_ok());
        assert!(window
            .admit(2, "capped", base + Duration::from_millis(500))
            .is_ok());
        assert!(window
            .admit(2, "capped", base + Duration::from_millis(999))
            .is_err());
        assert!(window
            .admit(2, "capped", base + Duration::from_secs(1))
            .is_ok());
    }

    #[tokio::test]
    async fn a_vendor_that_says_wait_is_left_alone_for_every_piece() {
        let v = vendor(vec![status(429, vec![])], Duration::ZERO).await;
        let ctx = Context::new().with_test_vendor(&v.base);
        for i in 0..20u8 {
            let err = ctx
                .store()
                .get::<TcbInfo>(&[0, 0, 0, 0, 0, i], NOW)
                .await
                .err()
                .unwrap();
            assert!(err.is_retryable(), "{err}");
        }
        // The first piece: one try and its retry.
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cached_refusals_keep_their_classification_and_do_not_spend_cold_budget() {
        let v = vendor(vec![status(404, vec![])], Duration::ZERO).await;
        let ctx = Context::new().with_test_vendor(&v.base);
        for _ in 0..30 {
            let err = ctx
                .store()
                .get::<TcbInfo>(&[0; 6], NOW)
                .await
                .err()
                .unwrap();
            assert!(!err.is_retryable());
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
        let err = ctx
            .store()
            .get::<TcbInfo>(&[1; 6], NOW)
            .await
            .err()
            .unwrap();
        assert!(!err.is_retryable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn zero_retry_after_still_holds_an_outage() {
        let v = vendor(
            vec![status(503, vec![("Retry-After", "0".into())])],
            Duration::ZERO,
        )
        .await;
        let ctx = Context::new().with_upstream(&v.base).unwrap();
        assert!(tcb_info(&ctx, NOW).await.is_err());
        let hits = v.hits.load(Ordering::SeqCst);
        assert!(hits > 0);
        for _ in 0..20 {
            assert!(tcb_info(&ctx, NOW).await.is_err());
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), hits);
    }

    #[tokio::test]
    async fn an_upstream_cache_outage_does_not_pause_other_pieces() {
        let v = vendor(
            vec![
                status(503, vec![]),
                status(503, vec![]),
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let ctx = Context::new().with_upstream(&v.base).unwrap();
        assert!(ctx
            .store()
            .get::<TcbInfo>(&[0; 6], NOW)
            .await
            .err()
            .unwrap()
            .is_retryable());
        assert!(tcb_info(&ctx, NOW).await.is_ok());
        assert_eq!(v.hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn new_pieces_are_fetched_from_one_vendor_host_at_a_bounded_rate() {
        let v = vendor(vec![status(404, vec![])], Duration::ZERO).await;
        let ctx = ctx(&v);
        let gets = (0..30u8).map(|i| {
            let ctx = &ctx;
            async move { ctx.store().get::<TcbInfo>(&[0, 0, 0, 0, 1, i], NOW).await }
        });
        let refused = futures_util::future::join_all(gets)
            .await
            .into_iter()
            .filter(|r| r.as_ref().is_err_and(|e| !e.is_retryable()))
            .count();
        let limit = native::COLD_PER_SECOND as usize;
        assert_eq!((refused, v.hits.load(Ordering::SeqCst)), (limit, limit));
    }

    #[tokio::test]
    async fn concurrent_misses_fetch_once_then_memory_serves() {
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::from_millis(200),
        )
        .await;
        let ctx = ctx(&v);
        let gets = (0..100).map(|_| tcb_info(&ctx, NOW));
        for doc in futures_util::future::join_all(gets).await {
            assert_eq!(doc.unwrap().0, Some(20));
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().1, Source::Memory);
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_piece_past_next_update_is_refetched_and_a_failed_refetch_keeps_it() {
        let v = vendor(
            vec![
                pcs("2026-10-14/td_qe_identity_2026-03-16_eval18_expired.json"),
                status(503, vec![]),
                status(503, vec![]),
                pcs("2026-10-14/td_qe_identity.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let ctx = ctx(&v);
        let old = qe_identity(&ctx).await.unwrap();
        assert_eq!(old.0, Some(18));
        // Past nextUpdate: refetched, the vendor fails (two tries), the
        // old copy is served.
        let kept = qe_identity(&ctx).await.unwrap();
        assert_eq!((kept.0, kept.1), (Some(18), Source::Memory));
        assert_eq!(v.hits.load(Ordering::SeqCst), 3);
        // Still due: refetched again, and replaced.
        let new = qe_identity(&ctx).await.unwrap();
        assert_eq!((new.0, new.1), (Some(20), Source::Vendor));
    }

    #[tokio::test]
    async fn an_older_copy_never_replaces_a_newer_one() {
        let v = vendor(
            vec![
                pcs("2026-10-14/tcb_info_70a06d070000_early.json"),
                pcs("2026-10-14/tcb_info_70a06d070000_eval21.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let ctx = ctx(&v);
        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().0, Some(22));
        ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().0, Some(22));
    }

    #[tokio::test]
    async fn a_bad_signature_is_refused_and_does_not_replace_a_good_copy() {
        let mut bad = pcs("2026-10-14/tcb_info_70a06d070000.json");
        bad.2 = String::from_utf8(bad.2)
            .unwrap()
            .replacen("\"UpToDate\"", "\"OutOfDate\"", 1)
            .into_bytes();
        let v = vendor(vec![bad.clone()], Duration::ZERO).await;
        let err = tcb_info(&ctx(&v), NOW).await.err().unwrap();
        assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
        assert!(!err.is_retryable());

        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json"), bad],
            Duration::ZERO,
        )
        .await;
        let ctx = ctx(&v);
        tcb_info(&ctx, NOW).await.unwrap();
        assert!(ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.is_err());
        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().0, Some(20));
    }

    #[tokio::test]
    async fn not_found_is_not_retried_and_5xx_is() {
        for (code, hits) in [(404, 1), (410, 1), (503, 2), (500, 2), (408, 2), (403, 1)] {
            let v = vendor(vec![status(code, vec![])], Duration::ZERO).await;
            let err = qe_identity(&ctx(&v)).await.err().unwrap();
            assert!(err.is_retryable(), "{code}: {err}");
            assert_eq!(v.hits.load(Ordering::SeqCst), hits, "{code}");
        }
    }

    #[tokio::test]
    async fn a_piece_the_evidence_names_and_the_vendor_does_not_know_is_refused() {
        for code in [404, 410] {
            let v = vendor(vec![status(code, vec![])], Duration::ZERO).await;
            let err = tcb_info(&ctx(&v), NOW).await.err().unwrap();
            assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
        }
        #[cfg(feature = "snp")]
        for code in [400, 404] {
            let v = vendor(vec![status(code, vec![])], Duration::ZERO).await;
            let err = vcek(&ctx(&v)).await.err().unwrap();
            assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
            assert_eq!(v.hits.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn a_not_found_from_a_cache_is_retryable_and_cache_answers_say_cache() {
        for code in [400, 404, 410] {
            let v = vendor(vec![status(code, vec![])], Duration::ZERO).await;
            let cache = Context::new().with_upstream(&v.base).unwrap();
            let err = tcb_info(&cache, NOW).await.err().unwrap();
            assert!(err.is_retryable(), "{code}: {err}");
        }
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::ZERO,
        )
        .await;
        let cache = Context::new().with_upstream(&v.base).unwrap();
        assert_eq!(tcb_info(&cache, NOW).await.unwrap().1, Source::Cache);
    }

    #[tokio::test]
    async fn a_piece_the_evidence_does_not_name_is_asked_for_again_after_a_404() {
        let v = vendor(vec![status(404, vec![])], Duration::ZERO).await;
        let ctx = ctx(&v).with_recheck(Duration::from_secs(300));
        for _ in 0..2 {
            assert!(qe_identity(&ctx).await.err().unwrap().is_retryable());
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[cfg(feature = "snp")]
    #[tokio::test]
    async fn the_vendor_is_asked_about_an_unpublished_piece_once_per_recheck() {
        let v = vendor(vec![status(404, vec![])], Duration::ZERO).await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::from_secs(300));
        for _ in 0..2 {
            let err = vcek(&ctx).await.err().unwrap();
            assert!(matches!(err, AttestationError::CertChainError(_)), "{err}");
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
        let ctx = ctx.with_recheck(Duration::ZERO);
        vcek(&ctx).await.err().unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_short_retry_after_is_waited_out_and_a_long_one_returned() {
        let v = vendor(
            vec![
                status(429, vec![("Retry-After", "1".into())]),
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let start = Instant::now();
        tcb_info(&ctx(&v), NOW).await.unwrap();
        assert!(start.elapsed() >= Duration::from_secs(1));

        let v = vendor(
            vec![status(429, vec![("Retry-After", "120".into())])],
            Duration::ZERO,
        )
        .await;
        let err = tcb_info(&ctx(&v), NOW).await.err().unwrap();
        assert_eq!(err.retry_after(), Some(120));
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_hung_vendor_is_unavailable_after_two_tries_in_about_ten_seconds() {
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::from_secs(60),
        )
        .await;
        let start = Instant::now();
        let err = tcb_info(&ctx(&v), NOW).await.err().unwrap();
        let took = start.elapsed();
        assert!(err.is_retryable(), "{err}");
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
        assert!(
            took >= Duration::from_secs(10) && took < Duration::from_secs(12),
            "{took:?}"
        );
    }

    #[tokio::test]
    async fn callers_waiting_for_one_hung_piece_are_bounded_and_a_current_disk_copy_is_served() {
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::from_secs(60),
        )
        .await;
        let (dir, url) = (tempfile::tempdir().unwrap(), QeIdentity::url(&()));
        let (body, chain) = raw("2026-10-14/td_qe_identity.json", Some(CHAIN));
        crate::collateral::save_to_cache_dir(dir.path(), &url, &body, chain.as_deref());
        let ctx = Arc::new(ctx(&v).with_cache_dir(dir.path()));
        let n = native::WAITERS_PER_HOST + 44;
        let gets: Vec<_> = (0..n)
            .map(|_| {
                let ctx = ctx.clone();
                tokio::spawn(async move { tcb_info(&ctx, NOW).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The host's waiter slots are taken; the rest fail at once.
        let refused = gets.iter().filter(|g| g.is_finished()).count();
        assert_eq!(refused, 44);
        for get in gets.into_iter().filter(|g| g.is_finished()) {
            assert!(get.await.unwrap().unwrap_err().is_retryable());
        }
        // A current disk copy of a piece from the same host is still served.
        assert_eq!(qe_identity(&ctx).await.unwrap().1, Source::Disk);
        // With the host's request slots taken, a fetch is refused unsent.
        let (ctx, url) = (self::ctx(&v), tcb_info_url());
        let online = ctx.store().native().unwrap().fetcher().unwrap();
        let _taken: Vec<_> = (0..native::IN_FLIGHT_PER_HOST)
            .map(|_| online.slot(&url, native::SlotKind::InFlight).ok().unwrap())
            .collect();
        assert!(tcb_info(&ctx, NOW).await.err().unwrap().is_retryable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn attaching_keeps_partial_collateral_after_the_vendor_retry() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let quote = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/test_data/tdx_quote_00a06d080000.dat"
        ))
        .unwrap();
        let evidence = serde_json::to_vec(&serde_json::json!({
            "platform": "tdx",
            "evidence": { "quote": STANDARD.encode(quote) },
        }))
        .unwrap();
        let qe = QeIdentity::url(&());
        let held: Vec<_> = crate::testing::intel()
            .into_iter()
            .filter(|(url, ..)| *url != qe)
            .collect();
        let attach = |v: &Vendor| {
            let attester = crate::Verifier::new(ctx(v).with_held(held.clone()).at(NOW).unwrap());
            let evidence = evidence.clone();
            async move {
                let with = attester.attach_collateral(&evidence, &[]).await.unwrap();
                serde_json::from_slice::<crate::AttestationEvidence>(&with)
                    .unwrap()
                    .collateral
                    .into_iter()
                    .map(|c| c.url)
                    .collect::<Vec<_>>()
            }
        };
        let busy = || status(429, vec![("Retry-After", "1".into())]);

        let v = vendor(
            vec![busy(), pcs("2026-10-14/td_qe_identity.json")],
            Duration::ZERO,
        )
        .await;
        assert!(attach(&v).await.contains(&qe));
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);

        let v = vendor(vec![busy()], Duration::ZERO).await;
        let urls = attach(&v).await;
        assert!(!urls.is_empty() && !urls.contains(&qe), "{urls:?}");
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_short_retry_after_is_honoured_once_then_returned() {
        let v = vendor(
            vec![status(429, vec![("Retry-After", "1".into())])],
            Duration::ZERO,
        )
        .await;
        let err = tcb_info(&ctx(&v), NOW).await.err().unwrap();
        assert_eq!(err.retry_after(), Some(1));
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    /// The single file the store keeps `dir`'s one piece in.
    fn only_file(dir: &std::path::Path) -> std::path::PathBuf {
        let files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "one file per piece, no temporary files");
        files[0].clone()
    }

    fn offline(dir: &std::path::Path) -> Context {
        Context::offline().with_cache_dir(dir)
    }

    #[tokio::test]
    async fn the_disk_copy_survives_a_restart_and_a_corrupt_one_is_refetched() {
        let dir = tempfile::tempdir().unwrap();
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::ZERO,
        )
        .await;
        let online = || ctx(&v).with_cache_dir(dir.path());
        tcb_info(&online(), NOW).await.unwrap();
        let doc = tcb_info(&offline(dir.path()), NOW).await.unwrap();
        assert_eq!((doc.0, doc.1), (Some(20), Source::Disk));

        let file = only_file(dir.path());
        let good = std::fs::read(&file).unwrap();
        for corrupt in [
            good[..good.len() / 2].to_vec(),
            String::from_utf8(good.clone())
                .unwrap()
                .replacen("\"body\":\"", "\"body\":\"AAAA", 1)
                .into_bytes(),
            vec![b' '; 9 << 20],
        ] {
            std::fs::write(&file, corrupt).unwrap();
            let err = tcb_info(&offline(dir.path()), NOW).await.err().unwrap();
            assert!(err.is_retryable(), "{err}");
        }
        let doc = tcb_info(&online(), NOW).await.unwrap();
        assert_eq!(doc.1, Source::Vendor);
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
        assert_eq!(std::fs::read(only_file(dir.path())).unwrap(), good);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_cache_dir_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("attestation");
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::ZERO,
        )
        .await;
        tcb_info(&ctx(&v).with_cache_dir(&dir), NOW).await.unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&only_file(&dir)), 0o600);

        let open = parent.path().join("existing");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        tcb_info(&ctx(&v).with_cache_dir(&open), NOW).await.unwrap();
        assert_eq!(mode(&open), 0o755);
        assert_eq!(mode(&only_file(&open)), 0o600);
    }

    #[tokio::test]
    async fn a_current_disk_copy_is_served_without_asking_the_vendor() {
        let dir = tempfile::tempdir().unwrap();
        let (body, chain) = raw("2026-10-14/tcb_info_70a06d070000.json", Some(CHAIN));
        crate::collateral::save_to_cache_dir(dir.path(), &tcb_info_url(), &body, chain.as_deref());
        let v = vendor(vec![status(503, vec![])], Duration::ZERO).await;
        let doc = tcb_info(&ctx(&v).with_cache_dir(dir.path()), NOW)
            .await
            .unwrap();
        assert_eq!(doc.1, Source::Disk);
        assert_eq!(v.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_stale_disk_copy_is_served_when_the_vendor_fails() {
        let dir = tempfile::tempdir().unwrap();
        let expired = "2026-10-14/td_qe_identity_2026-03-16_eval18_expired.json";
        let (body, chain) = raw(expired, Some(CHAIN));
        let url = QeIdentity::url(&());
        crate::collateral::save_to_cache_dir(dir.path(), &url, &body, chain.as_deref());
        let v = vendor(vec![status(503, vec![])], Duration::ZERO).await;
        let doc = qe_identity(&ctx(&v).with_cache_dir(dir.path()))
            .await
            .unwrap();
        assert_eq!((doc.0, doc.1), (Some(18), Source::Disk));
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
        // Offline, an expired disk copy is a miss, and memory keeps nothing.
        let disk = ctx(&v).with_cache_dir(dir.path());
        let store = disk.store();
        let view = store.view(&VersionFloors::default(), LookupPolicy::CachedOnly);
        let missed = view.get::<QeIdentity>(&(), NOW).await.err().unwrap();
        assert!(missed.is_retryable() && !store.holds(&url));
    }

    #[cfg(feature = "nvidia-gpu")]
    #[tokio::test]
    async fn only_a_429_or_503_pauses_nras_and_posts_per_second_are_capped() {
        let request = crate::platforms::nvidia_gpu::NrasRequest {
            nonce: String::new(),
            evidence_list: Vec::new(),
            arch: crate::types::NvidiaGpuArch::Hopper,
            claims_version: "2.0".into(),
        };
        let nras = |v: &Vendor| {
            let url = format!("{}/v3/attest/gpu", v.base);
            Context::new().with_nras_urls(url.clone(), url).unwrap()
        };
        // Two POSTs each: a pause stops the second.
        for (code, posts) in [(500, 2), (502, 2), (429, 1), (503, 1)] {
            let v = vendor(vec![status(code, vec![])], Duration::ZERO).await;
            let ctx = nras(&v);
            for _ in 0..2 {
                let refused = ctx.store().nras_attest(&request).await.unwrap_err();
                assert!(refused.is_retryable());
            }
            assert_eq!(v.hits.load(Ordering::SeqCst), posts, "{code}");
        }
        // POSTs past NRAS_PER_SECOND are not sent. They count against NRAS's
        // own budget, not the new pieces a second: the key set is still fetched.
        let (jwks, _) = raw("2026-10-14/nras_jwks.json", None);
        let per_second = native::NRAS_PER_SECOND as usize;
        let mut replies = vec![(200, vec![], b"[]".to_vec()); per_second];
        replies.push((200, vec![], jwks));
        let v = vendor(replies, Duration::ZERO).await;
        let ctx = nras(&v);
        for _ in 0..per_second {
            ctx.store().nras_attest(&request).await.unwrap();
        }
        assert!(ctx.store().nras_attest(&request).await.is_err());
        assert_eq!(v.hits.load(Ordering::SeqCst), per_second);
        let url = ctx.store().nras_jwks_url().unwrap();
        let jwks = ctx.store().get::<crate::collateral::NrasJwks>(&url, NOW);
        assert!(jwks.await.is_ok());
    }

    #[tokio::test]
    async fn a_piece_due_for_refresh_is_served_while_one_refresh_runs() {
        let v = vendor(
            vec![
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
                pcs("2026-10-14/tcb_info_70a06d070000_early.json"),
            ],
            Duration::from_millis(500),
        )
        .await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::from_secs(2));
        tcb_info(&ctx, NOW).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2100)).await;
        // A day before nextUpdate: due for refresh, still current.
        let (info, _) = ctx.store().get::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        let ending = info.next_update - 3600;
        let start = Instant::now();
        let gets = (0..20).map(|_| tcb_info(&ctx, ending));
        for doc in futures_util::future::join_all(gets).await {
            assert_eq!(doc.unwrap(), (Some(20), Source::Memory));
        }
        assert!(start.elapsed() < Duration::from_millis(200));
        let metrics = tokio::runtime::Handle::current().metrics();
        assert!(metrics.num_alive_tasks() < 10, "one refresh task");
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(tcb_info(&ctx, ending).await.unwrap().0, Some(22));
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_piece_in_memory_is_reused_only_for_the_id_it_was_verified_for() {
        let other = [0, 0xa0, 0x6d, 0x08, 0, 0];
        let ctx = Context::offline();
        let store = ctx.store();
        // The piece for FMSPC at its own URL, and at the URL of `other`.
        for url in [tcb_info_url(), TcbInfo::url(&other)] {
            let (body, chain) = raw("2026-10-14/tcb_info_70a06d070000.json", Some(CHAIN));
            store.keep::<TcbInfo>(&FMSPC, (url, body, chain)).await;
        }
        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().1, Source::Memory);
        assert!(store.get::<TcbInfo>(&other, NOW).await.is_err());
    }

    #[tokio::test]
    async fn a_forced_refresh_respects_the_recheck_interval() {
        let v = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::ZERO,
        )
        .await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::from_secs(300));
        tcb_info(&ctx, NOW).await.unwrap();
        for _ in 0..5 {
            ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "nvidia-gpu")]
    #[tokio::test]
    async fn a_token_under_a_key_not_yet_published_is_retryable() {
        use crate::types::{
            NvidiaGpuArch, NvidiaGpuDeviceEvidence, NvidiaGpuEvidenceBundle, NvidiaGpuParams,
        };
        use base64::Engine;
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"kid":"next"}"#);
        let eat = serde_json::json!([["JWT", format!("{header}.e30.sig")], {}]);
        let (jwks, _) = raw("2026-10-14/nras_jwks.json", None);
        let v = vendor(
            vec![
                (200, vec![], eat.to_string().into_bytes()),
                (200, vec![], jwks),
            ],
            Duration::ZERO,
        )
        .await;
        let nras = format!("{}/v3/attest/gpu", v.base);
        let ctx = Context::new()
            .with_nras_urls(nras.clone(), nras)
            .unwrap()
            .with_recheck(Duration::from_secs(300));
        let bundle = NvidiaGpuEvidenceBundle {
            devices: vec![NvidiaGpuDeviceEvidence {
                arch: NvidiaGpuArch::Hopper,
                uuid: "GPU-0".into(),
                evidence_b64: String::new(),
                cert_chain_b64: String::new(),
            }],
            binding: Default::default(),
        };
        let params = NvidiaGpuParams {
            user_nonce: Some(vec![7; 32]),
            ..Default::default()
        };
        let err = crate::platforms::nvidia_gpu::gather_bundle(&bundle, &params, ctx.store(), NOW)
            .await
            .err()
            .unwrap();
        assert!(err.is_retryable(), "{err}");
    }

    #[cfg(feature = "snp")]
    async fn vcek(ctx: &Context) -> Result<(crate::collateral::Vcek, CollateralUsed)> {
        let chip_id: [u8; 64] = hex::decode(
            "b5f9a4c8280e63c97d288db6648577dc2b848884aa682d7a227ba40e50deb2b0\
             d112b599d87aaccda78d06f4254b1e81c4d953ef3c699db39d4e06013e9fa4ce",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let tcb = crate::types::SnpTcb {
            bootloader: 10,
            tee: 0,
            snp: 27,
            microcode: 28,
            fmc: None,
        };
        let genoa = crate::types::ProcessorGeneration::Genoa;
        ctx.store().get(&(genoa, chip_id, tcb), NOW).await
    }

    #[tokio::test]
    async fn an_attached_piece_that_does_not_pass_is_replaced_by_a_fetched_one() {
        let expired = raw(
            "2026-10-14/td_qe_identity_2026-03-16_eval18_expired.json",
            Some(CHAIN),
        );
        let attached = || {
            vec![AttachedCollateral {
                url: QeIdentity::url(&()),
                body: expired.0.clone(),
                issuer_chain: expired.1.clone(),
            }]
        };
        let floors = VersionFloors::default();

        let v = vendor(vec![pcs("2026-10-14/td_qe_identity.json")], Duration::ZERO).await;
        let view = ctx(&v)
            .store()
            .view_with_attached(&attached(), &floors, LookupPolicy::Standard)
            .unwrap();
        let (_, used) = view.get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!((used.version, used.from), (Some(20), Source::Vendor));
        assert!(used.acceptable());

        let v = vendor(vec![status(503, vec![])], Duration::ZERO).await;
        let view = ctx(&v)
            .store()
            .view_with_attached(&attached(), &floors, LookupPolicy::Standard)
            .unwrap();
        let (_, used) = view.get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!((used.version, used.from), (Some(18), Source::Attached));
        assert!(!used.acceptable());
        let view = ctx(&v)
            .store()
            .view_with_attached(&attached(), &floors, LookupPolicy::CachedOnly)
            .unwrap();
        let missed = view.get::<QeIdentity>(&(), NOW).await.err().unwrap();
        assert!(missed.is_retryable());
    }

    #[tokio::test]
    async fn offline_without_a_copy_is_retryable_unavailable() {
        let err = Context::offline()
            .store()
            .get::<PckCrl>(&PckCa::Platform, NOW)
            .await
            .err()
            .unwrap();
        assert!(err.is_retryable(), "{err}");
        assert_eq!(err.retry_after(), None);
    }

    #[tokio::test]
    async fn only_a_held_only_store_records_what_it_was_missing() {
        let held = Context::held([]);
        for _ in 0..3 {
            let _ = tcb_info(&held, NOW).await;
        }
        assert_eq!(held.store().missing(), vec![tcb_info_url()]);
        let native = Context::offline();
        let _ = tcb_info(&native, NOW).await;
        assert!(native.store().missing().is_empty());
    }

    #[test]
    fn attached_view_shares_carried_issuer_chain_allocation() {
        let attached = vec![
            AttachedCollateral {
                url: "https://example.invalid/a".into(),
                body: vec![1],
                issuer_chain: Some("CHAIN-PEM".into()),
            },
            AttachedCollateral {
                url: "https://example.invalid/b".into(),
                body: vec![2],
                issuer_chain: None,
            },
        ];
        let view = Store::held_only()
            .view_with_attached(&attached, &VersionFloors::default(), LookupPolicy::Standard)
            .unwrap();
        let chain_a = view.view.attached["https://example.invalid/a"]
            .1
            .as_ref()
            .unwrap();
        let chain_b = view.view.attached["https://example.invalid/b"]
            .1
            .as_ref()
            .unwrap();
        assert!(Arc::ptr_eq(chain_a, chain_b));
        assert_eq!(chain_b.as_ref(), "CHAIN-PEM");
    }

    #[tokio::test]
    async fn offline_context_serves_stale_and_expired_disk_copies_into_memory() {
        let dir = tempfile::tempdir().unwrap();
        let (body, chain) = raw("2026-10-14/td_qe_identity.json", Some(CHAIN));
        let url = QeIdentity::url(&());
        crate::collateral::save_to_cache_dir(dir.path(), &url, &body, chain.as_deref());

        let (qe, _) = offline(dir.path())
            .store()
            .get::<QeIdentity>(&(), NOW)
            .await
            .unwrap();
        let next = qe.dates().next_update.unwrap();

        let stale_at = next + 3600;
        let stale_ctx = offline(dir.path());
        let (_, used) = stale_ctx
            .store()
            .get::<QeIdentity>(&(), stale_at)
            .await
            .unwrap();
        assert_eq!(used.from, Source::Disk);
        assert!(!used.current && used.stale && used.acceptable());
        let (_, again) = stale_ctx
            .store()
            .get::<QeIdentity>(&(), stale_at)
            .await
            .unwrap();
        assert_eq!(again.from, Source::Memory);

        let expired_at = next + GRACE + 3600;
        let expired_ctx = offline(dir.path());
        let (_, first) = expired_ctx
            .store()
            .get::<QeIdentity>(&(), expired_at)
            .await
            .unwrap();
        assert_eq!(first.from, Source::Disk);
        assert!(!first.current && !first.stale && !first.acceptable());
        let (_, second) = expired_ctx
            .store()
            .get::<QeIdentity>(&(), expired_at)
            .await
            .unwrap();
        assert_eq!(second.from, Source::Memory);
    }

    #[tokio::test]
    async fn host_pause_expires_after_recheck_window() {
        let v = vendor(
            vec![
                status(429, vec![]),
                status(429, vec![]),
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::from_millis(500));
        assert!(ctx
            .store()
            .get::<TcbInfo>(&[0; 6], NOW)
            .await
            .unwrap_err()
            .is_retryable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
        assert!(ctx
            .store()
            .get::<TcbInfo>(&[1; 6], NOW)
            .await
            .unwrap_err()
            .is_retryable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);

        tokio::time::sleep(Duration::from_millis(650)).await;
        let (version, from) = tcb_info(&ctx, NOW).await.unwrap();
        assert_eq!((version, from), (Some(20), Source::Vendor));
        assert_eq!(v.hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn cold_rate_window_resets_after_one_second() {
        let v = vendor(vec![status(404, vec![])], Duration::ZERO).await;
        let ctx = ctx(&v);
        let limit = native::COLD_PER_SECOND;
        for i in 0..limit {
            let err = ctx
                .store()
                .get::<TcbInfo>(&[0, 0, 0, 0, 2, i as u8], NOW)
                .await
                .unwrap_err();
            assert!(!err.is_retryable());
        }
        assert_eq!(v.hits.load(Ordering::SeqCst), limit as usize);
        let capped = ctx
            .store()
            .get::<TcbInfo>(&[0, 0, 0, 0, 2, limit as u8], NOW)
            .await
            .unwrap_err();
        assert!(capped.is_retryable());
        assert_eq!(v.hits.load(Ordering::SeqCst), limit as usize);

        tokio::time::sleep(Duration::from_millis(1150)).await;
        let after = ctx
            .store()
            .get::<TcbInfo>(&[0, 0, 0, 0, 2, limit as u8 + 1], NOW)
            .await
            .unwrap_err();
        assert!(!after.is_retryable());
        assert_eq!(v.hits.load(Ordering::SeqCst), limit as usize + 1);
    }

    #[tokio::test]
    async fn a_forced_refresh_asks_the_vendor_for_a_copy_read_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let v = vendor(
            vec![
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
                pcs("2026-10-14/tcb_info_70a06d070000_early.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let process = || {
            Context::new()
                .with_test_vendor(&v.base)
                .with_cache_dir(dir.path())
                .with_recheck(Duration::from_secs(300))
        };
        assert_eq!(tcb_info(&process(), NOW).await.unwrap().0, Some(20));
        let next = process();
        assert_eq!(tcb_info(&next, NOW).await.unwrap().0, Some(20));
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
        next.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
        assert_eq!(tcb_info(&next, NOW).await.unwrap().0, Some(22));
        next.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_disk_copy_the_vendor_could_not_replace_is_asked_about_only_once() {
        let cases = [
            (
                pcs("2026-10-14/tcb_info_70a06d070000_early.json"),
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
                Some(22),
            ),
            (
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
                status(403, vec![]),
                Some(20),
            ),
        ];
        for (first, then, kept) in cases {
            let dir = tempfile::tempdir().unwrap();
            let v = vendor(vec![first, then], Duration::ZERO).await;
            let process = || {
                Context::new()
                    .with_test_vendor(&v.base)
                    .with_cache_dir(dir.path())
                    .with_recheck(Duration::from_secs(300))
            };
            assert_eq!(tcb_info(&process(), NOW).await.unwrap().0, kept);
            let next = process();
            assert_eq!(tcb_info(&next, NOW).await.unwrap().0, kept);
            let _ = next.store().refresh::<TcbInfo>(&FMSPC, NOW).await;
            assert_eq!(v.hits.load(Ordering::SeqCst), 2);
            next.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
            assert_eq!(v.hits.load(Ordering::SeqCst), 2);
            assert_eq!(tcb_info(&next, NOW).await.unwrap().0, kept);
        }
    }

    #[tokio::test]
    async fn refresh_persists_newer_to_disk_and_bumps_recheck_when_older() {
        let dir = tempfile::tempdir().unwrap();
        let v = vendor(
            vec![
                pcs("2026-10-14/tcb_info_70a06d070000.json"),
                pcs("2026-10-14/tcb_info_70a06d070000_early.json"),
                pcs("2026-10-14/tcb_info_70a06d070000_eval21.json"),
            ],
            Duration::ZERO,
        )
        .await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_cache_dir(dir.path())
            .with_recheck(Duration::from_millis(500));

        ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 0);
        assert!(Context::held([])
            .store()
            .refresh::<TcbInfo>(&FMSPC, NOW)
            .await
            .unwrap_err()
            .is_retryable());

        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().0, Some(20));
        tokio::time::sleep(Duration::from_millis(650)).await;
        ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(tcb_info(&ctx, NOW).await.unwrap().0, Some(22));
        assert_eq!(
            tcb_info(&offline(dir.path()), NOW).await.unwrap(),
            (Some(22), Source::Disk)
        );

        tokio::time::sleep(Duration::from_millis(650)).await;
        ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 3);
        ctx.store().refresh::<TcbInfo>(&FMSPC, NOW).await.unwrap();
        assert_eq!(v.hits.load(Ordering::SeqCst), 3);
        assert_eq!(
            tcb_info(&offline(dir.path()), NOW).await.unwrap(),
            (Some(22), Source::Disk)
        );
    }

    #[tokio::test]
    async fn refresh_on_absent_key_stores_only_on_success() {
        let failing = vendor(vec![status(503, vec![])], Duration::ZERO).await;
        let absent_ctx = self::ctx(&failing);
        let native = absent_ctx.store().native().unwrap();
        let outcome = native
            .refresh::<TcbInfo>(
                native.fetcher().unwrap(),
                &tcb_info_url(),
                &FMSPC,
                native::RefreshTrigger::Forced,
                NOW,
            )
            .await;
        assert!(matches!(
            outcome,
            native::RefreshOutcome::Failed { kept: None, .. }
        ));
        assert!(!absent_ctx.store().holds(&tcb_info_url()));

        let working = vendor(
            vec![pcs("2026-10-14/tcb_info_70a06d070000.json")],
            Duration::ZERO,
        )
        .await;
        let absent_ctx = self::ctx(&working);
        let native = absent_ctx.store().native().unwrap();
        let outcome = native
            .refresh::<TcbInfo>(
                native.fetcher().unwrap(),
                &tcb_info_url(),
                &FMSPC,
                native::RefreshTrigger::Forced,
                NOW,
            )
            .await;
        assert!(matches!(outcome, native::RefreshOutcome::Replaced(_)));
        assert!(absent_ctx.store().holds(&tcb_info_url()));
    }

    #[tokio::test]
    async fn cached_not_published_holds_on_offline_view() {
        let v = vendor(vec![status(404, vec![])], Duration::ZERO).await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::from_secs(300));
        let err = ctx.store().get::<TcbInfo>(&[0; 6], NOW).await.unwrap_err();
        assert!(matches!(err, AttestationError::CertChainError(_)));
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);

        let view = ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedOnly);
        let offline_err = view.get::<TcbInfo>(&[0; 6], NOW).await.unwrap_err();
        assert!(matches!(offline_err, AttestationError::CertChainError(_)));
        #[cfg(any(feature = "gcp-tdx", feature = "gcp-snp"))]
        assert!(view
            .get_if_published::<TcbInfo>(&[0; 6], NOW)
            .await
            .unwrap()
            .is_none());
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn offline_view_serves_expired_memory_copy_within_recheck() {
        let v = vendor(
            vec![pcs(
                "2026-10-14/td_qe_identity_2026-03-16_eval18_expired.json",
            )],
            Duration::ZERO,
        )
        .await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_recheck(Duration::from_secs(300));
        let (_, used) = ctx.store().get::<QeIdentity>(&(), NOW).await.unwrap();
        assert!(!used.acceptable());

        for policy in [LookupPolicy::CachedOnly, LookupPolicy::CachedKeepFailing] {
            let view = ctx.store().view(&VersionFloors::default(), policy);
            let (_, kept) = view.get::<QeIdentity>(&(), NOW).await.unwrap();
            assert_eq!((kept.version, kept.from), (Some(18), Source::Memory));
            assert!(!kept.acceptable());
        }
    }

    #[tokio::test]
    async fn offline_context_refresh_reports_unavailable() {
        let err = Context::offline()
            .store()
            .refresh::<TcbInfo>(&FMSPC, NOW)
            .await
            .unwrap_err();
        assert!(err.is_retryable(), "{err}");
    }

    #[tokio::test]
    async fn offline_keep_failing_keeps_expired_memory_copy_past_recheck() {
        let v = vendor(
            vec![pcs(
                "2026-10-14/td_qe_identity_2026-03-16_eval18_expired.json",
            )],
            Duration::ZERO,
        )
        .await;
        let ctx = self::ctx(&v);
        let (_, used) = ctx.store().get::<QeIdentity>(&(), NOW).await.unwrap();
        assert!(!used.acceptable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);

        let strict = ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedOnly);
        assert!(strict
            .get::<QeIdentity>(&(), NOW)
            .await
            .unwrap_err()
            .is_retryable());

        let keep = ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedKeepFailing);
        let (_, kept) = keep.get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!((kept.version, kept.from), (Some(18), Source::Memory));
        assert!(!kept.acceptable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn offline_keep_failing_keeps_below_floor_memory_copy_past_recheck() {
        let v = vendor(vec![pcs("2026-10-14/td_qe_identity.json")], Duration::ZERO).await;
        let ctx = self::ctx(&v);
        let (qe, _) = ctx.store().get::<QeIdentity>(&(), NOW).await.unwrap();
        let due_at = qe.dates().next_update.unwrap() - 3600;
        let raised = VersionFloors {
            intel_qe_identity: 21,
            ..VersionFloors::default()
        };

        let strict = ctx.store().view(&raised, LookupPolicy::CachedOnly);
        assert!(strict
            .get::<QeIdentity>(&(), due_at)
            .await
            .unwrap_err()
            .is_retryable());

        let keep = ctx.store().view(&raised, LookupPolicy::CachedKeepFailing);
        let (_, kept) = keep.get::<QeIdentity>(&(), due_at).await.unwrap();
        assert_eq!((kept.version, kept.from), (Some(20), Source::Memory));
        assert!(!kept.acceptable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn offline_keep_failing_keeps_expired_disk_copy_without_caching_it_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let (body, chain) = raw(
            "2026-10-14/td_qe_identity_2026-03-16_eval18_expired.json",
            Some(CHAIN),
        );
        let url = QeIdentity::url(&());
        crate::collateral::save_to_cache_dir(dir.path(), &url, &body, chain.as_deref());

        let v = vendor(vec![pcs("2026-10-14/td_qe_identity.json")], Duration::ZERO).await;
        let ctx = Context::new()
            .with_test_vendor(&v.base)
            .with_cache_dir(dir.path())
            .with_recheck(Duration::from_secs(300));

        let strict = ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedOnly);
        assert!(strict
            .get::<QeIdentity>(&(), NOW)
            .await
            .unwrap_err()
            .is_retryable());
        assert!(!ctx.store().holds(&url));

        let keep = ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedKeepFailing);
        let (_, kept) = keep.get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!((kept.version, kept.from), (Some(18), Source::Disk));
        assert!(!kept.acceptable());
        assert!(!ctx.store().holds(&url));
        assert_eq!(v.hits.load(Ordering::SeqCst), 0);

        let offline_ctx = offline(dir.path());
        let offline_strict = offline_ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedOnly);
        assert!(offline_strict
            .get::<QeIdentity>(&(), NOW)
            .await
            .unwrap_err()
            .is_retryable());
        let offline_keep = offline_ctx
            .store()
            .view(&VersionFloors::default(), LookupPolicy::CachedKeepFailing);
        let (_, offline_kept) = offline_keep.get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!(
            (offline_kept.version, offline_kept.from),
            (Some(18), Source::Disk)
        );
        assert!(!offline_kept.acceptable());
        assert!(!offline_ctx.store().holds(&url));

        let (_, offline_loaded) = offline_ctx
            .store()
            .get::<QeIdentity>(&(), NOW)
            .await
            .unwrap();
        assert_eq!(
            (offline_loaded.version, offline_loaded.from),
            (Some(18), Source::Disk)
        );
        assert!(offline_ctx.store().holds(&url));
        assert!(offline_strict
            .get::<QeIdentity>(&(), NOW)
            .await
            .unwrap_err()
            .is_retryable());
        let (_, offline_mem_kept) = offline_keep.get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!(
            (offline_mem_kept.version, offline_mem_kept.from),
            (Some(18), Source::Memory)
        );
        assert!(!offline_mem_kept.acceptable());

        let (_, fetched) = ctx.store().get::<QeIdentity>(&(), NOW).await.unwrap();
        assert_eq!((fetched.version, fetched.from), (Some(20), Source::Vendor));
        assert!(fetched.acceptable());
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }

    #[cfg(feature = "nvidia-gpu")]
    #[tokio::test]
    async fn unbounded_nras_jwks_is_not_due_from_evaluation_time() {
        let (jwks, _) = raw("2026-10-14/nras_jwks.json", None);
        let v = vendor(vec![(200, vec![], jwks)], Duration::ZERO).await;
        let nras = format!("{}/v3/attest/gpu", v.base);
        let ctx = Context::new()
            .with_vendors()
            .with_nras_urls(nras.clone(), nras)
            .unwrap()
            .with_recheck(Duration::ZERO);
        let url = ctx.store().nras_jwks_url().unwrap();
        let (_, first) = ctx
            .store()
            .get::<crate::collateral::NrasJwks>(&url, NOW)
            .await
            .unwrap();
        assert_eq!(first.from, Source::Vendor);
        let (_, later) = ctx
            .store()
            .get::<crate::collateral::NrasJwks>(&url, i64::MAX)
            .await
            .unwrap();
        assert_eq!(later.from, Source::Memory);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(v.hits.load(Ordering::SeqCst), 1);
    }
}

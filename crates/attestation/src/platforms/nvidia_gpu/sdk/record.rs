//! Recording mode for the SDK loopback listener: forwards RIM and
//! certificate-status requests only to NVIDIA's two services, validates each
//! answer before the SDK sees it, and coalesces duplicate requests per URL.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hyper::body::Bytes;
use reqwest::redirect::Policy;
use reqwest::StatusCode;
use tokio::sync::OnceCell;

use super::ffi;
use super::findings::judge;
use super::listener::{self, AnswerBackend, ListenerOutcome, ServedObjects};
use super::rim::{NvidiaSignedRim, MAX_RIM_BYTES};
use super::selection::check_selected;
use super::status::{CertIdDigest, ClaimedStatus};
use super::{refuse_proxy_variables, rim_url, SdkInput};
use crate::collateral::{refused, CollateralUsed};
use crate::context::{Context, HeldResponse};
use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::site::{
    is_rim_id, NVIDIA_OCSP_RESPONDER, NVIDIA_RIM_SERVICE, RIM_PATH,
};
use crate::platforms::nvidia_gpu::{gpu_nonce, rules, GpuVerification};
use crate::types::{AttachedCollateral, NvidiaGpuEvidenceBundle, NvidiaGpuParams, NvidiaGpuResult};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Leaves room under the SDK's 10 s libcurl timeout alongside header and body reads.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
/// NVIDIA's DER OCSP responses are about 1 KB.
const MAX_STATUS_BYTES: usize = 64 << 10;
const MAX_RECORDED_OBJECTS: usize = 512;

/// NVIDIA RIMs and certificate statuses recorded for enrolled GPU evidence,
/// sorted by URL, with each verified GPU's device identity (UEID), sorted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedGpuCollateral {
    pub objects: Vec<AttachedCollateral>,
    pub ueids: Vec<String>,
}

/// Verify `bundle` (collected under `user_nonce`) with NVIDIA's SDK while
/// forwarding RIM and status requests only to NVIDIA's services, then verify
/// `bundle` again with no network from the recorded objects alone. Refused
/// while a libcurl proxy variable is set.
pub async fn record_site_gpu_collateral(
    bundle: &NvidiaGpuEvidenceBundle,
    user_nonce: &[u8],
) -> Result<RecordedGpuCollateral> {
    refuse_proxy_variables(|name| std::env::var_os(name).is_some())?;
    let upstream = Upstream::nvidia()?;
    let started_at = chrono::Utc::now().timestamp();
    record_with_upstream(bundle, user_nonce, upstream, started_at, next_whole_second).await
}

/// Strictly after the current second (`timestamp()` truncates sub-second nanoseconds),
/// so every status fetched before this call has `thisUpdate <= verified_at`.
fn next_whole_second() -> i64 {
    chrono::Utc::now().timestamp() + 1
}

async fn record_with_upstream(
    bundle: &NvidiaGpuEvidenceBundle,
    user_nonce: &[u8],
    upstream: Upstream,
    started_at: i64,
    after_fetch: impl FnOnce() -> i64,
) -> Result<RecordedGpuCollateral> {
    let (params, nonce, input) = prepare_recording_input(bundle, user_nonce, started_at)?;
    let (findings, outcome) =
        record_during(upstream, move |url| ffi::findings(&input, url)).await?;
    let (findings, served) = outcome.resolve(findings)?;
    let verified_at = after_fetch();
    let live_ueids =
        verify_live_recording(&findings, &served, bundle, &params, &nonce, verified_at)?;
    let objects = sorted_objects(&served);
    let replayed_ueids = prove_offline(bundle, &params, &objects, verified_at).await?;
    if replayed_ueids != live_ueids {
        return Err(refused(
            "offline replay reported different GPU identities than live recording",
        ));
    }
    Ok(RecordedGpuCollateral {
        objects,
        ueids: replayed_ueids,
    })
}

fn prepare_recording_input(
    bundle: &NvidiaGpuEvidenceBundle,
    user_nonce: &[u8],
    started_at: i64,
) -> Result<(NvidiaGpuParams, [u8; 32], SdkInput)> {
    refuse_proxy_variables(|name| std::env::var_os(name).is_some())?;
    ffi::init_sdk()?;
    let params = NvidiaGpuParams {
        required: true,
        user_nonce: Some(user_nonce.to_vec()),
        ..Default::default()
    };
    rules::check_preconditions(bundle, &params)?;
    let nonce = gpu_nonce(user_nonce, &bundle.binding);
    let input = SdkInput::new(bundle, nonce, started_at)?;
    Ok((params, nonce, input))
}

fn verify_live_recording(
    findings: &[serde_json::Value],
    served: &ServedObjects<()>,
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
    nonce: &[u8; 32],
    verified_at: i64,
) -> Result<Vec<String>> {
    let rims = served.rims();
    let live = judge(findings, &rims, bundle, params, nonce, verified_at)?;
    if !live.passed() {
        return Err(refused(
            "NVIDIA GPU evidence did not pass local verification during recording",
        ));
    }
    verified_ueids(&live)
}

async fn prove_offline(
    bundle: &NvidiaGpuEvidenceBundle,
    params: &NvidiaGpuParams,
    objects: &[AttachedCollateral],
    verified_at: i64,
) -> Result<Vec<String>> {
    let held: Vec<HeldResponse> = objects
        .iter()
        .map(|o| (o.url.clone(), o.body.clone(), None))
        .collect();
    check_selected(&held, verified_at)?;
    let ctx = Context::held(held);
    let (replayed, used) = GpuVerification::Sdk
        .verify(bundle, params, ctx.store(), verified_at)
        .await?;
    if !replayed.passed() {
        return Err(refused(
            "NVIDIA GPU evidence did not pass offline verification against the recorded objects",
        ));
    }
    check_used_matches_recorded(objects, &used)?;
    verified_ueids(&replayed)
}

fn sorted_objects(served: &ServedObjects<()>) -> Vec<AttachedCollateral> {
    let mut objects: Vec<AttachedCollateral> = served
        .iter()
        .map(|s| AttachedCollateral {
            url: s.url.clone(),
            body: s.body.to_vec(),
            issuer_chain: None,
        })
        .collect();
    objects.sort_by(|a, b| a.url.cmp(&b.url));
    objects
}

fn check_used_matches_recorded(
    recorded: &[AttachedCollateral],
    used: &[CollateralUsed],
) -> Result<()> {
    let recorded_urls: BTreeSet<&str> = recorded.iter().map(|o| o.url.as_str()).collect();
    let used_urls: BTreeSet<&str> = used.iter().map(|u| u.name.as_str()).collect();
    if recorded_urls != used_urls {
        return Err(refused(
            "offline replay did not use the exact set of recorded NVIDIA objects",
        ));
    }
    Ok(())
}

/// Verified, printable non-whitespace ASCII UEIDs, sorted.
fn verified_ueids(result: &NvidiaGpuResult) -> Result<Vec<String>> {
    if result.claims.devices.is_empty() {
        return Err(refused("verified GPU claims list no devices"));
    }
    let mut ueids = Vec::with_capacity(result.claims.devices.len());
    for device in &result.claims.devices {
        let ueid = device
            .ueid
            .as_deref()
            .ok_or_else(|| refused("verified GPU claim is missing a UEID"))?;
        if ueid.is_empty() || !ueid.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(refused("verified GPU claim has an invalid UEID"));
        }
        ueids.push(ueid.to_string());
    }
    ueids.sort();
    ueids.dedup();
    if ueids.len() != result.claims.devices.len() {
        return Err(refused("verified GPU claims do not have distinct UEIDs"));
    }
    Ok(ueids)
}

/// Run `work` on a worker thread behind a loopback listener that forwards RIM
/// and status requests only to `upstream`.
pub(super) async fn record_during<T, W>(
    upstream: Upstream,
    work: W,
) -> Result<(T, ListenerOutcome<()>)>
where
    T: Send + 'static,
    W: FnOnce(&str) -> T + Send + 'static,
{
    listener::serve_during(Forwarder::new(upstream), work).await
}

pub(super) struct Upstream {
    rim_base: String,
    ocsp_url: String,
    client: reqwest::Client,
}

impl Upstream {
    pub(super) fn nvidia() -> Result<Self> {
        Ok(Self {
            rim_base: NVIDIA_RIM_SERVICE.into(),
            ocsp_url: NVIDIA_OCSP_RESPONDER.into(),
            client: build_client(true)?,
        })
    }

    #[cfg(test)]
    pub(super) fn loopback(addr: std::net::SocketAddr) -> Self {
        assert!(addr.ip().is_loopback());
        let origin = format!("http://{addr}");
        Self {
            rim_base: origin.clone(),
            ocsp_url: origin,
            client: build_client(false).unwrap(),
        }
    }
}

/// Trusts only the bundled roots, like every client in this crate.
fn build_client(https_only: bool) -> Result<reqwest::Client> {
    crate::collateral::vendor::client_builder()
        .https_only(https_only)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| AttestationError::Other(anyhow::anyhow!("NVIDIA HTTP client: {e}")))
}

struct Slot<V> {
    cell: Arc<OnceCell<V>>,
    /// Live callers sharing this slot; evicted on drop only when the last
    /// caller leaves an uninitialized cell.
    active: usize,
}

#[derive(Default)]
struct CacheMaps {
    rims: HashMap<String, Slot<(Bytes, NvidiaSignedRim)>>,
    statuses: HashMap<String, Slot<Bytes>>,
}

impl CacheMaps {
    fn total(&self) -> usize {
        self.rims.len() + self.statuses.len()
    }

    fn rims(&mut self) -> &mut HashMap<String, Slot<(Bytes, NvidiaSignedRim)>> {
        &mut self.rims
    }

    fn statuses(&mut self) -> &mut HashMap<String, Slot<Bytes>> {
        &mut self.statuses
    }
}

type MapSelector<V> = fn(&mut CacheMaps) -> &mut HashMap<String, Slot<V>>;

enum Acquired<'a, V> {
    Ready(V),
    InFlight(SlotGuard<'a, V>),
}

struct SlotGuard<'a, V> {
    cache: &'a CoalescingCache,
    select: MapSelector<V>,
    url: String,
    cell: Arc<OnceCell<V>>,
}

impl<V> Drop for SlotGuard<'_, V> {
    fn drop(&mut self) {
        let mut maps = self.cache.lock();
        let url = std::mem::take(&mut self.url);
        let Entry::Occupied(mut entry) = (self.select)(&mut maps).entry(url) else {
            return;
        };
        let slot = entry.get_mut();
        if !Arc::ptr_eq(&slot.cell, &self.cell) {
            return;
        }
        slot.active -= 1;
        if slot.active == 0 && slot.cell.get().is_none() {
            entry.remove();
        }
    }
}

#[derive(Default)]
struct CoalescingCache {
    maps: Mutex<CacheMaps>,
}

impl CoalescingCache {
    fn lock(&self) -> MutexGuard<'_, CacheMaps> {
        self.maps.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn acquire<V: Clone>(
        &self,
        select: MapSelector<V>,
        url: String,
    ) -> std::result::Result<Acquired<'_, V>, String> {
        let mut maps = self.lock();
        let total = maps.total();
        let map = select(&mut maps);
        if let Some(slot) = map.get_mut(&url) {
            return Ok(reuse_slot(self, select, url, slot));
        }
        if total >= MAX_RECORDED_OBJECTS {
            return Err(format!("recorded over {MAX_RECORDED_OBJECTS} objects"));
        }
        Ok(Acquired::InFlight(insert_slot(self, select, map, url)))
    }

    async fn get_or_fetch<V, F, Fut>(
        &self,
        select: MapSelector<V>,
        url: String,
        fetch: F,
    ) -> std::result::Result<V, String>
    where
        V: Clone,
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = std::result::Result<V, String>>,
    {
        let guard = match self.acquire(select, url)? {
            Acquired::Ready(value) => return Ok(value),
            Acquired::InFlight(guard) => guard,
        };
        guard.cell.get_or_try_init(fetch).await.cloned()
    }
}

fn reuse_slot<'a, V: Clone>(
    cache: &'a CoalescingCache,
    select: MapSelector<V>,
    url: String,
    slot: &mut Slot<V>,
) -> Acquired<'a, V> {
    if let Some(value) = slot.cell.get() {
        return Acquired::Ready(value.clone());
    }
    slot.active += 1;
    let cell = Arc::clone(&slot.cell);
    Acquired::InFlight(SlotGuard {
        cache,
        select,
        url,
        cell,
    })
}

fn insert_slot<'a, V>(
    cache: &'a CoalescingCache,
    select: MapSelector<V>,
    map: &mut HashMap<String, Slot<V>>,
    url: String,
) -> SlotGuard<'a, V> {
    let cell = Arc::new(OnceCell::new());
    let slot = Slot {
        cell: Arc::clone(&cell),
        active: 1,
    };
    map.insert(url.clone(), slot);
    SlotGuard {
        cache,
        select,
        url,
        cell,
    }
}

struct Forwarder {
    upstream: Upstream,
    cache: CoalescingCache,
}

impl Forwarder {
    fn new(upstream: Upstream) -> Self {
        Self {
            upstream,
            cache: CoalescingCache::default(),
        }
    }

    async fn fetch_rim(&self, id: &str) -> std::result::Result<(Bytes, NvidiaSignedRim), String> {
        if !is_rim_id(id) {
            return Err(format!("unexpected RIM id {id:?}"));
        }
        let canonical = rim_url(id);
        let target = format!("{}{RIM_PATH}{id}", self.upstream.rim_base);
        let response = self
            .upstream
            .client
            .get(&target)
            .send()
            .await
            .map_err(|e| format!("{canonical}: {e}"))?;
        let body = read_ok_body(response, MAX_RIM_BYTES)
            .await
            .map_err(|e| format!("{canonical}: {e}"))?;
        let rim =
            NvidiaSignedRim::of_expected_id(id, &body).map_err(|e| format!("{canonical}: {e}"))?;
        Ok((Bytes::from(body), rim))
    }

    /// Freshness is checked against `verified_at` once recording finishes, not during fetch.
    async fn fetch_status(
        &self,
        cert_id: CertIdDigest,
        request: Bytes,
    ) -> std::result::Result<Bytes, String> {
        let canonical = cert_id.status_url();
        let response = self
            .upstream
            .client
            .post(&self.upstream.ocsp_url)
            .header("content-type", "application/ocsp-request")
            .body(request)
            .send()
            .await
            .map_err(|e| format!("{canonical}: {e}"))?;
        let body = read_ok_body(response, MAX_STATUS_BYTES)
            .await
            .map_err(|e| format!("{canonical}: {e}"))?;
        ClaimedStatus::parse(&body, cert_id).map_err(|e| format!("{canonical}: {e}"))?;
        Ok(Bytes::from(body))
    }
}

impl AnswerBackend for Forwarder {
    type Status = ();

    async fn rim(&self, id: &str) -> std::result::Result<(Bytes, NvidiaSignedRim), String> {
        self.cache
            .get_or_fetch(CacheMaps::rims, rim_url(id), || self.fetch_rim(id))
            .await
    }

    async fn status(
        &self,
        cert_id: CertIdDigest,
        request: Bytes,
    ) -> std::result::Result<(Bytes, ()), String> {
        // Safe to coalesce by CertID: offline verification replays one stored status per cert.
        let body = self
            .cache
            .get_or_fetch(CacheMaps::statuses, cert_id.status_url(), || {
                self.fetch_status(cert_id, request)
            })
            .await?;
        Ok((body, ()))
    }
}

async fn read_ok_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    if response.status() != StatusCode::OK {
        return Err(format!("HTTP {}", response.status()));
    }
    let too_large = || format!("body over {max_bytes} bytes");
    if response
        .content_length()
        .is_some_and(|n| n > max_bytes as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| format!("body: {e}"))? {
        if body.len() + chunk.len() > max_bytes {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::{Method, Request, Response};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use super::super::b200::{
        bundle, cert_ids, params, params_with, read, selection, status_url, CAPTURED,
        DEVICE_CHAIN_STATUS_TIME, RIMS,
    };
    use super::*;

    /// 2027-03-18T23:59:59Z, when the first of NVIDIA's status signers expires.
    const FIRST_STATUS_SIGNER_EXPIRY: i64 = 1_805_414_399;
    const VBIOS_SIGNER_STATUS: &str =
        "3982c62202e0f6e330f4429ab4359137b3f2c6af94ac1617029b74b8b8b305d4";
    const OCSP_STATUS_UNKNOWN_TAG: u8 = 0x82;
    const OCSP_STATUS_REVOKED_TAG: u8 = 0xa1;

    /// The SDK checks NVIDIA's status signers against the system clock.
    fn require_capture_clock() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(
            (DEVICE_CHAIN_STATUS_TIME..=FIRST_STATUS_SIGNER_EXPIRY).contains(&now),
            "run under a fixed clock: FAKETIME='@2026-12-01 05:00:00' \
             FAKETIME_DONT_FAKE_MONOTONIC=1 LD_PRELOAD=.../libfaketime.so.1"
        );
    }

    /// Alter one byte inside the signed `thisUpdate` of `VBIOS_SIGNER_STATUS`
    /// so DER parsing still sees `Good` while the SDK rejects NVIDIA's signature.
    fn tamper_vbios_signer_status() -> Vec<u8> {
        let mut der = read(&format!("ocsp-responses/{VBIOS_SIGNER_STATUS}.der"));
        let good_then_time = b"\x80\x00\x18\x0f20261201041825Z";
        let at = der
            .windows(good_then_time.len())
            .position(|w| w == good_then_time)
            .unwrap();
        der[at + good_then_time.len() - 2] = b'6';
        der
    }

    type Handler = Arc<dyn Fn(Method, String, Bytes) -> Response<Full<Bytes>> + Send + Sync>;

    struct FakeServer {
        addr: SocketAddr,
        hits: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl FakeServer {
        async fn start(handler: Handler) -> Self {
            let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let addr = socket.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let server_hits = Arc::clone(&hits);
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = socket.accept().await {
                    let (handler, hits) = (Arc::clone(&handler), Arc::clone(&server_hits));
                    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (handler, hits) = (Arc::clone(&handler), Arc::clone(&hits));
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let (method, path) = (req.method().clone(), req.uri().path().into());
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            Ok::<_, Infallible>(handler(method, path, body))
                        }
                    });
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            });
            Self { addr, hits, task }
        }

        fn upstream(&self) -> Upstream {
            Upstream::loopback(self.addr)
        }
    }

    impl Drop for FakeServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn b200_handler() -> Handler {
        let rims: HashMap<_, _> = RIMS
            .iter()
            .map(|id| (format!("{RIM_PATH}{id}"), read(&format!("rims/{id}.json"))))
            .collect();
        let statuses: HashMap<_, _> = cert_ids()
            .into_iter()
            .map(|id| (id.clone(), read(&format!("ocsp-responses/{id}.der"))))
            .collect();
        Arc::new(move |method, path, body| match (method, path.as_str()) {
            (Method::GET, p) if rims.contains_key(p) => ok(rims[p].clone()),
            (Method::POST, "/") => {
                let url = CertIdDigest::of_request(&body).unwrap().status_url();
                let cert_id = url.rsplit_once('=').unwrap().1;
                statuses
                    .get(cert_id)
                    .map_or_else(|| code(StatusCode::NOT_FOUND), |b| ok(b.clone()))
            }
            _ => code(StatusCode::NOT_FOUND),
        })
    }

    fn ok(body: Vec<u8>) -> Response<Full<Bytes>> {
        Response::new(Full::new(Bytes::from(body)))
    }

    fn code(status: StatusCode) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .body(Full::default())
            .unwrap()
    }

    /// Replace the DER `CertStatus::Good` tag (`[0] NULL`) preceding `thisUpdate`.
    fn with_cert_status_tag(der: &[u8], tag: u8) -> Vec<u8> {
        let mut out = der.to_vec();
        let at = out
            .windows(4)
            .position(|w| w == b"\x80\x00\x18\x0f")
            .unwrap();
        out[at] = tag;
        out
    }

    /// The client trusts only the bundled roots, so it refuses the test CA,
    /// but only after sending its X25519MLKEM768 key share.
    #[tokio::test]
    async fn the_client_sends_an_x25519mlkem768_key_share_first() {
        let (port, _, server) = crate::collateral::vendor::pq_only_server();
        let err = build_client(true)
            .unwrap()
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_connect(), "{err:?}");
        assert_eq!(
            server.join().unwrap(),
            (
                Some(rustls::NamedGroup::X25519MLKEM768),
                Some(rustls::HandshakeKind::Full)
            )
        );
    }

    #[test]
    fn production_upstream_targets_only_nvidia_over_https() {
        let upstream = Upstream::nvidia().unwrap();
        assert_eq!(upstream.rim_base, "https://rim.attestation.nvidia.com");
        assert_eq!(upstream.ocsp_url, "https://ocsp.ndis.nvidia.com");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarder_caches_valid_answers_and_records_under_site_urls() {
        let server = FakeServer::start(b200_handler()).await;
        let runtime = tokio::runtime::Handle::current();
        let ((), outcome) = record_during(server.upstream(), move |base| {
            let base = base.to_string();
            runtime.block_on(async move {
                let c = reqwest::Client::builder().no_proxy().build().unwrap();
                for id in [RIMS[0], RIMS[0]] {
                    let r = c.get(format!("{base}{RIM_PATH}{id}")).send().await.unwrap();
                    assert_eq!(r.status(), StatusCode::OK);
                    assert_eq!(r.bytes().await.unwrap(), read(&format!("rims/{id}.json")));
                }
                let id = &cert_ids()[0];
                let req = read(&format!("ocsp-requests/{id}.der"));
                for _ in 0..2 {
                    let r = c.post(&base).body(req.clone()).send().await.unwrap();
                    assert_eq!(r.status(), StatusCode::OK);
                    assert_eq!(
                        r.bytes().await.unwrap(),
                        read(&format!("ocsp-responses/{id}.der"))
                    );
                }
            });
        })
        .await
        .unwrap();
        let ListenerOutcome::Clean(served) = outcome else {
            panic!("expected clean recording outcome, got: {outcome:?}");
        };
        assert_eq!(server.hits.load(Ordering::SeqCst), 2);
        let urls: Vec<String> = served.iter().map(|s| s.url.clone()).collect();
        assert_eq!(urls, vec![rim_url(RIMS[0]), status_url(&cert_ids()[0])]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarder_refuses_redirects_without_touching_target() {
        let canary = FakeServer::start(b200_handler()).await;
        let target = format!("http://{}{RIM_PATH}{}", canary.addr, RIMS[0]);
        let ocsp_target = format!("http://{}", canary.addr);
        let redirector = FakeServer::start(Arc::new(move |method, _, _| {
            let loc = if method == Method::GET {
                &target
            } else {
                &ocsp_target
            };
            Response::builder()
                .status(StatusCode::FOUND)
                .header("location", loc.as_str())
                .body(Full::default())
                .unwrap()
        }))
        .await;
        let fwd = Forwarder::new(redirector.upstream());
        assert!(fwd.rim(RIMS[0]).await.unwrap_err().contains("302"));
        let req = Bytes::from(read(&format!("ocsp-requests/{}.der", cert_ids()[0])));
        let cert_id = CertIdDigest::of_request(&req).unwrap();
        assert!(fwd.status(cert_id, req).await.unwrap_err().contains("302"));
        assert_eq!(canary.hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarder_refuses_missing_wrong_id_non_good_and_oversized_answers() {
        let server = FakeServer::start(b200_handler()).await;
        let fwd = Forwarder::new(server.upstream());
        assert!(fwd.rim("NV_GPU_MISSING").await.unwrap_err().contains("404"));
        assert!(fwd.rim("NV_GPU_MISSING").await.unwrap_err().contains("404"));
        assert_eq!(server.hits.load(Ordering::SeqCst), 2);

        let wrong = FakeServer::start(Arc::new(|_, _, _| {
            ok(read(&format!("rims/{}.json", RIMS[1])))
        }))
        .await;
        assert!(Forwarder::new(wrong.upstream())
            .rim(RIMS[0])
            .await
            .unwrap_err()
            .contains("expected id"));

        let good = read(&format!("ocsp-responses/{}.der", cert_ids()[0]));
        let req = Bytes::from(read(&format!("ocsp-requests/{}.der", cert_ids()[0])));
        let cert_id = CertIdDigest::of_request(&req).unwrap();
        for tag in [OCSP_STATUS_UNKNOWN_TAG, OCSP_STATUS_REVOKED_TAG] {
            let bad = with_cert_status_tag(&good, tag);
            let srv = FakeServer::start(Arc::new(move |_, _, _| ok(bad.clone()))).await;
            assert!(Forwarder::new(srv.upstream())
                .status(cert_id, req.clone())
                .await
                .is_err());
        }

        let huge = FakeServer::start(Arc::new(|_, _, _| ok(vec![0u8; MAX_STATUS_BYTES + 1]))).await;
        assert!(Forwarder::new(huge.upstream())
            .status(cert_id, req)
            .await
            .unwrap_err()
            .contains("over"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recording_against_b200_capture_equals_the_capture() {
        require_capture_clock();
        let server = FakeServer::start(b200_handler()).await;
        let nonce = params().user_nonce.unwrap();
        let recorded =
            record_with_upstream(&bundle(), &nonce, server.upstream(), CAPTURED, || CAPTURED)
                .await
                .unwrap();
        let mut expected: Vec<AttachedCollateral> = selection()
            .into_iter()
            .map(|(url, body, _)| AttachedCollateral {
                url,
                body,
                issuer_chain: None,
            })
            .collect();
        expected.sort_by(|a, b| a.url.cmp(&b.url));
        assert_eq!(recorded.objects, expected);
        assert_eq!(
            recorded.ueids,
            vec!["429642830443261298946467304028136857378647582545"]
        );
        assert_eq!(
            server.hits.load(Ordering::SeqCst),
            RIMS.len() + cert_ids().len()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recording_refuses_tampered_good_ocsp_signature() {
        require_capture_clock();
        let base = b200_handler();
        let tampered = tamper_vbios_signer_status();
        let server = FakeServer::start(Arc::new(move |method, path, body| {
            if method == Method::POST {
                let url = CertIdDigest::of_request(&body).unwrap().status_url();
                if url.ends_with(VBIOS_SIGNER_STATUS) {
                    return ok(tampered.clone());
                }
            }
            base(method, path, body)
        }))
        .await;
        let nonce = params().user_nonce.unwrap();
        let err = record_with_upstream(&bundle(), &nonce, server.upstream(), CAPTURED, || CAPTURED)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("did not pass"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recording_refuses_duplicate_gpu_wrong_nonce_and_nvswitch() {
        require_capture_clock();
        let server = FakeServer::start(b200_handler()).await;
        let nonce = params().user_nonce.unwrap();

        let mut duplicate = bundle();
        let mut second = duplicate.devices[0].clone();
        second.uuid = "gpu-cert:dup".into();
        duplicate.devices.push(second);
        let err =
            record_with_upstream(&duplicate, &nonce, server.upstream(), CAPTURED, || CAPTURED)
                .await
                .unwrap_err();
        assert!(err.to_string().contains("did not pass"), "{err}");

        let other = params_with("other-user-nonce.b64").user_nonce.unwrap();
        let err = record_with_upstream(&bundle(), &other, server.upstream(), CAPTURED, || CAPTURED)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AttestationError::CertChainError(_)),
            "{err:?}"
        );

        let mut with_switch = bundle();
        let mut switch = with_switch.devices[0].clone();
        switch.arch = crate::types::NvidiaGpuArch::Ls10;
        with_switch.devices.push(switch);
        let before = server.hits.load(Ordering::SeqCst);
        let err = record_with_upstream(&with_switch, &nonce, server.upstream(), CAPTURED, || {
            CAPTURED
        })
        .await
        .unwrap_err();
        assert!(matches!(err, AttestationError::PlatformNotEnabled(_)));
        assert_eq!(server.hits.load(Ordering::SeqCst), before);
    }

    fn sample_rim() -> (Bytes, NvidiaSignedRim) {
        let body = read(&format!("rims/{}.json", RIMS[0]));
        let rim = NvidiaSignedRim::of(&body).unwrap();
        (Bytes::from(body), rim)
    }

    #[tokio::test]
    async fn cancelled_fetches_release_their_budget_slots() {
        let cache = Arc::new(CoalescingCache::default());
        for i in 0..=MAX_RECORDED_OBJECTS {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let cache_clone = Arc::clone(&cache);
            let url = format!("https://rim.example/{i}");
            let handle = tokio::spawn(async move {
                cache_clone
                    .get_or_fetch(CacheMaps::rims, url, || async move {
                        let _ = started_tx.send(());
                        std::future::pending().await
                    })
                    .await
            });
            started_rx.await.unwrap();
            handle.abort();
            let _ = handle.await;
        }
        assert_eq!(cache.lock().total(), 0);
        let value = sample_rim();
        let got = cache
            .get_or_fetch(CacheMaps::rims, "https://rim.example/ok".into(), || async {
                Ok(value.clone())
            })
            .await
            .unwrap();
        assert_eq!(got.0, value.0);
    }

    #[tokio::test]
    async fn failing_leader_does_not_evict_slot_while_waiter_is_fetching() {
        let cache = Arc::new(CoalescingCache::default());
        let url = "https://rim.example/race".to_string();
        let value = sample_rim();

        let (s1_tx, s1_rx) = tokio::sync::oneshot::channel();
        let (f1_tx, f1_rx) = tokio::sync::oneshot::channel();
        let (s2_tx, s2_rx) = tokio::sync::oneshot::channel();
        let (f2_tx, f2_rx) = tokio::sync::oneshot::channel();

        let t1 = {
            let c = Arc::clone(&cache);
            let u = url.clone();
            tokio::spawn(async move {
                c.get_or_fetch(CacheMaps::rims, u, || async move {
                    let _ = s1_tx.send(());
                    f1_rx.await.unwrap();
                    Err("leader failed".into())
                })
                .await
            })
        };
        s1_rx.await.unwrap();

        let t2 = {
            let c = Arc::clone(&cache);
            let u = url.clone();
            let v = value.clone();
            tokio::spawn(async move {
                c.get_or_fetch(CacheMaps::rims, u, || async move {
                    let _ = s2_tx.send(());
                    f2_rx.await.unwrap();
                    Ok(v)
                })
                .await
            })
        };
        while cache.lock().rims.get(&url).map(|s| s.active) != Some(2) {
            tokio::task::yield_now().await;
        }

        f1_tx.send(()).unwrap();
        assert!(t1.await.unwrap().is_err());
        s2_rx.await.unwrap();

        let t3 = {
            let c = Arc::clone(&cache);
            let u = url.clone();
            tokio::spawn(async move {
                c.get_or_fetch(CacheMaps::rims, u, || async move {
                    panic!("duplicate upstream fetch broke coalescing");
                })
                .await
            })
        };
        while cache.lock().rims.get(&url).map(|s| s.active) != Some(2) {
            tokio::task::yield_now().await;
        }

        f2_tx.send(()).unwrap();
        assert_eq!(t2.await.unwrap().unwrap().0, value.0);
        assert_eq!(t3.await.unwrap().unwrap().0, value.0);

        let cached = cache
            .get_or_fetch(CacheMaps::rims, url, || async move {
                panic!("cached value should be served without fetching");
            })
            .await
            .unwrap();
        assert_eq!(cached.0, value.0);
    }

    #[tokio::test]
    async fn panicking_fetch_and_cancelled_leader_clean_up_slots() {
        let cache = Arc::new(CoalescingCache::default());
        let panic_url = "https://rim.example/panic".to_string();
        let c = Arc::clone(&cache);
        let u = panic_url.clone();
        let panicking = tokio::spawn(async move {
            c.get_or_fetch(CacheMaps::rims, u, || async move {
                panic!("boom");
            })
            .await
        });
        assert!(panicking.await.unwrap_err().is_panic());
        assert_eq!(cache.lock().total(), 0);

        let handoff_url = "https://rim.example/handoff".to_string();
        let (s1_tx, s1_rx) = tokio::sync::oneshot::channel();
        let t1 = {
            let c = Arc::clone(&cache);
            let u = handoff_url.clone();
            tokio::spawn(async move {
                c.get_or_fetch(CacheMaps::rims, u, || async move {
                    let _ = s1_tx.send(());
                    std::future::pending().await
                })
                .await
            })
        };
        s1_rx.await.unwrap();

        let t2 = {
            let c = Arc::clone(&cache);
            let u = handoff_url.clone();
            tokio::spawn(async move {
                c.get_or_fetch(CacheMaps::rims, u, || async move {
                    Err("waiter also failed".into())
                })
                .await
            })
        };
        while cache.lock().rims.get(&handoff_url).map(|s| s.active) != Some(2) {
            tokio::task::yield_now().await;
        }
        t1.abort();
        let _ = t1.await;
        assert!(t2.await.unwrap().is_err());
        assert_eq!(cache.lock().total(), 0);
    }
}

//! Recording mode for the SDK loopback listener: forwards RIM and
//! certificate-status requests only to NVIDIA's two services, validates each
//! answer before the SDK sees it, and coalesces duplicate requests per URL.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper::body::Bytes;
use reqwest::redirect::Policy;
use reqwest::StatusCode;
use tokio::sync::OnceCell;

use super::listener::{self, AnswerBackend, Record};
use super::rim::{NvidiaSignedRim, MAX_RIM_BYTES};
use super::rim_url;
use super::status::{CertIdDigest, ClaimedStatus};
use crate::error::{AttestationError, Result};
use crate::platforms::nvidia_gpu::site::{
    is_rim_id, NVIDIA_OCSP_RESPONDER, NVIDIA_RIM_SERVICE, RIM_PATH,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Leaves room under the SDK's 10 s libcurl timeout alongside header and body reads.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
/// NVIDIA's DER OCSP responses are about 1 KB.
const MAX_STATUS_BYTES: usize = 64 << 10;
const MAX_RECORDED_OBJECTS: usize = 512;

/// Run `work` on a worker thread behind a loopback listener that forwards RIM
/// and status requests only to `upstream`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn record_during<T, W>(upstream: Upstream, work: W) -> Result<(T, Record)>
where
    T: Send + 'static,
    W: FnOnce(&str) -> T + Send + 'static,
{
    listener::serve_during(Forwarder::new(upstream), work).await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct Upstream {
    rim_base: String,
    ocsp_url: String,
    client: reqwest::Client,
}

impl Upstream {
    #[cfg_attr(not(test), allow(dead_code))]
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

fn build_client(https_only: bool) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .https_only(https_only)
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .map_err(|e| AttestationError::Other(anyhow::anyhow!("NVIDIA HTTP client: {e}")))
}

#[derive(Default)]
struct Cache {
    rims: HashMap<String, Arc<OnceCell<(Bytes, NvidiaSignedRim)>>>,
    statuses: HashMap<String, Arc<OnceCell<(Bytes, ClaimedStatus)>>>,
}

impl Cache {
    fn total(&self) -> usize {
        self.rims.len() + self.statuses.len()
    }
}

struct Forwarder {
    upstream: Upstream,
    cache: Mutex<Cache>,
}

impl Forwarder {
    fn new(upstream: Upstream) -> Self {
        Self {
            upstream,
            cache: Mutex::default(),
        }
    }

    fn rim_slot(
        &self,
        url: &str,
    ) -> std::result::Result<Arc<OnceCell<(Bytes, NvidiaSignedRim)>>, String> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cell) = cache.rims.get(url) {
            return Ok(Arc::clone(cell));
        }
        if cache.total() >= MAX_RECORDED_OBJECTS {
            return Err(format!("recorded over {MAX_RECORDED_OBJECTS} objects"));
        }
        let cell = Arc::new(OnceCell::new());
        cache.rims.insert(url.to_string(), Arc::clone(&cell));
        Ok(cell)
    }

    fn status_slot(
        &self,
        url: &str,
    ) -> std::result::Result<Arc<OnceCell<(Bytes, ClaimedStatus)>>, String> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cell) = cache.statuses.get(url) {
            return Ok(Arc::clone(cell));
        }
        if cache.total() >= MAX_RECORDED_OBJECTS {
            return Err(format!("recorded over {MAX_RECORDED_OBJECTS} objects"));
        }
        let cell = Arc::new(OnceCell::new());
        cache.statuses.insert(url.to_string(), Arc::clone(&cell));
        Ok(cell)
    }

    fn drop_empty_rim_slot(&self, url: &str, cell: &Arc<OnceCell<(Bytes, NvidiaSignedRim)>>) {
        if cell.get().is_none() {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.rims.get(url).is_some_and(|c| Arc::ptr_eq(c, cell)) && cell.get().is_none() {
                cache.rims.remove(url);
            }
        }
    }

    fn drop_empty_status_slot(&self, url: &str, cell: &Arc<OnceCell<(Bytes, ClaimedStatus)>>) {
        if cell.get().is_none() {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache
                .statuses
                .get(url)
                .is_some_and(|c| Arc::ptr_eq(c, cell))
                && cell.get().is_none()
            {
                cache.statuses.remove(url);
            }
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

    /// Freshness is checked against `prepared_at` once recording finishes, not during fetch.
    async fn fetch_status(
        &self,
        cert_id: CertIdDigest,
        request: Bytes,
    ) -> std::result::Result<(Bytes, ClaimedStatus), String> {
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
        let status =
            ClaimedStatus::parse(&body, cert_id).map_err(|e| format!("{canonical}: {e}"))?;
        Ok((Bytes::from(body), status))
    }
}

impl AnswerBackend for Forwarder {
    async fn rim(&self, id: &str) -> std::result::Result<(Bytes, NvidiaSignedRim), String> {
        let url = rim_url(id);
        let cell = self.rim_slot(&url)?;
        let result = cell.get_or_try_init(|| self.fetch_rim(id)).await.cloned();
        if result.is_err() {
            self.drop_empty_rim_slot(&url, &cell);
        }
        result
    }

    async fn status(
        &self,
        cert_id: CertIdDigest,
        request: Bytes,
    ) -> std::result::Result<(Bytes, ClaimedStatus), String> {
        let url = cert_id.status_url();
        let cell = self.status_slot(&url)?;
        // Safe to coalesce by CertID: offline verification replays one stored status per cert.
        let result = cell
            .get_or_try_init(|| self.fetch_status(cert_id, request))
            .await
            .cloned();
        if result.is_err() {
            self.drop_empty_status_slot(&url, &cell);
        }
        result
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

    use super::super::b200::{cert_ids, read, status_url, RIMS};
    use super::*;

    const OCSP_STATUS_UNKNOWN_TAG: u8 = 0x82;
    const OCSP_STATUS_REVOKED_TAG: u8 = 0xa1;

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
        let ((), record) = record_during(server.upstream(), move |base| {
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
        assert_eq!(record.first_refusal, None);
        assert_eq!(server.hits.load(Ordering::SeqCst), 2);
        let urls: Vec<String> = record.served.into_iter().map(|s| s.url).collect();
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
}

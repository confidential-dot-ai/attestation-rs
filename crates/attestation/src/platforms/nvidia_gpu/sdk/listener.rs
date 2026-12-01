//! A loopback HTTP listener that answers NVIDIA's SDK, for one verification,
//! from the RIMs and certificate status the caller supplied.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use super::rim::NvidiaSignedRim;
use super::status::{CertIdDigest, ClaimedStatus};
use crate::collateral::{refused, HeldBodies, Store};
use crate::error::Result;

/// NVIDIA's RIM service, which the SDK asks by default.
const NVIDIA_RIM_SERVICE: &str = "https://rim.attestation.nvidia.com";
const RIM_PATH: &str = "/v1/rim/";
/// Larger than any status request the SDK sends.
const MAX_REQUEST_BYTES: usize = 4096;

/// Where a site stores the RIM NVIDIA publishes as `id`.
pub(crate) fn rim_url(id: &str) -> String {
    format!("{NVIDIA_RIM_SERVICE}{RIM_PATH}{id}")
}

/// One object the listener served, and what it claims.
#[derive(Debug)]
pub(crate) struct Served {
    pub url: String,
    pub body: Bytes,
    pub claims: Claims,
}

/// What a served RIM or status claims, as checked before serving it.
#[derive(Debug)]
pub(crate) enum Claims {
    Rim(NvidiaSignedRim),
    Status(ClaimedStatus),
}

/// What the listener did: each object it served, once, and why it first
/// refused a request.
#[derive(Debug, Default)]
pub(crate) struct Record {
    pub served: Vec<Served>,
    pub first_refusal: Option<String>,
}

/// Run `work` on a thread of its own, given the URL of a loopback listener that
/// answers it from the bodies the caller supplied to `store`, judging each
/// status at `now` (Unix seconds). The listener answers until `work`
/// returns, even if this future is dropped first. A RIM the caller supplied
/// whose signature anything but a chain NVIDIA's RIM root issued could check
/// is an error, and `work` does not run.
pub(crate) async fn answer_during<T, W>(store: &Store, now: i64, work: W) -> Result<(T, Record)>
where
    T: Send + 'static,
    W: FnOnce(&str) -> T + Send + 'static,
{
    // INVARIANT: only caller-held RIMs, all checked first: the SDK trusts any key a RIM names.
    let answers = Arc::new(Answers::new(store, now)?);
    let socket = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| refused(format!("loopback listener: {e}")))?;
    let address = socket
        .local_addr()
        .map_err(|e| refused(format!("loopback listener: {e}")))?;
    let (work_running, work_done) = oneshot::channel::<()>();
    let listening = tokio::spawn(answer_until(work_done, socket, answers));
    let (finished, working) = oneshot::channel();
    // Not the blocking pool: a caller may hold every one of its threads.
    std::thread::Builder::new()
        .name("nvidia-gpu-sdk".into())
        .spawn(move || {
            let _ = finished.send(work(&format!("http://{address}")));
            drop(work_running);
        })
        .map_err(|e| refused(format!("GPU verification worker: {e}")))?;
    let result = working
        .await
        .map_err(|_| refused("GPU verification worker ended without a result"))?;
    let record = listening
        .await
        .map_err(|e| refused(format!("loopback listener: {e}")))?;
    Ok((result, record))
}

async fn answer_until(
    mut work_done: oneshot::Receiver<()>,
    socket: TcpListener,
    answers: Arc<Answers>,
) -> Record {
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            _ = &mut work_done => break,
            accepted = socket.accept() => accepted,
        };
        let Ok((stream, _)) = accepted else {
            answers.refuse("the loopback listener stopped accepting".into());
            break;
        };
        let connection_answers = answers.clone();
        let service = hyper::service::service_fn(move |request| {
            let answers = connection_answers.clone();
            async move { Ok::<_, Infallible>(answers.respond(request).await) }
        });
        connections.spawn(
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service),
        );
    }
    drop(connections);
    std::mem::take(&mut *answers.lock_record())
}

struct Answers {
    rims: HashMap<String, (Bytes, NvidiaSignedRim)>,
    held: HeldBodies,
    now: i64,
    record: Mutex<Record>,
}

impl Answers {
    /// Answers from the bodies `store` holds, once each RIM among them passes.
    fn new(store: &Store, now: i64) -> Result<Self> {
        let held = store.held_bodies();
        let prefix = rim_url("");
        let rims = held.under(&prefix).map(|(url, body)| {
            let rim = NvidiaSignedRim::of(body)?;
            Ok((url.to_string(), (Bytes::copy_from_slice(body), rim)))
        });
        let rims = rims.collect::<Result<_>>()?;
        Ok(Self {
            rims,
            held,
            now,
            record: Mutex::default(),
        })
    }

    async fn respond(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        let method = request.method().clone();
        let path = request.uri().path().to_string();
        let answer = match (&method, path.as_str()) {
            (&Method::GET, rim) if rim.starts_with(RIM_PATH) => self.rim(&rim[RIM_PATH.len()..]),
            (&Method::POST, "/") => self.status(request.into_body()).await,
            _ => Err(format!("unexpected request {method} {path}")),
        };
        match answer {
            Ok(served) => {
                let response = Response::new(Full::new(served.body.clone()));
                self.serve(served);
                response
            }
            Err(reason) => {
                self.refuse(reason);
                let mut response = Response::new(Full::default());
                *response.status_mut() = StatusCode::NOT_FOUND;
                response
            }
        }
    }

    fn rim(&self, id: &str) -> std::result::Result<Served, String> {
        let url = rim_url(id);
        let (body, rim) = self
            .rims
            .get(&url)
            .ok_or_else(|| format!("the verifier holds no RIM {id}"))?;
        Ok(Served {
            url,
            body: body.clone(),
            claims: Claims::Rim(*rim),
        })
    }

    /// The held status for the one certificate `request` asks about, when it
    /// is good for that certificate at the verification time.
    async fn status(&self, request: Incoming) -> std::result::Result<Served, String> {
        let request = Limited::new(request, MAX_REQUEST_BYTES)
            .collect()
            .await
            .map_err(|e| format!("unreadable status request: {e}"))?
            .to_bytes();
        let cert_id = CertIdDigest::of_request(&request).map_err(|e| e.to_string())?;
        let url = cert_id.status_url();
        let body = self
            .held
            .get(&url)
            .ok_or_else(|| format!("the verifier holds no status for {url}"))?;
        let status = ClaimedStatus::parse(body, cert_id).map_err(|e| format!("{url}: {e}"))?;
        status
            .check_at(self.now)
            .map_err(|e| format!("{url}: {e}"))?;
        Ok(Served {
            url,
            body: Bytes::copy_from_slice(body),
            claims: Claims::Status(status),
        })
    }

    fn serve(&self, served: Served) {
        let mut record = self.lock_record();
        if !record.served.iter().any(|s| s.url == served.url) {
            record.served.push(served);
        }
    }

    fn refuse(&self, reason: String) {
        log::warn!("NVIDIA GPU local verification refused the SDK: {reason}");
        self.lock_record().first_refusal.get_or_insert(reason);
    }

    fn lock_record(&self) -> MutexGuard<'_, Record> {
        self.record.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    use super::super::b200::{
        cert_ids, read, selection, status_url, CAPTURED, DAY, DEVICE_CHAIN_STATUS_TIME, RIMS,
    };
    use super::*;
    use crate::collateral::VersionFloors;
    use crate::context::Context;
    use crate::error::AttestationError;

    const DEVICE_CHAIN: [&str; 3] = [
        "09f4f868e5cf384c098ff855dedc628b168e725d44214fa9f8d01beec251c2d9",
        "320c74fbf52cd5ce8f0b742c580f39e8adf53084bbf27bb97bf01c3b244bfa18",
        "4affabe5831af54edc6730e30a3869e58da4750503584231bed35b66c7caaf69",
    ];

    fn client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    /// The status code and body the listener at `base` answers a status
    /// request for `cert_id` with, as the SDK sent it.
    async fn ask_status(base: &str, cert_id: &str) -> (u16, Vec<u8>) {
        let request = read(&format!("ocsp-requests/{cert_id}.der"));
        post(base, "/", request).await
    }

    async fn post(base: &str, path: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = client()
            .post(format!("{base}{path}"))
            .header("content-type", "application/ocsp-request")
            .body(body)
            .send()
            .await
            .unwrap();
        (
            response.status().as_u16(),
            response.bytes().await.unwrap().to_vec(),
        )
    }

    async fn get(base: &str, path: &str) -> (u16, Vec<u8>) {
        let response = client().get(format!("{base}{path}")).send().await.unwrap();
        (
            response.status().as_u16(),
            response.bytes().await.unwrap().to_vec(),
        )
    }

    /// The record of a listener on `store` at `now`, after `asks` ran
    /// against its URL as the blocking work.
    async fn record_after<F, Fut>(store: &Store, now: i64, asks: F) -> Record
    where
        F: FnOnce(String) -> Fut + Send + 'static,
        Fut: Future<Output = ()>,
    {
        let runtime = tokio::runtime::Handle::current();
        let work = move |url: &str| runtime.block_on(asks(url.to_string()));
        let ((), record) = answer_during(store, now, work).await.unwrap();
        record
    }

    fn served_urls(record: &Record) -> Vec<String> {
        let mut urls: Vec<String> = record.served.iter().map(|s| s.url.clone()).collect();
        urls.sort();
        urls
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_held_rim_and_status_the_sdk_asks_for_is_served_once() {
        let ctx = Context::held(selection());
        let record = record_after(ctx.store(), CAPTURED, |base| async move {
            for id in RIMS {
                let (code, body) = get(&base, &format!("{RIM_PATH}{id}")).await;
                assert_eq!((code, body), (200, read(&format!("rims/{id}.json"))));
            }
            let asked_twice = &cert_ids()[..2];
            for cert_id in cert_ids().iter().chain(asked_twice) {
                let (code, body) = ask_status(&base, cert_id).await;
                let stored = read(&format!("ocsp-responses/{cert_id}.der"));
                assert_eq!((code, body), (200, stored));
            }
        })
        .await;
        assert_eq!(record.first_refusal, None);
        let mut expected: Vec<String> = RIMS.iter().map(|id| rim_url(id)).collect();
        expected.extend(cert_ids().iter().map(|id| status_url(id)));
        expected.sort();
        assert_eq!(served_urls(&record), expected);
        for served in &record.served {
            match &served.claims {
                Claims::Status(status) => {
                    assert!(status.validity_end() >= DEVICE_CHAIN_STATUS_TIME + DAY)
                }
                Claims::Rim(rim) => assert!(rim.signer_chain_began() < CAPTURED),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_the_caller_did_not_hold_is_refused() {
        let missing_status = cert_ids()[0].clone();
        let partial: Vec<_> = selection()
            .into_iter()
            .filter(|(url, ..)| *url != status_url(&missing_status) && *url != rim_url(RIMS[1]))
            .collect();
        let ctx = Context::held(partial);
        let record = record_after(ctx.store(), CAPTURED, |base| async move {
            assert_eq!(ask_status(&base, &missing_status).await, (404, vec![]));
            assert_eq!(
                get(&base, &format!("{RIM_PATH}{}", RIMS[1])).await,
                (404, vec![])
            );
        })
        .await;
        assert!(record.served.is_empty());
        let refusal = record.first_refusal.unwrap();
        assert!(refusal.contains(&cert_ids()[0]));

        let nothing_held = Context::held([]);
        let attached_only =
            nothing_held
                .store()
                .view(selection(), &VersionFloors::default(), false);
        let record = record_after(&attached_only, CAPTURED, |base| async move {
            assert_eq!(ask_status(&base, &cert_ids()[0]).await.0, 404);
            assert_eq!(get(&base, &format!("{RIM_PATH}{}", RIMS[0])).await.0, 404);
        })
        .await;
        assert!(record.served.is_empty());
    }

    /// The driver RIM with a `KeyName`, a key other than its signer chain's.
    fn another_key_could_sign() -> Vec<u8> {
        let rim = read(&format!("rims/{}.json", RIMS[0]));
        let mut answer: serde_json::Value = serde_json::from_slice(&rim).unwrap();
        let xml = STANDARD.decode(answer["rim"].as_str().unwrap()).unwrap();
        let key_name = "<ds:KeyName>N</ds:KeyName><ds:X509Data>";
        let xml = String::from_utf8(xml).unwrap();
        answer["rim"] = STANDARD
            .encode(xml.replacen("<ds:X509Data>", key_name, 1))
            .into();
        serde_json::to_vec(&answer).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_held_rim_is_checked_before_the_work_runs() {
        for url in [rim_url(RIMS[0]), rim_url("NV_GPU_NEVER_ASKED_FOR")] {
            let mut held: Vec<_> = selection()
                .into_iter()
                .filter(|(u, ..)| *u != url)
                .collect();
            held.push((url, another_key_could_sign(), None));
            let ctx = Context::held(held);
            let ran = Arc::new(AtomicBool::new(false));
            let work_ran = ran.clone();
            let work = move |_: &str| work_ran.store(true, Ordering::SeqCst);
            let refusal = answer_during(ctx.store(), CAPTURED, work)
                .await
                .unwrap_err();
            assert!(matches!(refusal, AttestationError::CertChainError(_)));
            assert!(!ran.load(Ordering::SeqCst));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_status_held_for_another_certificate_is_refused() {
        let ids = cert_ids();
        let swapped: Vec<_> = selection()
            .into_iter()
            .map(|(url, body, chain)| {
                let body = if url == status_url(&ids[0]) {
                    read(&format!("ocsp-responses/{}.der", ids[1]))
                } else {
                    body
                };
                (url, body, chain)
            })
            .collect();
        let ctx = Context::held(swapped);
        let record = record_after(ctx.store(), CAPTURED, |base| async move {
            assert_eq!(ask_status(&base, &cert_ids()[0]).await, (404, vec![]));
        })
        .await;
        let refusal = record.first_refusal.unwrap();
        assert!(refusal.contains("another certificate"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn each_status_is_judged_at_the_verification_time() {
        let served_at = |now: i64| async move {
            let ctx = Context::held(selection());
            let record = record_after(ctx.store(), now, |base| async move {
                for cert_id in cert_ids() {
                    ask_status(&base, &cert_id).await;
                }
            })
            .await;
            (served_urls(&record), record.first_refusal)
        };
        let all: Vec<String> = cert_ids().iter().map(|id| status_url(id)).collect();

        let last_second = DEVICE_CHAIN_STATUS_TIME + DAY;
        assert_eq!(served_at(last_second).await, (all.clone(), None));

        let (served, refusal) = served_at(last_second + 1).await;
        let rim_signers: Vec<String> = all
            .iter()
            .filter(|url| !DEVICE_CHAIN.iter().any(|id| url.ends_with(id)))
            .cloned()
            .collect();
        assert_eq!(served, rim_signers);
        assert!(refusal.unwrap().contains("past its nextUpdate"));

        let (served, refusal) = served_at(DEVICE_CHAIN_STATUS_TIME - 1).await;
        assert!(served.is_empty());
        assert!(refusal.unwrap().contains("dated after"));
    }

    /// The SDK's request for the first certificate, rebuilt by `edit`.
    fn edited_request(edit: impl FnOnce(&mut x509_ocsp::OcspRequest)) -> Vec<u8> {
        let request = read(&format!("ocsp-requests/{}.der", cert_ids()[0]));
        let mut request = <x509_ocsp::OcspRequest as der::Decode>::from_der(&request).unwrap();
        edit(&mut request);
        der::Encode::to_der(&request).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_else_is_answered() {
        let two_certificates = edited_request(|request| {
            let first = request.tbs_request.request_list[0].clone();
            request.tbs_request.request_list.push(first);
        });
        let oversized = edited_request(|request| {
            let extensions = request.tbs_request.request_extensions.as_mut().unwrap();
            extensions[0].extn_value =
                der::asn1::OctetString::new(vec![0; MAX_REQUEST_BYTES]).unwrap();
        });
        let ctx = Context::held(selection());
        let record = record_after(ctx.store(), CAPTURED, |base| async move {
            assert_eq!(get(&base, "/").await.0, 404);
            assert_eq!(get(&base, "/v1/rim").await.0, 404);
            assert_eq!(
                post(&base, &format!("{RIM_PATH}{}", RIMS[0]), vec![])
                    .await
                    .0,
                404
            );
            assert_eq!(post(&base, "/", b"not a request".to_vec()).await.0, 404);
            assert_eq!(post(&base, "/", two_certificates).await.0, 404);
            assert_eq!(post(&base, "/", oversized).await.0, 404);
            let valid = read(&format!("ocsp-requests/{}.der", cert_ids()[0]));
            let put = client().put(format!("{base}/")).body(valid).send().await;
            assert_eq!(put.unwrap().status().as_u16(), 404);
        })
        .await;
        assert!(record.served.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_listener_answers_until_the_work_returns_even_if_abandoned() {
        let (started, work_started) = mpsc::channel();
        let (proceed, work_may_proceed) = mpsc::channel::<()>();
        let (answered, work_answered) = mpsc::channel();
        let runtime = tokio::runtime::Handle::current();
        let verification = tokio::spawn(async move {
            let ctx = Context::held(selection());
            let work = move |url: &str| {
                started.send(()).unwrap();
                work_may_proceed.recv().unwrap();
                let code = runtime.block_on(ask_status(url, &cert_ids()[0])).0;
                answered.send(code).unwrap();
            };
            answer_during(ctx.store(), CAPTURED, work).await
        });
        let waited = tokio::task::spawn_blocking(move || work_started.recv()).await;
        waited.unwrap().unwrap();
        verification.abort();
        assert!(verification.await.unwrap_err().is_cancelled());
        proceed.send(()).unwrap();
        let code = tokio::task::spawn_blocking(move || work_answered.recv()).await;
        assert_eq!(code.unwrap().unwrap(), 200);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_listener_stops_when_the_work_returns() {
        let ctx = Context::held(selection());
        let (url, _) = answer_during(ctx.store(), CAPTURED, str::to_string)
            .await
            .unwrap();
        assert!(client().get(format!("{url}/")).send().await.is_err());
    }

    #[test]
    fn the_work_runs_while_the_caller_holds_every_blocking_thread() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        let outcome = runtime.block_on(async move {
            let caller = tokio::task::spawn_blocking(move || {
                let ctx = Context::held(selection());
                handle.block_on(answer_during(ctx.store(), CAPTURED, str::len))
            });
            tokio::time::timeout(std::time::Duration::from_secs(10), caller).await
        });
        runtime.shutdown_timeout(std::time::Duration::from_secs(1));
        let (len, _) = outcome.expect("the work never ran").unwrap().unwrap();
        assert!(len > 0);
    }
}

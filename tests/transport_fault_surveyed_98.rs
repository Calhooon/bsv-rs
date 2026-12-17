//! The doors the chaos suite had not surveyed (Calhooon/bsv-rs#98, the
//! census's row 7): the live fee policy and `AuthFetch`, each under the fault
//! patterns of the suite (the storage uploader's and downloader's cells are
//! their unit tests', `src/storage/uploader_timeout_1162_tests.rs` and
//! `src/storage/downloader_tests.rs`, since their loopback doors are the
//! crate's own). One request a call, no retry added.
//!
//! - The live policy answers the one transport class for a fault of the way
//!   (a connection never made `NeverSent`; a timeout, a body that never
//!   ends, a 502, 503 or 504 `MayHaveBeenReceived`; a 429, or a 503 with
//!   `Retry-After`, `RateLimited`), in the words of before, its cache kept;
//!   a status the host states and a body that is not the policy stay
//!   `Error::FeeModelError` (#98; `FeeModelError` for every failure until
//!   then).
//! - `AuthFetch` reaches the host through `SimplifiedFetchTransport`, whose
//!   faults are the one class since #87: a connection never made is
//!   `TransportFault::NeverSent`, a handshake answered 503 is
//!   `MayHaveBeenReceived` with its status. Its unauthenticated fallback
//!   answers the same class since #98, the reference's words in the detail.
//!
//! Hermetic: `wiremock` and loopback ports of the kernel's choosing.
//!
//! Run with: `cargo test --features "full,http" --test transport_fault_surveyed_98`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "auth", feature = "http"))]

use std::net::TcpListener;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

use bsv_rs::auth::{AuthFetch, AuthFetchOptions};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::transaction::{LivePolicy, LivePolicyConfig, TransportFault};
use bsv_rs::wallet::ProtoWallet;
use bsv_rs::Error;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[path = "../src/util/wall_paced_clock_tests.rs"]
mod wall_paced_clock;

#[path = "support/body_stub.rs"]
#[allow(dead_code)] // the stub's settled count, read by another file's cells
mod body_stub;

fn closed_port_url() -> String {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    format!("http://127.0.0.1:{port}")
}

fn policy(url: &str, timeout_ms: u64) -> LivePolicy {
    LivePolicy::with_config(
        LivePolicyConfig::default()
            .with_policy_url(format!("{url}/v1/policy"))
            .with_timeout_ms(timeout_ms),
    )
    .unwrap()
}

/// `err` is the live policy's own class with `words` at its head.
fn assert_fee_model_error(what: &str, err: &Error, words: &str) {
    match err {
        Error::FeeModelError(text) => assert!(text.starts_with(words), "{what}: {text}"),
        other => panic!("{what}: expected FeeModelError, got {other:?}"),
    }
    assert_eq!(err.transport_fault(), None, "{what}");
}

/// `err` is the one transport class, `fault` with `status`, `words` at the
/// head of its detail.
fn assert_fault(what: &str, err: &Error, fault: TransportFault, status: Option<u16>, words: &str) {
    match err {
        Error::TransportFault {
            fault: got,
            status: got_status,
            detail,
        } => {
            assert_eq!((*got, *got_status), (fault, status), "{what}: {detail}");
            assert!(detail.starts_with(words), "{what}: {detail}");
        }
        other => panic!("{what}: expected TransportFault, got {other:?}"),
    }
}

/// A loopback host on the test's runtime (`wall_paced_clock`) that reads
/// one request's head and, for a `GET` of the policy's path alone, waits
/// `wait` of the test's clock and writes `answer`; any other method or path
/// is answered 418 at once, which no cell expects. It accepts one connection
/// and closes its listener there, so a second request is refused, which no
/// cell expects either: each cell pins one `GET /v1/policy`.
async fn answer_once(wait: Duration, answer: &'static [u8]) -> String {
    let addr = wall_paced_clock::serve_on_runtime(move |mut s| async move {
        let head = wall_paced_clock::read_head(&mut s).await;
        if !head.is_some_and(|(h, _, _)| h.starts_with("get /v1/policy ")) {
            drop(
                s.write_all(b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n")
                    .await,
            );
            return;
        }
        tokio::time::sleep(wait).await;
        drop(s.write_all(answer).await);
        drop(s.flush().await);
    })
    .await;
    format!("http://{addr}")
}

// A refused connection, and a body that never ends after its head, bounded
// by the policy's timeout: neither can be moved across its bound by a
// runner's stall, so both stay on the wall clock.
#[tokio::test]
async fn the_live_policy_answers_a_refused_connection_and_a_stalled_body_98() {
    let refused = policy(&closed_port_url(), 30_000);
    let err = refused.refresh().await.unwrap_err();
    assert_fault(
        "refused",
        &err,
        TransportFault::NeverSent,
        None,
        "Policy fetch failed: ",
    );

    let stub = body_stub::BodyStub::stalled().await;
    let ms = body_stub::DOOR_TIMEOUT.as_millis() as u64;
    let err = stub
        .stalled_once("live policy stalled body", || async {
            policy(&stub.url, ms).refresh().await
        })
        .await
        .unwrap_err();
    assert_fault(
        "stalled body",
        &err,
        TransportFault::MayHaveBeenReceived,
        None,
        "Failed to parse policy: ",
    );
}

// Every other fault under a 300 ms timeout, each host on the test's runtime
// and the test on the paused clock held to the wall clock's pace. Its host
// writes, and a writing host cannot see when the client has read, so it cannot
// hold the clock (`wall_paced_clock`): a runner slow enough to keep a write in
// the kernel past 300 ms (an answer given at once) can still cross the bound.
#[tokio::test(start_paused = true)]
async fn the_live_policy_answers_the_one_class_for_every_fault_98() {
    wall_paced_clock::hold_to_wall_pace();
    // A timeout, a 429, a 503 and a 502, each asked once
    let limited = TransportFault::RateLimited {
        retry_after_ms: Some(5_000),
    };
    for (what, wait, answer, fault, status, words) in [
        (
            "timeout",
            Duration::from_secs(5),
            &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
            TransportFault::MayHaveBeenReceived,
            None,
            "Policy fetch failed: ",
        ),
        (
            "429",
            Duration::ZERO,
            &b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n"[..],
            limited,
            Some(429),
            "Policy endpoint returned HTTP 429",
        ),
        (
            "503",
            Duration::ZERO,
            &b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"[..],
            TransportFault::MayHaveBeenReceived,
            Some(503),
            "Policy endpoint returned HTTP 503",
        ),
        (
            "502",
            Duration::ZERO,
            &b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"[..],
            TransportFault::MayHaveBeenReceived,
            Some(502),
            "Policy endpoint returned HTTP 502",
        ),
    ] {
        let live = policy(&answer_once(wait, answer).await, 300);
        let err = live.refresh().await.unwrap_err();
        assert_fault(what, &err, fault, status, words);
        assert_eq!(live.cached_rate(), None, "{what}: nothing cached");
    }

    // A status the host states and a malformed 2xx body: its own class
    for (what, answer, words) in [
        (
            "404",
            &b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"[..],
            "Policy endpoint returned HTTP 404",
        ),
        (
            "500",
            &b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"[..],
            "Policy endpoint returned HTTP 500",
        ),
        (
            "malformed",
            &b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"policy\": "[..],
            "Failed to parse policy: ",
        ),
    ] {
        let live = policy(&answer_once(Duration::ZERO, answer).await, 300);
        let err = live.refresh().await.unwrap_err();
        assert_fee_model_error(what, &err, words);
        assert_eq!(live.cached_rate(), None, "{what}: nothing cached");
    }
}

/// A transport that asks for the unauthenticated fallback, as #423's
/// fallback tests do.
struct Refusal;
#[async_trait::async_trait]
impl bsv_rs::auth::Transport for Refusal {
    async fn send(&self, _: &bsv_rs::auth::AuthMessage) -> bsv_rs::Result<()> {
        Err(Error::AuthError(
            "HTTP server failed to authenticate".into(),
        ))
    }
    fn set_callback(&self, _: Box<bsv_rs::auth::transports::TransportCallback>) {}
    fn clear_callback(&self) {}
}

fn falling_back() -> AuthFetch<ProtoWallet, Refusal> {
    AuthFetch::with_transport_factory(
        ProtoWallet::new(Some(PrivateKey::random())),
        None,
        None,
        |_| Refusal,
    )
}

#[tokio::test]
async fn auth_fetch_falls_back_into_the_one_class_98() {
    // A connection never made: the fallback's request never left
    let url = format!("{}/resource", closed_port_url());
    let err = falling_back()
        .fetch(&url, AuthFetchOptions::default())
        .await
        .unwrap_err();
    assert_fault(
        "refused",
        &err,
        TransportFault::NeverSent,
        None,
        "fetch failed",
    );

    // A gateway's status and a limiter's, each asked once, the reference's
    // words in the detail
    let limited = TransportFault::RateLimited {
        retry_after_ms: Some(4_000),
    };
    for (status, answer, fault) in [
        (
            503,
            ResponseTemplate::new(503),
            TransportFault::MayHaveBeenReceived,
        ),
        (
            502,
            ResponseTemplate::new(502),
            TransportFault::MayHaveBeenReceived,
        ),
        (
            429,
            ResponseTemplate::new(429).insert_header("Retry-After", "4"),
            limited,
        ),
        (
            503,
            ResponseTemplate::new(503).insert_header("Retry-After", "4"),
            limited,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(path("/resource"))
            .respond_with(answer)
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}/resource", server.uri());
        let err = falling_back()
            .fetch(&url, AuthFetchOptions::default())
            .await
            .unwrap_err();
        assert_fault(
            &status.to_string(),
            &err,
            fault,
            Some(status),
            &format!("Request failed with status: {status}"),
        );
    }

    // A status the host states stays its own refusal, in the reference's words
    let server = MockServer::start().await;
    Mock::given(path("/resource"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("{}/resource", server.uri());
    let err = falling_back()
        .fetch(&url, AuthFetchOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        Error::AuthError("Request failed with status: 404".into())
    );
}

fn auth_fetch() -> AuthFetch<ProtoWallet> {
    AuthFetch::new(ProtoWallet::new(Some(PrivateKey::random())), None, None)
}

#[tokio::test]
async fn auth_fetch_answers_the_one_class_through_its_transport_98() {
    // A connection never made: the handshake never left
    let url = format!("{}/resource", closed_port_url());
    let err = tokio::time::timeout(
        Duration::from_secs(20),
        auth_fetch().fetch(&url, AuthFetchOptions::default()),
    )
    .await
    .expect("the fetch ends")
    .unwrap_err();
    assert_eq!(
        err.transport_fault(),
        Some(TransportFault::NeverSent),
        "{err:?}"
    );

    // A handshake answered 503 by a gateway, asked once
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/.well-known/auth"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("{}/resource", server.uri());
    let err = tokio::time::timeout(
        Duration::from_secs(20),
        auth_fetch().fetch(&url, AuthFetchOptions::default()),
    )
    .await
    .expect("the fetch ends")
    .unwrap_err();
    assert!(
        matches!(
            err,
            Error::TransportFault {
                fault: TransportFault::MayHaveBeenReceived,
                status: Some(503),
                ..
            }
        ),
        "{err:?}"
    );
}

/// A loopback host that reads the request's head and writes `answer`.
fn raw_answer(answer: &'static [u8]) -> String {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut seen = Vec::new();
            let mut buf = [0u8; 1024];
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            drop(s.write_all(answer));
            drop(s.flush());
        }
    });
    format!("http://{addr}/resource")
}

// The fallback reads `Retry-After` as the one classifier reads it at every
// other door (#98): a value that is no visible text is no wait, so a 503
// carrying one is a gateway's `MayHaveBeenReceived`; a repeated header's wait
// is the value sent earliest, where the joined copy of the answer's headers
// held no wait at all.
#[tokio::test]
async fn the_fallback_reads_retry_after_as_the_classifier_does_98() {
    let url = raw_answer(b"HTTP/1.1 503 X\r\nRetry-After: \xff\r\nContent-Length: 0\r\n\r\n");
    let err = falling_back()
        .fetch(&url, AuthFetchOptions::default())
        .await
        .unwrap_err();
    assert_fault(
        "latin-1",
        &err,
        TransportFault::MayHaveBeenReceived,
        Some(503),
        "Request failed with status: 503",
    );
    let url = raw_answer(
        b"HTTP/1.1 429 X\r\nRetry-After: 3\r\nRetry-After: 9\r\nContent-Length: 0\r\n\r\n",
    );
    let err = falling_back()
        .fetch(&url, AuthFetchOptions::default())
        .await
        .unwrap_err();
    assert_fault(
        "repeated",
        &err,
        TransportFault::RateLimited {
            retry_after_ms: Some(3_000),
        },
        Some(429),
        "Request failed with status: 429",
    );
}

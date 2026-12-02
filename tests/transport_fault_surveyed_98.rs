//! The doors the chaos suite had not surveyed (Calhooon/bsv-rs#98, the
//! census's row 7): the live fee policy and AuthFetch, each under the fault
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
//! - AuthFetch reaches the host through `SimplifiedFetchTransport`, whose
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

use bsv_rs::auth::{AuthFetch, AuthFetchOptions};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::transaction::{LivePolicy, LivePolicyConfig, TransportFault};
use bsv_rs::wallet::ProtoWallet;
use bsv_rs::Error;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

#[tokio::test]
async fn the_live_policy_answers_the_one_class_for_every_fault_98() {
    // A connection never made
    let refused = policy(&closed_port_url(), 30_000);
    let err = refused.refresh().await.unwrap_err();
    assert_fault(
        "refused",
        &err,
        TransportFault::NeverSent,
        None,
        "Policy fetch failed: ",
    );

    // A timeout, a 429, a 503 and a 502, each asked once
    let limited = TransportFault::RateLimited {
        retry_after_ms: Some(5_000),
    };
    for (what, answer, fault, status, words) in [
        (
            "timeout",
            ResponseTemplate::new(200).set_delay(Duration::from_secs(5)),
            TransportFault::MayHaveBeenReceived,
            None,
            "Policy fetch failed: ",
        ),
        (
            "429",
            ResponseTemplate::new(429).insert_header("Retry-After", "5"),
            limited,
            Some(429),
            "Policy endpoint returned HTTP 429",
        ),
        (
            "503",
            ResponseTemplate::new(503),
            TransportFault::MayHaveBeenReceived,
            Some(503),
            "Policy endpoint returned HTTP 503",
        ),
        (
            "502",
            ResponseTemplate::new(502),
            TransportFault::MayHaveBeenReceived,
            Some(502),
            "Policy endpoint returned HTTP 502",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/policy"))
            .respond_with(answer)
            .expect(1)
            .mount(&server)
            .await;
        let live = policy(&server.uri(), 300);
        let err = live.refresh().await.unwrap_err();
        assert_fault(what, &err, fault, status, words);
        assert_eq!(live.cached_rate(), None, "{what}: nothing cached");
    }

    // A status the host states and a malformed 2xx body: its own class
    for (what, answer, words) in [
        (
            "404",
            ResponseTemplate::new(404),
            "Policy endpoint returned HTTP 404",
        ),
        (
            "500",
            ResponseTemplate::new(500),
            "Policy endpoint returned HTTP 500",
        ),
        (
            "malformed",
            ResponseTemplate::new(200).set_body_raw("{\"policy\": ", "application/json"),
            "Failed to parse policy: ",
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/policy"))
            .respond_with(answer)
            .expect(1)
            .mount(&server)
            .await;
        let live = policy(&server.uri(), 300);
        let err = live.refresh().await.unwrap_err();
        assert_fee_model_error(what, &err, words);
        assert_eq!(live.cached_rate(), None, "{what}: nothing cached");
    }

    // A body that never ends after its head, bounded by the policy's timeout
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
            let _ = s.write_all(answer);
            let _ = s.flush();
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

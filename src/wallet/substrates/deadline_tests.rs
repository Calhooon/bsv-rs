//! The caller deadline and the per-runtime client on both HTTP substrates
//! (#1388): a stalled call under a deadline is cut with
//! `Error::WalletDeadlineExceeded` and sent once; a call answered within its
//! deadline is not cut; a zero deadline cuts; the deadline is off by default;
//! a substrate built once is driven under each runtime on a connection of
//! that runtime's, without hanging; and calls under one runtime share one
//! connection.
//! Hermetic loopback stubs, no default port.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use super::{HttpWalletJson, HttpWalletWire};
use crate::wallet::wire::{WalletCall, WalletWire};
use crate::Error;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A deadline wide enough that connect and send always reach the stub on
/// loopback before the cut, even under load, while the stub never answers.
const STALL_DEADLINE: Duration = Duration::from_secs(2);

/// A loopback stub that accepts connections, reads each request and holds it
/// open without answering, counting the requests it reads. A call to it waits
/// until its deadline.
fn stalling_stub() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { break };
            let mut buf = [0u8; 2048];
            // Read the request, count it, then hold the connection open.
            let _ = stream.read(&mut buf);
            counter.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    (format!("http://{addr}"), requests)
}

/// A loopback stub that answers each request at once with a 200 and a short
/// body, then closes. The wire substrate returns that body on a 2xx.
fn answering_stub() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { break };
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

/// A getVersion wire frame: the call code and a zero originator length.
fn get_version_frame() -> [u8; 2] {
    [WalletCall::GetVersion.as_u8(), 0u8]
}

/// Awaits `call` against the stalling stub, then asserts it was cut with
/// [`Error::WalletDeadlineExceeded`] (its own error, not a transport fault or a
/// refusal) and that the stub saw exactly one request (a cut call is not sent
/// twice).
async fn assert_cut_once<T: std::fmt::Debug>(
    requests: &Arc<AtomicUsize>,
    call: impl std::future::Future<Output = Result<T, Error>>,
) {
    let err = call
        .await
        .expect_err("the stalled call is cut at the deadline");
    assert!(
        matches!(err, Error::WalletDeadlineExceeded { .. }),
        "a cut call is its own error, not a transport fault or a refusal: {err:?}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "a cut call is sent once"
    );
}

#[tokio::test]
async fn a_deadline_cuts_a_stalled_json_call_and_sends_it_once_1388() {
    let (base_url, requests) = stalling_stub();
    let client = HttpWalletJson::new(Some("app.example.com".into()), Some(base_url))
        .expect("the substrate is configured")
        .with_deadline(STALL_DEADLINE);
    assert_eq!(client.deadline(), Some(STALL_DEADLINE));
    assert_cut_once(&requests, client.get_version(None)).await;
}

#[tokio::test]
async fn a_deadline_cuts_a_stalled_wire_call_and_sends_it_once_1388() {
    let (base_url, requests) = stalling_stub();
    // No originator, so a frame with no originator passes intake.
    let wire = HttpWalletWire::new(None, Some(base_url))
        .expect("the wire is configured")
        .with_deadline(STALL_DEADLINE);
    assert_eq!(wire.deadline(), Some(STALL_DEADLINE));
    assert_cut_once(&requests, wire.transmit_to_wallet(&get_version_frame())).await;
}

/// A call answered within its deadline is not cut: the deadline bounds the
/// wait, it does not cut a call that completes in time.
#[tokio::test]
async fn a_call_answered_within_its_deadline_is_not_cut_1388() {
    let base_url = answering_stub();
    let wire = HttpWalletWire::new(None, Some(base_url))
        .expect("the wire is configured")
        .with_deadline(STALL_DEADLINE);
    let answer = wire
        .transmit_to_wallet(&get_version_frame())
        .await
        .expect("a call answered within its deadline is not cut");
    assert_eq!(answer, b"ok");
}

/// A zero deadline is a deadline: a call that has not answered by it is cut
/// with `Error::WalletDeadlineExceeded`, not left to wait. The outer ceiling
/// fails the test rather than hanging if a zero deadline is ever ignored.
#[tokio::test]
async fn a_zero_deadline_cuts_the_call_1388() {
    let (base_url, _requests) = stalling_stub();
    let wire = HttpWalletWire::new(None, Some(base_url))
        .expect("the wire is configured")
        .with_deadline(Duration::ZERO);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        wire.transmit_to_wallet(&get_version_frame()),
    )
    .await
    .expect("a zero deadline cuts the call rather than leaving it to wait");
    let err = result.expect_err("a zero deadline cuts the call");
    assert!(
        matches!(err, Error::WalletDeadlineExceeded { .. }),
        "{err:?}"
    );
}

/// The deadline is off by default on both substrates, so a call waits on its
/// user (the late-answer wait is pinned at the client in `origin.rs`).
#[test]
fn the_deadline_is_off_by_default_on_both_substrates_1388() {
    let json = HttpWalletJson::new(Some("app.example.com".into()), None).expect("json");
    let wire = HttpWalletWire::new(Some("app.example.com".into()), None).expect("wire");
    assert_eq!(json.deadline(), None);
    assert_eq!(wire.deadline(), None);
}

/// A loopback stub that keeps each connection open and answers every request
/// on it with a 200 and a short body, counting the connections it accepts. A
/// client that reuses its pooled connection is counted once.
fn keep_alive_stub() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else { break };
            counter.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || answer_each_request(stream));
        }
    });
    (format!("http://{addr}"), connections)
}

/// Answers every request read on `stream` (its head, then the body its
/// `Content-Length` names) until the peer closes it.
fn answer_each_request(mut stream: std::net::TcpStream) {
    let mut pending = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let Some(head_end) = pending.windows(4).position(|w| w == b"\r\n\r\n") else {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
            continue;
        };
        let head = String::from_utf8_lossy(&pending[..head_end]).to_ascii_lowercase();
        let body_len = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let whole = head_end + 4 + body_len;
        while pending.len() < whole {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
            }
        }
        pending.drain(..whole);
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
        if stream
            .write_all(answer)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return;
        }
    }
}

/// A wire call under `runtime`, answered within a ceiling.
fn call_under(runtime: &tokio::runtime::Runtime, wire: &HttpWalletWire) {
    let answer = runtime
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                wire.transmit_to_wallet(&get_version_frame()),
            )
            .await
        })
        .expect("the call completes within the ceiling, no hang")
        .expect("the call is answered");
    assert_eq!(answer, b"ok");
}

/// A substrate built once (binding no runtime) is driven under each of two
/// runtimes: each runtime's calls take a client of its own, so the stub sees
/// one connection a runtime, reused by that runtime's later calls; and once a
/// runtime stops, a call under the other is still answered within a ceiling.
#[test]
fn a_substrate_built_once_is_driven_under_each_runtime_without_hanging_1388() {
    let _alone = one_at_a_time();
    let (base_url, connections) = keep_alive_stub();
    let wire = HttpWalletWire::new(None, Some(base_url)).expect("the wire is configured");
    let a = tokio::runtime::Runtime::new().expect("runtime a");
    let b = tokio::runtime::Runtime::new().expect("runtime b");
    call_under(&a, &wire);
    call_under(&b, &wire);
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "one connection a runtime"
    );
    call_under(&a, &wire);
    call_under(&b, &wire);
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "each runtime reuses its own"
    );
    drop(a);
    call_under(&b, &wire);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// Calls under one runtime share one pooled connection, whichever substrate
/// built by `new` makes them: a hundred calls through two substrates are one
/// connection at the stub (#94).
#[tokio::test]
async fn calls_under_one_runtime_share_one_connection_1388() {
    let (base_url, connections) = keep_alive_stub();
    let one = HttpWalletWire::new(None, Some(base_url.clone())).expect("wire one");
    let two = HttpWalletWire::new(None, Some(base_url)).expect("wire two");
    for round in 0..100 {
        let wire = if round % 2 == 0 { &one } else { &two };
        let answer = wire
            .transmit_to_wallet(&get_version_frame())
            .await
            .expect("the call is answered");
        assert_eq!(answer, b"ok");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

/// The two tests that count a runtime's connections through the process's
/// store run one at a time: the thousand calls of the one would otherwise
/// lengthen the other's window, in which the store's other runtimes can push
/// its runtime's entry out.
static CONNECTION_COUNTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Holds [`CONNECTION_COUNTS`] for the test that takes it.
fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    CONNECTION_COUNTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A program that builds a substrate for each call still reuses the runtime's
/// pooled connection: a thousand calls, each through a substrate built for it,
/// are one connection at the stub (#94).
#[test]
fn a_substrate_built_for_each_call_shares_one_connection_1388() {
    let _alone = one_at_a_time();
    let (base_url, connections) = keep_alive_stub();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the runtime");
    runtime.block_on(async {
        for _ in 0..1000 {
            let wire =
                HttpWalletWire::new(None, Some(base_url.clone())).expect("the wire is configured");
            let answer = wire
                .transmit_to_wallet(&get_version_frame())
                .await
                .expect("the call is answered");
            assert_eq!(answer, b"ok");
        }
    });
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

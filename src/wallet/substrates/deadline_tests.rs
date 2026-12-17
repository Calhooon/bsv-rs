//! The caller deadline and the per-runtime client on both HTTP substrates
//! (#1388): a stalled call under a deadline is cut with
//! `Error::WalletDeadlineExceeded` and sent once; a call answered within its
//! deadline is not cut; a zero deadline cuts; the deadline is off by default;
//! a substrate built once is driven under each runtime on a connection of
//! that runtime's, without hanging; and calls under one runtime share its
//! pooled client.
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
            drop(stream.read(&mut buf));
            counter.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
        // The connections close when the listener ends, not before.
        drop(held);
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
            drop(stream.read(&mut buf));
            drop(
                stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                ),
            );
            drop(stream.flush());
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
/// on it with a 200 and a short body. It numbers the connections it accepts,
/// from 0, and notes for each request it answers the number of the connection
/// that carried it, before it writes the answer.
struct KeepAliveStub {
    url: String,
    connections: Arc<AtomicUsize>,
    served: Arc<std::sync::Mutex<Vec<usize>>>,
}

impl KeepAliveStub {
    /// The connections accepted so far.
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The connection that carried the last request answered. Read after a
    /// call returns, when calls are made one after another, it is the one
    /// that carried that call.
    fn last_served(&self) -> usize {
        *self
            .served
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .expect("a request was answered")
    }
}

fn keep_alive_stub() -> KeepAliveStub {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let connections = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(std::sync::Mutex::new(Vec::new()));
    let counter = Arc::clone(&connections);
    let log = Arc::clone(&served);
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(stream) = incoming else { break };
            let number = counter.fetch_add(1, Ordering::SeqCst);
            let log = Arc::clone(&log);
            std::thread::spawn(move || answer_each_request(stream, number, &log));
        }
    });
    KeepAliveStub {
        url: format!("http://{addr}"),
        connections,
        served,
    }
}

/// Answers every request read on `stream` (its head, then the body its
/// `Content-Length` names) until the peer closes it, noting `number` in
/// `served` for each before the answer is written.
fn answer_each_request(
    mut stream: std::net::TcpStream,
    number: usize,
    served: &std::sync::Mutex<Vec<usize>>,
) {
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
        served
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(number);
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

/// A wire call under `runtime`, answered within a ceiling; answers the
/// number of the stub's connection that carried it.
fn call_under(
    runtime: &tokio::runtime::Runtime,
    wire: &HttpWalletWire,
    stub: &KeepAliveStub,
) -> usize {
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
    stub.last_served()
}

/// A substrate built once (binding no runtime) is driven under each of two
/// runtimes: no call under one runtime is carried on a connection a call
/// under the other used, since each runtime's calls take a client of that
/// runtime's; and once a runtime stops, a call under the other is answered
/// within a ceiling, on none of the stopped runtime's connections.
///
/// The test names the connection that carried each call rather than counting
/// connections: the store of runtimes' clients is the process's and keeps
/// eight, and this binary's other tests call under runtimes of their own, so
/// a runtime's client can leave the store between two of its calls and the
/// runtime is given a new client and a new connection (an absent entry costs
/// a connection, never a wait). A count of connections moves with that; which
/// runtime a connection serves does not. The count of a runtime's reuse is
/// held in `tests/wallet_http_pool_94.rs`, a process whose tests run one at a
/// time.
#[test]
fn a_substrate_built_once_is_driven_under_each_runtime_without_hanging_1388() {
    let stub = keep_alive_stub();
    let wire = HttpWalletWire::new(None, Some(stub.url.clone())).expect("the wire is configured");
    let a = tokio::runtime::Runtime::new().expect("runtime a");
    let b = tokio::runtime::Runtime::new().expect("runtime b");
    let mut under_a = std::collections::BTreeSet::new();
    let mut under_b = std::collections::BTreeSet::new();
    under_a.insert(call_under(&a, &wire, &stub));
    under_b.insert(call_under(&b, &wire, &stub));
    under_a.insert(call_under(&a, &wire, &stub));
    under_b.insert(call_under(&b, &wire, &stub));
    assert!(
        under_a.is_disjoint(&under_b),
        "a runtime is not handed the other's connection: a {under_a:?}, b {under_b:?}"
    );
    drop(a);
    let after = call_under(&b, &wire, &stub);
    assert!(
        !under_a.contains(&after),
        "a call after a runtime stops is not carried on that runtime's connection: \
         {after} among a's {under_a:?}"
    );
}

/// The calls of one runtime share its pooled client, whichever substrate
/// built by `new` makes them: a hundred calls through two substrates, in
/// turn, take far fewer connections than calls, and a call of the second
/// substrate is carried on the connection a call of the first had just used.
///
/// Two defects are guarded (#94). A client built for each call opens a
/// connection a call: the bound of one connection for every ten calls
/// catches it. A client built for each substrate opens one connection a
/// substrate, two in all, inside that bound: the check that some call of the
/// second substrate rode the connection the first had just used catches it,
/// since two clients never hand each other a connection. That check is held
/// over the whole run, not over one pair of calls, so a runtime's client
/// leaving the store between two calls (the store is shared with this
/// binary's other tests) moves no verdict. The count of a runtime's reuse is
/// held, with the margin its own file states, in
/// `tests/wallet_http_pool_94.rs`, a process whose tests run one at a time.
#[tokio::test]
async fn calls_under_one_runtime_share_its_pooled_client_1388() {
    let stub = keep_alive_stub();
    let one = HttpWalletWire::new(None, Some(stub.url.clone())).expect("wire one");
    let two = HttpWalletWire::new(None, Some(stub.url.clone())).expect("wire two");
    let mut rounds = Vec::with_capacity(SHARED_CALLS);
    for round in 0..SHARED_CALLS {
        let wire = if round % 2 == 0 { &one } else { &two };
        let answer = wire
            .transmit_to_wallet(&get_version_frame())
            .await
            .expect("the call is answered");
        assert_eq!(answer, b"ok");
        rounds.push((round, stub.last_served()));
    }
    let opened = stub.connections();
    assert!(
        (1..=SHARED_CALLS / 10).contains(&opened),
        "{opened} connections for {SHARED_CALLS} calls"
    );
    assert!(
        rounds
            .windows(2)
            .any(|w| w[0].0 % 2 == 0 && w[1].0 % 2 == 1 && w[0].1 == w[1].1),
        "no call of the second substrate rode the connection the first had just used: \
         a client a substrate ({rounds:?})"
    );
}

/// The calls of the two sharing tests.
const SHARED_CALLS: usize = 100;

/// A program that builds a substrate for each call still reuses the runtime's
/// pooled connection: a thousand calls, each through a substrate built for it,
/// take far fewer connections than calls (#94), on the terms of the test
/// above.
#[test]
fn a_substrate_built_for_each_call_shares_the_pooled_client_1388() {
    const CALLS: usize = 1000;
    let stub = keep_alive_stub();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("the runtime");
    runtime.block_on(async {
        for _ in 0..CALLS {
            let wire =
                HttpWalletWire::new(None, Some(stub.url.clone())).expect("the wire is configured");
            let answer = wire
                .transmit_to_wallet(&get_version_frame())
                .await
                .expect("the call is answered");
            assert_eq!(answer, b"ok");
        }
    });
    let opened = stub.connections();
    assert!(
        (1..=CALLS / 10).contains(&opened),
        "{opened} connections for {CALLS} calls"
    );
}

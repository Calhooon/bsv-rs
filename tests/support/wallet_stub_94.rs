//! A wallet stub that counts the connections it accepts (#94), shared by
//! `tests/wallet_http_pool_94.rs`, `tests/wallet_http_pool_cap_94.rs` and
//! `benches/wallet_http.rs`. It binds `127.0.0.1` on a port of the kernel's
//! choosing, reads each whole request (the head, then `Content-Length` bytes
//! of body) and writes one fixed answer, on plain threads, so a test may use
//! it from several runtimes and a bench from none of its own.
//!
//! A connection is kept open for the next request unless the stub was built
//! closing, which answers `Connection: close` and closes after each answer:
//! the far side that allows no reuse, a connection a call whatever the client
//! pools. The count is of accepted connections.
#![allow(dead_code)] // each includer uses a part of it

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// `getHeight`'s recorded answer (`tests/fixtures/http_json/getHeight.json`,
/// the case `full`).
pub(crate) const HEIGHT_BODY: &str = r#"{"height":800000}"#;

/// The height [`HEIGHT_BODY`] carries.
pub(crate) const HEIGHT: u64 = 800_000;

/// Holds each arrival until `n` have arrived, and none after that.
pub(crate) struct Gate {
    n: usize,
    arrived: Mutex<usize>,
    all_here: Condvar,
}

impl Gate {
    pub(crate) fn of(n: usize) -> Arc<Self> {
        Arc::new(Self {
            n,
            arrived: Mutex::new(0),
            all_here: Condvar::new(),
        })
    }

    /// Blocks the thread until `n` have arrived. An arrival that never comes
    /// is a panic after thirty seconds and never a hung test.
    pub(crate) fn arrive(&self) {
        let mut arrived = self.arrived.lock().expect("the gate");
        *arrived += 1;
        self.all_here.notify_all();
        let (_arrived, waited) = self
            .all_here
            .wait_timeout_while(arrived, Duration::from_secs(30), |n| *n < self.n)
            .expect("the gate");
        assert!(!waited.timed_out(), "fewer than {} arrived", self.n);
    }
}

/// The stub's origin and its count of accepted connections.
pub(crate) struct WalletStub {
    pub url: String,
    connections: Arc<AtomicUsize>,
}

impl WalletStub {
    /// Answers every request `200` with [`HEIGHT_BODY`], the connection kept.
    pub(crate) fn height() -> Self {
        Self::start(ok_json(HEIGHT_BODY, false), false, Gate::of(1))
    }

    /// As [`Self::height`], but nothing is answered until `n` requests are in
    /// hand: `n` calls made at once are then on `n` connections, each its
    /// call's own, since none is free to be handed on before that.
    pub(crate) fn height_once_in_hand(n: usize) -> Self {
        Self::start(ok_json(HEIGHT_BODY, false), false, Gate::of(n))
    }

    /// Answers every request `200` with [`HEIGHT_BODY`] and `Connection:
    /// close`, then closes: no connection serves a second request.
    pub(crate) fn height_closing() -> Self {
        Self::start(ok_json(HEIGHT_BODY, true), true, Gate::of(1))
    }

    /// Answers every request with `answer`, a whole response as written, the
    /// connection kept.
    pub(crate) fn answering(answer: Vec<u8>) -> Self {
        Self::start(answer, false, Gate::of(1))
    }

    /// The connections accepted so far.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn start(answer: Vec<u8>, close: bool, gate: Arc<Gate>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("the bound address")
        );
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        let answer = Arc::new(answer);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let answer = Arc::clone(&answer);
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || serve(stream, &answer, close, &gate));
            }
        });
        Self { url, connections }
    }
}

fn ok_json(body: &str, close: bool) -> Vec<u8> {
    let connection = if close { "Connection: close\r\n" } else { "" };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{connection}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Serves one connection until the far side closes it (or, closing, after
/// one answer).
fn serve(mut stream: TcpStream, answer: &[u8], close: bool, gate: &Gate) {
    drop(stream.set_nodelay(true));
    let mut pending = Vec::new();
    while read_request(&mut stream, &mut pending) {
        gate.arrive();
        if stream.write_all(answer).is_err() || close {
            return;
        }
    }
}

/// Reads one whole request off `stream`, `pending` holding what was read
/// past the request before it; `false` when the far side closed.
fn read_request(stream: &mut TcpStream, pending: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(at) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&pending[..head_end]).to_ascii_lowercase();
    let body_len = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while pending.len() < head_end + body_len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
    }
    pending.drain(..head_end + body_len);
    true
}

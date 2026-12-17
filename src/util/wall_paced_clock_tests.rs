#![cfg(test)]
//! A paused Tokio clock that runs no faster than the wall clock, for the
//! tests whose verdict is an event against a time bound over a loopback
//! socket (the idle gap, the read deadline, #1162).
//!
//! On a paused clock (`#[tokio::test(start_paused = true)]`) a test's time
//! moves only while its runtime runs or sits idle. On its own, a paused clock
//! jumps to the next timer as soon as the runtime has no task to run, which a
//! loopback socket's bytes still on their way through the kernel would not
//! stop. [`hold_to_wall_pace`] keeps a timer a millisecond ahead and blocks
//! the thread a wall millisecond each time it fires, so the clock never runs
//! ahead of the wall clock by more than a millisecond. That alone still lets
//! the clock run while a far side's step is on its way (bytes the kernel
//! carries, a step late for any other reason): the idle wall time is charged
//! to the bound under test, so a runner slow enough can move an event across
//! it. A far side that reads, and so can tell when its step has come, waits
//! inside [`with_the_clock_held`], which stands the clock still (#1187); a far
//! side that writes cannot, and its test relies on its stated allowance.
//!
//! Every task of such a test (the server included) runs on the test's one
//! runtime and paces itself by `tokio::time`; the one thread of its own is
//! the far side of `with_the_clock_held`'s own test, whose lateness is the
//! point of that test.
//!
//! Each item stands only in the test builds that call it: the pacing and the
//! hold in a build with `websocket`, or `http` with `auth` or `storage`, the
//! two loopback helpers in a build with `http` and `auth` or `storage`, and
//! the Ping in a build with `websocket`. An integration test reaches the file
//! by a `#[path]` include and sends no Ping, so the Ping alone carries an
//! allowance.

#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
use std::time::Duration;

#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
/// The step of the clock: how far it may run ahead of the wall clock.
const STEP: Duration = Duration::from_millis(1);

#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
/// Holds the paused clock of the current runtime to the wall clock's pace.
/// Call it once at the start of a `start_paused` test; the task ends with the
/// test's runtime.
pub(crate) fn hold_to_wall_pace() {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(STEP).await;
            std::thread::sleep(STEP);
        }
    });
}

#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
/// How long a hold lasts at most, by the wall clock: a far side that never
/// answers ends the hold here and the test fails by its own assertion, never
/// hangs. No wait a test holds is meant to come near it.
const HOLD_GUARD: Duration = Duration::from_secs(60);

#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
/// Runs `f` with the paused clock standing still (#1187). The wall-paced
/// clock moves a millisecond for each wall millisecond the runtime waits, so
/// a step of the far side that is on its way through the kernel (or late for
/// any other reason) is charged against the bound under test: the release
/// run of `v0.9.13` (run 49937092416) dropped a connection whose server
/// pinged ten times inside its deadline. A paused clock does not advance
/// while a task of Tokio's blocking pool runs, so a wait inside `f` costs the
/// clock nothing, and a far side that waits here for its own step to land
/// cannot be overtaken by a bound however slow the host.
pub(crate) async fn with_the_clock_held<F: std::future::Future>(f: F) -> F::Output {
    let (done, waiting) = std::sync::mpsc::channel::<()>();
    let holder = tokio::task::spawn_blocking(move || {
        let _ = waiting.recv_timeout(HOLD_GUARD);
    });
    let out = f.await;
    drop(done);
    let _ = holder.await;
    out
}

#[cfg(feature = "websocket")]
#[allow(
    dead_code,
    reason = "an integration test includes this file by path and sends no Ping"
)]
/// Sends a Ping on `ws` and reads to its Pong with the clock held: a client
/// answers a Ping at its next read, after its read deadline has been reset,
/// so a Ping on its way costs that deadline nothing (#1187). `false` when the
/// connection ends first.
pub(crate) async fn ping_with_the_clock_held<S>(
    ws: &mut tokio_tungstenite::WebSocketStream<S>,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::{SinkExt, StreamExt};
    with_the_clock_held(async {
        let ping = tokio_tungstenite::tungstenite::Message::Ping(
            tokio_tungstenite::tungstenite::Bytes::default(),
        );
        if ws.send(ping).await.is_err() {
            return false;
        }
        while let Some(Ok(frame)) = ws.next().await {
            if frame.is_pong() {
                return true;
            }
        }
        false
    })
    .await
}

// A far side late by the wall clock costs a held clock nothing: a byte a
// thread sends 300 wall milliseconds after the connection opens is read
// with the paused clock where it stood. Read on the wall-paced clock alone,
// the same wait moves the clock by up to the 300 ms (#1187).
#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
#[tokio::test(start_paused = true)]
async fn a_far_side_late_by_the_wall_costs_the_held_clock_nothing_1187() {
    use std::io::Write;
    use tokio::io::AsyncReadExt;
    hold_to_wall_pace();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let far = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        std::thread::sleep(Duration::from_millis(300));
        s.write_all(b"x").expect("write");
    });
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let started = tokio::time::Instant::now();
    let mut byte = [0u8; 1];
    let read = with_the_clock_held(s.read(&mut byte)).await.expect("read");
    assert_eq!((read, byte), (1, *b"x"));
    assert_eq!(
        started.elapsed(),
        Duration::ZERO,
        "the clock moved while the far side's byte was on its way"
    );
    far.join().expect("the far side");
}

// The clock is held to the wall clock's pace: 200 ms of the paused clock
// take at least 200 wall milliseconds. Without the pacing task the paused
// clock jumps to the timer at once and the wall check fails.
#[cfg(any(
    feature = "websocket",
    all(feature = "http", any(feature = "auth", feature = "storage"))
))]
#[tokio::test(start_paused = true)]
async fn the_paused_clock_runs_no_faster_than_the_wall_clock_1162() {
    hold_to_wall_pace();
    let (wall, paused) = (std::time::Instant::now(), tokio::time::Instant::now());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        wall.elapsed() >= Duration::from_millis(200),
        "the paused clock ran ahead of the wall clock"
    );
    assert!(paused.elapsed() >= Duration::from_millis(200));
}

#[cfg(all(feature = "http", any(feature = "auth", feature = "storage")))]
/// A loopback server for one connection on the test's runtime (hermetic: an
/// ephemeral port), so that it keeps the test's clock; `f` is handed the
/// accepted stream, and the listener is closed at that accept, so a second
/// connection is refused and a client that sends twice is seen.
pub(crate) async fn serve_on_runtime<F, Fut>(f: F) -> std::net::SocketAddr
where
    F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        if let Ok((s, _)) = listener.accept().await {
            drop(listener);
            f(s).await;
        }
    });
    addr
}

#[cfg(all(feature = "http", any(feature = "auth", feature = "storage")))]
/// Reads a request's head on the test's runtime: the head's text lower-cased,
/// its `Content-Length` (0 when it names none) and the bytes of the body read
/// with it; `None` when the connection ends first.
pub(crate) async fn read_head(s: &mut tokio::net::TcpStream) -> Option<(String, usize, usize)> {
    use tokio::io::AsyncReadExt;
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut buf).await.unwrap_or(0);
        if n == 0 {
            return None;
        }
        seen.extend_from_slice(&buf[..n]);
        if let Some(i) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&seen[..head_end]).to_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    Some((head, length, seen.len() - head_end))
}

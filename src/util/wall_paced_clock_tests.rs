#![cfg(test)]
//! A paused Tokio clock that runs no faster than the wall clock, for the
//! tests whose verdict is an event against a time bound over a loopback
//! socket (the idle gap, the read deadline, #1162).
//!
//! On a paused clock (`#[tokio::test(start_paused = true)]`) a test's time
//! moves only while its runtime's thread runs, so a host that holds the thread
//! back holds the clock with it: a stall of the runner cannot move an event
//! across a bound. On its own, a paused clock jumps to the next timer as soon
//! as the runtime has no task to run, which a loopback socket's bytes still on
//! their way through the kernel would not stop. [`hold_to_wall_pace`] keeps a
//! timer a millisecond ahead and blocks the thread a wall millisecond each
//! time it fires, so the clock never runs ahead of the wall clock by more than
//! a millisecond and a socket's bytes arrive in the time they take.
//!
//! Every task of such a test (the server included) runs on the test's one
//! runtime and paces itself by `tokio::time`, never by `std::thread::sleep`
//! on a thread of its own, so that no part of the exchange keeps a clock the
//! stall does not hold.
//!
//! Each item stands only in the test builds that call it: the pacing in a
//! build with `websocket`, or `http` with `auth` or `storage`, and the two
//! loopback helpers in a build with `http` and `auth` or `storage`; so no
//! build holds an item it does not call, and no allowance is needed. An
//! integration test reaches the file by a `#[path]` include.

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

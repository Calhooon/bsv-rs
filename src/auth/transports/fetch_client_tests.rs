#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
use super::*;
use std::io::{Read, Write};
use std::time::Duration;

#[test]
fn the_default_fallback_bound_is_thirty_seconds_1162() {
    assert_eq!(DEFAULT_FETCH_IDLE_TIMEOUT_MS, 30_000);
    // The no-argument builder (used by `AuthFetch`'s constructor) builds, with
    // no total and no read timeout: reqwest's `Debug` names a set total by its
    // type (`TotalTimeout`) and a read one as `read_timeout`; the connect
    // timeout is its connector's. The control keeps the check from passing
    // vacuously.
    let control = NativeFetchClient::builder()
        .timeout(Duration::from_secs(1))
        .build()
        .expect("control");
    assert!(format!("{control:?}").contains("TotalTimeout"));
    let client = format!("{:?}", default_client());
    assert!(
        !client.contains("TotalTimeout") && !client.contains("read_timeout"),
        "the fallback client must carry no total or read timeout: {client}"
    );
}

// A loopback server for one exchange (hermetic: an ephemeral port).
fn serve(f: impl FnOnce(std::net::TcpStream) + Send + 'static) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf); // the request (no body)
            f(s);
        }
    });
    format!("http://{addr}/x")
}

// A stalled server: the fallback answers a bounded transport fault at the gap.
#[tokio::test]
async fn the_fetch_fallback_ends_a_stalled_answer_at_its_idle_gap_1162() {
    let url = serve(|_s| std::thread::sleep(Duration::from_secs(30)));
    let client = default_client_with_connect_timeout(300);
    let options = AuthFetchOptions::default();
    let started = std::time::Instant::now();
    let bounded = tokio::time::timeout(
        Duration::from_secs(10),
        fetch(
            &client,
            &url,
            &options,
            16 * 1024 * 1024,
            Some(Duration::from_millis(300)),
        ),
    )
    .await
    .expect("the gap must end the exchange before the ceiling");
    // The gap ran out after the request left: a fault of the way (#98)
    assert_eq!(
        bounded.unwrap_err(),
        Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: "fetch failed".into(),
        }
    );
    assert!(
        started.elapsed() >= Duration::from_millis(290),
        "ended early"
    );
}

// An answer arriving a byte every 100 ms for 1.5 s, past the 1 s gap, is
// honest progress and is read whole: the default bounds no total. A total
// bound of the same figure cut it. Each pause is a tenth of the gap (a third
// until the full matrix of 2026-12-02), so a pause stretched five times by a
// loaded runner is still inside it.
#[tokio::test]
async fn the_fetch_fallback_reads_a_steady_slow_answer_past_its_gap_1162() {
    let url = serve(|mut s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n");
        for _ in 0..15 {
            std::thread::sleep(Duration::from_millis(100));
            let _ = s.write_all(b"b");
            let _ = s.flush();
        }
    });
    let client = default_client_with_connect_timeout(300);
    let options = AuthFetchOptions::default();
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fetch(
            &client,
            &url,
            &options,
            16 * 1024 * 1024,
            Some(Duration::from_millis(1_000)),
        ),
    )
    .await
    .expect("the ceiling")
    .expect("a steady answer is read whole")
    .0;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, b"bbbbbbbbbbbbbbb");
}

// `fetch` with no gap waits for a late answer (the gap `AuthFetch::with_client`
// passes, pinned by `the_default_fallback_carries_its_gap_and_a_callers_client_none_1162`).
#[tokio::test]
async fn no_gap_waits_for_a_late_answer_1162() {
    let url = serve(|mut s| {
        std::thread::sleep(Duration::from_millis(900));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let options = AuthFetchOptions::default();
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fetch(&reqwest::Client::new(), &url, &options, 1024, None),
    )
    .await
    .expect("the ceiling")
    .expect("answered")
    .0;
    assert_eq!(answer.body, b"ok");
}

// The default fallback client follows no redirect: a 302 to a second host is
// refused in the reference's words and the second host is never asked.
#[tokio::test]
async fn the_default_fallback_client_follows_no_redirect_1162() {
    let (tx, rx) = std::sync::mpsc::channel();
    let target = serve(move |mut s| {
        let _ = tx.send(());
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    });
    let location = target.clone();
    let url = serve(move |mut s| {
        let head =
            format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n");
        let _ = s.write_all(head.as_bytes());
    });
    let options = AuthFetchOptions::default();
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fetch(
            &default_client(),
            &url,
            &options,
            1024,
            Some(Duration::from_millis(1_000)),
        ),
    )
    .await
    .expect("the ceiling");
    assert_eq!(answer.unwrap_err(), Error::AuthError("fetch failed".into()));
    assert!(rx.try_recv().is_err(), "the redirect's target was asked");
}

/// The figures of the paced upload pair below (the full matrix of 2026-12-02,
/// run 46968256619, cut the old form on macos-15-intel after 9.7 s).
///
/// The idle clock moves when the connection takes a 16 KiB chunk of the body
/// and does not see the bytes the client's and the host's socket buffers hold
/// drain after the last chunk is taken (`crate::util::idle_gap`). The old
/// form read 8 MiB at 64 KiB every 20 ms (3.2 MiB/s) under a 1.5 s gap: a
/// pause was 75 times inside the gap, but the drain of `B` buffered bytes at
/// the end took `B / 3.2 MiB/s` with no chunk taken, so the test failed once
/// the runner read `s` times slower than nominal with `s * B` past 4.8 MiB
/// (at 1 MiB of buffers, 4.8 times; at the 4 MiB a macOS socket buffer
/// grows to, 1.2 times). The paced host now reads at its pace for
/// `PACED_MS` and then reads the rest at once, so the buffers drain at the
/// loopback's own speed whatever their size: the transfer outlives the gap
/// by the host's own clock, and the largest still span inside it is one
/// pause (`GAP_MS / PAUSE_MS` = 150 times), or a drain the loopback does at
/// once.
const GAP_MS: u64 = 1_500;
const PAUSE_MS: u64 = 10;
const STEP: usize = 32 * 1024;
const PACED_MS: u64 = 2_000;
/// Past what the host reads in `PACED_MS` (6.25 MiB at nominal pace) and any
/// socket buffers (a few MiB each side), so the client is still handing
/// chunks over when the paced phase ends.
const BODY: usize = 32 * 1024 * 1024;

/// A loopback server that reads one request's body `step` bytes every
/// `pause` ms for `paced_for` ms of its own clock, then the rest at once, and
/// answers `ok`; reports the bytes read while paced and the body's count.
/// With `paced_for` of `None` it reads nothing of the body and holds the
/// connection until `release` is dropped.
fn serve_paced(
    step: usize,
    pause: u64,
    paced_for: Option<u64>,
    release: std::sync::mpsc::Receiver<()>,
) -> (String, std::sync::mpsc::Receiver<(usize, usize)>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        let Ok((mut s, _)) = listener.accept() else {
            return;
        };
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return;
            }
            seen.extend_from_slice(&buf[..n]);
            if let Some(i) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
        };
        let Some(paced_for) = paced_for else {
            // a host that stops taking the body
            let _ = release.recv_timeout(Duration::from_secs(60));
            return;
        };
        let head = String::from_utf8_lossy(&seen[..head_end]).to_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut got = seen.len() - head_end;
        let mut slow = vec![0u8; step];
        let paced = std::time::Instant::now();
        while got < length && paced.elapsed() < Duration::from_millis(paced_for) {
            std::thread::sleep(Duration::from_millis(pause));
            let n = s.read(&mut slow).unwrap_or(0);
            if n == 0 {
                break;
            }
            got += n;
        }
        let while_paced = got;
        let mut fast = vec![0u8; 1024 * 1024];
        while got < length {
            let n = s.read(&mut fast).unwrap_or(0);
            if n == 0 {
                break;
            }
            got += n;
        }
        let _ = tx.send((while_paced, got));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = s.flush();
    });
    (format!("http://{addr}/x"), rx)
}

fn post_body() -> AuthFetchOptions {
    AuthFetchOptions::default()
        .with_method(Some("POST".into()))
        .with_body(Some(vec![7u8; BODY]))
}

// A 32 MiB body the host reads at 32 KiB every 10 ms for 2 s (past the 1.5 s
// gap), then whole, is sent and answered: the request body goes through the
// idle clock, each chunk the connection takes moving it. Its sibling below,
// the same body to a host that stops taking it, is cut at the gap.
#[tokio::test]
async fn the_fallback_sends_a_steady_slow_body_past_its_gap_1162() {
    let (_hold, release) = std::sync::mpsc::channel();
    let (url, rx) = serve_paced(STEP, PAUSE_MS, Some(PACED_MS), release);
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(
        Duration::from_secs(60),
        fetch(
            &default_client_with_connect_timeout(GAP_MS),
            &url,
            &post_body(),
            1024,
            Some(Duration::from_millis(GAP_MS)),
        ),
    )
    .await
    .expect("the ceiling")
    .expect("a body still moving is sent whole")
    .0;
    assert_eq!(answer.body, b"ok");
    assert!(
        started.elapsed() > Duration::from_millis(GAP_MS),
        "the upload was not slower than the gap, so it proves nothing"
    );
    let (while_paced, whole) = rx.recv().expect("the host saw the body");
    assert_eq!(whole, BODY);
    assert!(
        while_paced < BODY,
        "the host read the whole body at its pace: its fast phase was not reached"
    );
}

// The same body to a host that takes none of it once the head is read: the
// buffers fill, no chunk is taken, and the gap ends the exchange as a fault
// of the way (the head left). The pair tells a body that moves from one that
// stops.
#[tokio::test]
async fn the_fallback_cuts_a_body_the_host_stops_taking_at_its_gap_matrix_b13() {
    let (hold, release) = std::sync::mpsc::channel::<()>();
    let (url, _rx) = serve_paced(STEP, PAUSE_MS, None, release);
    let started = std::time::Instant::now();
    let cut = tokio::time::timeout(
        Duration::from_secs(60),
        fetch(
            &default_client_with_connect_timeout(GAP_MS),
            &url,
            &post_body(),
            1024,
            Some(Duration::from_millis(500)),
        ),
    )
    .await
    .expect("the gap must end the exchange before the ceiling");
    drop(hold);
    assert_eq!(
        cut.unwrap_err(),
        Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: "fetch failed".into(),
        }
    );
    assert!(
        started.elapsed() >= Duration::from_millis(490),
        "ended early"
    );
}

// The answer's head moves the clock: a head at 1.1 s and its body 1.1 s
// later under a 2 s gap are read whole. The subject bounds the margin: each
// wait must sit inside the gap and the two together past it, so no wait can
// be a fifth of the gap; each now has 900 ms of a runner's stall before it
// reaches the gap (150 ms until the full matrix of 2026-12-02, 250 ms under
// 400 ms).
#[tokio::test]
async fn the_answers_head_moves_the_idle_clock_1162() {
    let url = serve(|mut s| {
        std::thread::sleep(Duration::from_millis(1_100));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
        let _ = s.flush();
        std::thread::sleep(Duration::from_millis(1_100));
        let _ = s.write_all(b"ok");
        let _ = s.flush();
    });
    let options = AuthFetchOptions::default();
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fetch(
            &default_client_with_connect_timeout(2_000),
            &url,
            &options,
            1024,
            Some(Duration::from_millis(2_000)),
        ),
    )
    .await
    .expect("the ceiling")
    .expect("the head moved the clock")
    .0;
    assert_eq!(answer.body, b"ok");
}

// A body cut on the way is a fault of the way (#98), in the reference's
// words.
#[tokio::test]
async fn a_fallback_body_cut_on_the_way_may_have_been_received_98() {
    let url = serve(|mut s| {
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\naaa");
        let _ = s.flush();
    });
    let client = default_client_with_connect_timeout(2_000);
    let err = fetch(
        &client,
        &url,
        &AuthFetchOptions::default(),
        16 * 1024 * 1024,
        Some(Duration::from_millis(2_000)),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err,
        Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: "fetch failed".into(),
        }
    );
}

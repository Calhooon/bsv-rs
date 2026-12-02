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

// An answer arriving a byte every 100 ms for 1.5 s, five times the gap, is
// honest progress and is read whole: the default bounds no total. A total
// bound of the same figure cut it.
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
            Some(Duration::from_millis(300)),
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

/// A loopback server that reads one request's body `step` bytes every
/// `pause` ms, then answers `ok`; reports the body's byte count.
fn serve_paced(step: usize, pause: u64) -> (String, std::sync::mpsc::Receiver<usize>) {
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
        let head = String::from_utf8_lossy(&seen[..head_end]).to_lowercase();
        let length = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut got = seen.len() - head_end;
        let mut slow = vec![0u8; step];
        while got < length {
            std::thread::sleep(Duration::from_millis(pause));
            let n = s.read(&mut slow).unwrap_or(0);
            if n == 0 {
                break;
            }
            got += n;
        }
        let _ = tx.send(got);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = s.flush();
    });
    (format!("http://{addr}/x"), rx)
}

// An 8 MiB body the host reads at 64 KiB every 20 ms (about 2.6 s, past the
// 1.5 s gap) is sent whole and answered: the request body goes through the
// idle clock, each chunk the connection takes moving it.
#[tokio::test]
async fn the_fallback_sends_a_steady_slow_body_past_its_gap_1162() {
    const SIZE: usize = 8 * 1024 * 1024;
    let (url, rx) = serve_paced(64 * 1024, 20);
    let options = AuthFetchOptions::default()
        .with_method(Some("POST".into()))
        .with_body(Some(vec![7u8; SIZE]));
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        fetch(
            &default_client_with_connect_timeout(1_500),
            &url,
            &options,
            1024,
            Some(Duration::from_millis(1_500)),
        ),
    )
    .await
    .expect("the ceiling")
    .expect("a body still moving is sent whole")
    .0;
    assert_eq!(answer.body, b"ok");
    assert!(
        started.elapsed() > Duration::from_millis(1_500),
        "the upload was not slower than the gap, so it proves nothing"
    );
    assert_eq!(rx.recv().expect("the host saw the body"), SIZE);
}

// The answer's head moves the clock: a head at 250 ms and its body at 500 ms
// under a 400 ms gap are read whole.
#[tokio::test]
async fn the_answers_head_moves_the_idle_clock_1162() {
    let url = serve(|mut s| {
        std::thread::sleep(Duration::from_millis(250));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
        let _ = s.flush();
        std::thread::sleep(Duration::from_millis(250));
        let _ = s.write_all(b"ok");
        let _ = s.flush();
    });
    let options = AuthFetchOptions::default();
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        fetch(
            &default_client_with_connect_timeout(400),
            &url,
            &options,
            1024,
            Some(Duration::from_millis(400)),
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

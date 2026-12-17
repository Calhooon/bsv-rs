#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! The downloader's bounds (#1162): a connect bound and the two-direction
//! idle gap by default, a total only when a caller sets one; each test on a
//! loopback server of its own (an ephemeral port), each under two seconds.

use super::*;
use crate::util::wall_paced_clock_tests::{hold_to_wall_pace, read_head, serve_on_runtime};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// A loopback server for one exchange on the test's runtime: reads the
/// request's head, then hands the stream to `f`. The server and the idle gap
/// keep the test's wall-paced clock (`crate::util::wall_paced_clock_tests`),
/// which does not stand still while the server's bytes cross the kernel: each
/// test states its allowance.
async fn serve<F, Fut>(f: F) -> String
where
    F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let addr = serve_on_runtime(|mut s| async move {
        if read_head(&mut s).await.is_some() {
            f(s).await;
        }
    })
    .await;
    format!("http://{addr}/file")
}

fn downloader(idle_ms: u64) -> StorageDownloader {
    StorageDownloader::default().with_idle_timeout_ms(idle_ms)
}

// The default is a connect bound and the idle gap: no total, as the
// reference's downloader sets none unless `timeoutMs` is given. A total only
// when the caller sets one.
#[test]
fn the_default_downloader_client_carries_no_total_1162() {
    let d = StorageDownloader::default();
    assert_eq!(d.timeout_ms(), None);
    assert_eq!(d.idle_timeout_ms(), 30_000);
    assert_eq!(DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS, 30_000);
    let untimed = build_downloader_client(false, d.idle_timeout_ms, d.timeout_ms).expect("client");
    assert!(
        !format!("{untimed:?}").contains("TotalTimeout"),
        "{untimed:?}"
    );
    let timed = build_downloader_client(false, 30_000, Some(5)).expect("client");
    assert!(format!("{timed:?}").contains("TotalTimeout"), "{timed:?}");
}

// A file whose body arrives a byte every 100 ms for 1.5 s, five times the
// 300 ms idle bound (the scale of a large file read steadily past 30 s under
// the default bound): read whole. Its host writes, and a writing host cannot see
// when the client has read, so it cannot hold the clock
// (`crate::util::wall_paced_clock_tests`): a runner slow enough to keep a
// write in the kernel past 200 ms can still cross the bound.
#[tokio::test(start_paused = true)]
async fn a_slow_download_that_keeps_moving_is_read_whole_1162() {
    hold_to_wall_pace();
    let url = serve(|mut s| async move {
        drop(
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n")
                .await,
        );
        for _ in 0..15 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(s.write_all(b"a").await);
            drop(s.flush().await);
        }
    })
    .await;
    let d = downloader(300);
    let client = build_downloader_client(false, d.idle_timeout_ms, d.timeout_ms).expect("client");
    let expected: [u8; 32] = Sha256::digest(b"aaaaaaaaaaaaaaa").into();
    let started = tokio::time::Instant::now();
    let got = tokio::time::timeout(
        Duration::from_secs(10),
        d.try_download(&client, &url, &expected),
    )
    .await
    .expect("the ceiling")
    .expect("a download still moving is read whole");
    assert_eq!(got.data, b"aaaaaaaaaaaaaaa");
    assert!(started.elapsed() >= Duration::from_millis(1_400));
}

// A file whose body stops after its head: cut by the idle gap, not left
// waiting.
#[tokio::test(start_paused = true)]
async fn a_stalled_download_is_cut_by_the_idle_gap_1162() {
    hold_to_wall_pace();
    let url = serve(|mut s| async move {
        drop(
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\naaa")
                .await,
        );
        drop(s.flush().await);
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    let d = downloader(300);
    let client = build_downloader_client(false, d.idle_timeout_ms, d.timeout_ms).expect("client");
    let started = tokio::time::Instant::now();
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        d.try_download(&client, &url, &[0u8; 32]),
    )
    .await
    .expect("the idle gap must end the download before the ceiling")
    .expect_err("a stalled download is refused");
    assert!(err.to_string().contains("no byte for 300 ms"), "{err}");
    assert!(started.elapsed() >= Duration::from_millis(290));
}

// The answer's head moves the idle clock: a head that arrives 250 ms into a
// 400 ms gap, its body 250 ms after it (500 ms from the request, past the gap
// counted from the send), is read whole; the same head followed by a body that
// stalls is cut by the gap. Its host writes, and a writing host cannot see
// when the client has read, so it cannot hold the clock
// (`crate::util::wall_paced_clock_tests`): a runner slow enough to keep a
// write in the kernel past 150 ms can still cross the bound.
#[tokio::test(start_paused = true)]
async fn the_answers_head_moves_the_idle_clock_1162() {
    hold_to_wall_pace();
    let url = serve(|mut s| async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n")
                .await,
        );
        drop(s.flush().await);
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(s.write_all(b"abc").await);
        drop(s.flush().await);
    })
    .await;
    let d = downloader(400);
    let client = build_downloader_client(false, d.idle_timeout_ms, d.timeout_ms).expect("client");
    let expected: [u8; 32] = Sha256::digest(b"abc").into();
    let started = tokio::time::Instant::now();
    let got = tokio::time::timeout(
        Duration::from_secs(10),
        d.try_download(&client, &url, &expected),
    )
    .await
    .expect("the ceiling")
    .expect("a body that arrives inside the gap after the head is read");
    assert_eq!(got.data, b"abc");
    assert!(started.elapsed() >= Duration::from_millis(450));

    let url = serve(|mut s| async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n")
                .await,
        );
        drop(s.flush().await);
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    let err = tokio::time::timeout(
        Duration::from_secs(3),
        d.try_download(&client, &url, &[0u8; 32]),
    )
    .await
    .expect("the idle gap must end the download before the ceiling")
    .expect_err("a body that stalls after the head is refused");
    assert!(err.to_string().contains("no byte for 400 ms"), "{err}");
}

// The downloader answers the one transport class (#98): a host's 503 is
// `MayHaveBeenReceived` with its status, a 429 `RateLimited`, a refused
// connection `NeverSent`, a stall past the gap `MayHaveBeenReceived`, each in
// the words of before; a host's 404 and a content hash that does not match
// stay `Error::OverlayError`. Its host writes, and a writing host cannot see
// when the client has read, so it cannot hold the clock
// (`crate::util::wall_paced_clock_tests`): a runner slow enough to keep a
// write in the kernel past 300 ms (an answer given at once) can still cross
// the bound.
#[tokio::test(start_paused = true)]
async fn the_downloader_answers_the_one_class_for_every_fault_98() {
    use crate::TransportFault::{MayHaveBeenReceived, NeverSent, RateLimited};
    hold_to_wall_pace();
    let d = downloader(300);
    let client =
        build_downloader_client(d.allow_http, d.idle_timeout_ms, d.timeout_ms).expect("client");
    let answer = |head: &'static str| {
        serve(move |mut s| async move {
            drop(s.write_all(head.as_bytes()).await);
            drop(s.flush().await);
        })
    };
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/file", listener.local_addr().unwrap())
    };
    let err = d
        .try_download(&client, &closed, &[0u8; 32])
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: NeverSent, status: None, detail }
            if detail.starts_with("HTTP request failed: ")),
        "{err:?}"
    );
    for (head, want, code) in [
        (
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            MayHaveBeenReceived,
            503,
        ),
        (
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 3\r\nContent-Length: 0\r\n\r\n",
            RateLimited {
                retry_after_ms: Some(3_000),
            },
            429,
        ),
    ] {
        let url = answer(head).await;
        let err = d.try_download(&client, &url, &[0u8; 32]).await.unwrap_err();
        let words = format!("HTTP {code}");
        assert!(
            matches!(&err, Error::TransportFault { fault, status: Some(s), detail }
                if *fault == want && *s == code && detail.starts_with(&words) && detail.ends_with(&url)),
            "{err:?}"
        );
    }
    let url = serve(|mut s| async move {
        drop(
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\naaa")
                .await,
        );
        drop(s.flush().await);
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    let err = d.try_download(&client, &url, &[0u8; 32]).await.unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: MayHaveBeenReceived, status: None, detail }
            if detail.ends_with("sent or received no byte for 300 ms")),
        "{err:?}"
    );
    let url = answer("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
    let err = d.try_download(&client, &url, &[0u8; 32]).await.unwrap_err();
    assert_eq!(
        err,
        Error::OverlayError(format!("HTTP 404 Not Found from {url}"))
    );
    let url = answer("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc").await;
    let err = d.try_download(&client, &url, &[0u8; 32]).await.unwrap_err();
    assert_eq!(
        err,
        Error::OverlayError(format!("Content hash mismatch from {url}"))
    );
}

// A body cut on the way is a fault of the way (#98): `MayHaveBeenReceived` in
// the chunk read's words. Its host writes, and a writing host cannot see when
// the client has read, so it cannot hold the clock
// (`crate::util::wall_paced_clock_tests`): a runner slow enough to keep a
// write in the kernel past 2 s (the close) can still cross the bound.
#[tokio::test(start_paused = true)]
async fn a_download_body_cut_on_the_way_may_have_been_received_98() {
    hold_to_wall_pace();
    let d = downloader(2_000);
    let client =
        build_downloader_client(d.allow_http, d.idle_timeout_ms, d.timeout_ms).expect("client");
    let url = serve(|mut s| async move {
        drop(
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\naaa")
                .await,
        );
        drop(s.flush().await);
    })
    .await;
    let err = d.try_download(&client, &url, &[0u8; 32]).await.unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: crate::TransportFault::MayHaveBeenReceived, status: None, detail }
            if detail.starts_with("Failed to read response chunk: ")),
        "{err:?}"
    );
}

// Each error of a download names the host's URL redacted (#1671): a host
// whose URL carries `SECRET` in its user info, its query and its fragment
// answers a 404, a body over the cap, a stall past the idle gap and a body
// whose hash is not the URL's; no error's text or `Debug` carries `SECRET`,
// and each names the host as `http://<redacted>@127.0.0.1:<port>/file?<redacted>#<redacted>`.
// Its host writes, and a writing host cannot see when the client has read, so
// it cannot hold the clock (`crate::util::wall_paced_clock_tests`): a runner
// slow enough to keep a write in the kernel past 300 ms (an answer given at
// once) can still cross the bound.
#[tokio::test(start_paused = true)]
async fn a_download_error_names_its_host_redacted_1671() {
    hold_to_wall_pace();
    let d = downloader(300).with_max_download_bytes(2).expect("cap");
    let client =
        build_downloader_client(d.allow_http, d.idle_timeout_ms, d.timeout_ms).expect("client");
    let secret = |url: String| {
        let at = url.replacen("http://", "http://user:SECRET@", 1);
        (
            format!("{at}?key=SECRET#SECRET"),
            url.replacen("http://", "http://<redacted>@", 1) + "?<redacted>#<redacted>",
        )
    };
    let answer = |head: &'static str, hold: bool| {
        serve(move |mut s| async move {
            drop(s.write_all(head.as_bytes()).await);
            drop(s.flush().await);
            if hold {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
    };
    for (head, hold) in [
        ("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", false),
        ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", false),
        ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na", true),
        ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab", false),
    ] {
        let (url, shown) = secret(answer(head, hold).await);
        let err = d.try_download(&client, &url, &[0u8; 32]).await.unwrap_err();
        let (text, debug) = (err.to_string(), format!("{err:?}"));
        assert!(
            !text.contains("SECRET") && !debug.contains("SECRET"),
            "{debug}"
        );
        assert!(text.contains(&shown), "{shown} not in {text}");
    }
}

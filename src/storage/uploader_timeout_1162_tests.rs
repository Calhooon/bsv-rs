#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! The uploader's bounds (#1162), on loopback servers of their own: the
//! idle gap ends a stalled answer in its words, a steady slow answer or
//! upload is read whole past it, and a caller-set total cuts the steady
//! answer. Built through the crate-private `holding`, which takes the
//! server's `http:` loopback URL (`new` refuses it since #1066); moved from
//! `tests/outward_request_timeout_1162.rs` unchanged otherwise.

use super::*;
use crate::util::wall_paced_clock_tests::{
    hold_to_wall_pace, read_head, serve_on_runtime, with_the_clock_held,
};
use std::io::{Read, Write};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SMALL_TIMEOUT_MS: u64 = 300;
/// How long a call is waited for before it fails as one that does not end:
/// it bounds a hang and decides no verdict on a slow host.
const CEILING: Duration = crate::util::TEST_HANG_GUARD;
/// The idle gap an honest answer is given: a day, so the host's pace does not
/// decide its verdict.
const HONEST_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1_000;
fn uploader_at(url: String) -> StorageUploader {
    StorageUploader::holding(StorageUploaderConfig::new(url).with_allow_http(true))
}

/// A loopback server that accepts the connection, reads the request and never
/// answers, holding the socket for an hour, past the ceiling. Returns its base
/// URL.
fn spawn_stall_server() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf); // consume the request, answer nothing
                        std::thread::sleep(Duration::from_secs(3_600));
                    });
                }
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

/// A loopback server that answers every request at once with the given status
/// line and JSON body. Returns its base URL.
fn spawn_immediate_server(status_line: &'static str, body: &'static str) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                }
                Err(_) => break,
            }
        }
    });
    format!("http://{addr}")
}

// ---- storage uploader (5 send sites, each through the uploader's exchange) ----

#[tokio::test]
async fn the_storage_uploader_bounds_a_stalled_response_1162() {
    let url = spawn_stall_server();
    let uploader = uploader_at(url).with_idle_timeout_ms(SMALL_TIMEOUT_MS);
    let bounded = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc")).await;
    assert!(
        bounded.is_ok(),
        "the storage uploader did not bound a stalled response within the ceiling (Elapsed): the bound did not fire"
    );
    assert_eq!(
        bounded.unwrap().unwrap_err(),
        crate::Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: "findFile request failed: no byte sent or received for 300 ms".into(),
        },
        "a stalled response must be a bounded transport fault in the idle gap's words (#98)"
    );
}

#[tokio::test]
async fn the_storage_uploader_honest_answer_is_unchanged_1162() {
    // A find-file success answer, delivered at once, parses exactly as before.
    let body = r#"{"status":"success","data":{"name":"f","size":"3","mimeType":"text/plain","expiryTime":42}}"#;
    let url = spawn_immediate_server("200 OK", body);
    let uploader = uploader_at(url).with_idle_timeout_ms(HONEST_TIMEOUT_MS);
    let found = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc"))
        .await
        .expect("an immediate answer must not hit the ceiling")
        .expect("the success answer is parsed")
        .expect("the file is found");
    assert_eq!(found.size, "3");
    assert_eq!(found.mime_type, "text/plain");
    assert_eq!(found.expiry_time, 42);
    assert_eq!(found.name.as_deref(), Some("f"));
}

/// A loopback server on the test's runtime that answers with a head and then
/// a body a byte every 100 ms. Returns its base URL. The server and the idle
/// gap keep the test's wall-paced clock
/// (`crate::util::wall_paced_clock_tests`), which does not stand still while
/// the server's bytes cross the kernel.
async fn spawn_trickle_server(body: &'static [u8]) -> String {
    let addr = serve_on_runtime(move |mut s| async move {
        if read_head(&mut s).await.is_none() {
            return;
        }
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",
            body.len()
        );
        let _ = s.write_all(head.as_bytes()).await;
        for byte in body {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = s.write_all(&[*byte]).await;
            let _ = s.flush().await;
        }
    })
    .await;
    format!("http://{addr}")
}

const FOUND: &[u8] = br#"{"status":"success","data":null}"#;

// A storage host whose answer arrives steadily over 3 s, ten times the idle
// gap: honest progress, read whole. A total bound of the same figure cut it.
// Its host writes, and a writing host cannot see when the client has read, so
// it cannot hold the clock (`crate::util::wall_paced_clock_tests`): a runner
// slow enough to keep a write in the kernel past 200 ms can still cross the
// bound.
#[tokio::test(start_paused = true)]
async fn the_storage_uploader_reads_a_steady_slow_answer_past_its_idle_gap_1162() {
    hold_to_wall_pace();
    let url = spawn_trickle_server(FOUND).await;
    let uploader = uploader_at(url).with_idle_timeout_ms(SMALL_TIMEOUT_MS);
    let found = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc"))
        .await
        .expect("the ceiling");
    assert!(found.expect("a steady answer is read whole").is_none());
}

// A caller-set total still cuts the same steady answer.
#[tokio::test(start_paused = true)]
async fn a_caller_set_total_cuts_the_steady_answer_1162() {
    hold_to_wall_pace();
    let url = spawn_trickle_server(FOUND).await;
    let uploader = uploader_at(url)
        .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
        .with_timeout_ms(SMALL_TIMEOUT_MS);
    let found = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc"))
        .await
        .expect("the ceiling");
    assert!(found.is_err(), "the caller's total did not cut the answer");
}

/// A storage host on the test's runtime: `POST /upload` answered at once with
/// the presigned URL of a second server, which reads the `PUT` body 64 KiB
/// every 20 ms, each read waiting with the clock held
/// (`with_the_clock_held`), and answers 200. Returns the base URL and a
/// receiver of the
/// PUT's head and byte count.
async fn spawn_slow_upload_host() -> (String, tokio::sync::oneshot::Receiver<(String, usize)>) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let put_addr = serve_on_runtime(move |mut s| async move {
        let Some((head, length, mut got)) = read_head(&mut s).await else {
            return;
        };
        let mut slow = vec![0u8; 64 * 1024];
        while got < length {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let n = with_the_clock_held(s.read(&mut slow)).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            got += n;
        }
        let _ = tx.send((head, got));
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await;
    })
    .await;
    let info = format!(
        r#"{{"status":"success","uploadURL":"http://{put_addr}/put","requiredHeaders":{{}}}}"#
    );
    let addr = serve_on_runtime(move |mut s| async move {
        if read_head(&mut s).await.is_none() {
            return;
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{info}",
            info.len()
        );
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.flush().await;
    })
    .await;
    (format!("http://{addr}"), rx)
}

// An 8 MiB file the presigned URL takes slowly (about 2.6 s, past the 1.5 s
// idle gap) is sent whole with its Content-Length and published: the body
// moving out keeps the exchange. A total bound of the same figure cut the
// upload. The host's reads are paced by its sleeps on the test's clock and
// the gap by the same clock, and the clock stands still while the host waits
// on a read, so the kernel's carriage of the body costs the gap nothing
// however slow the host (#1187).
#[tokio::test(start_paused = true)]
async fn a_steady_slow_upload_is_published_past_the_idle_gap_1162() {
    const SIZE: usize = 8 * 1024 * 1024;
    const GAP_MS: u64 = 1_500;
    hold_to_wall_pace();
    let (url, seen) = spawn_slow_upload_host().await;
    let uploader = uploader_at(url).with_idle_timeout_ms(GAP_MS);
    let file = UploadableFile::new(vec![5u8; SIZE], "application/octet-stream");
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(CEILING, uploader.publish_file(&file, None))
        .await
        .expect("the ceiling");
    assert!(result.expect("a steady upload is published").published);
    assert!(
        started.elapsed() > Duration::from_millis(GAP_MS),
        "the upload was not slower than the gap, so it proves nothing"
    );
    let (head, got) = seen.await.expect("the presigned URL saw the PUT");
    assert!(head.starts_with("put /put"), "{head}");
    assert!(head.contains(&format!("content-length: {SIZE}")), "{head}");
    assert_eq!(got, SIZE);
}

// ---- the uploader under the chaos suite's patterns (#98, the census's row 7) ----

/// A loopback server that answers every request at once with the given status
/// line (a header line may follow it) and body, counting the requests.
fn spawn_counting_server(
    status_line: &'static str,
    body: &'static str,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            seen.fetch_add(1, Ordering::SeqCst);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });
    (format!("http://{addr}"), count)
}

/// The uploader answers the one transport class (#98), each door through
/// the one classifier: a connection never made `NeverSent`; a gateway's 503
/// `MayHaveBeenReceived` with its status; a 429, and a 503 with
/// `Retry-After`, `RateLimited` with its wait; a stall past the idle gap
/// `MayHaveBeenReceived`; the detail the words of before. A status the host
/// states (404, 500) and a malformed 2xx body stay `Error::OverlayError` in
/// their words. One request a call: no retry.
#[tokio::test]
async fn the_uploader_answers_the_one_class_for_every_fault_98() {
    use crate::TransportFault::{MayHaveBeenReceived, NeverSent, RateLimited};
    use std::sync::atomic::Ordering;
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let err = uploader_at(closed)
        .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
        .find_file("uhrp://x")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: NeverSent, status: None, detail }
            if detail.starts_with("findFile request failed: ")),
        "{err:?}"
    );
    let faults = [
        ("503 Service Unavailable", MayHaveBeenReceived, 503),
        (
            "429 Too Many Requests",
            RateLimited {
                retry_after_ms: None,
            },
            429,
        ),
        (
            "429 Too Many Requests\r\nRetry-After: 7",
            RateLimited {
                retry_after_ms: Some(7_000),
            },
            429,
        ),
        (
            "503 Service Unavailable\r\nRetry-After: 2",
            RateLimited {
                retry_after_ms: Some(2_000),
            },
            503,
        ),
        ("502 Bad Gateway", MayHaveBeenReceived, 502),
        ("504 Gateway Timeout", MayHaveBeenReceived, 504),
    ];
    for (line, want, code) in faults {
        let (url, count) = spawn_counting_server(line, "{}");
        let err = uploader_at(url)
            .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
            .find_file("uhrp://x")
            .await
            .unwrap_err();
        let words = format!("findFile request failed: HTTP {code}");
        assert!(
            matches!(&err, Error::TransportFault { fault, status: Some(s), detail }
                if *fault == want && *s == code && detail.starts_with(&words)),
            "{line}: {err:?}"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "{line}: one request a call"
        );
    }
    for (line, body, words) in [
        ("404 Not Found", "{}", "findFile request failed: HTTP 404"),
        (
            "500 Internal Server Error",
            "{}",
            "findFile request failed: HTTP 500",
        ),
        (
            "200 OK",
            "{\"status\": ",
            "Failed to parse findFile response: ",
        ),
    ] {
        let (url, count) = spawn_counting_server(line, body);
        let err = uploader_at(url)
            .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
            .find_file("uhrp://x")
            .await
            .unwrap_err();
        match &err {
            Error::OverlayError(text) => assert!(text.starts_with(words), "{text}"),
            other => panic!("{words}: expected OverlayError, got {other:?}"),
        }
        assert_eq!(err.transport_fault(), None, "{words}");
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "{line}: one request a call"
        );
    }
    let err = tokio::time::timeout(
        CEILING,
        uploader_at(spawn_stall_server())
            .with_idle_timeout_ms(SMALL_TIMEOUT_MS)
            .find_file("uhrp://x"),
    )
    .await
    .expect("the idle gap ends the call")
    .unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: MayHaveBeenReceived, status: None, detail }
            if detail == "findFile request failed: no byte sent or received for 300 ms"),
        "{err:?}"
    );
}

/// Every uploader door classifies the same way (#98): the upload route, the
/// list, the renewal and the presigned `PUT` answered 503 are
/// `MayHaveBeenReceived` with the status, in each door's words.
#[tokio::test]
async fn every_uploader_door_answers_the_class_98() {
    let (url, _) = spawn_counting_server("503 Service Unavailable", "{}");
    let uploader = uploader_at(url).with_idle_timeout_ms(HONEST_TIMEOUT_MS);
    let file = UploadableFile::new(vec![1u8; 4], "text/plain");
    let cells = [
        (
            uploader
                .publish_file(&file, None)
                .await
                .map(|_| ())
                .unwrap_err(),
            "Upload info request failed: HTTP 503",
        ),
        (
            uploader.list_uploads().await.map(|_| ()).unwrap_err(),
            "listUploads request failed: HTTP 503",
        ),
        (
            uploader
                .renew_file("uhrp://x", 1)
                .await
                .map(|_| ())
                .unwrap_err(),
            "renewFile request failed: HTTP 503",
        ),
    ];
    for (err, words) in cells {
        assert!(
            matches!(&err, Error::TransportFault { fault: crate::TransportFault::MayHaveBeenReceived, status: Some(503), detail }
                if detail.starts_with(words)),
            "{words}: {err:?}"
        );
    }
    let (put, _) = spawn_counting_server("503 Service Unavailable", "busy");
    let info: &'static str = Box::leak(
        format!(r#"{{"status":"success","uploadURL":"{put}/put","requiredHeaders":{{}}}}"#)
            .into_boxed_str(),
    );
    let (route, _) = spawn_counting_server("200 OK", info);
    let err = uploader_at(route)
        .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
        .publish_file(&file, None)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: crate::TransportFault::MayHaveBeenReceived, status: Some(503), detail }
            if detail == "File upload failed: HTTP 503 Service Unavailable - busy"),
        "{err:?}"
    );
}

// A body cut on the way is a fault of the way (#98): `MayHaveBeenReceived`
// in the door's parse words.
#[tokio::test]
async fn an_uploader_body_cut_on_the_way_may_have_been_received_98() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"status\"");
            let _ = s.flush();
        }
    });
    let err = uploader_at(format!("http://{addr}"))
        .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
        .find_file("uhrp://x")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, Error::TransportFault { fault: crate::TransportFault::MayHaveBeenReceived, status: None, detail }
            if detail.starts_with("Failed to parse findFile response: ")),
        "{err:?}"
    );
}

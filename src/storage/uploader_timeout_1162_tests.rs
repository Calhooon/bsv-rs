#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! The uploader's bounds (#1162), on loopback servers of their own: the
//! idle gap ends a stalled answer in its words, a steady slow answer or
//! upload is read whole past it, and a caller-set total cuts the steady
//! answer. Built through the crate-private `holding`, which takes the
//! server's `http:` loopback URL (`new` refuses it since #1066); moved from
//! `tests/outward_request_timeout_1162.rs` unchanged otherwise.

use super::*;
use std::io::{Read, Write};
use std::time::Duration;

const SMALL_TIMEOUT_MS: u64 = 300;
const CEILING: Duration = Duration::from_secs(10);
/// The bound an honest answer is given: far above any loaded host's latency.
const HONEST_TIMEOUT_MS: u64 = 5_000;

fn uploader_at(url: String) -> StorageUploader {
    StorageUploader::holding(StorageUploaderConfig::new(url))
}

/// A loopback server that accepts the connection, reads the request and never
/// answers, holding the socket far past the ceiling. Returns its base URL.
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
                        std::thread::sleep(Duration::from_secs(120));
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
    let started = std::time::Instant::now();
    let bounded = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc")).await;
    assert!(
        bounded.is_ok(),
        "the storage uploader did not bound a stalled response within the ceiling (Elapsed): the bound did not fire"
    );
    assert_eq!(
        bounded.unwrap().unwrap_err(),
        crate::Error::OverlayError(
            "findFile request failed: no byte sent or received for 300 ms".into()
        ),
        "a stalled response must be a bounded transport error in the idle gap's words"
    );
    assert!(
        started.elapsed() < CEILING,
        "the bound did not fire before the ceiling"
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

/// A loopback server that answers with a head and then a body a byte every
/// 100 ms, `n` bytes in all. Returns its base URL.
fn spawn_trickle_server(body: &'static [u8]) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            for byte in body {
                std::thread::sleep(Duration::from_millis(100));
                let _ = s.write_all(&[*byte]);
                let _ = s.flush();
            }
        }
    });
    format!("http://{addr}")
}

const FOUND: &[u8] = br#"{"status":"success","data":null}"#;

// A storage host whose answer arrives steadily over 3 s, ten times the idle
// gap: honest progress, read whole. A total bound of the same figure cut it.
#[tokio::test]
async fn the_storage_uploader_reads_a_steady_slow_answer_past_its_idle_gap_1162() {
    let url = spawn_trickle_server(FOUND);
    let uploader = uploader_at(url).with_idle_timeout_ms(SMALL_TIMEOUT_MS);
    let found = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc"))
        .await
        .expect("the ceiling");
    assert!(found.expect("a steady answer is read whole").is_none());
}

// A caller-set total still cuts the same steady answer.
#[tokio::test]
async fn a_caller_set_total_cuts_the_steady_answer_1162() {
    let url = spawn_trickle_server(FOUND);
    let uploader = uploader_at(url)
        .with_idle_timeout_ms(HONEST_TIMEOUT_MS)
        .with_timeout_ms(SMALL_TIMEOUT_MS);
    let found = tokio::time::timeout(CEILING, uploader.find_file("uhrp://abc"))
        .await
        .expect("the ceiling");
    assert!(found.is_err(), "the caller's total did not cut the answer");
}

/// A storage host: `POST /upload` answered at once with the presigned URL of a
/// second server, which reads the `PUT` body 64 KiB every 20 ms and answers
/// 200. Returns the base URL and a receiver of the PUT's head and byte count.
fn spawn_slow_upload_host() -> (String, std::sync::mpsc::Receiver<(String, usize)>) {
    let put = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let put_addr = put.local_addr().expect("addr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = put.accept() {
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
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            let mut got = seen.len() - head_end;
            let mut slow = vec![0u8; 64 * 1024];
            while got < length {
                std::thread::sleep(Duration::from_millis(20));
                let n = s.read(&mut slow).unwrap_or(0);
                if n == 0 {
                    break;
                }
                got += n;
            }
            let _ = tx.send((head, got));
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });
    let info: &'static str = Box::leak(
        format!(
            r#"{{"status":"success","uploadURL":"http://{put_addr}/put","requiredHeaders":{{}}}}"#
        )
        .into_boxed_str(),
    );
    (spawn_immediate_server("200 OK", info), rx)
}

// An 8 MiB file the presigned URL takes slowly (about 2.6 s, past the 1.5 s
// idle gap) is sent whole with its Content-Length and published: the body
// moving out keeps the exchange. A total bound of the same figure cut the
// upload. The gap is wider than the other
// tests' so the last bytes' drain out of the send buffers, which no clock
// sees (the module doc of `idle_gap`), fits inside it.
#[tokio::test]
async fn a_steady_slow_upload_is_published_past_the_idle_gap_1162() {
    const SIZE: usize = 8 * 1024 * 1024;
    const GAP_MS: u64 = 1_500;
    let (url, seen) = spawn_slow_upload_host();
    let uploader = uploader_at(url).with_idle_timeout_ms(GAP_MS);
    let file = UploadableFile::new(vec![5u8; SIZE], "application/octet-stream");
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(30), uploader.publish_file(&file, None))
        .await
        .expect("the ceiling")
        .expect("a steady upload is published");
    assert!(result.published);
    assert!(
        started.elapsed() > Duration::from_millis(GAP_MS),
        "the upload was not slower than the gap, so it proves nothing"
    );
    let (head, got) = seen.recv().expect("the presigned URL saw the PUT");
    assert!(head.starts_with("put /put"), "{head}");
    assert!(head.contains(&format!("content-length: {SIZE}")), "{head}");
    assert_eq!(got, SIZE);
}

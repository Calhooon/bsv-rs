#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! The idle clock's drain allowance through the uploader's presigned `PUT`,
//! on a real loopback connection: the connection's last frame of a request
//! body starts the allowance, so a host that reads the body whole and answers
//! after more than the gap is answered, and a host that never answers is cut
//! in words naming the time that passed with no byte.

use super::*;
use std::io::{Read, Write};
use std::time::Duration;

/// A storage host: `POST /upload` answered at once with the presigned URL of
/// a second server, which reads the `PUT` whole (its `Content-Length`), waits
/// `wait` and then answers 200 when `answers`, else holds the socket silent.
/// Ephemeral ports. Returns the base URL.
fn spawn_host(wait: Duration, answers: bool) -> String {
    let put = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let put_addr = put.local_addr().expect("addr");
    std::thread::spawn(move || {
        let Ok((mut s, _)) = put.accept() else { return };
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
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
        while got < length {
            let n = s.read(&mut buf).unwrap_or(0);
            if n == 0 {
                return;
            }
            got += n;
        }
        std::thread::sleep(wait);
        if answers {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let info = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let info_addr = info.local_addr().expect("addr");
    std::thread::spawn(move || {
        let Ok((mut s, _)) = info.accept() else {
            return;
        };
        let mut buf = [0u8; 4096];
        let _ = s.read(&mut buf);
        let body = format!(
            r#"{{"status":"success","uploadURL":"http://{put_addr}/put","requiredHeaders":{{}}}}"#
        );
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(answer.as_bytes());
        let _ = s.flush();
    });
    format!("http://{info_addr}")
}

fn uploader_at(url: String, gap_ms: u64) -> StorageUploader {
    StorageUploader::holding(StorageUploaderConfig::new(url).with_allow_http(true))
        .with_idle_timeout_ms(gap_ms)
}

// A host reads a 1 MiB `PUT` whole, waits 2.5 s (two and a half times the 1 s
// gap) and answers: the file is published. Without the allowance the exchange
// was cut one gap after the connection took the body's last frame.
#[tokio::test]
async fn a_host_that_reads_the_body_then_answers_past_the_gap_is_answered_idle_drain() {
    const GAP_MS: u64 = 1_000;
    let wait = Duration::from_millis(2_500);
    let uploader = uploader_at(spawn_host(wait, true), GAP_MS);
    let file = UploadableFile::new(vec![7u8; 1024 * 1024], "application/octet-stream");
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(60), uploader.publish_file(&file, None))
        .await
        .expect("the ceiling")
        .expect("an answer after the body drained is read");
    assert!(result.published);
    assert!(
        started.elapsed() > Duration::from_millis(GAP_MS),
        "the answer was not later than the gap, so it proves nothing"
    );
}

// A host reads a 4,000-byte `PUT` and never answers: the cut names the time
// that passed with no byte, the 300 ms gap plus the body's drain allowance
// (4,000 bytes at 8,000 bytes a second, 500 ms), and comes no sooner.
#[tokio::test]
async fn a_cut_after_a_body_names_the_gap_plus_its_drain_allowance_idle_drain() {
    let uploader = uploader_at(spawn_host(Duration::from_secs(20), false), 300);
    let file = UploadableFile::new(vec![7u8; 4_000], "application/octet-stream");
    let started = std::time::Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(15), uploader.publish_file(&file, None))
        .await
        .expect("the gap and the allowance end the call")
        .unwrap_err();
    assert_eq!(
        err,
        Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: "File upload failed: no byte sent or received for 800 ms".into(),
        }
    );
    assert!(started.elapsed() >= Duration::from_millis(800));
}

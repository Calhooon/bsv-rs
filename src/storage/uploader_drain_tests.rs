#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! The idle clock's drain allowance through the uploader's presigned `PUT`,
//! on a real loopback connection: the connection's last frame of a request
//! body starts the allowance, so a host that reads the body whole and answers
//! after more than the gap is answered, and a host that never answers is cut
//! in words naming the time that passed with no byte.

use super::*;
use crate::util::wall_paced_clock_tests::{hold_to_wall_pace, read_head, serve_on_runtime};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A storage host: `POST /upload` answered at once with the presigned URL of
/// a second server, which reads the `PUT` whole (its `Content-Length`), waits
/// `wait` and then answers 200 when `answers`, else holds the socket silent.
/// Both servers run on the test's runtime and pace themselves by
/// `tokio::time`, so on the wall-paced clock
/// (`crate::util::wall_paced_clock_tests`) a runner that holds the thread back
/// holds them and the gap together. Ephemeral ports. Returns the base URL.
async fn spawn_host(wait: Duration, answers: bool) -> String {
    let put_addr = serve_on_runtime(move |mut s| async move {
        let Some((_, length, mut got)) = read_head(&mut s).await else {
            return;
        };
        let mut buf = vec![0u8; 64 * 1024];
        while got < length {
            let n = s.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            got += n;
        }
        tokio::time::sleep(wait).await;
        if answers {
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    })
    .await;
    let info_addr = serve_on_runtime(move |mut s| async move {
        let _ = read_head(&mut s).await;
        let body = format!(
            r#"{{"status":"success","uploadURL":"http://{put_addr}/put","requiredHeaders":{{}}}}"#
        );
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(answer.as_bytes()).await;
        let _ = s.flush().await;
    })
    .await;
    format!("http://{info_addr}")
}

fn uploader_at(url: String, gap_ms: u64) -> StorageUploader {
    StorageUploader::holding(StorageUploaderConfig::new(url).with_allow_http(true))
        .with_idle_timeout_ms(gap_ms)
}

// A host reads a 1 MiB `PUT` whole, waits 2.5 s (two and a half times the 1 s
// gap) and answers: the file is published. Without the allowance the exchange
// was cut one gap after the connection took the body's last frame.
#[tokio::test(start_paused = true)]
async fn a_host_that_reads_the_body_then_answers_past_the_gap_is_answered_idle_drain() {
    hold_to_wall_pace();
    const GAP_MS: u64 = 1_000;
    let wait = Duration::from_millis(2_500);
    let uploader = uploader_at(spawn_host(wait, true).await, GAP_MS);
    let file = UploadableFile::new(vec![7u8; 1024 * 1024], "application/octet-stream");
    let started = tokio::time::Instant::now();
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
#[tokio::test(start_paused = true)]
async fn a_cut_after_a_body_names_the_gap_plus_its_drain_allowance_idle_drain() {
    hold_to_wall_pace();
    let uploader = uploader_at(spawn_host(Duration::from_secs(20), false).await, 300);
    let file = UploadableFile::new(vec![7u8; 4_000], "application/octet-stream");
    let started = tokio::time::Instant::now();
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

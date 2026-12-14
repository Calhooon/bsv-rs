#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use super::*;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// A small test cap, so the over-bound cases are tens of KiB, never a real
/// allocation.
const CAP: usize = 64 * 1024;

/// A raw HTTP server on an ephemeral port: a thread per connection that reads
/// the request, writes `head` then `body` in 64 KiB pieces, and holds the
/// connection until the client closes it or two seconds pass. The answer is
/// exactly the bytes given (a `Content-Length` the body honours or not).
fn raw_host(head: String, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let (head, body) = (head.clone(), body.clone());
            std::thread::spawn(move || serve(stream, &head, &body));
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn serve(mut stream: TcpStream, head: &str, body: &[u8]) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buffer = [0u8; 4096];
    let mut request = Vec::new();
    while let Ok(read) = stream.read(&mut buffer) {
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if stream.write_all(head.as_bytes()).is_err() {
        return;
    }
    for piece in body.chunks(64 * 1024) {
        if stream
            .write_all(piece)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return;
        }
    }
    let _ = stream.read(&mut buffer);
}

fn head_with_length(content_type: &str, length: usize) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {length}\r\n\r\n")
}

fn head_no_length(content_type: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n")
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}

/// A declared `Content-Length` past the cap is refused before the body is
/// read. RED before: the body was read whole and no download limit refusal
/// came (the tiny body then failed the hash check instead).
#[tokio::test]
async fn a_download_over_the_declared_length_is_refused_before_it_is_read_1179() {
    let host = raw_host(
        head_with_length("application/octet-stream", CAP + 1),
        b"x".to_vec(),
    );
    let downloader = StorageDownloader::default()
        .with_max_download_bytes(CAP)
        .unwrap();
    let result = downloader.try_download(&client(), &host, &[0u8; 32]).await;
    assert!(
        matches!(&result, Err(Error::OverlayError(m))
            if m.contains("exceeds") && m.contains("download limit")),
        "expected a download-limit refusal, got {result:?}"
    );
}

/// A body with no declared length, streamed past the cap, is refused at the
/// chunk that passes the bound. RED before: the whole body was buffered and
/// no refusal came.
#[tokio::test]
async fn a_download_streamed_past_the_bound_is_refused_1179() {
    let host = raw_host(
        head_no_length("application/octet-stream"),
        vec![0u8; CAP + 128 * 1024],
    );
    let downloader = StorageDownloader::default()
        .with_max_download_bytes(CAP)
        .unwrap();
    let result = downloader.try_download(&client(), &host, &[0u8; 32]).await;
    assert!(
        matches!(&result, Err(Error::OverlayError(m)) if m.contains("exceeds")),
        "expected a download-limit refusal, got {result:?}"
    );
}

/// An honest body under the cap is read exactly as before (byte for byte,
/// its hash verified).
#[tokio::test]
async fn an_honest_download_under_the_bound_is_read_1179() {
    let body = b"hello uhrp world".to_vec();
    let hash: [u8; 32] = Sha256::digest(&body).into();
    let host = raw_host(head_with_length("text/plain", body.len()), body.clone());
    let downloader = StorageDownloader::default()
        .with_max_download_bytes(CAP)
        .unwrap();
    let result = downloader
        .try_download(&client(), &host, &hash)
        .await
        .unwrap();
    assert_eq!(result.data, body);
    assert_eq!(result.mime_type, "text/plain");
}

/// A body of exactly the cap is read (the bound is inclusive: `>` not `>=`).
#[tokio::test]
async fn a_download_of_exactly_the_bound_is_read_1179() {
    let body = vec![7u8; CAP];
    let hash: [u8; 32] = Sha256::digest(&body).into();
    let host = raw_host(
        head_with_length("application/octet-stream", body.len()),
        body.clone(),
    );
    let downloader = StorageDownloader::default()
        .with_max_download_bytes(CAP)
        .unwrap();
    let result = downloader
        .try_download(&client(), &host, &hash)
        .await
        .unwrap();
    assert_eq!(result.data.len(), CAP);
}

/// The cap setter refuses a non-positive value, as the reference's
/// constructor throws `RangeError` for one (a zero cap would refuse every
/// non-empty download). A positive value is accepted.
#[test]
fn the_cap_setter_refuses_zero_1179() {
    match StorageDownloader::default().with_max_download_bytes(0) {
        Err(Error::OverlayError(m)) => {
            assert!(m.contains("positive safe integer"), "got: {m}");
        }
        other => panic!("a zero cap must be refused, got {:?}", other.map(|_| ())),
    }
    assert!(StorageDownloader::default()
        .with_max_download_bytes(1)
        .is_ok());
}

/// The cap setter refuses a value above JavaScript's maximum safe integer
/// (2^53 - 1), as the reference's constructor does; the largest safe value
/// is accepted.
#[test]
fn the_cap_setter_refuses_an_unsafe_integer_1179() {
    #[cfg(target_pointer_width = "64")]
    match StorageDownloader::default().with_max_download_bytes(MAX_SAFE_DOWNLOAD_BYTES as usize + 1)
    {
        Err(Error::OverlayError(m)) => {
            assert!(m.contains("positive safe integer"), "got: {m}");
        }
        other => panic!(
            "a cap above the safe-integer bound must be refused, got {:?}",
            other.map(|_| ())
        ),
    }
    assert!(StorageDownloader::default()
        .with_max_download_bytes(MAX_SAFE_DOWNLOAD_BYTES as usize)
        .is_ok());
}

/// A body whose SHA-256 is not the URL's hash is refused, in the words the
/// download answered before the bounded read moved the check.
#[tokio::test]
async fn a_download_whose_hash_is_not_the_urls_is_refused_1179() {
    let body = b"not the named file".to_vec();
    let host = raw_host(head_with_length("text/plain", body.len()), body);
    let result = StorageDownloader::default()
        .try_download(&client(), &host, &[0u8; 32])
        .await;
    assert!(
        matches!(&result, Err(Error::OverlayError(m)) if m.starts_with("Content hash mismatch from ")),
        "{result:?}"
    );
}

/// The default cap is the reference's 256 MiB
/// (`DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES`, `StorageDownloader.ts:9`).
#[test]
fn the_default_download_cap_is_the_references_256_mib_1179() {
    assert_eq!(StorageDownloader::default().max_download_bytes, 268_435_456);
}

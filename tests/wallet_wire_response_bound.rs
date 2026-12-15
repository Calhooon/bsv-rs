//! The wallet BRC-100 binary-wire substrate (`src/wallet/substrates/http_wire.rs`)
//! bounds a wallet server's response body before it is buffered, through the
//! shared wallet-substrate reader `result_values::response_bytes` (the same the
//! JSON substrate uses), at `byte_fields::MAX_BYTES` (256 MiB). A server the
//! caller configured is still a party answering with input from outside, so an
//! over-bound response is refused before the allocation it would need.
//!
//! The JSON substrate's read of a body cut short is pinned here beside the
//! wire's, each in its own words.
//!
//! Hermetic: a raw HTTP server on an ephemeral `127.0.0.1:0` port. The over-bound
//! case declares a `Content-Length` past the cap with a one-byte body, so it
//! never allocates what it refuses. The honest case reads byte for byte.
//!
//! Run with: `cargo test --features "wallet,http" --test wallet_wire_response_bound`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code
#![cfg(all(feature = "wallet", feature = "http"))]

use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
use bsv_rs::wallet::wire::WalletWire;
use bsv_rs::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A raw HTTP server on an ephemeral port: read the request head and the body
/// its `Content-Length` declares (so no unread byte turns a close into a
/// reset), then write `head` followed by `body` in 64 KiB pieces, then close the
/// connection when `close` is set, else wait for the client to close. The
/// answer is exactly the bytes given.
async fn raw_host(head: String, body: Vec<u8>, close: bool) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let (head, body) = (head.clone(), body.clone());
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let mut request = Vec::new();
                loop {
                    let Ok(read) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        if request.len() >= end + 4 + declared_length(&request[..end]) {
                            break;
                        }
                    }
                }
                if stream.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                for piece in body.chunks(64 * 1024) {
                    if stream.write_all(piece).await.is_err() {
                        return;
                    }
                }
                let _ = stream.flush().await;
                if close {
                    let _ = stream.shutdown().await;
                    return;
                }
                let _ = stream.read(&mut buffer).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// The `Content-Length` a request head declares, 0 when it declares none.
fn declared_length(head: &[u8]) -> usize {
    String::from_utf8_lossy(head)
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0)
}

/// A minimal valid wire frame: call code 1 (a valid `WalletCall`), no originator,
/// empty payload. The raw host ignores the path and returns the canned answer.
const FRAME: &[u8] = &[1, 0];

/// A wallet server's declared `Content-Length` past the 256 MiB cap is refused
/// before the body is read, in the shared reader's words. The body is one byte,
/// so nothing the size of the declared length is allocated.
#[tokio::test]
async fn a_wire_response_over_the_cap_is_refused_before_it_is_read_1179() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
        Content-Length: 300000000\r\n\r\n"
        .to_string();
    let url = raw_host(head, b"x".to_vec(), false).await;
    let wire = HttpWalletWire::new(None, Some(url)).unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        wire.transmit_to_wallet(FRAME),
    )
    .await
    .expect("the bound refuses before the body is awaited");
    assert!(
        matches!(&result, Err(Error::WalletError(m))
            if m.contains("HTTPWalletWire") && m.contains("exceeds the maximum permitted size")),
        "expected a wire response-size refusal, got {result:?}"
    );
}

/// An honest wallet response under the cap is read byte for byte.
#[tokio::test]
async fn an_honest_wire_response_is_read_1179() {
    let body = b"wallet reply".to_vec();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let url = raw_host(head, body.clone(), false).await;
    let wire = HttpWalletWire::new(None, Some(url)).unwrap();
    let result = wire.transmit_to_wallet(FRAME).await.unwrap();
    assert_eq!(result, body);
}

/// A wallet server's error body whose declared `Content-Length` is past the cap
/// is dropped: the error carries the status line and the call alone, before the
/// body is awaited.
#[tokio::test]
async fn a_wire_error_body_over_the_cap_is_dropped_1179() {
    let head =
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 300000000\r\n\r\n".to_string();
    let url = raw_host(head, b"x".to_vec(), false).await;
    let wire = HttpWalletWire::new(None, Some(url)).unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        wire.transmit_to_wallet(FRAME),
    )
    .await
    .expect("the bound refuses before the body is awaited");
    let detail = match &result {
        Err(Error::WalletError(m)) => m.clone(),
        Err(Error::WalletTransport { detail, .. }) => detail.clone(),
        other => panic!("expected the 500's error, got {other:?}"),
    };
    assert!(
        detail.starts_with("HTTP 500 Internal Server Error for ") && detail.ends_with(": "),
        "the over-cap error body must be dropped, got {detail:?}"
    );
}

/// A success body cut short of its declared length is a read failure in the
/// wire substrate's own words (`failed to read response body`), never the JSON
/// substrate's.
#[tokio::test]
async fn a_wire_response_cut_short_is_a_read_failure_in_the_wires_words_1179() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
        Content-Length: 100\r\nConnection: close\r\n\r\n"
        .to_string();
    let url = raw_host(head, vec![0u8; 10], true).await;
    let wire = HttpWalletWire::new(None, Some(url)).unwrap();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        wire.transmit_to_wallet(FRAME),
    )
    .await
    .expect("a closed connection ends the read");
    let error = result.unwrap_err();
    assert!(
        matches!(error, Error::WalletTransport { status: None, .. }),
        "a body cut short is a transport fault with no status, got {error:?}"
    );
    let message = error.to_string();
    assert!(
        message.contains("failed to read response body"),
        "expected the wire's read-failure words, got {message:?}"
    );
    assert!(
        !message.contains("failed to parse JSON response"),
        "the JSON substrate's words reached the wire: {message:?}"
    );
}

/// The JSON substrate's twin: a success body cut short of its declared length
/// is a read failure in the JSON substrate's own words (`failed to parse JSON
/// response`), never the wire's.
#[tokio::test]
async fn a_json_response_cut_short_is_a_read_failure_in_its_own_words_1179() {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
        Content-Length: 100\r\nConnection: close\r\n\r\n"
        .to_string();
    let url = raw_host(head, b"{\"version\"".to_vec(), true).await;
    let wallet = HttpWalletJson::new(Some("example.com".to_string()), Some(url)).unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(10), wallet.get_version(None))
        .await
        .expect("a closed connection ends the read");
    let message = result.unwrap_err().to_string();
    assert!(
        message.contains("failed to parse JSON response"),
        "expected the JSON substrate's read-failure words, got {message:?}"
    );
    assert!(
        !message.contains("failed to read response body"),
        "the wire's words reached the JSON substrate: {message:?}"
    );
}

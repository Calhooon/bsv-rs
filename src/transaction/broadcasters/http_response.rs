//! One bounded reader for a configured party's HTTP response body.
//!
//! Beside [`transport_fault`](super::transport_fault) in the broadcasters'
//! transport home (it is read by the broadcasters, the chain trackers, the
//! fee-policy reader and the storage uploader, as `transport_fault` is read by
//! the broadcasters and the trackers). Every outward request to a service the
//! caller configures reads its answer through [`bounded_body`],
//! which refuses a body past a cap before it is buffered: an over-declared
//! `Content-Length` is refused before any read, and a body streamed past the
//! cap is declined at the chunk that crosses it, so the client holds no more
//! than the cap whatever the service returns. `http` is native-only here, so no
//! wasm32 build reaches this read (#152).
//!
//! The default cap is 8 MiB, the reference's own default for the same read
//! (`DEFAULT_HTTP_CLIENT_MAX_RESPONSE_BYTES`, `ts-stack@4d0ea63`
//! `packages/sdk/src/transaction/http/HttpClientResponseUtils.ts:3`, applied by
//! `readFetchResponseText` with a `Content-Length` pre-check then a streaming
//! decline): no honest broadcaster, tracker, fee-policy or uploader answer
//! nears it. A caller whose honest answers are larger raises it per client with
//! that client's `with_max_response_bytes`, as the reference exposes a
//! configurable `maxResponseBytes`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

/// The default cap on a configured party's HTTP response body before it is
/// buffered: 8 MiB, the reference's `DEFAULT_HTTP_CLIENT_MAX_RESPONSE_BYTES`
/// (`ts-stack@4d0ea63` `transaction/http/HttpClientResponseUtils.ts:3`).
pub(crate) const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// The reference's upper bound on a caller's `maxResponseBytes`
/// (`HttpClientResponseUtils.ts:16`, `!Number.isSafeInteger(maxResponseBytes)`):
/// JavaScript's maximum safe integer, 2^53 - 1. Zero, or a larger value, is
/// refused by every `with_max_response_bytes`, as the reference throws
/// `RangeError`.
pub(crate) const MAX_SAFE_RESPONSE_BYTES: u64 = 9_007_199_254_740_991;

/// Validate a caller's response-body cap as the reference's setter does: a
/// positive safe integer (`HttpClientResponseUtils.ts:16-18`). Returns the
/// value, or the reason a client's `with_max_response_bytes` refuses it.
pub(crate) fn validate_max(max_response_bytes: usize) -> Result<usize, &'static str> {
    if max_response_bytes == 0 || max_response_bytes as u64 > MAX_SAFE_RESPONSE_BYTES {
        return Err("maxResponseBytes must be a positive safe integer");
    }
    Ok(max_response_bytes)
}

/// Read a response body, bounded at `max` bytes before buffering, the way the
/// reference's `readFetchResponseText` does. An over-declared `Content-Length`
/// is refused before any read (`over`); a body streamed past the cap is refused
/// at the chunk that crosses it (`over`), before the allocation it would need; a
/// transport error reading a chunk is `chunk_err`. Each caller builds its own
/// error, so a refusal is in that door's own words (the class's error).
pub(crate) async fn bounded_body<E>(
    mut response: reqwest::Response,
    max: usize,
    over: impl Fn() -> E,
    chunk_err: impl Fn(reqwest::Error) -> E,
) -> Result<Vec<u8>, E> {
    if response
        .content_length()
        .is_some_and(|length| length > max as u64)
    {
        return Err(over());
    }
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(&chunk_err)? {
        if chunk.len() > max - bytes.len() {
            return Err(over());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// The shared reader holds no more than the cap whatever the service sends, and
/// `validate_max` refuses a non-positive or unsafe cap as the reference's setter
/// does. Hermetic: a raw HTTP server on an ephemeral `127.0.0.1:0` port serving
/// exactly the bytes chosen (a declared `Content-Length` the body honours or
/// not, or no declared length at all). The over-cap bodies are a few hundred
/// KiB over a small cap, never a real allocation.
#[cfg(test)]
mod bounded_body_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    /// Above the server's 64 KiB pieces, so a streamed body crosses the cap by
    /// its running total and never by one piece alone.
    const CAP: usize = 128 * 1024;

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

    fn head_with_length(length: usize) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n")
    }

    fn head_no_length() -> String {
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string()
    }

    async fn read(url: &str, max: usize) -> Result<Vec<u8>, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let response = client.get(url).send().await.map_err(|e| e.to_string())?;
        bounded_body(
            response,
            max,
            || "over".to_string(),
            |e| format!("chunk: {e}"),
        )
        .await
    }

    /// A body of exactly the cap is read (the bound is inclusive: `>` not `>=`);
    /// one byte more, declared, is refused before any read.
    #[tokio::test]
    async fn the_cap_is_inclusive_at_exactly_the_cap_1179() {
        let host = raw_host(head_with_length(CAP), vec![1u8; CAP]);
        assert_eq!(read(&host, CAP).await.unwrap().len(), CAP);
        let host = raw_host(head_with_length(CAP + 1), vec![1u8; CAP + 1]);
        assert_eq!(read(&host, CAP).await.unwrap_err(), "over");
    }

    /// A body with no declared length, streamed past the cap, is refused at the
    /// chunk that passes the bound (the streaming branch, not the pre-check).
    #[tokio::test]
    async fn a_streamed_body_past_the_cap_with_no_declared_length_is_refused_1179() {
        let host = raw_host(head_no_length(), vec![2u8; CAP + 128 * 1024]);
        assert_eq!(read(&host, CAP).await.unwrap_err(), "over");
    }

    /// `validate_max` refuses zero and a value past the reference's safe-integer
    /// maximum, and accepts the maximum and an ordinary positive value, as the
    /// reference's setter does.
    #[test]
    fn validate_max_refuses_zero_and_an_unsafe_value_1179() {
        assert!(validate_max(0).is_err());
        assert_eq!(validate_max(8 * 1024 * 1024).unwrap(), 8 * 1024 * 1024);
        assert_eq!(
            validate_max(MAX_SAFE_RESPONSE_BYTES as usize).unwrap(),
            MAX_SAFE_RESPONSE_BYTES as usize
        );
        #[cfg(target_pointer_width = "64")]
        assert!(validate_max(MAX_SAFE_RESPONSE_BYTES as usize + 1).is_err());
    }

    /// The default cap is the reference's 8 MiB
    /// (`DEFAULT_HTTP_CLIENT_MAX_RESPONSE_BYTES`, `HttpClientResponseUtils.ts:3`).
    #[test]
    fn the_default_cap_is_the_references_8_mib_1179() {
        assert_eq!(DEFAULT_MAX_RESPONSE_BYTES, 8_388_608);
    }
}

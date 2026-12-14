#![cfg(test)]
//! The uploader bounds a configured storage service's response body before it
//! is buffered (#1179): a reply past the cap is refused before the allocation
//! it would need, in the reference's words (`Storage provider response exceeds
//! the configured size limit.`, `ts-stack@4d0ea63` `StorageUploader.ts:179,197`).
//! Hermetic: a `wiremock` server on an ephemeral `127.0.0.1` port answers a few
//! KiB under a cap of a few dozen bytes. The uploader is built through its
//! crate-private `holding` (as `uploader_http_tests.rs` is), which takes the
//! server's `http:` loopback URL that the public `new` refuses; the
//! file-download door carries its own, larger cap.

use super::{StorageUploader, StorageUploaderConfig};
use crate::storage::UploadableFile;
use crate::Error;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const CAP: usize = 64;

const OVER: &str = "Storage provider response exceeds the configured size limit.";

async fn server_answering(verb: &str, status: u16, body: String) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method(verb))
        .respond_with(ResponseTemplate::new(status).set_body_string(body))
        .mount(&server)
        .await;
    server
}

fn capped(server: &MockServer) -> StorageUploader {
    // The presigned PUT is checked by refuse_insecure_host (bsv-rs#1244), which
    // refuses a plain-http loopback target; the local wiremock is such a target,
    // so the test reaches it under the allow_http escape. The response bound the
    // test exercises is unchanged by the escape.
    StorageUploader::holding(StorageUploaderConfig::new(server.uri()).with_allow_http(true))
        .with_max_response_bytes(CAP)
        .unwrap()
}

fn assert_over<T: std::fmt::Debug>(result: crate::Result<T>) {
    match result {
        Err(Error::OverlayError(m)) => {
            assert_eq!(m, OVER, "expected the size-limit refusal unprefixed");
        }
        other => panic!("expected a size-limit refusal, got {other:?}"),
    }
}

/// A `findFile` answer past the cap is refused before it is buffered. RED
/// before: the whole body was buffered then deserialized.
#[tokio::test]
async fn a_find_file_answer_over_the_bound_is_refused_1179() {
    let server = server_answering("GET", 200, "OVERSIZED-".repeat(512)).await;
    assert_over(capped(&server).find_file("uhrp://abc").await);
}

/// A `listUploads` answer past the cap is refused before it is buffered.
#[tokio::test]
async fn a_list_uploads_answer_over_the_bound_is_refused_1179() {
    let server = server_answering("GET", 200, "OVERSIZED-".repeat(512)).await;
    assert_over(capped(&server).list_uploads().await);
}

/// A `renewFile` answer past the cap is refused before it is buffered.
#[tokio::test]
async fn a_renew_file_answer_over_the_bound_is_refused_1179() {
    let server = server_answering("POST", 200, "OVERSIZED-".repeat(512)).await;
    assert_over(capped(&server).renew_file("uhrp://abc", 60).await);
}

/// The upload route's answer past the cap is refused before it is buffered.
#[tokio::test]
async fn an_upload_route_answer_over_the_bound_is_refused_1179() {
    let server = server_answering("POST", 200, "OVERSIZED-".repeat(512)).await;
    assert_over(capped(&server).get_upload_info(10, 60).await);
}

/// A failed upload's error body past the cap is dropped: the error carries the
/// status line alone.
#[tokio::test]
async fn a_failed_upload_error_body_over_the_bound_is_dropped_1179() {
    let server = server_answering("PUT", 500, "OVERSIZED-".repeat(512)).await;
    let file = UploadableFile::new(b"test".to_vec(), "text/plain");
    let url = format!("{}/put", server.uri());
    match capped(&server).upload_file(&url, &[], &file).await {
        Err(Error::OverlayError(m)) => {
            assert_eq!(m, "File upload failed: HTTP 500 Internal Server Error - ");
        }
        other => panic!("expected the upload failure, got {other:?}"),
    }
}

/// The default cap is the reference's 1 MiB: an answer one byte past it is
/// refused with no cap set. RED before: the default was 16 MiB, so the answer
/// was buffered and failed as JSON instead.
#[tokio::test]
async fn a_find_file_answer_past_one_mib_is_refused_by_default_1179() {
    let server = server_answering("GET", 200, "x".repeat(1024 * 1024 + 1)).await;
    let uploader = StorageUploader::holding(StorageUploaderConfig::new(server.uri()));
    assert_over(uploader.find_file("uhrp://abc").await);
}

/// An honest, small answer under the default cap is read.
#[tokio::test]
async fn an_honest_find_file_answer_under_the_default_is_read_1179() {
    let server = server_answering("GET", 200, r#"{"status":"success"}"#.to_string()).await;
    // No `with_max_response_bytes`: the default 1 MiB cap applies.
    let uploader = StorageUploader::holding(StorageUploaderConfig::new(server.uri()));
    let found = uploader
        .find_file("uhrp://abc")
        .await
        .expect("honest answer is read");
    assert!(found.is_none());
}

/// The setter refuses zero and a value past 2^53 - 1, and takes the largest
/// safe value, in the reference's `RangeError` words (the 2^53 cells need a
/// 64-bit `usize`; the zero cell runs on every target).
#[test]
fn the_cap_setter_refuses_zero_and_an_unsafe_value_1179() {
    let uploader = || StorageUploader::holding(StorageUploaderConfig::new("http://127.0.0.1:9"));
    let refused = |bad: usize| match uploader().with_max_response_bytes(bad) {
        Err(Error::OverlayError(m)) => {
            assert_eq!(m, "maxResponseBytes must be a positive safe integer");
        }
        other => panic!("{bad} must be refused, got {:?}", other.map(|_| ())),
    };
    refused(0);
    #[cfg(target_pointer_width = "64")]
    {
        refused(1usize << 53);
        assert!(uploader()
            .with_max_response_bytes((1usize << 53) - 1)
            .is_ok());
    }
}

/// A `findFile` answer cut short of its declared length is a read failure
/// under the call's context, never the size-limit refusal (a body cut on the
/// way, the one classifier's `MayHaveBeenReceived`, #98).
#[tokio::test]
async fn a_find_file_answer_cut_short_is_a_read_failure_not_the_size_refusal_1179() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789",
            )
            .await;
        let _ = stream.shutdown().await;
    });
    let uploader = StorageUploader::holding(StorageUploaderConfig::new(format!(
        "http://127.0.0.1:{port}"
    )));
    match uploader.find_file("uhrp://abc").await {
        Err(Error::TransportFault {
            fault: crate::TransportFault::MayHaveBeenReceived,
            status: None,
            detail: m,
        }) => {
            assert_ne!(m, OVER, "a cut read must not take the size refusal's words");
            assert!(
                m.starts_with("Failed to parse findFile response: "),
                "expected the call's context, got {m:?}"
            );
        }
        other => panic!("expected a read failure, got {other:?}"),
    }
}

/// A `findFile` answer that is not JSON is refused as `<call context>:
/// <serde_json message>` (stated: the reference's words are `Storage provider
/// returned malformed JSON.`, `StorageUploader.ts:210-216`).
#[tokio::test]
async fn a_find_file_answer_that_is_not_json_is_refused_in_this_crates_words_stated_1179() {
    let server = server_answering("GET", 200, "not json".to_string()).await;
    match capped(&server).find_file("uhrp://abc").await {
        Err(Error::OverlayError(m)) => {
            assert!(
                m.starts_with("Failed to parse findFile response: "),
                "got {m:?}"
            );
            assert_ne!(m, "Storage provider returned malformed JSON.");
        }
        other => panic!("expected the parse refusal, got {other:?}"),
    }
}

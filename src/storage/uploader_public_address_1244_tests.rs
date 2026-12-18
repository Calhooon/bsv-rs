#![cfg(all(test, feature = "http"))]
//! The uploader's secure default resolves its configured host and refuses a
//! non-public resolved address before the request, the reference's
//! `createPublicHTTPSFetch` on the storage uploader's send path
//! (`ts-stack@edf6e03` `StorageUploader.ts:315`, `PublicHTTPSFetch.ts:258-300`;
//! bsv-rs#1244). A resolver double maps the configured name to the loopback
//! port, so no name lookup leaves the machine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
use super::{StorageUploader, StorageUploaderConfig, UploadableFile};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::SocketAddr;
use std::sync::Arc;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

// A resolver double: every name resolves to a fixed address list, so no real
// name lookup leaves the machine.
struct Fixed(Vec<SocketAddr>);
impl Resolve for Fixed {
    fn resolve(&self, _name: Name) -> Resolving {
        let addrs = self.0.clone();
        Box::pin(async move {
            let addrs: Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

// src/storage/uploader.rs: the secure default refuses a configured host that
// resolves to a non-public address before any request (the server sees
// nothing). A plain client would reach it.
#[tokio::test]
async fn the_upload_secure_default_refuses_a_resolved_private_host_before_the_request() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;
    let port = server.address().port();

    // The double resolves the configured name to the loopback the server is on;
    // the secure client refuses loopback (non-public) before the connect.
    let double = Arc::new(Fixed(vec![SocketAddr::from(([127, 0, 0, 1], port))]));
    let uploader = StorageUploader::holding_over(
        StorageUploaderConfig::new("http://storage.example.com"),
        double,
    );
    let refused = uploader.find_file("uhrp://test").await;
    assert!(refused.is_err(), "a resolved private host must be refused");
    assert!(
        server
            .received_requests()
            .await
            .expect("recording")
            .is_empty(),
        "the refusal is before the request"
    );
}

// src/storage/uploader.rs: the configuration escape is off by default, and the
// setter turns it on (bsv-rs#1244).
#[test]
fn the_config_default_is_secure_and_the_escape_is_off() {
    assert!(!StorageUploaderConfig::new("https://storage.example.com").allow_http);
    assert!(
        StorageUploaderConfig::new("https://storage.example.com")
            .with_allow_http(true)
            .allow_http
    );
}

// src/storage/uploader.rs: the secure default refuses a presigned send target
// that is a non-public IP literal before the PUT, as the reference's
// `createPublicHTTPSFetch` wraps the presigned PUT. The target is a plain-http
// loopback the mock would answer, so without the send-path check the PUT would
// reach it; the check refuses it first (the literal also bypasses the DNS
// resolver, so the send-path check, not the resolver, is what catches it). A
// party of the test's own on a loopback port; no name lookup leaves the machine.
#[tokio::test]
async fn the_secure_default_refuses_a_non_public_upload_target_before_the_put() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let port = server.address().port();

    let uploader = StorageUploader::new(StorageUploaderConfig::new("https://storage.example.com"))
        .expect("an https origin");
    let target = format!("http://127.0.0.1:{port}/presigned");
    let file = UploadableFile::new(b"hi".to_vec(), "text/plain");
    let refused = uploader.upload_file(&target, &[], &file).await;
    assert!(
        refused.is_err(),
        "a non-public insecure upload target must be refused"
    );
    assert!(
        server
            .received_requests()
            .await
            .expect("recording")
            .is_empty(),
        "the refusal is before the PUT"
    );
}

// src/storage/uploader.rs: with the escape set the send path reaches the
// presigned target (the PUT is made; the server records it).
#[tokio::test]
async fn the_upload_escape_reaches_the_target() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    let port = server.address().port();

    let uploader = StorageUploader::new(
        StorageUploaderConfig::new("https://storage.example.com").with_allow_http(true),
    )
    .expect("an https origin");
    // With the escape on, the plain client is used (no address check, and a
    // plain `http` loopback target is reached); the mock server is `http`.
    let target = format!("http://127.0.0.1:{port}/presigned");
    let file = UploadableFile::new(b"hi".to_vec(), "text/plain");
    drop(uploader.upload_file(&target, &[], &file).await);
    assert!(
        !server
            .received_requests()
            .await
            .expect("recording")
            .is_empty(),
        "the escape reaches the target"
    );
}

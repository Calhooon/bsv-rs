//! The upload's content type (#1068): when the upload route's required headers
//! name a `content-type` (any case), the PUT carries the provider's alone and
//! not the file's beside it, as the TypeScript `StorageUploader` does
//! (`#putFile`, `StorageUploader.ts:427-437` at `57c5f13`: the required header
//! names lowercased, the file's type added only when none is `content-type`);
//! without one the file's type is sent. Until #1068 the file's type was sent and
//! the provider's appended, two `content-type` values on one request.
//!
//! Moved from `tests/storage_upload_content_type_1068.rs` when #1066 landed on
//! `beta`: `StorageUploader::new` refuses a storage URL that is not a public `https:` origin, as the
//! reference's constructor does, so these tests build the uploader through
//! its crate-private `holding`, which takes the server's `http:` loopback URL.

#![cfg(test)]

use super::{StorageUploader, StorageUploaderConfig};
use crate::storage::UploadableFile;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Runs one upload against a route answering `required_headers` and returns
/// every `content-type` value the PUT carried.
async fn put_content_types(required_headers: serde_json::Value) -> Vec<String> {
    let mock_server = MockServer::start().await;
    let presigned_url = format!("{}/put-file", mock_server.uri());

    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": required_headers,
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/put-file"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let uploader = StorageUploader::holding(
        StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true),
    );
    let file = UploadableFile::new(b"data".to_vec(), "text/plain");
    uploader.publish_file(&file, None).await.unwrap();

    let requests = mock_server.received_requests().await.unwrap();
    let put = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT")
        .expect("a PUT was sent");
    put.headers
        .get_all("content-type")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn a_required_content_type_is_sent_alone_1068() {
    let sent = put_content_types(serde_json::json!({
        "content-type": "application/octet-stream",
        "x-amz-acl": "public-read",
    }))
    .await;
    assert_eq!(sent, vec!["application/octet-stream".to_string()]);
}

#[tokio::test]
async fn a_required_content_type_in_another_case_is_sent_alone_1068() {
    let sent = put_content_types(serde_json::json!({
        "Content-Type": "application/octet-stream",
    }))
    .await;
    assert_eq!(sent, vec!["application/octet-stream".to_string()]);
}

#[tokio::test]
async fn without_a_required_content_type_the_files_type_is_sent_1068() {
    let sent = put_content_types(serde_json::json!({ "x-amz-acl": "public-read" })).await;
    assert_eq!(sent, vec!["text/plain".to_string()]);
}

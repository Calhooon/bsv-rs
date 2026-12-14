#![cfg(test)]
//! The uploader's HTTP paths against a local `wiremock` server (publish_file),
//! moved from `tests/storage_http_tests.rs` by #1066: `StorageUploader::new`
//! refuses a storage URL that is not a public `https:` origin, as the
//! reference's constructor does, so these tests build the uploader through
//! its crate-private `holding`, which takes the server's `http:` loopback URL.

use super::{StorageUploader, StorageUploaderConfig};
use crate::storage::{get_url_for_file, is_valid_url, UploadableFile};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// =============================================================================
// StorageUploader Tests - publish_file (two-step upload flow)
// =============================================================================

/// Test successful file upload through the two-step flow:
/// 1. POST /upload with file size and retention -> returns presigned URL
/// 2. PUT to presigned URL with file content -> 200 success
/// The uploader then generates a UHRP URL from the file's SHA-256 hash.
#[tokio::test]
async fn test_uploader_publish_file_success() {
    let mock_server = MockServer::start().await;

    let file_data = b"Hello, World!";
    let file = UploadableFile::new(file_data.to_vec(), "text/plain");

    // Step 1: Mock the /upload endpoint that returns a presigned URL.
    // The presigned URL points back to the same mock server at /put-file.
    let presigned_url = format!("{}/put-file", mock_server.uri());
    Mock::given(method("POST"))
        .and(path("/upload"))
        .and(header("content-type", "application/json"))
        .and(body_string_contains("\"fileSize\":13"))
        .and(body_string_contains("\"retentionPeriod\":10080"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": {},
            "amount": 100
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Step 2: Mock the presigned URL where the file is actually uploaded via PUT.
    Mock::given(method("PUT"))
        .and(path("/put-file"))
        .and(header("content-type", "text/plain"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.publish_file(&file, None).await;
    assert!(result.is_ok(), "Expected success, got: {:?}", result);

    let upload_result = result.unwrap();
    assert!(
        upload_result.published,
        "File should be marked as published"
    );
    assert!(
        is_valid_url(&upload_result.uhrp_url),
        "Result should contain a valid UHRP URL, got: {}",
        upload_result.uhrp_url
    );

    // Verify the UHRP URL matches the file content
    let expected_url = get_url_for_file(file_data).unwrap();
    assert_eq!(
        upload_result.uhrp_url, expected_url,
        "UHRP URL should be derived from the file's SHA-256 hash"
    );
}

/// Test that the uploader uses the custom retention period when provided
/// instead of the default 7-day retention.
#[tokio::test]
async fn test_uploader_publish_file_with_custom_retention() {
    let mock_server = MockServer::start().await;

    let file = UploadableFile::new(b"test".to_vec(), "text/plain");
    let presigned_url = format!("{}/put-file", mock_server.uri());

    // Expect the custom retention period of 1440 minutes (1 day) in the request body.
    Mock::given(method("POST"))
        .and(path("/upload"))
        .and(body_string_contains("\"retentionPeriod\":1440"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": {}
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

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.publish_file(&file, Some(1440)).await;
    assert!(
        result.is_ok(),
        "Expected success with custom retention, got: {:?}",
        result
    );
}

/// Test that required headers from the upload info response are included
/// in the PUT request to the presigned URL.
#[tokio::test]
async fn test_uploader_publish_file_with_required_headers() {
    let mock_server = MockServer::start().await;

    let file = UploadableFile::new(b"data".to_vec(), "application/octet-stream");
    let presigned_url = format!("{}/put-file", mock_server.uri());

    // Return required headers that must be forwarded to the PUT request.
    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": {
                "x-amz-acl": "public-read",
                "x-custom-header": "custom-value"
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Verify the required headers are actually sent in the PUT request.
    Mock::given(method("PUT"))
        .and(path("/put-file"))
        .and(header("x-amz-acl", "public-read"))
        .and(header("x-custom-header", "custom-value"))
        .and(header("content-type", "application/octet-stream"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_ok(),
        "Expected success with required headers, got: {:?}",
        result
    );
}

/// Test that a 400 Bad Request from the /upload endpoint is handled as an error.
#[tokio::test]
async fn test_uploader_publish_file_upload_info_400() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(400).set_body_string("Bad Request"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"test".to_vec(), "text/plain");

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_err(),
        "Expected failure for 400, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 400"),
        "Error should mention HTTP 400, got: {}",
        err_msg
    );
}

/// Test that a 401 Unauthorized from the /upload endpoint is handled as an error.
#[tokio::test]
async fn test_uploader_publish_file_upload_info_401() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"test".to_vec(), "text/plain");

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_err(),
        "Expected failure for 401, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 401"),
        "Error should mention HTTP 401, got: {}",
        err_msg
    );
}

/// Test that a 413 Payload Too Large from the /upload endpoint is handled.
#[tokio::test]
async fn test_uploader_publish_file_upload_info_413() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(413).set_body_string("Payload Too Large"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(vec![0u8; 1024], "application/octet-stream");

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_err(),
        "Expected failure for 413, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 413"),
        "Error should mention HTTP 413, got: {}",
        err_msg
    );
}

/// Test that a 500 Internal Server Error from the /upload endpoint is handled.
#[tokio::test]
async fn test_uploader_publish_file_upload_info_500() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"test".to_vec(), "text/plain");

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_err(),
        "Expected failure for 500, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 500"),
        "Error should mention HTTP 500, got: {}",
        err_msg
    );
}

/// Test that if /upload returns an error status in the JSON body (not HTTP error),
/// the uploader handles it correctly.
#[tokio::test]
async fn test_uploader_publish_file_upload_info_error_status_in_json() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "error",
            "uploadURL": "",
            "requiredHeaders": {}
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"test".to_vec(), "text/plain");

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_err(),
        "Expected failure for error status in JSON, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Upload route returned an error"),
        "Error should mention upload route error, got: {}",
        err_msg
    );
}

/// Test that a 500 error on the PUT (presigned URL upload) step is handled.
#[tokio::test]
async fn test_uploader_publish_file_put_step_500() {
    let mock_server = MockServer::start().await;

    let presigned_url = format!("{}/put-file", mock_server.uri());

    // Step 1 succeeds
    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": {}
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    // Step 2 fails with 500
    Mock::given(method("PUT"))
        .and(path("/put-file"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Storage backend error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"test".to_vec(), "text/plain");

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_err(),
        "Expected failure for PUT step 500, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("File upload failed"),
        "Error should mention file upload failure, got: {}",
        err_msg
    );
}

/// Test a small 1-byte file upload to verify the minimal case.
#[tokio::test]
async fn test_uploader_publish_file_small_file() {
    let mock_server = MockServer::start().await;

    let file_data = vec![42u8]; // Single byte
    let file = UploadableFile::new(file_data.clone(), "application/octet-stream");
    let presigned_url = format!("{}/put-file", mock_server.uri());

    // Expect fileSize: 1 in the request
    Mock::given(method("POST"))
        .and(path("/upload"))
        .and(body_string_contains("\"fileSize\":1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": {}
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

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_ok(),
        "Expected success for small file, got: {:?}",
        result
    );

    let upload_result = result.unwrap();
    let expected_url = get_url_for_file(&file_data).unwrap();
    assert_eq!(upload_result.uhrp_url, expected_url);
}

/// Test uploading an empty file (0 bytes) to verify edge case handling.
#[tokio::test]
async fn test_uploader_publish_file_empty_content() {
    let mock_server = MockServer::start().await;

    let file_data: Vec<u8> = vec![];
    let file = UploadableFile::new(file_data.clone(), "application/octet-stream");
    let presigned_url = format!("{}/put-file", mock_server.uri());

    Mock::given(method("POST"))
        .and(path("/upload"))
        .and(body_string_contains("\"fileSize\":0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": presigned_url,
            "requiredHeaders": {}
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

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_ok(),
        "Expected success for empty file, got: {:?}",
        result
    );

    // Verify the UHRP URL is the hash of empty content
    let upload_result = result.unwrap();
    let expected_url = get_url_for_file(&file_data).unwrap();
    assert_eq!(upload_result.uhrp_url, expected_url);
}

/// A `findFile` answer whose members stand in an array is no answer (#1670):
/// refused as a body that is not the answer's JSON, where the object form
/// reads.
#[tokio::test]
async fn a_find_file_answer_is_read_from_its_named_members_alone_1670() {
    for (body, found) in [
        ("[\"success\",null,null,null]", false),
        ("{\"status\":\"success\",\"data\":null}", true),
    ] {
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/find"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&mock_server)
            .await;
        let uploader = StorageUploader::holding(
            StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true),
        );
        let answer = uploader.find_file("uhrp://abc").await;
        match answer {
            Ok(None) => assert!(found, "{body}"),
            Err(crate::Error::OverlayError(m)) => {
                assert!(!found, "{body}: {m}");
                assert!(m.starts_with("Failed to parse findFile response: "), "{m}");
            }
            other => panic!("{body}: {other:?}"),
        }
    }
}

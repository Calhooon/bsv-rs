#![cfg(test)]
//! The uploader's HTTP paths against a local `wiremock` server (find, list, renew and the request bodies),
//! moved from `tests/storage_http_tests.rs` by #1066: `StorageUploader::new`
//! refuses a storage URL that is not a public `https:` origin, as the
//! reference's constructor does, so these tests build the uploader through
//! its crate-private `holding`, which takes the server's `http:` loopback URL.

use super::{StorageUploader, StorageUploaderConfig};
use crate::storage::UploadableFile;
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

// =============================================================================
// StorageUploader Tests - find_file
// =============================================================================

/// Test successful find_file that returns file metadata.
#[tokio::test]
async fn test_uploader_find_file_success() {
    let mock_server = MockServer::start().await;

    // The find endpoint uses a query parameter for the UHRP URL.
    Mock::given(method("GET"))
        .and(path("/find"))
        .and(query_param("uhrpUrl", "uhrp://testurl123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "data": {
                "name": "cdn/abc123",
                "size": "1024",
                "mimeType": "text/plain",
                "expiryTime": 1700000000
            }
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.find_file("uhrp://testurl123").await;
    assert!(result.is_ok(), "Expected success, got: {:?}", result);

    let file_data = result.unwrap();
    assert!(file_data.is_some(), "Expected file data to be present");

    let data = file_data.unwrap();
    assert_eq!(data.name, Some("cdn/abc123".to_string()));
    assert_eq!(data.size, "1024");
    assert_eq!(data.mime_type, "text/plain");
    assert_eq!(data.expiry_time, 1700000000);
}

/// Test find_file when the server returns an error status in the JSON response.
#[tokio::test]
async fn test_uploader_find_file_error_status_in_json() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/find"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "error",
            "code": "ERR_NOT_FOUND",
            "description": "File not found"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.find_file("uhrp://unknown-hash").await;
    assert!(result.is_err(), "Expected failure, got: {:?}", result);

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("ERR_NOT_FOUND"),
        "Error should contain error code, got: {}",
        err_msg
    );
    assert!(
        err_msg.contains("File not found"),
        "Error should contain description, got: {}",
        err_msg
    );
}

/// Test find_file when the HTTP response is a non-success status code.
#[tokio::test]
async fn test_uploader_find_file_http_error() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/find"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.find_file("uhrp://some-hash").await;
    assert!(
        result.is_err(),
        "Expected failure for HTTP 500, got: {:?}",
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

// =============================================================================
// StorageUploader Tests - list_uploads
// =============================================================================

/// Test successful list_uploads that returns an array of uploaded files.
#[tokio::test]
async fn test_uploader_list_uploads_success() {
    let mock_server = MockServer::start().await;

    let mock_uploads = serde_json::json!([
        { "uhrpUrl": "uhrp://hash1", "expiryTime": 111111 },
        { "uhrpUrl": "uhrp://hash2", "expiryTime": 222222 }
    ]);

    Mock::given(method("GET"))
        .and(path("/list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploads": mock_uploads
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.list_uploads().await;
    assert!(result.is_ok(), "Expected success, got: {:?}", result);

    let uploads = result.unwrap();
    assert!(uploads.is_array(), "Expected an array of uploads");

    let arr = uploads.as_array().unwrap();
    assert_eq!(arr.len(), 2, "Expected 2 uploads");
    assert_eq!(arr[0]["uhrpUrl"], "uhrp://hash1");
    assert_eq!(arr[1]["expiryTime"], 222222);
}

/// Test list_uploads when the server returns an empty list.
#[tokio::test]
async fn test_uploader_list_uploads_empty() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.list_uploads().await;
    assert!(result.is_ok(), "Expected success, got: {:?}", result);

    let uploads = result.unwrap();
    // When "uploads" is absent from JSON, it defaults to empty array
    assert!(uploads.is_array(), "Expected an array");
    assert_eq!(
        uploads.as_array().unwrap().len(),
        0,
        "Expected empty array when no uploads field"
    );
}

/// Test list_uploads when the server returns an error status.
#[tokio::test]
async fn test_uploader_list_uploads_error_status() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/list"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "error",
            "code": "ERR_INTERNAL",
            "description": "Something broke"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.list_uploads().await;
    assert!(result.is_err(), "Expected failure, got: {:?}", result);

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("ERR_INTERNAL"),
        "Error should contain code, got: {}",
        err_msg
    );
    assert!(
        err_msg.contains("Something broke"),
        "Error should contain description, got: {}",
        err_msg
    );
}

/// Test list_uploads when the HTTP response is a server error.
#[tokio::test]
async fn test_uploader_list_uploads_http_500() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/list"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.list_uploads().await;
    assert!(
        result.is_err(),
        "Expected failure for HTTP 500, got: {:?}",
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

// =============================================================================
// StorageUploader Tests - renew_file
// =============================================================================

/// Test successful file renewal that returns new expiry information.
#[tokio::test]
async fn test_uploader_renew_file_success() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/renew"))
        .and(header("content-type", "application/json"))
        .and(body_string_contains("\"uhrpUrl\""))
        .and(body_string_contains("\"additionalMinutes\":1440"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "prevExpiryTime": 1700000000,
            "newExpiryTime": 1700086400,
            "amount": 50
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.renew_file("uhrp://some-hash", 1440).await;
    assert!(result.is_ok(), "Expected success, got: {:?}", result);

    let renewal = result.unwrap();
    assert_eq!(renewal.status, "success");
    assert_eq!(renewal.previous_expiry, 1700000000);
    assert_eq!(renewal.new_expiry, 1700086400);
    assert_eq!(renewal.amount, 50);
    assert!(renewal.is_success());
}

/// Test renew_file when the server returns an error status in the JSON body.
#[tokio::test]
async fn test_uploader_renew_file_error_status_in_json() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/renew"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "error",
            "code": "ERR_CANT_RENEW",
            "description": "Failed to renew"
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.renew_file("uhrp://some-hash", 30).await;
    assert!(result.is_err(), "Expected failure, got: {:?}", result);

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("ERR_CANT_RENEW"),
        "Error should contain error code, got: {}",
        err_msg
    );
    assert!(
        err_msg.contains("Failed to renew"),
        "Error should contain description, got: {}",
        err_msg
    );
}

/// Test renew_file when the HTTP response is 404 Not Found.
#[tokio::test]
async fn test_uploader_renew_file_http_404() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/renew"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.renew_file("uhrp://ghost", 10).await;
    assert!(
        result.is_err(),
        "Expected failure for 404, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 404"),
        "Error should mention HTTP 404, got: {}",
        err_msg
    );
}

/// Test renew_file when the HTTP response is 500 Internal Server Error.
#[tokio::test]
async fn test_uploader_renew_file_http_500() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/renew"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.renew_file("uhrp://some-hash", 60).await;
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

// =============================================================================
// StorageUploader Tests - Request Body Verification
// =============================================================================

/// Test that the /upload POST body contains the correct file size and retention period.
#[tokio::test]
async fn test_uploader_request_body_verification() {
    let mock_server = MockServer::start().await;

    let file_data = b"This is a test file with some content";
    let file = UploadableFile::new(file_data.to_vec(), "text/plain");
    let presigned_url = format!("{}/put-file", mock_server.uri());

    // Verify both fileSize and retentionPeriod appear in the body.
    // The file is 37 bytes, and the default retention is 10080 (7 days).
    Mock::given(method("POST"))
        .and(path("/upload"))
        .and(body_string_contains("\"fileSize\":37"))
        .and(body_string_contains("\"retentionPeriod\":10080"))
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
        "Expected success for body verification, got: {:?}",
        result
    );
}

/// Test that the content-type header is correctly set on the PUT request.
#[tokio::test]
async fn test_uploader_content_type_header_verification() {
    let mock_server = MockServer::start().await;

    let file = UploadableFile::new(b"image data".to_vec(), "image/png");
    let presigned_url = format!("{}/put-file", mock_server.uri());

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

    // Verify the content-type matches the file's MIME type.
    Mock::given(method("PUT"))
        .and(path("/put-file"))
        .and(header("content-type", "image/png"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.publish_file(&file, None).await;
    assert!(
        result.is_ok(),
        "Expected success for content-type verification, got: {:?}",
        result
    );
}

// =============================================================================
// StorageUploader Tests - Renew request body verification
// =============================================================================

/// Test that the /renew POST body contains the correct UHRP URL and additional minutes.
#[tokio::test]
async fn test_uploader_renew_request_body() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/renew"))
        .and(body_string_contains(
            "\"uhrpUrl\":\"uhrp://test-file-hash\"",
        ))
        .and(body_string_contains("\"additionalMinutes\":2880"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "prevExpiryTime": 100,
            "newExpiryTime": 200,
            "amount": 10
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.renew_file("uhrp://test-file-hash", 2880).await;
    assert!(
        result.is_ok(),
        "Expected success for renew body verification, got: {:?}",
        result
    );
}

// =============================================================================
// StorageUploader Tests - Various MIME type handling
// =============================================================================

/// Test uploading files with different MIME types to verify each is sent correctly.
#[tokio::test]
async fn test_uploader_various_mime_types() {
    let mime_types = vec![
        ("text/plain", b"Hello" as &[u8]),
        ("application/json", b"{\"key\": \"value\"}"),
        ("image/jpeg", &[0xFF, 0xD8, 0xFF, 0xE0]),
        ("application/pdf", b"%PDF-1.4"),
    ];

    for (mime_type, data) in mime_types {
        let mock_server = MockServer::start().await;
        let presigned_url = format!("{}/put-file", mock_server.uri());

        Mock::given(method("POST"))
            .and(path("/upload"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success",
                "uploadURL": presigned_url,
                "requiredHeaders": {}
            })))
            .mount(&mock_server)
            .await;

        // Verify the content-type header matches the MIME type.
        Mock::given(method("PUT"))
            .and(path("/put-file"))
            .and(header("content-type", mime_type))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .expect(1)
            .mount(&mock_server)
            .await;

        let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
        let uploader = StorageUploader::holding(config);
        let file = UploadableFile::new(data.to_vec(), mime_type);

        let result = uploader.publish_file(&file, None).await;
        assert!(
            result.is_ok(),
            "Expected success for MIME type '{}', got: {:?}",
            mime_type,
            result
        );
    }
}

// =============================================================================
// StorageUploader Tests - find_file with no data (file not found on server)
// =============================================================================

/// Test find_file when the file exists but data field is null/absent.
#[tokio::test]
async fn test_uploader_find_file_success_no_data() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/find"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "data": null
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);

    let result = uploader.find_file("uhrp://nonexistent").await;
    assert!(result.is_ok(), "Expected success, got: {:?}", result);

    let file_data = result.unwrap();
    assert!(
        file_data.is_none(),
        "Expected None when data field is null, got: {:?}",
        file_data
    );
}

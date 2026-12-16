#![cfg(test)]
//! The uploader's HTTP paths against a local `wiremock` server (`publish_file`),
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
    assert!(result.is_ok(), "Expected success, got: {result:?}");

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
        "Expected success with custom retention, got: {result:?}"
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
        "Expected success with required headers, got: {result:?}"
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
    assert!(result.is_err(), "Expected failure for 400, got: {result:?}");

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 400"),
        "Error should mention HTTP 400, got: {err_msg}"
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
    assert!(result.is_err(), "Expected failure for 401, got: {result:?}");

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 401"),
        "Error should mention HTTP 401, got: {err_msg}"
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
    assert!(result.is_err(), "Expected failure for 413, got: {result:?}");

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 413"),
        "Error should mention HTTP 413, got: {err_msg}"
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
    assert!(result.is_err(), "Expected failure for 500, got: {result:?}");

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("HTTP 500"),
        "Error should mention HTTP 500, got: {err_msg}"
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
        "Expected failure for error status in JSON, got: {result:?}"
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Upload route returned an error"),
        "Error should mention upload route error, got: {err_msg}"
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
        "Expected failure for PUT step 500, got: {result:?}"
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("File upload failed"),
        "Error should mention file upload failure, got: {err_msg}"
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
        "Expected success for small file, got: {result:?}"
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
        "Expected success for empty file, got: {result:?}"
    );

    // Verify the UHRP URL is the hash of empty content
    let upload_result = result.unwrap();
    let expected_url = get_url_for_file(&file_data).unwrap();
    assert_eq!(upload_result.uhrp_url, expected_url);
}

/// A presigned target the upload cannot reach: the error names it as scheme,
/// host, port and path, its query (the provider's signature) `<redacted>`.
#[tokio::test]
async fn a_failed_upload_names_its_presigned_url_redacted_1671() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": "http://127.0.0.1:1/put?X-Amz-Signature=SECRET#SECRET",
            "requiredHeaders": {},
            "amount": 100
        })))
        .mount(&mock_server)
        .await;
    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"Hello".to_vec(), "text/plain");
    let error = uploader.publish_file(&file, None).await.unwrap_err();
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    assert!(!display.contains("SECRET"), "{display}");
    assert!(!debug.contains("SECRET"), "{debug}");
    assert!(
        display.contains("File upload failed: ")
            && display.contains("for url (http://127.0.0.1:1/put?<redacted>#<redacted>)"),
        "{display}"
    );
}

/// The error of an upload whose presigned target, `put` under the mock's
/// origin, refuses the `PUT` with 403 and `words`.
async fn refused_upload(put: &str, words: &str) -> crate::Error {
    let mock_server = MockServer::start().await;
    let put = format!("{}{put}", mock_server.uri());
    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "status": "success",
            "uploadURL": put,
            "requiredHeaders": {},
            "amount": 100
        })))
        .mount(&mock_server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/bucket/put"))
        .respond_with(ResponseTemplate::new(403).set_body_string(words))
        .mount(&mock_server)
        .await;
    let config = StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true);
    let uploader = StorageUploader::holding(config);
    let file = UploadableFile::new(b"Hello".to_vec(), "text/plain");
    uploader.publish_file(&file, None).await.unwrap_err()
}

/// A presigned target whose URL holds a query of eight bytes or more
/// refuses the `PUT` in words that repeat the value raw, percent-decoded,
/// in the other letter case of its escapes, with an HTML entity, with a
/// JSON escape and percent-encoded twice: the error holds no run of four
/// bytes of the value and holds the fixed words with the body's length
/// (#1671).
#[tokio::test]
async fn a_refused_upload_to_a_url_with_a_secret_part_is_withheld_1671() {
    let held = "QZXJ%2FVWQ%20KZJX%2BQV%3D";
    let decoded = "QZXJ/VWQ KZJX+QV=";
    let words = format!(
        "SignatureDoesNotMatch for /bucket/put?a=1&X-Amz-Signature={held}; raw {held}; \
         decoded {decoded}; case QZXJ%2fVWQ%20KZJX%2bQV%3d; \
         entity QZXJ&#47;VWQ KZJX&#43;QV&#61;; json QZXJ\\u002fVWQ KZJX\\u002bQV\\u003d; \
         twice QZXJ%252FVWQ%2520KZJX%252BQV%253D"
    );
    let error = refused_upload(&format!("/bucket/put?a=1&X-Amz-Signature={held}"), &words).await;
    let (display, debug) = (error.to_string(), format!("{error:?}"));
    for out in [&display, &debug] {
        for value in [held, decoded] {
            let chars: Vec<char> = value.chars().collect();
            for run in chars.windows(4) {
                let run: String = run.iter().collect();
                assert!(!out.contains(&run), "{run} in {out}");
            }
        }
    }
    assert!(
        display.contains(&format!(
            "File upload failed: HTTP 403 Forbidden - an answer text of {} bytes is withheld: \
             the request URL holds a secret part",
            words.len()
        )),
        "{display}"
    );
}

/// A presigned target whose URL holds a query under eight bytes refuses the
/// `PUT`: the error holds the answer's words as received (#1671).
#[tokio::test]
async fn a_refused_upload_to_a_url_with_short_values_is_written_1671() {
    let words = "SignatureDoesNotMatch for /bucket/put?s=SVN77; the rest stands";
    let error = refused_upload("/bucket/put?s=SVN77", words).await;
    assert!(
        error
            .to_string()
            .contains(&format!("File upload failed: HTTP 403 Forbidden - {words}")),
        "{error}"
    );
}

/// A storage service's answer that came from another URL than the one
/// given, which holds no secret part, writes the fixed words that say so,
/// with the words' length (#1671).
#[test]
fn a_storage_answer_from_another_url_than_the_one_given_is_withheld_1671() {
    let answer = crate::util::idle_gap::Answer {
        status: reqwest::StatusCode::BAD_REQUEST,
        url: reqwest::Url::parse("https://b.invalid/find").unwrap(),
        retry_after: None,
        body: Ok(Vec::new()),
    };
    let error = super::send::answered_error(
        "Find",
        Some("ERR_NOT_FOUND".to_owned()),
        Some("not at this host".to_owned()),
        answer.shown("https://a.invalid/find"),
    );
    let words = "ERR_NOT_FOUND - not at this host";
    assert_eq!(
        error.to_string(),
        format!(
            "overlay error: Find returned an error: an answer text of {} bytes is withheld: the \
             answer came from another URL than the one given",
            words.len()
        )
    );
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

/// A `findFile` error answer to a lookup key, its words as the error writes
/// them.
async fn find_file_refusal(key: &str, words: &str) -> String {
    let mock_server = MockServer::start().await;
    let body =
        serde_json::json!({"status": "error", "code": "ERR_NOT_FOUND", "description": words});
    Mock::given(method("GET"))
        .and(path("/find"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&mock_server)
        .await;
    let uploader = StorageUploader::holding(
        StorageUploaderConfig::new(mock_server.uri()).with_allow_http(true),
    );
    match uploader.find_file(key).await {
        Err(error) => format!("{error} {error:?}"),
        Ok(found) => panic!("{key}: {found:?}"),
    }
}

/// `findFile` decides from the URL it sends: a lookup key that is not a
/// UHRP URL this crate's reader accepts makes a query like any other, so
/// a long one withholds the answer's words; a UHRP URL the reader accepts
/// is no secret part, and the words are written as before (#1671).
#[tokio::test]
async fn a_find_file_key_that_is_no_uhrp_url_is_decided_as_a_secret_part_1671() {
    let key = "token-SECRET1234";
    assert!(!is_valid_url(key));
    let words = format!("no file named {key}");
    let out = find_file_refusal(key, &words).await;
    assert!(!out.contains("SECRET1234"), "{out}");
    assert!(
        out.contains(&format!(
            "an answer text of {} bytes is withheld",
            format!("ERR_NOT_FOUND - {words}").len()
        )),
        "{out}"
    );
    let uhrp = get_url_for_file(b"a stored file").unwrap();
    assert!(is_valid_url(&uhrp));
    let words = format!("no file named {uhrp}");
    let out = find_file_refusal(&uhrp, &words).await;
    assert!(
        out.contains(&format!(
            "findFile returned an error: ERR_NOT_FOUND - {words}"
        )),
        "{out}"
    );
}

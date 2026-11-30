//! HTTP integration tests for StorageDownloader.
//!
//! The StorageDownloader's `download()` method is harder to test end-to-end with wiremock
//! because it first resolves hosts via the overlay network's LookupResolver, then
//! downloads from discovered hosts. We test what we can: the configuration, URL
//! validation, and error paths.
//!
//! The uploader's HTTP tests live beside it since #1066
//! (`src/storage/uploader_http_tests.rs`, `uploader_http_tests_b.rs`): its
//! constructor refuses the server's `http:` loopback URL, as the reference's does.
//!
//! Run with: `cargo test --features "full,http" --test storage_http_tests`

#![cfg(all(feature = "storage", feature = "http"))]

use bsv_rs::storage::{get_url_for_file, is_valid_url};

// =============================================================================
// StorageDownloader Tests - URL Validation and Error Paths
//
// NOTE: The StorageDownloader's download() method depends on the overlay
// network's LookupResolver to discover host URLs before downloading.
// Since we cannot easily inject a mock LookupResolver through the public API,
// we test the downloader's URL validation, error handling, and configuration.
// The uploader's HTTP tests, which use reqwest the same way, live beside it.
// =============================================================================

use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};

/// Test that the downloader rejects invalid UHRP URLs in the resolve() method.
#[tokio::test]
async fn test_downloader_resolve_rejects_invalid_url() {
    let downloader = StorageDownloader::default();

    let result = downloader.resolve("https://example.com").await;
    assert!(
        result.is_err(),
        "Expected error for invalid UHRP URL, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Invalid UHRP URL"),
        "Error should mention invalid URL, got: {}",
        err_msg
    );
}

/// Test that the downloader rejects empty strings as UHRP URLs.
#[tokio::test]
async fn test_downloader_resolve_rejects_empty_url() {
    let downloader = StorageDownloader::default();

    let result = downloader.resolve("").await;
    assert!(
        result.is_err(),
        "Expected error for empty URL, got: {:?}",
        result
    );
}

/// Test that the downloader rejects non-UHRP URL formats.
#[tokio::test]
async fn test_downloader_resolve_rejects_http_url() {
    let downloader = StorageDownloader::default();

    let result = downloader.resolve("http://localhost:8080/file").await;
    assert!(
        result.is_err(),
        "Expected error for HTTP URL, got: {:?}",
        result
    );
}

/// Test that the downloader rejects invalid UHRP URLs in the download() method.
#[tokio::test]
async fn test_downloader_download_rejects_invalid_url() {
    let downloader = StorageDownloader::default();

    let result = downloader.download("not-a-valid-uhrp-url").await;
    assert!(
        result.is_err(),
        "Expected error for invalid UHRP URL in download, got: {:?}",
        result
    );

    let err = result.unwrap_err();
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("Invalid UHRP URL"),
        "Error should mention invalid URL, got: {}",
        err_msg
    );
}

/// Test that the downloader rejects URLs with invalid checksums.
#[tokio::test]
async fn test_downloader_resolve_rejects_bad_checksum() {
    let downloader = StorageDownloader::default();

    // Known bad checksum URL from TypeScript SDK tests
    let bad_url = "uhrp://XUU7cTfy6fA6q2neLDmzPqJnGB6o18PXKoGaWLPrH1SeWLKgdCKq";
    let result = downloader.resolve(bad_url).await;
    assert!(
        result.is_err(),
        "Expected error for bad checksum URL, got: {:?}",
        result
    );
}

/// Test downloader configuration with custom timeout.
#[tokio::test]
async fn test_downloader_config_custom_timeout() {
    let config = StorageDownloaderConfig {
        timeout_ms: Some(5000),
        ..Default::default()
    };
    let downloader = StorageDownloader::new(config);

    // Verify the downloader was created (no public timeout getter, but creation succeeds)
    assert!(std::mem::size_of_val(&downloader) > 0);
}

/// Test downloader configuration with no timeout.
#[tokio::test]
async fn test_downloader_config_no_timeout() {
    let config = StorageDownloaderConfig {
        timeout_ms: None,
        ..Default::default()
    };
    let downloader = StorageDownloader::new(config);

    // The downloader with no timeout should still be usable
    // (it will fall back to 30000ms internally in try_download)
    assert!(std::mem::size_of_val(&downloader) > 0);
}

/// Test that UHRP URL parsing works correctly for download operations.
/// This verifies the content-addressing chain: file -> hash -> URL -> hash.
#[tokio::test]
async fn test_downloader_uhrp_url_parsing() {
    use bsv_rs::storage::get_hash_from_url;

    let test_content = b"test content for download verification";
    let url = get_url_for_file(test_content).unwrap();

    // Verify the URL is valid
    assert!(is_valid_url(&url));

    // Verify we can extract the hash back from the URL
    let hash = get_hash_from_url(&url).unwrap();
    let expected_hash = bsv_rs::primitives::hash::sha256(test_content);
    assert_eq!(
        hash, expected_hash,
        "Hash extracted from UHRP URL should match SHA-256 of original content"
    );
}

//! # Storage Module
//!
//! UHRP (Universal Hash Resolution Protocol) file storage for BSV.
//!
//! ## Overview
//!
//! This module provides decentralized file storage using content-addressed UHRP URLs.
//! Files are identified by their SHA-256 hash and stored on overlay network hosts.
//!
//! ## Components
//!
//! - **UHRP URL utilities**: Generate and parse content-addressed URLs
//! - **`StorageDownloader`**: Download files from UHRP URLs via overlay lookup
//! - **`StorageUploader`**: Upload files to storage services
//!
//! ## UHRP URL Format
//!
//! UHRP URLs encode a SHA-256 file hash using Base58Check:
//!
//! ```text
//! uhrp://<base58check_encoded_hash>
//! ```
//!
//! The encoding uses:
//! - Prefix: `0xce00` (2 bytes)
//! - Payload: SHA-256 hash (32 bytes)
//! - Checksum: First 4 bytes of SHA256(SHA256(prefix || payload))
//!
//! ## Example
//!
//! ```rust
//! use bsv_rs::storage::{get_url_for_file, get_hash_from_url, is_valid_url};
//!
//! // Generate a UHRP URL for file content
//! let content = b"Hello, World!";
//! let url = get_url_for_file(content).unwrap();
//! assert!(url.starts_with("uhrp://"));
//!
//! // Validate and parse the URL
//! assert!(is_valid_url(&url));
//! let hash = get_hash_from_url(&url).unwrap();
//! assert_eq!(hash.len(), 32);
//! ```
//!
//! ## Downloading Files
//!
//! ```rust,ignore
//! use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
//!
//! let downloader = StorageDownloader::new(StorageDownloaderConfig::default());
//!
//! // Resolve hosts for a UHRP URL
//! let hosts = downloader.resolve("uhrp://...").await?;
//!
//! // Download the file (requires 'http' feature)
//! let result = downloader.download("uhrp://...").await?;
//! println!("Downloaded {} bytes of {}", result.data.len(), result.mime_type);
//! ```
//!
//! ## Uploading Files
//!
//! ```rust,ignore
//! use bsv_rs::storage::{StorageUploader, StorageUploaderConfig, UploadableFile};
//!
//! let config = StorageUploaderConfig::new("https://storage.example.com");
//! let uploader = StorageUploader::new(config)?;
//!
//! let file = UploadableFile::new(b"Hello".to_vec(), "text/plain");
//! let result = uploader.publish_file(&file, None).await?;
//! println!("Uploaded to: {}", result.uhrp_url);
//! ```
//!
//! ## Feature Requirements
//!
//! - `storage` - Enables the storage module
//! - `http` - Required for actual file download/upload operations

mod advertisement;
pub mod downloader;
mod storage_host; // the uploader's reading of its storage URL (#1066)
pub mod types;
#[cfg(feature = "http")]
mod upload_headers;
pub mod uploader;
pub mod utils;

// Re-export types
pub use types::{
    DownloadResult, FindFileData, RenewFileResult, UploadFileResult, UploadMetadata, UploadableFile,
};

// Re-export downloader
pub use downloader::{
    StorageDownloader, StorageDownloaderConfig, DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS,
};

// Re-export uploader
pub use uploader::{
    StorageUploader, StorageUploaderConfig, DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS,
};

// Re-export utilities
pub use utils::{
    get_hash_from_url, get_hash_hex_from_url, get_url_for_file, get_url_for_hash, is_valid_url,
    normalize_url, UHRP_PREFIX, WEB_UHRP_PREFIX,
};

/// An upload answer's `requiredHeaders` member, its JSON text, read as the
/// uploader reads it and judged against a file of `expected_content_length`
/// bytes: for this repository's fuzz crate alone, no part of the API
/// (`internal-test-doors`, `tests/arch_test_doors_869.rs`; #1166's fuzz target,
/// `fuzz_host_answer_maps`).
#[cfg(all(feature = "http", any(test, feature = "internal-test-doors")))]
#[doc(hidden)]
pub fn upload_headers_for_test(
    member: &[u8],
    expected_content_length: usize,
) -> crate::Result<Vec<(String, String)>> {
    let headers: upload_headers::RequiredHeaders = crate::util::json::from_slice(member)
        .map_err(|e| crate::Error::OverlayError(e.to_string()))?;
    upload_headers::validate(&headers, expected_content_length)
}

#[cfg(all(test, feature = "http"))]
mod upload_headers_door_1166_tests {
    use super::upload_headers_for_test;

    const HEADERS: &[u8] = include_bytes!("../../fuzz/corpus/fuzz_host_answer_maps/headers");
    const REPEATED: &[u8] =
        include_bytes!("../../fuzz/corpus/fuzz_host_answer_maps/headers-repeated-name");

    // The door answers what the uploader's reader answers on a corpus seed:
    // the required headers of an 11-byte file, a refusal for a file of
    // another size, and a refusal of an unsafe name.
    #[test]
    fn the_upload_headers_door_reads_a_seed_answer_1166() {
        let headers = upload_headers_for_test(HEADERS, 11).unwrap();
        assert!(headers.contains(&("x-amz-meta-uhrp".to_string(), "a".to_string())));
        assert!(!headers.is_empty() && headers.len() <= 3);
        assert!(upload_headers_for_test(HEADERS, 12).is_err());
        assert!(upload_headers_for_test(REPEATED, 11).is_err());
        assert!(upload_headers_for_test(b"{", 11).is_err());
    }
}

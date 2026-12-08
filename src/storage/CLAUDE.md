# BSV Storage Module
> UHRP (Universal Hash Resolution Protocol) file storage for BSV

## Overview

This module provides decentralized file storage using content-addressed UHRP URLs. Files are identified by their SHA-256 hash and stored on overlay network hosts. The storage system uses the overlay network's `ls_uhrp` lookup service to discover hosts that store specific files.

**Status**: Complete - UHRP URL utilities, downloader, and uploader implemented.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; re-exports public API |
| `types.rs` | Core types (UploadableFile, DownloadResult, etc.); the crate-private `UploadInfo`'s `Debug` redacts its presigned URL's query and its header values (`crate::util::debug_redact`) |
| `utils.rs` | UHRP URL generation, parsing, validation, and cross-SDK test vectors |
| `downloader.rs` | Download files from UHRP URLs via overlay lookup; its file `GET`'s client bounds the connect phase and the `GET` runs under a 30 s idle gap (`DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS`, `crate::util::idle_gap`), no total unless the caller sets `StorageDownloaderConfig::timeout_ms`, as the reference's downloader on Node (#1162; its tests `downloader_tests.rs`); an advertisement decoded lock-before alone, as `UHRPAdvertisementValidation.ts:40` does, a lock-after one naming no host (#537, `tests/storage_lock_position_537.rs`); since #544 each output read through `advertisement.rs`, then bound to the file the URL names, unexpired, one host per location (`StorageDownloader.ts:116-121`; `tests/storage_advertisement_envelope_544.rs`); a host's file body bounded at the one place `try_download` reads it, under `max_download_bytes` (default 256 MiB, the reference's own default `DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES`, `StorageDownloader.ts:9`; raised by `with_max_download_bytes`, which refuses a non-positive or unsafe value as the reference's constructor throws `RangeError`, `:52-56`), applied whatever the file's advertisement declares, as the reference applies it, a declared `Content-Length` past the bound refused before any read and a body past it at the crossing chunk, before the allocation it would need (`tests/arch_storage_download_bounded.rs`, the unit `bounded_read_tests` in `downloader_bounded_read_tests.rs`); the walk over a lookup's outputs is the private `push_hosts`, and the end of the file read the private `checked_download` (#1326) |
| `downloader_bounded_read_tests.rs` | The downloader's body-bound tests (`bounded_read_tests`, #1179: a declared length or a streamed body past the bound refused, a body at or under it read, the setter's refusals), moved unchanged from `downloader.rs`'s inline module for its line ceiling |
| `downloader_unit_tests.rs` | The downloader's config and unit tests, moved unchanged from `downloader.rs`'s inline `mod tests` for its line ceiling with the host-check additions (bsv-rs#1244) |
| `advertisement.rs` | #544: `decodeAndVerifyUHRPAdvertisement` (`ts-stack@edf6e03` `UHRPAdvertisementValidation.ts:37-115`): the canonical six-field envelope and bounds, the host's canonical key, the 32-byte hash, a credential-free HTTPS location, positive canonical CompactSize expiry and size, a canonical DER signature of 8 to 80 bytes, the host-linked locking key, the host's signature over the five data fields, each refusal in the reference's words (crate-internal; its unit test replays the recorded words; fuzzed through `StorageDownloader::resolve` by `fuzz_uhrp_advertisement`) |
| `uploader.rs` | Upload files to storage services with retention management; its client bounds the connect phase and every exchange runs under a 30 s idle gap (`crate::util::idle_gap`: no byte sent or received for the bound ends it; after a body's last chunk until the answer's first byte, the bound plus `min(body length, 16 MiB) / 8,000 B/s` for the buffered bytes to drain), no total unless the caller sets one, as the reference's uploader on Node (#1162; its loopback tests `uploader_timeout_1162_tests.rs` and, for the drain allowance and the time a cut names, `uploader_drain_tests.rs`, through the crate-private `holding`); since #1179 each configured storage service answer (`findFile`, `listUploads`, `renewFile`, the upload route and a failed upload's error body) bounded before buffering through the idle-gap exchange (`crate::util::idle_gap::exchange`, which takes the size bound beside the idle gap; default 1 MiB, the reference's `MAX_PROVIDER_RESPONSE_BYTES`, `StorageUploader.ts:7`, refused in its words, `Storage provider response exceeds the configured size limit.`; raised with `with_max_response_bytes`, a setter of this crate's), the file-download door carrying its own larger cap (`uploader_response_bound_1179_tests.rs`) |
| `uploader_send.rs` | The uploader's private HTTP send helpers (`exchange`, `get_upload_info`, `upload_file`, `upload_request`), moved unchanged from `uploader.rs` for its line ceiling with the host-check additions (bsv-rs#1244); each `pub(super)`, every exchange still under the idle gap |
| `upload_headers.rs` | The upload route's `requiredHeaders`, held as written (absent, not an object, its members in a JavaScript object's walk order, or past 1 MiB of JSON text, the reference's bound on the answer, then refused ahead of the answer's other checks and none kept), a name written twice kept once in one pass through a hash map (linear work, pinned by a count of hashes and comparisons) and validated as the reference's uploader validates them (`StorageUploader.ts:245-300` at `57c5f13`) before any is sent; crate-private, under `http`; its readings pinned by `upload_headers_tests.rs` and the door by `uploader_required_headers_tests.rs` (moved from `tests/` by #1066) |

## Key Exports

```rust
// Types
pub use types::{
    DownloadResult, FindFileData, RenewFileResult,
    UploadFileResult, UploadMetadata, UploadableFile,
};

// Downloader
pub use downloader::{
    StorageDownloader, StorageDownloaderConfig, DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS,
};

// Uploader
pub use uploader::{StorageUploader, StorageUploaderConfig, DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS};

// Utilities
pub use utils::{
    get_hash_from_url, get_hash_hex_from_url, get_url_for_file,
    get_url_for_hash, is_valid_url, normalize_url,
    UHRP_PREFIX, WEB_UHRP_PREFIX,
};
```

## UHRP URL Format

UHRP URLs are content-addressed identifiers using Base58Check encoding:

```
uhrp://<base58check_encoded_hash>
```

### Encoding Components

| Component | Size | Description |
|-----------|------|-------------|
| Prefix | 2 bytes | `0xce00` |
| Hash | 32 bytes | SHA-256 of file content |
| Checksum | 4 bytes | First 4 bytes of SHA256(SHA256(prefix + hash)) |

### Example URL

```
uhrp://5P3xLaNMFwAQGpDxgwvkGDHCw8o8rvbFQ9c2W1wMxwNHX1hm
```

## Core Types

### UploadableFile

```rust
pub struct UploadableFile {
    pub data: Vec<u8>,      // File content
    pub mime_type: String,  // MIME type (e.g., "image/png")
}

impl UploadableFile {
    pub fn new(data: Vec<u8>, mime_type: impl Into<String>) -> Self
    pub fn size(&self) -> usize
}
```

### DownloadResult

```rust
pub struct DownloadResult {
    pub data: Vec<u8>,      // File content
    pub mime_type: String,  // MIME type from server
}

impl DownloadResult {
    pub fn new(data: Vec<u8>, mime_type: impl Into<String>) -> Self
}
```

### UploadFileResult

```rust
pub struct UploadFileResult {
    pub uhrp_url: String,  // UHRP URL for the file (JSON: "uhrpUrl")
    pub published: bool,   // Whether upload succeeded
}

impl UploadFileResult {
    pub fn new(uhrp_url: impl Into<String>, published: bool) -> Self
}
```

### FindFileData

```rust
pub struct FindFileData {
    pub name: Option<String>,  // File name (if provided)
    pub size: String,          // File size as string
    pub mime_type: String,     // MIME type (JSON: "mimeType")
    pub expiry_time: i64,      // Expiration timestamp (Unix seconds, JSON: "expiryTime")
}
```

### UploadMetadata

```rust
pub struct UploadMetadata {
    pub uhrp_url: String,   // UHRP URL (JSON: "uhrpUrl")
    pub expiry_time: i64,   // Expiration timestamp (Unix seconds, JSON: "expiryTime")
}
```

### RenewFileResult

```rust
pub struct RenewFileResult {
    pub status: String,       // "success" or "error"
    pub previous_expiry: i64, // Previous expiration (JSON: "prevExpiryTime")
    pub new_expiry: i64,      // New expiration (JSON: "newExpiryTime")
    pub amount: i64,          // Amount charged
}

impl RenewFileResult {
    pub fn is_success(&self) -> bool  // Returns true if status == "success"
}
```

## UHRP URL Utilities

### Generate URLs

```rust
use bsv_rs::storage::{get_url_for_file, get_url_for_hash};
use bsv_rs::primitives::hash::sha256;

// From file content
let url = get_url_for_file(b"Hello, World!").unwrap();

// From existing hash
let hash = sha256(b"Hello, World!");
let url = get_url_for_hash(&hash).unwrap();
```

### Parse URLs

```rust
use bsv_rs::storage::{get_hash_from_url, get_hash_hex_from_url, normalize_url};

// Get 32-byte hash
let hash: [u8; 32] = get_hash_from_url("uhrp://...").unwrap();

// Get hash as hex string
let hash_hex: String = get_hash_hex_from_url("uhrp://...").unwrap();

// Normalize URL (remove prefix)
let encoded = normalize_url("uhrp://abc123"); // Returns "abc123"
let encoded = normalize_url("web+uhrp://abc123"); // Returns "abc123"
let encoded = normalize_url("web+uhrp:abc123"); // Returns "abc123" (#1072)
let encoded = normalize_url("//abc123"); // Returns "abc123" (#1072)
// get_hash_from_url refuses a decoded length other than 38 (#1073)
```

### Validate URLs

```rust
use bsv_rs::storage::is_valid_url;

assert!(is_valid_url("uhrp://..."));
assert!(!is_valid_url("https://example.com"));
```

## StorageDownloader

Downloads files from UHRP URLs via overlay network lookup. Uses the `ls_uhrp` lookup service to discover storage hosts.

### Configuration

```rust
#[non_exhaustive] // #843d8c
pub struct StorageDownloaderConfig {
    pub network_preset: NetworkPreset,         // Mainnet/Testnet/Local
    pub resolver: Option<Arc<LookupResolver>>, // Custom resolver (optional)
    pub timeout_ms: Option<u64>,               // Opt-in total on the lookup and each GET (ms)
    pub beef_parse_budget: BeefParseBudget,    // #1390: forwarded to a lookup output's BEEF read; unbounded by default
}

impl Default for StorageDownloaderConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            resolver: None,
            timeout_ms: None,  // no total; the lookup reads None as 30 s (#1162)
        }
    }
}
```
`#[non_exhaustive]` since #843d8c: `StorageDownloaderConfig::default().with_network_preset(p).with_resolver(r).with_timeout_ms(t)`; `StorageUploaderConfig` the same attribute, built by `new(url).with_retention_minutes(m)` as before.

### Methods

```rust
impl StorageDownloader {
    pub fn new(config: StorageDownloaderConfig) -> Self
    pub fn with_idle_timeout_ms(self, idle_timeout_ms: u64) -> Self  // connect bound and idle gap, 30 s by default
    pub fn idle_timeout_ms(&self) -> u64
    pub fn timeout_ms(&self) -> Option<u64>
    pub async fn resolve(&self, uhrp_url: &str) -> Result<Vec<String>>
    pub async fn download(&self, uhrp_url: &str) -> Result<DownloadResult>  // requires 'http' feature
}

impl Default for StorageDownloader {
    fn default() -> Self  // Uses default config
}
```

### Usage

```rust
use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};

let downloader = StorageDownloader::new(StorageDownloaderConfig::default());

// Resolve hosts without downloading
let hosts = downloader.resolve("uhrp://...").await?;
println!("Found {} hosts", hosts.len());

// Download file (requires 'http' feature)
let result = downloader.download("uhrp://...").await?;
println!("Downloaded {} bytes", result.data.len());
```

### How Resolution Works

1. Query `ls_uhrp` lookup service with the UHRP URL normalized (`uhrpUrl: normalize_url(url)`, as `StorageDownloader.ts:132` asks it)
2. Parse BEEF outputs to get PushDrop advertisement tokens
3. Authenticate each as the reference's `decodeAndVerifyUHRPAdvertisement` does (fields: host identity key, hash, HTTPS location, expiry, size, signature; #544), a refused one skipped
4. Drop an advertisement for another file (its hash not the URL's) or an expired one (`StorageDownloader.ts:117`)
5. Keep one host per location
6. Return list of available host URLs

### How Download Works

1. Validate the UHRP URL format and checksum
2. Extract expected hash from URL
3. Resolve hosts for the UHRP URL
4. Try each host in order until success
5. Verify downloaded content hash matches URL (SHA-256)
6. Return content with MIME type from response headers

## StorageUploader

Uploads files to storage services with retention period management.

### Configuration

```rust
#[non_exhaustive] // #843d8c
pub struct StorageUploaderConfig {
    pub storage_url: String,             // Base URL of storage service
    pub default_retention_minutes: u32,  // Default retention (7 days = 10080 minutes)
}

impl StorageUploaderConfig {
    pub fn new(storage_url: impl Into<String>) -> Self
    pub fn with_retention_minutes(self, minutes: u32) -> Self
}
```

### Methods

```rust
impl StorageUploader {
    pub fn new(config: StorageUploaderConfig) -> Result<Self>   // a public https: origin, held as its origin (#1066)
    pub fn base_url(&self) -> &str
    pub fn with_idle_timeout_ms(self, idle_timeout_ms: u64) -> Self // connect + idle gap, DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS (30 s); after a body's last chunk, the gap plus its drain allowance
    pub fn idle_timeout_ms(&self) -> u64
    pub fn with_timeout_ms(self, timeout_ms: u64) -> Self   // a total bound, none by default
    pub fn timeout_ms(&self) -> Option<u64>

    // All async methods require 'http' feature
    pub async fn publish_file(&self, file: &UploadableFile, retention_minutes: Option<u32>) -> Result<UploadFileResult>
    pub async fn find_file(&self, uhrp_url: &str) -> Result<Option<FindFileData>>
    pub async fn list_uploads(&self) -> Result<serde_json::Value>
    pub async fn renew_file(&self, uhrp_url: &str, additional_minutes: u32) -> Result<RenewFileResult>
}
```

### Usage

```rust
use bsv_rs::storage::{StorageUploader, StorageUploaderConfig, UploadableFile};

let config = StorageUploaderConfig::new("https://storage.example.com")
    .with_retention_minutes(24 * 60); // 1 day

let uploader = StorageUploader::new(config)?;

// Upload a file
let file = UploadableFile::new(b"Hello".to_vec(), "text/plain");
let result = uploader.publish_file(&file, None).await?;
println!("Uploaded to: {}", result.uhrp_url);

// Find file info
if let Some(info) = uploader.find_file(&result.uhrp_url).await? {
    println!("Size: {}, Expires: {}", info.size, info.expiry_time);
}

// List uploads
let uploads = uploader.list_uploads().await?;

// Renew retention
let renewal = uploader.renew_file(&result.uhrp_url, 60 * 24).await?;
println!("New expiry: {}", renewal.new_expiry);
```

### Upload Flow

1. Request upload info from `/upload` endpoint (POST with `fileSize` and `retentionPeriod`)
2. Receive presigned URL and required headers from response; the required headers are validated as the reference's uploader validates them (`upload_headers.rs`), the names lowercased, one value a name
3. PUT file to presigned URL with any required headers, and the file's content-type header only when no required header is named `content-type` (#1068)
4. Generate UHRP URL from file content hash using `get_url_for_file`

### API Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/upload` | POST | Get upload URL and required headers |
| `/find` | GET | Find file metadata by UHRP URL |
| `/list` | GET | List uploaded files |
| `/renew` | POST | Extend file retention period |

## Feature Requirements

| Feature | Required For |
|---------|--------------|
| `storage` | Module access |
| `http` | File download/upload operations |
| `overlay` | Host resolution (dependency) |

## Error Handling

A fault of the way (a refused connection, a timeout or the idle gap, a body cut, an answer 429, 502, 503 or 504) is `Error::TransportFault { fault, status, detail }` at every uploader door and at `download` (the last host's), through the one classifier (`transaction/broadcasters/transport_fault.rs`), the detail the words of before (#98; `OverlayError` until then). Every other storage failure uses `Error::OverlayError(String)`:

| Error | Description |
|-------|-------------|
| Invalid UHRP URL | URL format/checksum validation failed |
| No hosts found | `ls_uhrp` lookup returned no results |
| Download failed | All host attempts failed |
| Hash mismatch | Downloaded content hash doesn't match URL |
| Upload failed | Storage service returned error |
| HTTP not enabled | Operation requires `http` feature |

## Cross-SDK Compatibility

UHRP URL encoding is compatible with TypeScript and Go SDKs:

- Same Base58Check encoding with `0xce00` prefix
- Same checksum algorithm (double SHA-256)
- Same URL format (`uhrp://` or `web+uhrp://`)

### Test Vectors from TypeScript SDK

```rust
// Known test vector
const HASH_HEX: &str = "1a5ec49a3f32cd56d19732e89bde5d81755ddc0fd8515dc8b226d47654139dca";
const FILE_HEX: &str = "687da27f04a112aa48f1cab2e7949f1eea4f7ba28319c1e999910cd561a634a05a3516e6db";
const URL_BASE58: &str = "XUT6PqWb3GP3LR7dmBMCJwZ3oo5g1iGCF3CrpzyuJCemkGu1WGoq";

// Hash to URL
let hash = hex::decode(HASH_HEX).unwrap();
let url = get_url_for_hash(&hash).unwrap();
assert_eq!(normalize_url(&url), URL_BASE58);

// File to URL (verifies SHA-256 produces expected hash)
let file = hex::decode(FILE_HEX).unwrap();
let url = get_url_for_file(&file).unwrap();
assert_eq!(normalize_url(&url), URL_BASE58);

// URL to Hash
let hash = get_hash_from_url(URL_BASE58).unwrap();
assert_eq!(hex::encode(hash), HASH_HEX);

// Invalid URL detection (bad checksum)
let bad_url = "XUU7cTfy6fA6q2neLDmzPqJnGB6o18PXKoGaWLPrH1SeWLKgdCKq";
assert!(!is_valid_url(bad_url));
```

### Round-Trip Examples

```rust
// Empty file
let url = get_url_for_file(b"").unwrap();
let hash = get_hash_from_url(&url).unwrap();
assert_eq!(
    hex::encode(hash),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
);

// Arbitrary data
let data = b"test data";
let url = get_url_for_file(data).unwrap();
let recovered = get_hash_from_url(&url).unwrap();
assert_eq!(recovered, sha256(data));
```

## Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `UHRP_PREFIX` | `"uhrp://"` | Standard URL prefix |
| `WEB_UHRP_PREFIX` | `"web+uhrp://"` | Alternative web prefix |

## Internal Types

These types are used internally (`pub(crate)`) and not exported:

### UploadInfo

```rust
pub(crate) struct UploadInfo {
    pub status: String,
    pub upload_url: String,                           // JSON: "uploadURL"
    pub required_headers: RequiredHeaders,            // JSON: "requiredHeaders", as written
    pub amount: Option<i64>,
}
```

### Status Constants

```rust
pub(crate) const STATUS_SUCCESS: &str = "success";
pub(crate) const STATUS_ERROR: &str = "error";
```

## Dependencies

| Crate | Purpose |
|-------|---------|
| `serde` | JSON serialization for API types |
| `hex` | Hash encoding for `get_hash_hex_from_url` |
| `reqwest` | HTTP client (with `http` feature) |
| `urlencoding` | URL parameter encoding |

Internal dependencies:
- `crate::overlay` - `LookupResolver`, `LookupQuestion`, `LookupAnswer`, `NetworkPreset`
- `crate::primitives` - `sha256`, `sha256d`, `to_base58`, `from_base58`, `Reader`
- `crate::script::templates` - `PushDrop` for parsing advertisement tokens
- `crate::transaction` - `Transaction::from_beef` for parsing BEEF outputs

## Related Documentation

- `../overlay/CLAUDE.md` - Overlay module (lookup resolution)
- `../primitives/CLAUDE.md` - Hash functions and encoding
- `../CLAUDE.md` - Root SDK documentation

## Open structs (#843's structs change)

`UploadMetadata` is `#[non_exhaustive]` since #843's structs change (a record this crate produces from a storage server's list answer, which the reference types nowhere; `UploadMetadata::new(uhrp_url, expiry_time)`), pinned by its `compile_fail` doc test and `assert_no_drop!`; its JSON is unchanged. The module's other records mirror reference records and stay rows of the census's `Record` class.

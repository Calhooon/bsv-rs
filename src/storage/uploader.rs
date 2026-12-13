//! UHRP file uploader.
//!
//! Uploads files to UHRP storage hosts with authenticated API access.
//! Requires wallet authentication for secure operations.

#[cfg(feature = "http")]
use crate::util::json;
use crate::{Error, Result};
use std::fmt;

use super::types::{FindFileData, RenewFileResult, UploadFileResult, UploadableFile};

#[cfg(feature = "http")]
use super::types::{UploadInfo, STATUS_ERROR};
#[cfg(feature = "http")]
use super::utils::get_url_for_file;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;

/// The default cap on the configured storage service's response body before the
/// uploader buffers it: 1 MiB, the reference's own bound for this read
/// (`MAX_PROVIDER_RESPONSE_BYTES`, `ts-stack@4d0ea63` `storage/StorageUploader.ts:7`,
/// read by `readProviderJSON`, `:174-200`). A caller whose honest listing is
/// larger raises it with [`StorageUploader::with_max_response_bytes`], a setter
/// of this crate's (the reference's bound is a constant).
#[cfg(feature = "http")]
const DEFAULT_UPLOADER_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Configuration for `StorageUploader`.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::storage::StorageUploaderConfig) -> bsv_rs::storage::StorageUploaderConfig {
///     bsv_rs::storage::StorageUploaderConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::storage::StorageUploaderConfig) -> bsv_rs::storage::StorageUploaderConfig {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct StorageUploaderConfig {
    /// Base URL of the storage service.
    pub storage_url: String,
    /// Default retention period in minutes.
    pub default_retention_minutes: u32,
    /// Reach a storage host on an internal network: with this set, the uploader
    /// sends on the plain outward client and makes no fetch-time public-address
    /// check, the storage analog of the overlay doors' `allow_http` escape (the
    /// escape the reference selects through a caller-supplied fetch client,
    /// `ts-stack@edf6e03` `StorageUploader.ts:315`; bsv-rs#1244). Off by
    /// default, so a configured host that resolves to a non-public address is
    /// refused before the request; the configured URL's own literal is checked
    /// at the constructor either way (#1066).
    pub allow_http: bool,
}

crate::util::non_exhaustive::assert_no_drop!(
    StorageUploaderConfig,
    bsv_rs::storage::StorageUploaderConfig
);

// The URL with its user info, query and fragment redacted.
impl fmt::Debug for StorageUploaderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageUploaderConfig")
            .field(
                "storage_url",
                &crate::util::debug_redact::Url(&self.storage_url),
            )
            .field("default_retention_minutes", &self.default_retention_minutes)
            .field("allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

impl StorageUploaderConfig {
    /// Create a new uploader configuration.
    ///
    /// # Arguments
    ///
    /// * `storage_url` - Base URL of the storage service
    pub fn new(storage_url: impl Into<String>) -> Self {
        Self {
            storage_url: storage_url.into(),
            default_retention_minutes: 7 * 24 * 60, // 7 days in minutes
            allow_http: false,
        }
    }

    /// Set the default retention period.
    #[must_use]
    pub fn with_retention_minutes(mut self, minutes: u32) -> Self {
        self.default_retention_minutes = minutes;
        self
    }

    /// Sets `allow_http`.
    #[must_use]
    pub fn with_allow_http(mut self, allow_http: bool) -> Self {
        self.allow_http = allow_http;
        self
    }
}

/// Default idle bound for every storage-upload HTTP request, in milliseconds
/// (30 s): the uploader's client bounds its connect phase by it, and each
/// exchange ends once no byte has been sent or received for it (after a
/// request body's last chunk, for it plus the body's drain allowance:
/// [`StorageUploader::with_idle_timeout_ms`]). Nothing bounds
/// the total by default, so a large file uploaded steadily over a slow link is
/// sent whole, as the reference's uploader sends it on Node (its presigned
/// `PUT` and its other requests through `createPublicHTTPSFetch`, a 30 s socket
/// inactivity timeout, `ts-stack@39c431636`
/// `packages/sdk/src/storage/StorageUploader.ts:340,438`,
/// `PublicHTTPSFetch.ts:47,361`). Change it with
/// [`StorageUploader::with_idle_timeout_ms`]; a total bound is
/// [`StorageUploader::with_timeout_ms`].
pub const DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Uploads files to UHRP storage hosts.
///
/// The uploader communicates with a storage service to:
/// - Upload files with retention periods
/// - Find file metadata
/// - List uploaded files
/// - Renew file retention
///
/// # Note
///
/// Full functionality requires the `http` feature and authenticated
/// HTTP client integration with a wallet.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::storage::{StorageUploader, StorageUploaderConfig, UploadableFile};
///
/// let config = StorageUploaderConfig::new("https://storage.example.com");
/// let uploader = StorageUploader::new(config)?;
///
/// let file = UploadableFile::new(b"Hello, World!".to_vec(), "text/plain");
/// let result = uploader.publish_file(&file, None).await?;
/// println!("Uploaded to: {}", result.uhrp_url);
/// ```
pub struct StorageUploader {
    base_url: String,
    #[allow(dead_code)]
    default_retention_minutes: u32,
    idle_timeout_ms: u64,
    timeout_ms: Option<u64>,
    /// Whether this uploader reaches a storage host on an internal network (the
    /// `allow_http` escape): with it set the fetch-time public-address check is
    /// skipped and the send uses the plain client (bsv-rs#1244).
    #[allow(dead_code)]
    allow_http: bool,
    #[cfg(feature = "http")]
    client: reqwest::Client,
    /// The cap on the configured storage service's response body before it is
    /// buffered (default 1 MiB); changed with [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    max_response_bytes: usize,
}

// The URL with its user info, query and fragment redacted; the HTTP client is not printed.
impl fmt::Debug for StorageUploader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageUploader")
            .field("base_url", &crate::util::debug_redact::Url(&self.base_url))
            .field("default_retention_minutes", &self.default_retention_minutes)
            .field("timeout_ms", &self.timeout_ms)
            .field("idle_timeout_ms", &self.idle_timeout_ms)
            .field("allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

/// Builds the uploader's HTTP client with a connect timeout (the idle bound)
/// and, when the caller set one, a total timeout, so a new request site on it
/// cannot forget the connect bound; the idle gap is [`StorageUploader`]'s
/// exchange's.
///
/// Mirrors the auth transport's build-with-fallback: `reqwest::Client::new()`
/// itself builds from the same builder and panics on a builder failure, so the
/// `unwrap_or_else` fallback is not a reachable unbounded path.
#[cfg(feature = "http")]
fn build_uploader_client(
    allow_http: bool,
    idle_timeout_ms: u64,
    timeout_ms: Option<u64>,
) -> reqwest::Client {
    // The secure default resolves the configured host and refuses or pins each
    // address (the reference's `createPublicHTTPSFetch`, `StorageUploader.ts:315`);
    // `allow_http` sends on the plain client. Both follow no redirect and keep
    // the connect and idle bounds (bsv-rs#1244).
    let builder = if allow_http {
        crate::outward_client::outward_client_builder()
    } else {
        crate::outward_client::public_outward_client_builder()
    }
    .connect_timeout(std::time::Duration::from_millis(idle_timeout_ms));
    let builder = match timeout_ms {
        Some(total) => builder.timeout(std::time::Duration::from_millis(total)),
        None => builder,
    };
    builder
        .build()
        .unwrap_or_else(|_| crate::outward_client::outward_client())
}

impl StorageUploader {
    /// Create a new `StorageUploader`.
    ///
    /// Its connect phase and the idle gap of every exchange are bounded by
    /// [`DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS`] (change it with
    /// [`StorageUploader::with_idle_timeout_ms`]); no total bound unless
    /// [`StorageUploader::with_timeout_ms`] sets one.
    ///
    /// # Errors
    ///
    /// The storage URL is judged as the reference's constructor judges it
    /// (`ts-stack@57c5f13` `StorageUploader.ts:136-161`; #1066), refused as
    /// `Error::OverlayError` in its words: a text with white space around it
    /// (`Storage provider must be an exact HTTPS origin.`), no absolute URL
    /// (`Storage provider must be an absolute HTTPS origin.`), not `https:` or
    /// carrying a user name, a password, a query, a fragment or a path other
    /// than `/` (`Storage provider must be a credential-free HTTPS origin.`),
    /// or a literal IPv4 or IPv6 address that is not public (`Storage provider
    /// must not target a private or special address.`). The URL is held as
    /// its origin (the host lower-cased, a default port and a trailing `/`
    /// dropped), which [`StorageUploader::base_url`] answers.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "a public signature, which a borrow would retype (#1368)"
    )]
    pub fn new(config: StorageUploaderConfig) -> Result<Self> {
        let origin = super::storage_host::storage_origin(&config.storage_url)?;
        Ok(Self::holding(StorageUploaderConfig {
            storage_url: origin,
            ..config
        }))
    }

    /// The configuration held as given, its URL already read.
    fn holding(config: StorageUploaderConfig) -> Self {
        let idle_timeout_ms = DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS;
        Self {
            base_url: config.storage_url,
            default_retention_minutes: config.default_retention_minutes,
            idle_timeout_ms,
            timeout_ms: None,
            allow_http: config.allow_http,
            // The secure default sends on the address-checking client (a
            // configured host whose name resolves to a non-public address is
            // refused before the request, the reference's
            // `createPublicHTTPSFetch` on `StorageUploader.ts:315`); the
            // `allow_http` escape sends on the plain client (bsv-rs#1244). Each
            // keeps the connect and idle bounds this crate's client sets.
            #[cfg(feature = "http")]
            client: build_uploader_client(config.allow_http, idle_timeout_ms, None),
            #[cfg(feature = "http")]
            max_response_bytes: DEFAULT_UPLOADER_MAX_RESPONSE_BYTES,
        }
    }

    /// A test seam (bsv-rs#1244): the uploader's door test builds its secure
    /// client over a resolver double, so no name lookup leaves the machine.
    /// The client selection is the production one (`allow_http` picks the plain
    /// or the address-checking client); the double is the secure client's
    /// inner resolver.
    #[cfg(all(test, feature = "http"))]
    pub(crate) fn holding_over(
        config: StorageUploaderConfig,
        inner: std::sync::Arc<dyn reqwest::dns::Resolve>,
    ) -> Self {
        Self {
            base_url: config.storage_url,
            default_retention_minutes: config.default_retention_minutes,
            idle_timeout_ms: DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS,
            timeout_ms: None,
            allow_http: config.allow_http,
            client: if config.allow_http {
                crate::outward_client::outward_client()
            } else {
                crate::outward_client::public_outward_client_over(inner)
            },
            max_response_bytes: DEFAULT_UPLOADER_MAX_RESPONSE_BYTES,
        }
    }

    /// Sets the idle bound, in milliseconds: the connect phase's bound, and the
    /// longest an exchange may go with no byte sent or received, save that from
    /// a request body's last chunk until the answer's first byte the bound is
    /// this plus `min(body length, 16 MiB) / 8,000` seconds for the buffered
    /// bytes to drain.
    ///
    /// `0` is the timer's next tick (never "no bound"); `u64::MAX` is in effect
    /// unbounded. The default is [`DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS`].
    #[must_use]
    pub fn with_idle_timeout_ms(mut self, idle_timeout_ms: u64) -> Self {
        self.idle_timeout_ms = idle_timeout_ms;
        #[cfg(feature = "http")]
        {
            self.client = build_uploader_client(self.allow_http, idle_timeout_ms, self.timeout_ms);
        }
        self
    }

    /// Returns the idle bound in milliseconds.
    #[must_use]
    pub fn idle_timeout_ms(&self) -> u64 {
        self.idle_timeout_ms
    }

    /// Sets a total bound, in milliseconds, on every request this uploader
    /// makes, its whole body sent and its whole answer read: none by default,
    /// so a caller who sets one chooses to cut a transfer still in progress.
    ///
    /// `0` is the timer's next tick (never "no bound"); `u64::MAX` is in effect
    /// unbounded.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        #[cfg(feature = "http")]
        {
            self.client =
                build_uploader_client(self.allow_http, self.idle_timeout_ms, self.timeout_ms);
        }
        self
    }

    /// Returns the total bound in milliseconds, `None` when none was set.
    #[must_use]
    pub fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    /// Get the base URL of the storage service.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Set the cap on the configured storage service's response body before it
    /// is buffered (default 1 MiB, the reference's `MAX_PROVIDER_RESPONSE_BYTES`,
    /// `StorageUploader.ts:7`; the setter is this crate's: the reference's bound
    /// is a constant).
    ///
    /// The body is read with a `Content-Length` pre-check then chunk by chunk,
    /// and a response past the bound is refused with [`Error::OverlayError`]
    /// before it is buffered, in the reference's words (`Storage provider
    /// response exceeds the configured size limit.`). Zero, and a value above
    /// JavaScript's maximum safe integer (2^53 - 1), are refused in the words of
    /// the reference's http client's `RangeError`. The file-download door carries its own,
    /// larger cap ([`crate::storage::StorageDownloader::with_max_download_bytes`]).
    ///
    /// # Errors
    ///
    /// `Error::OverlayError` for a cap of zero or above 2^53 - 1, in the words
    /// `maxResponseBytes must be a positive safe integer`.
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Result<Self> {
        self.max_response_bytes =
            crate::transaction::broadcasters::http_response::validate_max(max_response_bytes)
                .map_err(|m| Error::OverlayError(m.to_string()))?;
        Ok(self)
    }

    /// Upload a file to storage.
    ///
    /// # Arguments
    ///
    /// * `file` - The file to upload
    /// * `retention_minutes` - Optional override for retention period (in minutes)
    ///
    /// # Returns
    ///
    /// Upload result with UHRP URL if successful.
    ///
    /// # Errors
    ///
    /// A fault of the way (a refused connection, a timeout, the idle gap, a
    /// body cut, an answer 429, 502, 503 or 504) is
    /// [`crate::Error::TransportFault`] (#98); a status the host states, a
    /// body that is not the answer and the route's own error are
    /// [`crate::Error::OverlayError`]. A host that never answers the connect
    /// inside the idle gap is read `MayHaveBeenReceived`, the gap's watcher
    /// starting before the connect bound.
    #[cfg(feature = "http")]
    pub async fn publish_file(
        &self,
        file: &UploadableFile,
        retention_minutes: Option<u32>,
    ) -> Result<UploadFileResult> {
        let retention = retention_minutes.unwrap_or(self.default_retention_minutes);

        // Step 1: Get upload info from server, its required headers judged
        let (upload_url, required_headers) = self.get_upload_info(file.size(), retention).await?;

        // Step 2: Upload file to presigned URL
        self.upload_file(&upload_url, &required_headers, file).await
    }

    /// Upload a file to storage (without http feature).
    ///
    /// # Errors
    ///
    /// Always `Error::OverlayError`: this build has no `http` feature, so no
    /// request is made.
    #[cfg(not(feature = "http"))]
    #[allow(clippy::unused_async, reason = "it awaits under `http` (#1368)")]
    pub async fn publish_file(
        &self,
        _file: &UploadableFile,
        _retention_minutes: Option<u32>,
    ) -> Result<UploadFileResult> {
        Err(Error::OverlayError(
            "HTTP feature not enabled. Enable the 'http' feature to use upload functionality."
                .to_string(),
        ))
    }

    /// Find information about a stored file.
    ///
    /// # Arguments
    ///
    /// * `uhrp_url` - The UHRP URL to look up
    ///
    /// # Returns
    ///
    /// File metadata if found.
    ///
    /// # Errors
    ///
    /// A fault of the way (a refused connection, a timeout, the idle gap, a
    /// body cut, an answer 429, 502, 503 or 504) is
    /// [`crate::Error::TransportFault`] (#98); a status the host states, a
    /// body that is not the answer and the route's own error are
    /// [`crate::Error::OverlayError`]. A host that never answers the connect
    /// inside the idle gap is read `MayHaveBeenReceived`, the gap's watcher
    /// starting before the connect bound.
    #[cfg(feature = "http")]
    pub async fn find_file(&self, uhrp_url: &str) -> Result<Option<FindFileData>> {
        #[derive(serde::Deserialize)]
        struct FindResponse {
            status: String,
            data: Option<FindFileData>,
            #[serde(default)]
            code: Option<String>,
            #[serde(default)]
            description: Option<String>,
        }

        let url = format!(
            "{}/find?uhrpUrl={}",
            self.base_url,
            urlencoding::encode(uhrp_url)
        );

        let answer = self
            .exchange("findFile request failed", |_| self.client.get(&url))
            .await?;

        if !answer.status.is_success() {
            return Err(status_error(
                &answer,
                format!("findFile request failed: HTTP {}", answer.status),
            ));
        }

        let resp: FindResponse = parse_json(answer.body, "Failed to parse findFile response")?;

        if resp.status == STATUS_ERROR {
            return Err(Error::OverlayError(format!(
                "findFile returned an error: {} - {}",
                resp.code.unwrap_or_else(|| "unknown-code".to_string()),
                resp.description
                    .unwrap_or_else(|| "no-description".to_string())
            )));
        }

        Ok(resp.data)
    }

    /// Find information about a stored file (without http feature).
    ///
    /// # Errors
    ///
    /// Always `Error::OverlayError`: this build has no `http` feature, so no
    /// request is made.
    #[cfg(not(feature = "http"))]
    #[allow(clippy::unused_async, reason = "it awaits under `http` (#1368)")]
    pub async fn find_file(&self, _uhrp_url: &str) -> Result<Option<FindFileData>> {
        Err(Error::OverlayError(
            "HTTP feature not enabled. Enable the 'http' feature to use find functionality."
                .to_string(),
        ))
    }

    /// List files uploaded by this client.
    ///
    /// # Returns
    ///
    /// A JSON value containing the list of uploads.
    ///
    /// # Errors
    ///
    /// A fault of the way (a refused connection, a timeout, the idle gap, a
    /// body cut, an answer 429, 502, 503 or 504) is
    /// [`crate::Error::TransportFault`] (#98); a status the host states, a
    /// body that is not the answer and the route's own error are
    /// [`crate::Error::OverlayError`]. A host that never answers the connect
    /// inside the idle gap is read `MayHaveBeenReceived`, the gap's watcher
    /// starting before the connect bound.
    #[cfg(feature = "http")]
    pub async fn list_uploads(&self) -> Result<serde_json::Value> {
        #[derive(serde::Deserialize)]
        struct ListResponse {
            status: String,
            uploads: Option<serde_json::Value>,
            #[serde(default)]
            code: Option<String>,
            #[serde(default)]
            description: Option<String>,
        }

        let url = format!("{}/list", self.base_url);

        let answer = self
            .exchange("listUploads request failed", |_| self.client.get(&url))
            .await?;

        if !answer.status.is_success() {
            return Err(status_error(
                &answer,
                format!("listUploads request failed: HTTP {}", answer.status),
            ));
        }

        let resp: ListResponse = parse_json(answer.body, "Failed to parse listUploads response")?;

        if resp.status == STATUS_ERROR {
            return Err(Error::OverlayError(format!(
                "listUploads returned an error: {} - {}",
                resp.code.unwrap_or_else(|| "unknown-code".to_string()),
                resp.description
                    .unwrap_or_else(|| "no-description".to_string())
            )));
        }

        Ok(resp.uploads.unwrap_or(serde_json::Value::Array(vec![])))
    }

    /// List files uploaded by this client (without http feature).
    ///
    /// # Errors
    ///
    /// Always `Error::OverlayError`: this build has no `http` feature, so no
    /// request is made.
    #[cfg(not(feature = "http"))]
    #[allow(clippy::unused_async, reason = "it awaits under `http` (#1368)")]
    pub async fn list_uploads(&self) -> Result<serde_json::Value> {
        Err(Error::OverlayError(
            "HTTP feature not enabled. Enable the 'http' feature to use list functionality."
                .to_string(),
        ))
    }

    /// Renew a file's retention period.
    ///
    /// # Arguments
    ///
    /// * `uhrp_url` - The UHRP URL to renew
    /// * `additional_minutes` - Minutes to add to retention
    ///
    /// # Returns
    ///
    /// Renewal result with new expiry time.
    ///
    /// # Errors
    ///
    /// A fault of the way (a refused connection, a timeout, the idle gap, a
    /// body cut, an answer 429, 502, 503 or 504) is
    /// [`crate::Error::TransportFault`] (#98); a status the host states, a
    /// body that is not the answer and the route's own error are
    /// [`crate::Error::OverlayError`]. A host that never answers the connect
    /// inside the idle gap is read `MayHaveBeenReceived`, the gap's watcher
    /// starting before the connect bound.
    #[cfg(feature = "http")]
    pub async fn renew_file(
        &self,
        uhrp_url: &str,
        additional_minutes: u32,
    ) -> Result<RenewFileResult> {
        #[derive(serde::Deserialize)]
        struct RenewResponse {
            status: String,
            #[serde(rename = "prevExpiryTime")]
            prev_expiry_time: Option<i64>,
            #[serde(rename = "newExpiryTime")]
            new_expiry_time: Option<i64>,
            amount: Option<i64>,
            #[serde(default)]
            code: Option<String>,
            #[serde(default)]
            description: Option<String>,
        }

        let url = format!("{}/renew", self.base_url);

        let body = serde_json::json!({
            "uhrpUrl": uhrp_url,
            "additionalMinutes": additional_minutes,
        });

        let answer = self
            .exchange("renewFile request failed", |activity| {
                crate::util::idle_gap::json_request(self.client.post(&url), &body, activity)
            })
            .await?;

        if !answer.status.is_success() {
            return Err(status_error(
                &answer,
                format!("renewFile request failed: HTTP {}", answer.status),
            ));
        }

        let resp: RenewResponse = parse_json(answer.body, "Failed to parse renewFile response")?;

        if resp.status == STATUS_ERROR {
            return Err(Error::OverlayError(format!(
                "renewFile returned an error: {} - {}",
                resp.code.unwrap_or_else(|| "unknown-code".to_string()),
                resp.description
                    .unwrap_or_else(|| "no-description".to_string())
            )));
        }

        Ok(RenewFileResult {
            status: resp.status,
            previous_expiry: resp.prev_expiry_time.unwrap_or(0),
            new_expiry: resp.new_expiry_time.unwrap_or(0),
            amount: resp.amount.unwrap_or(0),
        })
    }

    /// Renew a file's retention period (without http feature).
    ///
    /// # Errors
    ///
    /// Always `Error::OverlayError`: this build has no `http` feature, so no
    /// request is made.
    #[cfg(not(feature = "http"))]
    #[allow(clippy::unused_async, reason = "it awaits under `http` (#1368)")]
    pub async fn renew_file(
        &self,
        _uhrp_url: &str,
        _additional_minutes: u32,
    ) -> Result<RenewFileResult> {
        Err(Error::OverlayError(
            "HTTP feature not enabled. Enable the 'http' feature to use renew functionality."
                .to_string(),
        ))
    }
}

#[cfg(feature = "http")]
#[path = "uploader_send.rs"]
mod send;

/// An answer that is not a success, its status read by the one classifier
/// (#98); the door answers after the body is read whole (a fault status's
/// body under the idle gap alone): a 429, a 503 with `Retry-After`, a 502, 503 or 504
/// [`Error::TransportFault`] with its status; any other status the host's own
/// refusal, [`Error::OverlayError`]; both `detail`.
#[cfg(feature = "http")]
fn status_error(answer: &crate::util::idle_gap::Answer, detail: String) -> Error {
    let class = crate::transaction::broadcasters::fault_class::status_class(
        answer.status.as_u16(),
        answer.retry_after.as_deref(),
    );
    fault::fault_or(class, Some(answer.status), detail, Error::OverlayError)
}

#[cfg(feature = "http")]
/// The answer's JSON, or its refusal: a body past the size bound in the
/// reference's words alone (`readProviderJSON` throws them unprefixed,
/// `StorageUploader.ts:179,197`), a body cut on the way
/// [`Error::TransportFault`] (#98), a body that is not the JSON asked for
/// [`Error::OverlayError`], both `{context}: ..`.
fn parse_json<T: serde::de::DeserializeOwned>(
    body: std::result::Result<Vec<u8>, crate::util::idle_gap::BodyFailure>,
    context: &str,
) -> Result<T> {
    use crate::util::idle_gap::BodyFailure;
    let bytes = match body {
        Ok(bytes) => bytes,
        Err(BodyFailure::Read(e)) => return Err(fault::overlay_error(&e, context)),
        Err(BodyFailure::TooLarge) => {
            return Err(Error::OverlayError(
                crate::util::idle_gap::PROVIDER_RESPONSE_TOO_LARGE.to_string(),
            ))
        }
    };
    json::from_slice(&bytes).map_err(|e| Error::OverlayError(format!("{context}: {e}")))
}

#[cfg(all(test, feature = "http"))]
#[path = "uploader_content_type_1068_tests.rs"]
mod content_type_1068_tests;
#[cfg(all(test, feature = "http"))]
#[path = "uploader_drain_tests.rs"]
mod drain_tests;
#[cfg(all(test, feature = "http"))]
#[path = "uploader_http_tests.rs"]
mod http_tests;
#[cfg(all(test, feature = "http"))]
#[path = "uploader_http_tests_b.rs"]
mod http_tests_b;
#[cfg(all(test, feature = "http"))]
#[path = "uploader_required_headers_tests.rs"]
mod required_headers_tests;
#[cfg(all(test, feature = "http"))]
#[path = "uploader_response_bound_1179_tests.rs"]
mod response_bound_1179_tests;
#[cfg(all(test, feature = "http"))]
#[path = "uploader_timeout_1162_tests.rs"]
mod timeout_1162_tests;

#[cfg(all(test, feature = "http"))]
#[path = "uploader_public_address_1244_tests.rs"]
mod public_address_1244_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_new() {
        let config = StorageUploaderConfig::new("https://storage.example.com");
        assert_eq!(config.storage_url, "https://storage.example.com");
        assert_eq!(config.default_retention_minutes, 7 * 24 * 60);
    }

    #[test]
    fn test_config_with_retention() {
        let config =
            StorageUploaderConfig::new("https://storage.example.com").with_retention_minutes(1440);
        assert_eq!(config.default_retention_minutes, 1440);
    }

    #[test]
    fn test_uploader_creation() {
        let config = StorageUploaderConfig::new("https://storage.example.com");
        let uploader = StorageUploader::new(config).expect("an https origin");
        assert_eq!(uploader.base_url(), "https://storage.example.com");
    }

    // `new`'s client carries no total, `with_timeout_ms` one, and the
    // presigned `PUT` sends one Content-Length when a required header names it.
    #[cfg(feature = "http")]
    #[test]
    fn the_default_client_has_no_total_and_one_length_is_sent_1162() {
        let up = StorageUploader::new(StorageUploaderConfig::new("https://storage.example"))
            .expect("an https origin");
        assert_eq!(
            up.idle_timeout_ms(),
            DEFAULT_STORAGE_UPLOADER_IDLE_TIMEOUT_MS
        );
        assert_eq!(up.timeout_ms(), None);
        assert!(!format!("{:?}", up.client).contains("TotalTimeout"));
        let timed = StorageUploader::new(StorageUploaderConfig::new("https://storage.example"))
            .expect("an https origin")
            .with_timeout_ms(5);
        assert!(format!("{:?}", timed.client).contains("TotalTimeout"));
        let file = UploadableFile::new(b"hello".to_vec(), "text/plain");
        let required = [("content-length".to_string(), "5".to_string())];
        let req = up
            .upload_request(
                "https://storage.example/u",
                &required,
                &file,
                &crate::util::idle_gap::Activity::new(),
            )
            .build()
            .expect("request");
        assert_eq!(req.headers().get_all("content-length").iter().count(), 1);
    }
}

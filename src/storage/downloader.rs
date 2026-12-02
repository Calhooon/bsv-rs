//! UHRP file downloader.
//!
//! Downloads files from UHRP URLs by resolving storage hosts via the overlay
//! network lookup service and fetching content with hash verification.

use crate::overlay::{LookupAnswer, LookupQuestion, LookupResolver, NetworkPreset};
use crate::transaction::Transaction;
use crate::{Error, Result};
use std::sync::Arc;

use super::types::DownloadResult;
use super::utils::is_valid_url;

#[cfg(feature = "http")]
use super::utils::get_hash_from_url;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;

/// Configuration for StorageDownloader.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::storage::StorageDownloaderConfig) -> bsv_rs::storage::StorageDownloaderConfig {
///     bsv_rs::storage::StorageDownloaderConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::storage::StorageDownloaderConfig) -> bsv_rs::storage::StorageDownloaderConfig {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct StorageDownloaderConfig {
    /// Network preset (mainnet, testnet, local).
    pub network_preset: NetworkPreset,
    /// Custom lookup resolver (uses default if None).
    pub resolver: Option<Arc<LookupResolver>>,
    /// A total bound, in milliseconds, on the lookup and on each file `GET`,
    /// its whole body read: `None` by default, so a large file read steadily
    /// over a slow link is read whole (the `GET` bounded by its connect phase
    /// and its idle gap, [`DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS`]); the
    /// lookup reads `None` as 30 s. A caller who sets one chooses to cut a
    /// download still in progress, as the reference's `timeoutMs` does
    /// (`ts-stack@39c431636` `packages/sdk/src/storage/StorageDownloader.ts:108-117,219-220`).
    pub timeout_ms: Option<u64>,
}

crate::util::non_exhaustive::assert_no_drop!(
    StorageDownloaderConfig,
    bsv_rs::storage::StorageDownloaderConfig
);

/// Default idle bound for every storage-download HTTP request, in milliseconds
/// (30 s): the downloader's client bounds its connect phase by it, and each
/// file `GET` ends once no byte has been sent or received for it. Nothing
/// bounds the total by default, so a large file read steadily over a slow link
/// is read whole, as the reference's downloader reads it on Node (its `GET`
/// through `createPublicHTTPSFetch`, a 30 s socket inactivity timeout, and no
/// total unless `timeoutMs` is given, `ts-stack@39c431636`
/// `packages/sdk/src/storage/StorageDownloader.ts:108-117,219-220`,
/// `PublicHTTPSFetch.ts:47,361`). Change it with
/// [`StorageDownloader::with_idle_timeout_ms`]; a total bound is
/// [`StorageDownloaderConfig::timeout_ms`].
pub const DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS: u64 = 30_000;

/// The lookup's bound when the caller sets no total (the downloader's figure
/// before #1162).
const DEFAULT_LOOKUP_TIMEOUT_MS: u64 = 30_000;

impl Default for StorageDownloaderConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            resolver: None,
            timeout_ms: None,
        }
    }
}

impl StorageDownloaderConfig {
    /// Sets `network_preset`.
    #[must_use]
    pub fn with_network_preset(mut self, network_preset: NetworkPreset) -> Self {
        self.network_preset = network_preset;
        self
    }

    /// Sets `resolver`.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Option<Arc<LookupResolver>>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Sets `timeout_ms`.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Downloads files from UHRP URLs via the overlay network.
///
/// The downloader resolves storage hosts by querying the `ls_uhrp` lookup service,
/// then downloads the file from available hosts with content verification.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
///
/// let downloader = StorageDownloader::new(StorageDownloaderConfig::default());
/// let result = downloader.download("uhrp://...").await?;
/// println!("Downloaded {} bytes", result.data.len());
/// ```
pub struct StorageDownloader {
    resolver: Arc<LookupResolver>,
    timeout_ms: Option<u64>,
    idle_timeout_ms: u64,
}

impl StorageDownloader {
    /// Create a new StorageDownloader with the given configuration.
    ///
    /// Each file `GET`'s connect phase and idle gap are bounded by
    /// [`DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS`] (change it with
    /// [`StorageDownloader::with_idle_timeout_ms`]); no total bound unless
    /// [`StorageDownloaderConfig::timeout_ms`] sets one.
    pub fn new(config: StorageDownloaderConfig) -> Self {
        let resolver = config
            .resolver
            .unwrap_or_else(|| Arc::new(LookupResolver::for_preset(config.network_preset)));

        Self {
            resolver,
            timeout_ms: config.timeout_ms,
            idle_timeout_ms: DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS,
        }
    }

    /// Sets the idle bound, in milliseconds: the connect phase of each file
    /// `GET`, and the longest it waits with no byte sent or received.
    ///
    /// `0` is the timer's next tick (never "no bound"); `u64::MAX` is in effect
    /// unbounded.
    #[must_use]
    pub fn with_idle_timeout_ms(mut self, idle_timeout_ms: u64) -> Self {
        self.idle_timeout_ms = idle_timeout_ms;
        self
    }

    /// Returns the idle bound in milliseconds.
    pub fn idle_timeout_ms(&self) -> u64 {
        self.idle_timeout_ms
    }

    /// Returns the total bound in milliseconds, `None` when none was set.
    pub fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    /// Resolve a UHRP URL to find storage hosts.
    ///
    /// Queries the `ls_uhrp` lookup service to find hosts that have the file.
    ///
    /// # Arguments
    ///
    /// * `uhrp_url` - The UHRP URL to resolve
    ///
    /// # Returns
    ///
    /// A list of host URLs that have the file.
    pub async fn resolve(&self, uhrp_url: &str) -> Result<Vec<String>> {
        if !is_valid_url(uhrp_url) {
            return Err(Error::InvalidBase58("Invalid UHRP URL".to_string()));
        }

        // The URL without its scheme, as `StorageDownloader.ts:132` asks it.
        let question = LookupQuestion::new(
            "ls_uhrp",
            serde_json::json!({ "uhrpUrl": super::utils::normalize_url(uhrp_url) }),
        );

        let answer = self
            .resolver
            .query(
                &question,
                Some(self.timeout_ms.unwrap_or(DEFAULT_LOOKUP_TIMEOUT_MS)),
            )
            .await?;

        let outputs = match answer {
            LookupAnswer::OutputList { outputs } => outputs,
            _ => return Ok(Vec::new()),
        };

        // The file the URL names: an advertisement for another is dropped
        // (`StorageDownloader.ts:66`, `:117`; #544).
        let requested_hash = super::utils::get_hash_from_url(uhrp_url)?;
        let current_time = crate::util::time::current_time_secs();

        let mut hosts: Vec<String> = Vec::new();

        for output in outputs {
            // Only this output's own locking script is read below; the input
            // ancestry is never used, so link nothing (#749 fold2, ruling 1).
            let tx = match Transaction::from_beef_subject(&output.beef, None) {
                Ok(tx) => tx,
                Err(_) => continue,
            };

            // Get the output
            let tx_output = match tx.outputs().get(output.output_index as usize) {
                Some(o) => o,
                None => continue,
            };

            // The reference's reader (`UHRPAdvertisementValidation.ts:37-115`),
            // then the hash binding, the expiry and one host per location
            // (`StorageDownloader.ts:116-121`); a refused output is skipped (#544).
            let Ok(token) = super::advertisement::decode_and_verify(&tx_output.locking_script)
            else {
                continue;
            };
            if token.hash != requested_hash || token.expiry_time < current_time {
                continue;
            }
            if !hosts.contains(&token.hosted_file_location) {
                hosts.push(token.hosted_file_location);
            }
        }

        Ok(hosts)
    }

    /// Download a file from a UHRP URL.
    ///
    /// Resolves storage hosts and downloads the file, verifying the content
    /// hash matches the URL.
    ///
    /// # Arguments
    ///
    /// * `uhrp_url` - The UHRP URL to download
    ///
    /// # Returns
    ///
    /// The file content and MIME type.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The UHRP URL is invalid
    /// - No hosts are found
    /// - All download attempts fail
    /// - Content hash verification fails
    ///
    /// When every host fails, the error is the last host's: a fault of the
    /// way there (a refused connection, a timeout or an idle gap, a body
    /// cut, an answer 429, 502, 503 or 504) is [`Error::TransportFault`] in
    /// the one classifier's class (#98), and its class is that host's alone;
    /// a host's own refusal (any other status) and a content hash that does
    /// not match stay [`Error::OverlayError`]. The class says nothing of the
    /// other hosts; a host that never answers the connect inside the idle
    /// gap is read `MayHaveBeenReceived`, the gap's watcher starting before
    /// the connect bound.
    #[cfg(feature = "http")]
    pub async fn download(&self, uhrp_url: &str) -> Result<DownloadResult> {
        if !is_valid_url(uhrp_url) {
            return Err(Error::InvalidBase58("Invalid UHRP URL".to_string()));
        }

        let expected_hash = get_hash_from_url(uhrp_url)?;
        let hosts = self.resolve(uhrp_url).await?;

        if hosts.is_empty() {
            return Err(Error::OverlayError(
                "No one currently hosts this file".to_string(),
            ));
        }

        let client = build_downloader_client(self.idle_timeout_ms, self.timeout_ms)?;

        let mut last_error = None;

        for host in &hosts {
            match self.try_download(&client, host, &expected_hash).await {
                Ok(result) => return Ok(result),
                Err(e) => {
                    last_error = Some(e);
                    continue;
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            Error::OverlayError(format!("Unable to download content from {}", uhrp_url))
        }))
    }

    /// Download without http feature (returns error).
    #[cfg(not(feature = "http"))]
    pub async fn download(&self, _uhrp_url: &str) -> Result<DownloadResult> {
        Err(Error::OverlayError(
            "HTTP feature not enabled. Enable the 'http' feature to use download functionality."
                .to_string(),
        ))
    }

    #[cfg(feature = "http")]
    async fn try_download(
        &self,
        client: &reqwest::Client,
        host: &str,
        expected_hash: &[u8; 32],
    ) -> Result<DownloadResult> {
        use sha2::{Digest, Sha256};

        let activity = crate::util::idle_gap::Activity::new();
        let idle = Some(std::time::Duration::from_millis(self.idle_timeout_ms));
        let read = crate::util::idle_gap::within_idle_gap(&activity, idle, async {
            let mut response = client
                .get(host)
                .send()
                .await
                .map_err(|e| fault::overlay_error(&e, "HTTP request failed"))?;
            activity.touch();

            if !response.status().is_success() {
                let detail = format!("HTTP {} from {}", response.status(), host);
                return Err(fault::overlay_status_error(&response, detail));
            }

            let mime_type = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();

            // Stream chunks with incremental SHA-256 hashing, each chunk
            // moving the idle clock.
            let mut hasher = Sha256::new();
            let mut data = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| fault::overlay_error(&e, "Failed to read response chunk"))?
            {
                activity.touch();
                hasher.update(&chunk);
                data.extend_from_slice(&chunk);
            }
            Ok((hasher, data, mime_type))
        })
        .await;
        let (hasher, data, mime_type) = read.unwrap_or_else(|| {
            Err(Error::TransportFault {
                fault: crate::TransportFault::MayHaveBeenReceived,
                status: None,
                detail: format!(
                    "HTTP request to {} sent or received no byte for {} ms",
                    host, self.idle_timeout_ms
                ),
            })
        })?;

        // Verify hash
        let content_hash: [u8; 32] = hasher.finalize().into();
        if &content_hash != expected_hash {
            return Err(Error::OverlayError(format!(
                "Content hash mismatch from {}",
                host
            )));
        }

        Ok(DownloadResult::new(data, mime_type))
    }
}

/// The downloader's client: its connect phase bounded by the idle bound, and a
/// total only when the caller set one.
#[cfg(feature = "http")]
fn build_downloader_client(
    idle_timeout_ms: u64,
    timeout_ms: Option<u64>,
) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_millis(idle_timeout_ms));
    let builder = match timeout_ms {
        Some(total) => builder.timeout(std::time::Duration::from_millis(total)),
        None => builder,
    };
    builder
        .build()
        .map_err(|e| Error::OverlayError(format!("Failed to create HTTP client: {}", e)))
}

impl Default for StorageDownloader {
    fn default() -> Self {
        Self::new(StorageDownloaderConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = StorageDownloaderConfig::default();
        assert_eq!(config.network_preset, NetworkPreset::Mainnet);
        assert!(config.resolver.is_none());
        assert_eq!(config.timeout_ms, None);
    }

    #[test]
    fn test_downloader_creation() {
        let downloader = StorageDownloader::default();
        assert_eq!(downloader.timeout_ms(), None);
        assert_eq!(
            downloader.idle_timeout_ms(),
            DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS
        );
    }
}

#[cfg(all(test, feature = "http"))]
#[path = "downloader_tests.rs"]
mod idle_gap_tests_1162;

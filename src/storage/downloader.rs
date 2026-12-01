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
    /// Timeout for download operations in milliseconds.
    pub timeout_ms: Option<u64>,
}

crate::util::non_exhaustive::assert_no_drop!(
    StorageDownloaderConfig,
    bsv_rs::storage::StorageDownloaderConfig
);

impl Default for StorageDownloaderConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            resolver: None,
            timeout_ms: Some(30000),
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
    #[allow(dead_code)]
    timeout_ms: Option<u64>,
}

impl StorageDownloader {
    /// Create a new StorageDownloader with the given configuration.
    pub fn new(config: StorageDownloaderConfig) -> Self {
        let resolver = config
            .resolver
            .unwrap_or_else(|| Arc::new(LookupResolver::for_preset(config.network_preset)));

        Self {
            resolver,
            timeout_ms: config.timeout_ms,
        }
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

        let answer = self.resolver.query(&question, self.timeout_ms).await?;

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

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(
                self.timeout_ms.unwrap_or(30000),
            ))
            .build()
            .map_err(|e| Error::OverlayError(format!("Failed to create HTTP client: {}", e)))?;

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

        let mut response = client
            .get(host)
            .send()
            .await
            .map_err(|e| Error::OverlayError(format!("HTTP request failed: {}", e)))?;

        if !response.status().is_success() {
            return Err(Error::OverlayError(format!(
                "HTTP {} from {}",
                response.status(),
                host
            )));
        }

        let mime_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();

        // Stream chunks with incremental SHA-256 hashing
        let mut hasher = Sha256::new();
        let mut data = Vec::new();

        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| Error::OverlayError(format!("Failed to read response chunk: {}", e)))?
        {
            hasher.update(&chunk);
            data.extend_from_slice(&chunk);
        }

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
        assert_eq!(config.timeout_ms, Some(30000));
    }

    #[test]
    fn test_downloader_creation() {
        let downloader = StorageDownloader::default();
        assert!(downloader.timeout_ms.is_some());
    }
}

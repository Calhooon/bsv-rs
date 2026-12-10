//! Block Headers Service Chain Tracker
//!
//! Implements the [`ChainTracker`] trait using the Block Headers Service API.
//!
//! The Block Headers Service (headers.spv.money) provides a fast, reliable way
//! to verify merkle roots and query blockchain headers for SPV verification.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{ChainTracker, BlockHeadersServiceTracker};
//!
//! #[tokio::main]
//! async fn main() {
//!     let tracker = BlockHeadersServiceTracker::default();
//!
//!     // Verify a merkle root
//!     let is_valid = tracker
//!         .is_valid_root_for_height("abc123...", 700000)
//!         .await
//!         .unwrap();
//!
//!     // Get current height
//!     let height = tracker.current_height().await.unwrap();
//! }
//! ```
//!
//! # Reference
//!
//! - [Block Headers Service](https://headers.spv.money)

use async_trait::async_trait;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::endpoint_text::{bounded_endpoint_text, bounded_key_text};
use crate::transaction::{ChainTracker, ChainTrackerError};

/// The refusal of a base URL that is empty, longer than 2048 UTF-8 bytes or
/// holds a control character, the reference constructor's words
/// (`ts-stack@57c5f13` `BlockHeadersService.ts:37-52,210`; #1066).
const BAD_HEADERS_URL: &str =
    "Block Headers Service base URL must be bounded text without control characters.";
/// The reference's words for an API key it refuses (`BlockHeadersService.ts:87-96`).
const BAD_HEADERS_API_KEY: &str =
    "Block Headers Service API key must be bounded text without control characters.";

/// Default URL for the Block Headers Service.
pub const DEFAULT_HEADERS_URL: &str = "https://headers.spv.money";

/// Block Headers Service chain tracker configuration.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::BlockHeadersServiceConfig) -> bsv_rs::transaction::BlockHeadersServiceConfig {
///     bsv_rs::transaction::BlockHeadersServiceConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::BlockHeadersServiceConfig) -> bsv_rs::transaction::BlockHeadersServiceConfig {
///     value
/// }
/// ```
// Debug redacts the token (credential_debug.rs)
#[derive(Clone)]
#[non_exhaustive]
pub struct BlockHeadersServiceConfig {
    /// Base URL for the headers service
    pub base_url: String,
    /// Authentication token (optional)
    pub auth_token: Option<String>,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
}

crate::util::non_exhaustive::assert_no_drop!(
    BlockHeadersServiceConfig,
    bsv_rs::transaction::BlockHeadersServiceConfig
);

impl Default for BlockHeadersServiceConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_HEADERS_URL.to_string(),
            auth_token: None,
            timeout_ms: 30_000,
        }
    }
}

impl BlockHeadersServiceConfig {
    /// Sets `base_url`.
    #[must_use]
    pub fn with_base_url(mut self, base_url: String) -> Self {
        self.base_url = base_url;
        self
    }

    /// Sets `auth_token`.
    #[must_use]
    pub fn with_auth_token(mut self, auth_token: Option<String>) -> Self {
        self.auth_token = auth_token;
        self
    }

    /// Sets `timeout_ms`.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Block Headers Service chain tracker.
///
/// Verifies merkle roots and queries chain height using the Block Headers Service API.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{ChainTracker, BlockHeadersServiceTracker};
///
/// let tracker = BlockHeadersServiceTracker::default();
/// let height = tracker.current_height().await?;
/// ```
pub struct BlockHeadersServiceTracker {
    config: BlockHeadersServiceConfig,
    #[cfg(feature = "http")]
    client: reqwest::Client,
    /// The cap on the configured service's response body before it is buffered
    /// (default 8 MiB); changed with [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    max_response_bytes: usize,
}

impl BlockHeadersServiceTracker {
    /// Create a tracker with the default URL (<https://headers.spv.money>).
    #[must_use]
    pub fn new() -> Self {
        Self::holding(BlockHeadersServiceConfig::default())
    }

    /// Create a tracker with a custom base URL.
    ///
    /// # Arguments
    ///
    /// * `base_url` - The base URL for the headers service
    ///
    /// # Errors
    ///
    /// A base URL that is empty, longer than 2048 UTF-8 bytes or holds a
    /// control character (U+0000 to U+001F, U+007F to U+009F) is refused as
    /// `Error::TransactionError`, in the reference constructor's words (#1066).
    /// Every other text is held as given, a text that is no URL among them,
    /// as the reference holds it.
    pub fn with_url(base_url: &str) -> crate::Result<Self> {
        Self::with_config(BlockHeadersServiceConfig {
            base_url: base_url.to_string(),
            ..Default::default()
        })
    }

    /// Create a tracker with full configuration.
    ///
    /// # Errors
    ///
    /// The configuration's `base_url` is judged as
    /// [`BlockHeadersServiceTracker::with_url`] judges it; then its
    /// `auth_token`, longer than 16 KiB of UTF-8 or holding a control
    /// character, is refused in the reference constructor's words, `Block
    /// Headers Service API key must be bounded text without control
    /// characters.` (the empty token passes; `BlockHeadersService.ts:87-96`)
    /// (#1066).
    pub fn with_config(config: BlockHeadersServiceConfig) -> crate::Result<Self> {
        bounded_endpoint_text(&config.base_url, BAD_HEADERS_URL)?;
        if let Some(token) = &config.auth_token {
            bounded_key_text(token, BAD_HEADERS_API_KEY)?;
        }
        Ok(Self::holding(config))
    }

    /// The configuration held as given: `new`'s, whose constant passes.
    fn holding(config: BlockHeadersServiceConfig) -> Self {
        Self {
            config,
            #[cfg(feature = "http")]
            client: crate::outward_client::outward_client(),
            #[cfg(feature = "http")]
            max_response_bytes:
                crate::transaction::broadcasters::http_response::DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Set the cap on the configured service's response body before it is
    /// buffered (default 8 MiB, the reference's `maxResponseBytes`).
    ///
    /// The body is read with a `Content-Length` pre-check then chunk by chunk,
    /// and a response past the bound is refused before it is buffered.
    /// Zero, and a value above JavaScript's maximum safe integer (2^53 - 1), are
    /// refused as [`ChainTrackerError::Other`], as the reference's http client
    /// throws `RangeError`.
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(
        mut self,
        max_response_bytes: usize,
    ) -> Result<Self, ChainTrackerError> {
        self.max_response_bytes =
            crate::transaction::broadcasters::http_response::validate_max(max_response_bytes)
                .map_err(|m| ChainTrackerError::Other(m.to_string()))?;
        Ok(self)
    }

    /// Get the configured base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.config.base_url
    }

    /// Get the configured auth token.
    #[must_use]
    pub fn auth_token(&self) -> Option<&str> {
        self.config.auth_token.as_deref()
    }
}

impl Default for BlockHeadersServiceTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ChainTracker for BlockHeadersServiceTracker {
    #[cfg(feature = "http")]
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct HeaderResponse {
            merkleroot: Option<String>,
            #[serde(rename = "merkleRoot")]
            merkle_root_alt: Option<String>,
        }

        let url = format!("{}/api/v1/chain/header/{}", self.config.base_url, height);

        let mut request = self.client.get(&url);

        if let Some(ref token) = self.config.auth_token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }

        let response = request
            .timeout(std::time::Duration::from_millis(self.config.timeout_ms))
            .send()
            .await
            .map_err(|e| fault::tracker_send_error(&e))?;

        if response.status().as_u16() == 404 {
            return Err(ChainTrackerError::BlockNotFound(height));
        }

        if !response.status().is_success() {
            return Err(fault::tracker_status_error(&response));
        }

        // Bound the body before buffering it (the configured-party response
        // reader): an over-bound answer is refused before the allocation.
        let bytes = crate::transaction::broadcasters::http_response::bounded_body(
            response,
            self.max_response_bytes,
            || fault::tracker_body_too_large(self.max_response_bytes),
            |e| fault::tracker_body_error(&e),
        )
        .await?;
        let header: HeaderResponse = serde_json::from_slice(&bytes)
            .map_err(|e| fault::tracker_parse_error(e.to_string()))?;

        // Handle both possible field names
        let merkle_root = header
            .merkleroot
            .or(header.merkle_root_alt)
            .ok_or_else(|| {
                ChainTrackerError::InvalidResponse("Missing merkleroot in response".to_string())
            })?;

        // Compare merkle roots case-insensitively
        Ok(merkle_root.to_lowercase() == root.to_lowercase())
    }

    #[cfg(not(feature = "http"))]
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Err(ChainTrackerError::NetworkError(
            "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
        ))
    }

    #[cfg(feature = "http")]
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct ChainInfo {
            height: Option<u32>,
            #[serde(rename = "blockHeight")]
            block_height: Option<u32>,
            blocks: Option<u32>,
        }

        let url = format!("{}/api/v1/chain/tip", self.config.base_url);

        let mut request = self.client.get(&url);

        if let Some(ref token) = self.config.auth_token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }

        let response = request
            .timeout(std::time::Duration::from_millis(self.config.timeout_ms))
            .send()
            .await
            .map_err(|e| fault::tracker_send_error(&e))?;

        if !response.status().is_success() {
            return Err(fault::tracker_status_error(&response));
        }

        // Bound the body before buffering it (the configured-party response
        // reader): an over-bound answer is refused before the allocation.
        let bytes = crate::transaction::broadcasters::http_response::bounded_body(
            response,
            self.max_response_bytes,
            || fault::tracker_body_too_large(self.max_response_bytes),
            |e| fault::tracker_body_error(&e),
        )
        .await?;
        let info: ChainInfo = serde_json::from_slice(&bytes)
            .map_err(|e| fault::tracker_parse_error(e.to_string()))?;

        // Handle various possible field names
        info.height
            .or(info.block_height)
            .or(info.blocks)
            .ok_or_else(|| {
                ChainTrackerError::InvalidResponse("Missing height in response".to_string())
            })
    }

    #[cfg(not(feature = "http"))]
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Err(ChainTrackerError::NetworkError(
            "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_url() {
        let tracker = BlockHeadersServiceTracker::default();
        assert_eq!(tracker.base_url(), DEFAULT_HEADERS_URL);
    }

    #[test]
    fn test_custom_url() {
        let tracker = BlockHeadersServiceTracker::with_url("https://custom.headers.com").unwrap();
        assert_eq!(tracker.base_url(), "https://custom.headers.com");
    }

    #[test]
    fn test_config_default() {
        let config = BlockHeadersServiceConfig::default();
        assert_eq!(config.base_url, DEFAULT_HEADERS_URL);
        assert!(config.auth_token.is_none());
        assert_eq!(config.timeout_ms, 30_000);
    }

    #[test]
    fn test_with_config() {
        let config = BlockHeadersServiceConfig {
            base_url: "https://test.headers.com".to_string(),
            auth_token: Some("test-token".to_string()),
            timeout_ms: 60_000,
        };
        let tracker = BlockHeadersServiceTracker::with_config(config).unwrap();
        assert_eq!(tracker.base_url(), "https://test.headers.com");
        assert_eq!(tracker.auth_token(), Some("test-token"));
    }

    #[test]
    fn test_new() {
        let tracker = BlockHeadersServiceTracker::new();
        assert_eq!(tracker.base_url(), DEFAULT_HEADERS_URL);
        assert!(tracker.auth_token().is_none());
    }
}

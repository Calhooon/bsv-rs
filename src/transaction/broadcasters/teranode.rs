//! Teranode Broadcaster
//!
//! Implements the [`Broadcaster`] trait for Teranode's transaction processing service.
//!
//! Teranode accepts transactions in Extended Format (EF/BRC-30) as raw binary data,
//! which is more efficient than the JSON format used by ARC.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{TeranodeBroadcaster, Broadcaster, Transaction};
//!
//! #[tokio::main]
//! async fn main() {
//!     let broadcaster = TeranodeBroadcaster::new("https://teranode.example.com", None).unwrap();
//!     let tx = Transaction::from_hex("...").unwrap();
//!
//!     match broadcaster.broadcast(&tx).await {
//!         Ok(response) => println!("Broadcast success: {}", response.txid),
//!         Err(failure) => println!("Broadcast failed: {}", failure.description),
//!     }
//! }
//! ```

use async_trait::async_trait;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::status_word;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::endpoint_text::bounded_endpoint_text;
#[cfg(feature = "http")]
use crate::transaction::BroadcastResponse;
use crate::transaction::{
    BroadcastFailure, BroadcastResult, BroadcastStatus, Broadcaster, Transaction,
};

/// The refusal of a Teranode URL that is empty, longer than 2048 UTF-8 bytes
/// or holds a control character, the reference constructor's words
/// (`ts-stack@57c5f13` `Teranode.ts:34-35`, `normalizeBroadcasterUrl` at
/// `BroadcasterValidation.ts:104-114`; #1066).
const BAD_TERANODE_URL: &str =
    "Teranode URL must be nonempty bounded text without control characters.";

/// Teranode broadcaster configuration.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::TeranodeConfig) -> bsv_rs::transaction::TeranodeConfig {
///     bsv_rs::transaction::TeranodeConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::TeranodeConfig) -> bsv_rs::transaction::TeranodeConfig {
///     value
/// }
/// ```
// Debug redacts the key (credential_debug.rs)
#[derive(Clone)]
#[non_exhaustive]
pub struct TeranodeConfig {
    /// Teranode API URL (no default - must be provided)
    pub url: String,
    /// API key for authentication (optional)
    pub api_key: Option<String>,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
}

crate::util::non_exhaustive::assert_no_drop!(TeranodeConfig, bsv_rs::transaction::TeranodeConfig);

impl TeranodeConfig {
    /// A configuration for the Teranode API at `url`: no API key and a
    /// timeout of 30,000 ms, [`TeranodeBroadcaster::new`]'s figure.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            api_key: None,
            timeout_ms: 30_000,
        }
    }

    /// Sets `api_key`.
    #[must_use]
    pub fn with_api_key(mut self, api_key: Option<String>) -> Self {
        self.api_key = api_key;
        self
    }

    /// Sets `timeout_ms`.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }
}

/// Teranode broadcaster implementation.
///
/// Broadcasts transactions to the BSV network via Teranode's service.
/// Unlike ARC, Teranode accepts Extended Format (EF) binary data.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{TeranodeBroadcaster, Broadcaster};
///
/// let broadcaster = TeranodeBroadcaster::new(
///     "https://teranode.example.com",
///     None
/// )?;
/// ```
pub struct TeranodeBroadcaster {
    config: TeranodeConfig,
    #[cfg(feature = "http")]
    client: reqwest::Client,
}

impl TeranodeBroadcaster {
    /// Create a new Teranode broadcaster.
    ///
    /// # Arguments
    ///
    /// * `url` - The Teranode API URL (required, no default)
    /// * `api_key` - Optional API key for authentication
    ///
    /// # Errors
    ///
    /// A URL that is empty, longer than 2048 UTF-8 bytes or holds a control
    /// character (U+0000 to U+001F, U+007F to U+009F) is refused as
    /// `Error::TransactionError`, in the reference constructor's words (#1066).
    /// Every other text is held as given, a text that is no URL among them,
    /// as the reference holds it; the API key is held as given (the
    /// reference's constructor takes none).
    pub fn new(url: &str, api_key: Option<String>) -> crate::Result<Self> {
        Self::with_config(TeranodeConfig {
            url: url.to_string(),
            api_key,
            timeout_ms: 30_000,
        })
    }

    /// Create with full configuration.
    ///
    /// # Errors
    ///
    /// The configuration's `url` is judged as [`TeranodeBroadcaster::new`]
    /// judges it (#1066).
    pub fn with_config(config: TeranodeConfig) -> crate::Result<Self> {
        bounded_endpoint_text(&config.url, BAD_TERANODE_URL)?;
        Ok(Self {
            config,
            #[cfg(feature = "http")]
            client: reqwest::Client::new(),
        })
    }

    /// Get the configured URL.
    pub fn url(&self) -> &str {
        &self.config.url
    }

    /// Get the configured API key.
    pub fn api_key(&self) -> Option<&str> {
        self.config.api_key.as_deref()
    }
}

#[async_trait(?Send)]
impl Broadcaster for TeranodeBroadcaster {
    #[cfg(feature = "http")]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        let txid = tx.id();

        // Serialize to Extended Format (EF) binary
        let ef_bytes = tx.to_ef().map_err(|e| BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "EF_SERIALIZATION_ERROR".to_string(),
            txid: Some(txid.clone()),
            description: format!("Failed to serialize transaction to EF format: {}", e),
            more: None,
        })?;

        let url = format!("{}/v1/tx", self.config.url);

        let mut request = self
            .client
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .body(ef_bytes);

        if let Some(ref api_key) = self.config.api_key {
            request = request.header("Authorization", format!("Bearer {}", api_key));
        }

        let response = request
            .timeout(std::time::Duration::from_millis(self.config.timeout_ms))
            .send()
            .await
            .map_err(|e| fault::send_failure(&e, &txid))?;

        // The status before the body: a fault is not the service's word
        let response = fault::answered(response, &txid).await?;
        let status_code = response.status();
        let body = response
            .text()
            .await
            .map_err(|e| fault::body_failure(&e, &txid, "Failed to read response"))?;

        if status_code.is_success() {
            // Teranode.ts:100-121 at ts-stack@57c5f13: an ARC-style body's
            // status word, number and competing list (#1065); a bare 2xx
            // carries none of them.
            let (tx_status, arc_status, competing_txs) = status_word::teranode_status_fields(&body);
            Ok(BroadcastResponse {
                status: BroadcastStatus::Success,
                txid,
                message: if body.is_empty() {
                    "Success".to_string()
                } else {
                    body
                },
                competing_txs,
                tx_status,
                arc_status,
            })
        } else {
            Err(BroadcastFailure {
                status: BroadcastStatus::Error,
                code: status_code.as_u16().to_string(),
                txid: Some(txid),
                description: if body.is_empty() {
                    format!("HTTP {}", status_code)
                } else {
                    body
                },
                more: None,
            })
        }
    }

    #[cfg(not(feature = "http"))]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        Err(BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "NO_HTTP".to_string(),
            txid: Some(tx.id()),
            description: "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
            more: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_teranode_broadcaster_new() {
        let broadcaster =
            TeranodeBroadcaster::new("https://teranode.example.com", Some("api_key".to_string()))
                .unwrap();
        assert_eq!(broadcaster.url(), "https://teranode.example.com");
        assert_eq!(broadcaster.api_key(), Some("api_key"));
    }

    #[test]
    fn test_teranode_broadcaster_with_config() {
        let config = TeranodeConfig {
            url: "https://test.teranode.com".to_string(),
            api_key: Some("test-key".to_string()),
            timeout_ms: 60_000,
        };
        let broadcaster = TeranodeBroadcaster::with_config(config).unwrap();
        assert_eq!(broadcaster.url(), "https://test.teranode.com");
        assert_eq!(broadcaster.api_key(), Some("test-key"));
    }

    #[test]
    fn test_teranode_no_default() {
        // Teranode has no default URL - this test just verifies construction
        let broadcaster = TeranodeBroadcaster::new("https://custom.teranode.io", None).unwrap();
        assert_eq!(broadcaster.url(), "https://custom.teranode.io");
        assert!(broadcaster.api_key().is_none());
    }
}

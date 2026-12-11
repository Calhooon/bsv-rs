//! WhatsOnChain Broadcaster
//!
//! Implements the [`Broadcaster`] trait using the WhatsOnChain API.
//!
//! WhatsOnChain is a blockchain explorer that provides free API access
//! for broadcasting transactions to the BSV network.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{Broadcaster, WhatsOnChainBroadcaster, WocBroadcastNetwork};
//!
//! #[tokio::main]
//! async fn main() {
//!     let broadcaster = WhatsOnChainBroadcaster::mainnet();
//!     let tx = Transaction::from_hex("...").unwrap();
//!
//!     match broadcaster.broadcast(&tx).await {
//!         Ok(response) => println!("Broadcast success: {}", response.txid),
//!         Err(failure) => println!("Broadcast failed: {}", failure.description),
//!     }
//! }
//! ```
//!
//! # Reference
//!
//! - [WhatsOnChain API](https://developers.whatsonchain.com/)

use async_trait::async_trait;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::acknowledged::acknowledged_txid;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
#[cfg(feature = "http")]
use crate::transaction::BroadcastResponse;
use crate::transaction::{
    BroadcastFailure, BroadcastResult, BroadcastStatus, Broadcaster, Transaction,
};

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::broadcasters::WocBroadcastNetwork;
/// WhatsOnChain broadcast network selection.
///
/// Supports mainnet, testnet, and STN (Scaling Test Network).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum WocBroadcastNetwork {
    /// BSV Mainnet
    #[default]
    Mainnet,
    /// BSV Testnet
    Testnet,
    /// BSV Scaling Test Network
    Stn,
}
}

impl WocBroadcastNetwork {
    /// Get the API path segment for this network.
    fn path_segment(self) -> &'static str {
        match self {
            WocBroadcastNetwork::Mainnet => "main",
            WocBroadcastNetwork::Testnet => "test",
            WocBroadcastNetwork::Stn => "stn",
        }
    }

    /// Get the broadcast URL for this network.
    #[must_use]
    pub fn broadcast_url(&self) -> String {
        format!(
            "https://api.whatsonchain.com/v1/bsv/{}/tx/raw",
            self.path_segment()
        )
    }
}

/// WhatsOnChain broadcaster configuration.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::WocBroadcastConfig) -> bsv_rs::transaction::WocBroadcastConfig {
///     bsv_rs::transaction::WocBroadcastConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::WocBroadcastConfig) -> bsv_rs::transaction::WocBroadcastConfig {
///     value
/// }
/// ```
// Debug redacts the key (credential_debug.rs)
#[derive(Clone)]
#[non_exhaustive]
pub struct WocBroadcastConfig {
    /// Network to broadcast to
    pub network: WocBroadcastNetwork,
    /// API key for authentication (optional, for higher rate limits)
    pub api_key: Option<String>,
    /// Request timeout in milliseconds
    pub timeout_ms: u64,
    /// Optional base URL override (for testing with mock servers).
    /// When set, this replaces the standard WhatsOnChain API URL.
    pub base_url: Option<String>,
}

crate::util::non_exhaustive::assert_no_drop!(
    WocBroadcastConfig,
    bsv_rs::transaction::WocBroadcastConfig
);

impl Default for WocBroadcastConfig {
    fn default() -> Self {
        Self {
            network: WocBroadcastNetwork::Mainnet,
            api_key: None,
            timeout_ms: 30_000,
            base_url: None,
        }
    }
}

impl WocBroadcastConfig {
    /// Sets `network`.
    #[must_use]
    pub fn with_network(mut self, network: WocBroadcastNetwork) -> Self {
        self.network = network;
        self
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

    /// Sets `base_url`.
    #[must_use]
    pub fn with_base_url(mut self, base_url: Option<String>) -> Self {
        self.base_url = base_url;
        self
    }
}

/// WhatsOnChain broadcaster implementation.
///
/// Broadcasts transactions to the BSV network via the WhatsOnChain API.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{WhatsOnChainBroadcaster, Broadcaster};
///
/// // Create mainnet broadcaster
/// let broadcaster = WhatsOnChainBroadcaster::mainnet();
///
/// // Or testnet
/// let broadcaster = WhatsOnChainBroadcaster::testnet();
///
/// // Or with API key for higher rate limits
/// let broadcaster = WhatsOnChainBroadcaster::new(
///     WocBroadcastNetwork::Mainnet,
///     Some("your-api-key".to_string())
/// );
/// ```
pub struct WhatsOnChainBroadcaster {
    config: WocBroadcastConfig,
    #[cfg(feature = "http")]
    client: reqwest::Client,
    /// The cap on a configured host's response body before it is buffered
    /// (default 8 MiB); changed with [`Self::with_max_response_bytes`].
    #[cfg(feature = "http")]
    max_response_bytes: usize,
}

impl Default for WhatsOnChainBroadcaster {
    fn default() -> Self {
        Self::mainnet()
    }
}

impl WhatsOnChainBroadcaster {
    /// Create a mainnet broadcaster.
    #[must_use]
    pub fn mainnet() -> Self {
        Self::new(WocBroadcastNetwork::Mainnet, None)
    }

    /// Create a testnet broadcaster.
    #[must_use]
    pub fn testnet() -> Self {
        Self::new(WocBroadcastNetwork::Testnet, None)
    }

    /// Create an STN (Scaling Test Network) broadcaster.
    #[must_use]
    pub fn stn() -> Self {
        Self::new(WocBroadcastNetwork::Stn, None)
    }

    /// Create a new WhatsOnChain broadcaster.
    ///
    /// # Arguments
    ///
    /// * `network` - The network to broadcast to
    /// * `api_key` - Optional API key for higher rate limits
    #[must_use]
    pub fn new(network: WocBroadcastNetwork, api_key: Option<String>) -> Self {
        Self::with_config(WocBroadcastConfig {
            network,
            api_key,
            ..Default::default()
        })
    }

    /// Create with full configuration.
    #[must_use]
    pub fn with_config(config: WocBroadcastConfig) -> Self {
        Self {
            config,
            #[cfg(feature = "http")]
            client: crate::outward_client::outward_client(),
            #[cfg(feature = "http")]
            max_response_bytes:
                crate::transaction::broadcasters::http_response::DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Create a new broadcaster with a custom base URL.
    ///
    /// This is primarily useful for testing with a mock HTTP server.
    ///
    /// # Arguments
    ///
    /// * `base_url` - The base URL to use instead of the standard WhatsOnChain API URL
    /// * `network` - The network to broadcast to (used for URL path segment)
    /// * `api_key` - Optional API key
    #[must_use]
    pub fn with_base_url(
        base_url: &str,
        network: WocBroadcastNetwork,
        api_key: Option<String>,
    ) -> Self {
        Self::with_config(WocBroadcastConfig {
            network,
            api_key,
            base_url: Some(base_url.to_string()),
            ..Default::default()
        })
    }

    /// Get the configured network.
    #[must_use]
    pub fn network(&self) -> WocBroadcastNetwork {
        self.config.network
    }

    /// Get the configured API key.
    #[must_use]
    pub fn api_key(&self) -> Option<&str> {
        self.config.api_key.as_deref()
    }

    /// Set the cap on this configured host's response body before it is
    /// buffered (default 8 MiB, the reference's `maxResponseBytes`).
    ///
    /// Raise it to accept a larger honest answer; the body is read with a
    /// `Content-Length` pre-check then chunk by chunk, and a response past the
    /// bound is refused with a broadcast failure before it is buffered.
    /// Zero, and a value above JavaScript's maximum safe integer (2^53 - 1), are
    /// refused as [`crate::Error::TransactionError`], as the reference's http
    /// client throws `RangeError`.
    ///
    /// # Errors
    ///
    /// `Error::TransactionError` for zero or a value above 2^53 - 1.
    #[cfg(feature = "http")]
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> crate::Result<Self> {
        self.max_response_bytes =
            crate::transaction::broadcasters::http_response::validate_max(max_response_bytes)
                .map_err(|m| crate::Error::TransactionError(m.to_string()))?;
        Ok(self)
    }
}

#[async_trait]
impl Broadcaster for WhatsOnChainBroadcaster {
    #[cfg(feature = "http")]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        let url = match &self.config.base_url {
            Some(base) => format!(
                "{}/v1/bsv/{}/tx/raw",
                base,
                self.config.network.path_segment()
            ),
            None => self.config.network.broadcast_url(),
        };
        let raw_tx = tx.to_hex();
        let txid = tx.txid();

        let mut request = self
            .client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(raw_tx.clone());

        if let Some(ref api_key) = self.config.api_key {
            request = request.header("Authorization", api_key);
        }

        let response = request
            .timeout(std::time::Duration::from_millis(self.config.timeout_ms))
            .send()
            .await
            .map_err(|e| fault::send_failure(&e, txid))?;

        // The status before the body: a fault is not the service's word
        let response = fault::answered(response, txid, self.max_response_bytes).await?;
        let status_code = response.status();
        // Bound the body before buffering it (the configured-party response
        // reader): an over-bound answer is refused before the allocation.
        let body = crate::transaction::broadcasters::http_response::bounded_body(
            response,
            self.max_response_bytes,
            || fault::broadcast_body_too_large(txid, self.max_response_bytes),
            |e| fault::body_failure(&e, txid, "Failed to read response"),
        )
        .await
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())?;

        whatsonchain_verdict(body, status_code, txid)
    }

    #[cfg(not(feature = "http"))]
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
        Err(BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "NO_HTTP".to_string(),
            txid: Some(tx.txid()),
            description: "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
            more: None,
        })
    }
}

/// The verdict on a WhatsOnChain answer once its body is read: a 2xx names the
/// accepted txid, which must be the submitted one; any other status is a failure.
#[cfg(feature = "http")]
fn whatsonchain_verdict(
    body: String,
    status_code: reqwest::StatusCode,
    txid: crate::transaction::Txid,
) -> BroadcastResult {
    if status_code.is_success() {
        // WhatsOnChain names the txid it accepted; a success answers the
        // submitted transaction's id (`acknowledged`).
        let named = body.trim().trim_matches('"');
        let txid = acknowledged_txid(
            (!named.is_empty()).then_some(named),
            txid,
            "Broadcaster acknowledged a transaction other than the submitted transaction",
        )?;
        Ok(BroadcastResponse {
            status: BroadcastStatus::Success,
            txid,
            message: "Transaction broadcast successfully".to_string(),
            competing_txs: None,
            tx_status: None,
            arc_status: None,
        })
    } else {
        Err(BroadcastFailure {
            status: BroadcastStatus::Error,
            code: status_code.as_u16().to_string(),
            txid: Some(txid),
            description: body,
            more: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_woc_broadcast_network_urls() {
        assert_eq!(
            WocBroadcastNetwork::Mainnet.broadcast_url(),
            "https://api.whatsonchain.com/v1/bsv/main/tx/raw"
        );
        assert_eq!(
            WocBroadcastNetwork::Testnet.broadcast_url(),
            "https://api.whatsonchain.com/v1/bsv/test/tx/raw"
        );
        assert_eq!(
            WocBroadcastNetwork::Stn.broadcast_url(),
            "https://api.whatsonchain.com/v1/bsv/stn/tx/raw"
        );
    }

    #[test]
    fn test_woc_broadcast_network_default() {
        assert_eq!(WocBroadcastNetwork::default(), WocBroadcastNetwork::Mainnet);
    }

    #[test]
    fn test_woc_broadcaster_mainnet() {
        let broadcaster = WhatsOnChainBroadcaster::mainnet();
        assert_eq!(broadcaster.network(), WocBroadcastNetwork::Mainnet);
        assert!(broadcaster.api_key().is_none());
    }

    #[test]
    fn test_woc_broadcaster_testnet() {
        let broadcaster = WhatsOnChainBroadcaster::testnet();
        assert_eq!(broadcaster.network(), WocBroadcastNetwork::Testnet);
    }

    #[test]
    fn test_woc_broadcaster_stn() {
        let broadcaster = WhatsOnChainBroadcaster::stn();
        assert_eq!(broadcaster.network(), WocBroadcastNetwork::Stn);
    }

    #[test]
    fn test_woc_broadcaster_with_api_key() {
        let broadcaster = WhatsOnChainBroadcaster::new(
            WocBroadcastNetwork::Mainnet,
            Some("test-key".to_string()),
        );
        assert_eq!(broadcaster.api_key(), Some("test-key"));
    }

    #[test]
    fn test_woc_broadcaster_default() {
        let broadcaster = WhatsOnChainBroadcaster::default();
        assert_eq!(broadcaster.network(), WocBroadcastNetwork::Mainnet);
    }

    #[test]
    fn test_woc_broadcast_config_default() {
        let config = WocBroadcastConfig::default();
        assert_eq!(config.network, WocBroadcastNetwork::Mainnet);
        assert!(config.api_key.is_none());
        assert_eq!(config.timeout_ms, 30_000);
    }

    /// Every door that takes no timeout carries `WocBroadcastConfig::default`'s,
    /// so the figure lives in one place (#1044): `with_base_url` wrote its own
    /// 30,000 ms beside the default's.
    #[test]
    fn every_door_without_a_timeout_carries_the_configs_default_1044() {
        let expected = WocBroadcastConfig::default().timeout_ms;
        let doors = [
            (
                WhatsOnChainBroadcaster::default(),
                WocBroadcastNetwork::Mainnet,
                None,
                None,
            ),
            (
                WhatsOnChainBroadcaster::mainnet(),
                WocBroadcastNetwork::Mainnet,
                None,
                None,
            ),
            (
                WhatsOnChainBroadcaster::testnet(),
                WocBroadcastNetwork::Testnet,
                None,
                None,
            ),
            (
                WhatsOnChainBroadcaster::stn(),
                WocBroadcastNetwork::Stn,
                None,
                None,
            ),
            (
                WhatsOnChainBroadcaster::new(WocBroadcastNetwork::Testnet, Some("k".to_string())),
                WocBroadcastNetwork::Testnet,
                Some("k"),
                None,
            ),
            (
                WhatsOnChainBroadcaster::with_base_url(
                    "http://mock.invalid",
                    WocBroadcastNetwork::Stn,
                    Some("k".to_string()),
                ),
                WocBroadcastNetwork::Stn,
                Some("k"),
                Some("http://mock.invalid"),
            ),
        ];
        for (broadcaster, network, api_key, base_url) in doors {
            let config = &broadcaster.config;
            assert_eq!(config.network, network);
            assert_eq!(config.api_key.as_deref(), api_key);
            assert_eq!(config.base_url.as_deref(), base_url);
            assert_eq!(config.timeout_ms, expected, "{network:?} {base_url:?}");
        }
    }

    #[test]
    fn test_woc_broadcaster_with_config() {
        let config = WocBroadcastConfig {
            network: WocBroadcastNetwork::Testnet,
            api_key: Some("custom-key".to_string()),
            timeout_ms: 60_000,
            base_url: None,
        };
        let broadcaster = WhatsOnChainBroadcaster::with_config(config);
        assert_eq!(broadcaster.network(), WocBroadcastNetwork::Testnet);
        assert_eq!(broadcaster.api_key(), Some("custom-key"));
    }
}

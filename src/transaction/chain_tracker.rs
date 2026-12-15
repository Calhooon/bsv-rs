//! Chain tracker trait for SPV verification.
//!
//! This module provides the [`ChainTracker`] trait that defines how merkle roots
//! are verified against the blockchain. This is essential for SPV (Simplified
//! Payment Verification) of transactions.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{ChainTracker, ChainTrackerError};
//! use async_trait::async_trait;
//!
//! struct MyChainTracker;
//!
//! #[async_trait]
//! impl ChainTracker for MyChainTracker {
//!     async fn is_valid_root_for_height(&self, root: &str, height: u32)
//!         -> Result<bool, ChainTrackerError>
//!     {
//!         // Async verify root against blockchain
//!     }
//!
//!     async fn current_height(&self) -> Result<u32, ChainTrackerError> {
//!         // Async return current block height
//!     }
//! }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use async_trait::async_trait;
use thiserror::Error;

use super::beef_stream::{display_hex, ChainTip, Hash32, Headers};
use crate::error::TransportFault;

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::ChainTrackerError;
/// Errors that can occur during chain tracking operations.
///
/// A provider's error is an error, never a verdict: a tracker that could not
/// ask its provider answers `Err`, never `Ok(false)`.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChainTrackerError {
    /// Network error occurred while communicating with the blockchain. The
    /// HTTP trackers of this crate answer [`ChainTrackerError::TransportFault`]
    /// for a fault of the way; this one stays for a tracker built without the
    /// `http` feature and for a caller's own tracker.
    #[error("network error: {0}")]
    NetworkError(String),

    /// A transport fault with its class (Calhooon/bsv-rs#87): the provider
    /// gave no answer in its word, so the root is neither valid nor invalid.
    ///
    /// [`TransportFault::NeverSent`]: the connection was never made; asking
    /// again is a new request. [`TransportFault::MayHaveBeenReceived`]:
    /// a timeout, a connection lost or a body cut after the request was
    /// written, or a 502, 503 or 504; a lookup is safe to repeat.
    /// [`TransportFault::RateLimited`]: a 429, or a 503 with `Retry-After`;
    /// ask again after its wait (the crate never retries by itself).
    /// [`ChainTrackerError::transport_fault`] reads the class, and the
    /// crate's [`crate::Error`] carries it as `Error::TransportFault`.
    #[error("transport fault {fault}: {detail}")]
    TransportFault {
        /// What the caller may assume about the provider.
        fault: TransportFault,
        /// The HTTP status of the answer, when one arrived; `None` when no
        /// answer arrived (a connection error, a timeout, a body cut).
        status: Option<u16>,
        /// What failed, in the transport's words.
        detail: String,
    },

    /// Invalid response received from the blockchain service.
    #[error("invalid response: {0}")]
    InvalidResponse(String),

    /// The requested block was not found.
    #[error("block not found at height: {0}")]
    BlockNotFound(u32),

    /// General chain tracker error.
    #[error("chain tracker error: {0}")]
    Other(String),
}
}

impl ChainTrackerError {
    /// The transport fault this error reports, if it is one:
    /// [`ChainTrackerError::TransportFault`]'s class; every other variant is
    /// `None`.
    #[must_use]
    pub fn transport_fault(&self) -> Option<TransportFault> {
        match self {
            Self::TransportFault { fault, .. } => Some(*fault),
            _ => None,
        }
    }
}

/// A tracker's error as the crate's: [`ChainTrackerError::TransportFault`]
/// is `Error::TransportFault` with its three fields (under `transaction`
/// since #98; with `wallet` alone until then), so `Error::transport_fault()` reads
/// the class; every other error is `Error::TransactionError` with
/// `"Chain tracker error: {e}"`, as `Transaction::verify` answered it.
impl From<ChainTrackerError> for crate::Error {
    fn from(e: ChainTrackerError) -> Self {
        match e {
            ChainTrackerError::TransportFault {
                fault,
                status,
                detail,
            } => crate::Error::TransportFault {
                fault,
                status,
                detail,
            },
            other => crate::Error::TransactionError(format!("Chain tracker error: {other}")),
        }
    }
}

/// The Chain Tracker is responsible for verifying the validity of a given Merkle root
/// for a specific block height within the blockchain.
///
/// Chain Trackers ensure the integrity of the blockchain by validating new headers
/// against the chain's history. They use accumulated proof-of-work and protocol
/// adherence as metrics to assess the legitimacy of blocks.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{ChainTracker, ChainTrackerError};
/// use async_trait::async_trait;
///
/// struct WhatsOnChainTracker {
///     api_key: String,
/// }
///
/// #[async_trait]
/// impl ChainTracker for WhatsOnChainTracker {
///     async fn is_valid_root_for_height(&self, root: &str, height: u32)
///         -> Result<bool, ChainTrackerError>
///     {
///         // Call WhatsOnChain API to verify the merkle root
///         // GET https://api.whatsonchain.com/v1/bsv/main/block/height/{height}
///     }
///
///     async fn current_height(&self) -> Result<u32, ChainTrackerError> {
///         // Call WhatsOnChain API to get current height
///         // GET https://api.whatsonchain.com/v1/bsv/main/chain/info
///     }
/// }
/// ```
#[async_trait]
pub trait ChainTracker: Send + Sync {
    /// Verifies if a merkle root is valid for a given block height asynchronously.
    ///
    /// This method checks if the provided merkle root matches the merkle root
    /// of the block at the specified height in the blockchain.
    ///
    /// # Arguments
    ///
    /// * `root` - The merkle root to verify (hex-encoded)
    /// * `height` - The block height to check against
    ///
    /// # Returns
    ///
    /// `true` if the root is valid for the height, `false` otherwise.
    ///
    /// # Errors
    ///
    /// A [`ChainTrackerError`] when the tracker has no answer in its word:
    /// [`ChainTrackerError::TransportFault`] (or `NetworkError` from a tracker
    /// built without the `http` feature) when the way to the provider failed,
    /// `InvalidResponse` for an answer it cannot read, `BlockNotFound` for a
    /// height it does not know. A root that does not match is `Ok(false)`,
    /// never an error.
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError>;

    /// Returns the current block height of the blockchain asynchronously.
    ///
    /// # Returns
    ///
    /// The chain's tip height. `Transaction::verify` asks it for a proof at level-0 offset 0 and refuses one under 100 blocks deep, so a placeholder refuses such a proof (#734).
    ///
    /// # Errors
    ///
    /// A [`ChainTrackerError`] when the tracker cannot learn the height, in the
    /// same classes as [`ChainTracker::is_valid_root_for_height`]'s.
    async fn current_height(&self) -> Result<u32, ChainTrackerError>;

    /// Active tip, median time past and network activation heights for the streaming reader.
    /// Existing trackers default to no contextual evidence; `current_height` alone is insufficient.
    ///
    /// # Errors
    ///
    /// The default answers `Ok(None)` and never fails; an implementor that
    /// overrides it returns a [`ChainTrackerError`] when it cannot learn the
    /// tip, in the same classes as [`ChainTracker::is_valid_root_for_height`]'s.
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(None)
    }
}

/// A shared tracker is a tracker: an `Arc<dyn ChainTracker>` can be handed
/// where a `ChainTracker` is wanted, and wrapped (#93). All three methods,
/// `mining_tip` included, are the shared tracker's answers.
#[async_trait]
impl<T: ChainTracker + ?Sized> ChainTracker for std::sync::Arc<T> {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        (**self).is_valid_root_for_height(root, height).await
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        (**self).current_height().await
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        (**self).mining_tip().await
    }
}

/// A mock chain tracker for testing purposes.
///
/// This tracker stores merkle roots in memory and can be configured with
/// known valid roots for specific heights.
///
/// Its mining tip (both [`ChainTracker::mining_tip`] and the streaming
/// reader's `Headers::mining_tip`) is a synthetic mainnet tip at `height`:
/// median time past 1,700,000,000, mainnet's Genesis and CSV activation
/// heights, no candidate block time. [`with_mining_tip`](Self::with_mining_tip)
/// sets another, or `None` for a test of the hold.
/// The heights are mainnet's: a mock below 620,537 is a pre-Genesis tip.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::MockChainTracker;
///
/// let mut tracker = MockChainTracker::new(1000); // Current height = 1000
/// tracker.add_root(999, "abc123...".to_string());
///
/// assert!(tracker.is_valid_root_for_height("abc123...", 999).await?);
/// assert_eq!(tracker.current_height().await?, 1000);
/// assert_eq!(tracker.mining_tip().await?.unwrap().height, 1000);
/// ```
#[derive(Debug, Clone, Default)]
pub struct MockChainTracker {
    /// The current block height.
    pub height: u32,
    /// Known valid merkle roots by block height.
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    pub roots: std::collections::HashMap<u32, String>,
    /// `None`: the synthetic tip at `height`; `Some` the tip set by
    /// [`with_mining_tip`](Self::with_mining_tip).
    tip: Option<Option<ChainTip>>,
}

/// The synthetic tip's median time past (2023-11-14T22:13:20Z).
const MOCK_MEDIAN_TIME_PAST: u32 = 1_700_000_000;

impl MockChainTracker {
    /// Creates a new mock chain tracker with the given current height.
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    #[must_use]
    pub fn new(height: u32) -> Self {
        Self {
            height,
            roots: std::collections::HashMap::new(),
            tip: None,
        }
    }

    /// Sets the mining tip both trait methods answer: `None` declines every
    /// check that needs the tip (the streaming reader's `Unverifiable`).
    #[must_use]
    pub fn with_mining_tip(mut self, tip: Option<ChainTip>) -> Self {
        self.tip = Some(tip);
        self
    }

    /// The tip set, or the synthetic mainnet tip at `height`.
    fn tip(&self) -> Option<ChainTip> {
        self.tip
            .unwrap_or_else(|| Some(ChainTip::new(self.height, MOCK_MEDIAN_TIME_PAST)))
    }

    /// Adds a known valid merkle root for a specific height.
    pub fn add_root(&mut self, height: u32, root: String) {
        self.roots.insert(height, root);
    }

    /// Creates a mock tracker that always returns true for any root.
    #[must_use]
    pub fn always_valid(height: u32) -> AlwaysValidChainTracker {
        AlwaysValidChainTracker { height }
    }
}

#[async_trait]
impl ChainTracker for MockChainTracker {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Ok(self.roots.get(&height).is_some_and(|r| r == root))
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(self.height)
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.tip())
    }
}

/// The mock tracker's roots (display hex by height) and its mining tip, for
/// the streaming reader.
impl Headers for MockChainTracker {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        u32::try_from(height)
            .ok()
            .and_then(|h| self.roots.get(&h))
            .is_some_and(|carried| carried.eq_ignore_ascii_case(&display_hex(root)))
    }
    /// The tracker's own answer (`ChainTracker::mining_tip`).
    fn mining_tip(&self) -> Option<ChainTip> {
        self.tip()
    }
}

/// A chain tracker that always returns true for any merkle root.
///
/// For tests that skip the root check; its `height` still decides the depth of an offset-0 proof in `Transaction::verify` (100 blocks, #734).
///
/// A configured double, so it is `#[non_exhaustive]` (#843): build it with
/// [`AlwaysValidChainTracker::new`]; `height` stays readable and assignable.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::AlwaysValidChainTracker) -> bsv_rs::transaction::AlwaysValidChainTracker {
///     bsv_rs::transaction::AlwaysValidChainTracker { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::AlwaysValidChainTracker) -> bsv_rs::transaction::AlwaysValidChainTracker {
///     value
/// }
/// ```
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct AlwaysValidChainTracker {
    /// The current block height to report.
    pub height: u32,
}

crate::util::non_exhaustive::assert_no_drop!(
    AlwaysValidChainTracker,
    bsv_rs::transaction::AlwaysValidChainTracker
);

impl AlwaysValidChainTracker {
    /// Creates a new always-valid tracker with the given height.
    #[must_use]
    pub fn new(height: u32) -> Self {
        Self { height }
    }
}

#[async_trait]
impl ChainTracker for AlwaysValidChainTracker {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Ok(true)
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(self.height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mock_chain_tracker() {
        let mut tracker = MockChainTracker::new(1000);
        tracker.add_root(999, "abc123".to_string());

        assert!(tracker
            .is_valid_root_for_height("abc123", 999)
            .await
            .unwrap());
        assert!(!tracker
            .is_valid_root_for_height("abc123", 998)
            .await
            .unwrap());
        assert!(!tracker
            .is_valid_root_for_height("xyz789", 999)
            .await
            .unwrap());
        assert_eq!(tracker.current_height().await.unwrap(), 1000);
    }

    #[tokio::test]
    async fn the_mock_answers_a_synthetic_mainnet_tip_at_its_height() {
        let mut tracker = MockChainTracker::new(1000);
        let expected = ChainTip::new(1000, 1_700_000_000);
        assert_eq!(
            (expected.csv_height, expected.next_block_time),
            (419_328, None)
        );
        assert_eq!(ChainTracker::mining_tip(&tracker).await, Ok(Some(expected)));
        assert_eq!(Headers::mining_tip(&tracker), Some(expected));
        tracker.height = 1001;
        assert_eq!(Headers::mining_tip(&tracker).map(|t| t.height), Some(1001));
        let default = MockChainTracker::default();
        assert_eq!(Headers::mining_tip(&default).map(|t| t.height), Some(0));
    }

    #[tokio::test]
    async fn the_mock_with_a_mining_tip_answers_it_on_both_traits() {
        let none = MockChainTracker::new(1000).with_mining_tip(None);
        assert_eq!(ChainTracker::mining_tip(&none).await, Ok(None));
        assert_eq!(Headers::mining_tip(&none), None);
        let tip = ChainTip::new(7, 1)
            .with_genesis_height(10_000)
            .with_csv_height(0)
            .with_next_block_time(2);
        let set = MockChainTracker::new(1000).with_mining_tip(Some(tip));
        assert_eq!(ChainTracker::mining_tip(&set).await, Ok(Some(tip)));
        assert_eq!(Headers::mining_tip(&set), Some(tip));
        // The tip's own Genesis height comes back, never mainnet's.
        assert_eq!(
            Headers::mining_tip(&set).map(|t| t.genesis_height),
            Some(10_000)
        );
        assert_eq!(
            ChainTracker::mining_tip(&set)
                .await
                .map(|t| t.map(|t| t.genesis_height)),
            Ok(Some(10_000))
        );
    }

    #[tokio::test]
    async fn test_always_valid_chain_tracker() {
        let tracker = AlwaysValidChainTracker::new(500);

        assert!(tracker
            .is_valid_root_for_height("anything", 123)
            .await
            .unwrap());
        assert_eq!(tracker.current_height().await.unwrap(), 500);
    }

    #[test]
    fn test_chain_tracker_error_display() {
        let err = ChainTrackerError::NetworkError("timeout".to_string());
        assert_eq!(err.to_string(), "network error: timeout");

        let err = ChainTrackerError::BlockNotFound(12345);
        assert_eq!(err.to_string(), "block not found at height: 12345");

        let err = ChainTrackerError::TransportFault {
            fault: TransportFault::MayHaveBeenReceived,
            status: Some(503),
            detail: "HTTP 503 Service Unavailable".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "transport fault MAY_HAVE_BEEN_RECEIVED: HTTP 503 Service Unavailable"
        );
    }
}

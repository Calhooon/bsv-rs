//! Broadcaster trait for transaction broadcasting.
//!
//! This module provides the [`Broadcaster`] trait that defines how transactions
//! are broadcast to the BSV network. Implementations can use different broadcasting
//! services such as Teranode, WhatsOnChain, or custom endpoints (ARC's
//! broadcaster is deprecated since 0.9.0, bsv-rs#350).
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{Broadcaster, BroadcastResponse, Transaction};
//! use async_trait::async_trait;
//!
//! struct MyBroadcaster {
//!     endpoint: String,
//! }
//!
//! #[async_trait]
//! impl Broadcaster for MyBroadcaster {
//!     async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
//!         // Async HTTP POST to endpoint
//!     }
//! }
//! ```

use super::transaction::Transaction;
use crate::error::TransportFault;
use async_trait::async_trait;
use serde_json::Value;

/// Defines the structure of a successful broadcast response.
#[derive(Debug, Clone)]
pub struct BroadcastResponse {
    /// The status of the response, indicating success.
    pub status: BroadcastStatus,
    /// The transaction ID of the broadcasted transaction.
    pub txid: String,
    /// A human-readable success message.
    pub message: String,
    /// TXIDs of competing transactions, if any.
    pub competing_txs: Option<Vec<String>>,
    /// The service's transaction status word, as it wrote it, when it
    /// reported one (the reference's `txStatus`, `Broadcaster.ts:118-131` at
    /// `ts-stack@57c5f13`, #1065): set by the ARC broadcaster on every success,
    /// and by the Teranode broadcaster when its 2xx body is ARC-style JSON
    /// with a status word, read by the reference's rule for the word and the
    /// number.
    /// `RECEIVED` means taken in but not yet validated: the transaction may
    /// still be rejected, so a caller that needs certainty reads this field
    /// or asks the service again.
    pub tx_status: Option<String>,
    /// The numeric `status` of an ARC-style success body, when it carried one
    /// a JavaScript number holds exactly (`Number.isSafeInteger`) beside its
    /// status word (the reference's `arcStatus`, #1065).
    pub arc_status: Option<i64>,
}

impl BroadcastResponse {
    /// Creates a new successful broadcast response.
    pub fn success(txid: String, message: String) -> Self {
        Self {
            status: BroadcastStatus::Success,
            txid,
            message,
            competing_txs: None,
            tx_status: None,
            arc_status: None,
        }
    }

    /// Creates a new successful broadcast response with competing transactions.
    pub fn success_with_competing(
        txid: String,
        message: String,
        competing_txs: Vec<String>,
    ) -> Self {
        Self {
            status: BroadcastStatus::Success,
            txid,
            message,
            competing_txs: Some(competing_txs),
            tx_status: None,
            arc_status: None,
        }
    }
}

/// Defines the structure of a failed broadcast response.
#[derive(Debug, Clone)]
pub struct BroadcastFailure {
    /// The status of the response, indicating an error.
    pub status: BroadcastStatus,
    /// A machine-readable error code representing the type of error encountered.
    pub code: String,
    /// The transaction ID, if available.
    pub txid: Option<String>,
    /// A detailed description of the error.
    pub description: String,
    /// Additional details from the broadcast service.
    pub more: Option<Value>,
}

impl BroadcastFailure {
    /// Creates a new broadcast failure.
    pub fn new(code: String, description: String) -> Self {
        Self {
            status: BroadcastStatus::Error,
            code,
            txid: None,
            description,
            more: None,
        }
    }

    /// Creates a new broadcast failure with a transaction ID.
    pub fn with_txid(code: String, txid: String, description: String) -> Self {
        Self {
            status: BroadcastStatus::Error,
            code,
            txid: Some(txid),
            description,
            more: None,
        }
    }

    /// Creates a new broadcast failure with additional details.
    pub fn with_details(code: String, description: String, more: Value) -> Self {
        Self {
            status: BroadcastStatus::Error,
            code,
            txid: None,
            description,
            more: Some(more),
        }
    }

    /// The transport fault this failure reports, read from its `code`
    /// (`NEVER_SENT`, `MAY_HAVE_BEEN_RECEIVED`, `RATE_LIMITED`; the wait
    /// from `more`'s `retry_after_ms`); `None` for the service's own codes.
    #[must_use]
    pub fn transport_fault(&self) -> Option<TransportFault> {
        let retry_after_ms = self
            .more
            .as_ref()
            .and_then(|more| more.get("retry_after_ms"))
            .and_then(Value::as_u64);
        [
            TransportFault::NeverSent,
            TransportFault::MayHaveBeenReceived,
            TransportFault::RateLimited { retry_after_ms },
        ]
        .into_iter()
        .find(|fault| fault.code() == self.code)
    }
}

/// The status of a broadcast operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastStatus {
    /// The broadcast was successful.
    Success,
    /// The broadcast failed with an error.
    Error,
}

/// Result type for broadcast operations.
pub type BroadcastResult = Result<BroadcastResponse, BroadcastFailure>;

/// Represents the interface for a transaction broadcaster.
///
/// This trait defines a standard async method for broadcasting transactions to the
/// BSV network. Implementations can use different services such as:
///
/// - Teranode
/// - WhatsOnChain
/// - ARC (deprecated since 0.9.0: ARC is deprecated, ARCade is the standard, bsv-rs#350)
/// - Custom node endpoints
///
/// # `Send`
///
/// The future of each method is `Send`, on native and on wasm32 alike (#843:
/// every public async trait of this crate is, with no `cfg` in a public
/// signature), so a broadcast is spawned on a multi-threaded runtime and
/// awaited inside another `Send` trait's method, as a `verify` is. An
/// implementation is written under plain `#[async_trait]` and holds nothing
/// that is not `Send` across an `.await`; one over a host's JS handles (a
/// Worker's `fetch`) wraps the handle and the call in its platform's bridge
/// (`worker::send::SendWrapper`, `worker::send::SendFuture`). The reference
/// has no such notion: its `broadcast` returns a promise (`ts-stack@edf6e03`
/// `Broadcaster.ts:148-151`).
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{Broadcaster, BroadcastResult, Transaction};
/// use async_trait::async_trait;
///
/// struct MyBroadcaster {
///     endpoint: String,
/// }
///
/// #[async_trait]
/// impl Broadcaster for MyBroadcaster {
///     async fn broadcast(&self, tx: &Transaction) -> BroadcastResult {
///         // Async HTTP POST to endpoint
///     }
///     // broadcast_many() has a default sequential implementation
/// }
/// ```
#[async_trait]
pub trait Broadcaster: Send + Sync {
    /// Broadcasts a transaction to the network asynchronously.
    ///
    /// # Arguments
    ///
    /// * `tx` - The transaction to broadcast
    ///
    /// # Returns
    ///
    /// A [`BroadcastResponse`] on success or [`BroadcastFailure`] on error.
    async fn broadcast(&self, tx: &Transaction) -> BroadcastResult;

    /// Broadcasts multiple transactions to the network asynchronously.
    ///
    /// The default implementation broadcasts each transaction sequentially.
    /// Implementations may override this to use batch endpoints.
    ///
    /// # Arguments
    ///
    /// * `txs` - The transactions to broadcast
    ///
    /// # Returns
    ///
    /// A vector of results, one per transaction.
    async fn broadcast_many(&self, txs: Vec<Transaction>) -> Vec<BroadcastResult> {
        let mut results = Vec::with_capacity(txs.len());
        for tx in &txs {
            results.push(self.broadcast(tx).await);
        }
        results
    }
}

/// Convenience function to check if a result is a successful broadcast.
pub fn is_broadcast_success(result: &BroadcastResult) -> bool {
    matches!(result, Ok(r) if r.status == BroadcastStatus::Success)
}

/// Convenience function to check if a result is a failed broadcast.
pub fn is_broadcast_failure(result: &BroadcastResult) -> bool {
    result.is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_broadcast_response_success() {
        let response =
            BroadcastResponse::success("abc123".to_string(), "Transaction accepted".to_string());
        assert_eq!(response.status, BroadcastStatus::Success);
        assert_eq!(response.txid, "abc123");
        assert!(response.competing_txs.is_none());
    }

    #[test]
    fn test_broadcast_failure_new() {
        let failure = BroadcastFailure::new(
            "INVALID_TX".to_string(),
            "Transaction is invalid".to_string(),
        );
        assert_eq!(failure.status, BroadcastStatus::Error);
        assert_eq!(failure.code, "INVALID_TX");
        assert!(failure.txid.is_none());
    }

    #[test]
    fn test_is_broadcast_success() {
        let success: BroadcastResult = Ok(BroadcastResponse::success(
            "abc".to_string(),
            "ok".to_string(),
        ));
        let failure: BroadcastResult = Err(BroadcastFailure::new(
            "ERR".to_string(),
            "error".to_string(),
        ));

        assert!(is_broadcast_success(&success));
        assert!(!is_broadcast_success(&failure));
        assert!(!is_broadcast_failure(&success));
        assert!(is_broadcast_failure(&failure));
    }
}

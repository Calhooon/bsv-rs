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
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::transaction::Transaction;
use super::txid::Txid;
use crate::error::TransportFault;
use async_trait::async_trait;
use serde_json::Value;

/// Defines the structure of a successful broadcast response.
#[derive(Debug, Clone)]
pub struct BroadcastResponse {
    /// The status of the response, indicating success.
    pub status: BroadcastStatus,
    /// The id of the broadcast transaction: the submitted transaction's own
    /// id, a [`Txid`] since #843 (text until then). A service that names
    /// another id, or text that is no id, is answered as a failure
    /// (`ERR_TXID_MISMATCH`), never held here.
    pub txid: Txid,
    /// A human-readable success message.
    pub message: String,
    /// TXIDs of competing transactions, if any: text, as the service wrote
    /// them (#843 keeps them text; they are not this transaction's id).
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
    #[must_use]
    pub fn success(txid: Txid, message: String) -> Self {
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
    #[must_use]
    pub fn success_with_competing(txid: Txid, message: String, competing_txs: Vec<String>) -> Self {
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
    /// The submitted transaction's id, if available: a [`Txid`] since #843
    /// (text until then).
    pub txid: Option<Txid>,
    /// A detailed description of the error.
    pub description: String,
    /// Additional details from the broadcast service.
    pub more: Option<Value>,
}

impl BroadcastFailure {
    /// Creates a new broadcast failure.
    #[must_use]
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
    #[must_use]
    pub fn with_txid(code: String, txid: Txid, description: String) -> Self {
        Self {
            status: BroadcastStatus::Error,
            code,
            txid: Some(txid),
            description,
            more: None,
        }
    }

    /// Creates a new broadcast failure with additional details.
    #[must_use]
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
///
/// The one broadcast answer of the crate (#843): every broadcaster returns
/// it, and so do the doors that broadcast for a caller,
/// `IdentityClient::publicly_reveal_attributes` and the registry client's
/// `register_definition`, `revoke_own_registry_entry` and
/// `update_definition`, each as `crate::Result<BroadcastResult>`: `Ok(Ok(_))`
/// a broadcast the service took, `Ok(Err(_))` one it refused (a returned
/// value, as the reference returns `BroadcastResponse | BroadcastFailure`),
/// `Err(_)` a call that did not reach its broadcast. The identity and
/// registry modules' own answer types are removed, not re-pointed:
///
/// ```compile_fail,E0432
/// use bsv_rs::identity::BroadcastResult;
/// ```
///
/// ```compile_fail,E0432
/// use bsv_rs::identity::{BroadcastFailure, BroadcastSuccess};
/// ```
///
/// ```compile_fail,E0432
/// use bsv_rs::registry::{BroadcastFailure, BroadcastSuccess};
/// ```
///
/// ```compile_fail,E0432
/// use bsv_rs::registry::{RegisterDefinitionResult, RevokeDefinitionResult, UpdateDefinitionResult};
/// ```
///
/// ```compile_fail,E0432
/// use bsv_rs::{BroadcastFailure, BroadcastSuccess};
/// ```
///
/// The id an answer carries is a [`Txid`], never text:
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::BroadcastResponse;
/// let _ = BroadcastResponse::success("ab".repeat(32), "ok".to_string());
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::BroadcastFailure;
/// let _ = BroadcastFailure::with_txid("CODE".to_string(), "ab".repeat(32), "words".to_string());
/// ```
///
/// ```
/// use bsv_rs::transaction::{BroadcastResponse, BroadcastResult, Txid};
/// let id: Txid = "ab".repeat(32).parse().unwrap();
/// let answer: BroadcastResult = Ok(BroadcastResponse::success(id, "ok".to_string()));
/// assert_eq!(answer.unwrap().txid, id);
/// ```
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
    ///
    /// # Errors
    ///
    /// A [`BroadcastFailure`] when the service refuses the transaction or
    /// cannot be reached, its `code` and `description` in the implementor's
    /// words; [`BroadcastFailure::transport_fault`] reads the class of a fault
    /// of the way.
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
#[must_use]
pub fn is_broadcast_success(result: &BroadcastResult) -> bool {
    matches!(result, Ok(r) if r.status == BroadcastStatus::Success)
}

/// Convenience function to check if a result is a failed broadcast.
#[must_use]
pub fn is_broadcast_failure(result: &BroadcastResult) -> bool {
    result.is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_broadcast_response_success() {
        let id = Txid::from_hex(&"ab".repeat(32)).unwrap();
        let response = BroadcastResponse::success(id, "Transaction accepted".to_string());
        assert_eq!(response.status, BroadcastStatus::Success);
        assert_eq!(response.txid, id);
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
            Txid::from_hex(&"ab".repeat(32)).unwrap(),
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

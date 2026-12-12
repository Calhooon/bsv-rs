//! Transaction broadcaster implementations.
//!
//! This module provides concrete implementations of the [`Broadcaster`](super::Broadcaster) trait
//! for broadcasting transactions to the BSV network.
//!
//! # Available Broadcasters
//!
//! - [`TeranodeBroadcaster`] - Broadcasts Extended Format bytes to a Teranode `POST /v1/tx`
//! - [`WhatsOnChainBroadcaster`] - Broadcasts via the WhatsOnChain API
//! - [`ArcBroadcaster`] - an ARC broadcast service: deprecated since 0.9.0,
//!   ARC is deprecated and ARCade is the standard (bsv-rs#350); never a default
//!
//! # Feature Requirements
//!
//! These implementations require the `http` feature to be enabled:
//!
//! ```toml
//! [dependencies]
//! bsv-rs = { version = "0.3", features = ["transaction", "http"] }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

// The one rule of the id a success answers; ARC's verdict (built without
// `http` for its tests) and WhatsOnChain (`http` only) ask it.
#[cfg_attr(not(feature = "http"), allow(dead_code))]
mod acknowledged;
mod arc;
// The one request a broadcaster makes, and the bearer header and response
// cap the fee policy shares with them (#1328).
#[cfg(feature = "http")]
pub(crate) mod request;
// The status word of an ARC-style success body, ARC's and Teranode's (#1065).
#[cfg_attr(not(feature = "http"), allow(dead_code))]
mod status_word;
mod teranode;
mod whatsonchain;
#[cfg(test)]
mod without_http_tests;

// The one transport-fault classifier of every HTTP transport (#87): here
// because a network client lives in a transport home and `transaction` is
// the lowest feature gate the four homes share.
#[cfg(feature = "http")]
pub(crate) mod transport_fault;
// Its status half, with no HTTP client, which the WebSocket transport's
// upgrade reads too (#98).
#[cfg(any(feature = "http", feature = "websocket"))]
pub(crate) mod fault_class;

// One bounded reader for a configured party's HTTP response body (#1179),
// beside `transport_fault`: a transport home, so the broadcasters, trackers,
// fee reader and uploader read their answers through it under the arch rule.
#[cfg(feature = "http")]
pub(crate) mod http_response;

#[allow(deprecated)] // re-exported for the callers who name them; deprecated at the definition
pub use arc::{ArcBroadcaster, ArcConfig};
pub use teranode::{TeranodeBroadcaster, TeranodeConfig};
pub use whatsonchain::{WhatsOnChainBroadcaster, WocBroadcastConfig, WocBroadcastNetwork};

/// A broadcaster's answer to a broadcast asked in a build without the `http`
/// feature: it has no way to reach its service.
#[cfg(not(feature = "http"))]
fn http_not_enabled(tx: &crate::transaction::Transaction) -> crate::transaction::BroadcastFailure {
    crate::transaction::BroadcastFailure {
        status: crate::transaction::BroadcastStatus::Error,
        code: "NO_HTTP".to_string(),
        txid: Some(tx.txid()),
        description: "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
        more: None,
    }
}

//! Chain tracker implementations.
//!
//! This module provides concrete implementations of the [`ChainTracker`](super::ChainTracker) trait
//! for verifying merkle roots against the blockchain.
//!
//! # Available Trackers
//!
//! - [`WhatsOnChainTracker`] - Verifies via WhatsOnChain API
//! - [`BlockHeadersServiceTracker`] - Verifies via Block Headers Service API
//! - [`WindowedChainTracker`] - Confirms a root from a [`HeaderWindow`] a host feeds, else asks the tracker it wraps (needs no `http`)
//!
//! # Feature Requirements
//!
//! These implementations require the `http` feature to be enabled:
//!
//! ```toml
//! [dependencies]
//! bsv-rs = { version = "0.3", features = ["transaction", "http"] }
//! ```
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::{ChainTracker, WhatsOnChainTracker};
//!
//! #[tokio::main]
//! async fn main() {
//!     let tracker = WhatsOnChainTracker::mainnet();
//!
//!     let height = tracker.current_height().await.unwrap();
//!     println!("Current height: {}", height);
//! }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod block_headers_service;
mod header_window;
#[cfg(feature = "http")]
mod request;
mod whatsonchain;
#[cfg(test)]
mod without_http_tests;

pub use block_headers_service::{
    BlockHeadersServiceConfig, BlockHeadersServiceTracker, DEFAULT_HEADERS_URL,
};
pub use header_window::{HeaderRefusal, HeaderWindow, WindowedChainTracker};
pub use whatsonchain::{WhatsOnChainTracker, WocNetwork, DEFAULT_WOC_TIMEOUT_MS};

/// A tracker's answer to a question asked in a build without the `http`
/// feature: it has no way to ask its service.
#[cfg(not(feature = "http"))]
fn http_not_enabled() -> super::ChainTrackerError {
    super::ChainTrackerError::NetworkError(
        "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
    )
}

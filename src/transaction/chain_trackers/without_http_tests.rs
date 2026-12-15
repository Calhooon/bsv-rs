//! The unit tests of the chain trackers in a build without the `http`
//! feature (#1328): both questions at both trackers are `NetworkError` in the
//! one set of words, never a verdict. Built where the library's tests are
//! built without `http` (the 32-bit job of `features.yml` builds them under
//! `full`; `cargo test --lib --no-default-features --features transaction`
//! here). The tests stand in a module of their own under
//! `not(feature = "http")`: with `http` on, a tracker asks its service, which
//! `tests/chain_tracker_request_1328.rs` and the trackers' HTTP tests hold.
#![cfg(test)]

#[cfg(not(feature = "http"))]
mod answers {
    use super::super::{BlockHeadersServiceTracker, WhatsOnChainTracker, WocNetwork};
    use crate::transaction::{ChainTracker, ChainTrackerError};

    /// The genesis block's merkle root, a root of the right form: the answer is
    /// the same whatever the root.
    const ROOT: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

    fn without_http() -> ChainTrackerError {
        ChainTrackerError::NetworkError(
            "HTTP feature not enabled. Add 'http' feature to Cargo.toml".to_string(),
        )
    }

    fn trackers() -> [(&'static str, Box<dyn ChainTracker>); 3] {
        [
            (
                "WhatsOnChain mainnet",
                Box::new(WhatsOnChainTracker::new(WocNetwork::Mainnet)),
            ),
            (
                "WhatsOnChain testnet",
                Box::new(WhatsOnChainTracker::new(WocNetwork::Testnet)),
            ),
            (
                "headers service",
                Box::new(BlockHeadersServiceTracker::default()),
            ),
        ]
    }

    #[tokio::test]
    async fn a_root_question_without_http_is_a_network_error_in_its_words_1328() {
        for (name, tracker) in trackers() {
            for height in [0, 1, u32::MAX] {
                assert_eq!(
                    tracker.is_valid_root_for_height(ROOT, height).await,
                    Err(without_http()),
                    "{name} at height {height}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_height_question_without_http_is_a_network_error_in_its_words_1328() {
        for (name, tracker) in trackers() {
            assert_eq!(
                tracker.current_height().await,
                Err(without_http()),
                "{name}"
            );
        }
    }
}

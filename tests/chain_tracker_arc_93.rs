//! A shared tracker is a tracker (#93): `Arc<dyn ChainTracker>` forwards all
//! three methods, `mining_tip` included, so a tracker a caller holds shared
//! can be handed on or wrapped. Hermetic: the tracker is a local one.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::sync::Arc;

use async_trait::async_trait;
use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::{ChainTracker, ChainTrackerError};

/// A tracker whose three answers are its own, the tip not the trait's default.
struct Own;

#[async_trait]
impl ChainTracker for Own {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Ok(root == "aa" && height == 7)
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(4_321)
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(Some(ChainTip::new(4_321, 1_700_000_999)))
    }
}

/// Asks the three questions through a generic door, as a wrapper does.
async fn three<T: ChainTracker>(tracker: &T) -> (bool, bool, u32, Option<ChainTip>) {
    (
        tracker.is_valid_root_for_height("aa", 7).await.unwrap(),
        tracker.is_valid_root_for_height("aa", 8).await.unwrap(),
        tracker.current_height().await.unwrap(),
        tracker.mining_tip().await.unwrap(),
    )
}

#[test]
fn an_arc_of_a_tracker_is_a_tracker_93() {
    let shared: Arc<dyn ChainTracker> = Arc::new(Own);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    assert_eq!(
        runtime.block_on(three(&shared)),
        (
            true,
            false,
            4_321,
            Some(ChainTip::new(4_321, 1_700_000_999))
        )
    );
    let concrete = Arc::new(Own);
    assert_eq!(
        runtime.block_on(three(&concrete)),
        (
            true,
            false,
            4_321,
            Some(ChainTip::new(4_321, 1_700_000_999))
        )
    );
}

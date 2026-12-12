//! `MerklePath::verify`, the reference's (`ts-stack@edf6e03`
//! `MerklePath.ts:476-500`): an offset-0 proof under 100 blocks deep is not
//! proven (#734).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::OnceLock;

use super::chain_tracker::ChainTrackerError;
use super::merkle_path::MerklePath;
use super::{ChainTracker, Txid};
use crate::Result;

/// One reading of a tracker's tip, shared by the proofs judged with it
/// (#817): `Transaction::verify` holds one for its whole walk, so the
/// tracker's `current_height` is asked at most once a verification,
/// whatever the count of offset-0 proofs in the graph (one request a proof
/// at an HTTP tracker since #734, until #817). The height the tracker
/// answers is kept; an error is the caller's error and nothing is kept. The
/// reference's `MerklePath.verify` asks its tracker at each such proof
/// (`MerklePath.ts:488-496` at `ts-stack@edf6e03`): the verdict is the same
/// for a tracker whose tip does not move inside one verification.
#[derive(Default)]
pub(super) struct TipRead(OnceLock<u32>);

impl TipRead {
    async fn height(
        &self,
        tracker: &dyn ChainTracker,
    ) -> std::result::Result<u32, ChainTrackerError> {
        if let Some(height) = self.0.get() {
            return Ok(*height);
        }
        let height = tracker.current_height().await?;
        Ok(*self.0.get_or_init(|| height))
    }
}

impl MerklePath {
    /// Verifies `txid` against a chain tracker, as the reference's
    /// `MerklePath.verify` does: the root is computed, and when the txid sits
    /// at level-0 offset 0 (a coinbase's place, the lone leaf one case) the
    /// tracker's current height is asked and a proof with
    /// `block_height + 100 > current_height` answers `Ok(false)` before the
    /// root is asked; otherwise the answer is the tracker's
    /// `is_valid_root_for_height` (#734).
    ///
    /// A txid the path does not hold, or a path that does not compute, is the
    /// `Err` of [`compute_root`](Self::compute_root); a tracker's `Err` is
    /// carried as `From<ChainTrackerError>` carries it.
    ///
    /// # Errors
    ///
    /// What [`compute_root`](Self::compute_root) refuses, a txid the path does
    /// not hold among it; a tracker's error as `From<ChainTrackerError>`
    /// carries it (`Error::TransportFault` for a transport fault, else
    /// `Error::TransactionError`).
    pub async fn verify(&self, txid: Txid, tracker: &dyn ChainTracker) -> Result<bool> {
        // A reading of its own: a proof verified alone asks at each call.
        self.verify_at(txid, tracker, &TipRead::default()).await
    }

    /// [`verify`](Self::verify) under a tip reading the caller shares
    /// across proofs (`Transaction::verify`'s walk, #817).
    pub(super) async fn verify_at(
        &self,
        txid: Txid,
        tracker: &dyn ChainTracker,
        tip: &TipRead,
    ) -> Result<bool> {
        let root = self.compute_root(Some(txid))?;
        if self.index_of(txid)? == 0 {
            let height = tip.height(tracker).await?;
            if u64::from(self.block_height) + 100 > u64::from(height) {
                return Ok(false);
            }
        }
        Ok(tracker
            .is_valid_root_for_height(&root.to_string(), self.block_height)
            .await?)
    }
}

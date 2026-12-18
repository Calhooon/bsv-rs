//! The mining tip a header source answers (`Headers::mining_tip`,
//! `ChainTracker::mining_tip`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

/// Mainnet's CSV activation height (bitcoin-sv@879fc8b `src/chainparams.cpp:1046`).
pub(crate) const MAINNET_CSV_HEIGHT: u32 = 419_328;

/// Mainnet's Genesis activation height (`ProtocolEra::MAINNET_GENESIS_HEIGHT`,
/// one figure with `block::ChainParams::mainnet`); the default verification doors judge by it when a
/// tip names no other.
pub(crate) const MAINNET_GENESIS_HEIGHT: u32 = crate::script::ProtocolEra::MAINNET_GENESIS_HEIGHT;

/// Header context for checking mining in the next block (since 0.5.0).
///
/// After CSV activation, finality uses median time past; before it the
/// candidate block's time is needed.
/// \[SRC\] bsv-script-lean@87f0461 docs/BLOCK-CONSENSUS.md:83-88.
///
/// A context block that grows, so it is `#[non_exhaustive]` (#843): build it
/// with [`ChainTip::new`] and the `with_` setters; the fields stay readable,
/// and a pattern over it ends in `..`. `new` takes the tip's height and its
/// median time past and sets mainnet's CSV activation height (419,328),
/// mainnet's Genesis height (620,538) and no candidate block time; a caller on
/// another chain names its own with [`ChainTip::with_csv_height`] and
/// [`ChainTip::with_genesis_height`].
///
/// The tip carries its network's Genesis height (`genesis_height`): the
/// default verification doors read it to judge a coin proven below it a second
/// time, by the rules of a coin created before Genesis (GHSA-h4m7-c6p8-725m),
/// so the field is read, not a constant. With no tip the doors judge by
/// mainnet's height; a caller on another chain names its own with
/// [`ChainTip::with_genesis_height`], or supplies its
/// [`ChainParams`](crate::block::ChainParams) at a door that takes them, which
/// supersede it.
///
/// ```
/// use bsv_rs::transaction::beef_stream::ChainTip;
/// let tip = ChainTip::new(900_000, 1_700_000_000);
/// assert_eq!((tip.csv_height, tip.genesis_height, tip.next_block_time), (419_328, 620_538, None));
/// let regtest = ChainTip::new(120, 1_700_000_000)
///     .with_csv_height(0)
///     .with_genesis_height(100)
///     .with_next_block_time(1_700_000_600);
/// assert_eq!((regtest.csv_height, regtest.genesis_height, regtest.next_block_time), (0, 100, Some(1_700_000_600)));
/// ```
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::beef_stream::ChainTip) -> bsv_rs::transaction::beef_stream::ChainTip {
///     bsv_rs::transaction::beef_stream::ChainTip { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::beef_stream::ChainTip) -> bsv_rs::transaction::beef_stream::ChainTip {
///     value
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChainTip {
    /// Active chain tip's height.
    pub height: u32,
    /// Tip's median time past, in seconds.
    pub median_time_past: u32,
    /// This network's Genesis activation height; the default verification
    /// doors read it (GHSA-h4m7-c6p8-725m). Supplied `ChainParams` supersede
    /// it.
    pub genesis_height: u32,
    /// This network's CSV activation height.
    pub csv_height: u32,
    /// Candidate block time, required only for time locks before CSV.
    pub next_block_time: Option<u32>,
}

crate::util::non_exhaustive::assert_no_drop!(ChainTip, bsv_rs::transaction::beef_stream::ChainTip);

impl ChainTip {
    /// The tip at `height` with `median_time_past` (seconds), mainnet's Genesis
    /// and CSV activation heights and no candidate block time.
    #[must_use]
    pub const fn new(height: u32, median_time_past: u32) -> Self {
        Self {
            height,
            median_time_past,
            genesis_height: MAINNET_GENESIS_HEIGHT,
            csv_height: MAINNET_CSV_HEIGHT,
            next_block_time: None,
        }
    }

    /// Sets the network's Genesis activation height, read by the default
    /// verification doors.
    #[must_use]
    pub const fn with_genesis_height(mut self, genesis_height: u32) -> Self {
        self.genesis_height = genesis_height;
        self
    }

    /// Sets the network's CSV activation height.
    #[must_use]
    pub const fn with_csv_height(mut self, csv_height: u32) -> Self {
        self.csv_height = csv_height;
        self
    }

    /// Sets the candidate block's time, read only for a time lock judged
    /// before CSV activation.
    #[must_use]
    pub const fn with_next_block_time(mut self, next_block_time: u32) -> Self {
        self.next_block_time = Some(next_block_time);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_takes_mainnets_genesis_and_csv_heights() {
        let tip = ChainTip::new(900_000, 1_700_000_000);
        assert_eq!(
            tip.genesis_height,
            crate::block::ChainParams::mainnet().genesis_height
        );
        assert_eq!(tip.genesis_height, MAINNET_GENESIS_HEIGHT);
        assert_eq!(tip.csv_height, MAINNET_CSV_HEIGHT);
    }
}

//! The block subsidy: `GetBlockSubsidy`, bitcoin-sv@6504a3af
//! `src/validation.cpp:2252-2263` (#1845).

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::ChainParams;

/// `50 * COIN` in satoshis (src/validation.cpp:2259, src/amount.h:115).
const FIRST_SUBSIDY: u64 = 50 * 100_000_000;

/// `GetBlockSubsidy` (src/validation.cpp:2252-2263): the satoshis a block at
/// `height` creates, before its fees.
///
/// 50 coins, halved every [`ChainParams::subsidy_halving_interval`] blocks
/// and rounded down; 0 from the 64th halving. An interval of 0, where the
/// node divides by zero, answers 0.
/// ```
/// use bsv_rs::block::{block_subsidy, ChainParams};
/// let main = ChainParams::main();
/// assert_eq!(block_subsidy(209_999, &main), 5_000_000_000);
/// assert_eq!(block_subsidy(210_000, &main), 2_500_000_000);
/// ```
#[must_use]
pub fn block_subsidy(height: u32, params: &ChainParams) -> u64 {
    height
        .checked_div(params.subsidy_halving_interval)
        // no answer from a shift of 64, the width of the amount
        .and_then(|halvings| FIRST_SUBSIDY.checked_shr(halvings))
        .unwrap_or(0)
}

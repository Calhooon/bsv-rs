#![cfg(test)]
//! #1165: the global store's token merge (`token_spends::merge_beef`, the
//! BEEFs of the tokens a `set` or `remove` spends) folds the proofs of one
//! block across the tokens in one pass: four times the tokens cost about four
//! times the work, where a loop of `Beef::merge_beef` re-combined each token's
//! proof into the growing compound (re-walking its root and re-trimming it
//! each time) and cost sixteen. The work is the merkle pairs hashed, a count
//! no host or load moves; the bound, eight, sits between four and sixteen.
//! Red on the loop.
#![allow(clippy::unwrap_used, clippy::expect_used)] // #134: test code: a failed unwrap is the test failing

use super::token_spends::merge_beef;
use crate::transaction::beef::proof_merge_tests::same_block_source_beefs;
use crate::transaction::pairs_hashed;
use crate::util::growth_tests::assert_count_grows_within;

#[test]
fn the_token_merge_is_linear_in_the_token_count() {
    let pairs = |k: usize| -> u64 {
        let tokens: Vec<Vec<u8>> = same_block_source_beefs(k)
            .into_iter()
            .map(|mut b| b.to_binary().unwrap())
            .collect();
        let before = pairs_hashed();
        assert_ne!(
            merge_beef(tokens.iter().map(Vec::as_slice)).unwrap(),
            <[u8; 0]>::default()
        );
        pairs_hashed() - before
    };
    assert_count_grows_within(
        "the token merge, merkle pairs hashed at 512 and 2,048 one-block tokens",
        4,
        8,
        (pairs(512), pairs(2048)),
    );
}

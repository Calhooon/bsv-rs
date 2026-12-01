#![cfg(test)]
//! #1165: the global store's token merge (`token_spends::merge_beef`, the
//! BEEFs of the tokens a `set` or `remove` spends) folds the proofs of one
//! block across the tokens in one pass: four times the tokens cost about four
//! times the time, where a loop of `Beef::merge_beef` re-combined each token's
//! proof into the growing compound (re-trimming it each time) and cost
//! sixteen. The bound, eight, sits between them; the least of five timings
//! absorbs a spike. Red on the loop.
#![allow(clippy::unwrap_used, clippy::expect_used)] // #134: test code: a failed unwrap is the test failing

use super::token_spends::merge_beef;
use crate::transaction::beef::proof_merge_tests::same_block_source_beefs;

#[test]
fn the_token_merge_is_linear_in_the_token_count() {
    let written = |k: usize| -> Vec<Vec<u8>> {
        same_block_source_beefs(k)
            .into_iter()
            .map(|mut b| b.to_binary().unwrap())
            .collect()
    };
    let time = |tokens: &[Vec<u8>]| {
        let run = || merge_beef(tokens.iter().map(Vec::as_slice)).unwrap().len();
        assert!(run() > 0);
        (0..5)
            .map(|_| {
                let started = std::time::Instant::now();
                assert!(run() > 0);
                started.elapsed()
            })
            .min()
            .unwrap()
    };
    let (small, big) = (written(512), written(2048));
    let (t_small, t_big) = (time(&small), time(&big));
    let ratio = t_big.as_secs_f64() / t_small.as_secs_f64().max(1e-9);
    assert!(
        ratio <= 8.0,
        "four times the tokens: {t_small:?} then {t_big:?}, ratio {ratio:.1} (linear ~4, quadratic ~16)"
    );
}

# #514, step L3: the sweep that set the transform's thresholds

The record of the sweep of [the design's section 3.5](design-514-large-form.md) for its step L3,
the transform multiply on 64-bit pointers (`src/primitives/number/large/ntt.rs`). A threshold is
a choice of speed, never of an answer: the residue checks and property tests of
`src/primitives/number/large/ntt_tests.rs` and `mul_tests.rs` run the transform and the rungs
below it at the thresholds and one limb either side whatever value they take. No figure here is
a claim of this crate's speed.

## The run

- **The commit.** The step's own tree, on `aca2cba8` (step L2); the sweep is the ignored test
  `sweep_514_l3` of `src/primitives/number/large/ntt_tests.rs`, run in a release build:
  `cargo test --release --lib --features "full,a8-numbers" sweep_514_l3 -- --ignored --nocapture`.
  Four runs: three on the tree before its levels and its products were shared between their
  forms (which read the products' threshold at the same length), and the one below, on the
  final tree.
- **The host and the target.** An Apple M1 Max (10 cores), `aarch64-apple-darwin`, 64-bit limbs,
  rustc 1.95.0. The host was not quiet: other builds ran beside the sweep, the one-minute load
  between 10 and 19 during the run below (the product's cell at 320 limbs on attempt 1,
  1.707, is a reading of that spike: 0.673 on the second). The section allows the sweep on a loaded host;
  **every threshold here is provisional**, to be read again on the quiet host before the switch.
- **The method.** Each cell is the least of seven timed rounds of a loop of the operation; the
  ratio is the rungs' time (the basecase and Karatsuba of step L2, `mag_mul`, `mag_sqr`) over the
  transform's (`mag_mul_ntt`) on the same operands, above 1 where the transform wins. The whole
  sweep run twice (the two attempts). A threshold is the least swept length where the transform
  won on both attempts.
- **The clock since.** The figures below were taken with one side's rounds and then the other's.
  The sweep now times the two sides through `util::growth_tests::least_time_ratio`: one untimed
  run of each, then the rounds alternated, the least of each side kept, so a slow stretch of the
  host reaches both sides alike.
- **32-bit pointers.** Not swept: the transform is built on 64-bit pointers alone (step L4 builds
  the 32-bit one); there a product at the thresholds' bytes crosses the bridge.

## The rungs against the transform

Random operands; a product of two operands of `n` limbs, the square of one, and a product of
`4n` limbs by `n`.

| shorter `n` limbs | product, 1 | product, 2 | square, 1 | square, 2 | `4n` by `n`, 1 | `4n` by `n`, 2 |
|---|---|---|---|---|---|---|
| 128 | 0.356 | 0.354 | 0.269 | 0.255 | 0.651 | 0.674 |
| 192 | 0.463 | 0.465 | 0.424 | 0.419 | 0.643 | 0.642 |
| 256 | 0.652 | 0.664 | 0.582 | 0.567 | 1.169 | 1.166 |
| 320 | 1.707 | 0.673 | 0.645 | 0.644 | 1.018 | 1.020 |
| 384 | 0.914 | 0.915 | 0.892 | 0.894 | 0.994 | 1.002 |
| 448 | 0.810 | 0.802 | 0.779 | 0.775 | 1.421 | 1.392 |
| 512 | 1.008 | 1.003 | 0.923 | 0.903 | 1.833 | 1.800 |
| 640 | 1.160 | 1.159 | 1.173 | 1.170 | 1.494 | 1.501 |
| 768 | 0.728 | 0.723 | 0.999 | 0.992 | 1.487 | 1.486 |
| 1024 | 1.520 | 1.496 | 1.426 | 1.405 | 2.753 | 2.763 |
| 1536 | 1.012 | 1.086 | 1.509 | 1.486 | 2.172 | 2.178 |
| 2048 | 2.200 | 2.197 | 2.080 | 2.060 | 4.209 | 4.098 |

So `MUL_NTT_THRESHOLD` is **512** limbs of the shorter operand (the least length where the
product won on both attempts, by less than one percent; 448 lost on both), and `SQR_NTT_THRESHOLD` **640** limbs (512 lost
on both attempts for the square). Between 640 and 1024 the product at 768 limbs lost on both
attempts: two operands of 768 limbs make 1535 coefficients, past 1024 by more than the peel and
more than packing folds in at that length, so the transform runs at 2048 coefficients, the
power-of-two step section 1.1's items 1 and 2 remove only near a power of two. The design's item 3
(a truncated transform) is the measured remedy for that step and is not built by this step. The
product of `4n` by `n` (the block form) wins from 256 limbs on both attempts; it takes the
products' threshold.

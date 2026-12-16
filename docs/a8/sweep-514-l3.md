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

## Read again by instructions

The hosted counts judge a speed change by instructions retired, each row's routine counted once
in a process of its own (`docs/SPEED-LOOP.md`, "The rule"). Run 49586971211 of
`speed-stage1.yml` read the engine behind its flag against `num-bigint` on one tree (a record,
no entry's verdict): the product of two 4 KiB operands, 512 limbs and so at the threshold above,
2,603,315 against 1,065,345, and of two 16 KiB operands 10,303,738 against 8,522,409. Two causes:
the routine's one call built the twiddle tables, each entry by two 128-bit divisions and each
level's root by a power, and at 512 limbs the transform reads more instructions than the rungs
even with its tables built.

The tables are now built with no division an entry: each power by Shoup's product with the
level's root, each quotient by Barrett's estimate (`shoup_quick` in
`src/primitives/number/large/ntt/field.rs`), the inverse table read from the forward one
(`w^-j = p - w^(h - j)`, its quotient the complement), and each prime's roots and inverse scales
tabulated by the compiler; every entry is the one the division gave
(`src/primitives/number/large/ntt_tables_tests.rs`).

Then the thresholds were read again by instructions: an Apple M1 Max, `aarch64-apple-darwin`,
rustc 1.100.1, the crate built with one codegen unit and linked by a program outside the tree
that counts instructions retired (`proc_pid_rusage`, `ri_instructions`) around one call of
`BigNumber`'s multiply, on a thread of its own in a warm process, so the call builds the tables
as the hosted count's does; operands as the bench rows build them (`benches/support/number_operands.rs`).
Each cell is the least of three such calls in a process (their spread under one percent). The
rungs' column is a build whose transform thresholds were lifted out of reach; the transform's is
the build with the threshold above, so its squares under 640 limbs are the rungs'.

| shorter `n` limbs | product, `num-bigint` | product, rungs | product, transform | square, `num-bigint` | square, rungs | square, transform |
|---|---|---|---|---|---|---|
| 512 | 1,340,454 | 1,258,758 | 1,689,649 | 1,341,252 | 887,629 | (rungs) |
| 640 | 1,862,772 | 1,773,144 | 1,868,863 | 1,862,197 | 1,260,779 | 1,369,896 |
| 768 | 2,372,521 | 2,374,423 | 3,837,155 | 2,383,619 | 1,696,173 | 2,404,198 |
| 896 | 2,928,816 | 3,061,266 | 3,460,331 | 2,927,155 | 2,213,286 | 2,458,630 |
| 1024 | 3,584,598 | 3,837,229 | 3,535,062 | 3,595,717 | 2,709,594 | 2,513,011 |
| 1280 | 5,322,861 | 5,390,717 | 3,766,932 | 5,369,731 | 3,842,859 | 2,696,624 |
| 1536 | 6,912,818 | 7,209,866 | 8,027,830 | 6,945,239 | 5,162,037 | 5,014,154 |
| 1792 | 8,531,261 | 9,285,697 | 7,233,886 | 8,618,846 | 6,725,489 | 5,123,018 |
| 2048 | 10,622,528 | 11,618,148 | 7,369,620 | 10,645,085 | 8,230,821 | 5,231,836 |

So on 64-bit pointers `MUL_NTT_THRESHOLD` and `SQR_NTT_THRESHOLD` are **1024** limbs: the least
length from which the transform reads fewer instructions than the rungs at every length swept but
the product at 1536, whose two operands pass 2048 coefficients by more than packing and the peel
fold in (the power-of-two step above; there both forms read above `num-bigint`). A length
of 640 to 1023 limbs now takes the rungs. The 32-bit thresholds are unchanged: their sweep is
step L4's, and no hosted count reads a 32-bit build.

The instruction counts of this host are of another instruction set than the hosted runners'
(`x86_64`), the same question: the hosted counts decide. A threshold is a choice of speed, never
of an answer: the tests of `mul_tests.rs`, `mul_threshold_tests.rs`, `div_tests.rs`,
`powers_tests.rs` and `differential_tests.rs` run the rungs and the transform at the thresholds
and one limb either side whatever value they take.

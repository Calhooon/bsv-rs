# #514, step L2: the sweep that set the multiply's thresholds

The record of the sweep of [the design's section 3.5](design-514-large-form.md) for its step L2,
the multiply below the transform (`src/primitives/number/large/mul.rs`). A threshold is a choice
of speed, never of an answer: the property tests of `src/primitives/number/large/mul_tests.rs`
run each rung at the threshold and one limb either side whatever value it takes. No figure here
is a claim of this crate's speed.

## The run

- **The commit.** The step's own tree as it stood over step L1 before that step landed (step L1
  is `64f93087` on `main`; `mul.rs` is byte for byte the file the sweep measured); the sweep is the ignored test
  `sweep_514_l2` of `src/primitives/number/large/mul_tests.rs`, run in a release build:
  `cargo test --release --lib --features "full,a8-numbers" sweep_514_l2 -- --ignored --nocapture`.
  Two earlier runs of the same sweep, on the tree before its helpers were shared and with the
  thresholds at 24 and 32 and then at the values below, read the same thresholds.
- **The host and the target.** An Apple M1 Max (10 cores), `aarch64-apple-darwin`, 64-bit limbs,
  rustc 1.95.0. The host was not quiet: other builds ran beside the sweep, the one-minute load
  about 11 (between 11 and 20 over the three runs). The section allows the sweep on a loaded host;
  **every threshold here is provisional**, to be read again on the quiet host and on wasm32 under
  Node (the design's U2 and U4) before the switch.
- **The method.** Each cell is the least of seven timed rounds of a loop of the operation, in
  nanoseconds a product; the whole sweep run twice (the two attempts). A threshold is the least
  length, in steps of four limbs, where the upper rung won on both attempts.
- **32-bit limbs.** Not swept: the 32-bit thresholds are the 64-bit ones doubled (the same
  operand bytes), until the sweep runs there.

## The basecase against one Karatsuba level

Balanced products and squares of `n` limbs; one Karatsuba level whose three products (or half
squares) are the basecase, against the basecase alone (the rungs called directly, so the tree's
thresholds do not enter). The ratio is the basecase's time over Karatsuba's (above 1, Karatsuba
wins).

| `n` limbs | product, attempt 1 | product, attempt 2 | square, attempt 1 | square, attempt 2 |
|---|---|---|---|---|
| 8 | 0.815 | 0.617 | 0.547 | 0.541 |
| 12 | 0.621 | 0.608 | 0.641 | 0.637 |
| 16 | 0.756 | 0.778 | 0.647 | 0.649 |
| 20 | 0.703 | 0.705 | 0.780 | 0.777 |
| 24 | 0.839 | 0.842 | 0.764 | 0.778 |
| 28 | 0.885 | 0.897 | 0.791 | 0.792 |
| 32 | 0.998 | 0.992 | 0.821 | 0.823 |
| 36 | 1.234 | 1.233 | 0.854 | 0.856 |
| 40 | 1.258 | 1.261 | 0.890 | 0.890 |
| 44 | 1.277 | 1.282 | 0.932 | 0.926 |
| 48 | 1.299 | 1.295 | 1.004 | 0.989 |
| 52 | 1.304 | 1.302 | 1.052 | 1.047 |
| 56 | 1.313 | 1.312 | 1.096 | 1.088 |
| 60 | 1.318 | 1.322 | 1.112 | 1.114 |
| 64 | 1.323 | 1.314 | 1.142 | 1.136 |
| 68 | 1.311 | 1.317 | 1.163 | 1.161 |
| 72 | 1.197 | 1.204 | 1.182 | 1.181 |
| 76 | 1.318 | 1.338 | 1.199 | 1.198 |
| 80 | 1.295 | 1.325 | 1.215 | 1.209 |
| 84 | 1.279 | 1.291 | 1.216 | 1.231 |
| 88 | 1.308 | 1.314 | 1.224 | 1.235 |
| 92 | 1.313 | 1.315 | 1.232 | 1.240 |
| 96 | 1.231 | 1.311 | 1.222 | 1.241 |

So `MUL_KARATSUBA_THRESHOLD` is **36** limbs of the shorter operand (32 lost on both attempts,
0.998 and 0.992; 36 won on both, 1.234 and 1.233) and
`SQR_KARATSUBA_THRESHOLD` is **52** limbs (48 did not win on both, 1.004 and 0.989;
52 won on both, 1.052 and 1.047).

## The ladder against `num-bigint`, and Toom-3

With 36 and 52 in the tree, the whole multiply below the transform (`mag_mul`, `mag_sqr`) against
`num-bigint` 0.4.8's product of the same operands, whose basecase runs to 32 limbs, its Karatsuba
to 256 and its Toom-3 past 256. The ratio is `num-bigint`'s time over this engine's (above 1, the
engine is faster); `unbal` multiplies `n` limbs by `n / 4`. Rows past 511 limbs are past the
rungs (a product whose shorter operand reaches `MUL_NTT_THRESHOLD` crosses the bridge) and are
read for the record alone.

| `n` limbs | `mul`, 1 | `mul`, 2 | `sqr`, 1 | `sqr`, 2 | `unbal`, 1 | `unbal`, 2 |
|---|---|---|---|---|---|---|
| 64 | 1.056 | 1.136 | 1.664 | 1.669 | 1.027 | 1.034 |
| 128 | 1.089 | 1.088 | 1.685 | 1.688 | 1.006 | 1.023 |
| 192 | 1.147 | 1.137 | 1.596 | 1.590 | 1.028 | 1.065 |
| 256 | 1.119 | 1.100 | 1.687 | 1.683 | 1.060 | 1.031 |
| 320 | 1.146 | 1.159 | 1.556 | 1.575 | 1.106 | 1.102 |
| 384 | 1.147 | 1.154 | 1.562 | 1.555 | 1.099 | 1.077 |
| 448 | 1.076 | 1.070 | 1.557 | 1.595 | 1.056 | 1.072 |
| 512 | 1.006 | 0.999 | 1.527 | 1.516 | 1.080 | 1.051 |
| 640 | 1.133 | 1.127 | 1.544 | 1.532 | 1.149 | 1.149 |
| 768 | 1.040 | 1.040 | 1.420 | 1.417 | 1.126 | 1.134 |
| 1024 | 0.959 | 0.948 | 1.448 | 1.418 | 1.086 | 1.098 |

**Toom-3 is not kept.** Its window would lie where Karatsuba loses to a Toom-3 below the
transform's threshold. From 256 to 448 limbs, where `num-bigint` runs its own Toom-3, this
engine's Karatsuba is 1.070 to 1.159 times as fast on both attempts, and at 512
limbs, one limb past the rungs' last length, level (1.006 and 0.999). No window
is left below 4 KiB for a Toom-3 rung to earn its place natively; on wasm32 the question is the
design's U2 and stays open there.

**`MUL_NTT_THRESHOLD`** stays at 4 KiB of operand (512 limbs of 64 bits), the design's native
crossover of the prototypes' transform: the step L3 sets it by its own sweep against the
transform it builds.

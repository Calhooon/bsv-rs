# #514, step L4: the sweep that set the 32-bit transform's thresholds

The record of the sweep of [the design's section 3.5](design-514-large-form.md) for its step L4,
the transform multiply on 32-bit pointers (`src/primitives/number/large/ntt32.rs`). A threshold
is a choice of speed, never of an answer: the residue checks and property tests of
`src/primitives/number/large/ntt32_tests.rs` and `mul_tests.rs` run the transform and the rungs
below it at the thresholds and one limb either side whatever value they take. No figure here is
a claim of this crate's speed.

## The run

- **The commit.** The step's own tree, on `5a9e3dfa` (step L3); the sweep is the ignored test
  `sweep_514_l4` of `src/primitives/number/large/ntt32_tests.rs`, built on 32-bit pointers alone.
- **The target.** `wasm32-wasip1` in a release build (rustc 1.100.1), 32-bit limbs, the test
  binary run under Node v23.10.0 through `node:wasi`. The arithmetic is wasm32's own, the same
  instructions `wasm32-unknown-unknown` compiles to; that target has no test harness.
- **The host.** An Apple M1 Max (10 cores), not quiet: other builds ran beside the sweep, the
  one-minute load about 6. The section allows the sweep on a loaded host; **every threshold here
  is provisional**, to be read again on the quiet host before the switch.
- **The method.** As [step L3's](sweep-514-l3.md): each cell the least of seven timed rounds of a
  loop of the operation, the ratio the rungs' time over the transform's on the same operands,
  above 1 where the transform wins; the whole sweep run twice (the two attempts). A threshold is
  the least swept length where the transform won on both attempts.
- **The clock since.** The figures below were taken with one side's rounds and then the other's.
  The sweep now times the two sides through `util::growth_tests::least_time_ratio`: one untimed
  run of each, then the rounds alternated, the least of each side kept, so a slow stretch of the
  host reaches both sides alike.
- **A native 32-bit target** (i686) is not swept here. It takes the same thresholds.

## The rungs against the transform

Random operands; a product of two operands of `n` limbs, the square of one, and a product of
`4n` limbs by `n`.

| shorter `n` limbs | product, 1 | product, 2 | square, 1 | square, 2 | `4n` by `n`, 1 | `4n` by `n`, 2 |
|---|---|---|---|---|---|---|
| 256 | 0.946 | 0.994 | 0.777 | 0.757 | 1.565 | 1.619 |
| 384 | 0.732 | 0.727 | 0.871 | 0.874 | 1.605 | 1.671 |
| 512 | 1.490 | 1.356 | 1.185 | 1.204 | 2.466 | 2.432 |
| 640 | 1.541 | 1.503 | 1.330 | 1.409 | 2.057 | 1.905 |
| 768 | 1.077 | 1.077 | 1.242 | 1.292 | 2.382 | 2.425 |
| 896 | 1.659 | 1.658 | 1.415 | 1.404 | 2.800 | 2.921 |
| 1024 | 2.117 | 2.035 | 1.667 | 1.732 | 2.759 | 2.721 |
| 1152 | 1.948 | 1.928 | 1.793 | 1.820 | 2.352 | 2.400 |
| 1280 | 2.331 | 2.334 | 2.266 | 2.203 | 3.178 | 3.159 |
| 1536 | 1.578 | 1.498 | 1.843 | 1.852 | 3.199 | 3.496 |
| 1792 | 2.480 | 2.223 | 1.921 | 2.036 | 4.268 | 4.349 |
| 2048 | 3.020 | 3.017 | 2.422 | 2.506 | 3.682 | 3.928 |
| 3072 | 2.266 | 2.269 | 2.727 | 2.708 | 4.811 | 4.881 |
| 4096 | 4.114 | 4.373 | 3.696 | 3.659 | 5.513 | 5.744 |

So on 32-bit pointers `MUL_NTT_THRESHOLD` is **512** limbs of the shorter operand, 2 KiB (384 lost
on both attempts), and `SQR_NTT_THRESHOLD` **512** limbs (384 lost on both for the square). In
limbs the product's threshold is the one 64-bit pointers read; in bytes it is half. The product of
`4n` by `n` wins from 256 limbs on both attempts; it takes the products' threshold. The product at
768 limbs wins by the least (1.077 on both): 1,535 coefficients pass 1,024 by more than the peel
and more than packing folds in at that length, the step [step L3's record](sweep-514-l3.md)
describes.

Karatsuba's thresholds on 32-bit limbs stay those of step L2, twice the 64-bit figures and unswept.

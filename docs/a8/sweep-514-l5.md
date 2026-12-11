# #514, step L5: the sweep that set the divide's threshold

The record of the sweep of [the design's section 3.5](design-514-large-form.md) for the part of its
step L5 built over the multiply below the transform: the schoolbook basecase and the recursive
division (`src/primitives/number/large/div.rs`). A threshold is a choice of speed, never of an
answer: the property tests of `src/primitives/number/large/div_tests.rs` run each rung at the
threshold and one limb either side whatever value it takes. No figure here is a claim of this
crate's speed.

## The run

- **The commit.** The step's own tree, on `aca2cba8` (step L2); the sweep is the ignored test
  `sweep_514_l5` of `src/primitives/number/large/div_tests.rs`, run in a release build:
  `cargo test --release --lib --features "full,a8-numbers" sweep_514_l5 -- --ignored --nocapture`.
  It ran twice, with the threshold at 64 and then at the value below; the two runs' readings of one
  level are both in the table, as that reading does not depend on the threshold.
- **The host and the target.** An Apple M1 Max (10 cores), `aarch64-apple-darwin`, 64-bit limbs,
  rustc 1.95.0. The host was not quiet: other builds ran beside the sweep, the one-minute load
  between 18 and 27. The section allows the sweep on a loaded host; **the threshold is
  provisional**, to be read again on the quiet host and on wasm32 under Node (the design's U2 and
  U4) before the switch.
- **The method.** Each cell is the least of seven timed rounds of a loop of the operation, in
  nanoseconds a divide; the whole sweep run twice (the two attempts).
- **The clock since.** The figures below were taken with one side's rounds and then the other's.
  The sweep now times the two sides through `util::growth_tests::least_time_ratio`: one untimed
  run of each, then the rounds alternated, the least of each side kept, so a slow stretch of the
  host reaches both sides alike.
- **32-bit limbs.** Not swept: the 32-bit threshold is the 64-bit one doubled (the same operand
  bytes), until the sweep runs there.

## The basecase against one level of the recursion

A quotient of `n` limbs by a divisor of `n`; one level of the recursion, whose two divisions (of
`n / 2` limbs by the divisor's top half) are the basecase, against the basecase alone. The ratio is
the basecase's time over the recursion's (above 1, the recursion wins).

| `n` limbs | run 1, attempt 1 | run 1, attempt 2 | run 2, attempt 1 | run 2, attempt 2 |
|---|---|---|---|---|
| 16 | 0.907 | 0.884 | 0.919 | 0.885 |
| 24 | 1.008 | 1.025 | 1.006 | 1.021 |
| 32 | 1.047 | 1.034 | 1.052 | 1.036 |
| 40 | 1.122 | 1.118 | 1.142 | 1.119 |
| 48 | 1.059 | 1.126 | 1.061 | 1.121 |
| 56 | 1.103 | 1.076 | 1.098 | 1.072 |
| 64 | 1.102 | 1.068 | 1.102 | 1.067 |
| 72 | 1.237 | 1.148 | 1.194 | 1.149 |
| 80 | 1.170 | 1.164 | 1.170 | 1.165 |
| 88 | 1.191 | 1.154 | 1.193 | 1.207 |
| 96 | 1.191 | 1.169 | 1.193 | 1.173 |
| 104 | 1.224 | 1.226 | 1.229 | 1.186 |
| 112 | 1.196 | 1.349 | 1.197 | 1.192 |
| 120 | 1.222 | 1.264 | 1.221 | 1.230 |
| 128 | 1.232 | 1.194 | 1.234 | 1.193 |

So `DIV_DC_THRESHOLD` is **40** limbs of the quotient block and of the divisor: the recursion lost
at 16 on every attempt; at 24 and 32 it won by a few hundredths at most, a margin a loaded host does
not read; from 40 up it won every attempt.

## The ladder against `num-bigint`

With 40 in the tree, the whole divide (`mag_divrem`, the quotient and the remainder together, on
copies of its operands) against `num-bigint` 0.4.8's quotient of the same operands. The ratio is
`num-bigint`'s time over this engine's (above 1, the engine is faster); the columns are the
quotient's length beside a divisor of `n` limbs: `n`, four times `n` and a quarter of `n`. Rows
whose quotient and divisor both reach `DIV_NEWTON_THRESHOLD` (2,048 limbs of 64 bits) are past the
rungs, as a divide there crosses the bridge, and are read for the record alone.

| `n` limbs | `n`, 1 | `n`, 2 | `4n`, 1 | `4n`, 2 | `n/4`, 1 | `n/4`, 2 |
|---|---|---|---|---|---|---|
| 2 | 0.948 | 0.698 | 0.978 | 1.062 | none | none |
| 4 | 1.297 | 0.740 | 1.080 | 1.178 | 1.439 | 0.707 |
| 8 | 1.185 | 0.841 | 0.996 | 1.076 | 1.268 | 1.313 |
| 16 | 1.118 | 0.989 | 1.038 | 1.020 | 0.932 | 0.943 |
| 32 | 1.012 | 1.100 | 1.066 | 1.058 | 1.203 | 1.059 |
| 64 | 1.199 | 1.182 | 1.176 | 1.179 | 1.008 | 1.086 |
| 128 | 1.263 | 1.296 | 1.245 | 1.251 | 1.076 | 1.121 |
| 256 | 1.234 | 1.237 | 1.313 | 1.195 | 1.232 | 1.346 |
| 512 | 1.219 | 1.204 | 1.205 | 1.269 | 1.200 | 1.205 |
| 1024 | 1.140 | 1.139 | 1.123 | 1.162 | 1.176 | 1.167 |
| 2048 | 1.115 | 1.074 | 1.094 | 1.072 | 1.203 | 1.101 |
| 4096 | 1.024 | 1.023 | 1.018 | 1.029 | 1.047 | 1.090 |

From 32 limbs up no row reads below 1 on either attempt. Below it the readings lie on both sides of
1 and part between the attempts: a divide of a few limbs is mostly its buffers, and the quiet host
reads those rows before the switch.

**`DIV_NEWTON_THRESHOLD`** stays at 16 KiB of the quotient and of the divisor, the design's native
crossover of the prototypes' Newton division: the rung over the transform sets it by its own sweep.

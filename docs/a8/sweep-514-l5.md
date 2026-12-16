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
whose quotient and divisor both reach 2,048 limbs of 64 bits (`DIV_NEWTON_THRESHOLD` when this
table was read) were past the rungs then, a divide there crossing the bridge at that time, and are
read for the record alone.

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

## The top rung

Newton's reciprocal and Barrett's quotient (`src/primitives/number/large/div/newton.rs`) against
the recursive division and against `num-bigint` 0.4.8, by the ignored test `sweep_514_l5_top`:

```sh
cargo test --release --lib --features "full,a8-numbers" sweep_514_l5_top -- --ignored --nocapture
```

rustc 1.100.1, the same host under the same load (a load average near 8), 64-bit limbs, two
attempts. A balanced divide: a dividend of `2n` limbs over a divisor of `n`, the quotient and the
remainder together. The recursive column holds the recursive division at every length (at 4,094
limbs one level of it written out over its halves); the top rung's column holds Newton and Barrett
at every length. Each cell is the two attempts' readings, the lesser and the greater, in
microseconds; a length the column was not read at is `none`.

| `n` limbs | recursive | top rung | `num-bigint` |
|---|---|---|---|
| 256 | 60 | 116 to 141 | 73 to 80 |
| 512 | 185 | 342 to 389 | 220 |
| 1024 | 558 | 833 to 956 | 630 |
| 1536 | 1,000 to 1,020 | 1,840 to 2,130 | 1,250 |
| 2046 | 1,670 to 1,700 | 1,780 to 2,500 | 1,800 |
| 2048 | 1,710 | 1,890 to 2,040 | 1,890 to 1,970 |
| 3072 | 3,050 to 3,080 | 4,190 to 5,000 | 3,560 to 3,870 |
| 4094 | 5,120 to 5,220 | 3,790 to 4,900 | 5,060 to 5,280 |
| 8192 | none | 8,700 to 8,900 | 15,000 to 15,300 |
| 32768 | none | 44,000 to 49,000 | 123,000 to 139,000 |

The top rung loses to the recursive division on both attempts at every length to 3,072 limbs and
reads under it on both at 4,094; from 8,192 it is well under `num-bigint`. The reciprocal's base
(the length below which the reciprocal is one recursive division of all ones) was read at 256, 512,
1,024 and 2,048 limbs: the three shorter ones read alike, and 2,048 slower just above it.

**`DIV_NEWTON_THRESHOLD`** is 32 KiB of the quotient and of the divisor (4,096 limbs of 64 bits,
8,192 of 32). The step's earlier part held 16 KiB, the length where the prototypes' Newton division
passed `num-bigint`; this engine's recursive division is ahead of both there, so the top rung
starts where it passes the recursive division. **`RECIPROCAL_BASE`** is an eighth of it, 4 KiB.
Both are provisional: the host was not quiet, and the sweep read 64-bit limbs alone (the 32-bit
figures are the same bytes until a sweep runs there). The quiet host reads them before the switch.

## Read again by instructions

The threshold above was read by the clock on a loaded host. It was read again by instructions
retired, which a busy host does not move: the count harness of the speed loop (`docs/SPEED-LOOP.md`)
built once with the recursion on from the threshold under test and once with it never taken, each
reading the mean of a divide of `2n` limbs by `n` through `BigNumber`'s door, on an Apple M1 Max,
`aarch64-apple-darwin`, rustc 1.100.1.

| `n` limbs | the recursion | the basecase alone |
|---|---|---|
| 60 | 62,057 | 60,955 |
| 64 | 68,905 | 68,217 |
| 66 | 73,731 | 71,933 |
| 67 | 73,179 | 74,062 |
| 68 | 76,275 | 75,884 |
| 70 | 80,226 | 80,034 |
| 72 | 80,713 | 84,109 |
| 76 | 88,325 | 92,797 |
| 80 | 99,978 | 101,665 |

So `DIV_DC_THRESHOLD` is **72** limbs: from 72 the recursion costs less than the basecase at every
length read, and below it at every length read but 67 it costs as much or more (at 67 it reads 883
instructions fewer, 1.2 percent, between two lengths where it costs more). From 256 limbs up the counts read the same
with the threshold at 40, 64 or 96. Below 72 the basecase also keeps a quotient of up to 512 bytes
to three heap blocks, as `num-bigint`'s schoolbook does; the recursion took a fourth. On x86_64 the
two forms share their inner loops (the multiply's row and the carries the recursion adds), each
cheaper there by a like share, so the same crossing is taken; the 32-bit threshold stays the same
bytes, 144 limbs.

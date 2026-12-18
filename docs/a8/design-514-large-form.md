# #514: the large form of the crate's integer, this crate's own engine (the design of the issue's fourth pull request)

Written from `origin/main` at `df5468b6`. The type `Int` and its small form are on the line
(#1422), behind the unstable feature `a8-numbers`, with today's engine (`num-bigint`'s
`BigInt`) behind one seam, `src/primitives/number/large.rs`. This page is the design of the
issue's fourth pull request: the large form's own engine, written in this crate, the best known
algorithm at each operand size, proven against today's engine as its oracle. It changes no line
of `src/`, no test and no bench; nothing a caller sees changes, and no figure here is a claim of
this crate's speed (a claim is an entry of [`docs/SPEED-LOOP.md`](../SPEED-LOOP.md), read by the
hosted counts).

The direction this page proposes: the large form becomes this crate's own engine, not the
adoption of one crate. The issue's order leaves whether the top rungs are written here or taken
from a dependency to design reads at this step; the reads of this page are those reads. The
measurements point to this crate's own engine, and the choice stands when the reads accept this
page. Two measurements on this crate's own workload are the evidence this page gives them:

- **The engines measured** (2026-12-08): every published engine that may or may not ship
  (`num-bigint` 0.4.8 and 0.5.1, `dashu-int` 0.6.3, `ibig` 0.3.6, `malachite-nz` 0.15.0,
  `rust-mp` 0.4.0, `libbeef` 0.2.0, `astro-float` 0.9.6 and GMP through `rug` 1.30.0) on the
  bench rows' operands (xorshift bytes from the rows' two seeds, top byte `0x40`, the script's
  little-endian encoding), every result compared with `num-bigint`'s byte for byte (292 cells,
  0 differ). Cited below as **the engines' record**,
  [`measurement-514-engines.md`](measurement-514-engines.md).
- **The safe-Rust prototypes** (2026-12-08): three transforms and a division written in safe
  Rust under `#![forbid(unsafe_code)]`, every large buffer reserved fallibly, measured by the
  same method in the same rounds as two of the engines (900 timed results, 0 differ; every
  wasm32 result's digest equal to `num-bigint`'s). Cited below as **the prototypes' record**,
  [`measurement-514-prototypes.md`](measurement-514-prototypes.md).

Both were taken on one arm64 host that was never quiet (load 5 to 46 during the prototypes'
runs). A cell is the least of five interleaved rounds; a ratio is `num-bigint`
0.4.8's least in the same process over the engine's (above 1 is faster). The ratios are taken in
the same rounds and are what this page reads; an absolute time here is a direction, never a
figure for the record. Both records are kept beside this page, their tables and their method as
measured: every figure with a unit on this page is copied from one of them, and
`tests/arch_design_514_figures.rs` holds the page to them (each measured figure to the cell of the
record it is copied from, its table, row and column, so a figure changed on the page, or moved to
another cell's value, fails it). The arithmetic of section 3.3's bound is computed on the page from
the primes it names, not measured, and the test computes it again.

## The goal, in one paragraph

Under `a8-numbers`, every operation the interpreter asks of a number outside the small form
runs on this crate's own code: a schoolbook basecase, a Karatsuba rung, a transform above a
measured threshold, a division that rides the multiply, the conversions in and out. Every answer
is `num-bigint`'s, bit for bit; every large buffer is reserved fallibly before it is written, so a
refusal is a decline and never an abort; the memory each rung holds is measured and is what the
interpreter's budget charges; no `unsafe`; `wasm32-unknown-unknown` on one thread is a target in
its own right, with its own transform. `num-bigint` stays, as the oracle, a dev-dependency after
the switch (the fifth pull request, not this one).

## What the engine is asked today

The seam (`large.rs`) and its callers in `src/primitives/number/mod.rs` ask exactly this of the
large form; the engine provides each, and nothing more:

| Operation | Called from | Size class it meets | Rung needed |
|---|---|---|---|
| `a + b`, `a - b` | `Int::try_add`, `Int::try_sub` (`OP_ADD`, `OP_SUB`, `OP_1ADD`, `OP_1SUB`; `Int::add`, `Int::sub` are their infallible forms) | any | linear, in place on the owned operand |
| `a * b` | `Int::try_mul` (`OP_MUL`; `OP_2MUL` is a shift) | any, to the default mode's element bound | the ladder of section 1.1 |
| `a / b` truncated, `a % b` of the dividend's sign | `Int::try_div`, `Int::try_rem` (`OP_DIV`, `OP_MOD`, `OP_2DIV`) | any | the ladder of section 1.2 |
| `-a`, `abs(a)` | `Int::neg`, `Int::abs` | any | sign flip, no copy |
| `a << k`, `|a| >> k` toward zero | `Int::try_shl_bits`, `Int::try_shr_bits_toward_zero` (`OP_LSHIFTNUM`, `OP_RSHIFTNUM`, `OP_2MUL`) | any | linear |
| compare, equality | `Ord for Int`, the derived `Eq` | any | linear (length, then limbs from the top) |
| `to_i128`, `from_i128`, `bits`, `is_negative` | the canonical rule (`from_large`), `Int::bits` | any | constant or linear |
| bytes in (`from_script_bytes`) | `Int::from_script_bytes`, through `large::from_script_bytes` (`number/large/bytes.rs`) | above 16 bytes | linear: little-endian bytes into limbs, the sign bit cleared |
| bytes out (`write_magnitude`) | `Int::write_script` | any | linear: limbs into little-endian bytes |
| decimal text | `Int::to_dec_string` (the interpreter's `number_text`, the `Debug` impl, `BigNumber::to_dec_string` under the flag, and the differential tests) | the interpreter writes the text of at most `NUMBER_TEXT_BYTES` of magnitude (`src/script/spend/num.rs`) | quadratic basecase only (repeated division by the largest power of ten in a limb); no divide-and-conquer rung |
| `Clone` | `Int` is `Clone` | any | a copy; where the engine's own code copies a large magnitude it reserves the copy fallibly (section 2.2) |

`BigNumber` on `Int` (the issue's third pull request) adds `mod_pow`, `mod_inverse`, `gcd` and
the radix texts; those stay on `BigNumber`'s own code over the engine's operations and need no
rung of their own here. `BigNumber` is public, so a caller outside the crate reaches the ladder's
multiply and divide, and these four, at any size it builds, with no step budget in front of
them. Such a caller gets the contract it has today: every answer `num-bigint`'s; an allocation
that fails ends as a failed allocation of today's `BigNumber` ends (the allocator's failure
handler, which is what `num-bigint`'s own vectors reach), so the engine adds no panic of its own
(no `assert!`, `unwrap` or `expect` on an engine path; an engine `Err` reaching `BigNumber`'s
infallible methods is handed to that same handler) and no refusal (no operand length the engine
declines; above a transform's longest length it splits, section 1.1). The property tests of
section 3.2 run through `BigNumber`'s public operations as one of their paths at every length
class, and an architecture test over `src/primitives/number/` refuses `panic!`, `unwrap`,
`expect` and a run-time `assert!` (a `debug_assert!` and the `const` assertions of section 3.3
stand) in the engine's non-test code; the cost of the four at
the large sizes (the radix texts' quadratic basecase above all) is measured by the third pull
request, not assumed.

## 1. The ladder

The representation: sign and magnitude, the magnitude a vector of limbs with no leading zero
limb (today's layout, so the canonical rule and `Ord` carry over unchanged); the limb `u64` on a
target of 64-bit pointers and `u32` on one of 32-bit pointers, as `num-bigint` chooses (a basecase
of 64-bit limbs on wasm32 would emulate every 64 by 64 bit product; whether it loses is section
6's item U4). Every threshold below is a NAMED constant in the engine's module, set by the sweep of
section 3.5 on each target and recorded with the run that set it; none is copied from another
library. Where a table below gives a size, it is a measurement that bounds where the sweep will
look, never the constant's value.

### 1.1 Multiply

| Rung | Below | Algorithm | Where the idea comes from | What the measurements say |
|---|---|---|---|---|
| Basecase | `MUL_KARATSUBA_THRESHOLD` limbs of the shorter operand | schoolbook, one row a limb, the carry in a double-width word | Knuth, TAOCP vol. 2, 4.3.1, Algorithm M | at 1 KiB every transform loses: ntt64 0.53x, ntt32 0.49x; `num-bigint`'s basecase and Karatsuba hold that size (10.9 us); `malachite`'s ladder is 1.97x there and GMP's 2.65x (the engines' record), so a basecase written for its inner loop has room |
| Karatsuba | `MUL_TOOM3_THRESHOLD` (or the transform's threshold if no Toom rung is kept) | Karatsuba's split; for unequal halves the unbalanced form (the shorter operand against blocks of the longer) | Karatsuba-Ofman 1962; Brent and Zimmermann, *Modern Computer Arithmetic* (MCA) 1.3.2 | the window it must cover natively runs to where ntt64 passes 1.3 times `num-bigint`: 4 KiB on `mul` and `sqr` (1.32x and 1.81x), 64 KiB on `unbal` (1.69x) |
| Toom-3 | `MUL_NTT_THRESHOLD` | Toom-Cook 3-way with Bodrato's interpolation sequence | Toom 1963, Cook 1966; Bodrato 2007; MCA 1.3.3 | built only if the sweep finds a window where it beats both Karatsuba and the transform on a target: natively ntt64 is 1.32x at 4 KiB and 2.68x at 16 KiB, so the window is narrow there; on wasm32 the transform's crossover below 1 MiB is unmeasured (U2) and is where a Toom rung would earn its place |
| Transform (64-bit) | none | a number-theoretic transform over three primes below 2^62, the limbs as coefficients, 128-bit products, Shoup's twiddles, Harvey's lazy butterflies (one conditional subtraction a butterfly), decimation in frequency forward and in time back (no bit reversal), depth first over blocks that fit the cache, twiddle tables capped per width, Garner's recombination in place | Pollard, "The fast Fourier transform in a finite field", 1971 (the transform over a prime field); Shoup's precomputed twiddle quotients (as Harvey 2014 states them); Barrett, 1986 (the reduction); Garner, "The residue number system", 1959 (the recombination); Gentleman and Sande, 1966 (decimation in frequency, so no permutation between the two directions); Bailey, "FFTs in external or hierarchical memory", 1990 (blocks that fit the cache); the lazy butterflies: Harvey, "Faster arithmetic for number-theoretic transforms", JSC 60, 2014. The three primes and the capped tables are used in `rust-mp` 0.4.0 (section 4); no code is taken from it | ntt64: 13.6x at 1 MiB, 24.2x at 4 MiB, 42.4x at 16 MiB (0.54 s); 2.68x at 16 KiB; ahead of `rust-mp` on one thread (33.9x) and `libbeef` (28.3x) at 16 MiB, behind `malachite` (67.5x) |
| Transform (32-bit) | its longest length, then the split below | the same transform over three primes below 2^30, the 32-bit halves as coefficients, every product 64-bit (wasm32's `i64.mul`), lazy values below 4p < 2^32, the recombination in 64-bit arithmetic alone | the same papers; the three primes are the well-known transform primes (each `c * 2^k + 1`) | ntt32 natively level with ntt64 (42.7x at 16 MiB); on wasm32 under Node: 17.9x at 1 MiB (72 ms) and 52.9x at 16 MiB (1.46 s) on a default build, against ntt64's 11.4x and 30.3x there (ntt64 pays the emulated 128-bit product) |
| Above a transform's longest length (section 3.3) | none | one Karatsuba (or blockwise) split over the transform, recursing until each product fits: the engine falls to the rung below, never an `assert` and never a refusal of a valid operand | MCA 1.3.2 | the prototype's longest 32-bit transform is 2^23 coefficients, two 16 MiB operands, and past it the prototype `assert`s: a thing the build removes. The default mode reads operands past it and a word's number length allows products past it, so the split is part of the form, and the only `Err` an operation returns is a reservation the allocator refused (section 2) |

**Square.** `OP_MUL` of two equal values (#378's witness is `OP_DUP OP_MUL`) uses a square: one
operand's transforms a prime, not two. The engine compares the operands (length, then limbs)
before it chooses; the comparison is linear and stops where a limb differs. What it gives:
ntt64 58.5x on `sqr` at 16 MiB against 42.4x on `mul`; below the transform, a basecase square and
a Karatsuba square (three half squares) as `num-bigint` and every engine have.

**Unbalanced.** A product whose shorter operand is under a named fraction of the longer cuts the
longer into blocks of the shorter's length and reuses the shorter's transforms for every block
(the prototype's ntt64: 18.5x on `unbal` at 16 MiB). ntt32 has no block path and pads (11.7x
there); the build gives ntt32 the same path. Below the transform the unbalanced Karatsuba form
above holds the window (ntt64's `unbal` passes 1.3 times `num-bigint` at 64 KiB).

**Lengths that are not a power of two.** The prototypes' transform length is a power of two, so
at a product just past one the work and the buffers double: 4.0 times the operands' bytes when
the product's length is a power of two, up to 8.0 when it just passes one. The bench's sizes are
powers of two and never pay it, so no row above shows the cliff. The form that removes it, in
order:

1. **Coefficients packed by cost.** The coefficient's width and the count of primes chosen per
   product so that the coefficient count lands just under a power of two: three primes below
   2^62 carry wider coefficients than 64 bits (`libbf` packs about 80 bits at the long lengths and
   more at short ones, in its own sizing, which `libbeef` reads as `bf_get_fft_size`; the idea is
   MCA's choice of digits per coefficient), and more primes carry wider still. A
   small table of (primes, bits) pairs, the cheapest that fits chosen at each length. It changes
   the load and the recombination, never the butterflies.
2. **The excess peeled.** A product that passes a power of two by a few limbs computes those
   limbs by a short product beside the transform (the prototypes' division does this, up to 64
   limbs, so its transform does not double), with a named bound `NTT_PEEL_LIMIT`.
3. **A truncated transform**, only if the sweep of section 3.5 at every length class still shows
   a step after items 1 and 2: van der Hoeven's truncated Fourier transform (2004) works at any
   length over the same power-of-two primes. A transform of length three times a power of two
   is the other known form; it needs primes whose `p - 1` the factor three divides, so not the
   prototypes' primes, and is the alternative if item 3 is too costly to prove.

Schönhage-Strassen is not a rung. The prototype built it (pointwise products recursing above
2048 limbs onto `num-bigint` below): 6.1x at 16 MiB (3.76 s), last at every size, its pointwise
products about 2.8 s of the 3.76 s; its memory was the lowest (5.51 on `mul`). It would earn a
place only beside a strong basecase of its own, which the three-prime transform does not need.

**The form for each target.**

| Target | Transform | Why |
|---|---|---|
| 64-bit pointers (x86_64, aarch64) | ntt64 | 128-bit products are native; ntt64 wins `unbal` (18.5x against 11.7x) and the divide (17.0x against 9.5x at 8 MiB) natively, level on `mul` |
| wasm32 | ntt32 | the 128-bit product is emulated there: ntt32 1.46 s against ntt64 2.55 s at 16 MiB on a default build |
| other 32-bit pointers (i686) | ntt32 by the same `cfg` (`target_pointer_width = "32"`) | unmeasured (U3) |

**`simd128`.** On wasm32 built with `+simd128`, ntt32 read 0.95 s at 16 MiB (93.0x; the noisiest
row of the record) against 1.46 s on a default build; ntt64 did not gain (3.13 s). That gain came
from the compiler's vectorizing of plain code: no intrinsic was written. In scope, and without
`unsafe`: the butterflies and the pointwise products written as straight loops over equal-length
slices (zipped iterators, no indexing), so a consumer that builds with `simd128` gets the
vectorized form; the engine carries no `cfg(target_feature)` path. Hand-written `core::arch::wasm32`
intrinsics are out of scope: the arithmetic ones are safe functions, but loading and storing a
`v128` from a slice is not, and the crate forbids `unsafe`.

### 1.2 Divide with remainder

| Rung | Below | Algorithm | Where the idea comes from | What the measurements say |
|---|---|---|---|---|
| Basecase | `DIV_DC_THRESHOLD` limbs of the divisor | schoolbook long division, the quotient digit estimated from the top two limbs and corrected | Knuth, TAOCP vol. 2, 4.3.1, Algorithm D | at 1 KiB `num-bigint` takes 23.5 us; `malachite` 1.72x, `dashu-int` 1.32x there (the engines' record) |
| Divide and conquer | `DIV_NEWTON_THRESHOLD` | Burnikel-Ziegler's recursive division, its products on this engine's ladder | Burnikel and Ziegler, "Fast recursive division", 1998; MCA 1.4.3 | the Newton prototype loses below 16 KiB (0.27x at 1 KiB, 0.58x at 4 KiB, 1.27x at 16 KiB), so this rung holds that window; over a faster multiply it gets faster with it |
| Newton and Barrett | none | a Newton reciprocal of the divisor (the integer form, guard bits, its base case this engine's divide and conquer), then a Barrett quotient, then a short correction loop (at most one correction seen) | MCA 3.4.1 (Newton), 3.4.2 (Barrett) | ntt64: 7.5x at 1 MiB, 13.0x at 4 MiB, 17.0x at 8 MiB (1.21 s); level with GMP as built there (17.8x), behind `malachite` (35.8x); the divide is about 4.1 multiplies (the reciprocal about 2.4, the Barrett step two) |

Two refinements the prototype did not build, each after the issue's exit (section 5) and each
to be judged by the residue checks: the wrap-around (cyclic) product for the Barrett step's `q * b`, and a middle
product for the reciprocal's correction (MCA 2.4, 3.4.2). The prototypes' record puts most of
the divide's gap to `malachite` on the multiply (1.6 of its 2.1) and the rest on these full-width
products, which they would halve.

The remainder alone (`OP_MOD`) is the same division with the quotient dropped; the signs are
applied after the magnitudes divide (the quotient truncated toward zero, the remainder of the
dividend's sign), exactly as `Int::div` and `Int::rem` ask today.

### 1.3 The conversions and the linear operations

Bytes in and out are a loop over little-endian chunks of the limb's width, the sign bit cleared on
the way in and set on the way out (the script's sign-and-magnitude encoding). The engines' record
measures what conversion costs against the multiply: for `num-bigint` both operands in and the
product out are 1% of the operation at 1 MiB and 0% at 4 MiB; for `ibig` and `dashu-int` 0% at 1
MiB. A conversion written as a chunk loop costs the latter, so no rung is needed. Add, subtract,
shift and compare are linear, in place on an owned operand where `Int`'s owned operations give
one (they do today: `binary` takes both operands by value).

## 2. The memory each rung holds

The interpreter charges a step before it runs (`src/script/spend/arithmetic_room.rs`): the step's
peak is a multiple of its operands' bytes (`STEP_PEAK_LINEAR`, `STEP_PEAK_MUL`, `STEP_PEAK_DIV`;
6 and 12 for the two the engine bears on), compared with the step memory budget, then reserved and
released with `try_reserve_exact`. The constants are a property of the engine. This page reads
them and moves none; a step of section 5 that wires a rung measures that rung's peak and, under
the flag alone, sets the constant it needs before the rung is reachable.

### 2.1 What the measurements say (peak bytes held past the operands' own, as a multiple of them; the bytes-to-limbs copy and the written result counted)

| Engine | `mul` 16 MiB | `sqr` 16 MiB (of the one operand) | `unbal` 16 MiB | `mul` 1 MiB | `divrem` 1 MiB | `divrem` 8 MiB |
|---|---|---|---|---|---|---|
| `num-bigint` 0.4.8 (today) | 5.73 | 10.92 | 3.00 | 5.75 | 5.47 | 5.48 |
| ntt64 | 5.75 | 8.50 | 3.71 | 11.00 (with the twiddle tables built in that call) | 8.34 (the same) | 5.21 |
| ntt32 | 5.42 | 9.85 | 9.32 | 8.76 (the same) | 10.34 (the same) | 7.90 |

ntt64's own buffers are exactly four transform lengths of words (three for a square), computed
before any is reserved: 4.0 times the operands' bytes at a power-of-two product length, up to 8.0
just past one. Counted as the table counts, that is 5.75 at a power of two and up to about 9.75
just past one. **So `STEP_PEAK_MUL` 6 holds for the transform at power-of-two lengths alone**;
the non-power-of-two form of section 1.1 is what keeps it everywhere, and the step that builds the
transform cannot land under the flag with a constant the worst length breaks. The divide's
measured multiples (5.21 at 8 MiB, 10.34 at most) stay under `STEP_PEAK_DIV` 12; ntt32's 9.32 on
`unbal` is the padding the block path of section 1.1 removes.

### 2.2 Each rung's holding, as the build must keep it

| Rung | Holds past the operands | Reserved how |
|---|---|---|
| Basecase multiply, divide | the result (and for the divide the normalized copies of both operands) | one `try_reserve_exact` of the result's length before the loop |
| Karatsuba, Toom-3 | the result and a scratch of a fixed multiple of the operands, allocated once at the top and split down the recursion | one reservation of `karatsuba_scratch(len)` (a function of the length the step computes before it reserves), never an allocation inside the recursion |
| Transform | the transform buffers (four transform lengths of words, three for a square, as section 2.1 measures: one length a prime for one operand, the recombination in place into them, and one length for the other operand's transform under each prime in turn): `peak_limbs(len_a, len_b, square)` computed before any is reserved | each buffer `try_reserve_exact`; the twiddle tables below |
| The twiddle tables | per width, capped at a fixed count of entries, kept per thread for the process (a few MiB, which a 1 MiB operand makes large: the 11.00 above) | **not fallible in the prototype**; the build reserves each table fallibly, bounds the cache by a named constant `NTT_TABLE_BYTES` (the cap's own figure, independent of the operands), and the budget charges that constant once beside the step's multiple. The cache outlives the step that fills it, so it is outside the step's reserve-and-release probe: its bound is `NTT_TABLE_BYTES` a thread, counted once a thread on a host of many |
| Newton and Barrett | the reciprocal (about the divisor's length), the quotient, and the products of the multiply's rung | the prototype's shifts and differences use `Vec::with_capacity` and `vec!` (infallible, linear each): the build reserves every one fallibly |
| A transform's longest length | none (a choice of rung) | the prototype `assert`s past 2^23; the build has no such `assert`: above each form's longest length (section 3.3) the split of section 1.1 takes the product, and no operand is refused for its length |

Every engine function returns `Result<_, TryReserveError>`; `Int`'s operations that reach the
large form become fallible inside the crate (`Int` is crate-private, so no public shape moves),
and an `Err` is mapped to the same decline the reservation probe gives today
(`ScriptResource`, surfaced as `Error::ScriptEvaluationDeclined`), never a verdict. The probe stays
(a comparison against the budget, then a `try_reserve_exact` of the room and its release, before
any allocation of the step); the engine's own `Err` is the second line behind it, for an
allocator that grants the probe and refuses the buffer. The mapping of that `Err` lands with the
engine's representation (step L1), so no later step leaves an `Err` unmapped.

### 2.3 What the budget must then charge, and how it is measured

The numbers a later change writes, under `cfg(feature = "a8-numbers")` arms beside today's
constants (today's stay for the default engine until the switch):

- `STEP_PEAK_MUL`: the largest multiple measured over every length class of section 3.3 (each
  transform length, one limb either side), rounded up to the next whole number, and the twiddle
  constant beside it. The measurements above predict it at 6 once the non-power-of-two form is
  built; if a length still reads above 6, the constant moves up, and the step says so.
- `STEP_PEAK_DIV`: the same rule over the divide's lengths; the measurements say 12 holds
  (L6 reads this engine's divide at 5.001 and sets 6 under the flag on 64-bit pointers).
- `STEP_PEAK_LINEAR`: unchanged by the engine unless the conversions are rewritten to hold more
  (they hold less: a chunk loop with no intermediate).

How: the counting allocator of `tests/script_arithmetic_allocations_378.rs` (its pins in `cfg`
arms per engine), and `dhat` (`tests/script_arithmetic_result_bound_374.rs`,
`src/script/spend/arithmetic_room_tests.rs`), run under the flag at the length classes, the peak
read past the operands as `arithmetic_room.rs` defines it. The constants are a safety property: an
under-charge lets a step allocate past a caller's budget, so they are set from the worst length
measured and never from the bench's powers of two.

## 3. The proof

Every rung computes a verdict's input, so every rung is proven before it is wired. The oracle is
today's engine (`num-bigint`), which the conformance corpus and the node's fixtures already judge;
after the switch it stays as a dev-dependency for ever.

### 3.1 The differential, through the code that ships

- **The fuzz target `fuzz_script_numbers`** (on the line, under the fuzz crate's `numbers`
  feature) compares the two engines on one operation: since #1520's last step the door
  `script::number_engine_run_for_test` hands `Int`'s answers back as plain readings and the
  target holds them to `num-bigint` itself (`tests/support/number_oracle_514.rs`). It
  gains operands that reach the large rungs from a short input: a length and a repeated pattern,
  so a few bytes of input name an operand at any threshold of section 1 (a generator added as
  `fuzz/fuzz_targets/support/number_operands.rs`, from the bench rows' seeds and pattern in
  `benches/support/number_operands.rs`, and shared with the property test).
- **A second target on the engine itself**, `fuzz_number_engine`, through a door under
  `internal-test-doors` and the flag (the `a8-read-in-place` precedent,
  `tests/arch_test_doors_869.rs`): one input picks an operation and two magnitudes, the engine
  answers, any difference from `num-bigint`'s in a limb or an `Err` of the engine is a failure.
  The door (`primitives::number_engine_mul_for_test`) hands the operands and the answer back as
  bytes, and the target makes the comparison, so no build of the library names `num-bigint`. It
  reaches the rungs' thresholds directly, without the interpreter's opcode costs.

### 3.2 The property tests

In `src/primitives/number/differential_tests.rs` (and a new `large_tests.rs` beside the engine),
seeded, the generator above, three paths for each case: the engine, `num-bigint`, and an oracle
written in the test in its plainest form (base-256 schoolbook add, subtract, multiply and long
division over sign and magnitude byte vectors, sharing no code with either path) up to a few KiB;
once `BigNumber` stands on `Int`, its public operations are a fourth path. The all-ones operands
of section 3.3, and #378's witness operand beside them, are named cases here at every length class.
Each length class's reach is counted with a floor, as `tests/transaction_identity_843.rs` counts
its doors'.

### 3.3 The transform's bound, and the residue checks at every transform length and one limb either side

**The bound.** A transform over three primes computes each coefficient of the product modulo
their product `M` and recombines it; the answer is right only while every true coefficient is
below `M`. Of two operands of `b`-bit coefficients whose product fits a transform of length `n`
(a power of two), the shorter holds at most `n / 2` coefficients, so the largest coefficient of
the product (and of a square) is at most `(n / 2) * (2^b - 1)^2`, reached when every coefficient
of both operands is `2^b - 1`. A transform of length `n` also needs a primitive `n`-th root of
unity modulo each prime, so `n` divides `p - 1` for each. The two forms:

| Form | The three primes | `M` | Root bound (the least power of two in `p - 1`) | Coefficient bound at that length | Margin | The longest length the form admits |
|---|---|---|---|---|---|---|
| 32-bit (`b` = 32) | 998,244,353 = 119 * 2^23 + 1; 754,974,721 = 45 * 2^24 + 1; 469,762,049 = 7 * 2^26 + 1 | 354,035,816,797,982,335,891,931,137, about 2^88.19 | 2^23 | `2^22 * (2^32 - 1)^2` = 77,371,252,419,307,470,166,425,600, below 2^86 | `M` is 4.58 times it, 2.19 bits | 2^23 coefficients: a product of two 16 MiB operands. The coefficient bound alone would admit a shorter operand of 19,192,320 coefficients; the root bound is reached sooner |
| 64-bit (`b` = 64) | 4,179,340,454,199,820,289 = 29 * 2^57 + 1; 2,485,986,994,308,513,793 = 69 * 2^55 + 1; 2,053,641,430,080,946,177 = 57 * 2^55 + 1 | about 2^183.80 | 2^55 | `2^54 * (2^64 - 1)^2`, below 2^182 | 1.80 bits | 2^55 coefficients, far past any memory; the coefficient bound alone would admit a shorter operand of about 2^55.8 coefficients |

The packing of section 1.1 changes `b`, and with it the longest length: under the 64-bit form's
primes a shorter operand of 80-bit coefficients is bounded at about 2^23.8 coefficients and of
88-bit ones at about 2^7.8, so each (primes, bits) pair of the packing's table has its own longest
length by the same arithmetic, and the table offers a pair only at lengths at or below it. Each
bound is a `const` assertion of the engine (for every pair: the root bound, the count of terms
times the largest coefficient squared below `M`, and the lazy butterflies' `4p` below the word),
so a prime, a width or a length changed past its bound fails the build.

**Above that length** the engine does not `assert` and does not refuse: the product goes to the
split of section 1.1 (one Karatsuba or blockwise split over the transform, recursing until each
product fits), the rung below. The prototype's `assert` at 2^23 is a thing the build removes. The
only `Err` an operation returns is a reservation the allocator refused (section 2.2).

**The residue checks.** Past the sizes where `num-bigint` is quick enough to compare, a product
is checked by residues: `(a * b) mod p = ((a mod p) * (b mod p)) mod p` for several primes of 61
bits drawn per run, linear in the operands and independent of every engine; a division by
`a = q * b + r`, `0 <= r < b` on the magnitudes, checked the same way and by one compare. The
residue primes are drawn so that none is a prime of either transform: an overflow of the
recombination is a multiple of `M`, and a residue taken modulo one of its primes cannot see it.
The lengths drawn: every transform length the engine can choose (each power of two, each length
of the packed and truncated forms of section 1.1), and one limb below and above each; every
threshold constant of section 1, one limb either side; each form's longest admitted length and
the split above it. At each length the operands are of three kinds: random limbs; **every limb
all ones** (the magnitude `2^k - 1` in the engine's own target; through the interpreter the
largest magnitude a script number of that length holds, its top bit the sign, which
`OP_0 <n> OP_NUM2BIN OP_INVERT` gives; #378's witness, `OP_1 <n> OP_NUM2BIN OP_INVERT`, is that
shape but for its lowest byte (`0xfe`: the magnitude `2^(8n-1) - 2`, the engines' record), and is a
named case beside them); and one operand all ones beside a random one. A
transform's error lives at one length and at the largest coefficient, which random limbs do not
reach, so both are enumerated and not sampled.

**The all-ones cases, by name.** For multiply AND for square, at every transform length and one
limb either side, and at each form's longest admitted length (for the 32-bit form two all-ones
operands of 16 MiB; for the 64-bit form, whose longest length no memory holds, the same pair, the
`const` assertion carrying the rest), the all-ones operands are: named cases of the property tests
of section 3.2 (each case's name carries the form, the operation and the length); seeds of both
differential fuzz targets of section 3.1, written by `fuzz/corpus-gen` so the corpus regenerates
them (`tests/fuzz_corpus_regenerates_802.rs`); and rows of these residue checks.

**The mutants they kill.** A prime changed (one digit of a transform prime, or a smaller prime
of the same form put in its place), a root of unity changed, or a recombination constant of
Garner's step changed. A Garner constant changed is wrong on random operands too (a random
product's coefficient passes the product of two primes at every length); a prime changed can still
answer random operands at short lengths, and is wrong where a coefficient passes the changed bound,
which the all-ones cases reach at every length and at the longest; a root changed to one that is no
primitive root of a length the engine uses is wrong at that length, and a root changed to another
primitive root of the same order answers the same, an equivalent mutant named so in the run's
record. So the all-ones cases alone kill a prime changed where random operands miss it; a Garner
constant changed and a root changed to no primitive root fail random operands as well. Each of the
three that is not equivalent is planted by hand at L3 and L4 and watched fail on the all-ones
residue rows; the mutation pass of section 3.7 lists them as mutants that must be killed, the
equivalent root as equivalent.

### 3.4 What already holds the verdicts

Under the flag, unchanged and never re-recorded: the node-parity witnesses of the interpreter's
numbers (`script_int64_operand_witness`, `script_shift_count_witness`,
`script_shift_count_int_max_383`, `script_splice_bounds_1079`, `script_reference_read_limit_331`,
`script_arithmetic_result_bound_374`, `script_arithmetic_allocations_378`,
`script_stack_memory_witness`, `transaction_verify_step_default_1244`), the conformance corpus
(`tests/conformance_scripts.rs`, its pinned totals), the node's fixtures
(`tests/conformance_node_words_1059.rs`), and the whole suite on the engine (behind the flag
until the switch, `features.yml`'s former `tests-a8-numbers` job; the default build since).

### 3.5 The sweep that sets each threshold

A bench of the engine alone (under `internal-test-doors` and the flag, outside the speed loop's
rows), every rung timed at lengths from below to above its neighbour's, on the quiet host and on
wasm32 under Node; each constant set at the least length where the upper rung wins on both
attempts, the run recorded beside the constant (the commit, the host, the target). A threshold is
a choice of speed, never of an answer: the residue checks run at both sides of each, whatever value
it takes.

### 3.6 The bench rows that judge it

- **The rows on the line.** `benches/numbers.rs`: the `numbers/small` group (`add`, `mul`, `div`
  and `numequal` at 4, 8, 9 and 16 bytes); the `numbers/spend_loop` group (`OP_ADD`, `OP_MUL` and
  `OP_DIV` at 8 and 9 bytes); `numbers/mul` and `numbers/divrem` at 1, 16 and 256 KiB and
  `numbers/mod` at 16 KiB alone, each `oracle` and `engine`. `benches/numbers_large.rs`: `mul` at 1,
  4 and 16 MiB, `divrem` at 1, 4 and 8 MiB, `mod` at 1 and 8 MiB, `op_mul_step` at 16 MiB.
- **What the hosted counts read.** `speed-stage1.yml` counts the benches under its fixed features
  and leaves `numbers_large` out by name (its operands run to 16 MiB). A count of the 16 MiB rows
  under `callgrind` is out of reach (`num-bigint`'s 16 MiB multiply alone is 21.85 s natively
  before the tool's slowdown), so the hosted counts judge the engine on `numbers`' rows. The
  fourth pull request adds to `benches/numbers.rs` the rows a count can hold and the ladder needs
  read: `mul`, `sqr` (`OP_DUP OP_MUL`'s shape) and `divrem` at 4 KiB and 64 KiB (each side of the
  transform's native crossover) and at 1 MiB (`num-bigint` 365.91 ms on `mul`, 952.62 ms on
  `divrem`, the largest a count holds in a job's time; to be confirmed by a dispatch, U8). Those
  rows are on the line: `numbers/{mul,sqr,divrem}/{oracle,engine}/{4096,65536,1048576}`, the `sqr`
  rows two equal operands held in two buffers.
- **The flag.** The counts build with fixed features, so they see the engine only once it is the
  default: the switch (the fifth pull request) is where a speed claim is judged, A the line before
  it and B the switch, by the counts. Until then the engine's rows are read by `tools/bench-compare
  --measure --extra-features a8-numbers` on the quiet host, a confirmation and never a gate, and
  `numbers_large`'s rows stay the quiet host's; the `engine` rows go through `BigNumber`, so they
  reach this engine once the third pull request puts `BigNumber` on `Int`; before it, the
  `spend_loop` and `op_mul_step` rows reach it through the interpreter.

### 3.7 What a mutation pass must kill

Listed with `cargo mutants --list` over `src/primitives/number/` and run on the hosted runners:
every mutant of a butterfly's reduction and conditional subtraction, of the recombination, of a
transform prime, a root of unity or a Garner constant (section 3.3: the all-ones rows kill them), of a
carry or a borrow, of the Newton step's guard bits and of the correction loop must be killed (each
is a wrong answer at some length, which the residue checks at the enumerated lengths reach); every
mutant of a reservation's size and of an `Err` path must be killed by a test under an allocator
ceiling (the `ALLOCATOR_CEILING` door of `arithmetic_room.rs` is the model); a mutant of a
threshold comparison is equivalent in its answers and is named in the run's record as such, with
the sweep's row that shows it is a speed choice.

## 4. Licences

**No code is adapted from any other library**, under any licence, permissive or not. The engine is
written from the published literature and from this repository's own measurements; the
prototypes of the prototypes' record were outside the tree and none of their code is carried in.
So the package's licence expression (`MIT OR Apache-2.0`) and its notices do not change, and
`deny.toml` is unchanged: nothing here is a new dependency of the shipped crate (`num-bigint`
stays, a dependency today and the oracle after the switch).

**The sources, cited at their site in the code:** Knuth (TAOCP vol. 2, 4.3.1, Algorithms M and D),
Karatsuba and Ofman (1962), Toom (1963) and Cook (1966) with Bodrato's interpolation sequence
(2007), Burnikel and Ziegler (1998), Brent and Zimmermann's *Modern Computer Arithmetic* (sections
1.3, 1.4.3, 2.3, 2.4, 3.4.1, 3.4.2), Pollard (1971, the transform over a prime field), Gentleman
and Sande (1966), Bailey (1990), Barrett (1986), Shoup's precomputed twiddle quotients and Harvey's
lazy butterflies (JSC 60, 2014), Garner (1959), van der Hoeven (the truncated transform, 2004),
Schönhage and Strassen (1971).

**Where an idea was seen in a library before,** that library is cited as the place the idea is used,
beside the paper it comes from:

| Idea | Used in | Comes from |
|---|---|---|
| three transform primes below 2^62, a twiddle table capped per width and cached per thread, depth-first blocks with no permutation | `rust-mp` 0.4.0 | the primes are numbers of the form `c * 2^k + 1` any search finds; Bailey 1990; Gentleman and Sande 1966 |
| the coefficient's width and the count of primes chosen by cost | `libbf`, read in `libbeef` 0.2.0 as `bf_get_fft_size` | MCA's choice of digits per coefficient (section 2.3) |
| the three 32-bit transform primes | many transform libraries | numbers of the form `c * 2^k + 1` below 2^30 |
| the rung layout of a ladder (basecase, Karatsuba, Toom-3, Burnikel-Ziegler) | `num-bigint` 0.4.8 | Knuth; Karatsuba and Ofman; Toom, Cook and Bodrato; Burnikel and Ziegler |

`malachite` and GMP appear in the records as measurements of their published builds alone; their
sources (LGPL) were not opened.

## 5. The order

The fourth pull request is cut into steps, each its own pull request of reviewable size, each
green with the flag off and on, each leaving the default path byte-identical (the flag stays off
and outside `full` until the switch). Until the last step, a rung not yet built is served by a
bridge: the engine converts to `num-bigint`'s type and back (linear: in the engines' record `num-bigint`'s operands in and product out are 1% of the multiply at 1 MiB),
so every step is complete and correct on its own, and a bridged operation holds what today's
engine holds, which today's constants were measured for.

**No rung is reachable before its memory is charged.** A step that adds a rung builds it, measures
its peak at every length class of its rungs (section 2.3) on its targets, sets under the flag the
constant it needs (`STEP_PEAK_MUL`, `STEP_PEAK_DIV`, `NTT_TABLE_BYTES`) if any length reads above
today's, and only then, in the step's last commit, wires the rung where the interpreter reaches it;
until that commit the rung is reached by its own tests alone. The last column says what the
interpreter, under the flag, can reach after each step.

**Built so far.** L1: `src/primitives/number/large.rs` and its three parts (`large/bytes.rs`,
`large/text.rs`, `large/bridge.rs`), proven by `src/primitives/number/large_tests.rs`, the
interpreter's decline at each number site under an allocator ceiling
(`src/script/spend/num_int_tests.rs`) and `tests/arch_number_engine_no_panic_514.rs`.
L2: `src/primitives/number/large/mul.rs` (the basecase, Karatsuba, the unbalanced form and the
squares; no Toom-3 rung, the sweep keeping none; the thresholds and their run in
[`sweep-514-l2.md`](sweep-514-l2.md)), proven by `src/primitives/number/large/mul_tests.rs` and
the peak of an `OP_MUL` step at each length class of its rungs, `tests/number_mul_peak_514.rs`
(`STEP_PEAK_MUL` unchanged at 6).
L3: `src/primitives/number/large/ntt.rs` and its field, `large/ntt/field.rs` (the three primes, the
bound's `const` assertions, Shoup's and Montgomery's reductions, Garner's step), on 64-bit pointers:
the whole product and the square, the packing by width, the peel, the unbalanced blocks, the
split above the longest length, the twiddle tables capped per thread at `NTT_TABLE_BYTES` and
charged beside the step's multiple, every buffer and table reserved fallibly, and a plan whose
buffers pass five times the operands' limbs computed by the rungs below; wired at
`MUL_NTT_THRESHOLD` and `SQR_NTT_THRESHOLD`, set by the sweep recorded in
[`sweep-514-l3.md`](sweep-514-l3.md). Proven by `src/primitives/number/large/ntt_tests.rs` (the
residue checks at every transform length and one limb either side, the all-ones cases among them,
and each form against `num-bigint` and the rungs), the engine's own fuzz target
`fuzz_number_engine` (its door `large/door.rs`), and the memory at each length class of the
transform, `tests/number_mul_peak_ntt_514.rs`: at most 6.62 times the operands' bytes, so the
flag's `STEP_PEAK_MUL` is 7 on 64-bit pointers, its bound by construction.
L4: `src/primitives/number/large/ntt32.rs` and its field, `large/ntt32/field.rs` (the three primes
below 2^30, the bound's `const` assertions, Shoup's and Montgomery's reductions in 64-bit products,
Garner's step), on 32-bit pointers: the whole product and the square, the packing by width, the
peel, the unbalanced blocks, the split above 2^23 coefficients, the twiddle tables capped at half
the 64-bit form's bytes, every buffer and table reserved fallibly, and no plan whose buffers pass
five times the operands' limbs (a product no transform holds within that is split, its pieces
computed one after another). Wired at thresholds set by the sweep recorded in
[`sweep-514-l4.md`](sweep-514-l4.md), so no multiply crosses the bridge. Proven on wasm32 under
Node by `src/primitives/number/large/ntt32_tests.rs` (the residue checks at every transform length
to 2^23 and one limb either side, the all-ones cases among them, and the split above 2^23), which
run on every width, and by the same memory test, whose worst reading there is 6.62 too, so the
flag's `STEP_PEAK_MUL` is 7 on 32-bit pointers as well. The hosted 32-bit job runs the same tests.
L5: `src/primitives/number/large/div.rs` (the basecase and the recursive division of Burnikel and
Ziegler, at most two corrections a recursive step and one a digit) and
`src/primitives/number/large/div/newton.rs` (Newton's reciprocal of the divisor, the integer form
with a guard limb, its base case the recursive division, then Barrett's quotient, at most one
correction; its products on the whole ladder, the transform and its peel among them), taken where
the quotient and the divisor both reach `DIV_NEWTON_THRESHOLD`, so no divide and no remainder
crosses the bridge at any length on either pointer width. The thresholds and their runs are in
[`sweep-514-l5.md`](sweep-514-l5.md): on that host this engine's recursive division holds past the
prototypes' crossover, and the top rung starts at twice its length. Proven by
`src/primitives/number/large/div_tests.rs`, `src/primitives/number/large/div/newton_tests.rs` and
the peak of a divide at each length class, `tests/number_div_peak_514.rs`, whose worst reading on
the engine is 5.00 of the operands' bytes, to a dividend of 8 MiB (`STEP_PEAK_DIV` unchanged at
12; a divide that can reach the transform is charged the twiddle tables beside it, as a product
is). The unit tests run on wasm32 under Node; the hosted 32-bit job runs them, the long operands
and the peak there. Every loop of the divide states its bound (the corrections, counted down, a digit's two
steps down, the recursion's depth a few levels past its seven halvings, the reciprocal's levels),
and in the unit tests the divide's two doors hold each answer to `num-bigint`'s before a caller
sees it (`src/primitives/number/large/div_held_tests.rs`), so a fault planted in the divide fails
the tests that reach it and leaves no caller's loop turning on a wrong quotient: the mutation pass
of section 3.7 gets a verdict on each.
L6: the budget's multiples read again under the flag through the interpreter's own step, on a
scratch copy whose reservation floor was lifted so that the step's probe is not the reading, at
every length class of the multiply's and the divide's rungs (the transform's to 2^18 limbs, the
divide's to a dividend of 8 MiB): `OP_MUL` at most 6.62 times its operands' bytes, so
`STEP_PEAK_MUL` stays 7; `OP_DIV` and `OP_MOD` at most 5.001, the worst a balanced divide at the
top rung's least length, so under the flag on 64-bit pointers `STEP_PEAK_DIV` is 6 in a `cfg`
arm of its own (`src/script/spend/arithmetic_room.rs`), 12 kept without the flag and on 32-bit
pointers, where the engine's divide has not been read on a 32-bit target; the linear opcodes at
2.0 and a few bytes, inside the guard's bookkeeping that `tests/memory_profiling.rs` allows
beside every multiple; `NTT_TABLE_BYTES` unchanged, the tables held to it by
`src/primitives/number/large/ntt_tests.rs` and `tests/number_mul_peak_ntt_514.rs`. Proven by
`tests/number_div_peak_514.rs` (each reading at most the build's `STEP_PEAK_DIV`), the divide's
charge at both of its edges through the interpreter, under the floor's lowest shape, the
recursive division and the top rung with its tables
(`src/script/spend/arithmetic_room_div_tests.rs`), the same edges with a zero-padded dividend,
divisor and both, which read no more than the minimal operands of the same magnitudes, 5.001 for a
divide and 6.615 for a product at the classes read (`src/script/spend/arithmetic_room_tests_514.rs`,
`tests/number_div_peak_514.rs`), the counting allocator's pin of a small
product under the flag (`tests/script_arithmetic_allocations_378.rs`: the result's one block
alone), and an engine refusal at each arithmetic opcode's own step, one `Err` path an opcode,
each a decline where a swallowed refusal is a wrong answer (`src/script/spend/num_int_tests.rs`).
L7: in two parts. The first put `BigNumber`'s text readers and `ScriptNum`'s byte doors on the
engine. The second put `BigNumber`'s `pow`, `mod_pow` and `gcd` on it
(`src/primitives/number/powers.rs`: a power by squares over the engine's multiply, a modular
power whose every product is reduced by the engine's remainder and signed as `num-bigint`'s
`modpow` signs it, and Euclid's remainders), and compiled the rest out of the flag's build: the
bridge (`large/bridge.rs`) and the conversions to and from `num-bigint`'s value are the unit
tests' and the differential doors' alone, the first engine's file is the unit tests' oracle
alone, and the interpreter's `BigNumber` arm is the flag-off build's alone. No new rung: none of
the three is reached by an opcode, so no step budget moves. Proven by
`src/primitives/number/powers_tests.rs` (each against `num-bigint` at every threshold of the
multiply's and the divide's rungs, one limb either side, the all-ones and one-limb operands and
every sign, and each engine refusal inside them an `Err`, never an answer) and
`tests/arch_number_engine_no_bridge_514.rs`, which reads the crate as the flag's build compiles
it outside the tests and refuses the name `num_bigint` there. Owed after publication: the
mutation pass of section 3.7 on the hosted runners, the hosted 32-bit job, and the quiet host's
rows against the prototypes' figures.
The switch (#1520): the flag read by no `cfg` and every arm without it deleted, so each build runs the
engine; the flag's figures are every build's on the transform (its 7 for a product now named
`STEP_PEAK_MUL_TRANSFORM`, `STEP_PEAK_DIV` 6 on 64-bit pointers and 12 on 32-bit ones, the tables
charged) and `STEP_PEAK_MUL` is 5, the rungs below it; the flag's job's suite runs on the default
build, and `tests/arch_number_engine_no_bridge_514.rs` reads the crate as every build compiles it
outside the tests. What it owes measured is its entry,
[`docs/speed-loop.d/2026-12-17-514-the-switch.md`](../speed-loop.d/2026-12-17-514-the-switch.md).

**The scope.** The steps build the engine the prototypes measured, made whole: the three-prime
transform in its two forms, the square and the unbalanced path, the lengths that are not a power
of two, the Newton and Barrett division, the rungs below the transform, fallible reservation
everywhere, the budget's constants measured. The build is held to the prototypes' own figures in
the prototypes' record, read as ratios to `num-bigint` in the same rounds on the quiet host at L7:
ntt64 42.4x on `mul`, 58.5x on `sqr` and 18.5x on `unbal` at 16 MiB and 17.0x on `divrem` at 8 MiB;
ntt32 on wasm32 under Node 17.9x at 1 MiB and 52.9x at 16 MiB on a default build; below the
transform no slower than `num-bigint`. A row below its figure is a finding of that step, never a
speed claim. What would close the remaining distance to the fastest engine measured (section 7)
is marked `after the issue's exit` and is not a step of this plan.

| Step | Claim | Proof it carries | Waits for | What the interpreter reaches after it (under the flag) |
|---|---|---|---|---|
| L1 (built). The representation, the linear operations, bytes in and out, the decimal basecase; the seam's `Large` becomes the engine's type; every engine function returns `Result` and its `Err` is mapped to the decline (section 2.2); multiply and divide through the bridge | architecture: every answer `num-bigint`'s | the property tests of section 3.2 on the linear operations; `fuzz_script_numbers` green; the size pins of `Int` per target (`const` assertions; the hosted 32-bit job runs them); the `Err` mapping pinned under an allocator ceiling | nothing beyond the line | the engine's linear operations and conversions; multiply and divide on `num-bigint`, as today |
| L2 (built). The multiply below the transform: basecase, Karatsuba, the unbalanced form, the squares; Toom-3 only if the sweep keeps it; their thresholds set by the sweep | architecture | section 3.2 at every threshold, one limb either side; the sweep's record (section 3.5); the peak past the operands measured at each length class of its rungs, the flag's `STEP_PEAK_MUL` raised in this step if any reads above 6 | L1 | the multiply's rungs below `MUL_NTT_THRESHOLD`; above it the bridge |
| L3 (built). The 64-bit transform: balanced, square, unbalanced blocks, the non-power-of-two form of section 1.1 (packing, the peel), the split above its longest length, every buffer and table fallible, `NTT_TABLE_BYTES` bounded and charged; wired above `MUL_NTT_THRESHOLD` on 64-bit pointers | architecture | the bound's `const` assertions and the residue checks of section 3.3 at every transform length and one limb either side, the all-ones cases among them; `fuzz_number_engine` with its all-ones seeds; the memory measured at each length class (section 2.3), the flag's `STEP_PEAK_MUL` set in this step if any length reads above 6; the three mutants of section 3.3 planted by hand and watched fail | L2 | on 64-bit pointers, the whole multiply ladder; on 32-bit pointers the multiply below the transform, the bridge above |
| L4 (built). The 32-bit transform for 32-bit pointers, its block path and the split above its longest length (2^23) | architecture | section 3.3 on wasm32 under Node and on the hosted 32-bit job, the all-ones cases at 2^23 and one limb either side among them; the split above 2^23 pinned, no `assert` on the path; the peak measured on those targets (ntt32's 9.32 on `unbal` is what the block path must bring under the constant), the flag's `STEP_PEAK_MUL` raised in this step if any reads above it | L3 | on 32-bit pointers too, the whole multiply ladder |
| L5 (built). The divide: basecase, Burnikel-Ziegler, Newton and Barrett with the peel | architecture | section 3.3's division checks at every length class; the correction loop's count bounded and pinned; the peak measured at each length class, the flag's `STEP_PEAK_DIV` raised in this step if any reads above 12 | L2 (L3 for its top rung) | the divide and the remainder on the engine; nothing on the bridge but what L7 removes |
| L6 (built). The budget's figures confirmed under the flag: every multiple of section 2.3 measured again over the whole ladder and written in `cfg` arms, the allocator-ceiling tests | architecture: no step allocates past what is charged | the counting allocator and `dhat` pins under the flag; each `Err` path killed by a test (section 3.7) | L3, L4, L5 | nothing new: the same rungs, their constants confirmed |
| L7 (built). The bridge removed: no operation of the engine reaches `num-bigint` outside the tests; the quiet host's confirmation of the rows against the prototypes' figures above (an `OPEN` entry of `docs/SPEED-LOOP.md`, no claim) | the engine complete behind the flag | the whole suite with the flag on (`tests-a8-numbers`), the wasm32 slices with the flag, the mutation pass on the hosted runners (section 3.7), the residue checks for hours on the quiet host | L1 to L6 | the whole engine; `num-bigint` reached by the tests alone |
| The switch (built, #1520). The crate's own engine is the default of `BigNumber` and of the interpreter's numbers; `a8-numbers` read by no `cfg` (its name kept until 0.10, doing nothing), every `cfg` arm resolved to the engine's and every arm without it deleted; `num-bigint` a dev-dependency alone (the oracle of the tests and the benches; the fuzz crate lists it itself, and the differential doors of `internal-test-doors` hand bytes its targets compare) | speed, judged by the hosted counts of every `numbers` and `numbers_mib` row, A the line and B the switch (`docs/speed-loop.d/2026-12-17-514-the-switch.md`) | the whole suite on the default build, every test the flag's job ran; the step budget's cells that moved, each held at its boundary through the interpreter (a product's multiple 6 to 5 on the rungs below the transform, `STEP_PEAK_MUL`, and 7 on the transform, `STEP_PEAK_MUL_TRANSFORM`; `STEP_PEAK_DIV` 12 to 6 on 64-bit pointers; the transform's tables charged beside an `OP_MUL` or a divide that takes the transform); no vector, corpus total or verdict under the default budgets moved | L7 | the engine, in every build |
| After the issue's exit (not a step of this plan) | none here | each its own design and its own measurement: the wrap-around product for the Barrett step's `q * b` and the middle product for the reciprocal's correction (section 1.2); anything else that would close the distance of section 7 | the issue's exit | nothing |

This moves the issue's order: its fourth pull request was to claim speed on the large `mul`,
`op_mul_step` and `divrem` rows; here every step of the fourth pull request is an architecture step,
and the speed claim moves to the switch of the default, because the hosted counts build with fixed
features and see the engine only once it is the default (section 3.6).

**What the switch (the fifth pull request) needs measured**, before the flag is turned on: the
hosted counts of every `numbers` row, A the line and B the switch (section 3.6), no row slower by the
loop's rule; the quiet host's `numbers_large` rows, both attempts; the engine's wasm32 rows under
Node for every operation at 1 MiB and above (U2); the fuzz hours of both targets and the corpus
totals, unmoved; the memory multiples of section 2.3 on x86_64 (the hosted Linux runner) beside aarch64;
and the decision to keep `num-bigint` as a dev-dependency alone.

## 6. What is not known

| # | Not measured | The measurement that would settle it | Waits on it |
|---|---|---|---|
| U1 | the cost of lengths that are not a power of two: only powers of two were run | the sweep of section 3.5 at lengths just past each power of two, time and peak, before and after packing | L3 (the step does not land under the flag until the worst length's memory is charged) |
| U2 | wasm32 below 1 MiB on every operation, and `unbal`, `sqr` and `divrem` past 1 MiB | the prototypes' Node harness over every row of section 1 on a default and a `simd128` build | L2's thresholds on wasm32 (whether a Toom rung is built), and the switch |
| U3 | 32-bit native targets (i686) | the hosted 32-bit job running the property and residue tests, and a timing there | L4 |
| U4 | 64-bit against 32-bit limbs for the basecase on wasm32 | the sweep of L2 with each limb width on wasm32 | L1's choice of limb (it is a `cfg` alias, cheap to change before L2) |
| U5 | x86_64 at all: every row is aarch64 | the hosted counts on Linux, and the quiet host's timing if it is x86_64 | the switch |
| U6 | what bounds checks cost in the hot loops (they are zipped iterators with no indexing; the assembly was not read) | the assembly of the butterfly and pointwise loops on both targets | nothing (a speed question only) |
| U7 | a Worker's runtime itself (Node's V8 stood in for it) | the same wasm32 rows under `workerd` | the switch |
| U8 | how long a count of a 1 MiB row takes under `callgrind` on a hosted runner | one dispatch of `speed-stage1.yml` over the new rows | the rows' sizes in section 3.6 |
| U9 | #378's witness operand itself (`OP_1 <n> OP_NUM2BIN OP_INVERT`, the magnitude `2^(8n-1) - 2`); random operands alone were run | the timing on that operand at 16 MiB (its shape is the all-ones cases' of section 3.3 but for its lowest byte; it is a named case of sections 3.2 and 3.3 beside them) | nothing (the residue checks cover it in L3 and L4) |
| U10 | why this host's `num-bigint` multiply at 16 MiB is 21.85 s against the 4.43 s that #378's `CHANGELOG.md` entry records for the whole 16 MiB step (a re-measurement under load 45 to 49, not a quiet host's); the ratios do not depend on it | the rows on the quiet host | nothing |
| U11 | the twiddle cache's size bound, as a figure (a few MiB) | the cap's bytes per prime and per width, computed and pinned | L3 |
| U12 | GMP's peak memory (its own allocator, unseen by a Rust counting allocator) | none needed: GMP may not ship | nothing |

## 7. The gap

What separates the best safe prototype from the fastest engine measured (`malachite`, LGPL, which
may not ship), at the sizes the records hold, the `malachite` column from the prototypes' record's
same rounds. It describes a distance; no figure of another engine is a target of this plan (section
5 holds the build to the prototypes' own figures):

| Row | Best safe prototype | `malachite` (same rounds) | Gap |
|---|---|---|---|
| `mul` 1 KiB | ntt64 0.53x | 1.94x | the ladder below the transform |
| `mul` 16 MiB | ntt32 42.7x, ntt64 42.4x | 67.5x | 1.6 times |
| `sqr` 16 MiB | ntt32 58.6x | 106.2x | 1.8 times |
| `unbal` 16 MiB | ntt64 18.5x | 43.8x | more than twice |
| `divrem` 8 MiB | ntt64 17.0x | 35.8x | 2.1 times |

Each cause the records name, with its number, and whether the ladder closes it:

| Cause | Its number | Closed by the ladder? |
|---|---|---|
| No rung below the transform | 0.53x at 1 KiB, where `malachite` is 1.94x in the prototypes' record (1.97x in the engines' record, other rounds) and `num-bigint`'s own ladder is level | **yes**: L2's basecase and Karatsuba hold every size below the transform's threshold at `num-bigint`'s speed or better; any distance left there is after the issue's exit |
| The power-of-two transform length | work and memory double just past a power of two (4.0 to 8.0 times the operands' bytes in buffers); unseen by the bench's sizes | **yes**: section 1.1's packing and peel (L3); the bench's powers of two will not show the gain, the sweep of U1 will |
| 64 bits a coefficient where `libbf` packs up to 80 under three primes | fewer coefficients for the same product; not measured alone | **yes, in part**: the packing by cost of section 1.1 is this cause's remedy |
| The divide's full-width products | the divide is about 4.1 multiplies; the multiply's gap explains 1.6 of the divide's 2.1 | **after the issue's exit**: the wrap-around and middle products (section 5's last row); the multiply's share closes only as the multiply's gap does |
| `unsafe` | `malachite`'s unsafe lines are x86 AVX2 and its conversions; on the aarch64 host its row was its portable code | not a cause on the measured host; on x86_64 unmeasured (U5) |
| SIMD | ntt32's twice the butterflies of ntt64 on 32-bit words end level with it natively; the assembly was not read | not closed, not known to be a cause natively; on wasm32 `simd128` read 0.95 s against 1.46 s (section 1.1) |
| What `malachite` does that was not read | its sources are LGPL and were not opened; only its measured rows | **no**: whatever remains after the rows above is not attributed, and this design does not look for it in that code |

Against the engines that may ship, the safe prototype is already ahead at 16 MiB `mul`: 1.26
times `rust-mp` on one thread and 1.5 times `libbeef`, and past GMP as built there (26.5x); on
the divide at 8 MiB, 2.7 and 3.1 times `rust-mp` and `libbeef`, level with GMP (17.8x). The
records attribute the lead over `rust-mp` (the same primes and layout) to the lazy butterfly, the
in-place recombination and the single thread, not isolated by an experiment.

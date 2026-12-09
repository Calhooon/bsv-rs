# #514: safe-Rust prototypes of the large form, measured

A measurement record of the design [`design-514-large-form.md`](design-514-large-form.md), cited
there as **the prototypes' record**. Taken on 2026-12-08 against the line at `74b2da04`, on one
arm64 host that was never quiet (load 5 to 46 during the runs), with Rust 1.100.1 (for `malachite`
in the same runs). The prototypes were a scratch crate outside the tree under
`#![forbid(unsafe_code)]` (its harness and counting allocator outside that crate's library), run
natively and as `wasm32-unknown-unknown` under Node 23.10; the tables below are their rows as
measured. No prototype code is in the tree, and no figure here is a claim of this crate's speed.

Method: the engines' record's ([`measurement-514-engines.md`](measurement-514-engines.md)): the same operands (xorshift bytes, the two seeds, top byte 0x40), the same ops (`mul` n x n, `unbal` n x n/16, `sqr`, `divrem` 2n / n), five interleaved rounds a cell in one process with the order rotated, a cell the LEAST of its rounds of the operation alone, the ratio num-bigint 0.4.8's least in the same process over the engine's. malachite 0.15 and rust-mp 0.4 (one thread) were run again in the same rounds as a cross-check: their ratios land within a few percent of the engines' record (mul 16 MiB: 67.5 against 69.5, 33.9 against 32.7), so the engines' record's columns stand beside these. Correctness: on round 0 every result (quotient and remainder both) compared with num-bigint's byte for byte: **900 timed results, 0 differ**; every wasm32 result's digest equal to num-bigint's.

## The prototypes (all safe Rust, all fallible on their large buffers)

- **ntt64 (a1)**: three primes below 2^62 (the three rust-mp 0.4.0 uses), the limbs as coefficients, 128-bit products, Shoup twiddles, Harvey's lazy butterflies (values in [0,2p) / [0,4p), one conditional subtraction a butterfly), DIF forward / DIT back (no bit reversal), depth first over 2^13-value blocks, per-width twiddle tables capped at 2^15 and cached per thread, Garner CRT written in place into the residue array of P0; unbalanced operands cut into blocks against the short operand's kept transforms. Square: one transform a prime fewer (d).
- **ntt32 (a2)**: three primes below 2^30 (998244353, 754974721, 469762049), the 32-bit halves as coefficients, every product 64-bit (wasm32's `i64.mul`), lazy values below 4p < 2^32, CRT with 64-bit arithmetic alone. Its longest transform is 2^23: a product of two 16 MiB operands is its limit. Square (d). No unbalanced path (it pads).
- **ssa (c)**: Schönhage-Strassen, a negacyclic convolution of 2^k pieces in Z/(2^N+1), every twiddle and weight a shift; pointwise products recurse above 2048 limbs and call num-bigint below. k tuned on this host (k = 11 at 1 MiB, 13 at 16 MiB). Square (d).
- **(b) one 64-bit prime (2^64 - 2^32 + 1)**: not built, judged not worth a row: one prime bounds a coefficient at 2^64, so 16-bit digits; at 16 MiB that is a 2^25 transform, about 3.0 times the butterflies of ntt64 and 4 times its buffers (16 times the operands' bytes).
- **div (2)**: Newton reciprocal (MCA 3.4.1, the integer form, k = h/2 + 32 guard bits, num-bigint below 4096 bits), Barrett quotient (MCA 3.4.2), a short correction loop (at most 1 correction seen); a product whose length passes a power of two by up to 64 limbs has its excess peeled into a short num-bigint product, so the transform does not double. Over ntt64, ntt32 and ssa.

## Native, ratio to num-bigint 0.4.8 (the prototypes in bold)

| op | size | **ntt64** | **ntt32** | **ssa** | malachite | rust-mp 1t | libbeef | GMP | dashu |
|---|---|---|---|---|---|---|---|---|---|
| mul | 1 MiB | **13.6** | **13.9** | **3.1** | 27.1 | 11.7 | 12.8 | 11.9 | 4.6 |
| mul | 4 MiB | **24.2** | **24.2** | **4.5** | 41.6 | 19.6 | 22.9 | 13.3 | 7.7 |
| mul | 16 MiB | **42.4** (0.54 s) | **42.7** (0.54 s) | **6.1** (3.76 s) | 67.5 (0.34 s) | 33.9 (0.68 s) | 28.3 | 26.5 | 8.1 |
| unbal | 16 MiB | **18.5** | **11.7** | **3.8** | 43.8 | 11.4 | 16.7 | 15.7 | 10.2 |
| sqr | 16 MiB | **58.5** | **58.6** | **6.4** | 106.2 | 48.0 | 28.0 | 39.1 | 11.4 |
| divrem | 1 MiB | **7.5** | **4.2** | **1.7** | 15.4 | 2.8 | 3.2 | 12.2 | 2.1 |
| divrem | 4 MiB | **13.0** | **8.2** | **2.5** | 28.1 | 4.8 | 4.5 | 18.5 | 3.0 |
| divrem | 8 MiB | **17.0** (1.21 s) | **9.5** | **3.0** | 35.8 (0.57 s) | 6.2 | 5.5 | 17.8 | 3.6 |

(malachite and rust-mp from these runs; libbeef, GMP, dashu from the engines' record. Every size and every engine, with times: "Every cell" below.)

Crossover (the least size at which a prototype beats num-bigint by 1.3 and stays above): ntt64 mul 4 KiB, sqr 4 KiB, unbal 64 KiB, divrem 64 KiB; ntt32 mul 16 KiB, sqr 4 KiB, unbal 256 KiB, divrem 64 KiB; ssa mul 64 KiB, sqr 64 KiB, unbal 1 MiB, divrem 1 MiB. Below these no ladder was built (the prototypes built none): at 1 KiB ntt64 is 0.53x.

Division's split (ntt64, 1 MiB): 135 ms, of it the reciprocal 78 ms (about 2.4 multiplies) and the Barrett step 57 ms (two multiplies): about 4.1 multiplies in all, as malachite's divide is about 4.5 of its own multiply (61 ms / 13.5 ms).

## Peak memory (counting allocator; past the operands' bytes, as the engines' record counts it: the bytes-to-limbs copy and the written result included)

| engine | mul 16 MiB | sqr 16 MiB (one operand) | unbal 16 MiB | mul 1 MiB | divrem 1 MiB | divrem 8 MiB |
|---|---|---|---|---|---|---|
| num-bigint 0.4.8 | 5.73 | 10.92 | 3.00 | 5.75 | 5.47 | 5.48 |
| ntt64 | 5.75 | 8.50 | 3.71 | 11.00 * | 8.34 * | 5.21 |
| ntt32 | 5.42 | 9.85 | 9.32 | 8.76 * | 10.34 * | 7.90 |
| ssa | 5.51 | 7.51 | 5.72 | 5.53 | 4.69 | 5.01 |

\* includes the twiddle tables built in that call (a per-thread cache kept for the process: a few MiB, which a 1 MiB operand makes large). ntt64's own buffers are exactly 4 transform-lengths of words (3 for a square), `peak_limbs` computes them before any is reserved: 4.0 times the operands' bytes when the product's length is a power of two, up to 8.0 when it just passes one (the power-of-two transform pads; the engines' record's sizes are powers of two and never pay it).

Fallible reservation: every transform buffer, residue array and SSA buffer is `try_reserve_exact`ed before it is written (ntt64, ntt32, ssa return `Err`). NOT fallible yet: the twiddle-table cache, the division's intermediate shifts and differences (`Vec::with_capacity` / `vec!`, O(n) each), SSA's per-pointwise num-bigint products (2n limbs each, small), and ntt32's length check is an `assert` (a panic past 2^23; a shipping form returns `Err`).

## wasm32-unknown-unknown under Node 23.10 (one thread)

| build | multiply | ntt64 | ntt32 | ssa | num-bigint (same target) |
|---|---|---|---|---|---|
| default features | 1 MiB | 11.4x (114 ms) | 17.9x (72 ms) | 3.5x (373 ms) | 1.30 s |
| default features | 16 MiB | 30.3x (2.55 s) | 52.9x (1.46 s) | 6.6x (11.6 s) | 77.2 s |
| `+simd128` | 1 MiB | 14.0x (119 ms) | 24.2x (69 ms) | 4.7x (353 ms) | 1.66 s |
| `+simd128` | 16 MiB | 28.3x (3.13 s) | 93.0x (0.95 s) | 8.4x (10.6 s) | 88.8 s |
| default / simd128 | divrem 1 MiB | 5.9x / 5.6x | 5.2x / 8.1x | - | 3.06 s / 2.99 s |

At 16 MiB a num-bigint call takes 77 to 190 s here, so its rounds there are separate interleaved Node processes (two on the default build, five on simd128), and the ratio is its least over the prototype's least: this row is the noisiest of the runs (host load up to 46 while it ran). num-bigint on wasm32 runs on 32-bit digits, 3.5 times its native time at 1 MiB, so every ratio on wasm32 is larger than natively; the absolute times are the honest comparison: ntt32 +simd128 0.95 s at 16 MiB against 0.54 s natively.

## What the rows say

1. Natively ntt64 and ntt32 are level (42.4x and 42.7x at 16 MiB; 58x on the square); ntt64 wins the unbalanced row (18.5x against 11.7x: ntt32 has no block path) and the divide (17.0x against 9.5x: ntt32's divide lacks the excess peel on squares and pays its padding). SSA is last at every size (6.1x at 16 MiB).
2. On wasm32 ntt32 is the one: 1.46 s (52.9x) at 16 MiB on a default build, 0.95 s (93x, noisy) with `simd128`; ntt64 pays the 128-bit multiply's emulation (2.55 s to 3.13 s, 28x to 30x), SSA 11 s.
3. The best safe prototype against the libraries at 16 MiB multiply: 42.7x against malachite's 67.5x (same run): malachite is 1.6 times faster; against rust-mp one thread 33.9x and libbeef 28.3x it is 1.26 and 1.5 times faster; it passes GMP as built here (26.5x). Square: 58.6x against 106x (1.8 times). Divide 8 MiB: 17.0x against malachite 35.8x (2.1 times), ahead of rust-mp (6.2x) and libbeef (5.5x) by 2.7 and 3.1 times, and of GMP (17.8x) level.
4. What stands between it and malachite, each with its number: not `unsafe` (malachite's 22 unsafe lines are x86 AVX2 and its conversions: on this aarch64 host its row is its portable code); not SIMD on this host as far as measured (ntt32 runs twice the butterflies of ntt64 on 32-bit words the compiler may vectorize, and ends level with it; the assembly was not read); the algorithm and layout: our transform length is a power of two (at a size just past one the work and memory double; the bench sizes hide it), 64 bits a coefficient where libbf packs up to 80 under the same three primes (MCA's "digits per coefficient", libbeef's `bf_get_fft_size`), and no ladder below (0.53x at 1 KiB where malachite is 1.94x).
5. Against rust-mp: the same primes and the same depth-first table-capped layout; the difference is the lazy butterfly (one conditional subtraction a butterfly where rust-mp's fully reduced butterfly takes three), its in-place CRT and its single-thread run: 1.26x. Not isolated by an experiment.
6. SSA as built loses because its pointwise products are num-bigint's Toom-3 at 9 KiB (8192 of them at 16 MiB, about 2.8 s of its 3.76 s by num-bigint's measured 0.35 ms each); recursing into itself at that size was slower; its padding (N a multiple of 2^k) costs 12% at 16 MiB. Its memory is the lowest (5.5).
7. The divide is about 4.1 multiplies (reciprocal 2.4, Barrett 2); the gap to malachite's divide is mostly the multiply's gap (1.6 of its 2.1); the rest the reciprocal's full-width products, which the wrap-around (cyclic) product for q*B and a middle product for the reciprocal's correction would halve (MCA 2.4, 3.4.2), not built.
8. Peak memory the budget would charge: ntt64 multiply 5.75 counted as the engines' record counts (4.0 its buffers) at power-of-two sizes, up to about 9.75 at a size just past one; square 8.5 of the one operand; divide 5.2 at 8 MiB. The crate's 6 for `OP_MUL` holds at power-of-two lengths alone; a truncated or 3*2^k length is what keeps it everywhere.
9. Unmeasured: what bounds checks cost (the hot loops are zipped iterators with no indexing, so none is emitted there; not checked in assembly); the cost of the non-power-of-two sizes (only power-of-two sizes run); wasm32 for unbal, sqr and divrem past 1 MiB; 32-bit native targets; a Worker runtime itself (Node's V8 stands in for it); malachite's algorithms (its LGPL sources were not opened; only its measured row).

## Every cell

### mul

| size | num-bigint 0.4.8 | **ntt64** | **ntt32** | **ssa** | malachite (same run) | rustmp1 (same run) | dashu 0.6.3 (engines' record) | malachite 0.15 (engines' record) | rust-mp 1t (engines' record) | libbeef 0.2 (engines' record) | GMP (rug) (engines' record) | astro-float (engines' record) | ibig (engines' record) | nb 0.5.1 (engines' record) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 10 us | 19 us (0.53x) | 21 us (0.49x) | 48 us (0.21x) | 5 us (1.94x) | 13 us (0.76x) | 1.35x | 1.97x | 0.78x | 0.59x | 2.65x | 1.02x | 1.05x | 1.02x |
| 4 KiB | 93 us | 70 us (1.32x) | 75 us (1.23x) | 172 us (0.54x) | 48 us (1.93x) | 120 us (0.77x) | 1.35x | 1.93x | 0.76x | 1.21x | 3.29x | 1.04x | 1.08x | 1.01x |
| 16 KiB | 780 us | 291 us (2.68x) | 317 us (2.46x) | 841 us (0.93x) | 143 us (5.45x) | 375 us (2.08x) | 1.40x | 5.22x | 1.99x | 2.27x | 3.52x | 0.94x | 1.10x | 0.99x |
| 64 KiB | 6.1 ms | 1.3 ms (4.76x) | 1.4 ms (4.46x) | 4.2 ms (1.46x) | 760 us (7.98x) | 1.6 ms (3.77x) | 1.62x | 8.02x | 3.59x | 3.98x | 5.55x | 1.19x | 0.98x | 0.99x |
| 256 KiB | 48.3 ms | 5.8 ms (8.27x) | 5.9 ms (8.24x) | 22.5 ms (2.14x) | 3.0 ms (15.94x) | 6.9 ms (7.03x) | 2.69x | 15.20x | 6.74x | 7.13x | 8.67x | 1.45x | 1.09x | 0.99x |
| 1 MiB | 366.4 ms | 27.0 ms (13.55x) | 26.4 ms (13.85x) | 120.2 ms (3.05x) | 13.5 ms (27.12x) | 31.3 ms (11.71x) | 4.60x | 26.51x | 11.80x | 12.81x | 11.93x | 2.15x | 1.04x | 0.99x |
| 4 MiB | 2.94 s | 121.4 ms (24.18x) | 121.5 ms (24.17x) | 656.0 ms (4.48x) | 70.6 ms (41.60x) | 150.2 ms (19.55x) | 7.67x | 44.11x | 20.41x | 22.85x | 13.27x | 3.19x | 1.11x | 1.00x |
| 16 MiB | 22.90 s | 540.0 ms (42.40x) | 536.2 ms (42.70x) | 3.76 s (6.08x) | 339.0 ms (67.54x) | 675.6 ms (33.89x) | 8.13x | 69.47x | 32.65x | 28.32x | 26.49x | 4.52x | 0.99x | 1.01x |

Spread across rounds (max - min over min): median 16%, largest 311%.

### unbal

| size | num-bigint 0.4.8 | **ntt64** | **ntt32** | **ssa** | malachite (same run) | rustmp1 (same run) | dashu 0.6.3 (engines' record) | malachite 0.15 (engines' record) | rust-mp 1t (engines' record) | libbeef 0.2 (engines' record) | GMP (rug) (engines' record) | astro-float (engines' record) | ibig (engines' record) | nb 0.5.1 (engines' record) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 16 KiB | 166 us | 237 us (0.70x) | 282 us (0.59x) | 415 us (0.40x) | 81 us (2.06x) | 252 us (0.66x) | 1.31x | 2.03x | 0.65x | 0.98x | 2.94x | 0.98x | 1.03x | 0.94x |
| 64 KiB | 1.4 ms | 858 us (1.69x) | 1.1 ms (1.26x) | 2.0 ms (0.72x) | 321 us (4.52x) | 2.0 ms (0.72x) | 1.32x | 4.68x | 0.75x | 2.01x | 3.52x | 0.96x | 1.06x | 1.02x |
| 256 KiB | 12.4 ms | 3.5 ms (3.50x) | 5.3 ms (2.35x) | 10.0 ms (1.24x) | 1.6 ms (7.99x) | 6.3 ms (1.97x) | 1.39x | 7.97x | 1.99x | 3.90x | 5.12x | 0.93x | 1.11x | 1.00x |
| 1 MiB | 97.4 ms | 15.6 ms (6.23x) | 24.2 ms (4.02x) | 53.4 ms (1.82x) | 6.7 ms (14.61x) | 25.5 ms (3.81x) | 3.65x | 14.28x | 3.84x | 6.93x | 7.82x | 1.19x | 0.99x | 0.99x |
| 4 MiB | 775.2 ms | 70.6 ms (10.98x) | 109.0 ms (7.11x) | 284.8 ms (2.72x) | 30.0 ms (25.87x) | 115.0 ms (6.74x) | 6.45x | 27.02x | 6.76x | 12.81x | 10.85x | 1.45x | 1.09x | 0.98x |
| 16 MiB | 5.88 s | 318.0 ms (18.48x) | 501.6 ms (11.72x) | 1.56 s (3.77x) | 134.2 ms (43.80x) | 514.1 ms (11.43x) | 10.20x | 43.75x | 11.52x | 16.65x | 15.72x | 2.13x | 1.03x | 0.99x |

Spread across rounds (max - min over min): median 10%, largest 110%.

### sqr

| size | num-bigint 0.4.8 | **ntt64** | **ntt32** | **ssa** | malachite (same run) | rustmp1 (same run) | dashu 0.6.3 (engines' record) | malachite 0.15 (engines' record) | rust-mp 1t (engines' record) | libbeef 0.2 (engines' record) | GMP (rug) (engines' record) | astro-float (engines' record) | ibig (engines' record) | nb 0.5.1 (engines' record) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 11 us | 15 us (0.72x) | 16 us (0.67x) | 40 us (0.27x) | 5 us (2.11x) | 8 us (1.40x) | 1.96x | 2.08x | 1.39x | 0.59x | 3.72x | 1.02x | 1.04x | 1.00x |
| 4 KiB | 93 us | 51 us (1.81x) | 58 us (1.61x) | 141 us (0.66x) | 26 us (3.55x) | 85 us (1.09x) | 1.87x | 3.71x | 1.08x | 1.18x | 4.35x | 1.00x | 1.06x | 1.00x |
| 16 KiB | 792 us | 218 us (3.64x) | 232 us (3.41x) | 699 us (1.13x) | 113 us (6.98x) | 286 us (2.76x) | 1.94x | 6.77x | 2.79x | 2.26x | 4.83x | 0.94x | 1.11x | 1.01x |
| 64 KiB | 6.0 ms | 953 us (6.28x) | 991 us (6.04x) | 3.7 ms (1.62x) | 570 us (10.50x) | 1.2 ms (5.11x) | 2.06x | 10.94x | 4.92x | 3.93x | 8.40x | 1.16x | 0.98x | 0.99x |
| 256 KiB | 48.9 ms | 4.2 ms (11.69x) | 4.2 ms (11.57x) | 20.3 ms (2.41x) | 2.4 ms (20.40x) | 5.0 ms (9.69x) | 3.64x | 20.88x | 9.38x | 7.32x | 12.41x | 1.47x | 1.08x | 1.01x |
| 1 MiB | 379.9 ms | 18.9 ms (20.13x) | 18.9 ms (20.07x) | 110.7 ms (3.43x) | 10.4 ms (36.66x) | 22.4 ms (16.99x) | 6.13x | 38.07x | 16.25x | 12.91x | 20.05x | 2.11x | 1.04x | 0.99x |
| 4 MiB | 2.92 s | 84.5 ms (34.56x) | 84.4 ms (34.57x) | 608.3 ms (4.80x) | 44.5 ms (65.59x) | 100.5 ms (29.04x) | 10.66x | 65.22x | 28.77x | 23.11x | 20.37x | 3.19x | 1.10x | 1.01x |
| 16 MiB | 21.88 s | 374.3 ms (58.45x) | 373.5 ms (58.57x) | 3.44 s (6.36x) | 206.1 ms (106.16x) | 455.5 ms (48.02x) | 11.39x | 99.85x | 47.49x | 28.01x | 39.06x | 4.48x | 0.98x | 0.99x |

Spread across rounds (max - min over min): median 12%, largest 414%.

### divrem

| size | num-bigint 0.4.8 | **ntt64** | **ntt32** | **ssa** | malachite (same run) | rustmp1 (same run) | dashu 0.6.3 (engines' record) | malachite 0.15 (engines' record) | rust-mp 1t (engines' record) | libbeef 0.2 (engines' record) | GMP (rug) (engines' record) | astro-float (engines' record) | ibig (engines' record) | nb 0.5.1 (engines' record) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 25 us | 93 us (0.27x) | 150 us (0.17x) | 49 us (0.51x) | 14 us (1.79x) | 33 us (0.75x) | 1.32x | 1.72x | 0.75x | 0.15x | 2.91x | - | 1.17x | 0.98x |
| 4 KiB | 210 us | 360 us (0.58x) | 571 us (0.37x) | 851 us (0.25x) | 108 us (1.94x) | 477 us (0.44x) | 1.43x | 1.98x | 0.46x | 0.28x | 3.02x | - | 1.21x | 0.99x |
| 16 KiB | 1.9 ms | 1.5 ms (1.27x) | 2.6 ms (0.70x) | 3.9 ms (0.47x) | 699 us (2.66x) | 7.4 ms (0.25x) | 1.45x | 2.64x | 0.24x | 0.56x | 3.59x | - | 1.17x | 0.99x |
| 64 KiB | 15.2 ms | 6.4 ms (2.37x) | 11.1 ms (1.37x) | 19.4 ms (0.79x) | 3.0 ms (5.11x) | 17.6 ms (0.86x) | 1.39x | 5.11x | 0.86x | 0.99x | 5.78x | - | 1.13x | 1.01x |
| 256 KiB | 120.8 ms | 27.7 ms (4.36x) | 43.9 ms (2.75x) | 103.5 ms (1.17x) | 13.9 ms (8.69x) | 77.6 ms (1.56x) | 1.59x | 8.73x | 1.49x | 1.80x | 9.18x | - | 1.09x | 1.00x |
| 1 MiB | 945.0 ms | 126.5 ms (7.47x) | 224.8 ms (4.20x) | 544.3 ms (1.74x) | 61.2 ms (15.44x) | 341.7 ms (2.77x) | 2.10x | 15.77x | 2.37x | 3.18x | 12.22x | - | 1.08x | 1.00x |
| 4 MiB | 7.31 s | 562.6 ms (13.00x) | 891.7 ms (8.20x) | 2.92 s (2.50x) | 259.9 ms (28.14x) | 1.53 s (4.79x) | 2.97x | 27.76x | 4.66x | 4.53x | 18.53x | - | 1.06x | 1.00x |
| 8 MiB | 20.51 s | 1.21 s (17.02x) | 2.15 s (9.52x) | 6.89 s (2.98x) | 572.4 ms (35.84x) | 3.30 s (6.21x) | 3.58x | 35.09x | 6.22x | 5.48x | 17.77x | - | 1.07x | 1.00x |

Spread across rounds (max - min over min): median 4%, largest 25%.

### crossovers: the least size at which the prototype beats num-bigint 0.4.8 by 1.3 or more and stays above at every larger size

- mul, ntt64: 4 KiB
- mul, ntt32: 16 KiB
- mul, ssa: 64 KiB
- unbal, ntt64: 64 KiB
- unbal, ntt32: 256 KiB
- unbal, ssa: 1 MiB
- sqr, ntt64: 4 KiB
- sqr, ntt32: 4 KiB
- sqr, ssa: 64 KiB
- divrem, ntt64: 64 KiB
- divrem, ntt32: 64 KiB
- divrem, ssa: 1 MiB

### peak memory past the operands, a multiple of the operands' bytes

| engine | op | size | multiple | MiB |
|---|---|---|---|---|
| ntt64 | divrem | 8 MiB | 5.21 | 125 |
| ntt32 | divrem | 8 MiB | 7.90 | 190 |
| ssa | divrem | 8 MiB | 5.01 | 120 |
| nb4 | mul | 16 MiB | 5.73 | 183 |
| nb4 | sqr | 16 MiB | 10.92 | 175 |
| nb4 | unbal | 16 MiB | 3.00 | 51 |
| nb4 | mul | 1 MiB | 5.75 | 11 |
| nb4 | divrem | 1 MiB | 5.47 | 16 |
| ntt64 | mul | 16 MiB | 5.75 | 184 |
| ntt64 | sqr | 16 MiB | 8.50 | 136 |
| ntt64 | unbal | 16 MiB | 3.71 | 63 |
| ntt64 | mul | 1 MiB | 11.00 | 22 |
| ntt64 | divrem | 1 MiB | 8.34 | 25 |
| ntt32 | mul | 16 MiB | 5.42 | 174 |
| ntt32 | sqr | 16 MiB | 9.85 | 158 |
| ntt32 | unbal | 16 MiB | 9.32 | 159 |
| ntt32 | mul | 1 MiB | 8.76 | 18 |
| ntt32 | divrem | 1 MiB | 10.34 | 31 |
| ssa | mul | 16 MiB | 5.51 | 176 |
| ssa | sqr | 16 MiB | 7.51 | 120 |
| ssa | unbal | 16 MiB | 5.72 | 97 |
| ssa | mul | 1 MiB | 5.53 | 11 |
| ssa | divrem | 1 MiB | 4.69 | 14 |
| nb4 | divrem | 8 MiB | 5.48 | 131 |

### wasm32-unknown-unknown under Node, one thread (least of the rounds; ratio to num-bigint 0.4.8 built for the same target, least of its rounds; at 16 MiB the rounds are separate Node processes, interleaved, since one num-bigint call there takes 77 to 190 s; every result's digest compared with num-bigint's)

| build | op | size | engine | rounds | least | ratio | equal |
|---|---|---|---|---|---|---|---|
| base | divrem | 1 MiB | nb4 | 5 | 3.06 s | 1.00x | True |
| base | divrem | 1 MiB | ntt32 | 5 | 593.8 ms | 5.16x | True |
| base | divrem | 1 MiB | ntt64 | 5 | 521.6 ms | 5.88x | True |
| base | mul | 1 MiB | nb4 | 5 | 1.30 s | 1.00x | True |
| base | mul | 1 MiB | ntt32 | 5 | 72.5 ms | 17.88x | True |
| base | mul | 1 MiB | ntt64 | 5 | 114.1 ms | 11.37x | True |
| base | mul | 1 MiB | ssa | 5 | 372.7 ms | 3.48x | True |
| base | mul | 16 MiB | nb4 | 2 | 77.17 s | 1.00x | True |
| base | mul | 16 MiB | ntt32 | 6 | 1.46 s | 52.86x | True |
| base | mul | 16 MiB | ntt64 | 6 | 2.55 s | 30.26x | True |
| base | mul | 16 MiB | ssa | 5 | 11.64 s | 6.63x | True |
| simd128 | divrem | 1 MiB | nb4 | 5 | 2.99 s | 1.00x | True |
| simd128 | divrem | 1 MiB | ntt32 | 5 | 369.7 ms | 8.08x | True |
| simd128 | divrem | 1 MiB | ntt64 | 5 | 529.5 ms | 5.64x | True |
| simd128 | mul | 1 MiB | nb4 | 5 | 1.66 s | 1.00x | True |
| simd128 | mul | 1 MiB | ntt32 | 5 | 68.9 ms | 24.16x | True |
| simd128 | mul | 1 MiB | ntt64 | 5 | 119.1 ms | 13.96x | True |
| simd128 | mul | 1 MiB | ssa | 5 | 353.4 ms | 4.71x | True |
| simd128 | mul | 16 MiB | nb4 | 5 | 88.75 s | 1.00x | True |
| simd128 | mul | 16 MiB | ntt32 | 5 | 954.3 ms | 93.00x | True |
| simd128 | mul | 16 MiB | ntt64 | 5 | 3.13 s | 28.32x | True |
| simd128 | mul | 16 MiB | ssa | 5 | 10.57 s | 8.40x | True |

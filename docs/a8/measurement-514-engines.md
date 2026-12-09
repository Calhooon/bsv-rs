# #514: the published engines measured on the large form's work

A measurement record of the design [`design-514-large-form.md`](design-514-large-form.md), cited
there as **the engines' record**. Taken on 2026-12-08 against the line at `c2db7724`, on one
arm64 host that was never quiet (other work ran throughout), with Rust 1.100.1 (`malachite`
0.15.0 needs it). The harness was a scratch crate outside the tree, one process an engine and a
configuration; the tables below are its rows as measured. No figure here is a claim of this
crate's speed.

Method (BigBench's shape: the same work for every engine, one table, a correctness column): operands are xorshift bytes from the bench rows' two seeds, top byte `0x40` set and `0x80` clear, in the script's encoding (a little-endian magnitude). Every engine reads the bytes into its own type, does the operation, writes the result back to bytes. Five interleaved rounds a size, the engine order rotated each round; a cell is the LEAST time of its five rounds of the operation alone (conversion timed apart); below 1 MiB a cell repeats the call (400 at 1 KiB down to 2 at 256 KiB) and reports per call. The ratio is num-bigint 0.4.8's least time in the SAME process and rounds over the engine's: above 1 is faster than num-bigint; within 1.3 either way is `level`. On round 0 every result (both quotient and remainder for the divide) was compared with num-bigint 0.4.8's byte for byte: **no engine differed at any size** (292 cells, 0 differ, none capped at the 60 s cap).

Work: `mul` n by n bytes; `unbal` n by n/16; `sqr` n (the engine's square where it has one: dashu `sqr`, malachite `Square`, rust-mp `square`, GMP `square`; num-bigint, ibig, libbeef and astro-float multiply the number by itself); `divrem` 2n by n, quotient and remainder, to n = 8 MiB (a 16 MiB dividend; one round of all engines took about 75 s there).

rust-mp fans its multiply over every core by default; `rust-mp (1 thread)` is held to one by `rump::parallelism::with_budget(1, ..)` and is the comparable column (the interpreter runs one thread; a Worker has one).

## Time
### mul

| size | num-bigint 0.4.8 | num-bigint 0.5.1 | dashu-int 0.6.3 | ibig 0.3.6 | malachite-nz 0.15.0 | rust-mp 0.4.0 (all cores) | rust-mp 0.4.0 (1 thread) | libbeef 0.2.0 | astro-float 0.9.6 | rug 1.30.0 (GMP) |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 10.9 us (level) | 10.8 us (level) | 8.1 us (1.35x) | 10.4 us (level) | 5.6 us (1.97x) | 13.8 us (level) | 13.2 us (level) | 18.5 us (0.59x) | 10.0 us (level) | 4.1 us (2.65x) |
| 4 KiB | 96.7 us (level) | 95.7 us (level) | 71.6 us (1.35x) | 89.9 us (level) | 50.2 us (1.93x) | 124.6 us (level) | 124.0 us (0.76x) | 80.2 us (level) | 90.2 us (level) | 29.4 us (3.29x) |
| 16 KiB | 805.3 us (level) | 813.1 us (level) | 574.2 us (1.40x) | 731.3 us (level) | 154.2 us (5.22x) | 403.0 us (2.00x) | 390.1 us (1.99x) | 355.5 us (2.27x) | 822.1 us (level) | 228.9 us (3.52x) |
| 64 KiB | 6.14 ms (level) | 6.17 ms (level) | 3.78 ms (1.62x) | 6.26 ms (level) | 765.2 us (8.02x) | 2.65 ms (2.31x) | 1.64 ms (3.59x) | 1.54 ms (3.98x) | 4.96 ms (level) | 1.11 ms (5.55x) |
| 256 KiB | 49.65 ms (level) | 50.00 ms (level) | 18.48 ms (2.69x) | 45.64 ms (level) | 3.27 ms (15.20x) | 8.22 ms (6.04x) | 7.26 ms (6.74x) | 6.97 ms (7.13x) | 33.74 ms (1.45x) | 5.72 ms (8.67x) |
| 1 MiB | 365.91 ms (level) | 370.65 ms (level) | 79.49 ms (4.60x) | 353.12 ms (level) | 13.80 ms (26.51x) | 13.35 ms (27.41x) | 30.91 ms (11.80x) | 28.57 ms (12.81x) | 169.67 ms (2.15x) | 30.68 ms (11.93x) |
| 4 MiB | 2.93 s (level) | 2.94 s (level) | 381.47 ms (7.67x) | 2.65 s (level) | 66.36 ms (44.11x) | 45.85 ms (63.84x) | 142.88 ms (20.41x) | 128.10 ms (22.85x) | 913.85 ms (3.19x) | 220.49 ms (13.27x) |
| 16 MiB | 21.85 s (level) | 21.63 s (level) | 2.69 s (8.13x) | 22.15 s (level) | 314.61 ms (69.47x) | 195.76 ms (111.64x) | 659.46 ms (32.65x) | 771.72 ms (28.32x) | 4.76 s (4.52x) | 824.88 ms (26.49x) |

Spread across rounds (max - min over min): median 15%, largest 384%.

### unbal

| size | num-bigint 0.4.8 | num-bigint 0.5.1 | dashu-int 0.6.3 | ibig 0.3.6 | malachite-nz 0.15.0 | rust-mp 0.4.0 (all cores) | rust-mp 0.4.0 (1 thread) | libbeef 0.2.0 | astro-float 0.9.6 | rug 1.30.0 (GMP) |
|---|---|---|---|---|---|---|---|---|---|---|
| 16 KiB | 170.2 us (level) | 180.2 us (level) | 129.5 us (1.31x) | 165.7 us (level) | 83.7 us (2.03x) | 265.5 us (0.64x) | 264.0 us (0.65x) | 174.2 us (level) | 174.8 us (level) | 58.0 us (2.94x) |
| 64 KiB | 1.52 ms (level) | 1.49 ms (level) | 1.15 ms (1.32x) | 1.43 ms (level) | 323.6 us (4.68x) | 2.08 ms (0.73x) | 2.03 ms (0.75x) | 753.1 us (2.01x) | 1.58 ms (level) | 431.0 us (3.52x) |
| 256 KiB | 12.73 ms (level) | 12.73 ms (level) | 9.19 ms (1.39x) | 11.47 ms (level) | 1.60 ms (7.97x) | 6.33 ms (2.01x) | 6.40 ms (1.99x) | 3.26 ms (3.90x) | 13.73 ms (level) | 2.49 ms (5.12x) |
| 1 MiB | 97.40 ms (level) | 98.62 ms (level) | 26.67 ms (3.65x) | 98.03 ms (level) | 6.82 ms (14.28x) | 32.81 ms (2.97x) | 25.32 ms (3.84x) | 14.05 ms (6.93x) | 81.47 ms (level) | 12.45 ms (7.82x) |
| 4 MiB | 806.35 ms (level) | 820.17 ms (level) | 124.95 ms (6.45x) | 739.85 ms (level) | 29.84 ms (27.02x) | 97.00 ms (8.31x) | 114.36 ms (6.76x) | 62.97 ms (12.81x) | 532.99 ms (1.45x) | 74.35 ms (10.85x) |
| 16 MiB | 5.97 s (level) | 6.01 s (level) | 584.93 ms (10.20x) | 5.77 s (level) | 136.36 ms (43.75x) | 221.12 ms (26.98x) | 515.76 ms (11.52x) | 358.21 ms (16.65x) | 2.78 s (2.13x) | 379.42 ms (15.72x) |

Spread across rounds (max - min over min): median 6%, largest 134%.

### sqr

| size | num-bigint 0.4.8 | num-bigint 0.5.1 | dashu-int 0.6.3 | ibig 0.3.6 | malachite-nz 0.15.0 | rust-mp 0.4.0 (all cores) | rust-mp 0.4.0 (1 thread) | libbeef 0.2.0 | astro-float 0.9.6 | rug 1.30.0 (GMP) |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 10.7 us (level) | 10.7 us (level) | 5.4 us (1.96x) | 10.2 us (level) | 5.1 us (2.08x) | 7.8 us (1.36x) | 7.5 us (1.39x) | 18.0 us (0.59x) | 10.2 us (level) | 2.9 us (3.72x) |
| 4 KiB | 94.2 us (level) | 94.5 us (level) | 50.3 us (1.87x) | 88.9 us (level) | 25.4 us (3.71x) | 83.9 us (level) | 87.3 us (level) | 79.6 us (level) | 93.9 us (level) | 21.6 us (4.35x) |
| 16 KiB | 774.8 us (level) | 765.7 us (level) | 398.8 us (1.94x) | 699.4 us (level) | 114.4 us (6.77x) | 286.1 us (2.71x) | 280.5 us (2.79x) | 342.2 us (2.26x) | 834.6 us (level) | 160.4 us (4.83x) |
| 64 KiB | 6.00 ms (level) | 6.04 ms (level) | 2.91 ms (2.06x) | 6.13 ms (level) | 548.9 us (10.94x) | 2.10 ms (2.85x) | 1.22 ms (4.92x) | 1.53 ms (3.93x) | 5.16 ms (level) | 715.1 us (8.40x) |
| 256 KiB | 48.60 ms (level) | 48.26 ms (level) | 13.35 ms (3.64x) | 45.18 ms (level) | 2.33 ms (20.88x) | 5.09 ms (9.54x) | 5.10 ms (9.38x) | 6.64 ms (7.32x) | 32.63 ms (1.47x) | 3.92 ms (12.41x) |
| 1 MiB | 372.07 ms (level) | 377.25 ms (level) | 60.73 ms (6.13x) | 358.47 ms (level) | 9.77 ms (38.07x) | 11.85 ms (31.40x) | 22.34 ms (16.25x) | 28.82 ms (12.91x) | 172.18 ms (2.11x) | 18.56 ms (20.05x) |
| 4 MiB | 2.94 s (level) | 2.90 s (level) | 275.99 ms (10.66x) | 2.67 s (level) | 45.12 ms (65.22x) | 33.78 ms (87.11x) | 100.00 ms (28.77x) | 127.33 ms (23.11x) | 902.11 ms (3.19x) | 144.50 ms (20.37x) |
| 16 MiB | 21.38 s (level) | 21.51 s (level) | 1.88 s (11.39x) | 21.83 s (level) | 214.14 ms (99.85x) | 159.22 ms (134.28x) | 447.57 ms (47.49x) | 763.45 ms (28.01x) | 4.74 s (4.48x) | 547.38 ms (39.06x) |

Spread across rounds (max - min over min): median 8%, largest 178%.

### divrem

| size | num-bigint 0.4.8 | num-bigint 0.5.1 | dashu-int 0.6.3 | ibig 0.3.6 | malachite-nz 0.15.0 | rust-mp 0.4.0 (all cores) | rust-mp 0.4.0 (1 thread) | libbeef 0.2.0 | rug 1.30.0 (GMP) |
|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 23.5 us (level) | 24.1 us (level) | 17.9 us (1.32x) | 20.2 us (level) | 13.7 us (1.72x) | 32.6 us (0.72x) | 33.2 us (0.75x) | 160.0 us (0.15x) | 8.1 us (2.91x) |
| 4 KiB | 216.1 us (level) | 218.0 us (level) | 151.3 us (1.43x) | 179.2 us (level) | 109.0 us (1.98x) | 471.3 us (0.46x) | 484.1 us (0.46x) | 776.4 us (0.28x) | 71.5 us (3.02x) |
| 16 KiB | 1.88 ms (level) | 1.89 ms (level) | 1.30 ms (1.45x) | 1.61 ms (level) | 710.8 us (2.64x) | 7.49 ms (0.25x) | 7.46 ms (0.24x) | 3.35 ms (0.56x) | 523.1 us (3.59x) |
| 64 KiB | 15.52 ms (level) | 15.34 ms (level) | 11.18 ms (1.39x) | 13.74 ms (level) | 3.04 ms (5.11x) | 21.37 ms (0.73x) | 17.49 ms (level) | 15.60 ms (level) | 2.69 ms (5.78x) |
| 256 KiB | 119.78 ms (level) | 119.93 ms (level) | 75.14 ms (1.59x) | 109.89 ms (level) | 13.72 ms (8.73x) | 63.22 ms (1.89x) | 89.98 ms (1.49x) | 66.68 ms (1.80x) | 13.05 ms (9.18x) |
| 1 MiB | 952.62 ms (level) | 948.96 ms (level) | 453.95 ms (2.10x) | 881.42 ms (level) | 60.39 ms (15.77x) | 194.63 ms (4.89x) | 410.88 ms (2.37x) | 299.33 ms (3.18x) | 77.93 ms (12.22x) |
| 4 MiB | 7.37 s (level) | 7.36 s (level) | 2.48 s (2.97x) | 6.97 s (level) | 265.58 ms (27.76x) | 555.31 ms (13.28x) | 1.57 s (4.66x) | 1.63 s (4.53x) | 397.90 ms (18.53x) |
| 8 MiB | 20.54 s (level) | 20.49 s (level) | 5.74 s (3.58x) | 19.27 s (level) | 585.55 ms (35.09x) | 1.07 s (19.19x) | 3.31 s (6.22x) | 3.75 s (5.48x) | 1.16 s (17.77x) |

Spread across rounds (max - min over min): median 3%, largest 49%.

### getting in and out (bytes to the engine's type and back), mul operands, both operands in, the product out

| size | num-bigint 0.4.8 | num-bigint 0.5.1 | dashu-int 0.6.3 | ibig 0.3.6 | malachite-nz 0.15.0 | rust-mp 0.4.0 (all cores) | rust-mp 0.4.0 (1 thread) | libbeef 0.2.0 | astro-float 0.9.6 | rug 1.30.0 (GMP) |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 KiB | 0.9 us + 1.1 us (19% of the op) | 0.9 us + 1.1 us (19% of the op) | 0.1 us + 0.1 us (3% of the op) | 0.1 us + 0.1 us (2% of the op) | 0.7 us + 0.2 us (17% of the op) | 0.5 us + 1.0 us (11% of the op) | 0.5 us + 0.9 us (11% of the op) | 0.9 us + 0.4 us (7% of the op) | 0.9 us + 0.4 us (13% of the op) | 3.6 us + 4.4 us (194% of the op) |
| 4 KiB | 3.5 us + 4.4 us (8% of the op) | 3.5 us + 4.4 us (8% of the op) | 0.3 us + 0.5 us (1% of the op) | 0.2 us + 0.5 us (1% of the op) | 2.7 us + 0.7 us (7% of the op) | 2.1 us + 3.9 us (5% of the op) | 2.0 us + 3.9 us (5% of the op) | 3.2 us + 1.4 us (6% of the op) | 3.2 us + 1.3 us (5% of the op) | 14.3 us + 17.4 us (108% of the op) |
| 16 KiB | 14.1 us + 17.5 us (4% of the op) | 14.1 us + 17.5 us (4% of the op) | 2.0 us + 2.1 us (1% of the op) | 1.3 us + 5.3 us (1% of the op) | 10.2 us + 4.3 us (9% of the op) | 8.2 us + 15.5 us (6% of the op) | 7.9 us + 15.0 us (6% of the op) | 14.0 us + 6.5 us (6% of the op) | 12.9 us + 7.1 us (2% of the op) | 57.3 us + 69.7 us (56% of the op) |
| 64 KiB | 55.3 us + 69.9 us (2% of the op) | 55.5 us + 69.9 us (2% of the op) | 6.4 us + 25.4 us (1% of the op) | 4.9 us + 20.3 us (0% of the op) | 40.5 us + 12.2 us (7% of the op) | 33.3 us + 63.9 us (4% of the op) | 32.6 us + 61.5 us (6% of the op) | 56.5 us + 24.6 us (5% of the op) | 50.0 us + 37.9 us (2% of the op) | 229.2 us + 279.4 us (46% of the op) |
| 256 KiB | 219.2 us + 278.3 us (1% of the op) | 220.3 us + 277.9 us (1% of the op) | 20.2 us + 81.1 us (1% of the op) | 16.0 us + 108.6 us (0% of the op) | 163.3 us + 63.4 us (7% of the op) | 128.3 us + 251.2 us (5% of the op) | 130.4 us + 241.5 us (5% of the op) | 192.6 us + 140.5 us (5% of the op) | 208.5 us + 142.3 us (1% of the op) | 916.4 us + 1.13 ms (36% of the op) |
| 1 MiB | 813.7 us + 1.05 ms (1% of the op) | 877.2 us + 1.10 ms (1% of the op) | 66.9 us + 123.6 us (0% of the op) | 48.0 us + 116.0 us (0% of the op) | 606.4 us + 401.2 us (7% of the op) | 492.5 us + 983.7 us (11% of the op) | 485.2 us + 970.4 us (5% of the op) | 752.3 us + 719.8 us (5% of the op) | 799.0 us + 311.0 us (1% of the op) | 3.47 ms + 4.35 ms (25% of the op) |
| 4 MiB | 3.46 ms + 4.36 ms (0% of the op) | 3.47 ms + 4.28 ms (0% of the op) | 260.1 us + 2.01 ms (1% of the op) | 261.1 us + 751.8 us (0% of the op) | 3.24 ms + 1.88 ms (8% of the op) | 1.99 ms + 3.77 ms (13% of the op) | 1.97 ms + 3.90 ms (4% of the op) | 3.84 ms + 2.90 ms (5% of the op) | 3.41 ms + 2.79 ms (1% of the op) | 14.46 ms + 17.25 ms (14% of the op) |
| 16 MiB | 13.86 ms + 17.09 ms (0% of the op) | 13.89 ms + 17.91 ms (0% of the op) | 1.10 ms + 5.12 ms (0% of the op) | 1.34 ms + 7.30 ms (0% of the op) | 11.01 ms + 11.50 ms (7% of the op) | 8.37 ms + 16.20 ms (13% of the op) | 8.34 ms + 15.60 ms (4% of the op) | 12.40 ms + 10.06 ms (3% of the op) | 13.98 ms + 9.74 ms (0% of the op) | 59.27 ms + 71.20 ms (16% of the op) |


rug's in and out go through its generic byte-digit conversion (`from_digits`/`write_digits` over `u8`), not its limb door; they are slow and are kept out of its operation column.

### crossovers: the least size at which the engine beats num-bigint 0.4.8 by 1.3 or more (and stays above at every larger size run)

- mul, num-bigint 0.5.1: never in the sizes run
- mul, dashu-int 0.6.3: 1 KiB
- mul, ibig 0.3.6: never in the sizes run
- mul, malachite-nz 0.15.0: 1 KiB
- mul, rust-mp 0.4.0 (all cores): 16 KiB
- mul, rust-mp 0.4.0 (1 thread): 16 KiB
- mul, libbeef 0.2.0: 16 KiB
- mul, astro-float 0.9.6: 256 KiB
- mul, rug 1.30.0 (GMP): 1 KiB
- divrem, num-bigint 0.5.1: never in the sizes run
- divrem, dashu-int 0.6.3: 1 KiB
- divrem, ibig 0.3.6: never in the sizes run
- divrem, malachite-nz 0.15.0: 1 KiB
- divrem, rust-mp 0.4.0 (all cores): 256 KiB
- divrem, rust-mp 0.4.0 (1 thread): 256 KiB
- divrem, libbeef 0.2.0: 256 KiB
- divrem, rug 1.30.0 (GMP): 1 KiB


## Memory

Peak bytes held past the operands' own bytes while one call runs (read the operands into the engine, compute, write the result's bytes), as a multiple of the operands' bytes: the figure `arithmetic_room.rs`'s `STEP_PEAK_*` charges (today `STEP_PEAK_MUL` 6, `STEP_PEAK_DIV` 12). Counted by a counting global allocator in the scratch crate, one process an engine.


| engine | mul 16 MiB x 16 MiB | divrem 8 MiB / 4 MiB |
|---|---|---|
| num-bigint 0.4.8 | 5.73 (183 MiB) | 5.37 (64 MiB) |
| num-bigint 0.5.1 | 5.73 (183 MiB) | 5.37 (64 MiB) |
| dashu-int 0.6.3 | 27.25 (872 MiB) | 18.79 (225 MiB) |
| ibig 0.3.6 | 4.25 (136 MiB) | 3.21 (39 MiB) |
| malachite-nz 0.15.0 | 14.00 (448 MiB) | 7.67 (92 MiB) |
| rust-mp 0.4.0 (all cores) | 10.31 (330 MiB) | 15.33 (184 MiB) |
| rust-mp 0.4.0 (1 thread) | 10.31 (330 MiB) | 15.33 (184 MiB) |
| libbeef 0.2.0 | 4.51 (144 MiB) | 15.35 (184 MiB) |
| astro-float 0.9.6 | 11.06 (354 MiB) | not run |
| rug 1.30.0 (GMP) | 1.00 (32 MiB) | 1.33 (16 MiB) |

GMP's figure is its result alone: GMP takes its scratch through its own allocator (and the stack), which a Rust global allocator does not see, so GMP's peak is NOT measured here. num-bigint 0.4.8's 5.73 at 16 MiB stands above the crate's measured 5.12 bound only because this count includes the product's written bytes (1.0); without them it is 4.73, under that bound, and the crate's constant 6 holds both.

## The candidates

| crate | version | license (manifest) | last release | wasm32-unknown-unknown (a crate calling its multiply, release) | unsafe | crates it brings (normal edges, itself counted) | notes |
|---|---|---|---|---|---|---|---|
| num-bigint | 0.4.8 (the base) | MIT OR Apache-2.0 | 2026-07-05 | builds (72 KB) | 8 lines (x86 add-carry intrinsics, utf8, random) | 3 (num-integer, num-traits) | Toom-3 top rung; MSRV 1.60 |
| num-bigint | 0.5.1 | MIT OR Apache-2.0 | 2026-07-05 | builds (72 KB) | 8 lines | 3 | the same algorithms: level everywhere; a major version, not a speed step |
| dashu-int | 0.6.3 | MIT OR Apache-2.0 | 2026-12-06 | builds (104 KB) | 91 lines across 16 files | 6 (dashu-base, num-modular, num-order, cfg-if, static_assertions) | three-prime NTT; MSRV 1.68; 9.4 M downloads |
| ibig | 0.3.6 | MIT OR Apache-2.0 | 2022-09-17 | builds (45 KB) | 12 lines (its memory pool) | 6 with defaults (rand, rand_core, num-traits, cfg-if, static_assertions) | Toom-3 top: level with num-bigint; unreleased for four years |
| malachite-nz | 0.15.0 | LGPL-3.0-only (REFUSED by `deny.toml`) | 2026-11-23 | builds (1.17 MB) | `deny(unsafe_code)` at the root; 22 lines (pyo3 conversion, x86 AVX2 FFT) | 10 (malachite-base, hashbrown, itertools, wide, bytemuck, ...) | MSRV 1.100.0; the pure-Rust ceiling; not a shipping candidate |
| rug (GMP) | 1.30.0 (gmp-mpfr-sys 1.7.1) | LGPL-3.0+ (REFUSED), C | 2026-04-27 | FAILS: gmp-mpfr-sys refuses ("Cross compilation from aarch64-apple-darwin to wasm32-unknown-unknown not supported!") | 775 lines (FFI) | 5 + the GMP C library | built here in under two minutes; not a shipping candidate |
| astro-float | 0.9.6 | MIT | 2026-08-07 | builds with `default-features = false` (with defaults it fails: `getrandom` 0.2 without `js`) | (in astro-float-num) | 10 with defaults off (astro-float-num, a proc-macro crate and syn, quote, itertools, lazy_static, ...) | it takes WORDS, not bytes (`BigFloat::from_words`), and multiplies exactly by `mul_full_prec` (FFT inside); NO integer division: multiply rows only |
| rust-mp (lib `rump`) | 0.4.0 | BSD-3-Clause (allowed) | 2026-12-03 | builds (194 KB); its thread fan-out not run on wasm32 | `forbid(unsafe_code)`; 2 lines outside (a volatile wipe, a test) | 1 (itself) | Karatsuba, Toom-Cook, NTT, Barrett; MSRV 1.87; THREADS by default; 527 downloads, one author, its releases this autumn |
| libbeef | 0.2.0 | MIT | 2026-11-27 | builds (69 KB) | 13 lines (a spin cache, x86 AVX2 NTT) | 1 (itself) | libbf's translation: integers as exact binary floats (`BigFloat::from_raw`, `Precision::Infinite`), NTT multiply, Newton divide; no MSRV stated; 108 downloads |

How the extra two were found: the crates.io search API, queries `bigint fft`, `bigint ntt`, `big integer fft`, `ntt multiplication`, `fft multiplication integer`, `schonhage`, `arbitrary precision integer`, `karatsuba`, `toom`, `bignum fast`, `big integer multiplication`, `biguint`, sorted by downloads. Taken: rust-mp and libbeef (pure Rust, a transform multiply, an integer door). Passed over: feanor-math (a ring library), nettrash-a (a grab bag of 233 downloads), the polynomial NTT crates (tfhe-ntt, concrete-ntt, ntt: no integer multiply).

## What the rows say

1. **Crossover at 1.3** (multiply; divide): dashu-int 1 KiB; 1 KiB. malachite 1 KiB; 1 KiB. GMP 1 KiB; 1 KiB. rust-mp (1 thread) 16 KiB; 256 KiB. libbeef 16 KiB; 256 KiB. astro-float 256 KiB; none (no divide). num-bigint 0.5.1 and ibig never (level at every size).
2. **The best measured that may ship** (a permissive licence): rust-mp 0.4.0 held to one thread: multiply 11.8x at 1 MiB, 20.4x at 4 MiB, 32.7x at 16 MiB (0.66 s against 21.9 s); square 16x, 29x, 47x; divide 2.4x at 1 MiB, 4.7x at 4 MiB, 6.2x at 8 MiB. libbeef 0.2.0 is level with it on the multiply (12.8x, 22.9x, 28.3x) with less than half its memory (4.5 against 10.3), behind on the divide (3.2x, 4.5x, 5.5x). dashu-int gives 4.6x, 7.7x, 8.1x at 27x the operands' bytes.
3. **The fastest measured**: GMP as gmp-mpfr-sys builds it here is not the fastest at these sizes: 30.7 ms, 220 ms, 825 ms (12x, 13x, 26x), behind rust-mp (1 thread) at 4 and 16 MiB. The fastest measured is malachite (LGPL, refused by `deny.toml`): 26.5x, 44x, 69x on the multiply, 16x, 28x, 35x on the divide.
4. **Not measured**: GMP's peak memory (its own allocator); any engine's speed on wasm32 (builds only; dashu's and libbeef's 32-bit transform paths not run); rust-mp's threads on wasm32; the #378 witness operand (`(2^(8n-1)-2)^2`) itself (random operands only); 32-bit targets; astro-float's divide (none). This host's num-bigint 16 MiB multiply is 21.9 s (least of five), against the 4.43 s recorded in #378's `CHANGELOG.md` entry for the whole 16 MiB step (a re-measurement under load 45 to 49); the ratios are taken in the same rounds and do not depend on it, and the factor between the absolute times is not explained here.

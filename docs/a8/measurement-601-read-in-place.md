# #601: the in-place reader measured, the feature on against off

The measurement that [#601](https://github.com/Calhooon/bsv-rs/issues/601)'s gate asks for,
taken on 2026-12-05: the interpreter with the unstable feature `a8-read-in-place` on (the
`Bytes` program: a script's bytes read in place by the cursor) against the same commit with
it off (the `Chunks` program: one `ScriptChunk` per instruction, built before the walk), in
time and in allocations, on the benches and on the conformance corpus. No line under `src/`
or `benches/` changes with this record and no row of `benches/baseline.json` moves. What the
figures mean for the feature is written at the end as a proposal; it is not acted on here.

`measurement-601-read-in-place.json` beside this file holds every row of the four bench
runs, each process of the harness runs and the allocation counts. The sampled shares and the
allocation sites of the build with the feature on are in this file alone.

## The gate, and the rule it is read by

The gate, as the issue states it (decided on 2026-12-01):

> Steps 1 and 2 are on `beta` (#1163, #1169); step 3 is in review (#1178). When step 3 lands,
> the two paths are measured side by side on the bench and on the conformance corpus (time
> and allocations), flag on against flag off. Steps 4 to 7 are built only if that measurement
> shows a gain worth a second path through the interpreter; if it does not, the flag and its
> path are removed rather than carried. With the flag off nothing changes: no public item, no
> verdict, no error text, no allocation path.

The gate asks four numbers (time and allocations, each on the bench and on the corpus) and
names no threshold of its own. The thresholds used here are the speed loop's
([SPEED-LOOP.md](../SPEED-LOOP.md), "What decides"): a time row has moved when its median
differs by more than 5% and by more than 50 ns in both of two interleaved attempts; a count
of allocations repeats exactly, so it has no share and no floor.

## What was measured, and what it shows

| What | Off (A) | On (B) | Change | Moved, by the rule |
|---|---:|---:|---:|---|
| `script_spend/seed_block`, attempt 1 (a pass of 10,000 inputs) | 30.793 ms | 26.835 ms | -12.85% (-3.957 ms) | |
| `script_spend/seed_block`, attempt 2 | 32.921 ms | 26.863 ms | -18.40% (-6.058 ms) | faster |
| The 18 rows of `script_bench` | | | within 0.91% in attempt 1 (one row excepted, below) | no row moved |
| `Script Parsing/Script::from_binary (P2PKH)` | 23.1 ns, 23.2 ns | 24.4 ns, 24.4 ns | +5.43% (+1.3 ns), then +5.35% (+1.2 ns) | no: under the floor of 50 ns (settled by five more repeats, below) |
| The conformance corpus, its whole evaluation (5,122 vectors; ten processes a side) | 19.837 ms a pass | 18.957 ms a pass | -4.44% (-0.880 ms) | no: under 5% (over it in 4 of 10 repeats) |
| The corpus, the 3,083 vectors that build a `Spend` (ten processes a side) | 14.077 ms a pass | 13.256 ms a pass | -5.83% (-0.821 ms) | faster in 10 of 10 repeats |
| The seed's 10,000 inputs by the harness (six processes a side) | 30.538 ms a pass | 26.992 ms a pass | -11.61% (-3.547 ms, 355 ns an input) | faster in 6 of 6 repeats |
| Allocated in one pass of the seed's inputs: bytes | 138,176,632 | 50,326,532 | 63.58% fewer | |
| The same: blocks | 778,348 | 674,214 | 13.38% fewer | |
| The same: peak of live bytes | 759,790 | 337,474 | 55.58% lower | |
| Allocated in one pass of the corpus: bytes | 15,669,431 | 11,204,025 | 28.50% fewer | |
| The same: blocks | 181,662 | 151,439 | 16.64% fewer | |
| The same: peak of live bytes | 197,952 | 161,538 | 18.40% lower | |
| The tree's own pin (`tests/script_read_in_place_peak_601.rs`: a locking script of 100,000 `OP_NOP`), peak of bytes added | 10,694,778 (`Chunks`) | 100,443 (`Bytes`) | 106 times lower | |

In one sentence each:

- **Time on the bench.** The one row that runs the interpreter, `script_spend/seed_block`, is
  faster with the feature on in both attempts, by more than twice the rule's 5%. Attempt 2's
  figure holds about 7 points that are the host's and not the feature's (A's second run stood
  in a slow stretch of the machine, "The control rows" below); attempt 1's -12.85% and the
  harness's -11.61% are the change.
- **Time on the corpus.** The whole evaluation is 4.44% faster, under the rule's 5%. The
  whole evaluation holds work the feature cannot touch (2,000 sighash vectors, the hex text of
  every vector read); on the vectors that build a `Spend` the change is 5.83%, over 5% in
  each of ten repeats.
- **Allocations.** The chunk list and its copies are gone: 63.58% of the bytes of the seed's
  pass, 28.50% of the corpus's. The count of blocks falls less (13.38% and 16.64%), since
  most blocks are the elements pushed on the stack, which the feature does not change.
- **No row is slower by the rule.** One row of 23 ns reads 1.2 to 1.3 ns higher in the build
  with the feature, in code the feature does not change.

## The two builds, the machine, the inputs

- **The commit.** `d2b38cc103dddafe6bc19ab3af45e093cf7568ac` (the line's tip on the day),
  built twice. A is the tree as it is. B is the same commit with the feature on. The
  comparison tool builds the benches with a fixed feature list (`--features wallet`), so B's
  benches were built in a scratch copy of the commit whose `Cargo.toml` names the feature in
  `default` (one line: `default = ["primitives", "script", "a8-read-in-place"]`), never
  committed; the harness below takes the feature through a feature of its own.
- **The machine.** A quiet machine (an Apple M1, 8 cores, 8 GB, macOS 26.6.2), the
  `macos-aarch64 / Apple M1 / 8 cores` entry of [benches/README.md](../../benches/README.md).
  Its one-minute load stands between about 1.5 and 2.0 with nothing of a measurement running
  (its display services); every run below started under a load of 2 with no build running,
  and the load read before each is in its table.
- **The toolchain.** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`, by version.
- **The lockfile.** The one recorded beside this machine's entry of `benches/baseline.json`,
  with the crate's own version named in it (SHA-256 `073c45cae0702b36b77f38a3a4dd1f97f09d92264f5a7a45acd3fd86691fda69`),
  the same file in both trees and in the harness (164 packages, none at another version).
- **The seed corpus.** `seed.jsonl`, SHA-256 `bc0651d0f7f8193aebbd233b258148d81ca553a8f43a01fc2594b51610f554b0`,
  10,000 rows, 10,000 inputs, one block word (4015663): the corpus of this machine's entry.
- **The conformance corpus.** `ts-stack@57c5f13055b555b83c1ef368fff3650abd21b6ef`, the commit
  `tests/conformance_scripts.rs` pins, carried by `git archive`:
  `conformance/vectors/sdk/scripts/evaluation.json`, 5,122 vectors (SHA-256 `5785d53a745d62d63dde2cf89d130c10969159443f943cda7c93e5a2f869773f`).

**That the feature's path ran in B.** Three readings, each from the runs below:

1. The allocation sites. In B `select_program` allocates the shared handle of a script's
   bytes for 19,996 of the seed's 20,000 scripts and 5,922 of the corpus's 6,142; in A it
   allocates none. The sites of the chunk list (`chunk_budget::reserve_chunk`,
   `Script::chunks_within`, `program::store_parsed`) fall from 86.4 MB a pass of the seed to
   64 bytes (the four scripts that are no source bytes keep the chunk path, as the selector
   routes them).
2. The sampled profile. `bsv_rs::script::cursor::next_op` holds 5.22% of the samples of the
   seed's passes and 0.63% of the corpus's in B and none in A; `Script::chunks_within` holds
   13.98% and 3.10% in A and 0.00% and 0.01% in B.
3. The verdicts. Every pass of the corpus in both builds printed the totals the test pins:
   `total=5122 run=4127 passed=4116 unsupported=958 skipped=37 known_failures=11 failures=0 panics=0`.

## Time: the benches

**The commands.** With `CARGO_TARGET_DIR` outside both trees and `BSV_SCRIPT_CORPUS` naming
the seed, four times, A then B, then B then A:

```
bench-compare --measure --repo <tree> --output <run> \
  --skip beef_stream --skip merkle_path --skip transaction_sign_verify --skip wire_codec
```

and then both pairs through the tool, once as a regression check of B and once the other way
round (a win is the same rule read the other way):

```
bench-compare --ab a1/run.json b1/run.json --ab a2/run.json b2/run.json   # exit 5
bench-compare --ab b1/run.json a1/run.json --ab b2/run.json a2/run.json   # exit 1
```

The tool's settings are its own: 100 samples, 1 s of warm-up, 3 s of measurement, a row's
median by linear interpolation of the sorted sample times over iterations. The four older
benches cannot be skipped, so each run measured 93 rows: the 18 of `script_bench`, the one of
`script_spend`, and 74 rows of `hash_bench`, `primitives_bench` and `memory_bench` that run
no code the feature touches and serve here as a control.

| Run | Tree | One-minute load before | Started (UTC) | Ended (UTC) |
|---|---|---:|---|---|
| a1 | A (off) | 1.94 | 08:50:44 | 08:57:58 |
| b1 | B (on) | 1.92 | 08:58:43 | 09:05:59 |
| b2 | B (on) | 1.80 | 09:06:15 | 09:13:33 |
| a2 | A (off) | 1.86 | 09:13:48 | 09:21:03 |

**The script rows.** Change 1 is B1 against A1, change 2 is B2 against A2; a spread is the
greater of one side's two runs over the lesser.

| Row | A1 p50 ns | B1 p50 ns | change 1 | A2 p50 ns | B2 p50 ns | change 2 | spread A | spread B | moved |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `Script Parsing/Script::from_asm (P2PKH)` | 442.6 | 441.3 | -0.30% (-1.3 ns) | 446.5 | 442.5 | -0.90% (-4.0 ns) | 0.89% | 0.28% | no |
| `Script Parsing/Script::from_binary (P2PKH)` | 23.1 | 24.4 | +5.43% (+1.3 ns) | 23.2 | 24.4 | +5.35% (+1.2 ns) | 0.06% | 0.01% | no (over 5% in both, not over 50 ns in both) |
| `Script Parsing/Script::from_hex (P2PKH)` | 174.0 | 174.5 | +0.28% (+0.5 ns) | 174.0 | 174.4 | +0.26% (+0.4 ns) | 0.00% | 0.03% | no |
| `Script Serialization/to_asm (P2PKH)` | 278.0 | 277.0 | -0.37% (-1.0 ns) | 298.9 | 276.9 | -7.35% (-22.0 ns) | 7.52% | 0.01% | no |
| `Script Serialization/to_binary (P2PKH)` | 21.3 | 21.3 | -0.01% (-0.0 ns) | 22.8 | 21.3 | -6.62% (-1.5 ns) | 7.09% | 0.01% | no |
| `Script Serialization/to_binary (PushDrop 10 fields)` | 20.1 | 20.1 | -0.21% (-0.0 ns) | 21.5 | 20.1 | -6.45% (-1.4 ns) | 6.70% | 0.02% | no |
| `Script Serialization/to_hex (P2PKH)` | 20.0 | 20.0 | -0.04% (-0.0 ns) | 21.8 | 20.1 | -7.94% (-1.7 ns) | 8.68% | 0.08% | no |
| `Script Serialization/to_hex (PushDrop 10 fields)` | 23.4 | 23.4 | +0.22% (+0.1 ns) | 24.9 | 23.4 | -6.10% (-1.5 ns) | 6.72% | 0.02% | no |
| `Script Type Detection/is_multisig (2-of-3)` | 5.0 | 5.0 | -0.01% (-0.0 ns) | 5.4 | 5.0 | -6.53% (-0.3 ns) | 6.98% | 0.00% | no |
| `Script Type Detection/is_p2pk` | 1.6 | 1.6 | +0.91% (+0.0 ns) | 1.7 | 1.6 | -4.99% (-0.1 ns) | 4.85% | 1.29% | no |
| `Script Type Detection/is_p2pkh` | 1.9 | 1.9 | +0.17% (+0.0 ns) | 2.1 | 1.9 | -7.64% (-0.2 ns) | 8.22% | 0.22% | no |
| `Template Lock/Multisig::lock_from_keys (2-of-3)` | 258.6 | 260.5 | +0.75% (+1.9 ns) | 277.7 | 261.1 | -5.98% (-16.6 ns) | 7.39% | 0.23% | no |
| `Template Lock/P2PK::lock` | 40.7 | 40.7 | -0.00% (-0.0 ns) | 43.4 | 40.7 | -6.22% (-2.7 ns) | 6.63% | 0.00% | no |
| `Template Lock/P2PKH::lock` | 40.9 | 41.0 | +0.08% (+0.0 ns) | 43.7 | 41.0 | -6.18% (-2.7 ns) | 6.66% | 0.01% | no |
| `Template Lock/PushDrop::lock (3 fields)` | 229.3 | 228.5 | -0.35% (-0.8 ns) | 248.4 | 228.6 | -7.98% (-19.8 ns) | 8.32% | 0.03% | no |
| `Template Sign/Multisig::sign_with_sighash (2 sigs)` | 94,703.4 | 94,746.7 | +0.05% (+43.4 ns) | 103,162.4 | 94,758.2 | -8.15% (-8,404.2 ns) | 8.93% | 0.01% | no |
| `Template Sign/P2PK::sign_with_sighash` | 47,427.3 | 47,511.8 | +0.18% (+84.5 ns) | 51,619.1 | 47,503.9 | -7.97% (-4,115.1 ns) | 8.84% | 0.02% | no |
| `Template Sign/P2PKH::sign_with_sighash` | 68,031.9 | 68,048.9 | +0.02% (+17.0 ns) | 72,948.6 | 68,040.8 | -6.73% (-4,907.8 ns) | 7.23% | 0.01% | no |
| `script_spend/seed_block` | 30,792,750 | 26,835,354 | -12.85% (-3,957,395.8 ns) | 32,921,354 | 26,863,406 | -18.40% (-6,057,948.2 ns) | 6.91% | 0.10% | faster |

Of the 19 rows: faster 1, slower 0, not moved 18. The largest change is
`script_spend/seed_block`, -12.85% (-3,957,396 ns) then -18.40% (-6,057,948 ns).

**The tool's answers.** With A as the base and B as the head it exits 5: no row is over +5%
and over 50 ns in both attempts, and one row is `UNRESOLVED`,
`Script Parsing/Script::from_binary (P2PKH)`: +5.43% (+1.3 ns) then +5.35% (+1.2 ns). With B
as the base and A as the head it exits 1 and names two rows over in both attempts and over
the floor: `script_spend/seed_block`, +14.75% (+3,957,396 ns) then +22.55% (+6,057,948 ns),
which is the win above read from the other side; and `Memory/Shamir/recover_3_of_5`, +7.07%
(+4,215 ns) then +6.55% (+3,819 ns), a control row.

**The control rows.** The 74 control rows say what this machine did on its own that hour.
34 of them read over 5% apart in one attempt alone, and they did so in runs of consecutive
rows. In attempt 1, 22 rows of B1 (the hashing and encryption rows, two encoding
rows, two key derivation rows) read 6.1% to 10.2% over A1, and 11 others (Shamir, sighash,
one WIF row) read 5.7% to 8.0% under it. In attempt 2, sixteen rows of A2 read 4.9% to 8.9%
over their A1 figures: every row of `script_bench` after `Script Parsing`, and
`script_spend/seed_block` (6.91%); B's two runs agree on those sixteen rows to 0.23% (one row
of 1.6 ns at 1.29%). The machine ran about 7% slower for a minute or two at a time. So A2's
`seed_block` (32.921 ms) was measured in such a stretch; A1's (30.793 ms) agrees with the
31.020 ms this machine's entry of `benches/baseline.json` records for the row, and B's two
runs agree with each other to 0.10% (26.835 and 26.863 ms). One control row,
`Memory/Shamir/recover_3_of_5`, read over 5% apart in both attempts (-6.60% and -6.15%, B
under A) with no code of the feature in it: either the two builds place that code
differently, as on `from_binary` below, or the machine moved it twice; a row can cross the
rule here at 6% to 7% without the feature. `seed_block`'s change is twice that in the attempt
free of the stretch, and the harness below repeats it six times.

**The unresolved row, settled.** The rule holds an entry open on a row the tool answers
`UNRESOLVED` until more interleaved repeats on the quiet host settle it. Five more repeats of
the `Script Parsing` rows, A then B each time, with the tool's settings
(`cargo bench --locked --features wallet --bench script_bench -- --noplot --sample-size 100 --warm-up-time 1 --measurement-time 3 "Script Parsing"`,
each run under its own `CRITERION_HOME`, the median by the tool's formula):

`Script Parsing/Script::from_asm (P2PKH)`

| repeat | A p50 ns | B p50 ns | change | load before A | load before B |
|---:|---:|---:|---:|---:|---:|
| 3 | 450.34 | 444.07 | -1.39% (-6.27 ns) | 1.97 | 1.96 |
| 4 | 454.91 | 453.76 | -0.25% (-1.15 ns) | 1.89 | 1.75 |
| 5 | 457.86 | 452.09 | -1.26% (-5.77 ns) | 1.97 | 1.95 |
| 6 | 453.13 | 455.72 | +0.57% (+2.58 ns) | 1.96 | 1.93 |
| 7 | 482.13 | 471.71 | -2.16% (-10.42 ns) | 1.86 | 1.94 |

The change: -2.16% to +0.57%.

`Script Parsing/Script::from_binary (P2PKH)`

| repeat | A p50 ns | B p50 ns | change | load before A | load before B |
|---:|---:|---:|---:|---:|---:|
| 3 | 23.16 | 24.41 | +5.39% (+1.25 ns) | 1.97 | 1.96 |
| 4 | 23.91 | 25.23 | +5.52% (+1.32 ns) | 1.89 | 1.75 |
| 5 | 23.93 | 25.22 | +5.41% (+1.30 ns) | 1.97 | 1.95 |
| 6 | 23.94 | 25.24 | +5.41% (+1.29 ns) | 1.96 | 1.93 |
| 7 | 23.95 | 26.05 | +8.78% (+2.10 ns) | 1.86 | 1.94 |

The change: +5.39% to +8.78%.

`Script Parsing/Script::from_hex (P2PKH)`

| repeat | A p50 ns | B p50 ns | change | load before A | load before B |
|---:|---:|---:|---:|---:|---:|
| 3 | 174.04 | 174.55 | +0.29% (+0.51 ns) | 1.97 | 1.96 |
| 4 | 174.10 | 180.56 | +3.71% (+6.45 ns) | 1.89 | 1.75 |
| 5 | 179.86 | 180.18 | +0.18% (+0.32 ns) | 1.97 | 1.95 |
| 6 | 179.96 | 183.97 | +2.23% (+4.01 ns) | 1.96 | 1.93 |
| 7 | 180.25 | 191.27 | +6.12% (+11.03 ns) | 1.86 | 1.94 |

The change: +0.18% to +6.12%.

In all seven repeats (the two attempts and these five) B reads 1.2 to 2.1 ns over A on
`Script::from_binary`, 5.35% to 8.78% of a row of 23 to 24 ns: a difference of the two builds
that repeats, and one that can never reach the floor of 50 ns. The feature adds no line to
`Script::from_binary` or to `Cache::from_bytes` (it adds `into_source_bytes` beside them), so
the row runs the same source in both builds; the difference is the build's, not the path's.
The two neighbouring rows do not move by the rule (`from_hex` crosses 5% once in seven,
`from_asm` never).

## Time: the conformance corpus

The test binary reports one elapsed figure for a whole process, corpus file read included, so
the corpus was timed by a harness kept out of the tree: a crate that depends on the tree by
path (`features = ["wallet", "dhat-profiling"]`, the bench's `wallet` and the `dhat` crate;
its own feature turns `a8-read-in-place` on), release profile with `debug = 1`, the lockfile
above. Its `corpus` binary is `tests/conformance_scripts.rs` itself (with its `support/`
files, less its `#![cfg]` line) and a `main` appended that reads `evaluation.json` once and
then evaluates every vector, pass after pass, through the test's own functions
(`eval_node_script_vector`, `eval_node_sighash_vector`, `eval_node_transaction_vector`,
`eval_misc_vector`), printing each pass's nanoseconds and the totals it reached. Its `seed`
binary is `benches/script_spend.rs` with `Criterion`'s loop replaced by the same pass loop.

**The commands.** Ten processes a side for the corpus, six for the seed, off then on each
time, 60 passes a process; one figure a process, the median of its passes after the opening
ten (the opening pass of a process reads about twice the later ones):

```
corpus 60                    # BSV_CONFORMANCE_DIR names the corpus
MEAS_ONLY=spend corpus 60    # the node-script and node-transaction vectors alone
seed 60                      # BSV_SCRIPT_CORPUS names the seed
```

The one-minute load read before each process: 1.60 to 1.84 for the whole corpus, 1.47 to 1.70
for the seed, 1.98 and 1.99 for the vectors that build a `Spend`.

**The whole evaluation** (5,122 vectors; 4,127 run):

| repeat | off: median pass ms | off: least pass ms | on: median pass ms | on: least pass ms | change of the median | change of the least |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 19.964 | 19.888 | 18.959 | 18.819 | -5.04% | -5.37% |
| 2 | 19.762 | 19.666 | 19.026 | 18.883 | -3.72% | -3.98% |
| 3 | 19.874 | 19.776 | 18.876 | 18.780 | -5.02% | -5.04% |
| 4 | 19.800 | 19.680 | 18.867 | 18.798 | -4.71% | -4.49% |
| 5 | 20.365 | 19.712 | 18.954 | 18.852 | -6.93% | -4.36% |
| 6 | 19.741 | 19.609 | 19.006 | 18.900 | -3.72% | -3.62% |
| 7 | 19.893 | 19.797 | 18.986 | 18.883 | -4.56% | -4.62% |
| 8 | 19.784 | 19.676 | 18.956 | 18.855 | -4.19% | -4.18% |
| 9 | 19.766 | 19.609 | 19.087 | 18.964 | -3.44% | -3.29% |
| 10 | 20.077 | 19.945 | 18.935 | 18.772 | -5.68% | -5.88% |

Off: the median of the ten processes 19.837 ms (19.741 to 20.365, a spread of 3.16%). On: 18.957 ms
(18.867 to 19.087, a spread of 1.17%). The change of the medians: -4.44% (-0.880 ms a pass); by
repeat -3.44% to -6.93%, over 5% in 4 of 10. Every pass of both builds printed the pinned
totals.

**The vectors that build a `Spend`** (2,922 node-script and 161 node-transaction vectors; the
2,000 sighash vectors and the 39 others left out):

| repeat | off: median pass ms | off: least pass ms | on: median pass ms | on: least pass ms | change of the median | change of the least |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 14.044 | 13.979 | 13.268 | 13.185 | -5.53% | -5.68% |
| 2 | 14.099 | 14.004 | 13.246 | 13.188 | -6.05% | -5.83% |
| 3 | 14.140 | 13.997 | 13.240 | 13.167 | -6.36% | -5.93% |
| 4 | 14.064 | 13.999 | 13.226 | 13.172 | -5.96% | -5.90% |
| 5 | 14.062 | 13.977 | 13.254 | 13.168 | -5.75% | -5.79% |
| 6 | 14.105 | 14.030 | 13.264 | 13.173 | -5.96% | -6.11% |
| 7 | 14.083 | 13.990 | 13.355 | 13.260 | -5.17% | -5.22% |
| 8 | 14.098 | 14.017 | 13.259 | 13.171 | -5.95% | -6.03% |
| 9 | 14.072 | 13.979 | 13.262 | 13.191 | -5.75% | -5.64% |
| 10 | 14.061 | 14.002 | 13.250 | 13.183 | -5.77% | -5.85% |

Off: 14.077 ms (14.044 to 14.140, a spread of 0.68%). On: 13.256 ms (13.226 to 13.355, a spread
of 0.97%). The change of the medians: -5.83% (-0.821 ms a pass, about 270 ns a `Spend`); by
repeat -5.17% to -6.36%, over 5% in 10 of 10. Every pass of both builds printed
`total=3083 run=2093 passed=2083 unsupported=955 skipped=35 known_failures=10 failures=0 panics=0`.

**The seed's inputs by the harness** (the bench row's workload, as a second reading of it):

| repeat | off: median pass ms | off: least pass ms | on: median pass ms | on: least pass ms | change of the median | change of the least |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 30.607 | 30.570 | 26.971 | 26.917 | -11.88% | -11.95% |
| 2 | 30.536 | 30.462 | 27.005 | 26.949 | -11.56% | -11.53% |
| 3 | 30.507 | 30.450 | 27.001 | 26.955 | -11.49% | -11.48% |
| 4 | 30.539 | 30.484 | 27.006 | 26.957 | -11.57% | -11.57% |
| 5 | 30.538 | 30.463 | 26.966 | 26.882 | -11.70% | -11.76% |
| 6 | 30.639 | 30.594 | 26.983 | 26.928 | -11.93% | -11.98% |

Off: 30.538 ms (30.507 to 30.639, a spread of 0.43%). On: 26.992 ms (26.966 to 27.006, a spread
of 0.15%). The change of the medians: -11.61% (-3.547 ms a pass, 355 ns an input); by repeat
-11.49% to -11.93%. The off figure agrees with A1 of the bench (30.793 ms) to 0.8%.

## Allocations

Under `dhat` (0.3.3) as the global allocator of the harness's `corpus_dhat` and `seed_dhat`
binaries (the same sources, the same builds' feature sets): one pass run outside the profile,
so that one-time tables are not counted, then one pass inside it. `dhat`'s figures for that
pass: every byte and block allocated, and the peak of live bytes.

```
corpus_dhat stats ; seed_dhat stats               # the counts
corpus_dhat sites <file> ; seed_dhat sites <file> # the sites, backtraces of 24 frames
```

| Workload, one pass | | Bytes | Blocks | Peak of live bytes | Blocks at the peak |
|---|---|---:|---:|---:|---:|
| The seed's 10,000 inputs | off | 138,176,632 | 778,348 | 759,790 | 10,015 |
| | on | 50,326,532 | 674,214 | 337,474 | 10,010 |
| | change | 63.58% fewer | 13.38% fewer | 55.58% lower | |
| The corpus's 5,122 vectors | off | 15,669,431 | 181,662 | 197,952 | 718 |
| | on | 11,204,025 | 151,439 | 161,538 | 639 |
| | change | 28.50% fewer | 16.64% fewer | 18.40% lower | |

An input of the seed costs 13,818 bytes in 77.8 blocks with the feature off and 5,033 bytes
in 67.4 blocks with it on. The counts repeat exactly from run to run of one build.

**Where the bytes went.** By the function of this crate nearest the allocation, a pass of the
seed:

| Site | Off: bytes | Off: blocks | On: bytes | On: blocks |
|---|---:|---:|---:|---:|
| `chunk_budget::reserve_chunk` (the chunk list as it grows) | 50,225,280 | 23,121 | 0 | 0 |
| `Script::chunks_within` (the list and its push data copied out of the script's cache) | 18,892,394 | 40,496 | 0 | 0 |
| `program::store_parsed` (the list copied into its shared handle) | 17,244,640 | 20,000 | 64 | 4 |
| `chunk_budget::copy_push_data` | 1,967,754 | 20,521 | 0 | 0 |
| `Program::chunks` (the empty handle a `Chunks` program opens with) | 320,000 | 20,000 | 64 | 4 |
| `program::select_program` (the shared handle of a script's bytes) | 0 | 0 | 799,840 | 19,996 |
| Every other site | 49,526,564 | 654,210 | 49,526,564 | 654,210 |

The feature removes five sites and adds one. What is left is the same in both builds: the
stack's own growth (`Spend::push_stack`, 35,697,984 bytes), the element of each push
(`limits::reserve_element`, 498,550 blocks, 73.95% of the blocks left), the input list
`Spend::new` builds, and the bench's own clones.

**The tree's pin.** `cargo test --locked --features "a8-read-in-place,internal-test-doors" --test script_read_in_place_peak_601 -- --nocapture`
on the same commit and machine printed `peak heap added: bytes 100443, chunks 10694778` and
passed: on a locking script of 100,000 `OP_NOP` the `Chunks` program's peak is 106 times the
`Bytes` program's.

## Read by the gate: the proposal

The gate asks whether the measurement shows "a gain worth a second path through the
interpreter". What it shows, by the rule the loop reads a speed change by:

- On the scoreboard's interpreter row, `script_spend/seed_block`, the feature is faster by
  12.85% and by 18.40% in the two attempts (the second inflated by the host, as said), and
  by 11.61% in six of six repeats of the harness: over 5% and over 50 ns in both attempts,
  the rule's own bar for a kept change, with no other row regressing by the tool's rule.
- On the conformance corpus it is 5.83% faster where the interpreter runs, in ten of ten
  repeats, and 4.44% faster over the whole evaluation, which is under the bar.
- It allocates 63.58% fewer bytes on the seed and 28.50% fewer on the corpus, and the peak of
  a spend no longer grows with the number of instructions (the pin: 106 times lower at
  100,000 instructions).

**Proposed: steps 4 to 7 are built.** The words are the gate's. Of those steps the build plan
of [design-601-read-in-place.md](design-601-read-in-place.md) marks step 4 (the interpreter's
fuzz target) as folded into step 3, so what is left to build is steps 5 to 7. The gain is measured, it is over the loop's thresholds
on the row the interpreter owns, and it removes the larger part of the bytes a spend
allocates on that row.

Two things a reader of the proposal should weigh, both from the profile taken the same day
([census-2026-12-05-script-spend.md](census-2026-12-05-script-spend.md)):

- Part of the time gain can be reached on the one path. With the feature off, construction
  holds 22.17% of the seed's samples, and 11.03% of the samples are the two copies of the
  chunk list and a second walk of the bytes, which candidate S1 of
  `docs/design/90-interpreter-speed.md` removes without a second program. S1 is a ceiling
  read from a profile and not a measurement; the in-place reader is built, differential
  tested and measured. If the one path is preferred, S1 built and measured beside this
  figure says how much of the 11.61% to 12.85% the second path adds.
- Most of the allocation gain is the reader's alone: S1 leaves one chunk list a script (it
  could remove 26.15% of the seed's bytes, against the reader's 63.58%), and the reader
  leaves none.

## Not measured, and what would settle what is open

- The mutation pass, the fuzz hours and the sibling harness's columns with the feature on:
  guards of a change that lands, not of this measurement; the differential
  (`tests/script_read_in_place_differential_601.rs`) and the three fuzz targets hold the two
  paths equal in the tree.
- A signature-heavy workload (`transaction_sign_verify`): the seed's inputs reach almost no
  signature check and the corpus's time is one third signature verification, which the
  feature does not touch; its gain there is expected to be smaller than on the seed and was
  not measured.
- The whole-corpus figure sits 0.56 points under the rule's 5%, with four of ten repeats over
  it. Nothing here calls it noise (every repeat is negative, -3.44% to -6.93%), and no further
  repeat would move a figure that is under the bar because half of the pass is not the
  interpreter's (the interpreter holds 49.65% of the corpus's samples); the figure that answers the gate on the corpus is the 5.83% of the vectors
  that build a `Spend`.
- A Linux reading: this is one machine.

## Raw table: the control rows

The 74 control rows of the four runs, as the script rows above.

| Row | A1 p50 ns | B1 p50 ns | change 1 | A2 p50 ns | B2 p50 ns | change 2 | spread A | spread B | moved |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `Encoding/from_base58 (1KB)` | 874,928.4 | 874,835.7 | -0.01% (-92.7 ns) | 875,042.8 | 874,920.5 | -0.01% (-122.4 ns) | 0.01% | 0.01% | no |
| `Encoding/from_hex (1KB)` | 3,299.6 | 3,527.7 | +6.91% (+228.1 ns) | 3,304.5 | 3,299.9 | -0.14% (-4.6 ns) | 0.15% | 6.90% | no |
| `Encoding/to_base58 (1KB)` | 1,551,105 | 1,549,625 | -0.10% (-1,480.2 ns) | 1,551,374 | 1,549,645 | -0.11% (-1,729.2 ns) | 0.02% | 0.00% | no |
| `Encoding/to_hex (1KB)` | 3,571.6 | 3,814.1 | +6.79% (+242.5 ns) | 3,573.4 | 3,571.5 | -0.05% (-1.9 ns) | 0.05% | 6.79% | no |
| `Hashing/hash160 (1KB)` | 697.4 | 751.4 | +7.75% (+54.0 ns) | 697.4 | 697.5 | +0.01% (+0.0 ns) | 0.01% | 7.73% | no |
| `Hashing/ripemd160 (1KB)` | 3,550.5 | 3,798.7 | +6.99% (+248.2 ns) | 3,551.5 | 3,549.4 | -0.06% (-2.1 ns) | 0.03% | 7.02% | no |
| `Hashing/sha1 (1KB)` | 475.6 | 508.6 | +6.95% (+33.0 ns) | 475.7 | 475.5 | -0.05% (-0.2 ns) | 0.02% | 6.98% | no |
| `Hashing/sha256 (1KB)` | 488.9 | 538.8 | +10.21% (+49.9 ns) | 488.9 | 488.9 | -0.01% (-0.0 ns) | 0.00% | 10.21% | no |
| `Hashing/sha256_hmac (1KB)` | 576.2 | 616.7 | +7.02% (+40.5 ns) | 576.8 | 576.2 | -0.10% (-0.6 ns) | 0.10% | 7.02% | no |
| `Hashing/sha256d (1KB)` | 528.9 | 565.9 | +6.99% (+37.0 ns) | 528.9 | 528.8 | -0.02% (-0.1 ns) | 0.00% | 7.01% | no |
| `Hashing/sha512 (1KB)` | 777.1 | 843.4 | +8.54% (+66.3 ns) | 777.2 | 788.5 | +1.45% (+11.3 ns) | 0.01% | 6.97% | no |
| `Hashing/sha512_hmac (1KB)` | 1,039.7 | 1,112.5 | +7.00% (+72.8 ns) | 1,040.3 | 1,039.6 | -0.07% (-0.7 ns) | 0.06% | 7.01% | no |
| `Key Derivation/PrivateKey::derive_child` | 40,992.9 | 41,030.6 | +0.09% (+37.8 ns) | 40,946.8 | 41,009.8 | +0.15% (+63.0 ns) | 0.11% | 0.05% | no |
| `Key Derivation/PrivateKey::derive_shared_secret` | 40,463.1 | 43,235.8 | +6.85% (+2,772.8 ns) | 40,444.0 | 40,492.8 | +0.12% (+48.8 ns) | 0.05% | 6.77% | no |
| `Key Derivation/PublicKey::derive_child` | 81,316.6 | 81,490.4 | +0.21% (+173.8 ns) | 81,333.9 | 81,356.8 | +0.03% (+22.9 ns) | 0.02% | 0.16% | no |
| `Key Derivation/PublicKey::mul_scalar` | 40,450.7 | 43,283.0 | +7.00% (+2,832.3 ns) | 40,478.8 | 40,499.1 | +0.05% (+20.3 ns) | 0.07% | 6.87% | no |
| `Key Generation/P256PrivateKey::public_key` | 2.0 | 2.0 | +0.04% (+0.0 ns) | 2.0 | 2.0 | -0.04% (-0.0 ns) | 3.34% | 3.42% | no |
| `Key Generation/P256PrivateKey::random` | 54,003.5 | 53,972.8 | -0.06% (-30.7 ns) | 53,951.4 | 53,963.7 | +0.02% (+12.3 ns) | 0.10% | 0.02% | no |
| `Key Generation/PrivateKey::public_key` | 20,331.4 | 20,343.7 | +0.06% (+12.3 ns) | 20,327.9 | 20,332.3 | +0.02% (+4.5 ns) | 0.02% | 0.06% | no |
| `Key Generation/PrivateKey::random` | 828.4 | 829.1 | +0.09% (+0.8 ns) | 828.7 | 829.4 | +0.08% (+0.7 ns) | 0.04% | 0.03% | no |
| `Key Generation/SymmetricKey::random` | 796.2 | 797.4 | +0.15% (+1.2 ns) | 796.4 | 796.8 | +0.05% (+0.4 ns) | 0.02% | 0.08% | no |
| `Memory/Encryption/aes_gcm_decrypt/1024 bytes` | 8,682.4 | 8,680.3 | -0.02% (-2.1 ns) | 8,682.1 | 8,674.4 | -0.09% (-7.7 ns) | 0.00% | 0.07% | no |
| `Memory/Encryption/aes_gcm_decrypt/16384 bytes` | 117,877.5 | 117,839.4 | -0.03% (-38.1 ns) | 117,909.6 | 117,729.6 | -0.15% (-180.0 ns) | 0.03% | 0.09% | no |
| `Memory/Encryption/aes_gcm_decrypt/64 bytes` | 1,830.9 | 1,834.0 | +0.17% (+3.1 ns) | 1,831.0 | 1,831.6 | +0.03% (+0.6 ns) | 0.01% | 0.13% | no |
| `Memory/Encryption/aes_gcm_encrypt/1024 bytes` | 9,517.1 | 9,527.5 | +0.11% (+10.4 ns) | 9,518.5 | 9,515.3 | -0.03% (-3.2 ns) | 0.01% | 0.13% | no |
| `Memory/Encryption/aes_gcm_encrypt/16384 bytes` | 119,220.8 | 119,114.8 | -0.09% (-106.0 ns) | 119,233.6 | 118,982.2 | -0.21% (-251.4 ns) | 0.01% | 0.11% | no |
| `Memory/Encryption/aes_gcm_encrypt/64 bytes` | 2,647.9 | 2,648.9 | +0.04% (+1.0 ns) | 2,645.5 | 2,644.3 | -0.04% (-1.2 ns) | 0.09% | 0.17% | no |
| `Memory/KeyDerivation/brc42_derive_child` | 41,053.4 | 41,142.7 | +0.22% (+89.3 ns) | 41,118.0 | 41,055.9 | -0.15% (-62.1 ns) | 0.16% | 0.21% | no |
| `Memory/KeyDerivation/ecdh_shared_secret` | 40,335.2 | 40,367.6 | +0.08% (+32.4 ns) | 40,335.9 | 40,363.8 | +0.07% (+27.9 ns) | 0.00% | 0.01% | no |
| `Memory/Shamir/recover_3_of_5` | 63,877.4 | 59,662.2 | -6.60% (-4,215.2 ns) | 62,082.9 | 58,264.1 | -6.15% (-3,818.8 ns) | 2.89% | 2.40% | faster |
| `Memory/Shamir/split_3_of_5` | 34,588.6 | 34,580.3 | -0.02% (-8.3 ns) | 34,606.2 | 34,573.9 | -0.09% (-32.3 ns) | 0.05% | 0.02% | no |
| `Memory/Shamir/split_5_of_10` | 52,655.8 | 52,664.2 | +0.02% (+8.4 ns) | 52,733.0 | 52,521.1 | -0.40% (-211.8 ns) | 0.15% | 0.27% | no |
| `Memory/Signing/ecdsa_sign` | 47,048.7 | 47,101.2 | +0.11% (+52.5 ns) | 47,078.2 | 47,060.6 | -0.04% (-17.6 ns) | 0.06% | 0.09% | no |
| `Memory/Signing/ecdsa_verify` | 51,631.0 | 52,500.9 | +1.68% (+870.0 ns) | 51,020.5 | 51,317.0 | +0.58% (+296.5 ns) | 1.20% | 2.31% | no |
| `Schnorr Proofs/Schnorr::generate_proof` | 103,266.1 | 103,208.5 | -0.06% (-57.6 ns) | 103,210.6 | 103,241.2 | +0.03% (+30.6 ns) | 0.05% | 0.03% | no |
| `Schnorr Proofs/Schnorr::verify_proof` | 213,902.2 | 213,850.1 | -0.02% (-52.1 ns) | 213,907.8 | 213,930.6 | +0.01% (+22.8 ns) | 0.00% | 0.04% | no |
| `Shamir Secret Sharing/from_backup_format` | 27,856.8 | 25,829.8 | -7.28% (-2,026.9 ns) | 25,622.2 | 25,789.1 | +0.65% (+166.9 ns) | 8.72% | 0.16% | no |
| `Shamir Secret Sharing/recover_private_key (10 of 20)` | 101,844.2 | 95,605.1 | -6.13% (-6,239.2 ns) | 95,860.7 | 94,789.4 | -1.12% (-1,071.3 ns) | 6.24% | 0.86% | no |
| `Shamir Secret Sharing/recover_private_key (2 of 3)` | 57,875.5 | 55,826.2 | -3.54% (-2,049.3 ns) | 54,764.1 | 57,584.8 | +5.15% (+2,820.7 ns) | 5.68% | 3.15% | no |
| `Shamir Secret Sharing/recover_private_key (255 of 255)` | 19,737,229 | 18,471,010 | -6.42% (-1,266,219.0 ns) | 18,491,229 | 18,485,520 | -0.03% (-5,708.8 ns) | 6.74% | 0.08% | no |
| `Shamir Secret Sharing/recover_private_key (3 of 5)` | 63,215.6 | 64,366.3 | +1.82% (+1,150.7 ns) | 58,254.8 | 58,348.4 | +0.16% (+93.6 ns) | 8.52% | 10.31% | no |
| `Shamir Secret Sharing/recover_private_key_from_legacy_backup (255 of 255)` | 11,519,771 | 10,852,722 | -5.79% (-667,048.5 ns) | 10,795,083 | 10,842,500 | +0.44% (+47,416.7 ns) | 6.71% | 0.09% | no |
| `Shamir Secret Sharing/recover_private_key_from_legacy_backup (3 of 5)` | 15,377.7 | 14,495.0 | -5.74% (-882.7 ns) | 14,239.0 | 14,455.3 | +1.52% (+216.2 ns) | 8.00% | 0.27% | no |
| `Shamir Secret Sharing/split_private_key (3 of 5)` | 34,579.4 | 34,618.2 | +0.11% (+38.8 ns) | 34,539.8 | 34,639.8 | +0.29% (+100.0 ns) | 0.11% | 0.06% | no |
| `Shamir Secret Sharing/split_private_key (5 of 10)` | 52,685.4 | 52,702.3 | +0.03% (+16.9 ns) | 52,699.5 | 52,696.7 | -0.01% (-2.8 ns) | 0.03% | 0.01% | no |
| `Shamir Secret Sharing/to_backup_format` | 59,733.9 | 54,975.6 | -7.97% (-4,758.3 ns) | 55,024.2 | 54,890.8 | -0.24% (-133.5 ns) | 8.56% | 0.15% | no |
| `Sighash/compute_sighash (5 inputs, 5 outputs)` | 955.7 | 897.1 | -6.12% (-58.5 ns) | 886.7 | 889.4 | +0.31% (+2.7 ns) | 7.78% | 0.87% | no |
| `Sighash/sighash x50 inputs, SighashCache (midstates once)` | 10,390.2 | 9,677.5 | -6.86% (-712.6 ns) | 9,740.2 | 9,733.1 | -0.07% (-7.2 ns) | 6.67% | 0.57% | no |
| `Sighash/sighash x50 inputs, free fn (no midstate reuse)` | 105,962.2 | 99,888.7 | -5.73% (-6,073.5 ns) | 98,940.0 | 98,933.2 | -0.01% (-6.8 ns) | 7.10% | 0.97% | no |
| `Sighash/sighash x50 inputs, from_raw per input (parse + no reuse)` | 146,288.6 | 136,468.3 | -6.71% (-9,820.3 ns) | 136,590.2 | 137,092.2 | +0.37% (+502.0 ns) | 7.10% | 0.46% | no |
| `Signing/P256PrivateKey::sign` | 59,730.5 | 59,548.5 | -0.30% (-182.1 ns) | 59,637.7 | 59,519.3 | -0.20% (-118.4 ns) | 0.16% | 0.05% | no |
| `Signing/P256PrivateKey::sign_hash` | 59,617.3 | 59,501.4 | -0.19% (-116.0 ns) | 59,505.3 | 59,464.6 | -0.07% (-40.7 ns) | 0.19% | 0.06% | no |
| `Signing/PrivateKey::sign (secp256k1)` | 47,129.9 | 47,087.6 | -0.09% (-42.4 ns) | 47,069.3 | 47,057.6 | -0.02% (-11.7 ns) | 0.13% | 0.06% | no |
| `Symmetric Encryption/decrypt/1024 bytes` | 8,723.3 | 9,291.4 | +6.51% (+568.1 ns) | 8,726.5 | 8,681.8 | -0.51% (-44.7 ns) | 0.04% | 7.02% | no |
| `Symmetric Encryption/decrypt/16384 bytes` | 118,722.3 | 127,072.8 | +7.03% (+8,350.5 ns) | 118,672.3 | 117,892.2 | -0.66% (-780.1 ns) | 0.04% | 7.79% | no |
| `Symmetric Encryption/decrypt/256 bytes` | 3,225.1 | 3,438.6 | +6.62% (+213.5 ns) | 3,227.6 | 3,212.6 | -0.46% (-14.9 ns) | 0.08% | 7.03% | no |
| `Symmetric Encryption/decrypt/4096 bytes` | 30,735.2 | 32,622.9 | +6.14% (+1,887.7 ns) | 30,720.8 | 30,517.0 | -0.66% (-203.8 ns) | 0.05% | 6.90% | no |
| `Symmetric Encryption/decrypt/64 bytes` | 1,835.8 | 1,958.3 | +6.67% (+122.5 ns) | 1,838.5 | 1,831.6 | -0.38% (-6.9 ns) | 0.15% | 6.91% | no |
| `Symmetric Encryption/encrypt/1024 bytes` | 9,554.5 | 10,252.5 | +7.31% (+698.1 ns) | 9,560.0 | 9,503.0 | -0.60% (-56.9 ns) | 0.06% | 7.89% | no |
| `Symmetric Encryption/encrypt/16384 bytes` | 120,081.3 | 128,142.8 | +6.71% (+8,061.5 ns) | 120,030.6 | 118,988.0 | -0.87% (-1,042.5 ns) | 0.04% | 7.69% | no |
| `Symmetric Encryption/encrypt/256 bytes` | 4,042.1 | 4,320.2 | +6.88% (+278.1 ns) | 4,044.2 | 4,025.8 | -0.45% (-18.4 ns) | 0.05% | 7.31% | no |
| `Symmetric Encryption/encrypt/4096 bytes` | 31,637.9 | 34,258.6 | +8.28% (+2,620.7 ns) | 31,639.3 | 31,397.6 | -0.76% (-241.7 ns) | 0.00% | 9.11% | no |
| `Symmetric Encryption/encrypt/64 bytes` | 2,639.1 | 2,821.2 | +6.90% (+182.2 ns) | 2,640.6 | 2,633.9 | -0.26% (-6.7 ns) | 0.06% | 7.11% | no |
| `Verification/P256PublicKey::verify` | 208,849.9 | 207,740.1 | -0.53% (-1,109.8 ns) | 208,829.9 | 209,396.1 | +0.27% (+566.3 ns) | 0.01% | 0.80% | no |
| `Verification/PublicKey::verify (secp256k1)` | 51,493.5 | 51,861.3 | +0.71% (+367.8 ns) | 51,995.5 | 51,599.9 | -0.76% (-395.6 ns) | 0.97% | 0.51% | no |
| `WIF and Address/PrivateKey::from_wif` | 1,116.1 | 1,118.3 | +0.19% (+2.1 ns) | 1,130.3 | 1,113.5 | -1.48% (-16.7 ns) | 1.27% | 0.42% | no |
| `WIF and Address/PrivateKey::to_wif` | 1,972.1 | 1,834.2 | -6.99% (-137.9 ns) | 1,845.9 | 1,831.1 | -0.80% (-14.8 ns) | 6.83% | 0.17% | no |
| `WIF and Address/PublicKey::hash160` | 299.6 | 299.6 | +0.01% (+0.0 ns) | 300.0 | 300.7 | +0.23% (+0.7 ns) | 0.14% | 0.36% | no |
| `WIF and Address/PublicKey::to_address` | 1,185.8 | 1,184.2 | -0.14% (-1.6 ns) | 1,184.1 | 1,195.7 | +0.98% (+11.6 ns) | 0.15% | 0.97% | no |
| `hash160` | 247.1 | 247.2 | +0.04% (+0.1 ns) | 247.3 | 246.5 | -0.30% (-0.7 ns) | 0.07% | 0.28% | no |
| `sha256` | 28.5 | 28.5 | +0.04% (+0.0 ns) | 28.5 | 28.5 | +0.03% (+0.0 ns) | 0.03% | 0.04% | no |
| `sha256_hmac` | 122.0 | 122.8 | +0.63% (+0.8 ns) | 122.3 | 122.0 | -0.20% (-0.3 ns) | 0.20% | 0.64% | no |
| `sha256d` | 62.6 | 62.6 | +0.10% (+0.1 ns) | 62.5 | 62.5 | -0.00% (-0.0 ns) | 0.03% | 0.13% | no |
| `sha512` | 99.6 | 99.6 | +0.00% (+0.0 ns) | 99.6 | 99.6 | -0.01% (-0.0 ns) | 0.01% | 0.01% | no |

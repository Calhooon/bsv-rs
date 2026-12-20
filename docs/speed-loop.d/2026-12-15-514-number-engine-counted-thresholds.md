| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-15 | #514's engine behind its flag: the transform's thresholds on 64-bit pointers set by instructions retired (1024 limbs for the product and the square, from 512 and 640), its twiddle tables built with no division, and a small result past the small range built in one reservation, all behind the unstable `a8-numbers`; without the flag the library compiles the same code. Built by pull request #1695 | `numbers/mul/engine/4096`; `numbers/mul/engine/16384`; `numbers/divrem/engine/65536`; `numbers/spend_loop/OP_MUL/9`; `numbers/small/mul/9`; `numbers/small/mul/16`; `numbers/small/add/16` | `6f8ca487` | `d8c98af7` | The counts, run 50395859264 of `speed-stage1.yml` (A `6f8ca487`, the landed commit's parent, B `d8c98af7`, the landed commit; every bench target the workflow counts, 16 of the 19 the tree held at `d8c98af7` (its script leaves out `beef_stream_memory`, `numbers_large` and `wallet_http`); both sides built with `wallet,a8-numbers`, one codegen unit, the system's linker, rustc 1.100.1, valgrind 3.22.0; 328 rows read on A, B and A', every reading exact; `numbers/spend_loop/OP_MUL/9` counts its setup closure too): `numbers/mul/engine/4096` 2,603,268 to 1,268,615 instructions (-51.27%), 14 to 4 blocks, 147,488 to 31,776 bytes, `FASTER`; `numbers/mul/engine/16384` 10,303,870 to 9,148,922 (-11.21%), 14 blocks and 589,856 bytes on both sides, `FASTER`; `numbers/divrem/engine/65536` 193,384,915 to 182,628,860 (-5.56%), 121 to 104 blocks, 6,525,080 to 6,392,248 bytes, `FASTER`; `numbers/spend_loop/OP_MUL/9` 4,314,613 to 3,552,193 (-17.67%), 6,021 to 4,021 blocks, 392,089 to 352,089 bytes, `FASTER`; `numbers/small/mul/9` 2,196 to 1,434 (-34.70%), 4 to 2 blocks, 82 to 42 bytes, `FASTER`; `numbers/small/mul/16` 2,257 to 1,513 (-32.96%), 4 to 2 blocks, 96 to 64 bytes, `FASTER`; `numbers/small/add/16` 1,810 to 1,354 (-25.19%), 4 to 2 blocks, 73 to 33 bytes, `FASTER`. `rows 328 moved 59 faster 18 slower 0 new 0 removed 0`; the run was given no row to claim, so its line reads `VERDICT: LEVEL`, and the seven rows above are read from its `stage1.json` by the script's own reading of a row. Built with the flag, the targets beyond `numbers` and `numbers_mib` reach the changed code by two paths, and the run counted both: the interpreter's number arm (`src/script/spend/num_int.rs`) calls `Int::try_add`, `Int::try_sub` and `Int::try_mul` (`src/primitives/number/mod.rs`), which this change rewrote, and `script_spend` and the targets over `transaction` run the interpreter (`script_spend/seed_block` 534,787,483 to 534,793,865 instructions, level); and Shamir's polynomial (`src/primitives/bsv/polynomial.rs`) computes through `BigNumber`, timed by the Shamir rows of `primitives_bench` and `memory_bench` (six of them `FASTER`, among them `Shamir Secret Sharing/recover_private_key (255 of 255)` 240,690,053 to 239,831,553 instructions, the rest level). Each condition of `KEEP`: every claimed row `FASTER` and no row of the run slower, every count exact, run 50395859264; the guards green, run 49829143328 of `speed-guards.yml` on the pair `6f8ca487` and `53e81b01` (the conformance corpus and the node oracle on A and on B, the four number fuzz targets) with the probe of the diff's mutants, run 49830043901, green; that pair is the landed change: `git patch-id`, given `git diff <A> <B> -- src benches`, prints `fc76fa65` for it and for this entry's A and B; the changelog carries the counts (`changelog.d/20261218T213358Z-number-engine-thresholds-1695-counts.md`). The entry's earlier runs, as recorded: run 49824757690 of `speed-stage1.yml` on the pair `6f8ca487` and `53e81b01` counted `numbers` and `numbers_mib` alone, 94 rows, 44 moved, 12 `FASTER`, none slower, the seven claimed rows `FASTER` with the figures above; run 49624372893 of `speed-stage1.yml`, the entry's first pair `507b1294` to `224e37b1` (the same features and benches, every reading exact, `git patch-id` `e9c2e65b`, not the landed change) read the seven claimed rows `FASTER` (`numbers/mul/engine/4096` 2,603,315 to 1,268,624 instructions, -51.27%), 54 rows, 24 moved, 12 `FASTER`, none slower | `KEEP` | run 50395859264 of `speed-stage1.yml` (its `stage1` artifact holds `stage1.json`), on `6f8ca487` and `d8c98af7`; run 49829143328 of `speed-guards.yml` (its `guards` artifact), run 49830043901, its probe, and run 49824757690 of `speed-stage1.yml`, on the pair `6f8ca487` and `53e81b01`; run 49624372893 of `speed-stage1.yml`, the entry's first pair `507b1294` and `224e37b1`; run 49624388819 of `speed-stage1.yml`, a record (below) |

## Measured beside the entry

- The engine behind its flag against the engine as shipped, on this
  change's own tree: run
  [49624388819](https://github.com/Calhooon/bsv-rs/actions/runs/49624388819)
  of `speed-stage1.yml`, both sides at `224e37b1`, A built with `wallet` and
  B with `wallet,a8-numbers`, the benches `numbers` and `numbers_mib`; a run
  whose two sides are built with different features is a record and decides
  no entry. Its verdict's first line, as
  `python3 -B .github/scripts/speed_stage1.py verdict stage1.json` prints it:
  `rows 54 moved 53 faster 32 slower 6 new 0 removed 0`, every reading
  exact. Before this change the same record (run 49586971211, at
  `507b1294`, the number engine's entry,
  `docs/speed-loop.d/2026-12-03-514-number-share.md`) read ten rows slower;
  six still read slower, each by its instructions alone, none of them the
  oracle's:

| row | instructions A | instructions B | blocks A | blocks B | bytes A | bytes B |
|---|---|---|---|---|---|---|
| `numbers/mul/engine/4096` (+19.08%) | 1,065,345 | 1,268,624 | 215 | 4 | 113,032 | 31,776 |
| `numbers/divrem/engine/65536` (+13.28%) | 161,222,927 | 182,629,170 | 27,584 | 104 | 23,297,088 | 6,392,248 |
| `numbers/mod/engine/16384` (+9.79%) | 19,431,664 | 21,334,216 | 3,052 | 5 | 2,912,520 | 146,480 |
| `numbers/divrem/engine/16384` (+9.67%) | 19,450,798 | 21,331,210 | 3,052 | 5 | 2,912,520 | 146,480 |
| `numbers/mul/engine/16384` (+7.35%) | 8,522,409 | 9,148,790 | 1,089 | 14 | 881,384 | 589,856 |
| `numbers/mul/engine/1024` (+6.51%) | 124,342 | 132,442 | 13 | 4 | 7,208 | 7,184 |

- These six stand before the step that makes the engine the default: the
  page's rule keeps that step only when no row of its counts reads
  `SLOWER` but a row a revert's counts acquit.

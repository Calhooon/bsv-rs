| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-15 | #514's engine behind its flag: the transform's thresholds on 64-bit pointers set by instructions retired (1024 limbs for the product and the square, from 512 and 640), its twiddle tables built with no division, and a small result past the small range built in one reservation, all behind the unstable `a8-numbers`; without the flag the library compiles the same code. Built by pull request #1695 | `numbers/mul/engine/4096`; `numbers/mul/engine/16384`; `numbers/divrem/engine/65536`; `numbers/spend_loop/OP_MUL/9`; `numbers/small/mul/9`; `numbers/small/mul/16`; `numbers/small/add/16` | `507b1294` | `224e37b1` | The counts, run 49624372893 of `speed-stage1.yml` (A `507b1294`, B `224e37b1`, both sides built with `wallet,a8-numbers`, the benches `numbers` and `numbers_mib`, one codegen unit, the system's linker, every reading exact; `numbers/spend_loop/OP_MUL/9` counts its setup closure too): `numbers/mul/engine/4096` 2,603,315 to 1,268,624 instructions (-51.27%), 14 to 4 blocks, 147,488 to 31,776 bytes, `FASTER`; `numbers/mul/engine/16384` 10,303,738 to 9,148,790 (-11.21%), 14 blocks and 589,856 bytes on both sides, `FASTER`; `numbers/divrem/engine/65536` 193,384,901 to 182,629,170 (-5.56%), 121 to 104 blocks, 6,525,080 to 6,392,248 bytes, `FASTER`; `numbers/spend_loop/OP_MUL/9` 4,313,572 to 3,551,255 (-17.67%), 6,021 to 4,021 blocks, 392,089 to 352,089 bytes, `FASTER`; `numbers/small/mul/9` 2,196 to 1,434 (-34.70%), 4 to 2 blocks, 82 to 42 bytes, `FASTER`; `numbers/small/mul/16` 2,257 to 1,513 (-32.96%), 4 to 2 blocks, 96 to 64 bytes, `FASTER`; `numbers/small/add/16` 1,810 to 1,354 (-25.19%), 4 to 2 blocks, 73 to 33 bytes, `FASTER`. 54 rows, 24 moved, 12 `FASTER`, none slower, none new or removed. Not yet decided. The change landed by pull request #1695 as `d8c98af7`, on the parent `6f8ca487`. The landed difference under `src/` and `benches/` is not this entry's pair's (`git patch-id`, given `git diff <A> <B> -- src benches`, prints `e9c2e65b` for this pair and `fc76fa65` for the landed one); it is that of the pair `6f8ca487` and `53e81b01` (a commit of the pull request's branch, the line merged into it; `fc76fa65` for both), which run 49824757690 of `speed-stage1.yml` counted with `wallet,a8-numbers` on every side and the seven claimed rows, every reading exact on A, B and A', and run 49829143328 of `speed-guards.yml` read green, its probe with it. No run of `speed-guards.yml` reads this entry's own pair. What would settle it: those two runs' rows read into this entry, the verdict read on that pair, and the changelog carrying that pair's counts: the entry of pull request #1695 ("Changed: the number engine's transform thresholds set by instructions retired ...") carries this entry's pair's counts (run 49624372893) and not that pair's | `OPEN` | run 49624372893 of `speed-stage1.yml` (its `stage1` artifact holds `stage1.json`); run 49624388819 of `speed-stage1.yml`, a record (below); run 49824757690 of `speed-stage1.yml` and run 49829143328 of `speed-guards.yml`, both on the pair `6f8ca487` and `53e81b01` (not yet read into the entry) |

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

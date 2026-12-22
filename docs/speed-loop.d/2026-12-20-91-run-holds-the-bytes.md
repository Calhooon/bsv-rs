| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-20 | #91's held run: `Spend::validate` runs both scripts by one loop, `Spend::run_scripts` (`src/script/spend/step.rs`), which takes the script in force once a script, its bytes read in place or its chunk list, where each step clones the program's handle and reads its kind again and a step of a script built from chunks is a call of `Spend::step`; `Spend::step` answers as before. No verdict, error text, decline, work count, step count or public item moved. Tried and not landed, so no line under `src/` changes. Built by pull request #1800 | `script_spend/seed_block`; `numbers/spend_loop/OP_ADD/8`; `numbers/spend_loop/OP_ADD/9`; `numbers/spend_loop/OP_MUL/8`; `numbers/spend_loop/OP_MUL/9`; `numbers/spend_loop/OP_DIV/8`; `numbers/spend_loop/OP_DIV/9` | `4aae3e86a0` | `497340a234` | The counts, run 50999009747 of `speed-stage1.yml` (A `4aae3e86a0`, B `497340a234`, the twelve bench targets the change reaches by the tree's map, `not_run` naming `hash_bench`, `primitives_bench`, `memory_bench` and `numbers_mib`, one codegen unit, the system's linker, every reading exact on A, B and A'; the six `numbers/spend_loop` rows count their setup closure too, as the run names them): `script_spend/seed_block` 447,278,783 to 443,189,839 instructions (-0.91%, 4,088,944 instructions), 658,192 blocks and 50,121,447 bytes on both sides, `LEVEL`: a fall of not more than 1 percent; `numbers/spend_loop/OP_ADD/8` 3,009,899 to 2,874,786 (-4.49%), 3,021 blocks and 317,079 bytes on both sides, `FASTER`; `numbers/spend_loop/OP_ADD/9` 3,015,337 to 2,880,224 (-4.48%), 3,021 blocks and 320,089 bytes on both sides, `FASTER`; `numbers/spend_loop/OP_MUL/8` 3,016,145 to 2,881,032 (-4.48%), 3,021 blocks and 324,079 bytes on both sides, `FASTER`; `numbers/spend_loop/OP_MUL/9` 3,517,428 to 3,382,315 (-3.84%), 4,021 blocks and 352,089 bytes on both sides, `FASTER`; `numbers/spend_loop/OP_DIV/8` 2,788,325 to 2,653,212 (-4.85%), 2,021 blocks and 308,079 bytes on both sides, `FASTER`; `numbers/spend_loop/OP_DIV/9` 2,824,302 to 2,689,189 (-4.78%), 2,021 blocks and 310,089 bytes on both sides, `FASTER`. 248 rows, 15 moved, 6 `FASTER`, none slower, none new or removed. The eight moved rows not claimed move by instructions alone, each by under 0.05% with blocks and bytes unchanged, and read `LEVEL`: `beef_payment/common` (+26), `beef_payment/large` (+40,300), `beef_stream/scripts/1000000` (+24,975), `beef_stream/scripts/10000000` (+249,975), `merkle_verify_block/one_bump_256` (+10,752), `merkle_verify_block/own_paths_10000` (+420,000), `sign_paths/verify_100_p2pkh_distinct_keys` (-200) and `transaction_sign_verify/verify_100_p2pkh` (-200). The guards: run 50999046682 of `speed-guards.yml` (A `4aae3e86a0`, B `497340a234`) is green: the conformance corpus and the node oracle pass on A and on B, and the probe of the diff's 22 mutants (run 50999143857) judged each of them, 16 caught, 6 timed out and none missed. One claimed row, `script_spend/seed_block`, reads `LEVEL` and not `FASTER`, so the rule's `KEEP` is not met, and the change had not landed: `DECLINE` | `DECLINE` | run 50999009747 of `speed-stage1.yml`, attempt 2 (its `stage1` artifact holds `stage1.json`; in attempt 1 the job `counts (script_spend, base)` stalled installing valgrind and was cancelled before it counted, and that job was run again); run 50999046682 of `speed-guards.yml` (its `guards` artifact holds `guards.json`, its mutation probe run 50999143857) |

## Measured beside the entry

- What the rule gives. "The rule" of `docs/SPEED-LOOP.md` keeps a change when
  "every claimed row reads `FASTER` by its counts", and reads a row `FASTER`
  when "its instructions fall by more than 1 percent and by more than 50
  instructions, or its heap blocks or its heap bytes fall".
  `script_spend/seed_block` falls by 4,088,944 of 447,278,783 instructions,
  0.91%, with no heap count moved: `LEVEL`. The run's own line is
  `VERDICT: DROP`, with that row alone named as claimed and not faster. The
  rule's table gives `DECLINE` to a change that "had not landed and its counts
  do not meet `KEEP`", and no other dispatch is taken where the run judged
  every row it counted.
- Why the seed row was claimed. The claim rested on counts taken on an arm64
  Mac before #1585 landed, on trees that are not the row's A and B:
  `bb1840b5`, #1585's change before its last merges with `main`, and that tree
  with this change. There, by the process's own counter of retired
  instructions, medians of fifteen fresh processes a side, the row read
  451,154,563 to 440,174,681 instructions, 2.43% fewer, with the same heap on
  both sides. The hosted pair reads 447,278,783 to 443,189,839, 0.91% fewer.
  What makes the two differ was not measured; the entry is judged by the
  hosted counts alone.
- What stays slower. The six `numbers/spend_loop` rows the run reads `FASTER`,
  each by 135,113 instructions, are the six that the changelog of #1585 names
  as slower by 48,238 instructions each and says the change that follows takes
  back: this change does not land, so they stand as stated there until another
  change takes them back.

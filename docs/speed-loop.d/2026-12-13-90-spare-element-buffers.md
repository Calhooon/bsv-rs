| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-13 | #90's S5: a push takes the emptied buffer of an element popped before it in the same run (`Spend::recycle` and `Spend::take_spare`, `src/script/spend/limits.rs`): the drops, `OP_NIP`, `OP_VERIFY`, `OP_EQUAL`, the popped operands of the number opcodes and `OP_PICK`/`OP_ROLL` keep their buffers as spares, at most 8 of at most 520 bytes each, taken only when a spare's capacity is at most the element's length plus 32 bytes, so beyond what its budgets charge a `Spend` holds at most 32 bytes for each element built in a spare and at most 4,160 bytes of idle spares; every verdict, error class and error text unchanged. Tried and not landed, so no line under `src/` changes. Built by pull request #1685 | `script_spend/seed_block`; `numbers/spend_loop/OP_ADD/8`; `numbers/spend_loop/OP_ADD/9`; `numbers/spend_loop/OP_MUL/8`; `numbers/spend_loop/OP_MUL/9`; `numbers/spend_loop/OP_DIV/8`; `numbers/spend_loop/OP_DIV/9` | `ce0fd07cfe7765f0134e23af6ce621e0af3bcc07` | `1b89ff7b22c3ec68e5f9d666cd338cf991eaa8cf` | The counts, run 49451229598 of `speed-stage1.yml`, every bench target, every reading exact on A, B and A': `rows 287 moved 44`, 10 rows `FASTER`, 2 `SLOWER`, none new or removed. Two claimed rows read `SLOWER`: `script_spend/seed_block`, 547,352,612 to 593,525,019 instructions (+8.44%), 778,369 to 766,325 blocks, 138,109,841 to 138,079,480 bytes; `numbers/spend_loop/OP_MUL/8`, 3,952,341 to 4,101,973 instructions (+3.79%), 6,021 to 4,022 blocks, 372,079 to 356,094 bytes. Five claimed rows read `FASTER`: `numbers/spend_loop/OP_ADD/8`, 3,471,873 to 3,320,465 instructions (-4.36%), 5,021 to 3,022 blocks, 333,079 to 317,094 bytes; `numbers/spend_loop/OP_ADD/9`, 3,571,514 to 3,414,262 (-4.40%), 5,021 to 3,022 blocks, 352,089 to 334,106 bytes; `numbers/spend_loop/OP_MUL/9`, 4,141,331 to 3,984,295 (-3.79%), 6,021 to 4,022 blocks, 400,089 to 382,106 bytes; `numbers/spend_loop/OP_DIV/8`, 3,226,470 to 3,060,569 (-5.14%), 4,021 to 2,022 blocks, 324,079 to 308,094 bytes; `numbers/spend_loop/OP_DIV/9`, 3,450,012 to 3,277,584 (-5.00%), 5,021 to 3,022 blocks, 358,089 to 340,106 bytes. No row the change does not claim reads `SLOWER`. The guards, run 49451197550 of `speed-guards.yml` on the same pair, are green. `KEEP` needs every claimed row `FASTER`, and the change had not landed: the rule gives `DECLINE` | `DECLINE` | run 49451229598 of `speed-stage1.yml` (its `stage1` artifact holds `stage1.json`); run 49451197550 of `speed-guards.yml` (its `guards` artifact holds `guards.json`; its mutation probe run 49451254186); run 49442178288 of `speed-stage1.yml`, the earlier pair's (A `b6c552cf7ef7a6c6ed650a5607403a2d65f8a6c8`, B `6acd8b4561c23c1fb7175952e29a7065ed2568d9`), no judging run |

## Measured beside the entry

- The rule's reading ("Each row's reading" of `docs/SPEED-LOOP.md`): a row
  reads `SLOWER` when "its instructions at B rise over A's by more than 1
  percent and by more than 50 instructions, or its heap blocks or its heap
  bytes rise at all", and `FASTER` when "it is not `SLOWER`, and its
  instructions fall by more than 1 percent and by more than 50 instructions,
  or its heap blocks or its heap bytes fall". `script_spend/seed_block` and
  `numbers/spend_loop/OP_MUL/8` ask for fewer heap blocks and fewer heap bytes
  at B, but their instructions rise by 8.44% and 3.79%, so they read `SLOWER`
  before a fall of a heap count is read.
- The verdict. The rule's table gives `KEEP` when "every claimed row reads
  `FASTER` by its counts", and `DECLINE` when "the change had not landed and
  its counts do not meet `KEEP`". Two of seven claimed rows read `SLOWER`, and
  the change had not landed: `DECLINE`. The code of the change is taken out
  in the commit that records this verdict; what was tried and its counts stay
  here.
- The counts, run 49451229598 of `speed-stage1.yml` (A `ce0fd07c`, B
  `1b89ff7b`): every bench target counted (`not_run` empty), one codegen unit,
  every reading exact on A, B and A' (`unstable` and `cannot_judge` empty).
  The six `numbers/spend_loop` rows count their setup closure too. 287 rows,
  44 moved: 10 `FASTER`, 2 `SLOWER`, 32 `LEVEL`. The five rows that read
  `FASTER` and are not claimed: `beef_payment/common`, 2,765,442 to
  2,766,408 instructions, 355 to 353 blocks, 67,978 to 67,976 bytes;
  `beef_payment/large`, 3,048,892,421 to 3,050,172,630 instructions, 112,019
  to 108,919 blocks, 10,532,304 to 10,529,204 bytes;
  `sign_paths/cached_deriver_hit`, 9,083 to 8,990 instructions (-1.02%), 9
  blocks and 355 bytes on both sides;
  `sign_paths/verify_100_p2pkh_distinct_keys`, 96,873,544 to 96,918,144
  instructions, 3,753 to 3,653 blocks, 289,939 to 289,839 bytes;
  `transaction_sign_verify/verify_100_p2pkh`, 96,947,224 to 96,989,476
  instructions, 3,753 to 3,653 blocks, 289,987 to 289,887 bytes.
- The guards, run 49451197550 of `speed-guards.yml` on the same pair: 46 of
  46 jobs green; the conformance corpus and the node oracle pass on A and on
  B, the 39 fuzz targets the diff reaches pass, and the probe of the diff's
  mutants (run 49451254186) left none alive.
- The earlier pair's counts, run 49442178288 of `speed-stage1.yml` (A
  `b6c552cf`, B `6acd8b45`, the same change on `main` before its mutation
  configuration moved), are not the judging run. Every claimed row reads
  there as on the judging run, to the count: `script_spend/seed_block`
  547,352,612 to 593,525,019 instructions, 778,369 to 766,325 blocks,
  138,109,841 to 138,079,480 bytes; `OP_ADD/8` 3,471,873 to 3,320,465, 5,021
  to 3,022, 333,079 to 317,094; `OP_ADD/9` 3,571,514 to 3,414,262, 5,021 to
  3,022, 352,089 to 334,106; `OP_MUL/8` 3,952,341 to 4,101,973, 6,021 to
  4,022, 372,079 to 356,094; `OP_MUL/9` 4,141,331 to 3,984,295, 6,021 to
  4,022, 400,089 to 382,106; `OP_DIV/8` 3,226,470 to 3,060,569, 4,021 to
  2,022, 324,079 to 308,094; `OP_DIV/9` 3,450,012 to 3,277,584, 5,021 to
  3,022, 358,089 to 340,106 (each row of `numbers/spend_loop` under
  `numbers/spend_loop/`).
- A dhat count taken on the build host before the hosted counts (an Apple
  M-series Mac, a release build, the `Spend` built inside the count) read the
  same fall in heap blocks: `script_spend/seed_block` 778,369 to 766,325
  blocks; the `numbers/spend_loop` shape two blocks fewer a turn. It counts
  no instructions, and the entry is judged by the hosted counts alone.

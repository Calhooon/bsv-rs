| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-22 | #91's lending step: while the streaming BEEF reader runs an input's scripts the interpreter reads them where they lie, borrowed from the element in hand, the held child or the index, where each run took a copy of its own; of a pushed element only the stack's item is a copy. The borrow is taken once a script and held for the run, so the change holds the loop pull request #1800 tried as a speed change, declined by its counts (pull request #1801), and claims no speed for it. The comparison tool's allowance for the one row past its factor is removed. No verdict, error text, decline, charge, cursor or public item moved | The `family` row `bytes`, `scripts`, 100 MB of `memory` in `run.json` (`peak_alloc_bytes`), and the memory line's rule on all eight rows judged by a factor with no row let past it | `4aae3e86a0`, the last commit of `main` before this one that changed code; its peaks were not measured: the figures of A are those of `497340a234`, that commit with pull request #1800's loop and no loan | not named (this pull request's commit) | Measured by dhat's count on macOS, arm64, which is no time row. `bytes`, `scripts`, peak heap bytes at 1, 10 and 100 MB: A 407,368, 425,368 and 697,755; B 407,368, 425,368 and 597,740, a growth from 1 MB of 190,372 for a largest element of 99,999, 1.9 of it, inside the bound of two elements, one chunk and the slack (281,918); A grew 290,387, past it by 8,469. `bytes`, `structure` and both `count` modes: equal on both sides at every size. `outputs`, `scripts`: 1,279,260 on both, then 84 bytes under A at 10 MB (10,290,085) and at 100 MB (100,372,055). `outputs`, `two_pass`: 483,208 and 501,208 on both, 673,575 at 100 MB, 84 under A. No time row is claimed: the counts are to be read by the hosted run, for a row that reads `SLOWER` | `OPEN` | `tools/bench-compare/tests/fixtures/memory_line_lent_scripts.json` (B's eighteen rows as printed); `benches/README.md`, "The memory line" (the rule) |

## Measured beside the entry

- No claim of this entry: retired instructions on an arm64 host, not the hosted
  runner, medians of five fresh processes (three at 10 MB), from `497340a234`
  (the loop, no loan) to that tree with the loan. `beef_stream/scripts`:
  28,398,596 to 25,821,663 at 1 MB, with 23,037 heap blocks to 19,041, and
  266,923,851 to 239,991,106 at 10 MB, with 230,271 blocks to 190,275.
  `beef_stream/structure` and `script_spend/seed_block` stand within 1%, with
  the same heap.

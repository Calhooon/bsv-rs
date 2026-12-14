| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-14 | #91: the streaming BEEF reader's script check holds fewer copies of an input's largest push. Tried on two heads and not landed, so no line under `src/` changes. The first head (`5780b290` over `dad10174`) cut a transaction's bytes to their length when the decoder hands the transaction over (`shrink_to_fit` on the vector that doubled as the bytes arrived) and had a `Spend` run a script's parsed chunks without caching the list in the script as well. The last head (`f8184115` over `95b17294`) made the same cut on every vector the decoder builds (a transaction's bytes, inputs and outputs, a BUMP's levels and each level's leaves) and held the chunk list once in the same way. Built by pull request #1649 | The eighteen `family` rows of `memory` printed by `benches/beef_stream_memory.rs` (`peak_alloc_bytes`, a dhat peak): no bench the counts run, so the counts read no claimed row | `95b17294` (the last head's; the first head's `dad10174`) | `f8184115` (the last head; the first head `5780b290`) | The memory line falls in all eighteen rows, by 1,247 to 200,001 bytes: at 100 MB `bytes/scripts` 897,915 to 697,914 bytes (22.3% lower), `bytes/structure` 568,816 to 505,095 (11.2% lower), `outputs/two_pass` 673,965 to 580,961 (13.8% lower); the row the scripts grow most in is under a megabyte at 100 MB on either side. The counts of the first head, run 49164947597 of `speed-stage1.yml`: `rows 198 moved 16`, three rows `SLOWER`, `beef_stream/structure/1000000` (+1.03%, 9,049 to 10,049 blocks), `beef_stream/structure/10000000` (+1.48%, 90,283 to 100,283 blocks) and `beef_payment/common` (67,978 to 68,105 bytes). The counts of the last head, run 49369671944, every bench target, every reading exact on A, B and A': `rows 287 moved 24 faster 6 slower 6 new 0 removed 0`. The six rows `SLOWER`, none claimed: `beef_link/chain` +3.16%, `beef_payment/common` +0.50%, `beef_stream/scripts/1000000` +0.82%, `beef_stream/scripts/10000000` +1.16%, `beef_stream/structure/1000000` +2.29% and `beef_stream/structure/10000000` +2.77% in instructions, each with more blocks and more bytes. The rise is the change's own: a cut to length is a reallocation where the vector has slack, one more block a vector and its bytes copied once more, so no revert's counts could clear a row, and none was counted. Every row's counts, the six rows `FASTER`, the eighteen memory rows and the guards stand beside the entry. The rule's `KEEP` is not met and the change had not landed: `DECLINE` | `DECLINE` | run 49369671944 of `speed-stage1.yml` (the last head; its `stage1` artifact holds `stage1.json`); run 49164947597 of `speed-stage1.yml` (the first head); run 49319797759 of `speed-guards.yml` (the last head's guards, its mutation probe run 49320068652); the memory rows are the lines `BSV_BENCH_MEMORY` of `cargo bench --features transaction --bench beef_stream_memory`, given beside the entry |

## Measured beside the entry

- What was tried. While the streaming reader runs an input's scripts it holds
  about six copies of the input's largest push. Both heads removed two: the
  slack of the vector a transaction's bytes arrive in (up to the
  transaction's size again), cut by `shrink_to_fit` when the decoder hands
  the transaction over, and the second chunk list, a `Spend` taking the parse
  of a script read from bytes without caching it in the script as well. The
  first head cut the bytes' vector alone; the last cut the inputs', the
  outputs', the levels' and each level's leaves' vectors too.
- The memory rows, the bench's own lines `BSV_BENCH_MEMORY`, taken on
  2026-12-14 on one host, an Apple M5 Max at a one-minute load of 8 to 12, not
  the quiet host; a dhat count, which repeats to the byte, and no time row.
  Before is the line's tip `a5cd795f`, after is the last head merged with it
  (`3a20842c`). Peak heap bytes at 1, 10 and 100 MB, before to after:
  `bytes/structure` 407,342 to 406,095, 425,342 to 415,095 and 568,816 to
  505,095; `bytes/scripts` 407,368 to 406,121, 425,368 to 415,121 and 897,915
  to 697,914; `outputs/two_pass` 483,208 to 481,961, 501,208 to 490,961 and
  673,965 to 580,961; `outputs/scripts` 1,279,260 to 1,278,013, 10,290,475 to
  10,280,132 and 100,372,445 to 100,368,132; `count/structure` 407,342 to
  406,095, 2,665,262 to 2,664,015 and 20,728,622 to 20,727,375;
  `count/scripts` 407,792 to 406,545, 2,665,288 to 2,664,041 and 20,728,648
  to 20,727,401. Every one of the eighteen rows falls. The growth from 1 MB
  to 100 MB, in elements of 99,999 bytes: `bytes/scripts` 4.9 to 2.9,
  `bytes/structure` 1.6 to 1.0, `outputs/two_pass` 1.9 to 1.0.
- The counts of the first head: run 49164947597 of `speed-stage1.yml` (A
  `dad10174`, B `5780b290`, every reading exact; `hash_bench`,
  `primitives_bench`, `memory_bench` and `numbers_mib` not run) read 198 rows,
  16 moved. Three rows read `SLOWER`:
  `beef_stream/structure/1000000`, 70,398,215 to 71,121,504 instructions
  (+1.03%), 9,049 to 10,049 blocks, 4,269,496 to 5,268,446 bytes;
  `beef_stream/structure/10000000`, 699,844,434 to 710,184,552 instructions
  (+1.48%), 90,283 to 100,283 blocks, 41,066,429 to 51,056,379 bytes;
  `beef_payment/common`, 2,765,041 to 2,761,521 instructions, 355 to 348
  blocks, 67,978 to 68,105 bytes. One more block a transaction in the
  `structure` rows (1,000 over 1,000 transactions, 10,000 over 10,000), the
  bytes copied once more.
- The counts of the last head: run 49369671944 of `speed-stage1.yml` (A
  `95b17294`, B `f8184115`), every bench target counted (`not_run` empty),
  every reading exact on A, B and A':
  `rows 287 moved 24 faster 6 slower 6 new 0 removed 0`. Six rows read
  `SLOWER`, none of them a row the change claims:
  `beef_link/chain`, 18,966,243 to 19,566,414 instructions (+3.16%), 13,124 to
  14,124 blocks, 3,407,321 to 3,455,321 bytes;
  `beef_payment/common`, 2,764,894 to 2,778,829 instructions (+0.50%), 355 to
  380 blocks, 67,978 to 70,585 bytes;
  `beef_stream/scripts/1000000`, 79,663,698 to 80,318,553 instructions
  (+0.82%), 31,046 to 31,051 blocks, 8,931,080 to 8,999,188 bytes;
  `beef_stream/scripts/10000000`, 793,741,372 to 802,921,099 instructions
  (+1.16%), 310,280 to 310,285 blocks, 87,722,013 to 88,393,121 bytes;
  `beef_stream/structure/1000000`, 70,406,236 to 72,019,834 instructions
  (+2.29%), 9,049 to 12,051 blocks, 4,269,496 to 5,364,526 bytes;
  `beef_stream/structure/10000000`, 699,924,455 to 719,310,275 instructions
  (+2.77%), 90,283 to 120,285 blocks, 41,066,429 to 52,016,459 bytes. The
  `structure` rows gain three blocks a transaction (3,002 over 1,000
  transactions, 30,002 over 10,000) and `beef_link/chain` two (1,000 over
  500), the whole-buffer reader driving the same decoder: these are the paths
  every reader of a BEEF runs.
- Six rows read `FASTER`:
  `beef_payment/large`, 3,048,888,464 to 3,047,442,238 instructions, 112,019
  to 97,486 blocks, 10,532,304 to 10,379,697 bytes;
  `merkle_verify_block/one_bump_256`, 5,827,456,427 to 5,827,307,974
  instructions, 10,802 to 10,546 blocks, 136,891,602 to 136,883,410 bytes;
  `merkle_verify_block/own_paths_10000`, 2,478,244,813 to 2,474,614,554
  instructions, 240,078 to 230,078 blocks, 25,286,642 to 24,966,642 bytes;
  `script_spend/seed_block`, 547,352,653 to 518,215,337 instructions (-5.32%),
  778,369 to 737,873 blocks, 138,109,841 to 119,217,447 bytes;
  `sign_paths/verify_100_p2pkh_distinct_keys`, 97,735,900 to 97,569,329
  instructions, 4,057 to 3,557 blocks, 295,651 to 260,805 bytes;
  `transaction_sign_verify/verify_100_p2pkh`, 97,799,774 to 97,631,669
  instructions, 4,057 to 3,557 blocks, 295,699 to 260,845 bytes. The twelve
  other rows that moved read `LEVEL`: instructions alone, each by under 0.6%.
- The guards: run 49319797759 of `speed-guards.yml` on the last head's A and B
  is green, 46 of 46 jobs, its mutation probe run 49320068652.
- What the rule gives ("The rule" of `docs/SPEED-LOOP.md`). Under "A memory
  row": "An entry is `KEEP` when every row it claims is kept by its own kind's
  line, no row of the counts reads `SLOWER` but a row a revert's counts acquit,
  and the guards are green." Six rows of the last head's run read `SLOWER`,
  and the rise in the `structure` and `beef_link` rows is the cut itself (one
  more block and the bytes once more), which a revert's counts would show
  gone, not clear. The rule's table gives `DECLINE` to a change that "had not
  landed and its counts do not meet `KEEP`", and keeps what was tried and its
  counts in the table: this entry. The memory line's own entry (2026-12-03)
  stays `OPEN`.
- For the next change on this path. The memory gain is kept without the six
  rows' rise only by a change that never calls `shrink_to_fit` (or any
  reallocation) on a vector the decoder has filled: the transaction's bytes
  must arrive in a block already of their length, or be held where they were
  read, so that a transaction costs no second block and no second copy of its
  bytes. Holding the chunk list once costs neither:
  `script_spend/seed_block` falls in every count on both runs.

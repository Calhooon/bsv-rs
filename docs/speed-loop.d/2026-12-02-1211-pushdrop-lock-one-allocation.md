| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-02 | `PushDrop::lock` builds its locking script in one allocation, pull request #1211: one `Vec` sized from the field count, where the key's chunks and the fields stood in two lists | `Template Lock/PushDrop::lock (3 fields)`; the count of blocks of one lock of three fields (`tests/script_pushdrop_lock_one_allocation.rs`) | `8674d132` | `7490f03e` | The allocation pin: 8 blocks at A, 5 at B, asserted by the test. The counts of A against B (`speed-stage1.yml`, `script_bench` alone, one codegen unit, the system's linker), every reading exact on A, B and A': the claimed row 5,386 to 4,143 instructions (-23.08%), 12 to 9 blocks, 715 to 363 bytes, `FASTER`; one row not claimed, `Script Serialization/to_hex (PushDrop 10 fields)`, 9,392 to 9,594 instructions (+2.15%, +202), blocks and bytes unchanged, `SLOWER` (its routine is the serializer, which the change does not touch, run over the script the lock builds); `rows 18 moved 2 faster 1 slower 1 new 0 removed 0`, four rows not exact and none of them claimed. A row of the run reads `SLOWER`, so the counts do not meet `KEEP`: as a change that has landed its verdict is `REVERT`, entered with the pull request that takes it out (none is open yet) | `OPEN` | `docs/lanes/fix-pushdrop-alloc.md` (the record; its runs were taken at load on another host and it names no folder for them); run 48541800377 of `speed-stage1.yml` (its `stage1` job and artifact) |

## Measured beside the entry

`PushDrop::lock` in one allocation (the entry of 2026-12-02):

- At load, on another host. The change's own record
  (`docs/lanes/fix-pushdrop-alloc.md`, "Measured on this host") gives three
  interleaved runs of each tree on an Apple M5 Max at a one-minute load of 4.1
  to 5.3, Criterion's median of each run: A 169.99, 174.55 and 172.99 ns; B
  118.27, 126.38 and 117.01 ns. By item (a) of a timing a timing taken at
  load is not a timing, and that record calls its host not quiet and leaves
  the quiet host's figure to be taken from the pushed head.
- Between two other trees. The record of the baseline entry's recording
  (`docs/lanes/fix-bench-entry.md`, "Not open") read the row at 228.4 ns on
  `76b4b321` against 266.6 ns at `v0.8.17`. The quiet host's comparison of
  2026-12-04 of the tag `v0.9.0` (`2183a04e`) against `v0.8.17` (`74826e56`),
  three interleaved runs of each tree, read it 13.6 percent faster, 265.6 to
  229.4 ns (the nanosecond figures are that run's; the closing comment of
  [#101](https://github.com/Calhooon/bsv-rs/issues/101) gives the method, the
  two trees and the percent, and no nanosecond figure). In both, the two trees differ by every change of the 0.9 line
  and not by this one alone, so neither pair is the entry's A (`8674d132`, the
  commit before the change) and B (`7490f03e`).

The entry's own A and B are counted by the rule since run 48541800377 of
`speed-stage1.yml` (its row in the table); a timing of them on the quiet host,
when one is taken, is a confirmation.

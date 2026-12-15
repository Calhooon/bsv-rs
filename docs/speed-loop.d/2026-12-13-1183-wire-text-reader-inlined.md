| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-13 | The wire's one text reader, `WireReader::read_utf8` (`src/wallet/wire/encoding.rs`), is compiled into each of its two callers (`read_string` and `read_optional_string`) by `#[inline(always)]`, where it had stood as a call of its own since pull request #1328 wrote the two readers' text step once; one reader is kept, and no answer, refusal or word moves. Built by pull request #1686 | `wire_codec/listActions/result_decode`; `wire_codec/listOutputs/result_decode` | `d9cb4ba2` | `00b1b03e` | The counts, run 49429904824 of `speed-stage1.yml` (A `d9cb4ba2`, B `00b1b03e`, every bench target, one codegen unit, the system's linker, every reading exact on A, B and A'): `wire_codec/listActions/result_decode` 10,859 to 10,746 instructions (-1.04%), 20 blocks and 1,444 bytes on both sides; `wire_codec/listOutputs/result_decode` 5,479 to 5,417 instructions (-1.13%), 11 blocks and 1,087 bytes on both sides, each `FASTER`. 287 rows, 25 moved, 2 `FASTER`, none slower, none new or removed, none not exact. The 23 other moved rows are each a decode of the wallet wire (`wire_codec`), and each moves by instructions alone, by 11 to 141 instructions (under 1% each), with blocks and bytes unchanged: `LEVEL`. No heap count moves on any row. The guards: run 49431292578 of `speed-guards.yml` (A `d9cb4ba2`, B `00b1b03e`) is green, 30 of 30 jobs: the conformance corpus and the node oracle pass on A and on B, the 23 fuzz targets the diff reaches pass, and the probe of the diff's mutants (run 49431648748) left none alive. Every claimed row reads `FASTER` with its counts exact, no row of the run reads slower, and the guards are green: `KEEP` | `KEEP` | run 49429904824 of `speed-stage1.yml` (its `stage1` artifact); run 49431292578 of `speed-guards.yml` (its `guards` artifact) |

## Measured beside the entry

- Before the counts, on 2026-12-13, on an Apple Mac Studio under a one-minute
  load of 13 to 23, by macOS's instructions retired (`/usr/bin/time -l`) over
  100,000 decodes of each row's recorded result frame, the bench's own layout,
  the bench profile at one codegen unit, three runs a side, A `07b7a83b`, no
  timing and no gate: at A `listActions` 11,785 to 11,796 a decode and
  `listOutputs` 6,493 to 6,501; at B 11,664 to 11,707 (-0.9%) and 6,457 to
  6,467 (-0.5%); A with the two readers' text step written out in each as
  before #1328 (no commit; the form this change does not take) 11,672 to
  11,693 and 6,437 to 6,466. A plain `#[inline]` left `read_utf8` a call of
  its own (11,784 to 11,794; 6,488 to 6,489), and the text judged as a `str`
  then copied read more (11,898 to 11,918; 6,527 to 6,529).

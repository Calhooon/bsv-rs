# fix-1183-record: the speed loop's record and its rule

Built on `beta` at `83b68c4ebec07517082307831cdd7c40c88deb79` before 0.9.0, then brought onto `main` at `2183a04ef62e20054ec38f543563727345ecadb9` (the only line since 2026-12-04), its changelog entry under the new `[Unreleased]`; every file and figure the record names was read again on that tree and none had moved. Part of #1183.

## What was missing

Issue #1183 asks for one loop for every speed change: proposed against a row, measured A against B twice on a quiet machine, guarded, then landed with its numbers or recorded and dropped, with a record under `docs/` of every run. Every piece was in the tree (`benches/`, `tools/bench-compare`, `benches/baseline.json`, `tests/memory_profiling.rs`, `bench.yml`); the record and the rule that decides were not.

## What this adds

- `docs/SPEED-LOOP.md`: the rule (what a change brings; `KEEP`, `REVERT`, `DECLINE`, `OPEN`; what is no speed change), the table (date, change, rows claimed, A, B, figures, verdict, raw runs) and eight open entries; the day the record opens on (2026-12-02); what a baseline recording is beside it; how a memory row is decided; a section under the table for what was measured beside an open entry and is not its A and B.
- `tests/arch_speed_loop_record_1183.rs`: the record's form, four tests.
- One sentence in `benches/README.md`, two in `benches/CLAUDE.md`, one row in the root guide's layout table, one row in `tests/CLAUDE.md`, one changelog entry.

No file under `src/` moves. Nothing was measured: every figure in the table is copied from the record its last column names.

## Where each open entry comes from

| Entry | Source |
|---|---|
| `PushDrop::lock` in one allocation | Pull request #1211 (`7490f03e`, its parent `8674d132`); `docs/lanes/fix-pushdrop-alloc.md`, "The cause, read and counted" and "Measured on this host" (three runs a side at a one-minute load of 4.1 to 5.3, the quiet host's figure left to be taken from the pushed head); `docs/lanes/fix-bench-entry.md`, "Not open"; the closing comment of #101 (the comparison of `v0.9.0` against `v0.8.17` on 2026-12-04: its method and its percent; the nanosecond figures are that quiet run's and are not in the comment) |
| The hasher's integer writes | `docs/lanes/fix-bench-entry.md`, "OPEN: what the same run found", item 1 (the two rows, their figures, the commit, the remedy named and not built) |
| #601 | The issue's gate: the feature on against off, time and allocations; `docs/a8/design-601-read-in-place.md`, "What would stop it" |
| #90 | `docs/design/90-interpreter-speed.md`, section 4, S0 |
| #514 | The issue's opening step (the profile, the same run as #90's); the witness of #378 |
| #91 | `docs/design/91-beef-streaming-memory.md`, section 4, S1 |
| #92 | `docs/design/92-sign-verify-throughput.md`, section 4, S0 |
| #93 | `docs/design/93-merkle-verify-and-header-window.md`, section 1 (the row `merkle_path/verify_depth20_10000`) |

The third row of `docs/lanes/fix-bench-entry.md` (`wire_codec/relinquishOutput/request_decode`, +4.5%) is a chosen cost of a typed id and is named under the table as no entry.

## Choices made in the rule, each from the tree

- The share and the floor are the comparison tool's (`MARGIN` 0.05, `FLOOR_NS` 50.0 in `tools/bench-compare/src/main.rs`); the test reads both constants, so the record cannot state other figures.
- A win is the issue's own words: "the same rule the other way". The record reads it from the two attempts' medians; it claims no new mode of the tool.
- The load bound of 2 before a run and "no other build" are `benches/README.md`'s for the quiet host.
- Two attempts always, in the order A, B, then B, A: the hosted job's order, where attempt 2 runs only on demand; a keep needs both, so the record asks for both.
- An `UNRESOLVED` row (the tool's exit 5) holds an entry `OPEN`.
- The issue proposes a change against one row; the record takes the rows a change claims, each held to the rule, since one change (the hasher's) moved two.
- A memory row: the tool's rule reads medians, so it decides a time row alone. An allocation pin is a count a run repeats exactly, so it is kept on the count and the test that asserts it, with no share and no floor; a sampled resident-set observation takes the tool's share in both attempts and no floor in nanoseconds, since it is no time. The earliest entry that is decided on a memory row may find these lines want a change; that change is made in the record, with its reason.
- "A gain in speed is claimed by an entry and in no other way" is the sentence; "a figure moves by an entry and in no other way" was not true of `benches/baseline.json`, whose entries `benches/README.md` has recorded again for the inventory, the toolchain and a lockfile the tree no longer takes, nor of the scoreboard, which collects each run's figures.
- The record opens on 2026-12-02, the day of the oldest change it enters. Older changes made for speed keep their figures in their changelog entries and are no rows.

## The test's RED

On a scratch copy of the base with the test file alone (the document and the pointing sentences absent): 3 of 4 failed (`every_entry_of_the_speed_record_has_every_column_and_a_verdict_of_the_rule_1183`, `a_record_out_of_form_is_refused_1183` and `the_bench_guide_and_the_root_guide_point_at_the_speed_record_1183`); the fourth, which reads no file (`an_issue_a_pull_request_and_a_commit_are_named_whole_1183` since its rename), passed. On the tree: 4 of 4.

The reader's own checks: 46 one-line changes of `refusals` and its helpers (a check taken out, a bound loosened, the reader of before put back for the issue's entry, the declined entry and the date), each applied alone to the test file; every one turned the binary red, 42 through `a_record_out_of_form_is_refused_1183` or the unit test at once, four (the date's dashes, digits and length, the opening day's form) after an assertion was added for each. The term `figures == ABSENT` beside the percent test, which nothing could reach, is gone. The pointing test was red on the tree before `benches/CLAUDE.md` named the record.

## What the issue still needs

The six opening measurements themselves, each on the quiet host, and one decided entry for each of the six issues; the quiet host's A against B for the `PushDrop::lock` entry; and a sentence in `docs/NORTH-STAR.md` that a gain on a scoreboard row is claimed by this loop alone, which belongs with the entry that closes the issue.

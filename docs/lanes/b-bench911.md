# Lane b-bench911: the benches-and-tools bucket (#911)

Base: `origin/beta` at `6af16a36e4d3e3839b56f76b10facf97cff0dcd7`. On `beta` alone: the stable line takes emergency fixes only.

## The lines and their fates

| # | Line | Fate | Evidence |
|---|---|---|---|
| 1 | `rows_from_sources.py` rewrites a row holding `\|\|` inside backticks | ALREADY TRUE | `6ca08c40`; `.github/scripts/test_rows_from_sources.py` (10 tests, the `\|\|` case at its line 75), run in the Test Suite's plan step |
| 2 | `bench-compare --record` cannot be cut into pieces; the README sentence owed | ALREADY TRUE | answered on the issue (the record stays whole, no new schema); the sentence is `benches/README.md` lines 170 to 176 at the base, landed by `341299f1` (2026-11-15), naming the form the M1 Max entry used (one binary at a time with the tool's cargo line, checked by `--from-run`) |
| 3 | The #880 differential costs about 40 s in a debug build | NOT A DEFECT | answered on the issue: about 40 s of a 152 s step on the Linux cell, left as it is |
| 4 | No test reads the M1 Max entry of `benches/baseline.json` | BUILT | `tools/bench-compare/tests/from_run.rs`, `every_committed_baseline_entry_is_a_run_the_tool_passes_against_the_file_911`; RED runs below |
| 5 | The #993 CHANGELOG sentence says the tests read the file | ALREADY TRUE | corrected by `341299f1`: `CHANGELOG.md`, the M1 Max entry's "Pinned by" ("none of them reads this entry (corrected with the Linux record, #911 ...)") and the Linux entry's "The sentence corrected (#911)" |
| 6 | The p99 gate is noisy on the M1 Max host | NEEDS A DECISION | below |
| 7 | The Linux entry recorded again at `d892e206` | ALREADY TRUE | landed by `341299f1`: the entry's `source_commit` is `d892e206...`, 212 rows, `rustc 1.100.0`; its CHANGELOG entry names run 43678287110 |

Counts: built 1, already true 4, needs a decision 1, not a defect 1.

## The test (line 4)

The test reads the committed file, requires its keys to be the two it lists,
each entry filed under its own platform, CPU model and core count, every
entry holding the same benchmark rows, and each entry, handed to the binary by
`--from-run` against the committed file whole, answering
`PASS (9 of 9 benches measured)`, exit 0.

RED runs, each on a scratch worktree of the base with the new test file
overlaid and one hand edit to the M1 Max entry (`cargo test --locked
--manifest-path tools/bench-compare/Cargo.toml --test from_run`):

| edit | result |
|---|---|
| none | 3 passed |
| a p99 multiplied by ten | 3 passed (not held, stated in `benches/README.md`) |
| the required row `sha256` deleted | 2 passed, 1 failed (the new test) |
| a row the tool does not require deleted | 2 passed, 1 failed |
| a p99 put under its p50 | 2 passed, 1 failed |
| an unknown member added | 2 passed, 1 failed (`unknown field \`extra\``, for the Linux entry's run too) |
| the entry deleted whole | 2 passed, 1 failed |
| its core count changed under its key | 2 passed, 1 failed |

The two older tests passed in every row, so before this test each edit passed
the whole suite.

## Line 6: the p99 gate on the M1 Max host

- The question: a plain comparison on the M1 Max answers `FAIL` on its p99s'
  noise alone at the 5 percent tolerance (the M1 Max entry's CHANGELOG paragraph
  says so). Should the gate change for that host?
- The ways: (a) leave it: the M1 Max comparison is a local reading, no workflow
  runs it, and `benches/README.md` asks three repeats before a wider threshold
  is proposed; (b) a per-entry tolerance stored in the entry (a new member of
  the baseline's schema, which the tool's strict reader refuses today, so every
  entry is recorded again); (c) gate the M1 Max on p50 alone (a second rule in
  the tool, the p99 gate kept for Linux).
- What each costs a caller: none of them reaches a caller of the crate; (b) and
  (c) change what the tool answers for a local run.
- Recommendation: (a), until three repeats on a quiet host give the numbers the
  README asks for.

## Not built, noted

The tool's tests, the new one included, run in `bench.yml`'s `benchmarks` job
alone (a dispatch and before every tag), not in `ci.yml`; a hand edit to
`benches/baseline.json` is caught at the next dispatch or tag. Running them in
the required set is a change to `ci.yml` and to the tests that pin its steps,
outside this bucket; `benches/README.md` states it.

## The gate as run

Listed in the pull request's body (`pr-body.md` in the lane's out folder).

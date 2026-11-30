# Two-stage survivor confirmation in the nightly mutants run (#705)

Branch `ci-mut705` from `origin/beta` at `5d26f6c6`. CI only: no file under
`src/` moves; of `tests/*.rs` the two nightly cap guards and the workflow sets' pin alone (the probe). On `beta` alone: the stable line takes emergency
fixes only.

## What the issue asks, and what its comments settle

The row: a shard confirms a survivor in two stages, stage one `--lib` and the
reaching rows, stage two the rest of the direct set only if stage one passes.
The complete run of 2026-11-04 (run 41753882105, the record PR #780) moved the
premise: the survivors' confirmations were 17.8 percent of the mutant minutes
and the kills 80 percent (3,496 of 4,369), so the row pays on the kills, by
every kill stage one makes sooner than the one pass's order. The last comment
keeps the row open on that reading with the oracle's reach kept whole: stage two
always runs for a mutant stage one did not kill, and the record names per
mutant which stage killed it. Both are built here.

## The design

cargo-mutants 27.1.0 takes one test command per invocation and filters by name
(`--re`, repeatable) and by line (`--in-diff`) before it shards
(`main.rs:596-611`), so a stage cannot be a filter on the shard's own command
without moving the shard's partition. The shard therefore lists its candidates
by its one-pass command (unchanged, so every shard of a surface still holds the
same mutants), then:

- **Stage one.** The candidates are grouped by their file's stage-one set, the
  plan's `stage_one` member: the binaries of the file's direct set (and its
  surface's `SURFACE_TESTS`) whose `tests/CLAUDE.md` row names the file's path
  or file name, or whose source names one of the file's own items (a top-level
  `pub` item or the file's module name) in a `bsv_rs::` path or a
  `bsv_rs::...::{...}` group, nested groups read. One pass a group, under
  `stage/1/<n>/`.
- **Stage two.** Only when stage one leaves survivors: one pass over those
  mutants alone with the shard's whole set (`stage/2/0/`).
- **Timeouts.** A mutant either stage times out goes to #781's lone re-run on the
  shard's whole command, unchanged.

Each pass names its mutants by anchored `--re` and their lines by a diff of one
hunk a line (`lines.diff`), runs its own baseline (so a red baseline fails the
shard and the test timeout is three times that baseline's, at least the
surface's floor) and runs `--in-place`: a copied tree builds at a new path, so
every pass would rebuild the crate and every test binary; in place, every pass
of the shard builds incrementally in the checkout. `--in-place` conflicts with
`--jobs` (`main.rs:186-190`), and in place is one mutant at a time.

The judge (`collect`) reads a staged shard from its passes and refuses: a
stage-one binary outside the shard's set; a mutant in no stage-one pass or in
two; survivors without stage two; a stage two on other mutants than stage one's
survivors or on less than the whole set; a pass that tested fewer mutants than
it was given, whose baseline failed or that did not finish; and one night's
shards under both rules. Another shard's mutant a pass meets on one of its lines
(a `StructField` mutant `--re` does not filter, #781's note) is left out. The
score names the stage of every kill (`stage_kills`; each file's
`caught_by_stage`) and the summary counts them. `--stages 1` keeps the one pass
and its judge.

`mutants_record.py` reads a staged shard through the judge's own reader
(`staged_results`): a mutant's verdict is stage one's, or stage two's on the
whole set, so a survivor is one of the whole set; its kill is named by stage
(`stage`; a re-run's `timed_out_in`), a shard's mutants minutes are its passes'
sum and a mutant's minutes stand under its verdict's heading, whichever pass
spent them; the record of a complete run carries `confirmation`, `stage_kills`
and the kills by stage, held to the scoreboard's. A staged shard the judge
refuses, and an unknown confirmation, the record refuses.

The probe (`probe_file`, a dispatch input empty by default): one measured file
in one shard, the plan's mode `probe` (the reach rule and the record unread,
the lockfile resolved), the score judging the shard and writing no record, the
fuzz stage and both full-set dispatches skipped.

## The figures at `5d26f6c6`

The plan on the tree (`plan --mode complete`): stage one 0 to 227 binaries a
file, median 0, so most files' stage one is `--lib` alone; distinct sets a
surface: script 25, BEEF 4, Merkle 2, wire 8, substrates 10, so a shard runs at
most that many stage-one passes, each with a baseline. A private file reached
only through its module's callers (`src/script/spend/key_point.rs`) has no
reaching row: its mutants run `--lib` in stage one and the whole set in stage
two, the one pass's verdict. The saving and the baselines' cost are measured by
the next complete run.

## Checks on the real tool (cargo-mutants 27.1.0, no runner)

- `--list --json` of every stage-one command against the shard's candidates, on
  `merkle 0/1` (two passes, 119 mutants) and `wire 1/3` (eight passes, 253): each
  pass lists exactly the mutants it was given, none missing and none extra, every
  candidate once.
- One real in-place pass (`wire 1/3`'s smallest group: `diagnostics.rs:9:5`,
  `wire_tracing_sink`): baseline 24 s build, the mutant caught in 30 s, the tree
  restored; the judge's stage reader reads its `outcomes.json` with no error.

Not run: a whole shard of either stage on a runner; that is the probe's (a dispatch with `probe_file`).

## Tests

`.github/scripts/test_nightly_mutants.py`: `TwoStageConfirmation705` (24) and
`StageOneOnTheTree705` (5), 29 in all, RED on the base's scripts in a scratch
copy: the 24 of `TwoStageConfirmation705` (the absent functions, the one-pass
run and judge) and the 5 of `StageOneOnTheTree705` (its `setUpClass` errors on
the absent `stage_one`). Five `_791` tests error from a scratch location, the
same on the base's own test file there. The four #781 tests of `run` pass
`stages=1`, the one-pass path they pin. 151 tests of the file green, under
`unittest discover` and run as a script (both #705 classes stand above the
file's `__main__` guard).

The later additions: the judge refuses a pass whose command is not the one
its record derives (the values of `--in-diff` and `--output` aside, the skips
the shard command's) and a lone re-run of a timeout on less than the shard's
whole set; a re-run's kill names the stage that timed out (`timed_out_in`).
The three tests of those are RED on this branch's scripts before them
(the command and re-run checks absent, no `timed_out_in`). Two hand mutants:
the two-pass refusal's bound loosened and stage two's timeouts dropped from the
re-runs, each RED under its new test.

The record and the probe: the record's three tests (a staged shard's verdicts
and minutes, a complete staged run written from the tools' own files, a staged
shard the judge refuses refused) RED on the record writer before them (its
refusal by name); the probe's three (the plan, the shard's one file, the score
writing no record) RED on the scripts before them; the workflow pin
(`tests/arch_nightly_cap.rs`, the input, the plan step, the three conditions)
RED on the workflow before the input. 156 tests of the file green.

The probe (run 46372808784 at `e240e334`, `src/script/templates/p2pkh.rs`):
stage one, `--lib` and 21 reaching binaries, read the file as the complete run
of 2026-11-04 did (8 caught, 2 missed, 1 unviable, the same two survivors, in
5 minutes); stage two's baseline on the whole set of 228 binaries aborted in
`overlay_ship_discovery_804` (`memory allocation of 50331644 bytes failed`)
under the shards' `ulimit -v 4000000`, after `--lib` and 117 of the 228 had passed. The
set is the shard's own (stage two's 228 equal to the shard command's), the
ceiling, profile and environment unchanged, and the binary is in the script set
of `beta`'s tip (229 binaries there) without this change: it was born on
2026-11-09, after the last complete run (2026-11-04). Its honest run peaks at
about 3.2 GB resident on a macOS host (`/usr/bin/time -l`, the whole binary;
1.0 to 1.3 GB for each of its three 16 MiB tests alone); every other binary of
the set was measured the same way, the largest at 0.8 GB. It joins
`COST_CHECKS` with its reason; `test_705_a_binary_whose_honest_run_passes_the_memory_ceiling_is_a_cost_check`
is RED before (the binary in both files' commands). 157 tests of the file green.

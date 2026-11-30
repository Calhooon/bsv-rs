# A probe of a pull request's own diff in the nightly mutants run (#705)

This pull request's branch, from `origin/beta` at `818b264b` (it holds the
two-stage change and its one-file probe, `ca10ac30`). CI only: no file under
`src/` moves. On `beta` alone: the stable line takes emergency fixes only.

## What it asks

A reader of a pull request wants the mutants of the lines that pull request
adds or changes, judged on a hosted runner under the shards' memory ceiling and
the two stages, not a mutation pass run by hand on a build host. The one-file
probe (`probe_file`) measures a whole file; this measures a diff.

## The design

- **The input.** `probe_base`, empty by default, a ref or a sha. The diff is
  `git diff` of `src/` from the merge base of the base and the pinned commit to
  the commit, deleted files left out, renames not followed (a renamed file, and
  code moved between or inside files, read as added, every line of it its own),
  the `a/` and `b/` prefixes cargo-mutants strips (`nightly_mutants.py
  probe_diff`). A base is named as the runner's checkout names it
  (`origin/beta`; a bare branch name resolves to nothing there), and a base
  that reads as an option is resolved as a revision (`--end-of-options`).
- **The head.** `probe_head`, empty by default (the dispatched commit), a
  branch of this repository or a full sha on one. The pin job reads it from its
  checkout's branches (`fetch-depth: 0` fetches every branch) and pins it in
  the commit's place; a head no branch holds (a pull request from another
  repository), a head with `commit`, and a head without `probe_base` are
  refused in words. The workflow and its scripts are the dispatched commit's:
  the pin job copies its own `.github/scripts` before it checks the head out
  and puts them back over the head's; the shards, their tail and the score
  check the dispatched commit's `.github/scripts` out beside the tree
  (`sparse-checkout`) and put them in the head's place before any step reads
  them. So any open pull request of this repository is probed from `beta`'s
  copy of the workflow.
- **What the jobs hold.** No `secrets.` in the workflow. The pin job
  (`contents: read`, `actions: read`) has one step that is handed a token on a
  night, the record's lookup, which skips under either probe; the shards, their
  tail and the score (`contents: read`) have none, so no step of the four jobs
  is handed one under a probe. The checkouts take the job's read token inside
  the action, never persisted. Under `probe_head` the pin job, the shards and
  their tail take root from the job's user right after the dispatched scripts
  are in place, before any of the head's code runs: the container socket
  closed to root alone, a debugger's attach to a process that is not a child
  refused, the user out of the groups that reach root, its sudo rule removed,
  each proven shut or the step fails. The head's code still runs as the job's
  user and can rewrite what that user owns, so a probe's evidence is as honest
  as its head. The full sets and the bench, whose runs read the
  repository's secrets, skip under either probe (the bench now under
  `probe_file` too).
- **The tool's own diff mode.** cargo-mutants 27.1.0 has `--in-diff`
  (`main.rs:596-611`): it filters the discovered mutants before it shards, keeps
  a mutant whose span meets a line the diff adds or the line beside one it
  removes (`in_diff.rs`, `affected_lines`), checks the diff's new text against
  the tree, and for a diff that meets no mutant prints nothing and exits 0
  (`NoMutants`), which the runner reads as no candidate. The shard command
  carries `--in-diff <the plan's diff>` (its digest checked against the plan's),
  so the listing, and with it the shard's candidates, are the diff's mutants;
  the stages build their own commands from their mutants as before, and the
  lone re-run drops the shard's `--in-diff` (`LONE_DROPPED`) for its own line's.
- **One shard a surface.** A shard runs one surface's features, skips and
  limits, so a diff touching two surfaces runs two shards, one each; a diff in
  one surface (the common case) runs one.
- **A diff that measures nothing.** The pin job's step after the pin
  (`probe-diff`) makes the plan's refusals of the dispatch first (both probe
  inputs, the complete mode), then reads the diff with Python alone; a diff
  that adds or changes no line of a measured file says so in the summary and
  sets `skip`, which every later step of the pin job and the `mutants`,
  `mutants-tail` and `mutation-score` jobs read (`probe_skip`): the run ends
  green in the pin job, nothing installed or built.
- **The judge.** `collect(..., floors_judged=False)`: every row's `passed` is
  none, no floor error, each missed mutant listed (`survivors`: file, the
  span's start and end lines, name, stage). The score checks each shard's
  manifest carries the plan's diff by its digest. The evidence's own checks are unchanged (the stages, the
  baselines, the candidates against the results, the lone re-runs), so the job
  is red on missing or broken evidence alone. A missed mutant informs a reader:
  the floors judge complete runs alone.
- **The summary.** `Mode: a probe of the diff against <base> (<n> files, <n>
  mutants)`, a `MISSED` line for each survivor (file, the lines of its span,
  the tool's name of the mutation, the stage whose set it survived), the four
  counts (a timeout said beside "No mutant missed"), each file's row `PROBED`.
  Each shard's artifact carries the tool's `missed.txt` beside each pass's
  `outcomes.json` (`package`); stage two's is the survivors, stage one's what
  stage two re-ran.
- **One shard a surface, whatever its size.** A surface's mutants run in one
  shard under the job's 360 minutes: a diff across many files of one surface
  may need a complete run instead. A probe holds one slot a surface, at most
  six, in the dispatched ref's concurrency group.
- **What does not run.** No record written; the fuzz stage, both full-set
  dispatches and the bench skip on the input. `probe_file` and `probe_base`
  together, `probe_base` with the complete mode, and a base that names no
  commit are refused by the plan in its words.

## Tests

Sixteen in `.github/scripts/test_nightly_mutants.py` (`ProbeOfADiff705`, five;
`ProbeOfADiffShard705`, nine; `PinIsTheDispatchCommit`'s two head tests), all
RED on `beta`'s scripts before the change (seven failures and nine errors). The
seven added by the pull request's second commit were watched RED on its first,
but the empty-shard score's, which pins what that head already
did (the pin step's refusals, the head's pin and its refusals, the span, the
timeout line, the digest check). The shard tests run on the two-stage witness
of `TwoStageConfirmation705`, whose fake cargo gained a `listing` argument (the
tool's empty output for a diff that meets no mutant). 175 tests of the file
green, under `unittest discover` and run as a script from the root.

`tests/arch_nightly_cap.rs`'
`a_probe_of_a_diff_runs_its_shards_alone_and_an_unmeasured_diff_nothing_705`,
RED on the workflow before `probe_base` (thirteen refusals), and
`a_probe_of_a_pull_requests_head_runs_the_dispatched_scripts_and_holds_no_token_705`,
RED on the workflow before `probe_head` (eight refusals), and
`a_probe_of_a_pull_requests_head_is_built_and_run_without_root_705`, RED on the
workflow before the root-dropping step (three refusals, one a job), each
refusal shown on a mutated text. Moved pins: `tests/arch_workflow_pinned_sets_1034.rs` (the
inputs' rows, the jobs' conditions, the four jobs' steps, the bench's holder
digest, re-recorded from the test's own row messages),
`tests/arch_nightly_cap.rs` (the tail job's condition) and
`tests/arch_nightly_cap_rules_709.rs` (two conditions in its plants).
`actionlint` 1.7.12 (the version `docs.yml` builds) with shellcheck: clean.

## Not run here

A probe on a hosted runner: that is the witness dispatch, after the landing or
on this pull request's branch, `gh workflow run nightly.yml --ref <its branch>
-f mode=incremental -f probe_base=origin/beta`. On this branch the diff against
`origin/beta` changes no file under `src/`, so that dispatch witnesses the skip
path: the pin job's summary says the diff adds or changes no line of `src/`,
every later job skips, the run is green in a few minutes. The shard path's
witness is a dispatch on this branch with `-f probe_head=<an open pull
request's branch>` whose diff touches a measured file; it is also the one
witness of the root-dropping step, which no machine but a hosted runner runs.

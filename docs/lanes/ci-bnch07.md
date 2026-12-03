# ci-bnch07: the benchmark regression check compares like for like (#1107)

Base: `beta` at `aab72de4`. CI only: no file under `src/` moves.

## What was wrong

`bench.yml`'s `Benchmark Regression Check` compared a run's p99 with the runner's entry in
`benches/baseline.json`. On a CPU model with no entry (most of the models the runner pool
assigns) the tool's exit 3 was turned into a warning on a green job, so nothing was compared;
on the one model with an entry a row's p99 moved past the threshold between two attempts of one
run (the issue's runs).

## What changed

| Part of the issue | Where |
|---|---|
| A non-green status on an unknown CPU | the `baseline` job, `Baseline comparison (<key>)`, runs only where `needs.benchmarks.outputs.entry == 'true'`, skipped otherwise; no line reads exit 3 |
| An A/B of base and head on one runner | `bench-compare --measure [--repo DIR]` and `--ab BASE HEAD`; the `benchmarks` job's base worktree (`bench_base`, a pull request's merge base, else the newest `v*` tag before the head) |
| A median with a two-attempt threshold | `--ab` compares `p50_ns`; exit 4 after one attempt with rows over +5%; with two attempts a row fails only over +5% in both; attempt 1 the base before the head, attempt 2 the head before the base |
| `RELEASING.md` step 4 | the paragraph after the doc error numbers job |

## RED

| Test | RED on | How |
|---|---|---|
| `tools/bench-compare/src/tests.rs`, seven `_1107` tests | `aab72de4` | compile-RED (`E0425: cannot find function ab_gate`, `E0599: no variant Again`) |
| `the_ab_reads_the_median_not_the_p99_1107` | the tip with `ab_compare` reading `p99_ns` | 1 of 15 failed |
| `a_row_over_in_one_attempt_alone_is_noise_not_a_regression_1107` | the tip with `both` the union of the attempts | 1 of 15 failed |
| `tools/bench-compare/tests/ab.rs` | `aab72de4` | the package's tests do not build there (the unit module above); the binary's `--ab` is an unknown argument there (exit 2), so the exit 0, 4 and 1 tests cannot pass; the two-machine and unknown-CPU tests are agreement pins (the tool already exited 2 and 3; what was green was the workflow, held by the next row) |
| `tests/arch_bench_ab_1107.rs` | `aab72de4`'s `bench.yml` | 2 of 2 failed, `no step \`A/B attempt 1, the base then the head\`` |

Logs: `/Volumes/Lanes/out/bsv-rs/ci-bnch07/` (`red-arch.log`, `red-tool.log`, `red-p99-mutant.log`,
`red-either-attempt-mutant.log`).

## Not verified here

No run of the workflow: a Linux witness is a dispatch of `bench.yml` after the landing. In
particular, whether a skipped job's `name:` shows the `needs` output it names is GitHub's to
show; the job's static text `Baseline comparison (` is there either way. The A/B's runtime (two
measurements, four when a row is over) has not been measured on a runner.

## The fold of the reads

| Read | Change |
|---|---|
| A base tree without a bench's file stopped the A/B (`cargo bench --bench` refuses an undeclared target, exit 2) | `--measure` of a base names such a bench `ABSENT` and does not run it; its head rows are `NEW`. `a_base_tree_lacking_a_bench_is_measured_without_it_1107`, RED with the check removed in a scratch copy |
| The weekly nightly gave up at 55 of 60 minutes; the A/B can measure the suite four times | the wait gives up at 115 minutes, inside a job bound of 120; the plants of `arch_nightly_cap_rules_709.rs` and `arch_nightly_cap_watch_713.rs` and the `HOLDERS` rows of `arch_workflow_pinned_sets_1034.rs` follow |
| The base built under `-Dwarnings` | the base's two measurements run with `RUSTFLAGS=''`: measured, not gated |
| Attempt 2's pairs unpinned | `arch_bench_ab_1107.rs` requires attempt 1's pair then attempt 2's, base before head; a plant swapping `base2` and `head2` is refused |
| The modes' refusals untested | `the_new_modes_refuse_each_other_1107`, RED with the `--ab`/`--skip` refusal removed in a scratch copy |
| A skipped baseline comparison only a notice | the entry step writes a line to the run's summary |
| The skipped benches absent from the A/B's verdict | each is printed `SKIPPED` after it |
| The settings refusal unreachable through `--ab` | the test name and the documents say machines or corpora |
| The artifact paragraph stale | `benches/README.md` names each measurement's directory and the two proposed entries of a second attempt |

Logs: `/Volumes/Lanes/out/bsv-rs/fu-1141/`.

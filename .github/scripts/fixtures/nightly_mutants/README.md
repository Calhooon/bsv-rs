`probe_replay.json`: the three probes of a diff dispatched on 2026-12-09 (runs 48262521729,
48262526165 and 48262530615), cut from their shards' artifacts for
`test_nightly_mutants.py`'s replay. Each run holds its plan's files, mutants a surface and
each file's stage-one set, and each surface's listing in the tool's order (round-robin: the
i-th mutant listed was shard i mod n's). A mutant is `[file, stage-one fate, seconds,
stage-two fate, seconds, lone re-run fate, seconds]`, the seconds the tool's own build and
test phases summed, a fate `c` caught, `u` unviable, `m` missed, `t` timeout, `null` where
the shard never reached it. Each run also holds each surface's recorded shard count
(`shards`) and the positions of the two entries of each mutant the tool listed twice
(`duplicates`, the first kept; one source compiled under two module paths). No name, path
of a runner or log is kept. Each run's `stage_one_baselines` gives each of its stage-one
sets (the values of `stage_one_set`) the worst baseline `[build, test]` seconds recorded for
it over the run's shards, which bound a stage-one timeout's re-run in its own set.

`probe_canary_rerun.json`: the probe of the diff `db0c2365..cc2c2e95` (run 48334896167,
2026-12-09, the BEEF surface), cut from its seven shards' artifacts for
`CanaryReplayOfItsTimeouts`: each shard's stage-one passes in order, each its baseline
`[build, test]` seconds and every mutant `[fate, build, test]` in the tool's order, a fate as
above. No name, path of a runner or log is kept.

`probe_budget_replay.json`: the probe of a diff of 265 mutants (run 48392796420, 2026-12-09,
the `numbers` and `script` surfaces), cut from its plan for `ProbeBudgetByMeasuredMinutes`:
its files a surface, each file's stage-one set, each surface's listing in the tool's order as
the place of each mutant's file among the surface's files (round-robin: the i-th mutant
listed was shard i mod n's), and what the plan recorded (`recorded`: each surface's shards,
the shards it kept as `[shard, mutants, estimated minutes]` and what it left out;
`runner_minutes`: the plan's own figures). The minutes that run's twelve jobs took are not
here: they are its file in `.github/scripts/probe_minutes/`, which the planner reads. No
name of a mutant, path of a runner or log is kept.

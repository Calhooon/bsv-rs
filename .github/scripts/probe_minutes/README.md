# The minutes probe shards measured

One file a probe run, `run-<run id>.json`, each the output of `nightly_mutants.py timing` for
that run (schema `shard-minutes/1`): a row a shard with its job's minutes, its mutants, the
minutes the tool spent on them in its two stages (`mutant_minutes`) and the job's minutes
less those (`fixed_minutes`).

`nightly_mutants.py` reads every `*.json` here when it plans a probe (`probe_measures`) and
charges a shard, against the probe's runner bound, its surface's mean of the fixed minutes
plus its mean minutes a mutant times the shard's mutants, times 3/2
(`probe_budget_minutes`). A surface with no row here is charged its job's 60 minutes a
shard, and a bound that must cut keeps every shard of the six funded groups
(`PROBE_MONEY_SURFACES`, the money groups) before any other group's, so an unmeasured money
group can refuse a plan the measured one would hold. A run's rows of a surface count only
where every one of them ended `complete`, with its fixed minutes and a mutant at least, and
ran its tests at the opt-level the surface's shards run at today (`test_opt_level`, a row
without one 0): the number surface's runs before 49717096033 measured it at 0 and are named
in the plan as not read. A `*.json` here that is not of that schema stops the plan: it is
no measure.

The files stand beside the script because a probe of another head runs this folder from the
dispatched commit and the rest of the tree from the head it measures.

To record a run whose shards all ended (the paths outside the checkout):

```sh
gh run download <run id> --dir <artifacts>
gh run view <run id> --json jobs > <jobs.json>
python3 -B .github/scripts/nightly_mutants.py timing --artifacts <artifacts> \
  --jobs <jobs.json> --run-id <run id> --commit <the head it measured> \
  --output .github/scripts/probe_minutes/run-<run id>.json
```

`docs/NIGHTLY.md` has the rule in full, and `ProbeBudgetByMeasuredMinutes` in
`test_nightly_mutants.py` pins the files' names and the means read from them: a file added
here moves that test's figures with it.

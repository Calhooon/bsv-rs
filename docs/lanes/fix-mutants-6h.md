# fix-mutants-6h: a complete run's shards from measured minutes (#705)

Base: `beta` at `b2c7d6805d4f5dfe11791456734d3af06c58c6bf`. The stable line takes
emergency fixes only, so this change is on `beta` alone.

## The finding

The complete mutation run of 2026-12-02 (run 46809018009, `beta` at `e83693d1`,
dispatched 04:19Z) did not finish. BEEF's four shards and Merkle's one ended in
57 to 177 minutes; of the script surface's nine, five ended in 209 to 359 minutes
and four (2, 4, 5 and 8 of 9) were cancelled by the runner at six hours. The
second stage's jobs (the tail: wire and substrates, identity) were queued after
them and never ran. The script surface has no complete record.

## Why the script shards are this long now (measured)

Every figure below is read from the run's artifacts (each shard's `stage/<n>/<i>/outcomes.json`,
its phases' durations) and its jobs' walls (`gh run view --json jobs`); the rows
are `docs/census/shard-minutes-2026-12-02.json`, written by `nightly_mutants.py
timing`. Each script shard held 284 mutants (2,556 in all, against 2,136 in eight
shards of 266 or 267 in the last complete record, `docs/census/mutants-2026-11-04.json`,
a one-pass run at 144 targets). Stage one, a pass per file's reaching rows (23 or
24 passes a shard, each with its own baseline), took 59.7 to 108.7 minutes of
mutants plus 16.5 to 28.7 minutes of baselines; it left 63 to 76 survivors a shard
(22 to 27 percent). Stage two ran those survivors against the shard's whole set:
126.9 to 231.7 minutes, 1.95 to 3.46 minutes a survivor, about 60 percent of a
finished shard's wall. So a finished script shard spent 0.66 to 1.13 minutes a
mutant (39 to 68 seconds) on its mutants and 22.5 to 50.7 minutes on the rest
(setup about 4, the baselines, the lone re-runs of timeouts), where the one-pass
record spent 0.56 to 0.78 minutes a mutant (34 to 47 seconds) and about 6 fixed.
The cancelled shards had finished stage one; shard 2's (108.7 minutes, 76
survivors) projects to 371.5 minutes of mutants at shard 0's stage-two rate, past
the limit on its own; shard 5 finished stage two (209.3) and was cancelled in its
three timeouts' lone re-runs. The runners differ: the same stage-two work took
1.95 minutes a survivor on one and 3.46 on another (1.8 times). The rate grew by
1.69 (script: 1.308 against 0.775 minutes a mutant, the slowest shards of each
run), BEEF 1.25 and Merkle 1.52: two stages, a larger suite (the script set at
281 targets against 144) and 20 percent more script mutants. No shard was
starved of slots: each job held its own runner from 04:21Z.

## The change

- `derived_shards`: each surface's count for a complete run is the fewest shards
  whose largest share, at the slowest measured minutes a mutant plus the largest
  measured fixed minutes, is expected inside 240 minutes (two thirds of 360). The
  source per surface is the newest measurement in `docs/census/` under two stages;
  a surface measured under one pass alone is scaled by the largest measured growth
  (1.69); a surface with none keeps `COMPLETE_SHARDS`.
- On the run's figures: script 18 (236.4 minutes expected for its longest), BEEF 3
  (227.4), Merkle 1 (56.9), wire 7 (224.0), substrates 17 (235.2), identity 1:
  47 shards, where the base plans 26.
- `timing`: a run's shard minutes from its artifacts and jobs, for a run whose
  record the score job never writes.
- A shard's deadline: `run --deadline-minutes 315` stops the pass in progress and
  writes `run.json` incomplete by time (exit 124); the job's `timeout-minutes` is
  345, under the runner's 360. The judge names such a shard incomplete by time; a
  missing or unfinished shard still fails closed.

## The concurrency assumed

The account's twenty concurrent jobs, at #791's figures: fourteen inside this
crate's window (01:00Z to 09:00Z), six for the waves projected past it. At
fourteen from 01:00Z the 47 shards project to four waves, 04:56Z, 08:52Z, then the
tail's 19 at six to about 00:18Z the next day (about 23 hours); with the input
`heavy_max_parallel=20`, 04:56Z, 08:51Z and the tail's 7 to about 16:26Z (about
15.5 hours). The projection reads every shard at its surface's expected longest.

## Required checks

The nightly is no required check; no pinned set of required contexts moved (the
job names, `Mutants (...)` and `Mutants tail (...)`, are unchanged).

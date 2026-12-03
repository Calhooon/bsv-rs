# The BEEF surface's shards from the complete run of 2026-12-02

The record of one change to the nightly's plan: `.github/scripts/nightly_mutants.py`, its
tests, `.github/workflows/nightly.yml`, three arch tests and the documents. No file under
`src/`. Opened from `beta` at `b61afe78`. On `beta` alone: the stable line takes emergency
fixes only.

## What the run measured

Run 46886154726 (`nightly.yml`, `mode=complete`, `beta` at `6d0e5577`), the BEEF surface,
six shards of 241 mutants each (1,446 candidates; the set lists 1,449). Minutes are of the
mutants alone; the baselines are beside them; the job's minutes are its wall.

| Shard | Stage one (baselines) | Survivors of stage one | Stage two (baseline) | Timeouts | Lone re-runs | Job | Record |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 0/6 | 108.6 (10.7) | 28 | 69.9 (5.6) | 0 | none | 197.8 | whole |
| 1/6 | 86.9 (9.7) | 27 | 63.4 (4.5) | 0 | none | 167.3 | whole |
| 2/6 | 113.7 (10.8) | 35 | 101.2 (5.6) | 0 | none | 234.6 | whole |
| 3/6 | 143.8 (13.1) | 39 | 125.2 (7.0) | 0 | none | 293.1 | whole, past the bound |
| 4/6 | 123.4 (10.5) | 31 | 82.3 (5.7) | 1 | 21.1 | 246.2 | whole, past the bound |
| 5/6 | 143.4 (13.5) | 37 | 135.4 (7.0) | 1 | cut by the deadline | 318.2 | incomplete by time |

Stage one: 1,446 mutants in 719.9 minutes (1,081 caught at 0.57 a mutant, 197 missed at
0.43, 168 unviable at 0.09, 2 timeouts at 5.3). Stage two: the 197 survivors of stage one
against the whole set in 577.4 minutes (146 caught at 1.96, 51 missed at 5.71).

Where the minutes went, by file (minutes a mutant over both stages; the ten costliest and
the largest):

| File | Mutants | Stage one | In stage two | Stage two | Minutes a mutant |
| --- | ---: | ---: | ---: | ---: | ---: |
| `beef_stream/budget.rs` | 22 | 8.4 | 14 | 68.2 | 3.48 |
| `beef/link_budget.rs` | 24 | 9.5 | 21 | 61.9 | 2.97 |
| `beef/merge_graph.rs` | 5 | 1.7 | 3 | 13.1 | 2.97 |
| `beef/signing.rs` | 8 | 3.4 | 4 | 15.3 | 2.34 |
| `beef_stream/deferred.rs` | 153 | 64.9 | 63 | 237.5 | 1.98 |
| `beef/proof_link.rs` | 16 | 6.2 | 11 | 17.2 | 1.46 |
| `beef_stream/spends.rs` | 46 | 18.9 | 21 | 42.2 | 1.33 |
| `beef/proof_fold.rs` | 32 | 37.9 | 1 | 4.2 | 1.32 |
| `beef/link_weight.rs` | 13 | 4.8 | 8 | 10.8 | 1.20 |
| `beef/link.rs` | 31 | 17.7 | 3 | 14.7 | 1.05 |
| `beef.rs` | 84 | 77.8 | 0 | 0.0 | 0.93 |
| `beef_stream.rs` | 508 | 283.8 | 0 | 0.0 | 0.56 |

The two timeouts, both in stage one at the surface's 300-second minimum:

| Mutant | Shard | Its pass | Its lone re-run |
| --- | --- | --- | --- |
| `src/transaction/beef_stream.rs:1320:9: replace BeefDecoder::on_run_done with ()` | 4/6 | 5.4 minutes (22 s of build, 300 s of tests; the pass's baseline 76 s of tests) | 21.1 minutes: the whole set's baseline 6.6 (127 s of build, 269 s of tests), then 14.5 to the re-timed limit of 807 s; a timeout again, a row of the timeout table |
| `src/transaction/beef/link.rs:529:28: replace += with *= in Beef::add_input_proof` | 5/6 | 5.2 minutes (10 s of build, 300 s of tests; the pass's baseline 26 s of tests) | started about 300 minutes into the step and cut at 315: no verdict |

## What the plan assumed

Six shards of 242 mutants at 0.714 minutes a mutant and 45.4 fixed, 218.1 minutes: the
slowest BEEF shard of run 46809018009 (131.4 minutes for 191 mutants), which measured the
three `beef*.rs` files alone, 765 mutants with 2 to 6 survivors of stage one a shard and
48 of 486 mutant-minutes in stage two. The 24 files the split brought into the set have
other costs: 27 to 39 survivors of stage one a shard, each running the whole set. The
slowest shard of this run took 1.157 minutes a mutant. The plan also kept no minutes for
a timeout's lone re-run.

## The plan since

Read by `derived_shards` from `docs/census/shard-minutes-2026-12-02b.json` (the run's
shard minutes as `timing` writes them): per surface the slowest shard's minutes a mutant,
the largest fixed minutes of a shard that ended (without the re-runs it met), and two
lone re-runs at the slowest whole-set baseline; the bound 240 minutes as before.

| Surface | Mutants | Minutes a mutant | Fixed | Reserved | Shards | Expected longest | Shards before |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| script | 2,556 | 1.376 | 40.3 | 50.4 | 24 | 237.9 | 18 |
| BEEF | 1,449 | 1.157 | 24.1 | 56.0 | 11 | 232.8 | 6 |
| Merkle | 175 | 1.241 | 16.4 | 56.8 | 2 | 182.4 | 1 |
| wire | 747 | 0.764 | 14.3 | 43.2 | 4 | 200.3 | 7 |
| substrates | 1,162 | 2.191 | 17.4 | 40.0 | 14 | 239.3 | 17 |
| identity | 981 | 0.707 | 15.9 | 14.4 | 4 | 204.3 | 8 |

Fifty-nine shards, 13,604 shard-minutes at the expected longest. A BEEF shard is 132
mutants at most: 152.7 minutes of mutants, 24.1 fixed, 56.0 reserved, 232.8; 231.7 for a
shard of 131; about 138 at the run's mean rate (0.90 minutes a mutant, 20 fixed).

The timeout rule did not move: the limits a mutant is judged under are the same, and a
mutant that times out twice is a timeout row as before. The run's 16 lone re-runs that
ended all timed out again, and the slowest of the 248 passes a BEEF mutant survived ran
1.07 times its baseline; a tighter limit for the re-run would have moved no verdict of
this run, and is not taken on one run's evidence, since a limit too low reads a slow
survivor as a timeout row.

## The plan's own print

`nightly_mutants.py plan --mode complete --at <time>` on the tree:

| At | Shards | Slots | Waves | The shards end |
| --- | ---: | --- | --- | --- |
| 01:00Z | 59 | 40 | 40 and 19, both inside the window | 08:57Z, about 8.0 hours |
| 01:30Z | 59 | 40, the tail 20 | 40 by 05:27Z, the tail's 19 | 09:27Z, about 8.0 hours |
| 14:00Z | 59 | 20 | 20, 20 and 19 | 01:55Z the next day, about 11.9 hours |
| 14:00Z, `--surface beef --max-parallel 20` | 11 | 20 | one | 17:52Z, about 3.9 hours |

The fuzz stage and the two full-set dispatches follow the shards of a complete run; one
surface alone runs neither.

## RED

- `.github/scripts/test_nightly_mutants.py` on a scratch copy of `b61afe78` with the test
  file and the census file overlaid: 21 of 219 red (12 failures, 9 errors), every one a
  test this change adds or moves. The tail's `min` on a scratch copy of the tip with the two
  `min` taken out: `test_an_input_under_the_shared_figure_holds_the_tail_and_the_late_run_too`
  and the tail test red.
- `tests/arch_nightly_cap.rs`, `tests/arch_nightly_cap_rules_709.rs` and
  `tests/arch_workflow_pinned_sets_1034.rs` overlaid on the same scratch copy: 4 of 14, 2
  of 6 and 4 of 10 red.

## Not verified here

No hosted run was dispatched: the eleven BEEF shards' minutes are the plan's expectation
from one run's measurement, and the next run of the surface measures them.

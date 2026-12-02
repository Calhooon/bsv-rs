# rules-1202: two rules of a release, as decided on 2026-12-02 (#705, #375)

Base: `origin/beta` at `6d0e5577`. Documents, comments of two workflows, one string of a script and one guard; no line under `src/`.

## The two decisions

1. The complete mutation run (`nightly.yml` with `mode=complete`, 57 shards and about twenty-eight hours on the hosted runners at the window's figure, about twenty with heavy_max_parallel=20, since pull requests #1205 and #1207) belongs to a release that moves the minor version, at most once or twice a month: dispatched on the line's tip before any public step of that release, its figures and survivors read into the release's record (each survivor killed by a test or stated). Never before a patch of the stable line, never on a schedule, never weekly, no publish gate. The probe of a pull request's own diff is unchanged.
2. The gate's clause on the other SDKs (`RELEASING.md` step 16): every row of the divergence list carries its verdict and the state of its filing; a finding against another SDK that a party outside can reach is reported to that project in private, and a release of this crate waits for no other project's answer; an open difference with no such reach is filed in public after the release. The earlier words stay before it.

## What the workflows do (read, not changed in behaviour)

- `nightly.yml`: `on: workflow_dispatch` alone (pinned by `arch_workflow_pinned_sets_1034.rs`); no schedule.
- `weekly.yml`: dispatches `docs.yml`, `machete.yml`, `msrv.yml`, `features.yml`, `ci.yml`, `bench.yml` on `beta`; no `nightly.yml`, so it starts no mutation run. Its dispatch set is bounded by `release.yml`'s calls (`arch_ci_weekly_1025.rs`).
- `release.yml`: calls no `nightly.yml`.

## Place, before, after

| Place | Before | After |
| --- | --- | --- |
| `RELEASING.md` step 3 | "At each prerelease pin and before a minor tag, dispatch the complete mutation run ... twenty shards ... none for a patch." | the decision of 2026-12-02 with its date, the earlier rule named as history; 57 shards; no patch, schedule or week; no publish gate; the probe unchanged |
| `RELEASING.md` step 14 | the weekly run's six workflows | adds: it dispatches no `nightly.yml`, so it starts no mutation run (step 3) |
| `RELEASING.md` step 16 | the 2026-10-27 words and the scoreboard's definition (filing numbers or "ours") | both kept; the clause of 2026-12-02 follows them |
| `docs/NIGHTLY.md` opening | "dispatched at each prerelease pin and before each minor tag" | a release that moves the minor, before any public step of it; the earlier rule as history; the probe unchanged |
| `docs/NIGHTLY.md`, "Incremental nights and the complete run" | "once per prerelease (at the pin ...) and by hand, never nightly" | once per release that moves the minor; never nightly, weekly or before a patch |
| `docs/NIGHTLY.md`, the dispatch lines | "at each prerelease pin (RELEASING.md step 3), after a measured cap change, before a minor tag, by hand" | for a release that moves the minor, before any public step of it (step 3); after a measured cap change; by hand |
| `docs/ARCHITECTURE.md`, the oracles | "one dispatched measurement before each minor tag, none for a prerelease" | the complete run for a release that moves the minor, before any public step of it; none for a patch, none weekly |
| `docs/NORTH-STAR.md`, rule 4 | "Run mutation, fuzz and benchmarks nightly." | mutation and fuzz on demand (the complete run for a release that moves the minor), the benchmarks weekly |
| `.github/workflows/nightly.yml` header | "`mode: complete`, at each prerelease pin and by hand" | for a release that moves the minor, before any public step of it, by hand; never weekly, never a publish gate |
| `.github/workflows/nightly.yml` `mode` input description | "twenty-six shards; a prerelease pin" | "the shards the plan derives; a release that moves the minor version" |
| `.github/workflows/release.yml` comment | "a step before a minor tag" | step 3 names the dispatch, before any public step of a release that moves the minor |
| `.github/scripts/nightly_mutants.py` plan reason | "dispatched complete (a prerelease pin, or by hand)" | "dispatched complete (a release that moves the minor version, or by hand)" |
| root `CLAUDE.md` rule 7 | names no complete run | unchanged (consistent) |
| `docs/design/*`, `docs/lanes/*`, `docs/census/*`, `docs/CHECKPOINT-2026-11-04.md`, `CHANGELOG.md` entries | records of their dates | unchanged: history |
| `git grep -i 'logged on their\|filing pending'` | step 16 alone | step 16, kept as history |

## The guard

`tests/arch_release_rules_705_375.rs`, 4 tests. RED: 2 of 4 on a scratch copy of `6d0e5577` with the file overlaid (every missing sentence named). The three workflow pins are forward pins: the base already held them.

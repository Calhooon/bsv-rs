# Lane ci-wkly25: everything a tag's run calls runs on beta every week (#1025)

Base: `origin/beta` at `a9f345f8`.

## What was wrong

A tag's run (`release.yml`) calls `ci.yml` with its whole test matrix and five workflows of
its own (`docs.yml`, `msrv.yml`, `features.yml`, `machete.yml`, `bench.yml`). A push runs
none of them, and `advisories.yml` was the one scheduled workflow, so between two prerelease
tags nothing ran them on `beta`: the cut of `v0.9.0-beta.8` was their one run in 198 commits,
and it found five faults that only those workflows could show.

## What changed

- `.github/workflows/weekly.yml`: a weekly `schedule` (`41 4 * * 0`) and a
  `workflow_dispatch`. Six jobs chained by `needs:` (docs, machete, msrv, features, ci,
  bench), each under `!cancelled()`, each dispatching one workflow on `beta` and waiting
  for its own run by the same wait `nightly.yml`'s `ci-full-beta` uses (the run found by
  `github-actions[bot]` and its creation after the list read before the dispatch; the watch
  under `timeout "$budget"`, the budget five minutes inside the job's `timeout-minutes`;
  exit 124 the give-up, any other failure an error; the conclusion read). A `report` job,
  the only one holding `issues: write`, reads `toJSON(needs)` and opens `weekly: beta` on a
  red week, rewrites it while one stays red, and closes it on a green week. The workflow's
  `permissions: {}`; the six waiting jobs hold `actions: write` alone; no secret is named.
- The order runs the four short workflows ahead, `ci.yml` (timeout 90, budget 85 minutes)
  and `bench.yml` last.
- `RELEASING.md` step 14: a prerelease's witness is all six green on the tag's tree, and
  the weekly run is named, with the fact that its schedule and its dispatch run from the
  default branch's file alone, so it is inert until the file reaches `main` with the release;
  step 2 names it. Both in a paragraph under the step, so no line of the steps changes; the
  test reads step 14 as its numbered line and the paragraphs under it.
- `advisories.yml`'s header and its pinned plant in `tests/arch_advisories_1034.rs`: one of
  two scheduled workflows.
- `tests/support/nightly_cap_rules.rs`' `STATED`: the six weekly starts, each with its
  reason (the cap guard refuses a start outside the nightly on a trigger that is not a hand
  act until it is named).
- `tests/arch_workflow_pinned_sets_1034.rs`: weekly.yml's rows of the six sets.
- `tests/arch_ci_weekly_1025.rs`: the new pin (the table row in `tests/CLAUDE.md`).

## RED

On a scratch copy of `origin/beta` with the test file alone: 2 of 3 RED, `weekly.yml: not
found`. With `weekly.yml` added and `RELEASING.md` unchanged: RED on step 14 naming none of
the five called workflows, `weekly.yml` or the witness. The cron test is green on both (it
judges lines given to it).

## What is not verified here

- The workflow has not run: it runs on GitHub alone. Its schedule and its dispatch both fire
  only once the file is on the default branch (`main`), where it arrives with the release; its
  opening run is read then (the issue's acceptance, open until that run).
- `actionlint` 1.7.12 (the version `docs.yml` builds) passes over every workflow locally;
  shellcheck ran through it.
- `ci.yml`'s dispatch shares its concurrency group with any other dispatch of `ci.yml` on
  `beta` (`ci-workflow_dispatch-refs/heads/beta`, cancel-in-progress outside tags), so a
  hand dispatch during the weekly run cancels one of the two; the weekly job then reads
  `cancelled` and the week is red with that word in the issue.

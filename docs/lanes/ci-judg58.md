# Lane ci-judg58: the bucket #958 (the judge's findings of 2026-11-13 and 2026-11-14), every line answered (2026-11-29)

Started from `origin/beta` at `a9f345f824123c44109f48a7e494aae1cea9ecdf`. Nothing pushed, nothing
written to GitHub; reads by `gh` alone. The lines are the bucket's twelve in its order; most were
built by the earlier lanes `fix-958-judge`, `fix-958-sync` and `fix-97-trampoline2`
(`docs/lanes/fix-958-judge.md`, `fix-958-sync.md`, `fix-97-trampoline2.md`), and the issue's
comment of 2026-11-14 records the trampoline's change witnessed live.

Two branches, because the judge's class rule (`sibling_judge.py` `classify`) refuses one pull
request that changes both a judge file (J) and a crate file (C):

- `lane/ci-judg58` (class C and N): `RELEASING.md` step 25 reads back the key's environment, its
  test in `tests/arch_ci_lines.rs`, the manual re-dated, `CHANGELOG.md`, `tests/CLAUDE.md`, this
  record.
- `lane/ci-judg58-client-id` (class J and C, so a landing question, D1 below): the trampoline's
  mint reads `client-id`.

## The table

| # | The line (the bucket's words, cut) | Fate | Evidence |
|---|---|---|---|
| 1 | The trampoline mints before the run's identity is read, and mints through the deprecated `app-id` | The order ALREADY TRUE; `client-id` BUILT on `lane/ci-judg58-client-id`, its landing NEEDS A DECISION (D1) | the order: `.github/workflows/sibling-judge.yml:108-132` (`Is a check owed`, the mint under `steps.owed.outcome != 'success' \|\| steps.owed.outputs.owed != 'no'`), `95c83a65`; witnessed by the issue's comment, item 1 (the mint skipped). The input: the environment's variable `SIBLING_JUDGE_CLIENT_ID` is present (read on 2026-11-29 by `gh api .../environments/sibling-judge/variables`, names and forms alone: 20 characters, the `Iv` prefix of an App client id), so the change is no longer waiting; built with its RED (below) |
| 2 | The environment reads `can_admins_bypass: true` and no step reads it back | The setting ALREADY TRUE (false when read on 2026-11-29); the sweep's read-back ALREADY TRUE; the ritual's read-back BUILT | `gh api repos/Calhooon/bsv-rs/environments/sibling-judge --jq '{can_admins_bypass, deployment_branch_policy}'` answered `{"can_admins_bypass":false,"deployment_branch_policy":{"custom_branch_policies":true,"protected_branches":false}}`, the branch policies `[{"name":"main","type":"branch"}]`; the sweep: `.github/scripts/sibling_judge.py:1191` (`environment_line`). Built: `RELEASING.md` step 25's trampoline sentence gains the two read-backs and their answers; `tests/sibling/CLAUDE.md` re-dated; `releasing_reads_back_the_keys_environment_beside_the_protection_958`, RED 1 of 1 on a scratch copy of `a9f345f8` with the test file overlaid |
| 3 | Every `gh api` call runs with no timeout | ALREADY TRUE | `.github/scripts/sibling_judge.py:143-145` (`GH_SECONDS`, `DOWNLOAD_SECONDS`, `GIT_SECONDS`), `22ee5df2`; `test_sibling_judge.py` `Timeouts` (`:943`) |
| 4 | The sync's wait for stage R can end without its re-judge line | ALREADY TRUE | `.github/workflows/sync-main-into-beta.yml:253` (`budget=2400`, the clock), `42f5c7a4`; `the_sync_stage_r_wait_is_bounded_by_the_clock_and_ends_with_its_rejudge_line_958` |
| 5 | The sync holds its concurrency group through the wait; a replaced run reads cancelled | ALREADY TRUE (the stated way of the line's two) | the workflow's header and `RELEASING.md` step 19 (`:52`, "A cancelled sync run under a newer one is the group's, not a failure"), `42f5c7a4`; the group at `sync-main-into-beta.yml:26-27` |
| 6 | `report` is not told which run `judge` judged | ALREADY TRUE | `sibling-judge.yml:56-57`, `:144-145`; `sibling_judge.py:1067` (`judged_of`); witnessed live, the issue's comment, items 2 to 4 |
| 7 | The sweep prints `check stands` over a `NOT JUDGED` failure; `unless-standing` silent over it | ALREADY TRUE | `sibling_judge.py:825-829` (`standing`), `22ee5df2`; `StandingNotJudged` (`test_sibling_judge.py:1736`) |
| 8 | The trampoline's comment says a head's judgements run one at a time | ALREADY TRUE | `sibling-judge.yml:29-36` (an event's judgement grouped by head, a dispatch by run id, and why that is safe) |
| 9 | Four changes of meaning in `resolve` and `report` pass every test; inputs served by none | The tests ALREADY TRUE; the cancelled newest run's verdict NEEDS A DECISION (D2) | `ResolveInputs` (`test_sibling_judge.py:1055`), the fifteen plants of `docs/lanes/fix-958-judge.md`; the cancelled run stated as it stands by `test_a_cancelled_newest_run_is_not_judged_over_an_older_runs_verdict_stated_958` (`:1159`) |
| 10 | The copy of the sync workflow that runs is main's, and no test on main pins it | NEEDS A DECISION (D3) | nothing built: the recommended way is a step of `ci.yml`'s `main-in-beta` |
| 11 | `run_lines` has no test of its own | ALREADY TRUE | `tests/arch_ci_lines.rs:1516`, `:1559`, `405f0d25` |
| 12 | `RELEASING.md` step 25 lacks the default branch, the visibility and what main takes | The two settings and the step's name ALREADY TRUE; the word that covers the step NEEDS A DECISION (D4) | `RELEASING.md:64` (the silences, the read-back `{default_branch, visibility}` answering `main`, `public`, read again on 2026-11-29), `:48` (the whole step named), `73fb6068`; `releasing_names_the_settings_that_silence_the_judge_and_the_syncs_cancelled_run_958` |

Counts: built 2 (lines 1 and 2, each in part; line 1's landing a question), already true 9
(lines 3 to 8 and 11 whole; 9 and 12 in part), needs a decision 4 (D1 to D4, on lines 1, 9, 10
and 12), not a defect 0. Lines left open: 1, 9, 10, 12.

## Line 1: the change and its RED

`.github/workflows/sibling-judge.yml`, the mint step: `client-id: ${{ vars.SIBLING_JUDGE_CLIENT_ID }}`
in place of `app-id: ${{ vars.SIBLING_JUDGE_APP_ID }}`. `SIBLING_JUDGE_APP_ID` stays for `report
--app-id` and the sweep, which name the App's checks by its numeric id. Moved with it:

- `tests/arch_ci_sibling_judge_97.rs`: the pinned text (`SIBLING_JUDGE`), the token step's input
  rule (the client id, never `app-id`), two plants (`app-id` back in its place; `app-id` beside
  `client-id`), each refused by the rule.
- `tests/arch_workflow_pinned_sets_1034.rs`: the expression row (`with/client-id`) and the
  `HOLDERS` digest of `jobs/report` (`07797a6539e86763` for `3d811e33fafd9fd7`).
- `tests/sibling/CLAUDE.md`: the mint's sentence.

RED on a scratch copy of `a9f345f8` with the new `arch_ci_sibling_judge_97.rs` overlaid (today's
trampoline): 2 of 10 failing, `the_two_workflows_of_the_judge_are_pinned_whole_97` (expected the
`client-id` line, found the `app-id` line) and `stage_j_holds_its_named_rules_97` (the token step's
inputs are not the App's client id). Green with the trampoline changed; `cargo test --test
'arch_*'` on the branch 244 passed, 0 failed; `actionlint` 1.7.12 clean. Logs:
`/Volumes/Lanes/out/bsv-rs/ci-judg58/red-client-id.log`, `cid-arch.log`.

Not verified: a live mint through `client-id` (the witness is the sitting's: one re-judge dispatch
read green after `main`'s pick, then the sweep); the variable's value against the App's settings
page (its form alone was read).

## The questions that need a decision

**D1 (line 1). How does the `client-id` change land, given the judge's class rule?** The change
moves a J file (`sibling-judge.yml`, with its pin `tests/arch_ci_sibling_judge_97.rs`) and a C
file (`tests/arch_workflow_pinned_sets_1034.rs`, which pins every workflow's expressions and a
digest of each job that can reach the advisories alarm, the trampoline's `report` among them). The
judge refuses one pull request holding both (`one pull request changes the judge and the crate;
split it`), and neither half is green alone (each half's test fails on the other half's file).
The ways: (a) land it as one pull request by hand, with the `REFUSED` check read as the class
rule's and not the change's (the check is required by no protection today); (b) make
`arch_workflow_pinned_sets_1034.rs` a judge file in `class_of` (a J change of its own first);
(c) move the trampoline's rows out of the 1034 set into `arch_ci_sibling_judge_97.rs`, which
pins the file whole already (a C change and a J change, in that order). What each costs: (a)
nothing a caller sees, one refused check on a pull request that is a trampoline sitting anyway
(beta's pull request, main's pick, the sweep, a re-judge of each open pull request); (b) every
future change of any workflow's expressions becomes class J, judged by beta's copy and titled
`JUDGE CHANGE`; (c) the 1034 set no longer holds the trampoline's expressions in one place with
the others, a weaker rule for that file. Recommendation: (a), in the next trampoline sitting,
before `sibling-judge` is made required; once it is required, (a) needs the protection lifted for
that merge, so the order matters.

**D2 (line 9). Should a cancelled newest stage R run displace an older run's standing verdict of
the same head?** Unchanged from `docs/lanes/fix-958-judge.md` D5; no word on it is recorded in the
tree. Today it does (`NOT JUDGED: stage R ended cancelled` over a `GREEN`). The ways: (a) as
today; (b) a cancelled newest run posts `unless-standing`; (c) `resolve` passes over cancelled
runs. Costs: (a) a cancelled hand dispatch turns a green pull request red until a re-run; (b)
nothing where a verdict stands, a head with none still `NOT JUDGED`; (c) a wider change, a head
whose only run was cancelled taking an older verdict or none. Recommendation: (b), a class J pull
request with row 15's test turned to it.

**D3 (line 10). Should a required check on `beta` go red while `beta`'s copy of
`sync-main-into-beta.yml` or `sibling-judge.yml` differs from `main`'s?** Unchanged from
`docs/lanes/fix-958-sync.md`, line 10. Read on 2026-11-29: `git diff origin/main origin/beta --
.github/workflows/sync-main-into-beta.yml .github/workflows/sibling-judge.yml` is empty. The ways:
(1) a step of `ci.yml`'s `main-in-beta` (`git diff --exit-code origin/main HEAD -- <the two
files>`, a pull request that changes one of them let through), with a rule in
`tests/arch_ci_lines.rs`; (2) the same on a push to `beta` alone; (3) the sweep prints the two
blobs' equality. Costs: (1) from a change's landing on `beta` to its pick on `main` every other pull
request into `beta` is red on a required check, the window the trampoline's sitting already
holds the queue for; (2) refuses nothing, `beta`'s tip red until the next push after the pick;
(3) seen only when someone sweeps, a class J change. Recommendation: (1), by a lane that may touch
`ci.yml` (this one may not).

**D4 (line 12). Does the decision of 2026-11-12 cover the sync step as `main` carries it (the wait
and the dispatch of the judge)?** `RELEASING.md:48` and root rule 10 record it as a reading, with
no confirming decision written beside it. The ways: confirm (the clause replaced by the date of
the confirming decision), or refuse (the wait and the dispatch leave `main`,
and a sync pull request never earns `sibling-judge` without a hand re-judge). Cost of confirming:
none a caller sees. Recommendation: confirm; the step holds no key and judges nothing.

## The gate

Run on `lane/ci-judg58`; the counts are in the lane's REPORT. On `beta` alone: the stable line
takes emergency fixes only.

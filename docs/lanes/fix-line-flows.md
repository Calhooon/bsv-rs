# fix-line-flows: the workflows that act on a line read it, and act on the line that lives

Base: `lane/fix-line-born` at `28525bfe` (the reader `.github/scripts/line.sh`, its constant and `tests/arch_ci_one_line.rs`), whose parent is `origin/beta`'s `22789aab`. One pull request into `beta`, stacked on the one that adds the reader and landing after it; it changes nothing while there are two lines.

## What was wrong

From the 0.9.0 release's merge on, `main` is the only line and `beta` takes no landing. Three workflows still acted on two:

- The sync (`sync-main-into-beta.yml`, on every push to `main`) found the commits `beta` lacked, picked them onto `sync/main-into-beta`, opened a pull request into `beta`, dispatched `ci.yml` and stage R there and held its group up to 45 minutes: at the release's own push and at every landing after it. Once `beta` is removed, its `git fetch --no-tags origin main beta` fails and the run is red on every push.
- The weekly run (`weekly.yml`, inert until it reaches `main` with the release, then on its schedule) dispatched its six on `--ref beta` and filed `weekly: beta`: a frozen line measured every week, `main` never.
- The nightly's full-run leg for `beta` (`nightly.yml`'s `ci-full-beta`) dispatched `ci.yml` on `beta` and waited up to 55 minutes on a line that no longer moves.

## The change

Each reads the line first with `the_line` (`.github/scripts/line.sh`, sourced from the run's checkout of the whole history, kept with no credentials), which reads `main`'s history and never the run's own ref.

- The sync: a `line` job ahead of the `sync` job; the `sync` job `needs: [line]` and runs on `two` alone, its steps byte for byte as before. One: the run ends green with `one line: main is the only line since the 0.9.0 merge; nothing to sync`, and nothing of `beta` is fetched, picked, pushed, opened or dispatched (the stage R dispatch included). A refusal: the `line` job fails in the reader's words and the run is red.
- The weekly run: a `line` job whose answer is the ref every dispatch, wait and the issue name: `beta` on two lines, `main` on one (`weekly: main`). Every other job runs under `!cancelled() && needs.line.result == 'success'`, so a refusal dispatches nothing and files nothing.
- The nightly: inside `ci-full-beta` alone, a checkout and the line step before the dispatch, which runs on `two` alone; on one the job says so in one line and the leg for `main` runs as before. The mutation plan, its shards, its slot cap and its inputs are untouched (`git diff` shows the hunk inside that job alone; `tests/arch_nightly_cap.rs` passes unchanged).

## Tests

`tests/arch_ci_one_line_flows.rs`, a sibling of `arch_ci_one_line.rs` (that file holds the reader and the guards of `ci.yml`; these three workflows are another set of doors, and a file per set keeps each under the size where a file should grow). Each line step runs under `bash -e` in clones of a repository built in a temporary directory, the constant read as that repository's commit of `beta`: two lines (each answers two; the sync, run as the runner runs it, its `if:` judged on the `line` step's output, then picks the commit `main` landed with its own pick step), the release's own push (`main` fast-forwarded to a true two-parent merge of its tip and `beta`'s: one, in one line of words; the sync's `if:` fails, its pick never runs and every ref of the origin is left as it was), `beta` removed after it (still one; the sync's pick step, which the answer skips, fails), a run checked out at `beta`'s tip (two, then one after the merge), a shallow clone and a failed fetch (each step fails with the reader's words, no answer written); and lexically, where each act of the sync stands and which gate holds it. RED: all 5 on a scratch copy of the base with the file overlaid; on a scratch copy of the tip, the sync job ungated 2 of 5 (1 of 5 before the run of its gate was added), the weekly's one-line arm answering `beta` 2 of 5, the nightly's step reading `HEAD`'s history 3 of 5.

Re-pinned by their own way: `SYNC_FILE_DIGEST` in `tests/arch_ci_lines.rs` (and the anchor its plants use, the `sync` job's own lines, since the `line` job has a `runs-on:` of its own); `tests/arch_ci_weekly_1025.rs` (the line's ref, the `line` job and its step byte for byte, twenty-one plants); `tests/arch_workflow_pinned_sets_1034.rs` (two `contents: read` grants, the new expressions and the nine holders' digests, edited row by row from the test's own report). `tests/support/nightly_cap_rules.rs`' six reasons for the weekly's starts say `on the line`.

## What ends with two lines, and what is left for later

- The sync workflow itself: idle from the merge on; its removal is a later change, after `beta` is retired.
- An open `weekly: beta` issue when the line switches: the week files `weekly: main` and leaves the old issue as it stands, to be closed by hand.
- The advisories run's cell for `beta` (`advisories.yml`): still reads `beta`, red once `beta` is removed. Not this change.
- The release workflow's line for a prerelease tag (`release.yml`, `*-beta.*) line=beta`): not this change.

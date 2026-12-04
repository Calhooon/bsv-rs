# fix-judge-line: the conformance judge follows the line (#97)

Opened from `origin/beta` at `3a4f8b73`, built in two stages and folded into one commit on `beta`'s
tip. One pull request into `beta`, class J (the judge's files and their tests) with class N words
beside it; no file under `src/`; the trampoline (`.github/workflows/sibling-judge.yml`) and its pin
are not changed here (it reads the same witness in its own pull request).

## What was wrong

Decided on #97 (the comment of 2026-12-01): `sibling-judge` becomes a required check on `main` at the
0.9.0 merge, and after it `main` is the only line. As the files stood a pull request into `main` got no
such check, before or after the merge: stage R ran on pull requests into `beta` alone and checked out
`beta`'s rules, and the script named `beta` as the one base owed a check (`BASE_REF = "beta"`), silent
for any other. A protection on `main` requiring the check would leave every pull request there waiting
with no end.

## The design (three independent design reads, 3 of 3)

| Option | In one line | The fact that decided it |
|---|---|---|
| P | change the judge's files on `main` after the merge | a commit born on `main` fails `beta-born` while that guard stands, a `sibling-run.yml` edit after the check is required needs a lift, and `main` goes unjudged from the merge until that edit lands |
| Q | do not owe the merge a check; require the check by a second protection change after the merge | between the merge's landing and the second change a pull request into `main` merges unjudged, and the switch is witnessed for the earliest time on the day itself |
| R | **chosen**: one rule names the line (`main` once its history holds one commit of `beta`, else `beta`; the form of that rule is the section below), every site reads it itself, and while the line is `beta` the merge's own shape into `main` is owed a check | no instant where a pull request into the line is unrequired, no file changed on the day or after, and the whole chain can be rehearsed on a draft pull request before the day |
| S | keep `beta`, frozen, as the home of the rules for ever | the class is read from a difference against a frozen `beta`, so once `main` takes a change a later pull request mixes classes and is refused; any trampoline edit on `main` makes every judgement `NOT JUDGED`; `beta` could never be removed |

## The line's witness: the earlier form, the case that refused it, the form that stands

- **The earlier form** (the change's earlier stage): the judge's line is `main` if the tree at the tip of
  `refs/heads/main` contains the path `.github/scripts/sibling_judge.py`, else `beta`, a sentence
  written the same way at stage R (`ls-tree` of the path on a blobless fetch of `main`'s tip) and in the
  script (`line_of`: the contents of the path at `main`, a 404 meaning `beta`).
- **The case that refused it** (built while the change was made, with the same question put for every
  guard of the repository): `beta-born` admits on `main` a pick of any `beta` commit by its patch or its
  `cherry picked from` link. A pick of the commit that added the script brings the script to `main`'s
  tree before the release: the line switches early, and the judge falls silent on pull requests into
  `beta`; a later deletion of the file switches it back. The same reading refused a marker file on the
  tree, the manifest's version and the ancestry of `beta`'s moving tip.
- **The form that stands, the witness**: there is one line once `main`'s history contains the commit
  `ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548`, the commit of the last prerelease of the
  0.9 line (tagged `v0.9.0-beta.13`, a commit of `beta`). A pick makes a new commit, so no landing that
  today's guards admit on `main` can put it there; only the release's one merge of `beta`'s history can;
  nothing in a tree can be deleted to flip it back; and it does not depend on what later becomes of
  `beta`. Three design reads agreed on everything but the form, and a tie-break of three chose this form,
  3 of 3, each with readers written and run in three states.

The reader's three rules:

1. It reads `refs/heads/main`'s history, always, fetched in the step that asks with its whole history
   (a treeless fetch). Never `HEAD`, never a pull request's merge ref (a merge whose second parent is the
   head: read there, a pull request from `beta`'s history reads "one line" on its own run), never the base
   of a pull request into `beta` (`beta`'s history holds the commit already).
2. Three answers, never two: one line, two lines, or a loud refusal (a failed fetch, a shallow history, any
   exit of `git merge-base --is-ancestor` other than 0 or 1; by GitHub's comparison
   `compare/<commit>...main`, any answer other than `ahead` or `identical` for one and `diverged` or
   `behind` for two, or a failed call). A refusal is taken for neither state.
3. The constant carries the same name wherever it stands, `ONE_LINE_COMMIT`, the forty digits once at each
   site; `tests/arch_ci_sibling_judge_97.rs` holds both of this change's sites.

## The rule as built

- **The line.** Stage R's step `Check out the line` fetches `refs/heads/main` (`--filter=tree:0`) and the
  commit by its id, asks the ancestry (0: `main`; 1: `beta`; anything else, a shallow history or a failed
  fetch: `::error::the judge's line cannot be read: ...` and the job ends, so no artifact and no verdict),
  then checks out the line's tip by sha to `judge/` (`main`'s fetched tip, or `beta`'s read by
  `ls-remote`). The script's `line_of` asks GitHub's comparison and raises `LineUnread` for anything but
  the four statuses; `tip_of` is unchanged. Held by
  `the_judges_line_is_read_by_the_witness_at_stage_r_and_in_the_script_97` (seventeen plants).
- **A line that cannot be read**, what a pull request reads: the judge job writes a `NOT JUDGED` failure
  titled `the judge's line cannot be read` (the reader's words in its text); `owed` answers `yes`; and
  `report`, reading the line itself, posts that failure as the check `sibling-judge` on the head of the
  stage R run it judged, whatever the pull request's base (the line decides who is owed, so with no line
  no head is passed over), even over outputs that say GREEN. A red check, never silence and never green.
  The sweep stops with its words and exits 1. A dry run reads the commit by git on its checkout's
  `origin/main` and refuses the same way where the commit is not there.
- **Who is owed a check** (`is_owed`): a pull request whose base is the line. The transition, one removable
  block (`transition_owes`, `transition_pulls`, between `# ---- THE TRANSITION` and
  `# ---- end of THE TRANSITION`, with one marked call in `is_owed` and one in `command_sweep`): while the
  line is `beta`, a pull request into `main` is owed a check if and only if its head holds `beta`'s tip and
  its tree is the tree of `beta`'s tip, judged by `beta`'s rules against `beta`'s tip. It goes after the
  minor's merge, with its tests (`Transition97`).
- **The self-check.** `judge` refuses to judge from a checkout that is not the line's tip as it reads it:
  a posted `NOT JUDGED` failure, never a success and never silence for a pull request owed a check.
- **After the switch.** A pull request into `main` is judged from `main`'s checkout; one into `beta` is owed
  nothing; the trampoline comparison of two branches is not asked; no read of a judgement names `beta`.
- **Stage R's trigger.** `pull_request: branches: [beta, main]`, no gate on any file's presence. GitHub
  takes a `pull_request` workflow from the merge ref. The documentation ("Events that trigger workflows",
  `pull_request`, read 2026-12-03): `GITHUB_SHA` is the "Last merge commit on the `GITHUB_REF` branch",
  `GITHUB_REF` the "PR merge branch `refs/pull/PULL_REQUEST_NUMBER/merge`", and "`GITHUB_SHA` is the SHA of
  the merge commit on the merge branch"; and "Workflows will not run on `pull_request` activity if the pull
  request has a merge conflict." Neither that page nor "Triggering a workflow" states in a sentence which
  copy of the workflow file a run uses: that a `pull_request` run takes its file from the merge commit is
  the repository's own record (stage R's own-file rule, `tests/sibling/CLAUDE.md`, witnessed by the judge
  change's runs), not a quoted sentence. `main`'s tree holds no copy of `sibling-run.yml` today, so a pull
  request into `main` before the merge starts stage R only when its head descends from `beta` (the
  rehearsal runs it).

Stage R's one new step replaces the step that checked `beta` out to `judge/`, by git with no expression
and no credential: `tests/arch_workflow_pinned_sets_1034.rs` (class C) pins every workflow's expressions
by step index, and a J pull request may not touch a C file, so stage R keeps its eight steps and the
same expressions at the same indexes.

The step, extracted byte for byte from the workflow, was run against a scratch origin holding this
repository's `main` (`74826e56`) and `beta` (`b028a53c`), in each state of the line:

| State | Exit | What it said or checked out |
|---|---|---|
| two lines | 0 | `beta` at `b028a53c`, `judge/` at `b028a53c` |
| the commit picked onto `main` (a new commit with its `cherry picked from` link) | 0 | `beta` at `b028a53c` |
| the release's merge pull request open (`refs/pull/1/merge`, `main` unmoved) | 0 | `beta` at `b028a53c`; at the merge ref itself the ancestry answers 0, which is why the step reads `refs/heads/main` alone |
| `main` fast-forwarded to the merge | 0 | `main` at the merge, `judge/` at the merge |
| `beta` deleted after | 0 | `main` at the merge |
| a shallow fetch (the step planted with `--depth=1`) | 1 | `the judge's line cannot be read: the repository is shallow`, no `judge/` |
| a failed fetch (no such repository) | 1 | `the judge's line cannot be read: the fetch of refs/heads/main and d3aec0f0... failed`, no `judge/` |
| two lines with `beta` deleted (a state no release makes) | 1 | `the judge's line cannot be read: the tip of beta does not read as a commit` |

## Classes of the files touched

| File | Class |
|---|---|
| `.github/workflows/sibling-run.yml` | J |
| `.github/scripts/sibling_judge.py` | J |
| `.github/scripts/test_sibling_judge.py` | J |
| `tests/arch_ci_sibling_judge_97.rs` | J |
| `tests/sibling/CLAUDE.md`, `tests/CLAUDE.md`, `docs/ARCHITECTURE.md`, `CHANGELOG.md`, this record | N |

Since the pull request changes `sibling-run.yml`, its own check is the failure titled
`JUDGE CHANGE (stage R ran this head's own file)`, as the manual says of such a head.

## Every place the three scripts name `beta`

`git grep -n -i beta -- .github/scripts/sibling_judge.py .github/scripts/sibling_harness.py
.github/scripts/test_sibling_judge.py` on the base: 59 lines in `sibling_judge.py`, none in
`sibling_harness.py`, 57 in the test file. Line numbers are the base's.

| `sibling_judge.py` | Moved or stays |
|---|---|
| 2, 4, 5, 11, 14 (docstring) | moved: "the line's files", "the line's `sibling_harness.py raw`", "checkout of the line", "checks out the line", "the rules are the line's" |
| 28 (`sweep` in the docstring) | moved: "every open pull request owed a check (into the line)" |
| 79 `BASE_REF = "beta"` | moved: removed; `line_of` (the witness), `MAIN`, `BETA`, `ONE_LINE_COMMIT`, `ONE_LINE_STATUSES` |
| 108 `sync-main-into-beta.yml` | stays: a file's name in the class table (class C) |
| 192 (`Git`'s docstring) | moved: "the line's checkout" |
| 460, 486, 521, 522, 539 (`self.beta`) | stays: the attribute holding the checkout's tip, which is the line's; a test builds `Judgment` with it, and its texts say the line's name |
| 469 (`identity`'s docstring) | moved: "an open pull request owed a check" |
| 476 (the header `beta <sha>`) | moved: `<line> <sha>`, the same bytes while the line is `beta` |
| 496 to 512 (the trampoline on two branches) | stays: the comparison is of `main`'s and `beta`'s files by name and is asked only while the line is `beta` |
| 523, 524 (`behind beta`, `rebase it on beta`) | moved: the line's name |
| 572, 575 (the pin's label and text) | moved: the line's name |
| 573, 574, 881 to 888 (`beta_pin`, `beta_facts`) | stays: names of the line's pin and facts, no text |
| 594, 621 to 623, 630, 634, 636, 642 (`beta` the line's column, a local) | stays: a local name, no text |
| 596, 627, 632, 635, 650 (the column's texts) | moved: the line's name |
| 724 (`identity`'s docstring) | moved: "owed a check (`is_owed`: into the line)" |
| 863, 864, 1337 (`--beta` of a dry run) | stays: an option a caller types; its help moved to "a dry run's commit of the line" |
| 893, 899, 900 (the own stage R texts) | moved: "not the line's", "from the line's protection" |
| 1329 (`--judge`'s help) | moved: "the line's checkout" |
| 1355 (`sweep`'s help) | moved: "every open pull request owed a check (into the line)" |

| `test_sibling_judge.py` | Moved or stays |
|---|---|
| the world's branch `beta`, its clone, the fixtures' `base: {ref: "beta"}`, `branches/beta`, `base=beta` listings, the needles `behind beta`, `beta's column`, `beta 0`, the trampoline tests' `main` and `beta` | stays: rows of rule 5, the line `beta` while `main`'s history does not hold the commit; every existing assertion byte for byte |
| `StageRScript`'s needle "runs beta's `sibling_harness.py raw`" | moved: "runs the line's", the one assertion that moved |
| the new `Transition97` and `AfterTheSwitch97` | new: they name both branches by what each test sets up |
| fixtures added, no assertion moved: the fake's answer read when asked (a callable), `branches/beta` from the test upstream, `shape_answers` (the compare and the two trees), `pulls?state=open&base=main` in the three sweep fixtures | new |

## Tests and RED

- `test_sibling_judge.py`: 164 (145 before). The earlier stage's twelve (`Transition97`,
  `AfterTheSwitch97`): 11 of 12 RED on a scratch copy of the base with the test file overlaid; the
  twelfth, an ordinary pull request into `main` silent while the line is `beta`, passes on both (an
  agreement pin). The witness's seven (`LineByTheWitness97`): 7 of 7 RED on a scratch copy of the
  earlier form with the test file overlaid (the module's constant written as a literal there, so the
  module imports).
- What moved for the witness, in the fakes alone: GitHub's comparison answer planted where an answer
  for the script's path on `main` stood (`diverged` in the world's answers and the three sweep
  fixtures, `ahead` after the switch); the two dry runs' constant patched to a commit of the test's
  own repository (the head on `beta`'s side, `beta`'s tip after the switch). No assertion of a verdict
  moved: on the earlier form those seven rows fail because the fake answers what it no longer asks.
- The whole Python suite (`python3 -I -B -m unittest discover -s .github/scripts -p 'test_*.py'`): 709 on the
  base, 728 here, all green.
- `tests/arch_ci_sibling_judge_97.rs`: 11 (10 before). 3 of 11 RED on a scratch copy of the earlier form with
  the file overlaid (the pin at line 15, the witness test, stage R's rules); the earlier stage measured 3 of
  11 RED on the base.

## The reads' mends

- Every text the script posts or prints that names the line is held: the pin's and the column's
  refusals and the `JUDGE CHANGE` text of a change to `sibling-run.yml` (two new tests of
  `AfterTheSwitch97`), the self-check's line and the head not holding the line's tip (two assertions
  added). Eighteen places, each reverted alone to `beta` by hand on a scratch copy: each RED.
- `line_of` asks the comparison one commit a page on its second page (`?per_page=1&page=2`): GitHub lists
  the changed files on page 1 alone, and every page carries the `status`. Measured by one GET each
  on `compare/d3aec0f0...main`: 1,867,739 bytes with no page asked, 1,213,199 with `per_page=1`, 14,276 with
  `per_page=1&page=2`; the second page answered `identical`, `ahead`, `behind` and `diverged` on four
  comparisons. `test_the_comparison_asks_one_commit_a_page_97`, RED with the script of before it.
- `test_sibling_judge.py`: 167; the whole Python suite 731. `tests/arch_ci_sibling_judge_97.rs`: 11,
  3 of 11 RED on a scratch copy of the base `b028a53c` with the file overlaid (the two workflows pinned
  whole, stage R's rules, the witness), recounted.

## Open: the two residual risks the design reads scored highest

1. A change to the judge's script that leaves stage R's file alone is judged by the base's copy of the script,
   not the head's, and reads `success` under the title `JUDGE CHANGE: <paths>`. Once the check is required on
   `main`, such a change passes it: its reads decide it, not the check.
2. `beta` must not move between the merge pull request's green checks and its landing: a move makes the
   merge's head no longer hold `beta`'s tip, so it is no longer owed a check under the transition, and its
   standing verdict is of a `beta` that is no longer the tip.

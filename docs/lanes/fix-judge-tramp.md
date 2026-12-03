# Lane fix-judge-tramp: the trampoline checks out the judge's line, not `beta` by name (#97, 2026-12-03)

The pull request stands on `beta` at `ea56b992beda7f6a2089d4322343282354a45d9b` (`origin/main`
read `74826e5604fe3b3359a66473dedbe7e3d48d671a`, its trampoline byte for byte `beta`'s). Its
commits, in order: `ci(#97): the trampoline's pin and rules for reading the judge's line from
main's history (RED)`, `ci(#97): the trampoline reads the judge's line from main's history, not
beta by name`, `docs(#97): the judge's line by main's history in the judge's manual, the changelog
and the lane record`, and a fourth of words alone. An earlier form, set aside before anything was
published (the next section but one), read whether `main`'s tip held the judge's script; no
published commit carries it.

## What was wrong

The judge's second stage, `.github/workflows/sibling-judge.yml` (the trampoline: a `workflow_run`
workflow, which GitHub always takes from the default branch, `main`), checked out
`refs/heads/beta` in both of its jobs and ran `beta`'s copy of `sibling_judge.py`. The check
`sibling-judge` becomes required on `main` at the minor's merge of `beta` (#97, the comment of
2026-12-01), after which `main` is the line that moves. A trampoline that still read `beta` would
judge pull requests into `main` by the rules of a line nobody can land on, against a tip that no
longer moves.

## The form set aside, and why

The earlier stage's sentence: `main` if the tree at the tip of `refs/heads/main` holds
`.github/scripts/sibling_judge.py`, else `beta`. Read against every guard of the repository, it
fails by a built case: `beta-born`, the guard on `main`, admits a pick of ANY `beta` commit by its
patch or its `-x` link (the classes are judged by reading). So a pick could bring the judge's
script, or any marker file, to `main` before the release and switch the line early (and silence
the judge on pull requests into `beta`); and a later ordinary deletion of the file on `main` would
switch it back. A marker file of its own, the manifest's version and the ancestry of `beta`'s
moving tip were refused on the same grounds or by their own built cases (a version is a release
commit `beta-born` admits by design; `beta`'s tip moves, can be deleted, and a failed fetch of it
reads as absent).

## The form that stands: a fixed commit in `main`'s history

There is one line once the history of `refs/heads/main` contains the commit
`d3aec0f0fbb38d6e56d51453aef24835d555f548` (the commit of `v0.9.0-beta.13`, on `beta`, not in
`main`'s history today). A pick makes a new commit and a rebase merge makes new commits, so no
landing that today's guards admit on `main` can put that commit there; only the release's one
merge of `beta`'s history can (`RELEASING.md` step 16). Nothing in a tree can be deleted to take
it back out, and what later becomes of `beta` does not move it.

The reader's rules, each a soundness rule:

- It reads `refs/heads/main`'s history, always, fetched in the step that asks. Never `HEAD`, never
  a pull request's ref (GitHub's merge ref is a merge whose second parent is the head: read there,
  a pull request from `beta`'s history reads "one line" on its own run), never the base of a pull
  request into `beta` (`beta`'s history contains the commit already).
- Three answers, never two: one line, two lines, or a refusal that ends the job with words saying
  what could not be read (a failed fetch, a shallow repository, any exit of
  `git merge-base --is-ancestor` but 0 and 1). No refusal is taken for either state.
- The constant is named `ONE_LINE_COMMIT` wherever it stands, and a test holds every assignment of
  it under `.github/` to one value.

Each job's step `The judge's line` (id `line`), before its checkout:

```sh
set -euo pipefail
ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548
refuse() { echo "::error::the judge's line cannot be read: $1"; exit 1; }
git init -q "$RUNNER_TEMP/line"
git -C "$RUNNER_TEMP/line" fetch -q --no-tags --filter=tree:0 "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
  +refs/heads/main:refs/line/main "$ONE_LINE_COMMIT" || refuse "the fetch of refs/heads/main and $ONE_LINE_COMMIT failed"
[ "$(git -C "$RUNNER_TEMP/line" rev-parse --is-shallow-repository)" = false ] || refuse "the repository is shallow"
rc=0
git -C "$RUNNER_TEMP/line" merge-base --is-ancestor "$ONE_LINE_COMMIT" refs/line/main || rc=$?
case "$rc" in
  0) line=main ;;
  1) line=beta ;;
  *) refuse "git merge-base --is-ancestor exited $rc" ;;
esac
echo "the judge's line: $line (main's tip $(git -C "$RUNNER_TEMP/line" rev-parse refs/line/main); one line once main's history holds $ONE_LINE_COMMIT)"
echo "line=$line" >> "$GITHUB_OUTPUT"
```

and the checkout takes `ref: refs/heads/${{ steps.line.outputs.line }}`.

Why git and not the API's compare call (`compare/<commit>...main`): the job needs nothing it did
not have (no token in the step, no permission, no rate limit), the answer is git's own ancestry
with its exit codes, and a run of the step itself is possible here against a scratch origin. The
fetch takes `main`'s whole history with no tree (`--filter=tree:0`, commits alone: under a second
against GitHub on 2026-12-03, 449 commits) and the commit by its id, so that ancestry answers 0 or
1 and never "unknown object". The fetch names its destination ref, so nothing reads `FETCH_HEAD`.
It takes no credential (the repository is public; a private one makes the fetch fail, as it makes
the `report` job's reads fail already). The literal stands in each job because the trampoline runs
from `main` before any checkout and sources no script.

Today `main`'s history lacks the commit, so the line is `beta` and every judgement is what it was.
From the release's merge on, both jobs run `main`'s copy.

## The step run, in a scratch world

The step's `run:` text, taken from each job of the file (the two one text), was run against a bare
scratch origin holding `origin/main` and `origin/beta` as they stood (the script that built the
origin is not kept in the tree; each state below is a `git` command on that origin and the step
run again). What it wrote:

| State | Exit | `line=` | Words |
|---|---|---|---|
| two lines (`main` at `74826e56`) | 0 | `beta` | `the judge's line: beta (main's tip 74826e56...; one line once main's history holds d3aec0f0...)` |
| the commit picked onto `main` (`-x`, a new sha) | 0 | `beta` | the same, `main`'s tip the pick |
| the release's merge pull request open (`refs/pull/1/merge` a merge of `main` and `beta`) | 0 | `beta` | the same; read at the merge ref the ancestry answers 0, which is why the step never reads it |
| one line (`main` fast-forwarded to the merge) | 0 | `main` | `the judge's line: main (main's tip <merge>; ...)` |
| one line, `beta` deleted | 0 | `main` | the same |
| a shallow fetch (the step planted with `--depth=1`) | 1 | none | `::error::the judge's line cannot be read: the repository is shallow` |
| a failed fetch (no such repository) | 1 | none | git's words, then `::error::the judge's line cannot be read: the fetch of refs/heads/main and d3aec0f0... failed` |
| two lines, `beta` deleted, the commit reached by no ref | 1 | none | `not our ref d3aec0f0...`, then the same refusal |

Against GitHub on 2026-12-03 the step wrote `the judge's line: beta (main's tip 74826e56...)`.

## The two orders with the script's pull request

The other half (stage R's checkout and the script's own reading of the line) lands in a pull
request of its own, and reads the same witness. Either order is safe:

- **The trampoline before the script.** The line is `beta`, so the trampoline checks out `beta`,
  as today, and runs `beta`'s script, which does not know the line yet and judges as today.
- **The script before the trampoline.** The trampoline still checks out `beta` by name; the script
  computes the line by itself, finds `beta`, and judges from a `beta` checkout, which is the
  line's tip: its self-check passes and its verdicts are today's.

At the release's merge the line flips to `main` in the same instant for every reader; a trampoline
that still checked out `beta` would be refused by the script's self-check (a failure, never a
green), which is why this half must reach `main` before that merge.

## Files and their classes (`tests/sibling/CLAUDE.md`'s table)

| File | Class |
|---|---|
| `.github/workflows/sibling-judge.yml` | J |
| `tests/arch_ci_sibling_judge_97.rs` | J |
| `tests/arch_workflow_pinned_sets_1034.rs` | C |
| `CHANGELOG.md`, `tests/sibling/CLAUDE.md`, `tests/CLAUDE.md`, this record | N |

`tests/arch_workflow_pinned_sets_1034.rs` pins every expression of every workflow by its step's
index and `report`'s pairs by a digest, so any new step in `report` moves it: it cannot leave this
pull request (the Test Suite would be red without it) and it cannot ride with J by the judge's
rule. So this pull request's own head gets the check `sibling-judge` as `failure`, titled
`REFUSED: one pull request changes the judge and the crate` (`classify`, run by `beta`'s script).
The check is required by no protection on `beta`, and a J change is landed by hand after its
reads (`RELEASING.md` step 25), so the refusal blocks nothing; it is stated, not hidden.

## Tests, and their RED

- `the_trampoline_checks_out_the_judges_line_97`: in each job the step before the checkout is
  `The judge's line` with the id `line`, with no `uses`, `with`, `env`, `if`,
  `continue-on-error`, `shell` or `working-directory`, its `run:` block the sentence above line
  for line, and the checkout's ref the step's output. Sixteen plants, each refused: `beta` or
  `main` checked out by name, `HEAD` read, a pull request's merge ref read, `beta`'s history read,
  a refusal that falls back to `beta` or to `main`, a failed fetch that falls through, a shallow
  repository read, `set -uo`, a second constant that differs, the file-presence sentence of the
  earlier stage, an `env:` carrying a pull request's word, a condition, the id renamed, a step put
  between; and `report`'s checkout alone put back to `beta`.
- `no_step_of_the_trampoline_names_beta_but_the_lines_fallback_97`: no line of the file's code
  (comments cut) names `refs/heads/beta`; `beta` appears in the answer for two lines
  (`1) line=beta ;;`) alone, once in each job. Four plants refused; a comment naming
  `refs/heads/beta` passes.
- `every_one_line_commit_under_github_is_the_same_97`: every assignment of `ONE_LINE_COMMIT` in
  every file under `.github/` (`=`, `: ` or ` = "..."`) holds the same forty digits, the trampoline
  once in each job; a use (`"$ONE_LINE_COMMIT"`) is no assignment. Five plants refused (another
  value in the trampoline, the constant dropped from one job, another file holding a short value,
  a zero value and an upper-case one); the same value in another file passes.
- Moved assertions: the pin `SIBLING_JUDGE` (the new file whole) and its planted line number (57);
  `stage_j_holds_its_named_rules_97` reads the checkout's `ref` as the line's; its rule that
  `sibling_judge.py` is named by the three commands alone needs no exception now (the step names
  no path). In `tests/arch_workflow_pinned_sets_1034.rs`: `EXPRESSIONS` 475 to 477 (the two
  `with/ref` rows; the step holds no expression), every later step of either job one index down,
  and `report`'s `HOLDERS` digest `3d811e33fafd9fd7` to `61c52fd4349f5faf`.
- RED: on a scratch copy of the base `ea56b992` with the two test files overlaid, 5 of 13 in
  `arch_ci_sibling_judge_97` (the pin, stage J's rules, the three line tests: `job judge has 0
  steps before its checkout`, `names beta outside the line's answer for two lines: - name: Check
  out beta`, `ONE_LINE_COMMIT is assigned 0 times`) and 3 of 10 in `arch_workflow_pinned_sets_1034`;
  on the tip 13 of 13 and 10 of 10. From a clone of the repository, with `<tip>` the pull
  request's head:

  ```sh
  git worktree add ../red ea56b992
  git -C ../red checkout <tip> -- tests/arch_ci_sibling_judge_97.rs tests/arch_workflow_pinned_sets_1034.rs
  cargo test --manifest-path ../red/Cargo.toml --no-fail-fast --test arch_ci_sibling_judge_97 --test arch_workflow_pinned_sets_1034
  ```

  With the earlier form's trampoline in place of the base's the counts were the same (its step
  `does not run the line's sentence`, its `else line=beta`, no `ONE_LINE_COMMIT`); that form was
  never published, so that half cannot be run again from the repository.

## How it reaches `main`

`RELEASING.md`, "The direction rule": beside its seven classes `main` takes the trampoline by
`git cherry-pick -x`, "nothing else of the judge". `beta-born` (the job of `ci.yml` on every pull
request into `main`, run from the head's file, so `main`'s own copy) admits a commit that `git
cherry` finds patch-equivalent on `beta` or whose `(cherry picked from commit <sha>)` line names a
commit of `beta`. `main`'s tree has none of the judge's other files, so a pick of a commit that
also edits the tests cannot apply as it is. Here the trampoline is a commit of its own, so its
pick is clean; the pull request into `beta` must land by rebase merge (a squash would join the
three commits, and the pick would meet modify and delete conflicts on both test files). The
commits, in order: the tests (RED on their own), the trampoline alone (green), the words.

Proven again in a scratch clone with the new file: the branch replayed on a copy of `beta` with new
commit ids, as a rebase merge makes them; the trampoline's commit picked with `-x` onto a copy of
`main`, clean; `beta-born`'s step as `main`'s `ci.yml` writes it, run on that pick, exit 0; the
trampoline's blob on the picked branch equal to `beta`'s; a commit of `main` editing the
trampoline with no link refused by the same step, exit 1. Each is a `git` command and the step of
`ci.yml` named, run in that scratch clone.

Between the two landings the two copies differ, and every judgement reads `NOT JUDGED` (the
script's comparison of the trampoline on `main` with the checkout's); the pick follows within
minutes, then the sweep and one re-judge for each open pull request, as the header of the file says.

No file under `src/` moves. On `beta` alone: the stable line takes emergency fixes only.

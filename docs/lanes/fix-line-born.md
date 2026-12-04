# fix-line-born: one line or two, and the born-on-`beta` guard standing down at the 0.9.0 merge

Base: `origin/beta` at `22789aab`. One pull request into `beta`; it changes nothing while there are two lines.

## What was wrong

The 0.9.0 release lands one merge commit of `beta`'s history on `main` (`RELEASING.md` step 16), and from then on `main` is the only line. As the files stood, the next ordinary pull request into `main` after it was refused: both steps of `beta-born` ask that every commit of a pull request into `main` be born on `beta`, and the second that a change of the front pages' class was run by a tag on `beta`. Nothing in the tree said how the rule ends, and a pull request into `beta` after the merge still passed `main-in-beta`.

## The witness, and the options refused

Decided by three independent design reads (each with its own lens: the adversary, the day of the release, the month after), which agreed on everything but the witness's form, and a tie-break of three that chose the form below, 3 of 3. Each refused option was refused by a case built and run:

| Option | The built case that refused it |
|---|---|
| A marker file in `beta`'s tree, read on `main` | A `cherry-pick -x` of the commit adding it is admitted by the born-on guard (by its link and by patch), so it reaches `main` before the day; an ordinary later pull request deleting the file flips the reading back to two lines |
| The manifest's version on `main` | A release commit, which the guard admits by design, moves it; a text comparison reads `0.10` below `0.9` |
| `beta`'s tip an ancestor of `main` | Flips back the moment anything lands on `beta` after the merge, and fails when `beta` is deleted or its fetch fails |
| A file of the node oracle's judge | A working file, pickable onto `main` under the direction rule's own sentence: the same early path as the marker |
| A merge on `main`'s first-parent history whose second parent carries the marker | Sound, but `main` already holds older merges, and it reads one more file for no gain over the fixed commit |

**Chosen (3 of 3): there is one line once `main`'s history contains the commit `d3aec0f0fbb38d6e56d51453aef24835d555f548`** (the commit tagged `v0.9.0-beta.13`, on `beta`). A pick makes a new commit, so no landing the guards admit on `main` can put it there; only the release's merge of `beta`'s history does; nothing in a tree can be deleted to flip it back; it does not depend on what becomes of `beta`. A squash in place of the merge leaves two lines (the guards then refuse, loudly, as before).

## The reader's rules

- It reads `refs/heads/main` of `origin`, fetched by the reader itself, always: never `HEAD` (a pull request's merge ref is a merge whose second parent is its head, so a pull request from `beta`'s history would read one line on its own run), never the base of a pull request into `beta` (whose history holds the commit).
- Three answers: `one`, `two`, or a refusal (status 2, words on stderr) on a shallow repository, a failed fetch, a commit the repository does not hold, or an ancestry answer other than 0 or 1. A guard never takes a refusal for either state. The shallow check stands before the fetch alone: a fetch with no depth never makes a whole repository shallow (git refuses to move a ref onto a shallow root from a shallow remote, run on this host), so the check that stood after it could not be reached and is removed.
- The constant is named `ONE_LINE_COMMIT` wherever it stands; `.github/scripts/line.sh` holds the canonical copy, every assignment under `.github/` held equal by `tests/arch_ci_one_line.rs`.
- No reader by GitHub's API stands here: a reader that had no caller in any workflow was removed by the reads; the node oracle's judge decides by the API in its own script and tests, which its own pull request holds.

## The change

- `.github/scripts/line.sh`: the constant and `the_line` (git).
- `ci.yml`, `beta-born`, both steps: the line read first. Two: the step's lines as before, byte for byte. One: the step passes with one line of words. A refusal: the job fails in the reader's words.
- `ci.yml`, `main-in-beta`: the line read first. One: refused, `beta takes no landing; open this change against main` (the job runs on a push and a dispatch too, so the words name no pull request). Two: as before, and the constant must be a commit of the tree it judges (the pin that needs history, placed where history is: the Test Suite's checkout is two commits deep).

## Tests

`tests/arch_ci_one_line.rs`, a file of its own (the reader and the three steps across every state of the line; the 909 file holds what the tag step judges on two lines and is past the size where a file should grow). Each step's own lines run under `bash` in clones of a repository built in a temporary directory, the constant read as that repository's commit of `beta`. The one-line world is built as the release builds it: a true two-parent merge whose first parent is `main`'s tip (a pick, which `beta`'s history lacks) and whose second is `beta`'s tip, `main` fast-forwarded to it; `main` holds commits `beta`'s history lacks, so a fast-forward of `main` to `beta`'s tip itself cannot happen. An answer of the ancestry neither yes nor no is pinned by a `git` on `PATH` answering 128. RED on a scratch copy of the base: 7 of 8 (the reader absent); with the reader present and `ci.yml` unchanged 5 of 8 (the reads counted 4 on the head's eight, which had no such test: its stray-constant case was the fourth); the reader planted to read `HEAD` 3 of 8; a failed fetch planted to read as two 1 of 8; the ancestry's other answers read as two 1 of 8. `tests/arch_ci_beta_born_front_pages_tag_909.rs` writes the reader into its clones, its commit the world's `beta` tip, so its cases run on two lines unchanged.

## Residual risks the reads scored

- A pull request that edits the reader in its own tree controls its own run, as with every guard of `ci.yml` today (a reviewer's matter, visible in its diff). 0.2
- A second merge of `beta`'s history lifted onto `main` before the release (the protection's linear history lifted by hand) would switch the line early. 0.1
- A failed fetch, a shallow checkout or a deleted `beta` before the merge: each a loud refusal, never a silent stand-down. 0.05

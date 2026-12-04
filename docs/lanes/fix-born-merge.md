# fix-born-merge: `beta-born` admits one merge commit, the minor's merge of `beta`'s tip, and reads it by its second parent (#909)

Base: `origin/beta` at `6d0e5577539a8bf4472f2e0a2eabdea97646f951`.

## What was wrong

A minor release's pull request into `main` carries one true merge commit at its head (two parents: `main`'s tip and `beta`'s tip; the tree `beta`'s). `beta-born`'s second step walks `git rev-list --reverse "$base..$PR_HEAD"`, which keeps the merge, and `of_the_class` compares the page jobs of `release.yml` at the commit with those at its first parent: for the merge that parent is `main`, whose page jobs differ from `beta`'s, so the merge itself read as a change of the class, sat under no `v*` tag and failed the job. And the first step reads `git cherry`, which lists no merge commit, so a merge carrying a resolution of its own passed it whatever it changed.

## The change

The admitted form is stated once, in `.github/scripts/beta_born_admitted_merge.sh`, a shell function `admitted_merge` that both steps source from the checkout (a block scalar under the job's `env:` is outside the workflows' plain style, `tests/arch_workflow_plain_style_1034.rs`): exactly two parents, the second `origin/beta`'s tip itself, the merge's tree that tip's tree, and `main-in-beta`'s rule held at the merge: each commit of its first parent on `beta`'s tip by sha, patch or cherry-pick link. The rule is the function `main_commits_lacking` in the same file, a copy of the `main-in-beta` job's lines (the job's `HEAD` read as `"$1"`, `origin/main` as `"$2"`): the job's lines stay where `tests/arch_ci_lines.rs` and the sync workflow's twin pin them, and `the_admitted_merge_holds_main_in_beta_s_own_lines_909` pins the copy equal to them. The tip and not an ancestor of it, and a tip that carries `main`: an older commit of `beta`, or a tip that lacks a commit of `main`, could take a change of `main` away when the merge adopts its tree.

- The link step reads `git rev-list --merges "$base..$PR_HEAD"` after its `git cherry` loop: the admitted merge passes, said in the log; every other merge commit is named among the commits `beta` lacks and fails the job, and a merge of the admitted shape whose first parent carries a commit the tip lacks has each such commit named beside it.
- The tag step, ahead of `of_the_class`: the admitted merge is not judged by its own diff; the step says so and goes on, and the commits it brings through its second parent are in the range and each judged as before. Any other merge is judged by its own diff against its first parent, `git diff --name-only "$1^1" "$1"` (`git diff-tree` printed no file for a merge, so the step read only `release.yml`'s page jobs of one).

`RELEASING.md` steps 1 and 16 say how that one merge lands under `main`'s linear history: a change of the branch's protection made at the release and restored after it, and a fast-forward of `main` to the pull request's head commit itself (neither the merge button, which adds a merge commit of its own, nor a rebase, which drops the merge); `beta` takes no landing between the merge's making and its landing, since a new tip refuses it.

## The tests

`tests/arch_ci_beta_born_front_pages_tag_909.rs`, `the_merge_of_beta_into_main_is_read_by_its_second_parent_909`, runs both steps' lines with the function's file on the file's built repository, `main-moved` (`main` with a cherry-pick of `beta`'s tagged script commit, which the tip carries) the base of the admitted merge, `main-ahead` (its `release.yml` without the `page` and `front-pages` jobs, a commit `beta` lacks in every way) the base of the refused ones, and `main-at-tip` (one commit on `main` whose tree is the tip's) the base of the two whose resolutions are read on their own diff. The cases run with `beta`'s tip untagged, then with a `v*` tag on it.

| Case | Tip tagged | Link step | Tag step | On the base |
|---|---|---|---|---|
| merge of `beta`'s tip, its tree | no | admitted, passes | admitted, names the six commits of the class after the tag | RED: link step's words; tag step named the merge too |
| merge of an older commit of `beta`, its tree | no | names the merge | names the merge | RED: link step passed; tag step admitted it |
| merge of a side branch | no | names the side commit and the merge | names the merge | RED: link step named the side commit alone |
| single-parent commit restoring the page jobs | no | names it | names it | same |
| merge of `beta`'s tip, its tree (the release's stand-in) | yes | admitted, passes | admitted, passes | RED: words; the tag step named the merge |
| octopus, second parent the tip, tree the tip's | yes | names the side commit and the octopus | names the octopus | RED: link step named the side commit alone |
| merge of the tip, a page job resolved | yes | names the merge | names the merge | RED: link step passed |
| merge of the tip, `README.md` resolved, into a `main` whose tree is the tip's | yes | names the merge | passes on its own diff | RED: link step passed |
| merge of the tip, its tree, into `main-ahead` | yes | names the merge and `main-ahead`'s commit | names the merge by its own diff | RED on the change's earlier head: both steps admitted it |
| merge of the tip, `front-pages.yml` resolved, into `main-at-tip` | yes | names the merge | names the merge | RED on the change's earlier head: the tag step named nothing (`git diff-tree` printed no file) |

Four hand mutants of the function, each RED: `-eq 3` made `-ge 3` (the octopus admitted by both steps); the tip test made `git merge-base --is-ancestor` (the older commit admitted by both); the tree compare dropped (both resolved merges admitted by both); the function's call in the link step made `true` (the five refused merges passed by it).

Nine more on the final lines, each RED: the parent count `-ge 3`, the tip compare dropped and the tree compare dropped (the merge test); the rule dropped from `admitted_merge` and the rule read on the merge's second parent (the merge test and the pin); the patch filter dropped and the link reading dropped from the copy (the pin); the tag step's files read by `git diff-tree` again and the link step's naming of `main`'s commits dropped (the merge test).

`the_admitted_merge_holds_main_in_beta_s_own_lines_909` reads the job's lines from `base=` to `done < <(git cherry HEAD origin/main)` and the function's, each trimmed and cut at a trailing comment, maps the job's four spellings of `HEAD` and `origin/main`, and compares; six plants (four in the copy, one in the job, the job's name) are each refused.

## The measurement for the release

A scratch clone holding `origin/main` (`74826e5604fe3b3359a66473dedbe7e3d48d671a`), `origin/beta` (`6d0e5577539a8bf4472f2e0a2eabdea97646f951`) and the `v*` tags; the stand-in merge built with `commit-tree` (first parent `origin/main`'s tip, second `origin/beta`'s tip, tree `origin/beta`'s); both steps' final lines run on it.

- The link step: exit 0, the merge admitted; `main-in-beta`'s rule at the merge names no commit: of the 151 commits of `origin/main` the tip lacks by sha, 19 are on it by patch, 113 name a source on it, 19 are named by a commit on it.
- The tag step: the merge read by its second parent; exit 1, naming two commits as not run by a tag on beta:

| Commit | Subject |
|---|---|
| `818b264bb49ec0f8b8b6c40b89992e106f19fc06` | ci(release): SBOM, artifact signing and a semver gate in the publish path (#99) |
| `24c6232ef7a6cf6138dc41c1990557284836980f` | ci(#1026): the release pages' advisory notices are written by a dry-by-default command that keeps every other byte of a page |

No `v*` tag holds either (the newest on `beta`, `v0.9.0-beta.12`, is below both). A tag on `beta` holding both is what the merge needs to pass the tag step; nothing here waives them.

# Lane d-chlog28: the commit ids of the 0.9.0-beta.8 section name public commits (#1028, 2026-11-29)

Started from `origin/beta` at `6af16a36e4d3e3839b56f76b10facf97cff0dcd7`. Nothing pushed,
nothing written to GitHub; reads by `gh` alone. The issue has no comment: no decision and no
wait is recorded on it. Documents alone: no line under `src/`, `tests/` or `.github/` moves.
The change is on `beta` alone: the stable line takes emergency fixes only.

## The scan

Every backquoted run of 7 to 40 lower-case hex digits between `## [0.9.0-beta.8]` and the next
section (`## [0.8.16]`), 136 distinct, each resolved in the local clone (after `git fetch origin`
and a fetch by sha of the four GitHub holds on no branch) and judged by
`git merge-base --is-ancestor <sha> origin/beta` or `origin/main`. 75 are on a public line; 48 do
not resolve here and are, read in their sentences, numbers (`4294967295`, `01010101`) or
commits of other repositories (the references at their pins, a consumer's checkout); 19 are
commits of this repository that no public line carries, 26 citations in all. The issue's scan
counted 16; the three it did not count are `fbcfa31a` (GitHub's test merge of a pull request),
`67559f9d` (a bench commit before its squash) and `911a0d19` (a lane commit GitHub does not hold).

Each of the 19 was matched by `git patch-id --stable` against every non-merge commit of
`origin/beta` and `origin/main` since 2026-10-01 (1,483 patches); where no patch matches, by the
subject, which the squash keeps as its own or folds into its body.

| Cited | Lines (before) | Public commit | How cited now |
|---|---|---|---|
| `19b1dfc6` | 574, 582 | `e7f5d4f7` (#769) | a pre-squash commit of |
| `67b309fe` | 652 | `27917891` (#791) | a pre-squash commit of |
| `2405aa25` | 710 | `6d0870af` | same patch; "a branch commit of the patch `6d0870af` carries" (the CI run ran on the branch commit) |
| `545eb36f` | 1460, 1847, 1915 | `7a047467` (#735) | same patch, named directly |
| `71202e33` | 2072, 2077 | `d44b81e4` (#775, #785) | same patch, named directly |
| `e2cac3a1` | 4114 | `29d8c366` (#844, #845) | a pre-squash commit of |
| `c7dbf729` | 4434 | `0eb96572` (#819) | the pull request's pre-squash commit of |
| `d07321fb` | 4436 | `0eb96572` | the preceding fold's pre-squash commit of |
| `dc4c6aa8` | 4438, 4448 | `0eb96572` | the second fold's pre-squash commit of |
| `56c13edf` | 4440 | `0eb96572` | the third fold's pre-squash commit of |
| `2f906da6` | 4442 | `0eb96572` | the fourth fold's pre-squash commit of |
| `911a0d19` | 4446 | `0eb96572` | the pull request's commit, a pre-squash commit of |
| `1592e699` | 4782, 4786 | `ad43c269` (#886) | the pull request's pre-squash commit of |
| `27de56b7` | 4782 | `ad43c269` | that fold's pre-squash commit of |
| `fbcfa31a` | 4782 | none (GitHub's merge of the pull request's head into `3e1ade84`) | the pull request's test merge |
| `75c41e40` | 4940, 4944 | `a1e01fbf` (#843) | a pre-squash commit of (its subject is in the squash's body) |
| `67559f9d` | 5484 | `3ccc414a` | same patch on another base (116 files differ); "a commit of the patch `3ccc414a` carries, before its rebase" |
| `55b164ce` | 5516 | `3f651521` (#849) | a pre-squash commit of |
| `17af9dab` | 5561 | `c4d9e03a` (#959) | a pre-squash commit of (its body says the test commit and the fix were folded into it) |

The folds of #819 and #886 are ordered by their commits' dates (2026-11-12, 11:37 to 20:40
-0500), which agree with the sentences' order. No claim of a sentence moves: a patch-identical
commit carries the change the sentence measured, and a pre-squash state is named as one.

After the change the same scan over the section finds no commit of this repository off a public
line.

## The policy

`docs/lanes/README.md` gains rule 12: a record names a commit by its id only when `beta` or
`main` carries it; otherwise by the public commit of the same patch, as a pre-squash commit of
it, or in words.

## The module `CLAUDE.md` files (the fix-up)

The rule read of the pull request found ten of the same ids in 18 citations of two module
files: `tests/CLAUDE.md` (17: rows 10, 71, 72, 110, 116 twice, 121, 206, 262, 263, 299, 302,
303, 312, 316 and 449) and `src/identity/CLAUDE.md` (1: row 25). Each is re-pointed by the
table above. The entry's own list of the four replaced ids moved here (the table), as the
entry may name only public commits. `git grep` of the 19 ids outside `docs/lanes/` then finds
them only in three `docs/design/` notes (`67559f9d`), which rule 12 does not name.

## Not done

No test: whether a commit is on a public line is a fact of the remote branches, not of the
tree, and a test that read them would depend on the clone it runs in (root rule 4). The other
sections of `CHANGELOG.md`, the lane records and the `docs/design/` notes were not scanned
(the issue names the beta.8 section).

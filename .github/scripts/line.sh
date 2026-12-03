# shellcheck shell=bash
# One line or two (RELEASING.md, "The direction rule"). The 0.9.0 release lands one merge of
# beta's history on main (RELEASING.md, step 16); from it on, main is the only line. The
# witness: there is one line once main's history contains the commit ONE_LINE_COMMIT, the
# commit tagged v0.9.0-beta.13 (a prerelease of the 0.9 line), a commit of beta.
# A pick makes a new commit, so no landing the guards admit on main puts it there before the
# day; only the merge of beta's history does; no deletion in a tree takes it away; what becomes
# of beta later moves nothing.
#
# The reader reads refs/heads/main of origin, fetched here, always: never HEAD (a pull
# request's merge ref is a merge whose second parent is its head, so a pull request from
# beta's history would read one line on its own run), never the base of a pull request into
# beta (beta's history holds the commit). It answers `one` or `two` on stdout, or REFUSES:
# words on stderr and a status of 2, on a shallow repository, a failed fetch, a fetch that
# moved no ref, a commit this repository does not hold, or any answer of the ancestry other
# than yes or no. A guard takes a refusal for neither answer: it fails with these words.
#
# Every assignment of ONE_LINE_COMMIT under .github/ (a shell `=`, a YAML `: ` or a Python
# ` = "..."`) names the same forty hex digits; tests/arch_ci_one_line.rs holds them equal and runs this file in
# repositories it builds. Sourced by ci.yml's beta-born and main-in-beta jobs, as
# beta_born_admitted_merge.sh is, and by the line steps of the sync, the weekly run and the
# nightly's leg for beta (tests/arch_ci_one_line_flows.rs).
ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548

line_refuses() {
  echo "::error::line reader: $1; neither one line nor two can be told" >&2
  return 2
}

# One line or two, read on origin's main. The shallow check stands before the fetch alone: a
# fetch with no depth never makes a whole repository shallow (from a shallow remote git rejects
# the ref with a warning, exits 0 and leaves it as it was), so a check after it could not be
# reached. That fetch's exit says nothing of the ref, so the same fetch also writes a ref of
# the reader's own, removed before it: a ref the fetch did not write, or one that differs from
# origin/main, is a refusal, never an answer read on main as it stood before the fetch.
the_line() {
  local shallow rc fetched
  shallow="$(git rev-parse --is-shallow-repository 2>/dev/null)" \
    || { line_refuses "this is no git repository"; return; }
  [ "$shallow" = false ] \
    || { line_refuses "the repository is shallow (a checkout with fetch-depth: 0 reads main's whole history)"; return; }
  git update-ref -d refs/line/read 2>/dev/null
  git fetch --no-tags --quiet origin "+refs/heads/main:refs/remotes/origin/main" "+refs/heads/main:refs/line/read" \
    || { line_refuses "the fetch of origin's refs/heads/main failed"; return; }
  fetched="$(git rev-parse --quiet --verify refs/line/read 2>/dev/null)"
  { [ -n "$fetched" ] && [ "$fetched" = "$(git rev-parse --quiet --verify refs/remotes/origin/main 2>/dev/null)" ]; } \
    || { line_refuses "the fetch of origin's refs/heads/main moved no ref (origin/main is not what this fetch read)"; return; }
  git cat-file -e "${ONE_LINE_COMMIT}^{commit}" 2>/dev/null \
    || { line_refuses "this repository holds no commit ${ONE_LINE_COMMIT} (ONE_LINE_COMMIT)"; return; }
  rc=0
  git merge-base --is-ancestor "$ONE_LINE_COMMIT" refs/remotes/origin/main || rc=$?
  case "$rc" in
    0) echo one ;;
    1) echo two ;;
    *) line_refuses "git merge-base --is-ancestor answered ${rc}, neither 0 nor 1" ;;
  esac
}

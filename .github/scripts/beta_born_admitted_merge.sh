# shellcheck shell=bash
# The one merge commit beta-born admits on a pull request into main (RELEASING.md, step 16),
# stated once and read by both of the job's steps: the minor release's merge of beta into main.
# Exactly two parents; the second origin/beta's tip itself, not an ancestor of it; the merge's
# tree that tip's tree exactly; and main-in-beta's rule held at the merge: every commit of its
# first parent is on beta's tip by sha, by patch or by cherry-pick link. The tip, because only
# a tip that carries main can stand for main's tree: an older commit of beta, or a tip that
# lacks a commit of main, could take a change of main away when the merge adopts its tree.
# tests/arch_ci_beta_born_front_pages_tag_909.rs runs both steps with this file in a
# repository it builds.

# The shape alone: two parents, the second beta's tip, the tree that tip's. Each git command
# runs on its own and its output is taken only once the command has succeeded; a nonzero exit
# is a refusal.
admitted_shape() {
  local parents parents_line beta_tip tree beta_tree
  parents_line="$(git rev-list --parents -n1 "$1")" || return 1
  read -ra parents <<< "$parents_line"
  [ "${#parents[@]}" -eq 3 ] || return 1
  beta_tip="$(git rev-parse origin/beta)" || return 1
  [ "${parents[2]}" = "$beta_tip" ] || return 1
  tree="$(git rev-parse "$1^{tree}")" || return 1
  beta_tree="$(git rev-parse "${parents[2]}^{tree}")" || return 1
  [ "$tree" = "$beta_tree" ]
}

# main-in-beta's rule, for a tree $1 and a line $2: the commits of $2 that $1 lacks by sha, by
# patch and by cherry-pick link, one a line. Its lines are a copy of the main-in-beta job's
# run block in ci.yml, HEAD read as "$1" and origin/main as "$2": that job's lines stay where
# they are, and tests/arch_ci_beta_born_front_pages_tag_909.rs pins this copy equal to them.
main_commits_lacking() {
  local base linked mark sha src missing cherry
  base="$(git merge-base "$2" "$1")" || { echo "::error::the admitted-merge rule: a git command failed; the merge is refused" >&2; exit 1; }
  linked="$(git log --format=%B "$base..$1")" || { echo "::error::the admitted-merge rule: a git command failed; the merge is refused" >&2; exit 1; }
  cherry="$(git cherry "$1" "$2")" || { echo "::error::the admitted-merge rule: a git command failed; the merge is refused" >&2; exit 1; }
  missing=()
  while read -r mark sha _; do
    [ "$mark" = "+" ] || continue
    src="$(git log -1 --format=%B "$sha" | sed -n 's/.*(cherry picked from commit \([0-9a-f]\{40\}\)).*/\1/p')"
    src="${src%%$'\n'*}"
    if [ -n "$src" ] && git merge-base --is-ancestor "$src" "$1"; then continue; fi
    if grep -qF "(cherry picked from commit ${sha})" <<< "$linked"; then continue; fi
    missing+=("$sha")
  done <<< "$cherry"
  [ "${#missing[@]}" -eq 0 ] || printf '%s\n' "${missing[@]}"
}

# The admitted merge: its shape, and beta's tip carrying every commit of its first parent. Each
# clause runs on its own; a nonzero exit is a refusal.
admitted_merge() {
  local lacking
  admitted_shape "$1" || return 1
  lacking="$(main_commits_lacking origin/beta "$1^1")" || return 1
  [ -z "$lacking" ]
}

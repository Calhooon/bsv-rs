# shellcheck shell=bash
# The `semver` step's rule, chosen by the pull request's base, so that one step serves both
# lines and still judges once the release commit puts a stable version on `beta`'s tree:
#   label   the base branch is `beta`, or the base commit's manifest reads a prerelease
#           version: the commit the pull request is tested on as the baseline, held to a
#           minor change, a failed lint let through by the `api-break` label alone while the
#           base's version is a prerelease of the step's BREAKING_LINE;
#   stable  any other base: the newest stable tag behind the base as the baseline (a
#           prerelease's tag is never one), and a version whose major.minor is the
#           baseline's held to a patch, any other move inferred by the tool.
# Read by `.github/workflows/ci.yml`'s semver job; tests/arch_ci_semver_holds_beta_886.rs
# runs these functions in repositories it builds.

# The version a commit's manifest reads, as the label rule reads it: its earliest
# `version = "..."` line, whole; nothing when none is read.
manifest_version() {
  git show "$1:Cargo.toml" | awk -F'"' '/^version = "/ && !seen { print $2; seen = 1 }'
}

# The rule for a pull request whose base branch is $1 and whose base commit is $2.
semver_rule() {
  local version
  if [ "$1" = beta ]; then
    echo label
    return
  fi
  version="$(manifest_version "$2")"
  case "$version" in
    *-*) echo label ;;
    *) echo stable ;;
  esac
}

# The stable rule's baseline: the newest stable tag behind the base commit $1.
stable_baseline() {
  git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v*-*' "$1"
}

# The stable rule's release type for the tree's version $1 against the baseline tag $2:
# `patch` when the two share a major.minor; nothing (the tool infers it) otherwise.
stable_release_type() {
  if [ "$(echo "$1" | cut -d. -f1,2)" = "$(echo "${2#v}" | cut -d. -f1,2)" ]; then
    echo patch
  fi
}

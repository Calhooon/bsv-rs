# fix-line-semver: one semver step for both lines

Base: `beta` at `3a4f8b73` (the commit merges clean onto `ea56b992`, `beta`'s tip at the end of the run).

## What was wrong

`beta`'s `ci.yml` and `main`'s carried two `semver` steps, and `tests/front_page.rs` (F7) asked the tree for the step of the line its version was on. The release commit, the manifest at a stable version on `beta`'s tree, therefore failed `checks` on `beta` itself (reproduced on a scratch copy of `3a4f8b73` with `Cargo.toml` at `0.9.0`: `f7_asks_the_semver_step_of_the_line_the_tree_is_on_909` and `every_marked_sentence_is_worked_out_again_from_its_producer`, "ci.yml no longer holds `baseline=\"$(git describe ... --exclude 'v*-*' ...)\"`"), and so on the release's merge pull request and every push and tag after it. And after the release, `beta`'s step on a pull request into `main` compared with the last tag with the release type inferred, which the tool reads as a minor change at an unchanged version (the step's own comment, from `main`'s step; not measured here), where `main` holds that version to a patch.

## The change

- `.github/scripts/semver_rule.sh`: `semver_rule <base-branch> <base-commit>` answers `label` when the base branch is `beta` or the base commit's manifest reads a prerelease (a `-` in its version), `stable` otherwise; `stable_baseline <base-commit>` is `main`'s `git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude 'v*-*'`; `stable_release_type <version> <baseline>` answers `patch` when the two share a major.minor.
- `ci.yml`'s `semver` step sources the file, chooses the rule once from `HEAD^1` (the base commit at the event's merge ref) and `BASE_REF`, reads the stable rule's tag behind that same `HEAD^1` (the base is read once: the event's `pull_request.base.sha` can be an older commit of the base branch than the merge ref's parent, and a tag pushed in between would be missed by it; `BASE_REV` is printed alone), then runs the label rule's commands as `beta` ran them, unchanged, or the stable rule as `main` runs it (the version by `cargo metadata`, `release_type=(--release-type patch)` for a shared major.minor), plus the wasm32 run under the same release type, which `main`'s step did not have.
- No job, permission, trigger or other step moves. `release.yml` and `release-checks.yml` are unchanged.

## What each pull request gets (run, not read)

`the_rule_is_chosen_by_the_base_so_the_release_commit_can_land_on_beta` runs the step's selection lines with the rule's file on a repository built in the two lines' shape (`main`: `v0.8.16`, `v0.8.17`; `beta` from `v0.8.16`: `v0.9.0-beta.13`, five commits, `v0.9.0-beta.14`, then the release commit `0.9.0`, so a prerelease's tag is nearer the merge than the stable one; the merge as a commit whose tree is `beta`'s):

| Case | Base | Rule | Baseline | Release type |
|---|---|---|---|---|
| (i) into `beta` today | `beta` at `0.9.0-beta.13` | label | `HEAD^1` | minor, label bound to `BREAKING_LINE` 0.9.0 |
| (i') into `beta` after its release commit | `beta` at `0.9.0` | label | `HEAD^1` | minor, the label excuses nothing (version is not a 0.9.0 prerelease) |
| (ii) the release's merge pull request | `main` at `0.8.17`, head `0.9.0` | stable | `v0.8.17` | inferred (a 0.x minor step: the tool runs 0 checks), as `main` judges it today |
| (iii) into `main` after the release, `v0.9.0` pushed | `main` at `0.9.0` | stable | `v0.9.0` | patch |
| (iii') a patch's pull request into `main` | `main` at `0.9.0`, head `0.9.1` | stable | `v0.9.0` | patch |
| (iii'') the next minor's merge pull request | head `0.10.0` | stable | `v0.9.0` | inferred |
| (iv) into `main` after the merge, before `v0.9.0` is pushed | `main` at `0.9.0` | stable | `v0.8.17` | inferred: 0 checks, so the tag must follow the merge at once, as the release rules order it |
| (vi) into `main` after `v0.9.0`, the event's base still `0.8.17`'s commit | the merge ref's parent, `main` at `0.9.0` | stable | `v0.9.0` | patch |
| (v) into `main`, base manifest `0.10.0-beta.1` | `main` at `0.10.0-beta.1` | label | `HEAD^1` | minor; the label excuses nothing until `BREAKING_LINE` names 0.10.0 |
| a base with no version read | `main`, `[workspace]` manifest | stable | `v0.9.0` | patch |

Case (iii) with the tool itself (cargo-semver-checks 0.51.0 on Rust 1.95.0, a scratch crate tagged `v0.9.0` at `0.9.0`): an added `pub fn` under `--release-type patch`, exit 0, "229 checks: 229 pass"; a removed `pub fn`, exit 100, `function_missing`; the removal at `0.10.0` with the release type inferred (the shape of (ii) and (iv)), exit 0, "0 checks".

## The pins

- `tests/arch_ci_semver_holds_beta_886.rs`: `SEMVER_STEP` is the new step byte for byte; the named rules add the rule chosen once before the branch by `RULE_SOURCE` and `RULE`, and the stable rule's baseline, patch hold and check (RED on the runner with `--exclude 'v*-*'` taken out of the rule's file, at (iv): `baseline=v0.9.0-beta.14`; RED with the tag read behind `BASE_REV`, at (vi): `baseline=v0.8.17`; four new plants: the stable check's release type moved, the patch hold dropped, the rule read from the base branch alone, the rule chosen twice); the runner test above.
- `tests/front_page.rs`: F7's producer is `semver_producer(ci, rules)`, one step at any version (`SEMVER_STEP_NEEDLES`, `SEMVER_RULE_NEEDLES`); `Line` and `line_of` are gone; `f7_asks_one_semver_step_for_both_lines_at_any_version` refuses each line's former step and each needle taken out.
- The README's F7 sentence: "compares the public API by the pull request's base, one rule for each kind of base: onto a stable base with the newest stable tag behind it, and a removal the version does not allow fails; into `beta`, or onto a base whose version is a prerelease, with the commit the pull request builds on, and a removal fails unless the pull request carries the `api-break` label, ...". True at a prerelease version (every pull request into `beta` is into `beta`; a pull request into `main` has a stable base) and at a stable one (the same step on both sides).

RED: on a scratch copy of `3a4f8b73` with the two test files overlaid, 5 of 6 tests of the arch file fail (the pin, the named rules, the runner: "semver_rule.sh: No such file or directory"; the job-keys test green, nothing of its moved) and both F7 tests of `front_page.rs` fail.

## The release commit can land (scratch copies of the tree that lands, never committed)

Run again on the tree that lands, on `beta` at `b49be405`. `Cargo.lock` is ignored by the repository, so the manifest carries the version; each version other than the tree's own is set with the changelog edit its release commit makes (the `[Unreleased]` heading renamed to `## [<version>] - <date>`, a new empty `[Unreleased]` above it). `front_page` is `cargo test --test front_page`, `arch_*` is `cargo test --test 'arch_*'` under the default features (the 71 files; 410 under `full,http`), and the script tests are every `test_*.py` under `.github/scripts` by `python3 -B -m unittest discover`.

| Version | File | Passed | Failed |
|---|---|---|---|
| as it stands (`0.9.0-beta.13`) | `front_page` | 14 | 0 |
| as it stands | `arch_*` | 405 | 0 |
| as it stands | script tests | 731 | 0 |
| `0.9.0` | `front_page` | 14 | 0 |
| `0.9.0` | `arch_*` | 405 | 0 |
| `0.9.0` | script tests | 731 | 0 |
| `0.9.1` | `front_page` | 14 | 0 |
| `0.9.1` | `arch_*` | 405 | 0 |
| `0.9.1` | script tests | 731 | 0 |
| `0.10.0-beta.1` | `front_page` | 14 | 0 |
| `0.10.0-beta.1` | `arch_*` | 405 | 0 |
| `0.10.0-beta.1` | script tests | 731 | 0 |

At `0.10.0-beta.1` without that version's changelog heading, one script test fails (730 passed, 1 failed), and it is not about the semver step: `test_changelog_breaks.py`'s `test_every_breaking_entry_of_the_line_carries_a_migration_the_notes_read` asks for a `## [0.10.0...]` heading in `CHANGELOG.md` while the manifest reads `0.10.0-beta.1`, which the prerelease's release commit writes beside its version.

## Not touched

No file under `src/`; none of the release pages' class (`front-pages.yml`, `front_pages.py` and its tests and fixtures, `release.yml`'s `page` and `front-pages` jobs); `release.yml`, `release-checks.yml`, the born-on-`beta` guard and its script, the sync, the weekly and nightly runs. `RELEASING.md` and the root `CLAUDE.md` carry no sentence this change makes false. This change is on `beta` alone: the stable line takes emergency fixes only, and `main` reaches this step with the release's merge.

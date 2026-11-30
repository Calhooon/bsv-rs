# Lane ci-sbom99: reproducible builds, an SBOM, signed releases and a semver gate on every tag (#99)

Base: `beta` at `a9f345f8`. CI only: `.github/workflows/release.yml`, `release-checks.yml`, a job of `docs.yml`, their tests and records. No line under `src/` moves. The change is on `beta` alone: the stable line takes emergency fixes only.

## What was wrong

`release.yml` published with `cargo publish` on a lockfile resolved at that moment. The library commits no `Cargo.lock` and `cargo package` puts one in the package, so the published bytes depended on the registry's state at the minute of the publish, and nothing recorded them or showed a second build gives them. No SBOM was attached, nothing was signed, and no job compared a tag's public API with the previous tag's: ci.yml's `semver` runs on a pull request alone, and a tag's call of `ci.yml` is a push.

## What changed

The jobs that hold `publish` (`semver` and `package` in `release-checks.yml`, behind its job `tag`, called by `release.yml` as `checks`; `attest` in `release.yml`):

| Job | What it does | What fails it |
| --- | --- | --- |
| `semver` | cargo-semver-checks 0.51.0 on Rust 1.95.0. Baseline: the newest tag behind the commit whose version crates.io's index lists, yanked excluded (never `git describe`). Stable tag: against the newest stable version so served, release type inferred. Prerelease: against the newest prerelease so served, `--release-type minor`. | Stable: any finding. Prerelease: any failure but a finding (exit 100, printed as a notice). Either: an unreadable index, no published baseline. |
| `package` | Lockfile resolved once; `cargo package --locked --no-verify` twice from fresh clones of the tagged commit (the second under another path, target dir, `umask 077` and time zone); CycloneDX 1.5 SBOM by cargo-cyclonedx 0.5.9 over every feature and target; artifact `release-package` (package, lockfile, SBOM, `SHA256SUMS`). | Two builds that differ by a byte; an SBOM that does not name the crate and version. |
| `attest` | Behind every job that holds the publish. Build provenance (`actions/attest-build-provenance` v4.2.2) and an SBOM attestation (`actions/attest-sbom` v4.1.0) over the package, Sigstore keyless with the run's OIDC identity; the two bundles kept as `release-attestations`. | Sums that do not hold; a failed attestation. |

`publish` installs the Rust version `package` built with, puts the recorded lockfile in place, rebuilds the package and compares its hash with the signed one before the registry token is exchanged; the dry run and the publish are `--locked`; after the publish the job `served` reads crates.io's index `cksum` back and compares it (a mismatch red, no listing within ten minutes a warning), beside the page so a red read-back does not hold it. The `page` job attaches the package, the SBOM, the lockfile, the sums and the two bundles to the Release.

Why the prerelease branch reports and does not fail: every version on `beta` is a prerelease of the next breaking version, and each break there was judged on its pull request (ci.yml's `semver` under `--release-type minor`, with the `api-break` label). Holding a prerelease tag to a minor change would refuse every labelled break once more at the tag.

## The door before a tag

A dispatch of `docs.yml` (`gh workflow run docs.yml --ref beta`) calls `release-checks.yml` at the tip through its job `release-checks` (`if: github.event_name == 'workflow_dispatch'`, `contents: read`). Why that door: GitHub's `workflow_dispatch` section, https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows, "This event will only trigger a workflow run if the workflow file exists on the default branch."; `docs.yml` is on `main` with `workflow_dispatch` (`git show origin/main:.github/workflows/docs.yml`), while `release-checks.yml` and `release.yml`'s new jobs are on `beta` alone and `main`'s `release.yml` has no `workflow_dispatch`. A call by `./` is "from the same commit as the caller workflow" (https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows), and "When a reusable workflow is triggered by a caller workflow, the `github` context is always associated with the caller workflow." (https://docs.github.com/en/actions/reference/workflows-and-actions/reusable-workflows), so a tag's call of `docs.yml` skips the job. `release-checks.yml` asks no scope but `contents: read`; the signing stays on the tag (its attestations are public records).

The one run that proves the two jobs on a hosted runner, after the landing: `gh workflow run docs.yml --ref beta`, read green. `attest`'s two actions are proven by the next tag alone.

## Measured on a host (macOS arm64)

- Two clones of `a9f345f8` with one lockfile, and the worktree, packaged to one SHA-256 (`9e9c73c4...180e`), the second clone under `umask 077` and `TZ=Pacific/Kiritimati`.
- cargo-cyclonedx 0.5.9 with the job's arguments: a CycloneDX 1.5 document of 262 components, accepted by the job's `jq` check.
- The stable branch's command at `v0.8.16`: baseline `v0.8.15`, `minor change`, 202 checks passed. With `Sha256::new` made `pub(crate)`: exit 100, `inherent_method_missing`, `semver requires new major version`. The exit test of #99 (a break cannot publish as a minor) held.
- The prerelease branch's command at `v0.9.0-beta.12`: baseline `v0.9.0-beta.11`, passed.
- The baseline's walk on the real tags and crates.io's index: `v0.9.0-beta.13` at `beta` gives `v0.9.0-beta.12`; `v0.8.17` at `main` gives `v0.8.16`; at the parent of `v0.8.5` it gives `v0.8.3`, where `git describe` gives `v0.8.4`, a tag never published.

Not measured: the jobs on a Linux runner (the dispatch above is the witness), the attestation actions and the upload (they need the tag's OIDC token and a Release).

## The tests

`tests/arch_release_supply_chain_99.rs`, 6 tests, and `tests/arch_release_checks_dispatch_99.rs`, 3 tests: 8 of 9 RED on a scratch copy of `ebc79ed5` with the two files overlaid (the tag-trigger pin green there). The pins that list the workflows' jobs, calls, triggers, permissions and expressions follow in the same commit: `tests/arch_advisories_1034.rs`, `tests/arch_ci_lines.rs`, `tests/arch_workflow_pinned_sets_1034.rs`, `tests/arch_ci_doc_error_numbers_908.rs` (a plant names the doc job's `if:` by its job), `tests/support/nightly_cap_rules.rs` (`STATED` names `docs.yml`'s call; `tests/arch_nightly_cap_rules_709.rs`'s count 7).

`tests/front_page.rs` finds the tree's publish step by its line, now `run: cargo publish --locked`; its token rules are unchanged.

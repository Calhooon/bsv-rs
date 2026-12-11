//! What a version tag publishes is reproducible, described, signed and judged against the
//! version before it (#99).
//!
//! `release.yml` publishes from a tag. Until #99 it ran `cargo publish` on a lockfile resolved
//! at that moment, recorded no hash of the package, attached no SBOM, signed nothing, and no
//! job compared the tag's public API with the previous tag's (ci.yml's `semver` runs on a pull
//! request alone; a tag's call of ci.yml is a push). This file holds the four parts by their
//! named rules, read from the text of `release.yml` and of `release-checks.yml`, which holds
//! `semver` and `package` and which `release.yml` calls as its job `checks`:
//!
//! - `tag`: a tag of neither released form refused by `release.yml`'s own expression, and one
//!   off the manifest's version refused, so a dispatch reads red where a tag would be refused.
//! - `semver`: the baseline the newest tag behind the commit whose version crates.io's index
//!   lists, yanked versions excluded, an index that does not list 0.8.9 refused, never
//!   `git describe` (a tag made and never published, as v0.8.4, is no baseline); a stable tag
//!   checked against the newest stable version so served, prereleases skipped, the release
//!   type inferred and every finding failing the job; a prerelease checked against the newest
//!   prerelease so served under `--release-type minor`, its findings (exit 100) printed and
//!   the job green on them alone, any other failure red; a version crates.io already lists
//!   warned of; the tool's version ci.yml's; each of the two checks run again on wasm32 with
//!   ci.yml's Worker slice in ci.yml's form (`--cap-lints=warn`), a prerelease's exit the
//!   worse of the two, as ci.yml's step judges every pull request (#843).
//! - `package`: the lockfile resolved once, the package built twice from two fresh clones of
//!   the tagged commit with `--locked`, the two hashes compared and a difference failing the
//!   job; the SBOM by a pinned `cargo-cyclonedx` from the same lockfile; one artifact.
//! - `attest`: build provenance and an SBOM attestation over the package, under `id-token`
//!   and `attestations` write and nothing else written, behind every job that holds the
//!   publish (a version is signed only when it would publish).
//! - `publish`: behind all of them; the Rust version `package` built with installed; the
//!   recorded lockfile put in place and the package rebuilt and compared with the signed one
//!   before the registry token is asked for; every cargo command `--locked`; crates.io's
//!   `cksum` read back after the publish by the job `served`, beside the Release page, which
//!   attaches what was signed.
//!
//! The jobs' keys are pinned, and no step of them carries `if:`, `shell:`, `defaults:`,
//! `working-directory:` or `continue-on-error:` (a step skipped or run by another shell passes
//! every text rule while it judges nothing).
//!
//! Each rule is shown refusing a planted text. The base's `release.yml` fails every rule. Read
//! at the string level; no network, no environment.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::Path;
#[path = "support/action_pins.rs"]
mod action_pins;

fn workflow(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".github/workflows")
        .join(name);
    // An action's commit id and version are the workflow's alone (`support/action_pins.rs`).
    action_pins::masked(&fs::read_to_string(path).expect(name))
}

fn release() -> String {
    workflow("release.yml")
}

fn checks() -> String {
    workflow("release-checks.yml")
}

/// The keys of a job at four spaces, in order.
fn job_keys(job: &str) -> Vec<&str> {
    job.lines()
        .filter(|l| l.starts_with("    ") && !l.starts_with("     ") && !l[4..].starts_with('#'))
        .filter_map(|l| l[4..].split(':').next())
        .collect()
}

/// The keys each job of the supply chain holds, in order: a key added (`if:`, `defaults:`,
/// `continue-on-error:`, `env:`, `container:`) is refused by name.
const JOB_KEYS: [(&str, &str, &[&str]); 6] = [
    (
        "release-checks.yml",
        "tag",
        &[
            "name",
            "runs-on",
            "timeout-minutes",
            "permissions",
            "outputs",
            "steps",
        ],
    ),
    (
        "release-checks.yml",
        "semver",
        &[
            "name",
            "needs",
            "timeout-minutes",
            "runs-on",
            "permissions",
            "steps",
        ],
    ),
    (
        "release-checks.yml",
        "package",
        &[
            "name",
            "needs",
            "timeout-minutes",
            "runs-on",
            "permissions",
            "outputs",
            "steps",
        ],
    ),
    (
        "release.yml",
        "attest",
        &[
            "name",
            "needs",
            "runs-on",
            "timeout-minutes",
            "permissions",
            "steps",
        ],
    ),
    (
        "release.yml",
        "publish",
        &["name", "needs", "runs-on", "permissions", "steps"],
    ),
    (
        "release.yml",
        "served",
        &[
            "name",
            "needs",
            "runs-on",
            "timeout-minutes",
            "permissions",
            "steps",
        ],
    ),
];

/// A key no line of these jobs may carry: each makes a step, or the job, judge nothing while
/// its text passes every rule.
const SILENCERS: [&str; 5] = [
    "if:",
    "shell:",
    "defaults:",
    "working-directory:",
    "continue-on-error:",
];

fn key_errors(release: &str, checks: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (file, id, keys) in JOB_KEYS {
        let text = if file == "release.yml" {
            release
        } else {
            checks
        };
        let Some(body) = job(text, id) else {
            errors.push(format!("{file}: no `{id}` job"));
            continue;
        };
        if job_keys(body) != keys {
            errors.push(format!(
                "{file} {id}: its keys are {:?}, not {keys:?}",
                job_keys(body)
            ));
        }
        for line in lines(body) {
            let line = line.trim_start_matches("- ");
            if let Some(key) = SILENCERS.iter().find(|k| line.starts_with(**k)) {
                errors.push(format!("{file} {id}: a line carries `{key}`, which can make a step judge nothing: `{line}`"));
            }
        }
    }
    let top: Vec<&str> = checks
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with(' ') && !l.starts_with('#'))
        .filter_map(|l| l.split(':').next())
        .collect();
    if top != ["name", "on", "permissions", "env", "jobs"] {
        errors.push(format!(
            "release-checks.yml: its top-level keys are {top:?}, not name, on, permissions, env and jobs"
        ));
    }
    errors
}

/// A job's text: from its `  <id>:` line to the line before the next key at two spaces.
fn job<'a>(text: &'a str, id: &str) -> Option<&'a str> {
    let head = format!("\n  {id}:\n");
    let start = text.find(&head)? + 1;
    let rest = &text[start + head.len() - 1..];
    let end = rest
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .find(|&at| {
            let line = &rest[at..];
            line.len() > 2
                && line.starts_with("  ")
                && !line.starts_with("   ")
                && !line[2..].starts_with('#')
        })
        .unwrap_or(rest.len());
    Some(&text[start..start + head.len() - 1 + end])
}

fn needs(job: &str) -> Vec<String> {
    job.lines()
        .find_map(|l| l.strip_prefix("    needs: "))
        .map(|list| {
            list.trim()
                .trim_matches(|c| c == '[' || c == ']')
                .split(',')
                .map(|n| n.trim().to_owned())
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The lines of a job that are no comment, trimmed.
fn lines(job: &str) -> Vec<&str> {
    job.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn has(job: &str, line: &str) -> bool {
    lines(job).contains(&line)
}

fn absorbed(job: &str) -> bool {
    job.contains("continue-on-error")
        || job.contains("always()")
        || job.contains("failure()")
        || job.contains("cancelled()")
}

const INDEX_READ: &str = r#"curl -fsS --retry 3 --max-time 60 -o "$RUNNER_TEMP/index.jsonl" https://index.crates.io/bs/v-/bsv-rs"#;
const INDEX_CHECK: &str = r#"if ! grep -qxF '0.8.9' <<< "$listed"; then"#;
const PUBLISHED: &str = r#"published="$(jq -r 'select(.name == "bsv-rs" and (.yanked | not)) | .vers' "$RUNNER_TEMP/index.jsonl")""#;
const BETA_PATTERN: &str = "*-beta.*) pattern='v[0-9]*-beta.*' ;;";
const STABLE_PATTERN: &str = "*) pattern='v[0-9]*' ;;";
const WALK: &str = r#"for t in $(git tag --merged HEAD --list "$pattern" --sort=-v:refname); do"#;
const STABLE_SKIPS_PRERELEASES: &str = r#"if [[ "$TAG" != *-beta.* && "$t" == *-* ]]; then"#;
const SERVED_ONLY: &str = r#"if grep -qxF -- "${t#v}" <<< "$published"; then"#;
const ALREADY_LISTED: &str = r#"if grep -qxF -- "${TAG#v}" <<< "$listed"; then"#;
const NO_BASELINE: &str = r#"if [ -z "$baseline" ]; then"#;
const STABLE_CHECK: &str =
    r#"cargo semver-checks check-release --baseline-rev "$baseline" --all-features"#;
const BETA_CHECK: &str = r#"cargo semver-checks check-release --baseline-rev "$baseline" --all-features --release-type minor || status=$?"#;
const WASM_TARGET: &str = "rustup target add wasm32-unknown-unknown";
const WASM_FEATURES: &str = "WASM_FEATURES: auth,wallet,transaction,overlay,socketio,wasm";
const WASM_STABLE_CHECK: &str = r#"RUSTFLAGS=--cap-lints=warn cargo semver-checks check-release --baseline-rev "$baseline" --target wasm32-unknown-unknown --only-explicit-features --features "$WASM_FEATURES""#;
const WASM_BETA_CHECK: &str = r#"RUSTFLAGS=--cap-lints=warn cargo semver-checks check-release --baseline-rev "$baseline" --target wasm32-unknown-unknown --only-explicit-features --features "$WASM_FEATURES" --release-type minor || wasm=$?"#;
const WORSE_OF_TWO: &str = r#"if [ "$status" = 0 ] || { [ "$status" = 100 ] && [ "$wasm" != 0 ] && [ "$wasm" != 100 ]; }; then"#;

fn semver_errors(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(job) = job(text, "semver") else {
        return vec!["release-checks.yml: no `semver` job: nothing compares a tag's API with the previous version's before the publish".to_owned()];
    };
    if !needs(job).iter().any(|n| n == "tag") {
        errors.push("release-checks.yml semver: does not wait for `tag`".to_owned());
    }
    if absorbed(job) {
        errors.push("release-checks.yml semver: a failure of it is absorbed".to_owned());
    }
    if !has(job, "fetch-depth: 0") {
        errors.push("release-checks.yml semver: its checkout has no tags to walk".to_owned());
    }
    if !has(job, "tool: cargo-semver-checks@0.51.0") || !has(job, "toolchain: 1.95.0") {
        errors.push(
            "release-checks.yml semver: not ci.yml's tool (cargo-semver-checks 0.51.0 on Rust 1.95.0)"
                .to_owned(),
        );
    }
    if !has(job, "set -euo pipefail") {
        errors.push(
            "release-checks.yml semver: the check is not under `set -euo pipefail`".to_owned(),
        );
    }
    if !has(job, "TAG: ${{ needs.tag.outputs.tag }}") {
        errors.push("release-checks.yml semver: the tag judged is not the `tag` job's".to_owned());
    }
    // the baseline: the newest tag behind the commit whose version crates.io serves
    if job.contains("git describe") {
        errors.push("release-checks.yml semver: a baseline by `git describe` may name a tag that was never published".to_owned());
    }
    if !has(job, INDEX_READ)
        || !has(job, INDEX_CHECK)
        || !job
            .contains("re-run this job\"\n            exit 1\n          fi\n          published=")
    {
        errors.push("release-checks.yml semver: crates.io's index is not read, or an answer that does not list 0.8.9 is not refused".to_owned());
    }
    if !has(job, PUBLISHED) || !has(job, WALK) || !has(job, SERVED_ONLY) {
        errors.push("release-checks.yml semver: the baseline is not the newest tag behind the commit whose version crates.io serves, yanked excluded".to_owned());
    }
    if !has(job, NO_BASELINE)
        || !job.contains("names a version crates.io serves\"\n            exit 1\n")
    {
        errors.push(
            "release-checks.yml semver: no published baseline does not fail the job".to_owned(),
        );
    }
    if !has(job, STABLE_PATTERN) || !has(job, STABLE_SKIPS_PRERELEASES) {
        errors.push("release-checks.yml semver: a stable tag is not compared with the newest stable version served, prereleases skipped".to_owned());
    }
    let checks: Vec<&str> = lines(job)
        .into_iter()
        .filter(|l| l.contains("check-release"))
        .collect();
    if !checks.contains(&STABLE_CHECK) {
        errors.push("release-checks.yml semver: a stable tag's check is not the plain inferred `check-release`, whose every finding fails the job".to_owned());
    }
    if !has(job, BETA_PATTERN) || !checks.contains(&BETA_CHECK) {
        errors.push("release-checks.yml semver: a prerelease is not checked against the prerelease before it under `--release-type minor`".to_owned());
    }
    if !has(job, WASM_TARGET)
        || !has(job, WASM_FEATURES)
        || !checks.contains(&WASM_STABLE_CHECK)
        || !checks.contains(&WASM_BETA_CHECK)
    {
        errors.push("release-checks.yml semver: a tag's surface is not checked on wasm32 with ci.yml's Worker slice, in ci.yml's form".to_owned());
    }
    if !has(job, WORSE_OF_TWO) || !has(job, r#"status="$wasm""#) {
        errors.push(
            "release-checks.yml semver: a prerelease's exit is not the worse of the host's and wasm32's"
                .to_owned(),
        );
    }
    if checks.len() != 4 {
        errors.push(format!(
            "release-checks.yml semver: `check-release` runs {} times, not once per target per branch",
            checks.len()
        ));
    }
    if !has(job, r#"if [ "$status" = 100 ]; then"#) || !has(job, r#"exit "$status""#) {
        errors.push("release-checks.yml semver: a prerelease's failure other than a finding (exit 100) does not fail the job".to_owned());
    }
    if !has(job, ALREADY_LISTED)
        || !job.contains("::warning::bsv-rs ${TAG#v} is already on crates.io")
    {
        errors.push(
            "release-checks.yml semver: a version crates.io already lists is not warned of"
                .to_owned(),
        );
    }
    if job.contains("|| true") {
        errors.push("release-checks.yml semver: carries `|| true`".to_owned());
    }
    errors
}

/// The two released tag forms, as release.yml's `version` job writes them.
const TAG_FORMS: &str =
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.(0|[1-9][0-9]*))?$";

/// The `tag` job refuses what release.yml's `version` job refuses before a tag publishes: a
/// tag of neither released form, by the same expression, and one off the manifest's version.
fn tag_errors(release: &str, checks: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !release.contains(&format!(
        r#"if [[ "$GITHUB_REF_NAME" =~ {TAG_FORMS} ]]; then"#
    )) {
        errors.push(
            "release.yml version: the two tag forms are not the ones this test reads".to_owned(),
        );
    }
    let Some(job) = job(checks, "tag") else {
        return vec!["release-checks.yml: no `tag` job".to_owned()];
    };
    if !has(job, &format!(r#"if ! [[ "$tag" =~ {TAG_FORMS} ]]; then"#))
        || !job.contains("refuses any other form\"\n            exit 1\n")
    {
        errors.push("release-checks.yml tag: a tag of neither released form is not refused as release.yml refuses it".to_owned());
    }
    if !has(job, r#"if [ "$tag" != "v${version}" ]; then"#)
        || !job.contains("version ${version}\"\n            exit 1\n")
    {
        errors.push(
            "release-checks.yml tag: a tag off the manifest's version is not refused".to_owned(),
        );
    }
    if !has(job, "set -euo pipefail") {
        errors.push("release-checks.yml tag: the step is not under `set -euo pipefail`".to_owned());
    }
    errors
}

fn package_errors(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(job) = job(text, "package") else {
        return vec!["release-checks.yml: no `package` job: the package is not built twice, hashed or described before the publish".to_owned()];
    };
    if !needs(job).iter().any(|n| n == "tag") {
        errors.push("release-checks.yml package: does not wait for `tag`".to_owned());
    }
    if !has(job, "toolchain: ${{ steps.toolchain.outputs.version }}")
        || !has(
            job,
            r#"run: echo "version=$(rustc -V | cut -d' ' -f2)" >> "$GITHUB_OUTPUT""#,
        )
    {
        errors.push("release-checks.yml package: the Rust version it builds with is not its output `toolchain`, which the publish installs".to_owned());
    }
    if !has(
        job,
        r#"(cd "$RUNNER_TEMP/release" && sha256sum "${crate}" > crate.sha256)"#,
    ) || !has(job, "sha256sum -c crate.sha256")
        || job.find("> crate.sha256)") > job.find("cargo cyclonedx")
    {
        errors.push("release-checks.yml package: the package's sum is not written before the SBOM tool runs and checked after it".to_owned());
    }
    if absorbed(job)
        || lines(job).iter().any(|l| {
            (l.contains("cargo package") || l.contains("cargo cyclonedx")) && l.contains("||")
        })
    {
        errors.push("release-checks.yml package: a failure of it is absorbed".to_owned());
    }
    if !has(job, "cargo generate-lockfile")
        || !has(job, r#"cp Cargo.lock "$RUNNER_TEMP/release/Cargo.lock""#)
    {
        errors.push(
            "release-checks.yml package: the lockfile is not resolved once and kept".to_owned(),
        );
    }
    if !has(job, "for build in a b; do")
        || !has(
            job,
            r#"git clone --quiet --no-local --no-checkout "$GITHUB_WORKSPACE" "$RUNNER_TEMP/build-${build}""#,
        )
        || !has(
            job,
            r#"git -C "$RUNNER_TEMP/build-${build}" checkout --quiet --detach "$GITHUB_SHA""#,
        )
    {
        errors.push(
            "release-checks.yml package: the two builds are not fresh clones of the tagged commit"
                .to_owned(),
        );
    }
    let packages = lines(job)
        .iter()
        .filter(|l| l.contains("cargo package --locked --no-verify"))
        .count();
    if packages != 2 || job.contains("cargo package\n") {
        errors.push(format!(
            "release-checks.yml package: {packages} `cargo package --locked` builds, not two"
        ));
    }
    if !has(job, r#"if [ "$a" != "$b" ]; then"#)
        || !job.contains("is not reproducible\"\n            exit 1\n")
    {
        errors.push(
            "release-checks.yml package: two builds that differ do not fail the job".to_owned(),
        );
    }
    if !has(job, "tool: cargo-cyclonedx@0.5.9")
        || !lines(job).iter().any(|l| {
            l.starts_with(
                "cargo cyclonedx --format json --all-features --target all --spec-version 1.5",
            )
        })
    {
        errors.push("release-checks.yml package: no SBOM by the pinned cargo-cyclonedx over every feature and target".to_owned());
    }
    if !has(job, "name: release-package") || !has(job, "if-no-files-found: error") {
        errors.push(
            "release-checks.yml package: the package, lockfile and SBOM are not kept as `release-package`"
                .to_owned(),
        );
    }
    errors
}

/// Every job the publish waits for but `attest` itself: `attest` waits for them all.
const HELD_BY: [&str; 8] = [
    "version",
    "ci",
    "docs",
    "msrv",
    "features",
    "machete",
    "advisories",
    "checks",
];

fn attest_errors(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(job) = job(text, "attest") else {
        return vec![
            "release.yml: no `attest` job: the package and its SBOM are not signed".to_owned(),
        ];
    };
    if needs(job) != HELD_BY {
        errors.push(format!(
            "release.yml attest: waits for {:?}, not every job that holds the publish ({HELD_BY:?}): a version is signed only when it would publish",
            needs(job)
        ));
    }
    if absorbed(job) {
        errors.push("release.yml attest: a failure of it is absorbed".to_owned());
    }
    let permissions: Vec<&str> = job
        .lines()
        .skip_while(|l| *l != "    permissions:")
        .skip(1)
        .take_while(|l| l.starts_with("      "))
        // a permission's comment (what needs it, #1340) set aside
        .map(|l| l.split_once(" #").map_or(l, |(v, _)| v).trim())
        .collect();
    if permissions != ["contents: read", "id-token: write", "attestations: write"] {
        errors.push(format!(
            "release.yml attest: its permissions are {permissions:?}, not `contents: read`, `id-token: write` and `attestations: write` alone"
        ));
    }
    if !has(job, "uses: actions/attest-build-provenance@PINNED_COMMIT")
        || !has(job, "uses: actions/attest-sbom@PINNED_COMMIT")
    {
        errors.push(
            "release.yml attest: the provenance and SBOM attestations are not the pinned actions"
                .to_owned(),
        );
    }
    let subjects = lines(job)
        .iter()
        .filter(|l| **l == "subject-path: ${{ steps.names.outputs.crate }}")
        .count();
    if subjects != 2 || !has(job, "sbom-path: ${{ steps.names.outputs.sbom }}") {
        errors.push(
            "release.yml attest: the two attestations are not over the package, the SBOM's bound to it"
                .to_owned(),
        );
    }
    if !has(job, "sha256sum -c SHA256SUMS") {
        errors.push("release.yml attest: the sums are not checked before signing".to_owned());
    }
    errors
}

fn publish_errors(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(job) = job(text, "publish") else {
        return vec!["release.yml: no `publish` job".to_owned()];
    };
    let waits = needs(job);
    if !has(
        text,
        "uses: ./.github/workflows/release-checks.yml # zizmor: ignore[self-repository] a local path calls the workflow at this run's commit, the one form actionlint reads",
    )
        || !has(text, "tag: ${{ github.ref_name }}")
        || !self::job(text, "checks").is_some_and(|c| needs(c) == ["version"])
    {
        errors.push(
            "release.yml checks: release-checks.yml is not called on the tag, behind `version`"
                .to_owned(),
        );
    }
    for want in HELD_BY.iter().chain(&["attest"]) {
        if !waits.iter().any(|n| n == want) {
            errors.push(format!(
                "release.yml publish: does not wait for `{want}` (`needs:`)"
            ));
        }
    }
    if !has(job, "toolchain: ${{ needs.checks.outputs.toolchain }}") {
        errors.push(
            "release.yml publish: does not install the Rust version `package` built with"
                .to_owned(),
        );
    }
    let at = |needle: &str| job.find(needle);
    let compared = at("if [ \"$signed\" != \"$built\" ]; then");
    let token = at("rust-lang/crates-io-auth-action@");
    if !has(job, "cp \"$RUNNER_TEMP/release/Cargo.lock\" Cargo.lock")
        || !has(job, "cargo package --locked --no-verify")
        || compared.is_none()
        || !job.contains("nothing is published\"\n            exit 1\n")
    {
        errors.push("release.yml publish: the package it publishes is not rebuilt from the recorded lockfile and compared with the signed one".to_owned());
    }
    if compared.zip(token).is_none_or(|(c, t)| c > t) {
        errors.push("release.yml publish: the comparison with the signed package does not come before the registry token is asked for".to_owned());
    }
    if !has(job, "run: cargo publish --dry-run --locked")
        || !has(job, "run: cargo publish --locked")
    {
        errors.push(
            "release.yml publish: `cargo publish` does not read the recorded lockfile (`--locked`)"
                .to_owned(),
        );
    }
    let served = self::job(text, "served").unwrap_or_default();
    if job.contains("index.crates.io")
        || needs(served) != ["publish"]
        || !has(served, "name: release-package")
        || !has(served, "if curl -fsS --retry 3 --max-time 60 -o \"$RUNNER_TEMP/index.jsonl\" https://index.crates.io/bs/v-/bsv-rs; then")
        || !has(served, r#"if [ "$served" != "$signed" ]; then"#)
        || !served.contains("not the signed ${signed}\"\n                  exit 1\n")
    {
        errors.push("release.yml publish: crates.io's checksum is not read back and compared with the signed package after the publish, by a job of its own beside the page".to_owned());
    }
    if let Some(page) = self::job(text, "page") {
        if !page.contains("gh release upload \"$GITHUB_REF_NAME\" --repo \"$GITHUB_REPOSITORY\" --clobber ./*.crate ./*.cdx.json Cargo.lock SHA256SUMS ./*.sigstore.json") {
            errors.push("release.yml page: the Release does not carry the package, its SBOM, the lockfile, the sums and the two bundles".to_owned());
        }
    }
    errors
}

fn all_errors(release: &str, checks: &str) -> Vec<String> {
    let mut errors = semver_errors(checks);
    errors.extend(tag_errors(release, checks));
    errors.extend(package_errors(checks));
    errors.extend(attest_errors(release));
    errors.extend(publish_errors(release));
    errors.extend(key_errors(release, checks));
    errors
}

fn plant(text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        text.matches(from).count(),
        1,
        "the plant's text `{from}` is in the workflow once"
    );
    text.replacen(from, to, 1)
}

fn refused(errors: &[String], needle: &str) {
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "no `{needle}` in {errors:#?}"
    );
}

#[test]
fn a_tag_is_judged_against_the_previous_published_version_before_it_publishes_99() {
    let text = checks();
    assert_eq!(semver_errors(&text), Vec::<String>::new());
    let skip = format!("{STABLE_SKIPS_PRERELEASES}\n");
    let stable = format!("{STABLE_CHECK}\n");
    for (from, to, needle) in [
        (skip.as_str(), "if false; then\n", "prereleases skipped"),
        (
            stable.as_str(),
            "cargo semver-checks check-release --baseline-rev \"$baseline\" --all-features --release-type major\n",
            "plain inferred",
        ),
        ("--release-type minor || status=$?", "|| status=$?", "under `--release-type minor`"),
        ("              exit \"$status\"\n", "              exit 0\n", "other than a finding"),
        ("    needs: tag\n    timeout-minutes: 45\n", "    timeout-minutes: 45\n", "does not wait for `tag`"),
        ("tool: cargo-semver-checks@0.51.0", "tool: cargo-semver-checks@0.50.0", "not ci.yml's tool"),
        ("    timeout-minutes: 45\n", "    timeout-minutes: 45\n    continue-on-error: true\n", "absorbed"),
        // the baseline by `git describe`, which can name a tag never published (v0.8.4)
        (
            WALK,
            "for t in $(git describe --tags --abbrev=0 --match \"$pattern\" HEAD); do",
            "never published",
        ),
        // a yanked version taken as a baseline
        (" and (.yanked | not)", "", "yanked excluded"),
        // a tag taken whether or not crates.io serves it
        (SERVED_ONLY, "if true; then", "yanked excluded"),
        // an unreadable index read as an answer
        (INDEX_CHECK, "if false; then", "0.8.9 is not refused"),
        // a dispatch at a version already published reads green with no word of it
        (ALREADY_LISTED, "if false; then", "already lists is not warned of"),
        // no baseline found read as a pass
        (
            "names a version crates.io serves\"\n            exit 1\n",
            "names a version crates.io serves\"\n            exit 0\n",
            "no published baseline",
        ),
    ] {
        refused(&semver_errors(&plant(&text, from, to)), needle);
    }
}

/// The tag's gate checks what every pull request checked (#843): the wasm32 surface beside the
/// host's, with ci.yml's Worker slice and ci.yml's flags, and a prerelease's exit the worse of
/// the two. The base's `release-checks.yml` checked the host alone and fails here.
#[test]
fn a_tag_is_checked_on_wasm32_as_every_pull_request_is_843() {
    let text = checks();
    assert_eq!(semver_errors(&text), Vec::<String>::new());
    // the one slice: the tag's is ci.yml's semver step's
    let ci = workflow("ci.yml");
    assert!(
        has(&ci, WASM_FEATURES),
        "ci.yml's semver step carries the slice the tag's check reads"
    );
    for wasm_line in [WASM_STABLE_CHECK, WASM_BETA_CHECK] {
        let (_, from_the_tool) = wasm_line.split_once("semver-checks").unwrap();
        assert!(
            ci.contains(from_the_tool.trim_end_matches(" || wasm=$?")),
            "ci.yml runs the tool on wasm32 with the same arguments: {from_the_tool}"
        );
    }
    let stable = format!("{WASM_STABLE_CHECK}\n");
    let beta = format!("{WASM_BETA_CHECK}\n");
    for (from, to, needle) in [
        (stable.as_str(), "", "not checked on wasm32"),
        (beta.as_str(), "", "not checked on wasm32"),
        (WASM_TARGET, "true", "not checked on wasm32"),
        (
            WASM_FEATURES,
            "WASM_FEATURES: wallet,transaction,wasm",
            "not checked on wasm32",
        ),
        (
            "RUSTFLAGS=--cap-lints=warn cargo semver-checks check-release --baseline-rev \"$baseline\" --target wasm32-unknown-unknown --only-explicit-features --features \"$WASM_FEATURES\" --release-type minor",
            "cargo semver-checks check-release --baseline-rev \"$baseline\" --target wasm32-unknown-unknown --only-explicit-features --features \"$WASM_FEATURES\" --release-type minor",
            "not checked on wasm32",
        ),
        (WORSE_OF_TWO, "if false; then", "worse of the host's and wasm32's"),
    ] {
        refused(&semver_errors(&plant(&text, from, to)), needle);
    }
}

#[test]
fn the_dispatch_refuses_a_tag_the_publish_would_refuse_99() {
    let (release, checks) = (release(), checks());
    assert_eq!(tag_errors(&release, &checks), Vec::<String>::new());
    let form = format!(r#"if ! [[ "$tag" =~ {TAG_FORMS} ]]; then"#);
    for (from, to, needle) in [
        // the form check gone: `v0.9.0-rc.1` judged green
        (form.as_str(), "if false; then", "neither released form"),
        // a looser expression than release.yml's
        (
            form.as_str(),
            r#"if ! [[ "$tag" =~ ^v[0-9] ]]; then"#,
            "neither released form",
        ),
        (
            "refuses any other form\"\n            exit 1\n",
            "refuses any other form\"\n            exit 0\n",
            "neither released form",
        ),
        (
            r#"if [ "$tag" != "v${version}" ]; then"#,
            "if false; then",
            "off the manifest's version",
        ),
    ] {
        refused(&tag_errors(&release, &plant(&checks, from, to)), needle);
    }
    // release.yml's forms moved without this file's
    let moved = plant(
        &release,
        "(-beta\\.(0|[1-9][0-9]*))?$ ]]; then\n            echo \"tag ",
        "(-(beta|rc)\\.(0|[1-9][0-9]*))?$ ]]; then\n            echo \"tag ",
    );
    refused(&tag_errors(&moved, &checks), "not the ones this test reads");
}

#[test]
fn the_package_is_built_twice_from_one_lockfile_and_described_99() {
    let text = checks();
    assert_eq!(package_errors(&text), Vec::<String>::new());
    for (from, to, needle) in [
        ("          cargo generate-lockfile\n", "", "resolved once"),
        ("for build in a b; do", "for build in a; do", "fresh clones"),
        (
            "TZ=Pacific/Kiritimati CARGO_TARGET_DIR=\"$RUNNER_TEMP/target-b\" cargo package --locked --no-verify",
            "TZ=Pacific/Kiritimati CARGO_TARGET_DIR=\"$RUNNER_TEMP/target-b\" true",
            "not two",
        ),
        ("if [ \"$a\" != \"$b\" ]; then", "if false; then", "do not fail the job"),
        ("is not reproducible\"\n            exit 1\n", "is not reproducible\"\n            exit 0\n", "do not fail the job"),
        ("tool: cargo-cyclonedx@0.5.9", "tool: cargo-cyclonedx", "no SBOM"),
        ("          name: release-package\n          path: ${{ runner.temp }}/release/\n", "          name: other\n          path: ${{ runner.temp }}/release/\n", "kept as `release-package`"),
        ("      toolchain: ${{ steps.toolchain.outputs.version }}\n", "", "its output `toolchain`"),
        ("          sha256sum -c crate.sha256\n", "", "before the SBOM tool runs"),
    ] {
        refused(&package_errors(&plant(&text, from, to)), needle);
    }
}

#[test]
fn the_package_and_its_sbom_are_signed_before_the_publish_99() {
    let text = release();
    assert_eq!(attest_errors(&text), Vec::<String>::new());
    for (from, to, needle) in [
        ("      attestations: write # the two attestations, of the package and of its SBOM\n", "", "its permissions are"),
        (
            "      attestations: write # the two attestations, of the package and of its SBOM\n",
            "      attestations: write # the two attestations, of the package and of its SBOM\n      contents: write\n",
            "its permissions are",
        ),
        // signed before ci and the other gates are green
        (
            "    needs: [version, ci, docs, msrv, features, machete, advisories, checks]\n",
            "    needs: checks\n",
            "every job that holds the publish",
        ),
        (
            "uses: actions/attest-sbom@PINNED_COMMIT",
            "uses: actions/attest-sbom@v4",
            "pinned actions",
        ),
        (
            "          sbom-path: ${{ steps.names.outputs.sbom }}\n",
            "",
            "bound to it",
        ),
    ] {
        refused(&attest_errors(&plant(&text, from, to)), needle);
    }
}

#[test]
fn the_publish_ships_the_signed_bytes_and_reads_them_back_99() {
    let text = release();
    assert_eq!(publish_errors(&text), Vec::<String>::new());
    for (from, to, needle) in [
        (", checks, attest]\n", "]\n", "does not wait for `attest`"),
        (
            "    uses: ./.github/workflows/release-checks.yml #",
            "    uses: ./.github/workflows/docs.yml #",
            "release-checks.yml is not called",
        ),
        (
            "          toolchain: ${{ needs.checks.outputs.toolchain }}\n",
            "          toolchain: stable\n",
            "the Rust version `package` built with",
        ),
        (
            "          cp \"$RUNNER_TEMP/release/Cargo.lock\" Cargo.lock\n",
            "",
            "rebuilt from the recorded lockfile",
        ),
        (
            "          if [ \"$signed\" != \"$built\" ]; then\n",
            "          if false; then\n",
            "compared with the signed one",
        ),
        (
            "        run: cargo publish --locked\n",
            "        run: cargo publish\n",
            "`--locked`",
        ),
        (
            "                if [ \"$served\" != \"$signed\" ]; then\n",
            "                if false; then\n",
            "read back",
        ),
        // the read-back moved back into the publish job, where a red one holds the page
        (
            "  served:\n    name: crates.io serves the signed bytes\n    needs: publish\n",
            "  served:\n    name: crates.io serves the signed bytes\n    needs: page\n",
            "read back",
        ),
        (
            "--clobber ./*.crate ./*.cdx.json Cargo.lock SHA256SUMS ./*.sigstore.json",
            "--clobber ./*.crate",
            "the two bundles",
        ),
    ] {
        refused(&publish_errors(&plant(&text, from, to)), needle);
    }
    // the comparison moved after the token's exchange
    let compare_step = text
        .find("      # The package this job publishes is the one")
        .expect("the comparison step");
    let dry_run = text
        .find("      - name: Package dry run\n")
        .expect("dry run");
    let auth_end = text
        .find("        id: auth\n")
        .map(|at| at + "        id: auth\n".len())
        .expect("auth");
    let step = &text[compare_step..dry_run];
    let moved = format!(
        "{}{}{}\n{}",
        &text[..compare_step],
        &text[dry_run..auth_end],
        step.trim_end_matches('\n'),
        &text[auth_end..]
    );
    refused(&publish_errors(&moved), "before the registry token");
}

#[test]
fn a_key_that_can_make_a_job_judge_nothing_is_refused_99() {
    let (release, checks) = (release(), checks());
    assert_eq!(key_errors(&release, &checks), Vec::<String>::new());
    // a job-level `defaults:` whose shell runs nothing passes every text rule of the job
    let shell = plant(
        &checks,
        "    needs: tag\n    timeout-minutes: 45\n",
        "    needs: tag\n    timeout-minutes: 45\n    defaults:\n      run:\n        shell: \"true {0}\"\n",
    );
    refused(
        &key_errors(&release, &shell),
        "release-checks.yml semver: its keys are",
    );
    refused(&key_errors(&release, &shell), "`shell:`");
    // the comparison step skipped
    let skipped = plant(
        &checks,
        "      - name: Check the public API against the previous published version\n",
        "      - name: Check the public API against the previous published version\n        if: false\n",
    );
    refused(
        &key_errors(&release, &skipped),
        "release-checks.yml semver: a line carries `if:`",
    );
    // the publish's hash check skipped
    let unchecked = plant(
        &release,
        "      - name: The package to publish is the signed one\n",
        "      - name: The package to publish is the signed one\n        if: false\n",
    );
    refused(
        &key_errors(&unchecked, &checks),
        "release.yml publish: a line carries `if:`",
    );
    // another directory for the package's builds
    let elsewhere = plant(
        &checks,
        "      - name: Build the package twice and compare\n",
        "      - name: Build the package twice and compare\n        working-directory: /tmp\n",
    );
    refused(&key_errors(&release, &elsewhere), "`working-directory:`");
    // a workflow-level `defaults:` in release-checks.yml
    let top = plant(
        &checks,
        "\njobs:\n",
        "\ndefaults:\n  run:\n    shell: \"true {0}\"\n\njobs:\n",
    );
    refused(&key_errors(&release, &top), "top-level keys");
}

#[test]
fn the_base_release_has_none_of_the_four_99() {
    // the shape `release.yml` had before #99: no checks or attest job, a publish on a lockfile
    // resolved at that moment, and no release-checks.yml
    let text = release();
    let mut base = text.clone();
    for id in ["checks", "attest", "served"] {
        let block = job(&base, id).expect("job").to_owned();
        base = base.replacen(&block, "", 1);
    }
    let base = base.replacen(", checks, attest]\n", "]\n", 1).replacen(
        "run: cargo publish --locked\n",
        "run: cargo publish\n",
        1,
    );
    let errors = all_errors(&base, "");
    for needle in [
        "no `semver` job",
        "no `package` job",
        "no `attest` job",
        "does not wait for `checks`",
        "`--locked`",
    ] {
        refused(&errors, needle);
    }
    assert_eq!(all_errors(&text, &checks()), Vec::<String>::new());
}

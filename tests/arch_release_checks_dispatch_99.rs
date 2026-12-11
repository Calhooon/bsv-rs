//! The release checks run before a tag, by a door that cannot publish (#99).
//!
//! `semver` and `package` hold the publish of every version tag; a tag, once made, can be
//! neither moved nor deleted (RELEASING.md step 8), so the first run of those jobs must not be
//! a tag's. They live in `release-checks.yml`, which `release.yml` calls on a tag and which a
//! dispatch of `docs.yml` calls at the line's tip (`gh workflow run docs.yml --ref main`). GitHub
//! starts a dispatch only of a workflow that is on the default branch ("This event will only
//! trigger a workflow run if the workflow file exists on the default branch.", the
//! `workflow_dispatch` section of
//! <https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows>),
//! and `docs.yml` is there; a workflow it calls by `./` is "from the same commit as the caller
//! workflow" (<https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows>),
//! so the dispatch at a line runs that line's `release-checks.yml`.
//!
//! This file holds, read from the three workflows' text alone (no network, no environment):
//! `release-checks.yml` starts by `workflow_call` and `workflow_dispatch` alone; no job of it
//! asks any scope but `contents: read`, and no line names cargo's publish command, the registry's token
//! exchange, an attestation action, a Release, a secret or `id-token`; `release.yml`, where the
//! signing and the publish are, starts by a pushed `v*` tag alone; `docs.yml`'s job
//! `release-checks` calls the file on a dispatch alone, granting `contents: read`, and
//! `docs.yml` keeps its `workflow_dispatch`. Each rule is shown refusing a planted text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::Path;

fn workflow(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".github/workflows")
        .join(name);
    fs::read_to_string(path).expect(name)
}

/// The lines of a top-level block (`on:`, `jobs:`) up to the next top-level key, the key's line
/// read with its comment (a zizmor suppression, #1340) set aside, as YAML does.
fn block<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    text.lines()
        .skip_while(|l| l.split_once(" #").map_or(*l, |(v, _)| v) != format!("{key}:"))
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect()
}

/// The keys at two spaces of a top-level block.
fn keys<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    block(text, key)
        .into_iter()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .filter_map(|l| {
            l.trim()
                .strip_suffix(':')
                .or_else(|| l.trim().split(':').next())
        })
        .collect()
}

/// The text a door that cannot publish never carries.
const NEVER: [&str; 11] = [
    "id-token",
    "attestations",
    ": write",
    concat!("cargo", " publish"),
    "crates-io-auth-action",
    "attest-",
    "gh release",
    "secrets.",
    "secrets[",
    "toJSON(secrets",
    "CARGO_REGISTRY_TOKEN",
];

fn door_errors(checks: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if keys(checks, "on") != ["workflow_call", "workflow_dispatch"] {
        errors.push(format!(
            "release-checks.yml: its triggers are {:?}, not `workflow_call` and `workflow_dispatch` alone",
            keys(checks, "on")
        ));
    }
    for (n, line) in checks.lines().enumerate() {
        let code = line.split(" #").next().unwrap_or(line);
        if code.trim_start().starts_with('#') {
            continue;
        }
        if let Some(word) = NEVER.iter().find(|w| code.contains(**w)) {
            errors.push(format!(
                "release-checks.yml:{}: carries `{word}`; the door that runs before a tag can neither sign nor publish",
                n + 1
            ));
        } else if code
            .split_whitespace()
            .skip_while(|w| *w != "cargo")
            .any(|w| w == "publish")
        {
            errors.push(format!(
                "release-checks.yml:{}: carries cargo's publish command with words between; the door that runs before a tag can neither sign nor publish",
                n + 1
            ));
        }
    }
    let scopes: Vec<&str> = checks
        .lines()
        .filter(|l| {
            let t = l.trim();
            t.ends_with(": read") || t.ends_with(": write") || t.ends_with(": none")
        })
        .map(str::trim)
        .collect();
    if scopes.iter().any(|s| *s != "contents: read")
        || !checks.contains("\npermissions:\n  contents: read\n")
    {
        errors.push(format!(
            "release-checks.yml: its permissions are {scopes:?}, not `contents: read` alone"
        ));
    }
    errors
}

fn release_errors(release: &str) -> Vec<String> {
    if block(release, "on") == ["  push:", "    tags: ['v*']"] {
        Vec::new()
    } else {
        vec![format!(
            "release.yml: its triggers are {:?}, not a pushed `v*` tag alone: the signing and the publish start by a tag alone",
            block(release, "on")
        )]
    }
}

const DOCS_JOB: &str = "  release-checks:
    name: release checks
    if: github.event_name == 'workflow_dispatch'
    uses: ./.github/workflows/release-checks.yml # zizmor: ignore[self-repository] a local path calls the workflow at this run's commit, the one form actionlint reads
    permissions:
      contents: read
";

fn docs_errors(docs: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !keys(docs, "on").contains(&"workflow_dispatch") {
        errors.push(
            "docs.yml: no `workflow_dispatch`: the release checks have no door before a tag"
                .to_owned(),
        );
    }
    match docs.find("\n  release-checks:\n") {
        None => errors.push("docs.yml: no job `release-checks`".to_owned()),
        Some(at) => {
            let rest = &docs[at + 1..];
            let end = rest.find("\n\n").map_or(rest.len(), |e| e + 1);
            if rest[..end] != *DOCS_JOB {
                errors.push(format!(
                    "docs.yml: the job `release-checks` is not, byte for byte, a call of release-checks.yml on a dispatch alone granting `contents: read`: {:?}",
                    &rest[..end]
                ));
            }
        }
    }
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
fn the_release_checks_cannot_sign_or_publish_99() {
    let checks = workflow("release-checks.yml");
    assert_eq!(door_errors(&checks), Vec::<String>::new());
    let permissions = "    permissions:\n      contents: read\n    outputs:\n      tag:";
    for (from, to, needle) in [
        (permissions, "    permissions:\n      contents: read\n      id-token: write\n    outputs:\n      tag:", "`id-token`"),
        (permissions, "    permissions:\n      contents: write\n    outputs:\n      tag:", "`: write`"),
        (permissions, "    permissions:\n      contents: read\n      actions: read\n    outputs:\n      tag:", "not `contents: read` alone"),
        ("          cat SHA256SUMS\n", concat!("          cat SHA256SUMS\n          cargo", " publish --locked\n"), concat!("`cargo", " publish`")),
        (
            "      - name: Keep the package, the lockfile, the SBOM and their sums\n",
            "      - uses: actions/attest-build-provenance@PINNED_COMMIT\n      - name: Keep the package, the lockfile, the SBOM and their sums\n",
            "`attest-`",
        ),
        ("          cat SHA256SUMS\n", "          cat SHA256SUMS\n          gh release upload v1 x\n", "`gh release`"),
        ("        env:\n          TAG_INPUT:", "        env:\n          TOKEN: ${{ secrets.X }}\n          TAG_INPUT:", "`secrets.`"),
        ("        env:\n          TAG_INPUT:", "        env:\n          TOKEN: ${{ secrets['X'] }}\n          TAG_INPUT:", "`secrets[`"),
        ("        env:\n          TAG_INPUT:", "        env:\n          ALL: ${{ toJSON(secrets) }}\n          TAG_INPUT:", "`toJSON(secrets`"),
        ("          cat SHA256SUMS\n", concat!("          cat SHA256SUMS\n          cargo +stable", " publish --locked\n"), "with words between"),
        ("  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n    tags: ['v*']\n", "its triggers are"),
    ] {
        refused(&door_errors(&plant(&checks, from, to)), needle);
    }
}

#[test]
fn the_signing_and_the_publish_start_by_a_tag_alone_99() {
    let release = workflow("release.yml");
    assert_eq!(release_errors(&release), Vec::<String>::new());
    for to in [
        "  push:\n    tags: ['v*']\n  workflow_dispatch:\n",
        "  push:\n    tags: ['v*']\n    branches: [beta]\n",
        "  workflow_dispatch:\n",
    ] {
        refused(
            &release_errors(&plant(&release, "  push:\n    tags: ['v*']\n", to)),
            "not a pushed `v*` tag alone",
        );
    }
}

#[test]
fn a_dispatch_of_docs_runs_the_release_checks_at_a_lines_tip_99() {
    let docs = workflow("docs.yml");
    assert_eq!(docs_errors(&docs), Vec::<String>::new());
    for (from, to, needle) in [
        ("    if: github.event_name == 'workflow_dispatch'\n    uses: ./.github/workflows/release-checks.yml", "    uses: ./.github/workflows/release-checks.yml", "on a dispatch alone"),
        ("    permissions:\n      contents: read\n", "    permissions:\n      contents: read\n      id-token: write\n", "on a dispatch alone"),
        ("    uses: ./.github/workflows/release-checks.yml #", "    uses: ./.github/workflows/release.yml #", "on a dispatch alone"),
        ("  release-checks:\n", "  checks:\n", "no job `release-checks`"),
        ("on:\n  workflow_dispatch:\n", "on:\n", "no `workflow_dispatch`"),
    ] {
        refused(&docs_errors(&plant(&docs, from, to)), needle);
    }
}

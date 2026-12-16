//! Every job of every workflow that runs cargo denies warnings as `ci.yml` does (#792), or is
//! a row of [`ALLOWED`] with its reason.
//!
//! `ci.yml` sets `RUSTFLAGS: -Dwarnings` in its workflow-level `env:`, so a warning fails each of
//! its builds. A workflow that runs cargo without it lets a warning `ci.yml` refuses pass green
//! (the arm64 macOS leg did, until this test). A job denies warnings when its own `env:` sets
//! `RUSTFLAGS: -Dwarnings`, or sets no `RUSTFLAGS` and its workflow's `env:` sets it; a job runs
//! cargo when a line of its code calls `cargo` as a word (a comment is no code; `cargo-deny` and a
//! `.cargo` path are other words). A job that runs cargo only through a script it calls is not
//! read: `ci.yml`'s `sibling` and `sibling-run.yml`'s `raw` build the harness through
//! `sibling_harness.py`, which sets `RUSTFLAGS` empty for that build, and `ci.yml`'s
//! `dependent-check` runs cargo through `dependents.py` under `ci.yml`'s deny. An inline
//! `RUSTFLAGS=` before a command is a step's choice too. A step's own `RUSTFLAGS` is that step's
//! choice and is not read here. A row of [`ALLOWED`] that no longer names a job that runs cargo
//! without denying warnings is refused, so the list only shrinks with the tree.
//!
//! Read at the string level; no network, no environment. Each refusal is shown on a planted
//! text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/nightly_cap_rules.rs"]
mod rules;

use rules::*;

/// The value every job that runs cargo builds under, as `ci.yml`'s workflow-level `env:` writes it.
const DENY: &str = "RUSTFLAGS: -Dwarnings";

/// The jobs that run cargo and rightly do not deny warnings: `(workflow, job, reason)`.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "advisories.yml",
        "advisories",
        "cargo resolves a lockfile alone; cargo-deny reads it and builds nothing",
    ),
    (
        "ci.yml",
        "fuzz-corpus-shards",
        "the fuzz targets' verdicts on their corpus, built as the nightly builds them; the lint job judges the warnings",
    ),
    (
        "ci.yml",
        "tests-32-bit-shards",
        "the tests' verdicts on a 32-bit target; their warnings are the lint job's",
    ),
    (
        "docs.yml",
        "doc-error-numbers",
        "the doc suite on a dated nightly, judged by its error numbers, not its lints",
    ),
    (
        "features.yml",
        "tests-a8-numbers",
        "the tests' verdicts with the unstable feature on; ci.yml's Clippy judges its lints",
    ),
    (
        "features.yml",
        "tests-a8-read-in-place",
        "the tests' verdicts with the unstable feature on; ci.yml's Clippy judges its lints",
    ),
    (
        "features.yml",
        "tests-32-bit",
        "the tests' verdicts on a 32-bit target; their warnings are the lint job's",
    ),
    (
        "nightly.yml",
        "mutants",
        "a mutant's own warning would read as unviable, never as caught or missed",
    ),
    (
        "nightly.yml",
        "mutants-tail",
        "a mutant's own warning would read as unviable, never as caught or missed",
    ),
    (
        "nightly.yml",
        "source",
        "builds the pinned cargo-mutants tool and resolves a lockfile, no crate code",
    ),
    (
        "nightly.yml",
        "fuzz",
        "cargo-fuzz builds under the flags of its sanitizer; the lints are the lint job's",
    ),
    (
        "speed-guards.yml",
        "conformance",
        "the conformance verdicts of a speed change's two commits, the older one built by the \
         current stable; their lints are ci.yml's at each commit's own landing",
    ),
    (
        "speed-stage1.yml",
        "plan",
        "resolves the lockfile both commits are built with and builds nothing",
    ),
    (
        "speed-guards.yml",
        "fuzz",
        "cargo-fuzz builds under the flags of its sanitizer, as the nightly's fuzz job; the lints \
         are the lint job's",
    ),
    (
        "release-checks.yml",
        "package",
        "cargo package without verification and a bill of materials build no code",
    ),
    (
        "release-checks.yml",
        "semver",
        "cargo-semver-checks caps lints for its rustdoc builds; the lints are ci.yml's",
    ),
    (
        "release-checks.yml",
        "tag",
        "cargo metadata reads the manifest and builds nothing",
    ),
    (
        "release.yml",
        "version",
        "cargo metadata reads the manifest and builds nothing",
    ),
    (
        "release.yml",
        "advisories",
        "cargo resolves a lockfile alone; cargo-deny reads it and builds nothing",
    ),
    (
        "release.yml",
        "publish",
        "publishes the tree ci.yml judged in the same run under -Dwarnings",
    ),
];

/// A job's own `env:` members (the lines at six spaces under its `    env:`), trimmed.
fn job_env(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in lines {
        if line.starts_with("    ") && !line.starts_with("     ") {
            inside = line.trim_end() == "    env:";
        } else if inside && line.starts_with("      ") && !line.starts_with("       ") {
            out.push(line.trim().to_owned());
        }
    }
    out
}

/// A line of code calls `cargo` as a word.
fn runs_cargo(lines: &[&str]) -> bool {
    code(lines).iter().any(|line| {
        line.split(|c: char| c.is_whitespace() || "(;&|".contains(c))
            .any(|word| word == "cargo")
    })
}

/// The `RUSTFLAGS` member of a list of `env:` members, if any.
fn rustflags(members: &[String]) -> Option<&str> {
    members
        .iter()
        .find(|member| member.starts_with("RUSTFLAGS:"))
        .map(String::as_str)
}

/// The workflows read, and the refusals.
fn deny_errors(workflows: &[(String, String)]) -> (usize, Vec<String>) {
    let mut errors = Vec::new();
    let mut unlisted: Vec<(String, String)> = Vec::new();
    let mut read = 0;
    for (file, text) in workflows {
        let jobs = block(text, "jobs");
        if jobs.is_empty() {
            continue;
        }
        read += 1;
        let workflow_env: Vec<String> = block(text, "env").into_iter().map(|(k, _)| k).collect();
        for (job, lines) in &jobs {
            if !runs_cargo(lines) {
                continue;
            }
            let own = job_env(lines);
            let flags = rustflags(&own).or_else(|| rustflags(&workflow_env));
            if flags == Some(DENY) {
                continue;
            }
            unlisted.push((file.clone(), job.clone()));
            if !ALLOWED.iter().any(|(f, j, _)| f == file && j == job) {
                errors.push(format!(
                    "{file} {job}: runs cargo with RUSTFLAGS {flags:?}, not `{DENY}` at the workflow's or the job's level, so a warning ci.yml refuses passes here; deny it, or list the job in ALLOWED with its reason"
                ));
            }
        }
    }
    for (file, job, _) in ALLOWED {
        if !unlisted.iter().any(|(f, j)| f == file && j == job) {
            errors.push(format!(
                "ALLOWED: ({file}, {job}) names no job that runs cargo without denying warnings; remove the row"
            ));
        }
    }
    (read, errors)
}

#[test]
fn every_workflow_that_runs_cargo_denies_warnings_as_ci_does_792() {
    let all = workflows();
    let (read, errors) = deny_errors(&all);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the reader read every workflow that has jobs, and found ci.yml's own jobs denying
    assert_eq!(read, all.len(), "a workflow with no jobs was read as none");
    assert!(read >= 16, "only {read} workflows read");
    for (_, _, reason) in ALLOWED {
        assert_ne!(reason.trim(), "");
    }
}

#[test]
fn a_planted_workflow_that_lets_a_warning_pass_is_refused_792() {
    let refused = |planted: &[(String, String)], needle: &str| {
        let (_, errors) = deny_errors(planted);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "no `{needle}` in {errors:?}"
        );
    };
    let edit = |file: &str, from: &str, to: &str| {
        with(file, |text| {
            let planted = text.replacen(from, to, 1);
            assert_ne!(planted, text, "the plant `{from}` found nothing in {file}");
            planted
        })
    };
    // the leg's workflow env less its RUSTFLAGS
    refused(
        &edit("macos-arm64.yml", "  RUSTFLAGS: -Dwarnings\n", ""),
        "macos-arm64.yml suite: runs cargo",
    );
    // ci.yml's own, relaxed at the workflow's level
    refused(
        &edit(
            "ci.yml",
            "  RUSTFLAGS: -Dwarnings\n",
            "  RUSTFLAGS: -Awarnings\n",
        ),
        "ci.yml test: runs cargo",
    );
    // a job that overrides the workflow's value
    refused(
        &edit(
            "msrv.yml",
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    env:\n      RUSTFLAGS: \"\"\n",
        ),
        "msrv.yml",
    );
    // a new job of a workflow with no workflow-level deny
    refused(
        &edit(
            "weekly.yml",
            "\njobs:\n",
            "\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo build\n",
        ),
        "weekly.yml build: runs cargo",
    );
    // a row of ALLOWED that names nothing left: the leg's job denying is no reason to list it,
    // shown by the advisories job made to deny
    refused(
        &edit(
            "advisories.yml",
            "\njobs:\n",
            "\nenv:\n  RUSTFLAGS: -Dwarnings\n\njobs:\n",
        ),
        "ALLOWED: (advisories.yml, advisories) names no job",
    );
}

//! CI builds and tests the crate with the unstable `a8-read-in-place` on (#601, build step 5).
//!
//! The feature is off by default and outside `full`, so no consumer build compiles the
//! interpreter's in-place path. What keeps that path from rotting is held by two workflows and
//! pinned here, read at the string level, no network:
//!
//! - `features.yml`'s `tests-a8-read-in-place` job (a dispatch and every tag's run) runs the
//!   whole unit and integration suite with the feature and the test doors on, with the
//!   conformance corpus and the node's fixtures checked out at the commits `ci.yml` reads them
//!   at and asserted present before the run, and builds the two wasm32 slices of a pull request
//!   with the feature. It excludes no test.
//! - `ci.yml`, on every pull request, adds two commands to steps it already runs: Clippy on
//!   `full,a8-read-in-place` (the feature without the test doors `--all-features` turns on, so
//!   code only a test door reads is dead there and refused), and the combined wasm32 slice
//!   built with the feature. The whole with-flag suite is no required check.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;

const JOB: &str = "tests-a8-read-in-place";
const FEATURES: &str =
    "      A8_FEATURES: full,http,websocket,a8-read-in-place,internal-test-doors\n";
const SUITE: &str = "run: cargo test --features \"$A8_FEATURES\" --lib --tests --no-fail-fast";
const WASM_COMBINED: &str = "cargo build --lib --target wasm32-unknown-unknown --no-default-features --features \"auth,wallet,transaction,overlay,socketio,wasm,a8-read-in-place\"";
const WASM_FULL: &str = "cargo build --lib --target wasm32-unknown-unknown --no-default-features --features \"full,wasm,a8-read-in-place\"";
const PR_CLIPPY: &str =
    "cargo clippy --no-default-features --features \"full,a8-read-in-place\" -- -D warnings";
const PR_WASM: &str = "cargo build --lib --target wasm32-unknown-unknown --no-default-features --features \"$SLICE_FEATURES,a8-read-in-place\"";

/// The text of the step named `name`, to the next step of the file.
fn step<'a>(workflow: &'a str, name: &str) -> &'a str {
    let head = format!("      - name: {name}\n");
    let rest = workflow
        .split(&head)
        .nth(1)
        .unwrap_or_else(|| panic!("no step named `{name}`"));
    rest.split("\n      - ").next().unwrap_or(rest)
}

/// The text of the job `id`, to the next job of the file.
fn job<'a>(workflow: &'a str, id: &str) -> Option<&'a str> {
    let rest = workflow.split(&format!("\n  {id}:\n")).nth(1)?;
    let end = rest
        .match_indices("\n  ")
        .find(|(at, _)| {
            let line = rest[at + 1..].lines().next().unwrap_or("");
            line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':')
        })
        .map_or(rest.len(), |(at, _)| at);
    Some(&rest[..end])
}

/// Whether the step runs `line` as a command of its own (a comment naming it does not count).
fn runs(step: &str, line: &str) -> bool {
    // a command a step runs through `sets` (#1183) is the command
    step.lines()
        .any(|l| l.trim().strip_prefix("sets ").unwrap_or_else(|| l.trim()) == line)
}

/// The `ref:` of the checkout of `repository` in `text`.
fn checkout_ref<'a>(text: &'a str, repository: &str) -> &'a str {
    let rest = text
        .split(&format!("          repository: {repository}\n"))
        .nth(1)
        .unwrap_or_else(|| panic!("no checkout of `{repository}`"));
    rest.lines()
        .find_map(|l| l.trim().strip_prefix("ref: "))
        .unwrap_or_else(|| panic!("the checkout of `{repository}` names no ref"))
}

/// The `sparse-checkout: |` paths of the checkout of `repository` in `text`.
fn sparse_paths<'a>(text: &'a str, repository: &str) -> Vec<&'a str> {
    let rest = text
        .split(&format!("          repository: {repository}\n"))
        .nth(1)
        .unwrap_or_else(|| panic!("no checkout of `{repository}`"));
    let list = rest
        .split("          sparse-checkout: |\n")
        .nth(1)
        .unwrap_or_else(|| panic!("the checkout of `{repository}` lists no paths"));
    list.lines()
        .take_while(|l| l.starts_with("            /"))
        .map(str::trim)
        .collect()
}

fn ci() -> String {
    fs::read_to_string(".github/workflows/ci.yml").expect("read ci.yml")
}

fn features() -> String {
    fs::read_to_string(".github/workflows/features.yml").expect("read features.yml")
}

fn flag_job(features: &str) -> &str {
    job(features, JOB).expect(
        "features.yml has no `tests-a8-read-in-place` job: no run tests the whole suite with \
         the unstable feature on (#601)",
    )
}

#[test]
fn features_yml_runs_the_whole_suite_with_the_flag_601() {
    let features = features();
    let job = flag_job(&features);
    assert!(
        job.contains(FEATURES),
        "the job's feature set is the shipped one, the flag and the test doors"
    );
    assert!(
        runs(
            step(job, "Run the unit and integration tests with the flag"),
            SUITE
        ),
        "the job does not run the unit and integration tests with the flag on"
    );
    // The feature set is named once and read once: no step sets another for its own command.
    assert_eq!(
        job.matches("A8_FEATURES").count(),
        2,
        "the job names `A8_FEATURES` elsewhere than its own `env` and the suite's command"
    );
    // Nothing is excluded: every test that passes without the flag passes with it.
    for word in ["--skip", "--exclude", "--ignored", "continue-on-error"] {
        assert!(!job.contains(word), "the job carries `{word}`");
    }
    // The job is bounded: a test that hangs ends it, not the six-hour default.
    assert!(job.contains("    timeout-minutes: 90\n"));
    assert!(job.contains("          toolchain: stable\n") && !job.contains("nightly"));
    // The suite's own warnings are the lint job's: denied here, a warning would end the job
    // before a test ran. Only the wasm32 step denies them.
    assert!(job.contains("      RUSTFLAGS: \"\"\n"));
}

#[test]
fn the_with_flag_suite_reads_the_corpora_ci_yml_reads_601() {
    let features = features();
    let job = flag_job(&features);
    let ci = ci();
    for repository in ["bsv-blockchain/ts-stack", "bitcoin-sv/bitcoin-sv"] {
        assert_eq!(
            checkout_ref(job, repository),
            checkout_ref(&ci, repository),
            "the with-flag job reads `{repository}` at another commit than ci.yml's"
        );
    }
    // The node's files are the ones ci.yml checks out: a path added there is added here.
    assert_eq!(
        sparse_paths(job, "bitcoin-sv/bitcoin-sv"),
        sparse_paths(&ci, "bitcoin-sv/bitcoin-sv"),
        "the with-flag job checks out other files of the node than ci.yml's"
    );
    // The conformance files skip when the corpus is absent: its presence is asserted, and
    // before the tests run.
    let present = step(job, "The corpus and the node's fixtures are present");
    assert!(runs(present, "test -f \"$BSV_CONFORMANCE_DIR/META.json\""));
    assert!(runs(
        present,
        "test -f \"$BSV_NODE_DIR/src/test/data/script_tests.json\""
    ));
    assert!(
        job.find("fixtures are present") < job.find("Run the unit and integration tests"),
        "the presence check runs before the tests"
    );
}

#[test]
fn features_yml_builds_the_wasm32_slices_with_the_flag_601() {
    let features = features();
    let job = flag_job(&features);
    assert!(job.contains("          targets: wasm32-unknown-unknown\n"));
    let wasm = step(job, "Build the wasm32 slices with the flag");
    assert!(
        runs(wasm, WASM_COMBINED),
        "the combined slice with the flag"
    );
    assert!(runs(wasm, WASM_FULL), "`full,wasm` with the flag");
    // Warnings are refused in the build a consumer's Worker would make.
    assert!(wasm.contains("          RUSTFLAGS: -Dwarnings\n"));
}

#[test]
fn a_pull_request_builds_the_flag_without_the_test_doors_601() {
    let ci = ci();
    let lint = job(&ci, "lint").expect("ci.yml has a lint job");
    assert!(
        runs(step(lint, "Clippy"), PR_CLIPPY),
        "the Clippy step does not lint `full,a8-read-in-place`: `--all-features` turns the \
         test doors on, so code of the flag only a test door reads is seen by no step"
    );
    let checks = job(&ci, "checks").expect("ci.yml has a checks job");
    assert!(
        runs(step(checks, "wasm32 (combined)"), PR_WASM),
        "the `wasm32 (combined)` step does not build the combined slice with the flag"
    );
}

#[test]
fn the_flag_stays_off_by_default_and_the_whole_suite_is_no_required_check_601() {
    let manifest = fs::read_to_string("Cargo.toml").expect("read Cargo.toml");
    for list in ["default = [", "full = ["] {
        let line = manifest
            .lines()
            .find(|l| l.starts_with(list))
            .unwrap_or_else(|| panic!("Cargo.toml has no `{list}` line"));
        assert!(
            !line.contains("a8-read-in-place"),
            "`{list}` names the unstable feature: turning it on is a decision of its own"
        );
    }
    assert!(manifest.contains("\na8-read-in-place = [\"script\"]\n"));
    // ci.yml is the required set: the whole with-flag suite is features.yml's alone.
    let ci = ci();
    assert!(!ci.contains(JOB) && !ci.contains("A8_FEATURES"));
    // features.yml runs on a dispatch and when a tag's run calls it, nothing else.
    let features = features();
    let on = features
        .split("\non:\n")
        .nth(1)
        .and_then(|rest| rest.split("\n\n").next())
        .expect("features.yml has an `on:` block");
    let events: Vec<&str> = on
        .lines()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .collect();
    assert_eq!(events, ["  workflow_dispatch:", "  workflow_call:"]);
}

#[test]
fn the_reader_refuses_a_step_that_only_mentions_the_command_601() {
    let planted = format!(
        "\n  lint:\n    steps:\n      - name: Clippy\n        run: |\n          # {PR_CLIPPY}\n          \
         echo {PR_CLIPPY}\n      - name: next\n          {PR_CLIPPY}\n"
    );
    let lint = job(&planted, "lint").expect("the planted job");
    assert!(!runs(step(lint, "Clippy"), PR_CLIPPY));
}

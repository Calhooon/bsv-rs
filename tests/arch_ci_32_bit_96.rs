//! The wasm32 target is built whole on every event, and the tests run on a 32-bit target (#96).
//!
//! Two things a workflow holds and this file pins, read at the string level, no network:
//!
//! - `ci.yml`'s `wasm32 (combined)` step, a step of the required `checks` job, builds
//!   `full,wasm` for `wasm32-unknown-unknown` beside the combined slice: `storage`, `registry`,
//!   `kvstore` and `identity` (with `compat` and `totp`) are in no consumer slice, so until this
//!   line only a dispatch of `msrv.yml` built them for wasm32.
//! - `features.yml`'s `tests-32-bit` job runs the unit and integration tests on
//!   `i686-unknown-linux-gnu` under `full`, asserts the target's pointer width before it runs,
//!   and excludes a test only by name with its reason, the name part of no other function's
//!   name and an empty line of the table adding no `--skip`. It is no required check: `ci.yml`
//!   does not name it. Built for a 32-bit target, this file also holds that its `usize` is 32
//!   bits wide.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::Path;

const FULL_WASM: &str = "cargo build --lib --target wasm32-unknown-unknown --no-default-features --features \"full,wasm\"";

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
    step.lines().any(|l| l.trim() == line)
}

/// The exclusion table of the job's run step: `(test name, reason)` per line.
fn excluded(job: &str) -> Vec<(String, String)> {
    let table = job
        .split("<<'TABLE'\n")
        .nth(1)
        .expect("the run step holds its exclusions in a TABLE here-document");
    let table = table
        .split("\n          TABLE\n")
        .next()
        .expect("the table ends");
    table
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let (name, reason) = l.split_once('#').unwrap_or((l, ""));
            (name.trim().to_owned(), reason.trim().to_owned())
        })
        .collect()
}

/// The names of the functions declared under `dir` (`fn <name>(` or `fn <name><`), each
/// once a declaration.
fn declared_names(dir: &Path, names: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            declared_names(&path, names);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for rest in text.split("fn ").skip(1) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && rest[name.len()..].starts_with(['(', '<']) {
                    names.push(name);
                }
            }
        }
    }
}

/// Whether a file under `dir` declares `fn <name>(`.
fn declared(dir: &Path, needle: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            declared(&path, needle)
        } else {
            path.extension().is_some_and(|e| e == "rs")
                && fs::read_to_string(&path).is_ok_and(|text| text.contains(needle))
        }
    })
}

fn ci() -> String {
    fs::read_to_string(".github/workflows/ci.yml").expect("read ci.yml")
}

fn features() -> String {
    fs::read_to_string(".github/workflows/features.yml").expect("read features.yml")
}

#[test]
fn every_event_builds_full_for_wasm32_in_the_checks_job_96() {
    let ci = ci();
    let checks = job(&ci, "checks").expect("ci.yml has a checks job");
    let wasm = step(checks, "wasm32 (combined)");
    assert!(
        runs(wasm, FULL_WASM),
        "the `wasm32 (combined)` step of `checks` does not run `{FULL_WASM}`: storage, \
         registry, kvstore and identity are built for wasm32 by no step of a pull request (#96)"
    );
    // The step is one of the verdicts the job's last step requires, so a red build fails it.
    assert!(checks.contains("${{ steps.wasm32.outcome }} wasm32 (combined)"));
    assert!(wasm.contains("        id: wasm32\n"));
    assert!(
        !wasm.contains("continue-on-error"),
        "the step must fail the job"
    );
}

#[test]
fn the_reader_refuses_a_step_that_only_mentions_the_build_96() {
    let planted = format!(
        "\n  checks:\n    steps:\n      - name: wasm32 (combined)\n        id: wasm32\n        \
         run: |\n          # {FULL_WASM}\n          echo {FULL_WASM}\n      - name: next\n"
    );
    let checks = job(&planted, "checks").expect("the planted job");
    assert!(!runs(step(checks, "wasm32 (combined)"), FULL_WASM));
}

#[test]
fn features_yml_runs_the_tests_on_a_32_bit_target_96() {
    let features = features();
    let job = job(&features, "tests-32-bit").expect(
        "features.yml has no `tests-32-bit` job: no test of this repository runs on a 32-bit \
         target (#96)",
    );
    assert!(job.contains("      TARGET_32: i686-unknown-linux-gnu\n"));
    assert!(job.contains("          targets: i686-unknown-linux-gnu\n"));
    // A stable toolchain: nothing here needs a nightly.
    assert!(job.contains("          toolchain: stable\n"));
    // The job is bounded: a test that hangs ends it, not the six-hour default.
    assert!(
        job.contains("    timeout-minutes: 90\n"),
        "the 32-bit job carries its 90-minute bound"
    );
    assert!(!job.contains("nightly"));
    // The width is asserted on the target the tests run on, before they run.
    let width = step(job, "The target's pointers are 32 bits wide");
    assert!(runs(
        width,
        "run: rustc --print cfg --target \"$TARGET_32\" | grep -Fx 'target_pointer_width=\"32\"'"
    ));
    let run = step(job, "Run the unit and integration tests on 32 bits");
    assert!(
        runs(
            run,
            "cargo test --target \"$TARGET_32\" --features full --lib --tests --no-fail-fast -- \"${skips[@]}\""
        ),
        "the job's run step does not run the unit and integration tests on the 32-bit target"
    );
    assert!(job.find("pointers are 32 bits wide") < job.find("Run the unit and integration"));
    assert!(
        !job.contains("continue-on-error"),
        "a failing test must fail the job"
    );
}

#[test]
fn a_test_is_excluded_from_the_32_bit_run_only_by_name_with_its_reason_96() {
    let features = features();
    let job = job(&features, "tests-32-bit").expect("the tests-32-bit job");
    let table = excluded(job);
    let mut seen = std::collections::BTreeSet::new();
    for (name, reason) in &table {
        assert!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "`{name}` is not one test's name (a pattern or a path excludes more than it says)"
        );
        assert!(
            reason.len() >= 40,
            "`{name}` is excluded from the 32-bit run without a reason"
        );
        assert!(seen.insert(name), "`{name}` is excluded twice");
        let needle = format!("fn {name}(");
        assert!(
            declared(Path::new("tests"), &needle) || declared(Path::new("src"), &needle),
            "`{name}` is excluded from the 32-bit run and no test of that name exists"
        );
    }
    // libtest's `--skip` matches a part of a name: an excluded name must be part of no other
    // function's name, or its line excludes that test too.
    let mut names = Vec::new();
    declared_names(Path::new("tests"), &mut names);
    declared_names(Path::new("src"), &mut names);
    for (name, _) in &table {
        let wider: Vec<&String> = names
            .iter()
            .filter(|other| *other != name && other.contains(name.as_str()))
            .collect();
        assert!(
            wider.is_empty(),
            "`{name}` is part of {wider:?}, so its `--skip` excludes more than it names"
        );
    }
    // Every `--skip` the run passes comes from the table: no exclusion outside it.
    let run = step(job, "Run the unit and integration tests on 32 bits");
    assert_eq!(run.matches("--skip").count(), 1, "one `--skip`, the loop's");
    assert!(!run.contains("--exclude") && !run.contains("--ignored"));
    // An empty line of the table must hand libtest no `--skip ""`, which skips every test.
    assert!(
        runs(
            run,
            "if [ -n \"$name\" ]; then skips+=(--skip \"$name\"); fi"
        ),
        "the loop must drop an empty line: `--skip \"\"` skips every test and passes"
    );
}

#[test]
fn the_name_reader_finds_every_declaration_96() {
    let dir = std::env::temp_dir().join(format!("arch-ci-32-bit-96-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("a scratch folder");
    fs::write(
        dir.join("a.rs"),
        "fn one_test() {}\nasync fn two_tests<T>() {}\n// fn three_tests, a word\nlet f = fn_ptr;\n",
    )
    .expect("a scratch file");
    let mut names = Vec::new();
    declared_names(&dir, &mut names);
    fs::remove_dir_all(&dir).expect("the scratch folder removed");
    assert_eq!(names, ["one_test", "two_tests"]);
}

/// The binaries the job runs are the target's: a `usize` of 32 bits (compiled only there).
#[cfg(target_pointer_width = "32")]
#[test]
fn this_binary_runs_with_a_32_bit_usize_96() {
    assert_eq!(usize::BITS, 32);
}

#[test]
fn the_table_reader_reads_names_and_reasons_96() {
    let planted =
        "run: |\n          excluded=$(sed <<'TABLE'\n          one_test  # a reason\n          \
                   bare_test\n          TABLE\n          )\n";
    assert_eq!(
        excluded(planted),
        [
            ("one_test".to_owned(), "a reason".to_owned()),
            ("bare_test".to_owned(), String::new())
        ]
    );
}

#[test]
fn the_32_bit_run_is_no_required_check_96() {
    // ci.yml is the required set; the 32-bit run joins it only after it has been green on the
    // line, by a change that edits this test with it.
    let ci = ci();
    assert!(!ci.contains("i686") && !ci.contains("tests-32-bit"));
    // It runs where features.yml runs: on a dispatch and when a tag's run calls it.
    let features = features();
    assert_eq!(triggers(&features), ["workflow_dispatch", "workflow_call"]);
}

/// The events of a workflow's `on:` block, in order: its keys at two spaces.
fn triggers(workflow: &str) -> Vec<&str> {
    let block = workflow
        .split("\non:\n")
        .nth(1)
        .expect("an `on:` block")
        .split("\n\n")
        .next()
        .unwrap_or_default();
    block
        .lines()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .map(|l| l.trim().trim_end_matches(':'))
        .collect()
}

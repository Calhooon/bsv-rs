//! The wasm32 target is built whole on every event, and the tests run on a 32-bit target (#96).
//!
//! Three things the workflows hold and this file pins, read at the string level, no network:
//!
//! - `ci.yml`'s `wasm32 (combined)` step, a step of the required `checks` job, builds
//!   `full,wasm` for `wasm32-unknown-unknown` beside the combined slice: `storage`, `registry`,
//!   `kvstore` and `identity` (with `compat` and `totp`) are in no consumer slice, so until this
//!   line only a dispatch of `msrv.yml` built them for wasm32.
//! - `features.yml`'s `tests-32-bit` job runs the unit and integration tests on
//!   `i686-unknown-linux-gnu` under `full`, asserts the target's pointer width before it runs,
//!   and excludes a test only by name with its reason, in the one table both 32-bit jobs read
//!   (`.github/tests-32-bit-excluded.txt`), the name part of no other function's name and an
//!   empty line of the table adding no `--skip`.
//! - `ci.yml` names the target in its job `tests-32-bit-shards` alone: three shards that run
//!   under nextest the targets the Test Suite's plan reaches under `full`, a third each, on a
//!   pull request, a group of the merge queue, a push to `main` and the scheduled run on `main`,
//!   reading the same table; their one context `tests (32-bit, affected)` is red unless every
//!   shard passed and is a required check of `main` (`REQUIRED_ON_MAIN`), while the whole run
//!   of `features.yml` is none.
//!
//! Built for a 32-bit target, this file also holds that its `usize` is 32 bits wide.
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

/// The one table of the tests excluded on 32 bits, read by both 32-bit jobs.
const TABLE: &str = ".github/tests-32-bit-excluded.txt";

/// The exclusion table's lines: `(test name, reason)` per line, a comment line and an empty one
/// none.
fn excluded(table: &str) -> Vec<(String, String)> {
    table
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| {
            let (name, reason) = l.split_once('#').unwrap_or((l, ""));
            (name.trim().to_owned(), reason.trim().to_owned())
        })
        .collect()
}

/// The loop both jobs read the table by: its lines less comments and empty ones, each a `--skip`.
const READS_TABLE: &str = "done < <(sed -e 's/[[:space:]]*#.*$//' -e '/^[[:space:]]*$/d' .github/tests-32-bit-excluded.txt)";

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
    let table =
        excluded(&fs::read_to_string(TABLE).expect("the table of tests excluded on 32 bits"));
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
    assert!(
        runs(run, READS_TABLE),
        "features.yml's 32-bit run does not read {TABLE}"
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
    let planted = "# a comment line\none_test  # a reason\n\nbare_test\n";
    assert_eq!(
        excluded(planted),
        [
            ("one_test".to_owned(), "a reason".to_owned()),
            ("bare_test".to_owned(), String::new())
        ]
    );
}

/// A job of ci.yml: from its key to the next line at two spaces.
fn ci_job<'a>(ci: &'a str, id: &str) -> Option<&'a str> {
    let start = ci.find(&format!("\n  {id}:\n"))? + 1;
    let rest = &ci[start..];
    let end = rest
        .match_indices('\n')
        .map(|(i, _)| i + 1)
        .find(|&i| rest[i..].starts_with("  ") && !rest[i..].starts_with("   "))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The run of the reached tests on 32 bits, each shard's: nextest over the reached targets
/// under `full`, the shard's part of their tests by the hash of each test's name, every test
/// the one table excludes skipped.
const SHARD_RUN: &str = "cargo nextest run --target \"$TARGET_32\" --features full $TARGETS --partition \"hash:$SHARD/3\" --no-fail-fast --cargo-verbose -- \"${skips[@]}\"";

/// The refusals of ci.yml's 32-bit lines: every line that names the target is in the shards'
/// job, which runs the reached targets under `full` less the one table's tests and builds no
/// release and runs no ignored row (those are features.yml's alone), every one of its steps
/// after the plan conditioned on the plan's answer alone; the one context, named as GitHub
/// reports it, is green only when every shard is; and neither job may pass on a failure.
fn ci_32_bit_refusals(ci: &str) -> Vec<String> {
    let Some(shards) = ci_job(ci, "tests-32-bit-shards") else {
        return vec!["ci.yml has no job `tests-32-bit-shards`".to_owned()];
    };
    let Some(gate) = ci_job(ci, "tests-32-bit-affected") else {
        return vec!["ci.yml has no job `tests-32-bit-affected`".to_owned()];
    };
    let mut errors = Vec::new();
    if !gate.contains("\n    name: tests (32-bit, affected)\n") {
        errors.push("the job is not named `tests (32-bit, affected)`".to_owned());
    }
    for word in ["i686", "TARGET_32"] {
        if ci.matches(word).count() != shards.matches(word).count() {
            errors.push(format!("ci.yml names `{word}` outside the shards' job"));
        }
    }
    if shards.contains("--release") || shards.contains("--ignored") {
        errors.push("the job builds a release or runs an ignored row".to_owned());
    }
    if !shards.contains("\n        shard: [1, 2, 3]\n") || !runs(shards, SHARD_RUN) {
        errors.push(
            "the shards do not run the reached targets under `full`, a third each".to_owned(),
        );
    }
    if !runs(shards, READS_TABLE) {
        errors.push(format!("the shards do not read {TABLE}"));
    }
    for (id, job) in [
        ("tests-32-bit-shards", shards),
        ("tests-32-bit-affected", gate),
    ] {
        if job.contains("continue-on-error") {
            errors.push(format!("`{id}` carries continue-on-error"));
        }
    }
    // every step after the plan runs on the plan's answer, exactly; `Nothing to run` on its
    // negation: a condition that is never true would run nothing and pass
    let after_plan = shards.split("\n      - name: ").skip(2);
    for step in after_plan {
        let name = step.lines().next().unwrap_or("");
        let wanted = if name.starts_with("Nothing to run") {
            "        if: steps.reach.outputs.run != 'true'\n"
        } else {
            "        if: steps.reach.outputs.run == 'true'\n"
        };
        if !step.contains(wanted) {
            errors.push(format!(
                "the shards' step `{name}` does not run on the plan's answer"
            ));
        }
    }
    if !gate.contains("    needs: [tests-32-bit-shards]\n")
        || !gate.contains("          SHARDS: ${{ needs.tests-32-bit-shards.result }}\n")
        || !runs(gate, "if [ \"$SHARDS\" != success ]; then")
        || !gate.contains("            exit 1\n")
        || !gate.contains("    if: always() && (")
    {
        errors.push("the one context is not red when a shard is not green".to_owned());
    }
    errors
}

/// Whether the required set's list (`REQUIRED_ON_MAIN`, read from its file's text) names the one
/// context of the affected 32-bit run.
fn required_names_the_affected_run(required: &str) -> Result<(), &'static str> {
    let list = required
        .split_once("const REQUIRED_ON_MAIN: &[&str] = &[")
        .and_then(|(_, rest)| rest.split_once("];"))
        .map(|(list, _)| list)
        .ok_or("no REQUIRED_ON_MAIN")?;
    if list.contains("    \"tests (32-bit, affected)\",\n") {
        Ok(())
    } else {
        Err("REQUIRED_ON_MAIN does not name `tests (32-bit, affected)`")
    }
}

#[test]
fn the_affected_32_bit_run_is_a_required_check_and_the_whole_run_is_not_96() {
    // ci.yml's required set holds the 32-bit run of the tests a change reaches since it was
    // green on the line: a pull request and a group of the merge queue run them on the target,
    // and a push to main and the scheduled run run them whole (the job `tests-32-bit-affected`
    // reports the one context, `tests (32-bit, affected)`, an entry of `REQUIRED_ON_MAIN` in
    // tests/arch_ci_pr_runs_the_required_set.rs, and reads the shards of `tests-32-bit-shards`,
    // a row of its `BESIDE_THE_SET` and `PUSH_SEEDS`)
    assert_eq!(ci_32_bit_refusals(&ci()), Vec::<String>::new());
    let required = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/arch_ci_pr_runs_the_required_set.rs"),
    )
    .expect("the required set's test");
    assert_eq!(required_names_the_affected_run(&required), Ok(()));
    assert_eq!(
        required_names_the_affected_run(&required.replacen(
            "    \"tests (32-bit, affected)\",\n",
            "",
            1
        )),
        Err("REQUIRED_ON_MAIN does not name `tests (32-bit, affected)`")
    );
    // The whole suite on the target is features.yml's, no required check:
    // It runs where features.yml runs: on a dispatch and when a tag's run calls it.
    let features = features();
    assert_eq!(triggers(&features), ["workflow_dispatch", "workflow_call"]);
}

#[test]
fn a_32_bit_line_outside_the_affected_job_or_a_release_row_in_it_is_refused_96() {
    let ci = ci();
    let outside = ci.replacen(
        "  lint:\n    name: lint\n",
        "  lint:\n    name: lint\n    env:\n      T: i686-unknown-linux-gnu\n",
        1,
    );
    assert_eq!(
        ci_32_bit_refusals(&outside),
        ["ci.yml names `i686` outside the shards' job"]
    );
    let release = ci.replacen(
        "--features full $TARGETS --partition",
        "--release --features full $TARGETS --partition",
        1,
    );
    assert_eq!(
        ci_32_bit_refusals(&release),
        [
            "the job builds a release or runs an ignored row",
            "the shards do not run the reached targets under `full`, a third each"
        ]
    );
    let gone = ci.replacen("  tests-32-bit-affected:\n", "  tests-32-bit-gone:\n", 1);
    assert_eq!(
        ci_32_bit_refusals(&gone),
        ["ci.yml has no job `tests-32-bit-affected`"]
    );
}

/// The ways a red 32-bit run could still pass, each planted and refused.
#[test]
fn a_32_bit_run_that_cannot_fail_is_refused_96() {
    let ci = ci();
    let shards = ci_job(&ci, "tests-32-bit-shards")
        .expect("the shards")
        .to_owned();
    let gate = ci_job(&ci, "tests-32-bit-affected")
        .expect("the gate")
        .to_owned();
    let in_shards = |from: &str, to: &str| {
        assert!(shards.contains(from), "{from}");
        ci.replacen(&shards, &shards.replacen(from, to, 1), 1)
    };
    let in_gate = |from: &str, to: &str| {
        assert!(gate.contains(from), "{from}");
        ci.replacen(&gate, &gate.replacen(from, to, 1), 1)
    };
    let soft = in_shards(
        "    timeout-minutes: 45\n",
        "    timeout-minutes: 45\n    continue-on-error: true\n",
    );
    assert_eq!(
        ci_32_bit_refusals(&soft),
        ["`tests-32-bit-shards` carries continue-on-error"]
    );
    let soft_gate = in_gate(
        "    timeout-minutes: 5\n",
        "    timeout-minutes: 5\n    continue-on-error: true\n",
    );
    assert_eq!(
        ci_32_bit_refusals(&soft_gate),
        ["`tests-32-bit-affected` carries continue-on-error"]
    );
    let dead = in_shards(
        "      - name: Run the reached tests on 32 bits\n        if: steps.reach.outputs.run == 'true'\n",
        "      - name: Run the reached tests on 32 bits\n        if: steps.reach.outputs.run == 'yes'\n",
    );
    assert_eq!(
        ci_32_bit_refusals(&dead),
        ["the shards' step `Run the reached tests on 32 bits` does not run on the plan's answer"]
    );
    let blind = in_gate(
        "if [ \"$SHARDS\" != success ]; then",
        "if [ \"$SHARDS\" = failure ]; then",
    );
    assert_eq!(
        ci_32_bit_refusals(&blind),
        ["the one context is not red when a shard is not green"]
    );
    let skipped = in_gate("    if: always() && (", "    if: success() && (");
    assert_eq!(
        ci_32_bit_refusals(&skipped),
        ["the one context is not red when a shard is not green"]
    );
    let untabled = in_shards(READS_TABLE, "done < <(true)");
    assert_eq!(
        ci_32_bit_refusals(&untabled),
        [format!("the shards do not read {TABLE}")]
    );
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

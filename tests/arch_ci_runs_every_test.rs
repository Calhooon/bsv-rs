//! CI runs every integration test binary: by a whole-suite step, or apart on purpose (#146).
//!
//! The Test Suite once enumerated its binaries by hand and drifted to 34 of
//! 73 files. This guard reads `.github/workflows/ci.yml`, `Cargo.toml` and
//! the top-level `tests/*.rs` (and, for [`surface_refusals`] alone, one line of
//! `public_surface.py`; no network, no environment) and refuses, naming the
//! file, any binary no step runs.
//!
//! Since cut 4 (#667) a pull request runs the binaries its changed files reach
//! (`.github/scripts/affected_tests.py`): the whole-suite step runs under the
//! plan's `whole` flag, which the plan sets on every run that is not a pull
//! request and on a pull request labeled `full-suite` (the landing run), and the
//! reached step runs beside a check that the reached set lies within the whole.
//! [`reached_refusals`] pins that shape.
//!
//! Since speed loop three (#672) the whole-suite step names `--test '*'`, cargo's glob over the
//! integration binaries, so the lib's unit tests run once (the unit step's), and the named and
//! doc steps build on one feature set, so they share one library build (since #601 step 3 a
//! second lib run on the shipped feature set beside an `internal-test-doors` one, the unit
//! tests judged on the crate a consumer builds too). [`shared_build_refusals`] pins both, and [`dependency_profile_refusals`] the dependencies' opt-level in the test profile
//! (a step writing the cargo home's configuration from a name rust-cache hashes into its key).
//!
//! Not held: the workflow's top-level `env:` and `defaults:`, and the steps that are actions
//! (`uses:`) with their inputs.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

/// Files CI runs apart from the whole suite on purpose: (file, reason, step).
/// The step is the `--test` name that must run it on a feature set that
/// compiles it. Nothing else belongs here: a file CI does not run is a
/// finding, not an entry.
const RUN_APART: &[(&str, &str, &str)] = &[
    (
        "memory_profiling",
        "dhat-profiling installs a global allocator; its step runs it alone, nextest giving each test a process of its own and RUST_TEST_THREADS=1 on the step keeping libtest single-threaded",
        "memory_profiling",
    ),
    (
        "wire_tracing_sink",
        "the `tracing` feature is a diagnostics sink outside `full` (#212); its step adds it",
        "wire_tracing_sink",
    ),
    (
        "script_read_in_place_peak_601",
        "gated on `internal-test-doors`, outside the house features; dhat installs a global allocator, so the memory step runs it",
        "script_read_in_place_peak_601",
    ),
    (
        "script_read_in_place_differential_601",
        "gated on `internal-test-doors`, outside the house features; the all-features tracing step runs it",
        "script_read_in_place_differential_601",
    ),
];

/// The feature set CLAUDE.md's numbers and the lanes' gates use.
const HOUSE_FEATURES: &str = "full,http,websocket";

/// One `cargo test` or `cargo nextest run` invocation of ci.yml.
#[derive(Debug)]
struct Step {
    line: usize,
    whole_suite: bool,
    named: Vec<String>,
    features: BTreeSet<String>,
    /// The step's `if:`, when it has one.
    condition: Option<String>,
    /// Its binaries come from the plan (a `$VARIABLE` among its words): the reached set.
    reached: bool,
    /// It runs the lib's unit target: `--lib`, `--tests`, `--all-targets`, or no selector.
    lib: bool,
    /// It runs the doc tests (`--doc`).
    doc: bool,
}

/// Splits a shell line into words, keeping a double-quoted span whole.
fn words(command: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in command.chars() {
        match c {
            '"' | '\'' if quote.is_none() => quote = Some(c),
            c if quote == Some(c) => quote = None,
            c if c.is_whitespace() && quote.is_none() => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// `[features]` of Cargo.toml: each feature and the features it enables
/// (`dep:` and `crate/feature` entries are dependencies, not features).
fn feature_table(manifest: &str) -> Vec<(String, Vec<String>)> {
    let mut table = Vec::new();
    let mut in_features = false;
    let mut pending = String::new();
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') && pending.is_empty() {
            in_features = line == "[features]";
            continue;
        }
        if !in_features || line.is_empty() {
            continue;
        }
        pending.push_str(line);
        pending.push(' ');
        if pending.matches('[').count() > pending.matches(']').count() {
            continue;
        }
        let entry = std::mem::take(&mut pending);
        let (name, value) = entry.split_once('=').expect("a feature is name = [...]");
        let enables = value
            .split(['[', ']', ','])
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| !s.is_empty() && !s.contains(':') && !s.contains('/'))
            .map(str::to_owned)
            .collect();
        table.push((name.trim().to_owned(), enables));
    }
    table
}

/// The features a step enables: its flags, closed over the table.
fn resolve(
    table: &[(String, Vec<String>)],
    asked: &[String],
    all: bool,
    default: bool,
) -> BTreeSet<String> {
    let mut todo: Vec<String> = if all {
        table.iter().map(|(name, _)| name.clone()).collect()
    } else {
        asked.to_vec()
    };
    if default {
        todo.push("default".to_owned());
    }
    let mut on = BTreeSet::new();
    while let Some(feature) = todo.pop() {
        if on.insert(feature.clone()) {
            if let Some((_, enables)) = table.iter().find(|(name, _)| *name == feature) {
                todo.extend(enables.iter().cloned());
            }
        }
    }
    on
}

/// Every `cargo test` or `cargo nextest run` of this crate in ci.yml. A
/// `--manifest-path` run tests
/// another crate (`tools/bench-compare`) and is not a step of this one.
fn steps(ci: &str, table: &[(String, Vec<String>)]) -> Vec<Step> {
    let lines: Vec<&str> = ci.lines().collect();
    let mut out = Vec::new();
    let mut at = 0;
    let mut condition = None;
    while at < lines.len() {
        let number = at + 1;
        let trimmed = lines[at].trim();
        if trimmed.starts_with("- ") {
            condition = None;
        }
        if let Some(test) = trimmed.strip_prefix("if:") {
            condition = Some(test.trim().to_owned());
        }
        let mut command = trimmed.to_owned();
        while command.ends_with('\\') && at + 1 < lines.len() {
            command.pop();
            at += 1;
            command.push(' ');
            command.push_str(lines[at].trim());
        }
        at += 1;
        if command.starts_with('#') {
            continue;
        }
        // `cargo nextest run` takes `cargo test`'s target selectors and
        // features (speed round 1); either is a step of this crate.
        let Some(rest) = ["cargo test", "cargo nextest run"]
            .iter()
            .find_map(|run| command.find(run).map(|at| &command[at + run.len()..]))
        else {
            continue;
        };
        let words = words(rest);
        let words: Vec<&str> = words
            .iter()
            .map(String::as_str)
            .take_while(|w| *w != "--" && *w != "&&" && *w != ";" && *w != "|")
            .collect();
        if words.iter().any(|w| w.starts_with("--manifest-path")) {
            continue;
        }
        let (mut named, mut asked) = (Vec::new(), Vec::new());
        let (mut all, mut default, mut tests, mut selector) = (false, true, false, false);
        let (mut lib, mut doc) = (false, false);
        // the four shards' shares together are every integration binary, as the glob is
        // (`arch_ci_integration_shards.rs` holds the step that shares them out)
        let mut glob = words.contains(&"$SHARD_TESTS");
        let reached = !glob && words.iter().any(|w| w.starts_with('$'));
        let mut i = 0;
        while i < words.len() {
            let (flag, inline) = match words[i].split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_owned())),
                None => (words[i], None),
            };
            let mut value = || {
                inline.clone().or_else(|| {
                    i += 1;
                    words.get(i).map(|w| (*w).to_owned())
                })
            };
            match flag {
                // `--test '*'` is cargo's glob over every integration binary, the lib not
                // among them (#672)
                "--test" => match value().expect("--test takes a name") {
                    name if name == "*" => glob = true,
                    name => named.push(name),
                },
                "--features" | "-F" => asked.extend(
                    value()
                        .expect("--features takes a list")
                        .split([',', ' '])
                        .filter(|f| !f.is_empty())
                        .map(str::to_owned),
                ),
                "--all-features" => all = true,
                "--no-default-features" => default = false,
                "--tests" | "--all-targets" => (tests, lib) = (true, true),
                "--lib" => (selector, lib) = (true, true),
                "--doc" => (selector, doc) = (true, true),
                "--bins" | "--bin" | "--examples" | "--example" | "--benches" | "--bench" => {
                    selector = true;
                }
                _ => {}
            }
            i += 1;
        }
        // `--tests` builds every integration binary; so does a bare
        // `cargo test` with no target selector. A `--test <name>` alongside
        // is read as a named run, the brief's narrower form.
        let whole_suite = named.is_empty() && !reached && (tests || glob || !selector);
        let lib = lib || (named.is_empty() && !reached && !glob && !selector);
        out.push(Step {
            line: number,
            whole_suite,
            named,
            features: resolve(table, &asked, all, default),
            condition: condition.clone(),
            reached,
            lib,
            doc,
        });
    }
    out
}

/// The file-level `#![cfg(...)]` predicates of a test file, joined.
fn file_gates(source: &str) -> Vec<String> {
    let mut gates = Vec::new();
    let mut lines = source.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if !line.starts_with("#![cfg(") {
            continue;
        }
        let mut gate = line.to_owned();
        while gate.matches('(').count() > gate.matches(')').count() {
            match lines.next() {
                Some(next) => gate.push_str(next.trim()),
                None => break,
            }
        }
        let inner = gate
            .trim_start_matches("#![cfg(")
            .trim_end_matches(']')
            .strip_suffix(')')
            .unwrap_or_default();
        gates.push(inner.to_owned());
    }
    gates
}

/// Evaluates a cfg predicate on a feature set. `None` for a predicate this
/// guard cannot decide (a target, an OS): the file is a finding, never a pass.
fn evaluate(predicate: &str, on: &BTreeSet<String>) -> Option<bool> {
    let p = predicate.trim();
    if let Some(name) = p.strip_prefix("feature") {
        let name = name.trim().strip_prefix('=')?.trim().trim_matches('"');
        return Some(on.contains(name));
    }
    let (head, rest) = p.split_once('(')?;
    let body = rest.strip_suffix(')')?;
    let mut args = Vec::new();
    let (mut depth, mut from) = (0usize, 0);
    for (at, c) in body.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                args.push(&body[from..at]);
                from = at + 1;
            }
            _ => {}
        }
    }
    args.push(&body[from..]);
    let args: Vec<&str> = args.into_iter().filter(|a| !a.trim().is_empty()).collect();
    let values = args
        .iter()
        .map(|a| evaluate(a, on))
        .collect::<Option<Vec<bool>>>()?;
    match head.trim() {
        "all" => Some(values.iter().all(|v| *v)),
        "any" => Some(values.iter().any(|v| *v)),
        "not" if values.len() == 1 => Some(!values[0]),
        _ => None,
    }
}

/// Whether a file compiles to a test binary with tests under a feature set.
fn compiles(gates: &[String], on: &BTreeSet<String>) -> Option<bool> {
    gates
        .iter()
        .map(|g| evaluate(g, on))
        .collect::<Option<Vec<bool>>>()
        .map(|v| v.iter().all(|b| *b))
}

/// The guard on its inputs: every refusal, one line each, naming the file.
fn refusals(ci: &str, manifest: &str, files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    if manifest.contains("[[test]]") || manifest.contains("autotests") {
        errors.push(
            "Cargo.toml declares [[test]] or autotests: tests/*.rs is no longer the binary list; extend this guard".to_owned(),
        );
    }
    let table = feature_table(manifest);
    let steps = steps(ci, &table);
    let names: BTreeSet<&str> = files.iter().map(|(name, _)| name.as_str()).collect();

    for (name, source) in files {
        let gates = file_gates(source);
        let mut covered = false;
        for step in steps.iter().filter(|s| s.whole_suite) {
            match compiles(&gates, &step.features) {
                Some(true) => covered = true,
                Some(false) => {}
                None => errors.push(format!(
                    "tests/{name}.rs: a cfg gate this guard cannot decide ({}); a target-gated binary may run on no runner",
                    gates.join(" && ")
                )),
            }
        }
        let apart = RUN_APART.iter().find(|(file, _, _)| file == name);
        match (covered, apart) {
            (true, None) => {}
            (true, Some(_)) => errors.push(format!(
                "tests/{name}.rs: allowlisted as run apart, but a whole-suite step already runs it; remove the entry"
            )),
            (false, Some((_, _, step_name))) => {
                let run = steps.iter().any(|s| {
                    s.named.iter().any(|n| n == step_name)
                        && compiles(&gates, &s.features) == Some(true)
                });
                if !run {
                    errors.push(format!(
                        "tests/{name}.rs: allowlisted as run apart by `--test {step_name}`, but no ci.yml step runs that on a feature set that compiles it"
                    ));
                }
            }
            (false, None) => errors.push(format!(
                "tests/{name}.rs: no whole-suite step of ci.yml runs it (gate: {}); a `cargo test --features \"{HOUSE_FEATURES}\" --tests` step covers every file the house's features compile",
                if gates.is_empty() { "none".to_owned() } else { gates.join(" && ") }
            )),
        }
    }
    for (file, _, _) in RUN_APART {
        if !names.contains(file) {
            errors.push(format!(
                "tests/{file}.rs: allowlisted as run apart, but the file does not exist"
            ));
        }
    }
    for step in &steps {
        for name in &step.named {
            match files.iter().find(|(file, _)| file == name) {
                None => errors.push(format!(
                    "ci.yml:{}: `--test {name}` names no file under tests/; a renamed file leaves a dead step",
                    step.line
                )),
                Some((_, source)) => {
                    if compiles(&file_gates(source), &step.features) != Some(true) {
                        errors.push(format!(
                            "ci.yml:{}: `--test {name}` runs on features that compile tests/{name}.rs to no tests",
                            step.line
                        ));
                    }
                }
            }
        }
    }
    errors
}

/// The Test Suite's two parts, each a job of its own: the unit and doc tests' `test` and the
/// integration tests' `test-integration`; the context is their verdict's, `test-verdict`.
const SUITE_PARTS: [&str; 2] = ["test", "test-integration"];

/// The lines of each of [`SUITE_PARTS`], 1-based and half open; the whole text once when the
/// text has neither (a fixture of steps alone).
fn suite_spans(ci: &str) -> Vec<(usize, usize)> {
    let spans: Vec<(usize, usize)> = SUITE_PARTS
        .iter()
        .filter_map(|part| job_span(ci, part))
        .collect();
    if spans.is_empty() {
        vec![(1, ci.lines().count() + 1)]
    } else {
        spans
    }
}

/// `ci` with `from` replaced once inside the job `part` (asserting it is there).
fn in_part(ci: &str, part: &str, from: &str, to: &str) -> String {
    let job = job_text(ci, part).expect("the part");
    assert!(job.contains(from), "`{from}` is not in the job `{part}`");
    let at = ci.find(job).expect("the job's text");
    format!(
        "{}{}{}",
        &ci[..at],
        job.replacen(from, to, 1),
        &ci[at + job.len()..]
    )
}

/// Whether line `number` stands in one of `spans`.
fn within(spans: &[(usize, usize)], number: usize) -> bool {
    spans
        .iter()
        .any(|(from, to)| (*from..*to).contains(&number))
}

/// The lines of the job `id`, 1-based and half open (`  <id>:` to the next job), or `None`.
fn job_span(ci: &str, id: &str) -> Option<(usize, usize)> {
    let lines: Vec<&str> = ci.lines().collect();
    let head = format!("  {id}:");
    let start = lines.iter().position(|l| *l == head)?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| {
            l.len() > 3
                && l.starts_with("  ")
                && !l.starts_with("   ")
                && l.trim_end().ends_with(':')
        })
        .map_or(lines.len(), |at| start + 1 + at);
    Some((start + 1, end + 1))
}

/// The plan's condition on the whole-suite step, and the reached step's.
const WHOLE: &str = "steps.plan.outputs.whole == 'true'";
const REACHED: &str = "steps.plan.outputs.whole != 'true'";

/// The cut-4 shape (#667): every test step runs on a push, a dispatch and a tag's call, and on
/// a pull request labeled `full-suite`; a pull request otherwise runs the reached set beside
/// the subset check. Each refusal one line.
fn reached_refusals(ci: &str, table: &[(String, Vec<String>)]) -> Vec<String> {
    let mut errors = Vec::new();
    let spans = suite_spans(ci);
    let found: Vec<Step> = steps(ci, table)
        .into_iter()
        .filter(|s| within(&spans, s.line))
        .collect();
    let mut flags = BTreeSet::new();
    for step in &found {
        let Some(condition) = &step.condition else {
            continue;
        };
        if step.reached {
            if !condition.starts_with(REACHED) {
                errors.push(format!(
                    "ci.yml:{}: the reached step runs under `{condition}`, not `{REACHED} && ...`",
                    step.line
                ));
            }
            continue;
        }
        // a step of a part of the matrix names it after the flag; the parts are held, each step
        // with its own, by `arch_ci_unit_parts.rs`
        let flag = condition
            .split_once(" && (matrix.part == '")
            .map_or(condition.as_str(), |(flag, _)| flag)
            .strip_prefix("steps.plan.outputs.")
            .and_then(|rest| rest.strip_suffix(" == 'true'"))
            .filter(|flag| flag.chars().all(|c| c.is_ascii_lowercase()));
        match flag {
            Some(flag) => {
                flags.insert(flag.to_owned());
            }
            None => errors.push(format!(
                "ci.yml:{}: a test step under `{condition}`; a test step runs always or under a plan flag (`steps.plan.outputs.<flag> == 'true'`)",
                step.line
            )),
        }
        if step.whole_suite && condition != WHOLE {
            errors.push(format!(
                "ci.yml:{}: the whole-suite step runs under `{condition}`, not `{WHOLE}`",
                step.line
            ));
        }
    }
    let whole_steps = found.iter().filter(|s| s.whole_suite).count();
    let reached_steps = found.iter().filter(|s| s.reached).count();
    if reached_steps > 0 && whole_steps == 0 {
        errors.push(
            "ci.yml: a reached step and no whole-suite step: a landing runs a subset".to_owned(),
        );
    }
    if flags.is_empty() && reached_steps == 0 {
        return errors;
    }
    // the plan's path for every run that is not a pull request: every flag true
    let push_path = ci
        .lines()
        .find(|line| line.contains("whole=true") && line.contains(">> \"$GITHUB_OUTPUT\""));
    match push_path {
        None => errors.push(
            "ci.yml: no plan line writes whole=true to GITHUB_OUTPUT for a run that is not a pull request".to_owned(),
        ),
        Some(line) => {
            for flag in &flags {
                if !line.split_whitespace().any(|w| w == format!("{flag}=true")) {
                    errors.push(format!(
                        "ci.yml: the plan's whole path does not set {flag}=true: a push skips that step"
                    ));
                }
            }
        }
    }
    for (needle, why) in [
        (
            "if [ \"$EVENT\" != pull_request ]; then",
            "the plan's whole path keyed on the event",
        ),
        (
            "gh api \"repos/$REPOSITORY/pulls/$PR\"",
            "the label read live through the API",
        ),
        (
            "*\",full-suite,\"*",
            "the full-suite label selecting the whole suite",
        ),
        (
            "affected_tests.py check",
            "the check that the reached set lies within the whole",
        ),
    ] {
        if !ci.contains(needle) {
            errors.push(format!("ci.yml: no `{needle}` ({why})"));
        }
    }
    if ci
        .lines()
        .take_while(|l| !l.starts_with("jobs:"))
        .any(|l| l.contains("labeled"))
    {
        errors.push(
            "ci.yml: a `labeled` trigger: a label starts a second run; the job reads the label live".to_owned(),
        );
    }
    errors
}

/// What lets a step end green past a failed command: a status absorbed by the
/// job or a step, the shell told not to stop, or a command's status replaced.
const ABSORBS: [&str; 5] = [
    "continue-on-error",
    "set +e",
    "|| true",
    "|| :",
    "|| exit 0",
];

/// The text of a job of `ci` (`  <id>:` to the next job), or `None`.
fn job_text<'a>(ci: &'a str, id: &str) -> Option<&'a str> {
    let at = ci.find(&format!("\n  {id}:\n"))? + 1;
    let rest = &ci[at..];
    let end = rest
        .match_indices('\n')
        .map(|(i, _)| i + 1)
        .find(|&i| {
            let line = rest[i..].lines().next().unwrap_or_default();
            line.len() > 3
                && line.starts_with("  ")
                && !line.starts_with("   ")
                && line.trim_end().ends_with(':')
        })
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// The job reporting the context `Test Suite (<os>, <rust>)`, whole: it runs whenever the two
/// parts it needs ran (neither carries a condition), needs both, carries their matrix so each
/// cell keeps its name, and its one step fails unless each need's result is exactly `success`,
/// the form of `tests (32-bit, affected)`.
const SUITE_VERDICT_JOB: &str = "test-verdict";
const SUITE_VERDICT: &str = r#"  test-verdict:
    name: Test Suite
    needs: [test, test-integration]
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {}
    strategy:
      fail-fast: false
      max-parallel: 6
      matrix:
        os: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '["ubuntu-latest", "macos-15-intel", "windows-latest"]' || '["ubuntu-latest"]') }}
        rust: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '["stable", "beta"]' || '["stable"]') }}
    steps:
      - name: Both parts passed
        env:
          UNITS: ${{ needs.test.result }}
          INTEGRATION: ${{ needs.test-integration.result }}
        run: |
          echo "unit and doc tests: $UNITS; integration tests: $INTEGRATION"
          if [ "$UNITS" != success ] || [ "$INTEGRATION" != success ]; then
            echo "::error::a part of the Test Suite did not pass: unit and doc tests $UNITS, integration tests $INTEGRATION"
            exit 1
          fi"#;

/// Each part's test commands, in its order: every `cargo test` and `cargo nextest run` line of
/// the job, its feature list and flags as written. A step dropped, moved to the other part or
/// run on another feature set is a refusal.
const SUITE_PART_RUNS: [(&str, &[&str]); 2] = [
    (
        "test",
        &[
            "cargo nextest run --lib --all-features --no-fail-fast --cargo-verbose",
            "cargo nextest run --lib --features \"full,http,websocket\" --no-fail-fast --cargo-verbose",
            "cargo nextest run --test memory_profiling --test script_read_in_place_peak_601 --all-features --no-fail-fast --cargo-verbose",
            "cargo nextest run --all-features --test wire_tracing_sink --test wire_error_frames --test fixtures_replay --test script_read_in_place_differential_601 --no-fail-fast --cargo-verbose",
            "cargo test --doc --all-features",
        ],
    ),
    (
        "test-integration",
        &[
            "cargo nextest run --features \"full,http,websocket\" $SHARD_TESTS --no-fail-fast --cargo-verbose",
            "cargo nextest run --features \"full,http,websocket\" $REACHED_TESTS --no-fail-fast --cargo-verbose",
        ],
    ),
];

/// The plan step of each of [`SUITE_PARTS`], whole, the form #1785 gave the plans of the 32-bit,
/// feature-set and Windows runs: its `whole`, `build`, `lib`, `doc`, `memory`, `tracing`,
/// `reached` and `tests` outputs are what every test step of the part is taken on, so a line
/// added to it (an `exit 0` on one event's branch, a flag written `false`, a branch given another
/// event's plan, a `|| true`), a condition on it or a failure let through would end the part
/// green with its tests unrun, and the verdict with it. Both parts hold this one text.
const SUITE_PLAN_STEP: &str = r#"      - name: Plan the targets the change reaches
        id: plan
        shell: bash
        env:
          GH_TOKEN: ${{ github.token }}
          EVENT: ${{ github.event_name }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}
          PR: ${{ github.event.pull_request.number }}
          REPOSITORY: ${{ github.repository }}
        run: |
          set -euo pipefail
          if [ "$EVENT" != pull_request ] && [ "$EVENT" != merge_group ]; then
            echo "a $EVENT run: the whole suite"
            printf '%s\n' whole=true build=true lib=true doc=true memory=true tracing=true >> "$GITHUB_OUTPUT"
            exit 0
          fi
          plan="$RUNNER_TEMP/affected.json"
          echo "file=$plan" >> "$GITHUB_OUTPUT"
          # a group of the merge queue: the rule of the other plan steps over the group's own
          # diff (its base fetched beside the two commits checked out; a fetch that fails leaves
          # a diff the plan cannot read, and that plans the whole suite)
          if [ "$EVENT" = merge_group ]; then
            git fetch --quiet --no-tags --depth=1 origin "$GROUP_BASE" || echo "the group's base was not fetched"
            runs=$(grep -o -- '--test [a-z0-9_]*' .github/workflows/ci.yml | awk '{print $2}' | sort -u | paste -sd, -)
            python3 -B .github/scripts/affected_tests.py plan --group "$GROUP_BASE" "$GROUP_HEAD" --runs "$runs" --output "$plan"
            exit 0
          fi
          # read live at the job's start; a failed read fails the job, never a narrower run
          labels=$(gh api "repos/$REPOSITORY/pulls/$PR" --jq '[.labels[].name] | join(",")')
          echo "labels: ${labels:-none}"
          if [[ ",$labels," == *",full-suite,"* ]]; then
            python3 -B .github/scripts/affected_tests.py plan --whole "the full-suite label: the landing run" --output "$plan"
          else
            python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --output "$plan"
          fi
"#;

/// The own keys of each of [`SUITE_PARTS`], once each: another (`defaults:`, `if:`) or a second
/// `env:` could skip the part's tests or let a failure through. `arch_ci_unit_parts.rs` and
/// `arch_ci_integration_shards.rs` hold their values.
const SUITE_PART_KEYS: [&str; 5] = ["name", "runs-on", "permissions", "env", "strategy"];
const SUITE_PART_OTHER_KEYS: &str = "ci.yml: other own keys than the pinned ones on";

/// Where the Test Suite's two parts and its verdict can go wrong, one refusal a fault: each part
/// exists with no condition and no `needs:`, has no key of its own but [`SUITE_PART_KEYS`]
/// wherever it sits in the job, absorbs no failure ([`ABSORBS`]), plans by
/// [`SUITE_PLAN_STEP`] byte for byte and runs exactly its [`SUITE_PART_RUNS`], and the job reporting the context is [`SUITE_VERDICT`] byte for byte,
/// so the required context is green only when every test of both parts ran and passed.
fn suite_parts_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (part, runs) in SUITE_PART_RUNS {
        let Some(job) = sharded_check::job(ci, part) else {
            errors.push(format!("ci.yml: no job `{part}`, a part of the Test Suite"));
            continue;
        };
        if job
            .lines()
            .any(|l| l.starts_with("    if:") || l.starts_with("    needs:"))
        {
            errors.push(format!(
                "ci.yml: `{part}` carries a condition or a need: a part it skips leaves its tests unrun"
            ));
        }
        let head = sharded_check::job_head(job);
        let keys: Vec<&str> = head
            .lines()
            .filter_map(|l| l.strip_prefix("    ").filter(|l| !l.starts_with(' ')))
            .map(|l| l.split(':').next().unwrap_or(l))
            .collect();
        if keys != SUITE_PART_KEYS {
            errors.push(format!("{SUITE_PART_OTHER_KEYS} `{part}`"));
        }
        for needle in ABSORBS {
            if job.contains(needle) {
                errors.push(format!("ci.yml: `{part}` absorbs a failure by `{needle}`"));
            }
        }
        let plans: Vec<String> = sharded_check::job_steps(job)
            .into_iter()
            .filter(|s| s.contains("\n        id: plan\n"))
            .collect();
        if plans != [SUITE_PLAN_STEP] {
            errors.push(format!(
                "ci.yml: the plan step of `{part}` is not its pinned text: an event's branch could plan less than its run"
            ));
        }
        let found: Vec<&str> = command_lines(job)
            .into_iter()
            .filter(|l| l.starts_with("cargo test") || l.starts_with("cargo nextest run"))
            .collect();
        if found != runs {
            errors.push(format!(
                "ci.yml: `{part}` runs {found:?}, not its tests {runs:?}"
            ));
        }
    }
    if sharded_check::job(ci, SUITE_VERDICT_JOB) != Some(SUITE_VERDICT) {
        errors.push(
            "ci.yml: the job reporting `Test Suite (ubuntu-latest, stable)` is not the pinned verdict that fails unless `test` and `test-integration` both returned `success`: a failing or skipped part could leave the required context green"
                .to_owned(),
        );
    }
    errors
}

/// The Test Suite in two parts behind one context: the tree's shape passes, and each way the
/// required `Test Suite (ubuntu-latest, stable)` could stay green past a test that failed or did
/// not run, planted in the tree's own workflow, is refused by its own refusal (a `|| true` on a
/// pinned test line is also a command the pin no longer holds).
#[test]
fn the_test_suite_runs_in_two_parts_behind_one_pinned_verdict() {
    let ci = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/ci.yml"
    ))
    .expect("ci.yml")
    .replace("\r\n", "\n");
    assert_eq!(suite_parts_refusals(&ci), Vec::<String>::new());
    let not_verdict = "ci.yml: the job reporting `Test Suite (ubuntu-latest, stable)` is not the pinned verdict that fails unless `test` and `test-integration` both returned `success`: a failing or skipped part could leave the required context green".to_owned();
    let absorbs =
        |part: &str, needle: &str| format!("ci.yml: `{part}` absorbs a failure by `{needle}`");
    let runs = |part: &str, found: &[&str]| {
        let pinned = SUITE_PART_RUNS
            .iter()
            .find(|(p, _)| *p == part)
            .map(|(_, r)| *r)
            .expect("a part");
        format!("ci.yml: `{part}` runs {found:?}, not its tests {pinned:?}")
    };
    let one = SUITE_PART_RUNS[0].1;
    let two = SUITE_PART_RUNS[1].1;
    let unit =
        "        run: cargo nextest run --lib --all-features --no-fail-fast --cargo-verbose\n";
    let whole = "          cargo nextest run --features \"full,http,websocket\" $SHARD_TESTS --no-fail-fast --cargo-verbose\n";
    let unit_step = format!(
        "      - name: Run unit tests\n        if: steps.plan.outputs.lib == 'true' && (matrix.part == 'unit tests' || matrix.os == 'macos-15-intel')\n        env:\n          CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n{unit}\n"
    );
    let whole_step = format!("      - name: Run every integration test\n        if: steps.plan.outputs.whole == 'true'\n        env:\n          SHARD_TESTS: ${{{{ steps.shard.outputs.tests }}}}\n        shell: bash\n        run: |\n          # shellcheck disable=SC2086 # the `--test <name>` words split on purpose\n{whole}\n");
    let plants: Vec<(&str, &str, String, String, String)> = vec![
        (
            "continue-on-error on the unit and doc tests' part",
            "test",
            "    runs-on: ${{ matrix.os }}\n".to_owned(),
            "    runs-on: ${{ matrix.os }}\n    continue-on-error: true\n".to_owned(),
            absorbs("test", "continue-on-error"),
        ),
        (
            "continue-on-error on the integration tests' part",
            "test-integration",
            "    runs-on: ${{ matrix.os }}\n".to_owned(),
            "    runs-on: ${{ matrix.os }}\n    continue-on-error: true\n".to_owned(),
            absorbs("test-integration", "continue-on-error"),
        ),
        (
            "continue-on-error on a step of the unit and doc tests' part",
            "test",
            unit.to_owned(),
            format!("{unit}        continue-on-error: true\n"),
            absorbs("test", "continue-on-error"),
        ),
        (
            "continue-on-error on a step of the integration tests' part",
            "test-integration",
            whole.to_owned(),
            format!("{whole}        continue-on-error: true\n"),
            absorbs("test-integration", "continue-on-error"),
        ),
        (
            "`|| true` after a unit test line",
            "test",
            unit.to_owned(),
            unit.replace("--cargo-verbose\n", "--cargo-verbose || true\n"),
            absorbs("test", "|| true"),
        ),
        (
            "`|| true` after the integration test line",
            "test-integration",
            whole.to_owned(),
            whole.replace("--cargo-verbose\n", "--cargo-verbose || true\n"),
            absorbs("test-integration", "|| true"),
        ),
        (
            "a unit test step removed",
            "test",
            unit_step,
            String::new(),
            runs("test", &one[1..]),
        ),
        (
            "the integration test step removed",
            "test-integration",
            whole_step,
            String::new(),
            runs("test-integration", &two[1..]),
        ),
        (
            "the unit and doc tests' part's feature list changed",
            "test",
            "cargo nextest run --lib --features \"full,http,websocket\"".to_owned(),
            "cargo nextest run --lib --features \"full,http\"".to_owned(),
            runs(
                "test",
                &[
                    one[0],
                    "cargo nextest run --lib --features \"full,http\" --no-fail-fast --cargo-verbose",
                    one[2],
                    one[3],
                    one[4],
                ],
            ),
        ),
        (
            "the integration tests' part's feature list changed",
            "test-integration",
            whole.to_owned(),
            whole.replace("full,http,websocket", "full"),
            runs(
                "test-integration",
                &[
                    "cargo nextest run --features \"full\" $SHARD_TESTS --no-fail-fast --cargo-verbose",
                    two[1],
                ],
            ),
        ),
        (
            "a part given a condition",
            "test-integration",
            "    runs-on: ${{ matrix.os }}\n".to_owned(),
            "    runs-on: ${{ matrix.os }}\n    if: github.event_name != 'pull_request'\n".to_owned(),
            "ci.yml: `test-integration` carries a condition or a need: a part it skips leaves its tests unrun".to_owned(),
        ),
        (
            "continue-on-error on the verdict",
            "test-verdict",
            "    name: Test Suite\n".to_owned(),
            "    name: Test Suite\n    continue-on-error: true\n".to_owned(),
            not_verdict.clone(),
        ),
        (
            "a verdict that needs one part alone",
            "test-verdict",
            "    needs: [test, test-integration]\n".to_owned(),
            "    needs: [test]\n".to_owned(),
            not_verdict.clone(),
        ),
        (
            "a verdict that reads one need alone",
            "test-verdict",
            "          if [ \"$UNITS\" != success ] || [ \"$INTEGRATION\" != success ]; then\n".to_owned(),
            "          if [ \"$UNITS\" != success ]; then\n".to_owned(),
            not_verdict.clone(),
        ),
        (
            "a verdict that passes on a skipped part",
            "test-verdict",
            "|| [ \"$INTEGRATION\" != success ]; then\n".to_owned(),
            "|| { [ \"$INTEGRATION\" != success ] && [ \"$INTEGRATION\" != skipped ]; }; then\n".to_owned(),
            not_verdict.clone(),
        ),
        (
            "a verdict skipped when a part fails",
            "test-verdict",
            "    if: always()\n".to_owned(),
            "    if: success()\n".to_owned(),
            not_verdict.clone(),
        ),
        (
            "a verdict that never fails",
            "test-verdict",
            "            exit 1\n".to_owned(),
            "            exit 0\n".to_owned(),
            not_verdict,
        ),
    ];
    let count = plants.len();
    for (what, part, from, to, refusal) in plants {
        let planted = in_part(&ci, part, &from, &to);
        assert_ne!(planted, ci, "{what}");
        let errors = suite_parts_refusals(&planted);
        assert!(errors.contains(&refusal), "{what}: {errors:?}");
    }
    assert_eq!(count, 17);
    for part in SUITE_PARTS {
        let refusal = format!("{SUITE_PART_OTHER_KEYS} `{part}`");
        for (what, planted) in sharded_check::planted_after_the_steps(&ci, part) {
            let errors = suite_parts_refusals(&planted);
            assert!(errors.contains(&refusal), "{what}: {errors:?}");
        }
    }
}

/// Each way a part's plan step could plan less than its event's run, planted in each part for
/// each event it branches on (a pull request, a group of the merge queue, and the one branch of
/// a push to a line, a dispatch and the scheduled run), is refused by the pin: an early `exit 0`,
/// a flag written `false` or a plan of nothing, a branch taken by another event or given another
/// branch's plan, a failure let through, and the step skipped.
#[test]
fn a_suite_plan_step_that_plans_less_for_an_event_by_a_planted_line_is_refused() {
    let ci = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/ci.yml"
    ))
    .expect("ci.yml")
    .replace("\r\n", "\n");
    assert_eq!(suite_parts_refusals(&ci), Vec::<String>::new());
    let whole_branch = "            echo \"a $EVENT run: the whole suite\"\n";
    let whole_line = "whole=true build=true lib=true doc=true memory=true tracing=true";
    let group_branch = "          if [ \"$EVENT\" = merge_group ]; then\n";
    let group_door =
        "plan --group \"$GROUP_BASE\" \"$GROUP_HEAD\" --runs \"$runs\" --output \"$plan\"\n";
    let label_read = "          labels=$(gh api";
    let range = "--range HEAD^1..HEAD --output \"$plan\"\n";
    let open = "      - name: Plan the targets the change reaches\n        id: plan\n";
    let early =
        |event: &str| format!("            [ \"$EVENT\" = {event} ] && exit 0\n{whole_branch}");
    let plants: Vec<(&str, &str, String)> = vec![
        (
            "an exit 0 on the branch of a push, a dispatch and the scheduled run",
            whole_branch,
            format!("            exit 0\n{whole_branch}"),
        ),
        ("an exit 0 on a push alone", whole_branch, early("push")),
        (
            "an exit 0 on a dispatch alone",
            whole_branch,
            early("workflow_dispatch"),
        ),
        (
            "an exit 0 on the scheduled run alone",
            whole_branch,
            early("schedule"),
        ),
        (
            "the whole run written `false`",
            whole_line,
            whole_line.replace("whole=true", "whole=false"),
        ),
        (
            "a dispatch and the scheduled run sent to a pull request's branch",
            "          if [ \"$EVENT\" != pull_request ] && [ \"$EVENT\" != merge_group ]; then\n",
            "          if [ \"$EVENT\" = push ]; then\n".to_owned(),
        ),
        (
            "an exit 0 on a group's branch",
            group_branch,
            format!("{group_branch}            exit 0\n"),
        ),
        (
            "a group's plan of nothing",
            group_door,
            format!("{group_door}            echo build=false >> \"$GITHUB_OUTPUT\"\n"),
        ),
        (
            "a group given a pull request's plan",
            group_door,
            range.to_owned(),
        ),
        (
            "a group sent to a pull request's branch",
            group_branch,
            group_branch.replace("merge_group", "pull_request"),
        ),
        (
            "an exit 0 on a pull request's branch",
            label_read,
            format!("          exit 0\n{label_read}"),
        ),
        (
            "a pull request's plan of nothing",
            range,
            range.replace("HEAD^1..HEAD", "HEAD..HEAD"),
        ),
        (
            "a landing run given a pull request's plan",
            "plan --whole \"the full-suite label: the landing run\" --output \"$plan\"\n",
            range.to_owned(),
        ),
        (
            "a failure let through at a command",
            range,
            range.replace('\n', " || true\n"),
        ),
        (
            "continue-on-error on the step",
            open,
            format!("{open}        continue-on-error: true\n"),
        ),
        (
            "the step skipped",
            open,
            open.replace(
                "        id: plan\n",
                "        if: false\n        id: plan\n",
            ),
        ),
    ];
    let mut planted = 0;
    for part in SUITE_PARTS {
        let refusal = format!(
            "ci.yml: the plan step of `{part}` is not its pinned text: an event's branch could plan less than its run"
        );
        for (what, from, to) in &plants {
            let faulty = in_part(&ci, part, from, to);
            assert_ne!(faulty, ci, "{part}: {what}");
            let errors = suite_parts_refusals(&faulty);
            assert!(errors.contains(&refusal), "{part}: {what}: {errors:?}");
            planted += 1;
        }
    }
    assert_eq!(planted, 32);
}

/// The lines of `text` that are no comment, each trimmed, a step's one-line `run:` read as its
/// command.
fn command_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.strip_prefix("- ").unwrap_or(l))
        .map(|l| l.strip_prefix("run: ").unwrap_or(l))
        .collect()
}

/// The commands of the job `weekly checks` that run the scripts' own tests: one loop over every
/// `test_*` file of `.github/scripts` but the judge's, the judge's by their own pattern, and the
/// local gates' tool's. A loop, so a new test file is run without a line of its own.
const WEEKLY_SCRIPTS: [&str; 5] = [
    "for file in .github/scripts/test_*; do",
    "case \"$name\" in test_sibling_*) continue ;; esac",
    "TMPDIR=\"$RUNNER_TEMP\" python3 -B -m unittest discover -s .github/scripts -p \"$name\" || red+=(\"$name\")",
    "python3 -B -m unittest discover -s .github/scripts -p 'test_sibling_*.py'",
    "python3 -B -m unittest discover -s tools/gates -p 'test_gates.py' || red+=(\"the local gates\")",
];

/// The scripts' tests are off a change's path and are run by the week and before a tag: each of
/// [`WEEKLY_SCRIPTS`] is a command of `weekly-checks`, a red one fails the job, and nothing in it
/// absorbs a failure. Each refusal one line.
fn weekly_scripts_refusals(ci: &str) -> Vec<String> {
    let Some(job) = job_text(ci, "weekly-checks") else {
        return vec!["ci.yml: no job `weekly-checks`".to_owned()];
    };
    let commands = command_lines(job);
    let mut errors: Vec<String> = WEEKLY_SCRIPTS
        .iter()
        .chain(&["if [ \"${#red[@]}\" -ne 0 ]; then"])
        .filter(|needle| !commands.contains(needle))
        .map(|needle| format!("ci.yml: `{needle}` is no command of `weekly-checks`"))
        .collect();
    for needle in ABSORBS {
        if job.contains(needle) {
            errors.push(format!(
                "ci.yml: `weekly-checks` absorbs a failure by `{needle}`"
            ));
        }
    }
    errors
}

#[test]
fn the_scripts_tests_are_run_by_the_weekly_job() {
    let (ci, _, _) = tree();
    assert_eq!(weekly_scripts_refusals(&ci), Vec::<String>::new());
    for needle in WEEKLY_SCRIPTS {
        let dropped = in_part(&ci, "weekly-checks", needle, "true");
        assert_eq!(
            weekly_scripts_refusals(&dropped),
            [format!(
                "ci.yml: `{needle}` is no command of `weekly-checks`"
            )]
        );
    }
    let absorbed = in_part(
        &ci,
        "weekly-checks",
        "    runs-on: ubuntu-latest\n",
        "    runs-on: ubuntu-latest\n    continue-on-error: true\n",
    );
    assert_eq!(
        weekly_scripts_refusals(&absorbed),
        ["ci.yml: `weekly-checks` absorbs a failure by `continue-on-error`"]
    );
}

/// `checks`' step that builds the library on the minimum compiler, whole: the version read from
/// `Cargo.toml`, the native and the wasm32 build, and a red one's status the step's own.
const MSRV_STEP: &str = r#"      - name: msrv
        id: msrv
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS: fallback
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS msrv"; else echo "FAIL msrv"; fi' EXIT
          msrv=$(sed -n 's/^rust-version = "\([0-9][0-9.]*\)"$/\1/p' Cargo.toml)
          test -n "$msrv"
          rustup toolchain install "$msrv" --profile minimal --target wasm32-unknown-unknown --no-self-update
          tracked=false
          git ls-files --error-unmatch Cargo.lock > /dev/null 2>&1 && tracked=true
          rm -f "$RUNNER_TEMP/Cargo.lock.job"
          if [ "$tracked" = false ] && [ -f Cargo.lock ]; then mv Cargo.lock "$RUNNER_TEMP/Cargo.lock.job"; fi
          verdict=0
          cargo "+$msrv" check --lib --all-features || verdict=1
          cargo "+$msrv" check --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm" || verdict=1
          if [ "$tracked" = false ]; then rm -f Cargo.lock; fi
          if [ -f "$RUNNER_TEMP/Cargo.lock.job" ]; then mv "$RUNNER_TEMP/Cargo.lock.job" Cargo.lock; fi
          exit "$verdict"

"#;

/// The row of `checks`' last step that fails the job when [`MSRV_STEP`] did not run.
const MSRV_ROW: &str = "${{ steps.msrv.outcome }} msrv";

/// A tag's publish waits for `ci.yml` and for no `msrv.yml`, so `checks` holds the two builds on
/// the minimum compiler: [`MSRV_STEP`] and [`MSRV_ROW`] stand in it, and the job has no key
/// (`if:`, `continue-on-error:`, `defaults:`) that skips or absorbs them.
fn msrv_refusals(ci: &str) -> Vec<String> {
    let job = job_text(ci, "checks").unwrap_or_default();
    let keys: Vec<&str> = job
        .lines()
        .filter_map(|l| l.strip_prefix("    "))
        .filter(|l| !l.starts_with([' ', '#']))
        .filter_map(|l| l.split(':').next())
        .collect();
    let mut errors = Vec::new();
    if keys != ["name", "runs-on", "permissions", "env", "steps"] {
        errors.push(format!("ci.yml: the keys of `checks` are {keys:?}"));
    }
    if !job.contains(MSRV_STEP) || !command_lines(job).contains(&MSRV_ROW) {
        errors.push("ci.yml: `checks` does not hold the minimum compiler's builds".to_owned());
    }
    errors
}

#[test]
fn the_minimum_compilers_builds_are_held_by_checks_at_a_tag() {
    let (ci, _, _) = tree();
    assert_eq!(msrv_refusals(&ci), Vec::<String>::new());
    let runs = "        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n";
    let not_a_tag = "if: ${{ !startsWith(github.ref, 'refs/tags/') }}\n";
    let (head, id) = ("    name: checks\n", "        id: msrv\n");
    for (from, to) in [
        (MSRV_STEP, String::new()),
        (
            "cargo \"+$msrv\" check --lib --all-features",
            "true".to_owned(),
        ),
        ("cargo \"+$msrv\" check --lib --target", "true".to_owned()),
        (MSRV_ROW, String::new()),
        (head, format!("{head}    {not_a_tag}")),
        (head, format!("{head}    continue-on-error: true\n")),
        (&format!("{id}{runs}"), format!("{id}        {not_a_tag}")),
        (id, format!("{id}        continue-on-error: true\n")),
    ] {
        let faulty = in_part(&ci, "checks", from, &to);
        assert_eq!(msrv_refusals(&faulty).len(), 1, "{from} -> {to}");
    }
}

/// `checks`' plan step from its first line to the public surface's check, which it runs on every
/// pull request and merge group ahead of the plan, so a change of documents alone is judged too.
const SURFACE_STEP: &str = r#"      - name: Plan whether the change is docs only
        id: plan
        shell: bash
        env:
          EVENT: ${{ github.event_name }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}
        run: |
          set -euo pipefail
          if [ "$EVENT" != pull_request ] && [ "$EVENT" != merge_group ]; then
            echo "docs_only=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          # ahead of the plan, so a change of documents alone is judged too: the public surface's
          # text against the sources, and the form of every changelog fragment
          python3 -B .github/scripts/public_surface.py --check
"#;

/// The text the check judges, as `public_surface.py` names it: the one the structure tests read.
const SURFACE_TEXT: &str = "\nSNAPSHOT = \"docs/public-surface.txt\"\n";

/// `docs/public-surface.txt` is held to the sources (#843) by one command alone, and the local
/// gate `plan-checks` reads that command from the same step: [`SURFACE_STEP`] stands in `checks`
/// (whose keys [`msrv_refusals`] pins), no key after its `run:` skips or absorbs it, and the
/// script (`script`) judges [`SURFACE_TEXT`].
fn surface_refusals(ci: &str, script: &str) -> Vec<String> {
    let job = job_text(ci, "checks").unwrap_or_default();
    let held = job.split_once(SURFACE_STEP).is_some_and(|(_, rest)| {
        rest.lines()
            .take_while(|l| !l.starts_with("      - "))
            .all(|l| l.starts_with("          ") || l.trim_start().starts_with('#') || l.is_empty())
    });
    let mut errors = Vec::new();
    if !held {
        errors.push("ci.yml: `checks`' plan step does not hold the public surface".to_owned());
    }
    if !script.contains(SURFACE_TEXT) {
        errors.push("public_surface.py: another text than docs/public-surface.txt".to_owned());
    }
    errors
}

#[test]
fn the_plan_step_holds_the_public_surface_on_every_pull_request_843() {
    let (ci, _, _) = tree();
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/scripts/public_surface.py");
    let script = fs::read_to_string(path).expect("public_surface.py");
    assert_eq!(surface_refusals(&ci, &script), Vec::<String>::new());
    let check = "          python3 -B .github/scripts/public_surface.py --check\n";
    let next = "          python3 -B .github/scripts/changelog_fragments.py --check\n";
    let (id, strict) = ("        id: plan\n", "          set -euo pipefail\n");
    let last = "--range HEAD^1..HEAD --runs \"$runs\" --output \"$RUNNER_TEMP/affected.json\"\n";
    for (from, to) in [
        (check, String::new()),
        (check, "          true\n".to_owned()),
        (check, format!("          # {}", check.trim_start())),
        (check, check.replace(" --check", "")),
        (check, check.replace("--check", "--check || true")),
        (check, format!("          exit 0\n{check}")),
        (&format!("{check}{next}"), format!("{next}{check}")),
        (strict, String::new()),
        (strict, format!("{strict}          set +e\n")),
        ("\"$EVENT\" != pull_request", "true".to_owned()),
        (id, format!("{id}        if: github.event_name == 'push'\n")),
        (id, format!("{id}        continue-on-error: true\n")),
        (last, format!("{last}        continue-on-error: true\n")),
    ] {
        let faulty = in_part(&ci, "checks", from, &to);
        assert_eq!(
            surface_refusals(&faulty, &script).len(),
            1,
            "{from} -> {to}"
        );
    }
    let moved = script.replace(SURFACE_TEXT, "\nSNAPSHOT = \"docs/surface.txt\"\n");
    assert_eq!(surface_refusals(&ci, &moved).len(), 1);
}

/// The minimum compiler `Cargo.toml` declares: [`MSRV_STEP`] builds on whatever number stands there.
const RUST_VERSION: &str = r#"rust-version = "1.89""#;

fn rust_version_refusals(manifest: &str) -> Vec<String> {
    if manifest.lines().any(|line| line == RUST_VERSION) {
        return Vec::new();
    }
    vec![format!(
        "Cargo.toml: no line `{RUST_VERSION}`: a raise is a deliberate change that moves this line with it"
    )]
}

#[test]
fn the_manifest_declares_the_pinned_minimum_compiler() {
    let (_, manifest, _) = tree();
    assert_eq!(rust_version_refusals(&manifest), Vec::<String>::new());
    for planted in [r#"rust-version = "1.90""#, ""] {
        let faulty = manifest.replacen(RUST_VERSION, planted, 1);
        assert_eq!(rust_version_refusals(&faulty).len(), 1, "{planted}");
    }
}

/// Speed loop three (#672): in the Test Suite job exactly one step runs the lib's unit tests (the
/// unit step's `--lib`; a whole-suite `--tests` runs them again, `--test '*'` does not, so a job
/// without the unit step runs them nowhere: the #691 fold's refusal), save one more on the
/// shipped feature set where the other carries `internal-test-doors` (#601 step 3), and the
/// steps that name binaries (`--test <name>`) and the doc step build on one feature set, so the
/// library is built once for them. Each refusal one line.
fn shared_build_refusals(ci: &str, table: &[(String, Vec<String>)]) -> Vec<String> {
    let mut errors = Vec::new();
    let spans = suite_spans(ci);
    let found: Vec<Step> = steps(ci, table)
        .into_iter()
        .filter(|s| within(&spans, s.line))
        .collect();
    let libs: Vec<&Step> = found.iter().filter(|s| s.lib).collect();
    if libs.is_empty() {
        errors.push(
            "ci.yml: no Test Suite step runs the lib's unit tests (`--lib`); a whole-suite `--test '*'` does not run them".to_owned(),
        );
    }
    // #601 step 3: a lib run on a feature set carrying the test doors judges a crate no
    // consumer builds, so the shipped crate's unit tests are judged by one more lib run on a
    // feature set without them, and that second run is the only one.
    let doors = |s: &Step| s.features.contains(TEST_DOORS);
    if let Some(first) = libs.iter().find(|s| doors(s)) {
        if !libs.iter().any(|s| !doors(s)) {
            errors.push(format!(
                "ci.yml:{}: the lib's unit tests run with `{TEST_DOORS}` alone; no step runs them on the shipped feature set (#601)",
                first.line
            ));
        }
    }
    for step in libs.iter().skip(1) {
        let shipped_twin = libs.len() == 2 && doors(libs[0]) != doors(step);
        if !shipped_twin {
            errors.push(format!(
                "ci.yml:{}: the lib's unit tests run again (ci.yml:{} runs them); a whole-suite step names `--test '*'`, not `--tests`",
                step.line, libs[0].line
            ));
        }
    }
    let named: Vec<&Step> = found
        .iter()
        .filter(|s| s.doc || (!s.named.is_empty() && !s.reached))
        .collect();
    for step in named.iter().skip(1) {
        if step.features != named[0].features {
            errors.push(format!(
                "ci.yml:{}: builds the library on {:?}, beside ci.yml:{}'s {:?}: a second library build; the named and doc steps share one feature set",
                step.line, step.features, named[0].line, named[0].features
            ));
        }
    }
    errors
}

/// The feature of the crate's test doors, no part of the crate a consumer builds.
const TEST_DOORS: &str = "internal-test-doors";

/// The job's name for the dependencies' level and the configuration table the step writes.
const LEVEL_NAME: &str = "CARGO_DEPENDENCIES_TEST_OPT_LEVEL";
const PACKAGE_TABLE: &str = "[profile.test.package.\"*\"]";

/// Speed loop three (#672): the Test Suite job names the dependencies' level in its `env`, and
/// a step before the cache's and before every build writes it into the cargo home's
/// configuration (cargo reads a package's profile from no environment variable; rust-cache
/// hashes every `CARGO*` variable into its key, so another level misses). Each refusal one line.
fn dependency_profile_refusals(ci: &str) -> Vec<String> {
    suite_spans(ci)
        .into_iter()
        .flat_map(|span| part_profile_refusals(ci, span))
        .collect()
}

/// [`dependency_profile_refusals`] for the part whose lines are `from..to`.
fn part_profile_refusals(ci: &str, (from, to): (usize, usize)) -> Vec<String> {
    let mut errors = Vec::new();
    let lines: Vec<(usize, &str)> = ci
        .lines()
        .enumerate()
        .map(|(at, line)| (at + 1, line.trim()))
        .filter(|(number, _)| (from..to).contains(number))
        .collect();
    let env = format!("{LEVEL_NAME}: \"1\"");
    if !lines.iter().any(|(_, line)| *line == env) {
        errors.push(format!(
            "ci.yml: the Test Suite job's env does not set `{env}`"
        ));
    }
    let writer = lines.iter().find(|(_, line)| {
        line.starts_with("run: printf")
            && line.contains(PACKAGE_TABLE)
            && line.contains(&format!("\"${LEVEL_NAME}\""))
            && line.contains("config.toml")
    });
    let Some((at, _)) = writer else {
        errors.push(format!(
            "ci.yml: no Test Suite step writes `{PACKAGE_TABLE}` from `${LEVEL_NAME}` into the cargo home's config.toml"
        ));
        return errors;
    };
    for (number, line) in &lines {
        let builds = line.contains("uses: Swatinem/rust-cache@")
            || ["cargo test", "cargo nextest run", "cargo build"]
                .iter()
                .any(|run| line.contains(run) && !line.starts_with('#'));
        if builds && number < at {
            errors.push(format!(
                "ci.yml:{number}: runs before ci.yml:{at} writes the dependencies' level"
            ));
        }
    }
    errors
}

/// The top-level `tests/*.rs`, each an integration binary; module
/// directories (`support/`, `arch_support/`, ...) are not binaries.
fn tree() -> (String, String, Vec<(String, String)>) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let mut files = Vec::new();
    for entry in fs::read_dir(root.join("tests")).expect("read tests/") {
        let path = entry.expect("tests/ entry").path();
        if path.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let name = path
                .file_stem()
                .expect("a file stem")
                .to_string_lossy()
                .into_owned();
            files.push((name, fs::read_to_string(&path).expect("read a test file")));
        }
    }
    files.sort();
    (ci, manifest, files)
}

#[test]
fn ci_runs_every_integration_test_binary() {
    let (ci, manifest, files) = tree();
    let errors = refusals(&ci, &manifest, &files);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let errors = reached_refusals(&ci, &feature_table(&manifest));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let errors = shared_build_refusals(&ci, &feature_table(&manifest));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let errors = dependency_profile_refusals(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let errors = weekly_scripts_refusals(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let asked: Vec<String> = HOUSE_FEATURES.split(',').map(str::to_owned).collect();
    let house = resolve(&feature_table(&manifest), &asked, false, true);
    for (name, source) in &files {
        let gates = file_gates(source);
        println!(
            "{name}: {} -> {}",
            if gates.is_empty() {
                "ungated".to_owned()
            } else {
                gates.join(" && ")
            },
            match compiles(&gates, &house) {
                Some(true) => "whole suite",
                Some(false) => "outside full,http,websocket",
                None => "undecided",
            }
        );
    }
    println!(
        "integration binaries: {}; run apart: {}",
        files.len(),
        RUN_APART.len()
    );
}

fn file(name: &str, source: &str) -> (String, String) {
    (name.to_owned(), source.to_owned())
}

const MANIFEST: &str = r#"
[features]
default = ["primitives"]
primitives = []
wallet = ["primitives", "dep:tokio"]
full = ["primitives", "wallet"]
http = ["dep:reqwest"]
dhat-profiling = ["dep:dhat"]
tracing = ["dep:tracing"]
[dependencies]
"#;

#[test]
fn an_enumerated_suite_refuses_each_file_it_leaves_out() {
    let ci = "run: cargo test --test a --all-features\nrun: cargo test --test memory_profiling --test script_read_in_place_peak_601 --all-features\nrun: cargo test --test wire_tracing_sink --test script_read_in_place_differential_601 --features \"full,tracing\"";
    let files = [
        file("a", ""),
        file("b", "#![cfg(feature = \"wallet\")]"),
        file("memory_profiling", "#![cfg(feature = \"dhat-profiling\")]"),
        file(
            "script_read_in_place_peak_601",
            "#![cfg(feature = \"dhat-profiling\")]",
        ),
        file("wire_tracing_sink", "#![cfg(feature = \"tracing\")]"),
        file(
            "script_read_in_place_differential_601",
            "#![cfg(feature = \"tracing\")]",
        ),
    ];
    let errors = refusals(ci, MANIFEST, &files);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].starts_with("tests/a.rs: no whole-suite step"));
    assert!(errors[1].starts_with("tests/b.rs: no whole-suite step"));
}

#[test]
fn the_whole_suite_step_covers_every_file_its_features_compile() {
    let ci = "        run: cargo test --features \"full,http\" --tests --no-fail-fast --verbose\n        run: cargo test --test memory_profiling --test script_read_in_place_peak_601 --all-features -- --test-threads=1\n        run: cargo test --features \"full,http,tracing\" --test wire_tracing_sink --test script_read_in_place_differential_601";
    let files = [
        file("a", ""),
        file(
            "b",
            "#![cfg(all(feature = \"wallet\", feature = \"http\"))]",
        ),
        file("memory_profiling", "#![cfg(feature = \"dhat-profiling\")]"),
        file(
            "script_read_in_place_peak_601",
            "#![cfg(feature = \"dhat-profiling\")]",
        ),
        file("wire_tracing_sink", "#![cfg(feature = \"tracing\")]"),
        file(
            "script_read_in_place_differential_601",
            "#![cfg(feature = \"tracing\")]",
        ),
    ];
    assert_eq!(refusals(ci, MANIFEST, &files), Vec::<String>::new());
}

#[test]
fn a_file_gated_outside_the_suites_features_is_a_finding() {
    let ci = "run: cargo test --features full --tests\nrun: cargo test --test memory_profiling --test script_read_in_place_peak_601 --all-features";
    let files = [
        file("needs_http", "#![cfg(feature = \"http\")]"),
        file("on_wasm", "#![cfg(target_arch = \"wasm32\")]"),
        file("memory_profiling", "#![cfg(feature = \"dhat-profiling\")]"),
        file(
            "script_read_in_place_peak_601",
            "#![cfg(feature = \"dhat-profiling\")]",
        ),
    ];
    let errors = refusals(ci, MANIFEST, &files);
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("tests/needs_http.rs: no whole-suite step")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("tests/on_wasm.rs: a cfg gate this guard cannot decide")),
        "{errors:?}"
    );
}

#[test]
fn a_dead_or_compiled_out_named_step_is_refused() {
    let ci = "run: cargo test --features \"full,http\" --tests\nrun: cargo test --test renamed --test memory_profiling --features full\nrun: cargo test --locked --manifest-path tools/x/Cargo.toml --test gone";
    let files = [file(
        "memory_profiling",
        "#![cfg(feature = \"dhat-profiling\")]",
    )];
    let errors = refusals(ci, MANIFEST, &files);
    assert!(
        errors
            .iter()
            .any(|e| e.starts_with("ci.yml:2: `--test renamed` names no file")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e
                .starts_with("ci.yml:2: `--test memory_profiling` runs on features that compile")),
        "{errors:?}"
    );
    assert!(!errors.iter().any(|e| e.contains("gone")), "{errors:?}");
}

#[test]
fn library_doc_and_named_runs_are_not_whole_suite_steps() {
    let table = feature_table(MANIFEST);
    let ci = "cargo test --lib --all-features\ncargo test --doc\ncargo test --tests --test a\ncargo test\n# cargo test --tests";
    let found = steps(ci, &table);
    let whole: Vec<bool> = found.iter().map(|s| s.whole_suite).collect();
    assert_eq!(whole, [false, false, false, true]);
    assert!(found[3].features.contains("primitives") && !found[3].features.contains("wallet"));
}

#[test]
fn a_nextest_run_is_a_step_as_cargo_test_is() {
    let table = feature_table(MANIFEST);
    let ci = "run: cargo nextest run --lib --all-features --no-fail-fast\nrun: cargo nextest run --features \"full,http\" --tests --no-fail-fast --cargo-verbose\nrun: cargo nextest run --test memory_profiling --test script_read_in_place_peak_601 --all-features\nrun: cargo test --doc";
    let found = steps(ci, &table);
    let whole: Vec<bool> = found.iter().map(|s| s.whole_suite).collect();
    assert_eq!(whole, [false, true, false, false]);
    assert!(found[1].features.contains("wallet") && found[1].features.contains("http"));
    assert_eq!(
        found[2].named,
        ["memory_profiling", "script_read_in_place_peak_601"]
    );
    let files = [
        file("a", ""),
        file("memory_profiling", "#![cfg(feature = \"dhat-profiling\")]"),
        file(
            "script_read_in_place_peak_601",
            "#![cfg(feature = \"dhat-profiling\")]",
        ),
        file("wire_tracing_sink", "#![cfg(feature = \"tracing\")]"),
        file(
            "script_read_in_place_differential_601",
            "#![cfg(feature = \"tracing\")]",
        ),
    ];
    let errors = refusals(ci, MANIFEST, &files);
    assert_eq!(
        errors,
        [
            "tests/wire_tracing_sink.rs: allowlisted as run apart by `--test wire_tracing_sink`, but no ci.yml step runs that on a feature set that compiles it",
            "tests/script_read_in_place_differential_601.rs: allowlisted as run apart by `--test script_read_in_place_differential_601`, but no ci.yml step runs that on a feature set that compiles it"
        ]
    );
}

/// The cut-4 workflow's test steps, in ci.yml's form (#667).
const REACHED_CI: &str = r#"
      - name: Plan the targets the change reaches
        run: |
          if [ "$EVENT" != pull_request ]; then
            printf '%s\n' whole=true lib=true doc=true memory=true tracing=true >> "$GITHUB_OUTPUT"
          fi
          labels=$(gh api "repos/$REPOSITORY/pulls/$PR" --jq '[.labels[].name] | join(",")')
          if [[ ",$labels," == *",full-suite,"* ]]; then
            python3 -B .github/scripts/affected_tests.py plan --whole "the landing run" --output "$plan"
          else
            python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --output "$plan"
          fi
      - name: Check the reached set within the whole
        run: python3 -B .github/scripts/affected_tests.py check --plan p --metadata m
      - name: Run unit tests
        if: steps.plan.outputs.lib == 'true'
        run: cargo nextest run --lib --all-features
      - name: Run every integration test
        if: steps.plan.outputs.whole == 'true'
        run: cargo nextest run --features "full,http" --tests --no-fail-fast
      - name: Run the integration tests the change reaches
        if: steps.plan.outputs.whole != 'true' && steps.plan.outputs.reached != '0'
        run: cargo nextest run --features "full,http" $REACHED_TESTS --no-fail-fast
      - name: Run the memory profiling tests
        if: steps.plan.outputs.memory == 'true'
        run: cargo nextest run --test memory_profiling --test script_read_in_place_peak_601 --all-features
  checks:
    steps:
      - name: Nothing
        run: true
"#;

#[test]
fn a_reached_step_is_no_whole_suite_step_and_the_plan_shape_passes() {
    let table = feature_table(MANIFEST);
    let found = steps(REACHED_CI, &table);
    let reached: Vec<bool> = found.iter().map(|s| s.reached).collect();
    let whole: Vec<bool> = found.iter().map(|s| s.whole_suite).collect();
    assert_eq!(reached, [false, false, true, false]);
    assert_eq!(whole, [false, true, false, false]);
    assert_eq!(found[1].condition.as_deref(), Some(WHOLE));
    assert_eq!(reached_refusals(REACHED_CI, &table), Vec::<String>::new());
    let files = [
        file("a", ""),
        file("memory_profiling", "#![cfg(feature = \"dhat-profiling\")]"),
        file(
            "script_read_in_place_peak_601",
            "#![cfg(feature = \"dhat-profiling\")]",
        ),
        file("wire_tracing_sink", "#![cfg(feature = \"tracing\")]"),
        file(
            "script_read_in_place_differential_601",
            "#![cfg(feature = \"tracing\")]",
        ),
    ];
    // the step at the end of the Test Suite's job, ahead of the jobs after it
    let traced = REACHED_CI.replacen(
        "\n  checks:\n",
        "\n      - name: Run the tracing sink tests\n        if: steps.plan.outputs.tracing == 'true'\n        run: cargo nextest run --features \"full,tracing\" --test wire_tracing_sink --test script_read_in_place_differential_601\n  checks:\n",
        1,
    );
    assert_ne!(traced, REACHED_CI);
    assert_eq!(refusals(&traced, MANIFEST, &files), Vec::<String>::new());
    assert_eq!(reached_refusals(&traced, &table), Vec::<String>::new());
    // outside the Test Suite job, another job's conditional cargo step is not judged
    let jobs = format!("jobs:\n  test:\n{traced}  checks:\n    steps:\n      - name: x\n        if: always()\n        run: cargo test --doc\n");
    assert_eq!(reached_refusals(&jobs, &table), Vec::<String>::new());
}

#[test]
fn a_landing_or_a_push_that_could_run_a_subset_is_refused() {
    let table = feature_table(MANIFEST);
    // the whole-suite step under another condition: a push would skip it
    let other = REACHED_CI.replace(
        "if: steps.plan.outputs.whole == 'true'",
        "if: github.event_name == 'push'",
    );
    assert!(reached_refusals(&other, &table)
        .iter()
        .any(|e| e.contains("the whole-suite step runs under")));
    // the plan's push path leaving a flag false
    let skipped = REACHED_CI.replace(" memory=true", "");
    assert_eq!(
        reached_refusals(&skipped, &table),
        ["ci.yml: the plan's whole path does not set memory=true: a push skips that step"]
    );
    // no subset check, no live label read, a labeled trigger
    let unchecked = REACHED_CI.replace("affected_tests.py check", "affected_tests.py");
    assert!(reached_refusals(&unchecked, &table)
        .iter()
        .any(|e| e.contains("lies within the whole")));
    let unlabeled = REACHED_CI.replace("full-suite", "full");
    assert!(reached_refusals(&unlabeled, &table)
        .iter()
        .any(|e| e.contains("full-suite label")));
    let triggered =
        format!("on:\n  pull_request:\n    types: [opened, labeled]\njobs:\n{REACHED_CI}");
    assert!(reached_refusals(&triggered, &table)
        .iter()
        .any(|e| e.contains("a `labeled` trigger")));
    // a reached step and no whole-suite step
    let subset_only = REACHED_CI.replace(
        "run: cargo nextest run --features \"full,http\" --tests --no-fail-fast",
        "run: echo none",
    );
    assert!(reached_refusals(&subset_only, &table)
        .iter()
        .any(|e| e.contains("a landing runs a subset")));
}

#[test]
fn the_lib_runs_once_and_the_named_steps_share_one_build() {
    let table = feature_table(MANIFEST);
    let ci = "run: cargo nextest run --lib --all-features\nrun: cargo nextest run --features \"full,http\" --test '*' --no-fail-fast\nrun: cargo nextest run --test memory_profiling --test script_read_in_place_peak_601 --all-features\nrun: cargo nextest run --all-features --test wire_tracing_sink --test script_read_in_place_differential_601\nrun: cargo test --doc --all-features";
    let found = steps(ci, &table);
    let whole: Vec<bool> = found.iter().map(|s| s.whole_suite).collect();
    assert_eq!(whole, [false, true, false, false, false]);
    let lib: Vec<bool> = found.iter().map(|s| s.lib).collect();
    assert_eq!(lib, [true, false, false, false, false]);
    assert_eq!(found[1].named, <[String; 0]>::default());
    assert_eq!(shared_build_refusals(ci, &table), <[String; 0]>::default());
    let files = [
        file("a", ""),
        file("memory_profiling", "#![cfg(feature = \"dhat-profiling\")]"),
        file(
            "script_read_in_place_peak_601",
            "#![cfg(feature = \"dhat-profiling\")]",
        ),
        file("wire_tracing_sink", "#![cfg(feature = \"tracing\")]"),
        file(
            "script_read_in_place_differential_601",
            "#![cfg(feature = \"tracing\")]",
        ),
    ];
    assert_eq!(refusals(ci, MANIFEST, &files), <[String; 0]>::default());

    // `--tests` runs the lib's unit target a second time
    let twice = ci.replace("--test '*'", "--tests");
    let errors = shared_build_refusals(&twice, &table);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("ci.yml:2: the lib's unit tests run again (ci.yml:1 runs them)"));

    // without the unit step `--test '*'` runs the lib's unit tests nowhere (the #691 fold)
    let nowhere = ci.replace("run: cargo nextest run --lib --all-features\n", "");
    let errors = shared_build_refusals(&nowhere, &table);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("ci.yml: no Test Suite step runs the lib's unit tests"));

    // #601 step 3: with the test doors in the manifest, an all-features lib run alone
    // leaves the shipped path's unit tests unjudged; one shipped run beside it is held, a
    // third lib run or a second all-features one is refused
    let with_doors = MANIFEST.replace(
        "[dependencies]",
        "internal-test-doors = [\"primitives\"]\n[dependencies]",
    );
    let doors_table = feature_table(&with_doors);
    let errors = shared_build_refusals(ci, &doors_table);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0]
        .starts_with("ci.yml:1: the lib's unit tests run with `internal-test-doors` alone"));
    let shipped = ci.replace(
        "run: cargo nextest run --lib --all-features\n",
        "run: cargo nextest run --lib --all-features\nrun: cargo nextest run --lib --features \"full,http\"\n",
    );
    assert_eq!(
        shared_build_refusals(&shipped, &doors_table),
        <[String; 0]>::default()
    );
    let third = shipped.replace(
        "run: cargo nextest run --lib --features \"full,http\"\n",
        "run: cargo nextest run --lib --features \"full,http\"\nrun: cargo nextest run --lib --features full\n",
    );
    let errors = shared_build_refusals(&third, &doors_table);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors
        .iter()
        .all(|e| e.contains("the lib's unit tests run again")));
    let both_doors = shipped.replace("--lib --features \"full,http\"", "--lib --all-features");
    let errors = shared_build_refusals(&both_doors, &doors_table);
    assert_eq!(errors.len(), 2, "{errors:?}");

    // the tracing step on its own feature set builds the library a second time
    let apart = ci.replace(
        "--all-features --test wire_tracing_sink --test script_read_in_place_differential_601",
        "--features \"full,tracing\" --test wire_tracing_sink --test script_read_in_place_differential_601",
    );
    let errors = shared_build_refusals(&apart, &table);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("ci.yml:4: builds the library on"));
}

#[test]
fn the_dependencies_level_is_written_before_the_cache_and_every_build() {
    let ci = r#"  test:
    env:
      CARGO_DEPENDENCIES_TEST_OPT_LEVEL: "1"
    steps:
      - name: Optimize the dependencies in the test profile
        run: printf '[profile.test.package."*"]\nopt-level = %s\n' "$CARGO_DEPENDENCIES_TEST_OPT_LEVEL" >> "${CARGO_HOME:-$HOME/.cargo}/config.toml"
      - uses: Swatinem/rust-cache@PINNED_COMMIT
      - run: cargo nextest run --lib --all-features
"#;
    assert_eq!(dependency_profile_refusals(ci), <[String; 0]>::default());

    let unnamed = ci.replace("CARGO_DEPENDENCIES_TEST_OPT_LEVEL: \"1\"", "OTHER: \"1\"");
    let errors = dependency_profile_refusals(&unnamed);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("does not set `CARGO_DEPENDENCIES_TEST_OPT_LEVEL: \"1\"`"));

    let unwritten = ci.replace("[profile.test.package.\"*\"]", "[profile.test]");
    let errors = dependency_profile_refusals(&unwritten);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("ci.yml: no Test Suite step writes"));

    let lines: Vec<&str> = ci.lines().collect();
    let late = [&lines[..4], &lines[6..7], &lines[4..6], &lines[7..]]
        .concat()
        .join("\n");
    let errors = dependency_profile_refusals(&late);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with("ci.yml:5: runs before ci.yml:7 writes"),
        "{errors:?}"
    );
}

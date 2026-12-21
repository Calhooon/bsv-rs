//! CI runs every integration test binary: by a whole-suite step, or apart on purpose (#146).
//!
//! The Test Suite once enumerated its binaries by hand and drifted to 34 of
//! 73 files. This guard reads `.github/workflows/ci.yml`, `Cargo.toml` and
//! the top-level `tests/*.rs` (nothing else; no network, no environment) and
//! refuses, naming the file, any binary no step runs.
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
//! second lib run on the shipped feature set beside an `a8-read-in-place` one, the interpreter's
//! unit tests judged on both programs). [`shared_build_refusals`] pins both, and [`dependency_profile_refusals`] the dependencies' opt-level in the test profile
//! (a step writing the cargo home's configuration from a name rust-cache hashes into its key).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "arch_support/rules.rs"]
mod rules;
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
        "gated on `a8-read-in-place` and `internal-test-doors`, outside the house features; dhat installs a global allocator, so the memory step runs it",
        "script_read_in_place_peak_601",
    ),
    (
        "script_read_in_place_differential_601",
        "gated on `a8-read-in-place` and `internal-test-doors`, outside the house features; the all-features tracing step runs it",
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
        let (mut lib, mut doc, mut glob) = (false, false, false);
        let reached = words.iter().any(|w| w.starts_with('$'));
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

/// The Test Suite's part `test`'s lines, 1-based and half open (`  test:` to the next job); the
/// whole text when there is no such job (a fixture of steps alone).
fn test_job(ci: &str) -> (usize, usize) {
    job_span(ci, "test").unwrap_or_else(|| (1, ci.lines().count() + 1))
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
        let flag = condition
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
            "python3 -B -m unittest discover -s tools/gates -p 'test_gates.py'",
            "the local gates' tool's own tests on a stub workflow, table and plan",
        ),
        (
            "affected_tests.py check",
            "the check that the reached set lies within the whole",
        ),
        (
            "test_affected_tests.py",
            "the plan's own tests before the plan",
        ),
        (
            "python3 -B .github/scripts/rows_from_sources.py --check",
            "the rows' Python reading checked on the tree beside the Rust guard, #708",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_rows_from_sources.py'",
            "the rows' writer held to the identity on a copy of the tree, the rows lane",
        ),
        (
            "python3 -B .github/scripts/public_surface.py --check",
            "the public surface's snapshot held to the sources, #843",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'",
            "the surface script's own tests, the snapshot's writer held to the identity, #843",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_breaks.py'",
            "every breaking entry of the line in progress carries a migration the notes read, #910",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_line_summary.py'",
            "the release's changelog section carries every break and advisory of its line, held to its sources and the notes' reader",
        ),
        (
            "python3 -B .github/scripts/changelog_fragments.py --check",
            "every changelog fragment an entry and [Unreleased] holding the generated block alone",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_fragments.py'",
            "the fragments' script's own tests: the refusals, the order, the fold",
        ),
        (
            "python3 -B .github/scripts/guides_check.py --check",
            "every file and item a module guide names is in the tree, no table states a line count, #1329",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_guides_check.py'",
            "the guides check's own tests on their planted faults, #1329",
        ),
        (
            "python3 -B .github/scripts/links_check.py --check",
            "every relative link of README.md and docs/ resolves, #1341",
        ),
        (
            "python3 -B -m unittest discover -s .github/scripts -p 'test_links_check.py'",
            "the links check's own tests on their planted faults, #1341",
        ),
        (
            "python3 -m venv \"$RUNNER_TEMP/typos\"",
            "the spelling check's environment, outside the checkout, #1341",
        ),
        (
            "\"$RUNNER_TEMP/typos/bin/python\" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/typos-requirements.txt",
            "typos at the version and hash the requirements file pins, #1341",
        ),
        (
            "\"$RUNNER_TEMP/typos/bin/typos\" --config _typos.toml",
            "the spelling of the tree under _typos.toml, #1341",
        ),
        (
            "TYPOS=\"$RUNNER_TEMP/typos/bin/typos\" python3 -B -m unittest discover -s .github/scripts -p 'test_spelling.py'",
            "the spelling check's own tests on their planted misspellings, #1341",
        ),
        (
            "python3 -m venv \"$RUNNER_TEMP/taplo\"",
            "the TOML check's environment, outside the checkout, #1341",
        ),
        (
            "\"$RUNNER_TEMP/taplo/bin/python\" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/taplo-requirements.txt",
            "taplo at the version and hash the requirements file pins, #1341",
        ),
        (
            "mapfile -t toml < <(git ls-files '*.toml')",
            "the tracked TOML files the check reads, #1341",
        ),
        (
            "\"$RUNNER_TEMP/taplo/bin/taplo\" lint --no-schema \"${toml[@]}\"",
            "every tracked TOML file parses with no key written twice, #1341",
        ),
        (
            "\"$RUNNER_TEMP/taplo/bin/taplo\" fmt --check \"${toml[@]}\"",
            "every tracked TOML file in the layout taplo.toml states, #1341",
        ),
        (
            "TAPLO=\"$RUNNER_TEMP/taplo/bin/taplo\" python3 -B -m unittest discover -s .github/scripts -p 'test_toml.py'",
            "the TOML check's own tests on their planted faults, #1341",
        ),
    ] {
        if !ci.contains(needle) {
            errors.push(format!("ci.yml: no `{needle}` ({why})"));
        }
    }
    errors.extend(changelog_place_refusals(ci));
    errors.extend(scripts_job_refusals(ci));
    errors.extend(docs_place_refusals(
        ci,
        &GUIDES_PLAN_LINES,
        "a pull request that changes a guide alone",
    ));
    errors.extend(docs_place_refusals(
        ci,
        &LINKS_PLAN_LINES,
        "a pull request that changes a document alone",
    ));
    errors.extend(docs_place_refusals(
        ci,
        &SPELLING_PLAN_LINES,
        "a pull request that changes a document alone",
    ));
    errors.extend(docs_place_refusals(
        ci,
        &TOML_PLAN_LINES,
        "a pull request that changes a document alone",
    ));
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

/// The changelog's line of the plan step, held to its place as well as its presence (its two
/// test lines are [`SCRIPTS_JOB_LINES`]).
const CHANGELOG_PLAN_LINES: [&str; 1] =
    ["python3 -B .github/scripts/changelog_fragments.py --check"];

/// The job that runs the scripts' own tests, beside `checks` on every event (#1773), and the
/// job that reports the context `checks` for the two.
const SCRIPTS_JOB: &str = "scripts-tests";
const CHECKS_VERDICT_JOB: &str = "checks-verdict";

/// The test lines a docs-only pull request must still run (the changelog's, the guides', the
/// links', the spelling's and the TOML checks' own tests): each a command of [`SCRIPTS_JOB`],
/// which carries no condition, so no docs-only exit stands before them.
const SCRIPTS_JOB_LINES: [&str; 6] = [
    "python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_fragments.py'",
    "python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_breaks.py'",
    "python3 -B -m unittest discover -s .github/scripts -p 'test_guides_check.py'",
    "python3 -B -m unittest discover -s .github/scripts -p 'test_links_check.py'",
    "TYPOS=\"$RUNNER_TEMP/typos/bin/typos\" python3 -B -m unittest discover -s .github/scripts -p 'test_spelling.py'",
    "TAPLO=\"$RUNNER_TEMP/taplo/bin/taplo\" python3 -B -m unittest discover -s .github/scripts -p 'test_toml.py'",
];

/// The job reporting the context `checks`, whole: it runs whenever the two jobs it needs ran
/// (neither carries a condition, so on every event of the workflow), needs both, and its one step
/// fails unless each need's result is exactly `success`, the form of `tests (32-bit, affected)`.
const CHECKS_VERDICT: &str = r#"  checks-verdict:
    name: checks
    needs: [checks, scripts-tests]
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {}
    steps:
      - name: Both parts passed
        env:
          GATES: ${{ needs.checks.result }}
          SCRIPTS: ${{ needs.scripts-tests.result }}
        run: |
          echo "checks (gates): $GATES; checks (scripts' tests): $SCRIPTS"
          if [ "$GATES" != success ] || [ "$SCRIPTS" != success ]; then
            echo "::error::a part of checks did not pass: gates $GATES, scripts' tests $SCRIPTS"
            exit 1
          fi"#;

/// What lets a step of [`SCRIPTS_JOB`] end green past a failed command: a status absorbed by the
/// job or a step, the shell told not to stop, or a command's status replaced.
const ABSORBS: [&str; 5] = [
    "continue-on-error",
    "set +e",
    "|| true",
    "|| :",
    "|| exit 0",
];

/// Where the scripts' own tests run, one refusal a fault: [`SCRIPTS_JOB`] exists with no
/// condition on the job or a step, nothing in it absorbs a failure ([`ABSORBS`]) and each of its
/// `run:` blocks opens with `set -euo pipefail`, the job reporting `checks` is
/// [`CHECKS_VERDICT`] byte for byte, and each of [`SCRIPTS_JOB_LINES`] is a command of the job,
/// so a failing script test fails the required `checks` on every event, a docs-only pull
/// request's too.
fn scripts_job_refusals(ci: &str) -> Vec<String> {
    let Some(job) = job_text(ci, SCRIPTS_JOB) else {
        return vec![format!("ci.yml: no job `{SCRIPTS_JOB}`")];
    };
    let mut errors = Vec::new();
    if job.lines().any(|l| l.trim_start().starts_with("if:")) {
        errors.push(format!(
            "ci.yml: `{SCRIPTS_JOB}` carries a condition: a run it skips leaves the scripts' tests unrun"
        ));
    }
    for needle in ABSORBS {
        if job.contains(needle) {
            errors.push(format!(
                "ci.yml: `{SCRIPTS_JOB}` absorbs a failure by `{needle}`"
            ));
        }
    }
    let lines: Vec<&str> = job.lines().collect();
    for (at, line) in lines.iter().enumerate() {
        let opens = line.trim_start().strip_prefix("run:").map(str::trim);
        let strict = opens == Some("|")
            && lines
                .get(at + 1)
                .is_some_and(|next| next.trim() == "set -euo pipefail");
        if opens.is_some() && !strict {
            errors.push(format!(
                "ci.yml: a `run:` of `{SCRIPTS_JOB}` does not open with `set -euo pipefail`: a test line's failure before the last is lost"
            ));
        }
    }
    if sharded_check::job(ci, CHECKS_VERDICT_JOB) != Some(CHECKS_VERDICT) {
        errors.push(format!(
            "ci.yml: the job reporting `checks` is not the pinned verdict that fails unless `checks` and `{SCRIPTS_JOB}` both returned `success`: a failing script test could leave `checks` green"
        ));
    }
    let commands = command_lines(job);
    // a line the workflow does not hold at all is the needle loop's refusal
    for needle in SCRIPTS_JOB_LINES {
        if ci.contains(needle) && !commands.contains(&needle) {
            errors.push(format!(
                "ci.yml: `{needle}` is no command of `{SCRIPTS_JOB}`"
            ));
        }
    }
    errors
}

/// The Test Suite's plan step's name in ci.yml.
const PLAN_STEP: &str = "- name: Plan the targets the change reaches";

/// The plan step of the job `checks`, where the checks of the tree's documents and the scripts'
/// own tests run ahead of that job's docs-only exit (the name is the one `lint` and `semver` give
/// their plan steps too, so it is found inside the job).
const CHECKS_PLAN_STEP: &str = "- name: Plan whether the change is docs only";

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

/// The text of the step named `name` (`- name: ...` to the next step) inside the job `job`.
fn step_text<'a>(ci: &'a str, job: &str, name: &str) -> Option<&'a str> {
    let job = job_text(ci, job)?;
    let step = &job[job.find(name)?..];
    Some(
        step.match_indices("\n      - name:")
            .next()
            .map_or(step, |(end, _)| &step[..end]),
    )
}

/// A pull request that adds a changelog fragment alone is docs only: the plan it gets builds
/// nothing and every later step and gate is skipped. So the three lines that judge a fragment
/// (its form, the script's own tests, a break's migration) stand in `checks`' plan step itself,
/// as commands of their own, after the `fi` that ends the path of a run that is neither a pull
/// request nor a group of the merge queue and ahead of the plan (`affected_tests.py plan`),
/// where every pull request and every group runs them. A line the workflow holds elsewhere
/// (behind the plan, in another step or job, in a comment) is refused by name; a line the
/// workflow does not hold at all is the needle loop's refusal.
fn changelog_place_refusals(ci: &str) -> Vec<String> {
    let Some(step) = step_text(ci, "checks", CHECKS_PLAN_STEP) else {
        return vec![format!(
            "ci.yml: no step `{CHECKS_PLAN_STEP}` in the job `checks`"
        )];
    };
    let raw: Vec<&str> = step.lines().collect();
    let lines: Vec<&str> = raw.iter().map(|l| l.trim()).collect();
    // a command of the step itself stands at the depth of the event's `fi`: one nested in a
    // later branch (the merge queue's group's, ahead of its plan line) runs for some events
    let depth = |i: usize| raw[i].len() - raw[i].trim_start().len();
    let event = lines
        .iter()
        .position(|l| l.starts_with("if [ \"$EVENT\" != pull_request ]"));
    let from = event.and_then(|e| lines[e..].iter().position(|l| *l == "fi").map(|i| e + i));
    let to = lines
        .iter()
        .position(|l| !l.starts_with('#') && l.contains("affected_tests.py plan "));
    let (Some(from), Some(to)) = (from, to) else {
        return vec![
            "ci.yml: the plan step holds no `fi` of the event's path or no `affected_tests.py plan` line to place the changelog's lines between".to_owned(),
        ];
    };
    let mut errors = Vec::new();
    for needle in CHANGELOG_PLAN_LINES {
        let placed = lines
            .iter()
            .position(|l| *l == needle)
            .is_some_and(|i| from < i && i < to && depth(i) == depth(from));
        if ci.contains(needle) && !placed {
            errors.push(format!(
                "ci.yml: `{needle}` is no command of the plan step between the event's `fi` and the plan (`affected_tests.py plan`): a pull request that adds a changelog fragment alone is docs only and runs nothing after its plan"
            ));
        }
    }
    errors
}

/// The guides check's two lines (#1329), held to the plan step as the changelog's are: a pull
/// request that changes a guide (`CLAUDE.md`) alone is docs only and runs nothing after its plan.
const GUIDES_PLAN_LINES: [&str; 1] = ["python3 -B .github/scripts/guides_check.py --check"];

/// The links check's two lines (#1341), held to the plan step as the guides check's are: a pull
/// request that changes a document under `docs/` or `README.md` alone is docs only and runs
/// nothing after its plan.
const LINKS_PLAN_LINES: [&str; 1] = ["python3 -B .github/scripts/links_check.py --check"];

/// The spelling check's lines (#1341), held to the plan step as the links check's are: its
/// install and its run, so a pull request that changes a document alone has its spelling read.
const SPELLING_PLAN_LINES: [&str; 3] = [
    "python3 -m venv \"$RUNNER_TEMP/typos\"",
    "\"$RUNNER_TEMP/typos/bin/python\" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/typos-requirements.txt",
    "\"$RUNNER_TEMP/typos/bin/typos\" --config _typos.toml",
];

/// The TOML check's lines (#1341), held to the plan step as the spelling check's are: its
/// install, the files it reads, its two runs and its own tests, ahead of the docs-only exit.
const TOML_PLAN_LINES: [&str; 5] = [
    "python3 -m venv \"$RUNNER_TEMP/taplo\"",
    "\"$RUNNER_TEMP/taplo/bin/python\" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/taplo-requirements.txt",
    "mapfile -t toml < <(git ls-files '*.toml')",
    "\"$RUNNER_TEMP/taplo/bin/taplo\" lint --no-schema \"${toml[@]}\"",
    "\"$RUNNER_TEMP/taplo/bin/taplo\" fmt --check \"${toml[@]}\"",
];

/// `changelog_place_refusals`' rule for the lines of a check a docs-only pull request needs
/// (the guides check's, the links check's): each a command of the plan step between the
/// event's `fi` and the plan, at the `fi`'s depth, `who` naming the pull request that would
/// pass unchecked. A missing step or bound is `changelog_place_refusals`' refusal already.
fn docs_place_refusals(ci: &str, needles: &[&str], who: &str) -> Vec<String> {
    let Some(step) = step_text(ci, "checks", CHECKS_PLAN_STEP) else {
        return Vec::new();
    };
    let raw: Vec<&str> = step.lines().collect();
    let lines: Vec<&str> = raw.iter().map(|l| l.trim()).collect();
    let depth = |i: usize| raw[i].len() - raw[i].trim_start().len();
    let event = lines
        .iter()
        .position(|l| l.starts_with("if [ \"$EVENT\" != pull_request ]"));
    let from = event.and_then(|e| lines[e..].iter().position(|l| *l == "fi").map(|i| e + i));
    let to = lines
        .iter()
        .position(|l| !l.starts_with('#') && l.contains("affected_tests.py plan "));
    let (Some(from), Some(to)) = (from, to) else {
        return Vec::new();
    };
    needles
        .iter()
        .copied()
        .filter(|needle| {
            ci.contains(needle)
                && !lines
                    .iter()
                    .position(|l| l == needle)
                    .is_some_and(|i| from < i && i < to && depth(i) == depth(from))
        })
        .map(|needle| {
            format!("ci.yml: `{needle}` is no command of the plan step between the event's `fi` and the plan (`affected_tests.py plan`): {who} is docs only and runs nothing after its plan")
        })
        .collect()
}

#[test]
fn the_guides_checks_lines_stand_in_the_plan_step_ahead_of_the_plan() {
    docs_lines_stand_in_the_plan_step(
        &GUIDES_PLAN_LINES,
        "a pull request that changes a guide alone",
    );
}

#[test]
fn the_links_checks_lines_stand_in_the_plan_step_ahead_of_the_plan() {
    docs_lines_stand_in_the_plan_step(
        &LINKS_PLAN_LINES,
        "a pull request that changes a document alone",
    );
}

#[test]
fn the_spelling_checks_lines_stand_in_the_plan_step_ahead_of_the_plan() {
    docs_lines_stand_in_the_plan_step(
        &SPELLING_PLAN_LINES,
        "a pull request that changes a document alone",
    );
}

#[test]
fn the_toml_checks_lines_stand_in_the_plan_step_ahead_of_the_plan() {
    docs_lines_stand_in_the_plan_step(
        &TOML_PLAN_LINES,
        "a pull request that changes a document alone",
    );
}

/// The scripts' tests' job (#1773): the tree's shape passes, and each fault is refused by name:
/// a line a docs-only pull request needs moved out of the job, the job given a condition, and the
/// job reporting `checks` no longer needing it.
#[test]
fn the_scripts_tests_run_in_a_job_checks_needs_with_no_condition_1773() {
    let ci = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/ci.yml"
    ))
    .expect("ci.yml")
    .replace("\r\n", "\n");
    for text in [ci.as_str(), REACHED_CI] {
        assert_eq!(scripts_job_refusals(text), Vec::<String>::new());
        for needle in SCRIPTS_JOB_LINES {
            let line = format!("          {needle}\n");
            let job = job_text(text, SCRIPTS_JOB).expect("the job");
            assert_eq!(job.matches(&line).count(), 1, "{needle}");
            // moved into the plan step of `checks`, behind its docs-only exit's reach
            let (head, tail) = text.split_at(text.find("\n  scripts-tests:\n").expect("the job"));
            let moved = format!("{head}{}", tail.replacen(&line, "", 1)).replacen(
                "          python3 -B .github/scripts/public_surface.py --check\n",
                &format!("          python3 -B .github/scripts/public_surface.py --check\n{line}"),
                1,
            );
            assert_eq!(
                scripts_job_refusals(&moved),
                [format!(
                    "ci.yml: `{needle}` is no command of `{SCRIPTS_JOB}`"
                )]
            );
        }
        let gated = text.replacen(
            "  scripts-tests:\n    name: checks (scripts' tests)\n",
            "  scripts-tests:\n    name: checks (scripts' tests)\n    if: github.event_name != 'pull_request'\n",
            1,
        );
        assert_ne!(gated, text);
        assert_eq!(scripts_job_refusals(&gated).len(), 1);
    }
    // each way the required `checks` could stay green past a failing script test, planted in the
    // tree's own workflow and refused by one refusal
    let not_verdict = format!("ci.yml: the job reporting `checks` is not the pinned verdict that fails unless `checks` and `{SCRIPTS_JOB}` both returned `success`: a failing script test could leave `checks` green");
    let absorbs = |needle: &str| format!("ci.yml: `{SCRIPTS_JOB}` absorbs a failure by `{needle}`");
    let first_test = "          python3 -B -m unittest discover -s .github/scripts -p 'test_rows_from_sources.py'\n";
    for (what, from, to, refusal) in [
        (
            "continue-on-error on the scripts' job",
            "  scripts-tests:\n    name: checks (scripts' tests)\n",
            "  scripts-tests:\n    name: checks (scripts' tests)\n    continue-on-error: true\n",
            absorbs("continue-on-error"),
        ),
        (
            "continue-on-error on its step",
            "      - name: Run the scripts' own tests\n",
            "      - name: Run the scripts' own tests\n        continue-on-error: true\n",
            absorbs("continue-on-error"),
        ),
        (
            "the shell told not to stop",
            "          set -euo pipefail\n          # the rows' writer",
            "          set -euo pipefail\n          set +e\n          # the rows' writer",
            absorbs("set +e"),
        ),
        (
            "a test line's status replaced",
            first_test,
            "          python3 -B -m unittest discover -s .github/scripts -p 'test_rows_from_sources.py' || true\n",
            absorbs("|| true"),
        ),
        (
            "the step's shell not stopping on a failure",
            "          set -euo pipefail\n          # the rows' writer",
            "          # the rows' writer",
            "ci.yml: a `run:` of `scripts-tests` does not open with `set -euo pipefail`: a test line's failure before the last is lost".to_owned(),
        ),
        (
            "continue-on-error on the verdict",
            "  checks-verdict:\n    name: checks\n",
            "  checks-verdict:\n    name: checks\n    continue-on-error: true\n",
            not_verdict.clone(),
        ),
        (
            "a verdict that needs one part alone",
            "    needs: [checks, scripts-tests]\n",
            "    needs: [checks]\n",
            not_verdict.clone(),
        ),
        (
            "a verdict that reads one need alone",
            "          if [ \"$GATES\" != success ] || [ \"$SCRIPTS\" != success ]; then\n",
            "          if [ \"$GATES\" != success ]; then\n",
            not_verdict.clone(),
        ),
        (
            "a verdict that passes on a skipped part",
            "|| [ \"$SCRIPTS\" != success ]; then\n",
            "|| { [ \"$SCRIPTS\" != success ] && [ \"$SCRIPTS\" != skipped ]; }; then\n",
            not_verdict.clone(),
        ),
        (
            "a verdict skipped when a part fails",
            "    needs: [checks, scripts-tests]\n    if: always()\n",
            "    needs: [checks, scripts-tests]\n    if: success()\n",
            not_verdict.clone(),
        ),
        (
            "a verdict that never fails",
            "            exit 1\n          fi\n\n  # The node's oracle",
            "            exit 0\n          fi\n\n  # The node's oracle",
            not_verdict,
        ),
    ] {
        assert_eq!(ci.matches(from).count(), 1, "{what}");
        let planted = ci.replacen(from, to, 1);
        assert_eq!(scripts_job_refusals(&planted), [refusal], "{what}");
    }
}

/// The job reporting the context `Test Suite (<os>, <rust>)`, whole: it runs whenever the two
/// parts it needs ran (neither carries a condition), needs both, carries their matrix so each
/// cell keeps its name, and its one step fails unless each need's result is exactly `success`,
/// the form of [`CHECKS_VERDICT`].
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
            "cargo test --doc --all-features 2>&1 | tee \"$RUNNER_TEMP/doc-suite.log\"",
            "cargo test --all-features --test arch_non_exhaustive_pins_819 -- --ignored --exact the_doc_suite_ran_every_pinned_block_819",
        ],
    ),
    (
        "test-integration",
        &[
            "cargo nextest run --features \"full,http,websocket\" --test '*' --no-fail-fast --cargo-verbose",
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
          python3 -B -m unittest discover -s .github/scripts -p 'test_affected_tests.py'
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

/// Where the Test Suite's two parts and its verdict can go wrong, one refusal a fault: each part
/// exists with no condition and no `needs:`, absorbs no failure ([`ABSORBS`]), plans by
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
    let whole = "        run: cargo nextest run --features \"full,http,websocket\" --test '*' --no-fail-fast --cargo-verbose\n";
    let unit_step = format!(
        "      - name: Run unit tests\n        if: steps.plan.outputs.lib == 'true'\n{unit}\n"
    );
    let whole_step = format!("      - name: Run every integration test\n        if: steps.plan.outputs.whole == 'true'\n{whole}\n");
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
                    one[5],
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
                    "cargo nextest run --features \"full\" --test '*' --no-fail-fast --cargo-verbose",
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

/// Each of `needles` dropped from the plan step is the needle loop's refusal, and each moved
/// behind the plan is refused by name.
fn docs_lines_stand_in_the_plan_step(needles: &[&str], who: &str) {
    let table = feature_table(MANIFEST);
    assert_eq!(reached_refusals(REACHED_CI, &table), Vec::<String>::new());
    for &needle in needles {
        let line = format!("          {needle}\n");
        assert_eq!(REACHED_CI.matches(&line).count(), 1);
        // dropped: the needle loop's refusal
        let dropped = REACHED_CI.replace(&line, "");
        assert!(reached_refusals(&dropped, &table)
            .iter()
            .any(|e| e.starts_with(&format!("ci.yml: no `{needle}`"))));
        // moved behind the plan, after its last line
        let moved = dropped.replace(
            CHECKS_PLAN_LINE,
            &format!("{CHECKS_PLAN_LINE}          {needle}\n"),
        );
        assert_ne!(moved, dropped);
        assert_eq!(
            reached_refusals(&moved, &table),
            [format!("ci.yml: `{needle}` is no command of the plan step between the event's `fi` and the plan (`affected_tests.py plan`): {who} is docs only and runs nothing after its plan")]
        );
    }
}

/// The Python test lines the Test Suite's plan step runs: the planner's own tests, ahead of
/// the plan whose reached set the job then trusts. Every other test of the scripts runs in
/// `checks`, which no step of the suite waits on: in the suite's plan step they stood ahead of
/// its Rust, 287 to 425 seconds of it on three hosted runs (jobs 155879821154, 155930174652,
/// 155911234144).
const SUITE_PLAN_TESTS: [&str; 1] =
    ["python3 -B -m unittest discover -s .github/scripts -p 'test_affected_tests.py'"];

/// Whether a file name has the `.py` extension.
fn is_python(name: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext == "py")
}

/// Whether a line of a step runs a Python test file: a `unittest` run, or a word naming a
/// `test_*.py` file.
fn runs_a_python_test(line: &str) -> bool {
    line.contains("unittest")
        || line
            .split(|c: char| c.is_whitespace() || c == '\'' || c == '"')
            .filter_map(|word| word.rsplit('/').next())
            .any(|name| name.starts_with("test_") && is_python(name))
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

/// No step of the Test Suite's job runs a Python test file but `SUITE_PLAN_TESTS`, and its plan
/// step runs each of them. The whole job is read, so a test of the scripts written into a step
/// of its own, beside the plan step, is refused as one written into the plan step is. Each
/// refusal one line.
fn suite_plan_test_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for part in SUITE_PARTS {
        let (Some(job), Some(step)) = (job_text(ci, part), step_text(ci, part, PLAN_STEP)) else {
            errors.push(format!("ci.yml: no step `{PLAN_STEP}` in the job `{part}`"));
            continue;
        };
        for line in command_lines(job).iter().filter(|l| runs_a_python_test(l)) {
            if !SUITE_PLAN_TESTS.contains(line) {
                errors.push(format!(
                    "ci.yml: the Test Suite job `{part}` runs `{line}`: a test of the scripts runs in `checks`, off the suite's path"
                ));
            }
        }
        let commands = command_lines(step);
        for needle in SUITE_PLAN_TESTS {
            if !commands.contains(&needle) {
                errors.push(format!(
                    "ci.yml: the Test Suite's plan step of `{part}` does not run `{needle}` (the planner's own tests, ahead of its plan)"
                ));
            }
        }
    }
    errors
}

/// The scripts' test files that another job runs, each with that job: the planner's own tests in
/// the Test Suite's plan step, ahead of the plan they prove, and three a job of their own runs
/// on every pull request into `main` and every group of the merge queue. Every other file runs in
/// `checks`.
const RUN_BY_ANOTHER_JOB: [(&str, &str); 4] = [
    ("test_affected_tests.py", "test"),
    ("test_dependents.py", "dependents-plan"),
    ("test_duplicate_versions.py", "lint"),
    ("test_public_text.py", "lint"),
];

/// Whether a line of `text` that is no comment runs `unittest discover -s <folder> -p '<p>'`
/// with a pattern `p` that matches `file` (`*` standing for any run of characters, once).
fn discovers(text: &str, folder: &str, file: &str) -> bool {
    let head = format!("unittest discover -s {folder} -p '");
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| l.split(head.as_str()).nth(1))
        .filter_map(|rest| rest.split('\'').next())
        .any(|pattern| match pattern.split_once('*') {
            Some((start, end)) => {
                file.len() >= start.len() + end.len()
                    && file.starts_with(start)
                    && file.ends_with(end)
            }
            None => pattern == file,
        })
}

/// Every `test_*.py` under `.github/scripts` is named by a line of `checks` or is a row of
/// `RUN_BY_ANOTHER_JOB` whose job names it, and `tools/gates/test_gates.py` is named by a line of
/// `checks`. Each refusal one line.
fn scripts_tests_in_checks_refusals(ci: &str, files: &[String]) -> Vec<String> {
    // the context `checks` is the job `checks` and the scripts' tests' job beside it (#1773)
    let (Some(gates), Some(scripts)) = (job_text(ci, "checks"), job_text(ci, SCRIPTS_JOB)) else {
        return vec![format!("ci.yml: no job `checks` or no job `{SCRIPTS_JOB}`")];
    };
    let both = format!("{gates}{scripts}");
    let checks = both.as_str();
    let mut errors = Vec::new();
    for file in files {
        match RUN_BY_ANOTHER_JOB.iter().find(|(name, _)| name == file) {
            Some((_, job)) => {
                if !job_text(ci, job).is_some_and(|text| discovers(text, ".github/scripts", file)) {
                    errors.push(format!(
                        "ci.yml: `{file}` is run by the job `{job}` by its row, and no line of that job names it"
                    ));
                }
            }
            None => {
                if !discovers(checks, ".github/scripts", file) {
                    errors.push(format!(
                        "ci.yml: no line of `checks` runs `.github/scripts/{file}`"
                    ));
                }
            }
        }
    }
    if !discovers(checks, "tools/gates", "test_gates.py") {
        errors.push("ci.yml: no line of `checks` runs `tools/gates/test_gates.py`".to_owned());
    }
    errors
}

/// The scripts' own test files: every `test_*.py` under `.github/scripts`, sorted.
fn scripts_test_files() -> Vec<String> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/scripts");
    let mut found: Vec<String> = fs::read_dir(&root)
        .expect("read .github/scripts")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with("test_") && is_python(name))
        .collect();
    found.sort();
    found
}

#[test]
fn the_suites_plan_step_runs_the_planners_own_tests_alone() {
    // RED on 629bbcaae5, whose plan step ran eighteen more test lines ahead of the suite's Rust
    let (ci, _, _) = tree();
    let errors = suite_plan_test_refusals(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // a test of the scripts written back into the plan step, ahead of the plan
    let own = format!("          {}\n", SUITE_PLAN_TESTS[0]);
    // one plan step in each of the Test Suite's two parts
    assert_eq!(ci.matches(&own).count(), SUITE_PARTS.len());
    let speed = "python3 -B -m unittest discover -s .github/scripts -p 'test_speed_guards.py'";
    for part in SUITE_PARTS {
        let back = in_part(&ci, part, &own, &format!("{own}          {speed}\n"));
        assert_eq!(
            suite_plan_test_refusals(&back),
            [format!("ci.yml: the Test Suite job `{part}` runs `{speed}`: a test of the scripts runs in `checks`, off the suite's path")]
        );
        let dropped = in_part(&ci, part, &own, "");
        assert_eq!(
            suite_plan_test_refusals(&dropped),
            [format!("ci.yml: the Test Suite's plan step of `{part}` does not run `{}` (the planner's own tests, ahead of its plan)", SUITE_PLAN_TESTS[0])]
        );
    }
    // the same line in a step of its own, beside the plan step: the whole job is read
    let job_at = ci.find("\n  test:\n").expect("the job `test`");
    let install = "      - name: Install Rust";
    for run in [
        format!("        run: {speed}\n"),
        format!("        run: |\n          {speed}\n"),
    ] {
        let new_step = ci[..job_at].to_owned()
            + &ci[job_at..].replacen(
                install,
                &format!("      - name: Scripts\n{run}{install}"),
                1,
            );
        assert_ne!(new_step, ci, "the job `test` has a step `Install Rust`");
        assert!(
            job_text(&new_step, "test").is_some_and(|job| job.contains("- name: Scripts\n")),
            "the new step stands in the job `test`"
        );
        assert_eq!(
            suite_plan_test_refusals(&new_step),
            [format!("ci.yml: the Test Suite job `test` runs `{speed}`: a test of the scripts runs in `checks`, off the suite's path")]
        );
    }
    // written by the file's path, or through another runner, still a test of the scripts
    let direct = "python3 -B .github/scripts/test_toml.py";
    let by_path = ci.replacen(&own, &format!("{own}          {direct}\n"), 1);
    assert_eq!(suite_plan_test_refusals(&by_path).len(), 1);
}

#[test]
fn every_scripts_test_file_is_named_by_checks() {
    // RED on 629bbcaae5, where `checks` named seven of the thirty-one files
    let (ci, _, _) = tree();
    let files = scripts_test_files();
    assert!(files.len() > 20, "{files:?}");
    let errors = scripts_tests_in_checks_refusals(&ci, &files);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // a new file nobody names, or one whose line leaves `checks`
    let mut grown = files.clone();
    grown.push("test_new_tool.py".to_owned());
    assert_eq!(
        scripts_tests_in_checks_refusals(&ci, &grown),
        ["ci.yml: no line of `checks` runs `.github/scripts/test_new_tool.py`"]
    );
    let line =
        "          python3 -B -m unittest discover -s .github/scripts -p 'test_speed_guards.py'\n";
    assert_eq!(ci.matches(line).count(), 1);
    assert_eq!(
        scripts_tests_in_checks_refusals(&ci.replace(line, ""), &files),
        ["ci.yml: no line of `checks` runs `.github/scripts/test_speed_guards.py`"]
    );
    // written as a comment of the step it is no line of it
    let commented = ci.replace(line, &line.replacen("python3", "# python3", 1));
    assert_eq!(
        scripts_tests_in_checks_refusals(&commented, &files).len(),
        1
    );
    // a row of another job whose job no longer names it
    let public_text = "python3 -B -m unittest discover -s .github/scripts -p 'test_public_text.py'";
    assert_eq!(ci.matches(public_text).count(), 1);
    assert_eq!(
        scripts_tests_in_checks_refusals(&ci.replace(public_text, "true"), &files),
        ["ci.yml: `test_public_text.py` is run by the job `lint` by its row, and no line of that job names it"]
    );
    let gates = "python3 -B -m unittest discover -s tools/gates -p 'test_gates.py'";
    assert_eq!(ci.matches(gates).count(), 1);
    assert_eq!(
        scripts_tests_in_checks_refusals(&ci.replace(gates, "true"), &files),
        ["ci.yml: no line of `checks` runs `tools/gates/test_gates.py`"]
    );
}

/// Speed loop three (#672): in the Test Suite job exactly one step runs the lib's unit tests (the
/// unit step's `--lib`; a whole-suite `--tests` runs them again, `--test '*'` does not, so a job
/// without the unit step runs them nowhere: the #691 fold's refusal), save one more on the
/// shipped feature set where the first carries `a8-read-in-place` (#601 step 3), and the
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
    // #601 step 3: a lib run on a feature set carrying the unstable `a8-read-in-place` runs
    // the interpreter's unit tests on the Bytes program, so the shipped path's are judged by
    // one more lib run on a feature set without it, and that second run is the only one.
    let unstable = |s: &Step| s.features.contains(UNSTABLE_READ);
    if let Some(first) = libs.iter().find(|s| unstable(s)) {
        if !libs.iter().any(|s| !unstable(s)) {
            errors.push(format!(
                "ci.yml:{}: the lib's unit tests run with `{UNSTABLE_READ}` alone; no step runs them on the shipped feature set (#601)",
                first.line
            ));
        }
    }
    for step in libs.iter().skip(1) {
        let shipped_twin = libs.len() == 2 && unstable(libs[0]) != unstable(step);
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

/// The unstable feature under which the interpreter runs the Bytes program (#601 step 3).
const UNSTABLE_READ: &str = "a8-read-in-place";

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

/// The doc step and the step after it that reads its log for every
/// `#[non_exhaustive]` pin (#819's third fold), byte for byte: the doc
/// suite's own lines are that pin's evidence, so the log is written under
/// bash with `pipefail` (a failing suite fails the step) and read on the
/// same condition. Pinned through the opening line of the step that follows
/// them (#819's fourth fold), so nothing can be appended to either step
/// (a `continue-on-error: true` after the reader's `run:` let a failing
/// reader pass the job: the third re-read's fault A).
const DOC_LOG_STEPS: &str = r#"      - name: Run doc tests
        if: steps.plan.outputs.doc == 'true'
        shell: bash
        run: cargo test --doc --all-features 2>&1 | tee "$RUNNER_TEMP/doc-suite.log"

      # every pinned type's two blocks and the pin macros' own doc tests ran
      # and passed, read from the doc suite's lines (#819's third fold)
      - name: Read every pin's lines in the doc suite
        if: steps.plan.outputs.doc == 'true'
        shell: bash
        env:
          BSV_DOC_SUITE_LOG: ${{ runner.temp }}/doc-suite.log
        run: cargo test --all-features --test arch_non_exhaustive_pins_819 -- --ignored --exact the_doc_suite_ran_every_pinned_block_819

      # #668: the plan reached nothing; the required context reports green
      - name: Nothing to build
"#;

/// The Test Suite job's keys, beside its id (#819's fifth fold).
const TEST_JOB_KEYS: &[&str] = &["name", "runs-on", "permissions", "env", "strategy", "steps"];

/// The keys of each of the two steps [`DOC_LOG_STEPS`] holds.
const DOC_STEP_KEYS: &[&str] = &["name", "if", "shell", "env", "run"];

/// The opening lines of the two steps [`DOC_LOG_STEPS`] holds.
const DOC_STEP_HEADS: [&str; 2] = [
    "      - name: Run doc tests",
    "      - name: Read every pin's lines in the doc suite",
];

/// The spaces before a line's text (a tab is not a space, so a tab-led line
/// reads as 0).
fn spaces(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// The keys of one YAML mapping, by an exact allowlist (#819's fifth fold;
/// the reading of `WORKFLOW_KEYS` in `tests/arch_ci_pr_runs_the_required_set.rs`:
/// the literal text before the colon, trimmed). `lines` are the mapping's
/// lines after its opening one (a job's id, a step's `- ` line, whose own key
/// `opening` is); every line YAML reads at the mapping's level or above
/// (indented fewer than `depth + 2` spaces, comments and blank lines aside)
/// must sit at `depth` and name a key of `allowed`, each once. A key in any
/// other spelling (a quoted key, an escape, a tag, a space before the colon)
/// is not in the list and is refused by its line, as is a line at any other
/// indentation (a tab among them).
fn key_refusals(
    what: &str,
    opening: Option<(usize, &str)>,
    lines: &[(usize, &str)],
    depth: usize,
    allowed: &[&str],
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    let keyed = opening.into_iter().chain(
        lines
            .iter()
            .copied()
            .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .filter(|(_, l)| spaces(l) < depth + 2),
    );
    for (number, line) in keyed {
        let text = line.trim();
        let key = text.split(':').next().unwrap_or(text).trim_end();
        let at_depth = opening.is_some_and(|(n, _)| n == number) || spaces(line) == depth;
        if !at_depth || !text.contains(':') || !allowed.contains(&key) {
            errors.push(format!(
                "ci.yml:{number}: {what} carries `{text}`, whose key is not one of {allowed:?} at {depth} spaces"
            ));
        } else if seen.contains(&key) {
            errors.push(format!("ci.yml:{number}: {what} carries `{key}:` twice"));
        } else {
            seen.push(key);
        }
    }
    errors
}

/// The Test Suite job's keys are [`TEST_JOB_KEYS`] and each of the two steps
/// [`DOC_LOG_STEPS`] holds carries [`DOC_STEP_KEYS`] alone (#819's fifth
/// fold: `continue-on-error` written as `"continue\u002Don-error"` or after a
/// `!!str` tag passed the line check of [`doc_log_refusals`], the fourth
/// re-read's plant 3).
fn job_key_refusals(ci: &str) -> Vec<String> {
    let part = |(from, to): (usize, usize)| -> Vec<(usize, &str)> {
        ci.lines()
            .enumerate()
            .map(|(at, l)| (at + 1, l))
            .filter(|(n, _)| (from + 1..to).contains(n))
            .collect()
    };
    let mut errors: Vec<String> = suite_spans(ci)
        .into_iter()
        .flat_map(|span| key_refusals("the Test Suite job", None, &part(span), 4, TEST_JOB_KEYS))
        .collect();
    let lines = part(test_job(ci));
    for head in DOC_STEP_HEADS {
        let Some(open) = lines.iter().position(|(_, l)| *l == head) else {
            errors.push(format!(
                "ci.yml: no step `{}` in the Test Suite job",
                head.trim()
            ));
            continue;
        };
        let body: Vec<(usize, &str)> = lines[open + 1..]
            .iter()
            .copied()
            .take_while(|(_, l)| {
                l.trim().is_empty() || l.trim_start().starts_with('#') || spaces(l) > 6
            })
            .collect();
        let (number, line) = lines[open];
        let opening = (number, line.trim_start().trim_start_matches("- "));
        errors.extend(key_refusals(
            &format!("the step `{}`", head.trim()),
            Some(opening),
            &body,
            8,
            DOC_STEP_KEYS,
        ));
    }
    errors
}

/// The Test Suite job carries [`DOC_LOG_STEPS`] once, its one doc step is
/// the one inside it, and no line of the job carries `continue-on-error`, on
/// a step or at job level (#819's fourth fold; the form #853 holds for
/// `sibling`): a failure absorbed is no evidence.
fn doc_log_refusals(ci: &str, table: &[(String, Vec<String>)]) -> Vec<String> {
    let mut errors = Vec::new();
    let (from, to) = test_job(ci);
    let spans = suite_spans(ci);
    for (number, line) in ci.lines().enumerate().map(|(at, l)| (at + 1, l)) {
        let text = line
            .trim_start()
            .trim_start_matches("- ")
            .trim_start_matches(['"', '\'']);
        if within(&spans, number) && !text.starts_with('#') && text.starts_with("continue-on-error")
        {
            errors.push(format!(
                "ci.yml:{number}: the Test Suite job carries `continue-on-error`, which would absorb the doc log reader's failure: `{}`",
                line.trim()
            ));
        }
    }
    errors.extend(job_key_refusals(ci));
    let count = ci.matches(DOC_LOG_STEPS).count();
    if count != 1 {
        errors.push(format!(
            "ci.yml: the doc step and its log's reader (DOC_LOG_STEPS) appear {count} times, where once"
        ));
        return errors;
    }
    let start = ci[..ci.find(DOC_LOG_STEPS).unwrap_or_default()]
        .lines()
        .count()
        + 1;
    let end = start + DOC_LOG_STEPS.lines().count();
    if !(from..to).contains(&start) {
        errors.push(
            "ci.yml: the doc step and its log's reader stand outside the Test Suite job".into(),
        );
    }
    for step in steps(ci, table).iter().filter(|s| s.doc) {
        if !(start..end).contains(&step.line) {
            errors.push(format!(
                "ci.yml:{}: a doc step whose log no step reads (#819: the pins' evidence is the doc suite's lines)",
                step.line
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
    let errors = doc_log_refusals(&ci, &feature_table(&manifest));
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
          python3 -B -m unittest discover -s .github/scripts -p 'test_affected_tests.py'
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
      - name: Plan whether the change is docs only
        run: |
          if [ "$EVENT" != pull_request ] && [ "$EVENT" != merge_group ]; then
            echo "docs_only=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          python3 -B .github/scripts/rows_from_sources.py --check
          python3 -B .github/scripts/public_surface.py --check
          python3 -B .github/scripts/guides_check.py --check
          python3 -B .github/scripts/links_check.py --check
          python3 -m venv "$RUNNER_TEMP/typos"
          "$RUNNER_TEMP/typos/bin/python" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/typos-requirements.txt
          "$RUNNER_TEMP/typos/bin/typos" --config _typos.toml
          python3 -m venv "$RUNNER_TEMP/taplo"
          "$RUNNER_TEMP/taplo/bin/python" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/taplo-requirements.txt
          mapfile -t toml < <(git ls-files '*.toml')
          "$RUNNER_TEMP/taplo/bin/taplo" lint --no-schema "${toml[@]}"
          "$RUNNER_TEMP/taplo/bin/taplo" fmt --check "${toml[@]}"
          python3 -B .github/scripts/changelog_fragments.py --check
          runs=$(grep -o -- '--test [a-z0-9_]*' .github/workflows/ci.yml | awk '{print $2}' | sort -u | paste -sd, -)
          if [ "$EVENT" = merge_group ]; then
            python3 -B .github/scripts/affected_tests.py plan --group "$GROUP_BASE" "$GROUP_HEAD" --runs "$runs" --output "$RUNNER_TEMP/affected.json"
            exit 0
          fi
          python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --runs "$runs" --output "$RUNNER_TEMP/affected.json"
      - name: front-pages
        run: |
          python3 -B -m unittest discover -s .github/scripts -p 'test_front_pages.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_breaks.py'
  scripts-tests:
    name: checks (scripts' tests)
    steps:
      - name: Run the scripts' own tests
        run: |
          set -euo pipefail
          python3 -B -m unittest discover -s .github/scripts -p 'test_rows_from_sources.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_line_summary.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_fragments.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_breaks.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_guides_check.py'
          python3 -B -m unittest discover -s .github/scripts -p 'test_links_check.py'
          python3 -B -m unittest discover -s tools/gates -p 'test_gates.py'
          TYPOS="$RUNNER_TEMP/typos/bin/typos" python3 -B -m unittest discover -s .github/scripts -p 'test_spelling.py'
          TAPLO="$RUNNER_TEMP/taplo/bin/taplo" python3 -B -m unittest discover -s .github/scripts -p 'test_toml.py'
  checks-verdict:
    name: checks
    needs: [checks, scripts-tests]
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {}
    steps:
      - name: Both parts passed
        env:
          GATES: ${{ needs.checks.result }}
          SCRIPTS: ${{ needs.scripts-tests.result }}
        run: |
          echo "checks (gates): $GATES; checks (scripts' tests): $SCRIPTS"
          if [ "$GATES" != success ] || [ "$SCRIPTS" != success ]; then
            echo "::error::a part of checks did not pass: gates $GATES, scripts' tests $SCRIPTS"
            exit 1
          fi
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
    // the rows' two readings left unchecked against each other on the tree (#708)
    let undrifted = REACHED_CI.replace("rows_from_sources.py --check", "rows_from_sources.py");
    assert_eq!(
        reached_refusals(&undrifted, &table),
        ["ci.yml: no `python3 -B .github/scripts/rows_from_sources.py --check` (the rows' Python reading checked on the tree beside the Rust guard, #708)"]
    );
    // the writer's identity on the tree left unrun (the rows lane)
    let unheld = REACHED_CI.replace("'test_rows_from_sources.py'", "'test_rows.py'");
    assert_eq!(
        reached_refusals(&unheld, &table),
        ["ci.yml: no `python3 -B -m unittest discover -s .github/scripts -p 'test_rows_from_sources.py'` (the rows' writer held to the identity on a copy of the tree, the rows lane)"]
    );
    // the public surface's snapshot left unchecked against the sources (#843)
    let unpinned = REACHED_CI.replace("public_surface.py --check", "public_surface.py");
    assert_eq!(
        reached_refusals(&unpinned, &table),
        ["ci.yml: no `python3 -B .github/scripts/public_surface.py --check` (the public surface's snapshot held to the sources, #843)"]
    );
    let untested = REACHED_CI.replace("'test_public_surface.py'", "'test_surface.py'");
    assert_eq!(
        reached_refusals(&untested, &table),
        ["ci.yml: no `python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'` (the surface script's own tests, the snapshot's writer held to the identity, #843)"]
    );
    // the changelog's breaks left unread against the notes' reader (#910)
    let unread = REACHED_CI.replace("'test_changelog_breaks.py'", "'test_changelog.py'");
    assert_eq!(
        reached_refusals(&unread, &table),
        ["ci.yml: no `python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_breaks.py'` (every breaking entry of the line in progress carries a migration the notes read, #910)"]
    );
    // the release's section left unheld against the line's breaks and advisories
    let unsummed = REACHED_CI.replace("'test_line_summary.py'", "'test_summary.py'");
    assert_eq!(
        reached_refusals(&unsummed, &table),
        ["ci.yml: no `python3 -B -m unittest discover -s .github/scripts -p 'test_line_summary.py'` (the release's changelog section carries every break and advisory of its line, held to its sources and the notes' reader)"]
    );
    // the changelog's fragments left unchecked, or their script untested
    let unchecked = REACHED_CI.replace("changelog_fragments.py --check", "changelog_fragments.py");
    assert_eq!(
        reached_refusals(&unchecked, &table),
        ["ci.yml: no `python3 -B .github/scripts/changelog_fragments.py --check` (every changelog fragment an entry and [Unreleased] holding the generated block alone)"]
    );
    let unfolded = REACHED_CI.replace("'test_changelog_fragments.py'", "'test_fragments.py'");
    assert_eq!(
        reached_refusals(&unfolded, &table),
        ["ci.yml: no `python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_fragments.py'` (the fragments' script's own tests: the refusals, the order, the fold)"]
    );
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

/// The scripts' job's copy of the breaks' test, as `REACHED_CI` writes it (the front-pages
/// gate's copy is the same line in a `run: |` of its own, after `checks`' plan).
const JOB_BREAKS_LINE: &str = "          python3 -B -m unittest discover -s .github/scripts -p 'test_changelog_breaks.py'\n          python3 -B -m unittest discover -s .github/scripts -p 'test_guides_check.py'";

/// The last line of `checks`' plan step in `REACHED_CI`: the plan of a pull request.
const CHECKS_PLAN_LINE: &str = "          python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --runs \"$runs\" --output \"$RUNNER_TEMP/affected.json\"\n";

#[test]
fn the_changelogs_lines_stand_in_the_plan_step_ahead_of_the_plan() {
    let table = feature_table(MANIFEST);
    assert_eq!(reached_refusals(REACHED_CI, &table), Vec::<String>::new());
    let refusal = |needle: &str| {
        format!("ci.yml: `{needle}` is no command of the plan step between the event's `fi` and the plan (`affected_tests.py plan`): a pull request that adds a changelog fragment alone is docs only and runs nothing after its plan")
    };
    let [check] = CHANGELOG_PLAN_LINES;
    // the fragments' tests and the breaks' run in the scripts' job, which has no docs-only exit
    let [tests, breaks, ..] = SCRIPTS_JOB_LINES;
    let job_refusal = |needle: &str| format!("ci.yml: `{needle}` is no command of `{SCRIPTS_JOB}`");
    // the breaks' test left to the front-pages gate alone, which a docs-only change skips: the
    // workflow still holds the line, so its presence in the file says nothing
    assert!(REACHED_CI.contains(JOB_BREAKS_LINE));
    let gate_only = REACHED_CI.replace(
        JOB_BREAKS_LINE,
        "          python3 -B -m unittest discover -s .github/scripts -p 'test_guides_check.py'",
    );
    assert_eq!(gate_only.matches(breaks).count(), 1);
    assert_eq!(reached_refusals(&gate_only, &table), [job_refusal(breaks)]);
    // the check moved behind the plan: the place held is ahead of the docs-only exit,
    // where no outcome of the plan and no later edit of its exit can skip the line
    let plan_line = CHECKS_PLAN_LINE;
    for needle in CHANGELOG_PLAN_LINES {
        let line = format!("          {needle}\n");
        let moved = REACHED_CI
            .replacen(&line, "", 1)
            .replace(plan_line, &format!("{plan_line}{line}"));
        assert_ne!(moved, REACHED_CI);
        assert_eq!(
            moved.matches(needle).count(),
            REACHED_CI.matches(needle).count()
        );
        assert_eq!(
            reached_refusals(&moved, &table),
            [refusal(needle)],
            "{needle}"
        );
    }
    // moved into the path of a run that is neither a pull request nor a group, ahead of its `fi`
    let exit = "            echo \"docs_only=false\" >> \"$GITHUB_OUTPUT\"\n";
    assert_eq!(REACHED_CI.matches(exit).count(), 1);
    let pushed = REACHED_CI
        .replacen(&format!("          {check}\n"), "", 1)
        .replace(exit, &format!("            {check}\n{exit}"));
    assert_ne!(pushed, REACHED_CI);
    assert_eq!(reached_refusals(&pushed, &table), [refusal(check)]);
    // the fragments' tests moved into a later step of `checks`, which a plan that builds
    // nothing skips
    let later = REACHED_CI
        .replacen(&format!("          {tests}\n"), "", 1)
        .replace("      - name: front-pages\n", &format!("      - name: Check the fragments\n        if: steps.plan.outputs.docs_only != 'true'\n        run: {tests}\n      - name: front-pages\n"));
    assert_ne!(later, REACHED_CI);
    assert_eq!(reached_refusals(&later, &table), [job_refusal(tests)]);
    // the check nested in the branch of a group of the merge queue, ahead of its plan line:
    // run for a group alone
    let branch = "          if [ \"$EVENT\" = merge_group ]; then\n";
    assert!(REACHED_CI.contains(branch));
    let labelled = REACHED_CI
        .replacen(&format!("          {check}\n"), "", 1)
        .replace(branch, &format!("{branch}            {check}\n"));
    assert_ne!(labelled, REACHED_CI);
    assert_eq!(reached_refusals(&labelled, &table), [refusal(check)]);
    // a comment that names the plan ahead of the three lines is no plan line
    let noted = REACHED_CI.replacen(
        &format!("          {check}\n"),
        &format!("          # ahead of affected_tests.py plan --range\n          {check}\n"),
        1,
    );
    assert_ne!(noted, REACHED_CI);
    assert_eq!(reached_refusals(&noted, &table), Vec::<String>::new());
    // written as a comment of the plan step
    let commented = REACHED_CI.replacen(
        &format!("          {check}\n"),
        &format!("          # {check}\n"),
        1,
    );
    assert_eq!(reached_refusals(&commented, &table), [refusal(check)]);
    // a plan step that cannot be placed against is a refusal of its own
    let unplanned = REACHED_CI.replace("affected_tests.py plan ", "affected_tests.py make ");
    assert!(reached_refusals(&unplanned, &table)
        .iter()
        .any(|e| e.contains("no `fi` of the event's path or no `affected_tests.py plan` line")));
    let unnamed = REACHED_CI.replace(CHECKS_PLAN_STEP, "- name: Plan");
    assert!(reached_refusals(&unnamed, &table)
        .iter()
        .any(|e| e == &format!("ci.yml: no step `{CHECKS_PLAN_STEP}` in the job `checks`")));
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

    // #601 step 3: with the unstable feature in the manifest, an all-features lib run alone
    // leaves the shipped path's unit tests unjudged; one shipped run beside it is held, a
    // third lib run or a second all-features one is refused
    let unstable = MANIFEST.replace(
        "[dependencies]",
        "a8-read-in-place = [\"primitives\"]\n[dependencies]",
    );
    let unstable_table = feature_table(&unstable);
    let errors = shared_build_refusals(ci, &unstable_table);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with("ci.yml:1: the lib's unit tests run with `a8-read-in-place` alone")
    );
    let shipped = ci.replace(
        "run: cargo nextest run --lib --all-features\n",
        "run: cargo nextest run --lib --all-features\nrun: cargo nextest run --lib --features \"full,http\"\n",
    );
    assert_eq!(
        shared_build_refusals(&shipped, &unstable_table),
        <[String; 0]>::default()
    );
    let third = shipped.replace(
        "run: cargo nextest run --lib --features \"full,http\"\n",
        "run: cargo nextest run --lib --features \"full,http\"\nrun: cargo nextest run --lib --features full\n",
    );
    let errors = shared_build_refusals(&third, &unstable_table);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors
        .iter()
        .all(|e| e.contains("the lib's unit tests run again")));
    let both_unstable = shipped.replace("--lib --features \"full,http\"", "--lib --all-features");
    let errors = shared_build_refusals(&both_unstable, &unstable_table);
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

#[test]
fn the_doc_suite_log_is_written_and_read_for_every_pin_819() {
    let (ci, manifest, _) = tree();
    let table = feature_table(&manifest);
    assert_eq!(doc_log_refusals(&ci, &table), Vec::<String>::new());
    let plants = [
        // the log not written: the doc suite's lines go nowhere
        ci.replace(
            "cargo test --doc --all-features 2>&1 | tee \"$RUNNER_TEMP/doc-suite.log\"",
            "cargo test --doc --all-features",
        ),
        // the reader dropped
        ci.replace(
            "-- --ignored --exact the_doc_suite_ran_every_pinned_block_819",
            "",
        ),
        // the reader on another condition than the doc step's
        ci.replacen(
            "        if: steps.plan.outputs.doc == 'true'\n        shell: bash\n        env:",
            "        if: steps.plan.outputs.whole == 'true'\n        shell: bash\n        env:",
            1,
        ),
        // the shell's pipefail lost: a failing suite's step passes through `tee`
        ci.replacen(
            "        shell: bash\n        run: cargo test --doc",
            "        run: cargo test --doc",
            1,
        ),
    ];
    for (at, plant) in plants.iter().enumerate() {
        assert_ne!(plant, &ci, "plant {at} changed nothing");
        let errors = doc_log_refusals(plant, &table);
        assert!(
            errors.iter().any(|e| e.contains("DOC_LOG_STEPS")),
            "plant {at}: {errors:?}"
        );
    }
    // the third re-read's fault A: `continue-on-error` after the reader's
    // `run:`, on another step of the job, and at job level
    let reader = "the_doc_suite_ran_every_pinned_block_819\n";
    let absorbed = [
        ci.replacen(
            reader,
            &format!("{reader}        continue-on-error: true\n"),
            1,
        ),
        ci.replacen(
            "      - name: Nothing to build\n",
            "      - name: Nothing to build\n        continue-on-error: true\n",
            1,
        ),
        ci.replacen("\n  test:\n", "\n  test:\n    continue-on-error: true\n", 1),
    ];
    for (at, plant) in absorbed.iter().enumerate() {
        assert_ne!(plant, &ci, "absorbing plant {at} changed nothing");
        let errors = doc_log_refusals(plant, &table);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("the Test Suite job carries `continue-on-error`")),
            "absorbing plant {at}: {errors:?}"
        );
    }
    assert!(doc_log_refusals(&absorbed[0], &table)
        .iter()
        .any(|e| e.contains("DOC_LOG_STEPS")));
    // the fourth re-read's plant 3: the key at job level in two YAML
    // spellings GitHub's reader takes as `continue-on-error`, and the plain one
    let spelled = [
        "    \"continue\\u002Don-error\": true\n",
        "    !!str continue-on-error: true\n",
        "    continue-on-error: true\n",
    ];
    for key in spelled {
        let plant = ci.replacen("\n  test:\n", &format!("\n  test:\n{key}"), 1);
        assert_ne!(plant, ci);
        let errors = doc_log_refusals(&plant, &table);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("the Test Suite job carries `")
                    && e.contains("whose key is not one of")),
            "{key}: {errors:?}"
        );
    }
    // the same three on the reader's step, and a key the steps' list lacks
    for key in spelled
        .iter()
        .map(|k| format!("    {k}"))
        .chain(["        timeout-minutes: 5\n".to_owned()])
    {
        let plant = ci.replacen(reader, &format!("{reader}{key}"), 1);
        let errors = job_key_refusals(&plant);
        assert!(
            errors.iter().any(|e| e
                .contains("the step `- name: Read every pin's lines in the doc suite` carries `")),
            "{key}: {errors:?}"
        );
    }
    // a key moved to another indentation is refused by its line
    let tabbed = ci.replacen(
        "\n  test:\n    name: Test Suite (${{ matrix.os }}, ${{ matrix.rust }}; unit and doc tests)\n    runs-on:",
        "\n  test:\n    name: Test Suite (${{ matrix.os }}, ${{ matrix.rust }}; unit and doc tests)\n\truns-on:",
        1,
    );
    assert_ne!(tabbed, ci);
    assert!(job_key_refusals(&tabbed)
        .iter()
        .any(|e| e.contains("`runs-on:")));
    // a step inserted between the reader and the step that follows it
    let inserted = ci.replacen(
        reader,
        &format!("{reader}\n      - name: Between\n        run: true\n"),
        1,
    );
    assert!(doc_log_refusals(&inserted, &table)
        .iter()
        .any(|e| e.contains("DOC_LOG_STEPS")));
    // a second doc step whose log nobody reads
    let second = ci.replacen(
        DOC_LOG_STEPS,
        &format!(
            "{DOC_LOG_STEPS}\n      - name: Again\n        run: cargo test --doc --all-features\n"
        ),
        1,
    );
    let errors = doc_log_refusals(&second, &table);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("a doc step whose log no step reads")),
        "{errors:?}"
    );
}

/// The first row or count where section 6 of `docs/ARCH-RULES.md` differs from `RUN_APART`:
/// its table (each file and the `--test` name its step cell gives it, row for row) and the count
/// of entries it states, or `None`.
fn first_differing_rules_row(rules: &str) -> Option<String> {
    let section = rules::section(rules, "6.");
    let listed: Vec<String> = rules::rows(section)
        .iter()
        .map(|cells| {
            let file_stem = cells[0]
                .trim_start_matches("tests/")
                .trim_end_matches(".rs");
            let names: Vec<&str> = cells
                .get(1)
                .map_or("", String::as_str)
                .split("--test ")
                .skip(1)
                .filter_map(|rest| rest.split([' ', '`']).next())
                .collect();
            // The step's `--test` name that is the file's, else the step's first.
            let step = names
                .iter()
                .find(|name| **name == file_stem)
                .or_else(|| names.first())
                .unwrap_or(&"none");
            format!("{} --test {step}", cells[0])
        })
        .collect();
    let held: Vec<String> = RUN_APART
        .iter()
        .map(|(file, _, step)| format!("tests/{file}.rs --test {step}"))
        .collect();
    rules::first_differing_row("6.", &listed, &held).or_else(|| {
        rules::first_missing_phrase("6.", section, &[rules::allowlist(RUN_APART.len())])
    })
}

#[test]
fn the_rules_table_of_files_run_apart_equals_the_tests() {
    assert_eq!(first_differing_rules_row(&rules::document()), None);
}

#[test]
fn a_rules_row_that_differs_from_the_files_run_apart_is_named() {
    let rules = rules::document();
    let row = "| `tests/wire_tracing_sink.rs` |";
    assert!(rules.contains(row), "the plant found no tracing sink row");
    let changed = rules.replacen(row, "| `tests/wire_tracing.rs` |", 1);
    assert_eq!(
        first_differing_rules_row(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 6, row 2: the document reads tests/wire_tracing.rs --test wire_tracing_sink, the test holds tests/wire_tracing_sink.rs --test wire_tracing_sink")
    );
}

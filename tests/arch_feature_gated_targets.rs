//! Every integration test, bench and example builds under every feature slice
//! a workflow names, or carries the gate that skips it there.
//!
//! A test file is gated by a `#![cfg(...)]` at its head, a bench or an example
//! by its `required-features` in `Cargo.toml`. Three test files once named
//! the crate's `script` or `transaction` module with no gate (and some eighty
//! more beside them): they did not compile under a slice the crate ships
//! (`--no-default-features --features compat`, or the default features), and
//! no check saw it, since ci.yml's Clippy step lints the library alone under
//! each slice. Two machines hold the class:
//!
//! - this test, on every pull request: a file that names a feature-gated
//!   module of the crate (`bsv_rs::<module>`, a grouped `use bsv_rs::{..}`
//!   included) is gated, at its head or on the item around the name, by a
//!   feature that turns that module on (`Cargo.toml`'s `[features]` read for
//!   what a feature turns on). A lexical guard: it reads the top-level files of
//!   `tests/`, `benches/` and `examples/` (not a support module a test
//!   includes), and an error variant or a function behind a feature named
//!   through a path that is not a gated module is not seen;
//! - the step `Build every test, bench and example under each feature and each
//!   Clippy slice` of `features.yml`, on dispatch and before every tag: every
//!   target built under each feature alone, under each slice of ci.yml's
//!   Clippy step and under each module feature that does not turn `auth` on
//!   beside `http`, under the workflow's `-Dwarnings`. This test holds that its
//!   slices are the Clippy step's, and that it builds those module pairs;
//! - `ci.yml`'s job `tests-feature-sets`, on every pull request and group of the
//!   merge queue (#1772): every target built under each slice of the Clippy step,
//!   the slices read from that step when it runs (`feature_sets.py slices`), so
//!   the step's loop is the one list. This test holds the job's step whole
//!   (`TESTS_UNDER_SLICES_STEP`): the read, the build of each slice it read, the
//!   verdict, no list of its own, and nothing added that ends it green unbuilt (its
//!   plan is held by `arch_ci_pr_runs_the_required_set.rs`), and the step after it
//!   whole (`SLICE_READS_STEP`): what those builds read, by their dep-info, refused
//!   where a change of it alone would plan no build (`affected_tests.py slice-reads`).
//!
//! A fourth holds the feature `a8-numbers`, a name that does nothing until 0.10
//! (#1520): the manifest declares it turning on `script` alone, as it did, and no
//! file of the crate's sources, tests, benches, examples, build script or fuzz
//! crate names it, so no `cfg` reads it and a build with it compiles what the
//! same build without it compiles; `features.yml` builds it in no set of its own.
//!
//! A third holds the module pairs with `http`: `overlay` with `http` and
//! without `auth` once failed to build while every feature alone built, and no
//! slice held the pair. This test holds that ci.yml's Clippy step lints
//! `<module>,http` for each module feature that turns `overlay` on and not
//! `auth`, and that the features workflow builds `<module>,http` for each
//! module feature that does not turn `auth` on (both lists read from
//! `Cargo.toml`'s `[features]` and `src/lib.rs`), so a pair taken out of
//! either workflow fails here.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arch_support::{read, scan_tokens_with_attributes, Token};

type Features = BTreeMap<String, Vec<String>>;

/// `Cargo.toml`'s `[features]`: each feature and the features it turns on
/// (`dep:` and `crate/feature` entries left out).
fn features(manifest: &str) -> Features {
    let section = manifest
        .split("\n[features]\n")
        .nth(1)
        .expect("a [features] section");
    let section = section.split("\n[").next().unwrap_or(section);
    let mut out = Features::new();
    for line in section.lines() {
        let Some((name, list)) = line.split_once(" = [") else {
            continue;
        };
        let on = list
            .split('"')
            .skip(1)
            .step_by(2)
            .filter(|f| !f.starts_with("dep:") && !f.contains('/'))
            .map(str::to_string)
            .collect();
        out.insert(name.trim().to_string(), on);
    }
    out
}

/// The features a set of features turns on, itself included.
fn closure(features: &Features, set: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = set.clone();
    let mut todo: Vec<String> = set.iter().cloned().collect();
    while let Some(f) = todo.pop() {
        for g in features.get(&f).into_iter().flatten() {
            if out.insert(g.clone()) {
                todo.push(g.clone());
            }
        }
    }
    out
}

/// The crate's modules behind a feature of their own name (`src/lib.rs`).
fn gated_modules(lib: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = lib.lines().collect();
    lines
        .windows(2)
        .filter_map(|w| {
            let feature = w[0]
                .strip_prefix("#[cfg(feature = \"")?
                .strip_suffix("\")]")?;
            let module = w[1].strip_prefix("pub mod ")?.strip_suffix(';')?;
            (feature == module).then(|| module.to_string())
        })
        .collect()
}

/// The index past the group that opens at `open`.
fn after_group(tokens: &[Token<'_>], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate().skip(open) {
        match t.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    tokens.len()
}

/// The features a cfg predicate holds on every build it admits.
fn guaranteed(tokens: &[Token<'_>], features: &Features) -> BTreeSet<String> {
    let Some(head) = tokens.first() else {
        return BTreeSet::new();
    };
    if head.text == "feature" && tokens.get(1).is_some_and(|t| t.text == "=") {
        let value = tokens.get(2).map_or("", |t| t.text.trim_matches('"'));
        return BTreeSet::from([value.to_string()]);
    }
    if !matches!(head.text, "all" | "any") || tokens.get(1).is_none_or(|t| t.text != "(") {
        return BTreeSet::new();
    }
    let end = after_group(tokens, 1) - 1;
    let mut parts = Vec::new();
    let (mut i, mut from) = (2, 2);
    while i < end {
        match tokens[i].text {
            "(" | "[" | "{" => i = after_group(tokens, i),
            "," => {
                parts.push(closure(features, &guaranteed(&tokens[from..i], features)));
                i += 1;
                from = i;
            }
            _ => i += 1,
        }
    }
    if from < end {
        parts.push(closure(features, &guaranteed(&tokens[from..end], features)));
    }
    if head.text == "all" {
        parts.into_iter().flatten().collect()
    } else {
        let mut parts = parts.into_iter();
        let first = parts.next().unwrap_or_default();
        parts.fold(first, |acc, p| acc.intersection(&p).cloned().collect())
    }
}

/// Each gated module a file names, with its line and the features the file's
/// head gate and the items around the name guarantee there.
fn names(
    text: &str,
    modules: &BTreeSet<String>,
    features: &Features,
) -> Vec<(usize, String, BTreeSet<String>)> {
    let tokens = scan_tokens_with_attributes(text);
    // (end of the span, the features it guarantees)
    let mut spans: Vec<(usize, BTreeSet<String>)> = Vec::new();
    let mut file_gate = BTreeSet::new();
    let mut at_head = true;
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        spans.retain(|(end, _)| *end > i);
        if tokens[i].text == "#" {
            let inner = tokens.get(i + 1).is_some_and(|t| t.text == "!");
            let bracket = i + 1 + usize::from(inner);
            if tokens.get(bracket).is_some_and(|t| t.text == "[") {
                let end = after_group(&tokens, bracket);
                let attr = &tokens[bracket + 1..end - 1];
                let cfg = attr.first().is_some_and(|t| t.text == "cfg")
                    && attr.get(1).is_some_and(|t| t.text == "(");
                if cfg {
                    let held = guaranteed(&attr[2..attr.len() - 1], features);
                    if inner && at_head {
                        file_gate.extend(held);
                    } else if !inner {
                        // The item the attribute stands on: to its `;` or
                        // to the end of its first braced group.
                        let mut j = end;
                        while j < tokens.len() && !matches!(tokens[j].text, ";" | "{") {
                            j = if matches!(tokens[j].text, "(" | "[") {
                                after_group(&tokens, j)
                            } else {
                                j + 1
                            };
                        }
                        let span_end = if tokens.get(j).is_some_and(|t| t.text == "{") {
                            after_group(&tokens, j)
                        } else {
                            j + 1
                        };
                        spans.push((span_end, held));
                    }
                }
                i = end;
                continue;
            }
        }
        at_head = false;
        let path = tokens[i].text == "bsv_rs" && tokens.get(i + 1).is_some_and(|t| t.text == "::");
        if path {
            let held: BTreeSet<String> = file_gate
                .iter()
                .chain(spans.iter().flat_map(|(_, s)| s))
                .cloned()
                .collect();
            let mut named = Vec::new();
            match tokens.get(i + 2) {
                Some(t) if t.text == "{" => {
                    let end = after_group(&tokens, i + 2);
                    let mut start = true;
                    let mut j = i + 3;
                    while j + 1 < end {
                        match tokens[j].text {
                            "(" | "[" | "{" => {
                                j = after_group(&tokens, j);
                                start = false;
                                continue;
                            }
                            "," => start = true,
                            text if start => {
                                named.push(text.to_string());
                                start = false;
                            }
                            _ => {}
                        }
                        j += 1;
                    }
                }
                Some(t) => named.push(t.text.to_string()),
                None => {}
            }
            for m in named.into_iter().filter(|m| modules.contains(m)) {
                out.push((tokens[i].line, m, held.clone()));
            }
        }
        i += 1;
    }
    out
}

/// `required-features` of each `[[bench]]` and `[[example]]` by its path.
fn required_features(manifest: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for (kind, dir) in [("bench", "benches"), ("example", "examples")] {
        for entry in manifest.split(&format!("[[{kind}]]\n")).skip(1) {
            let entry = entry.split("\n[").next().unwrap_or(entry);
            let name = entry
                .lines()
                .find_map(|l| l.strip_prefix("name = \""))
                .and_then(|l| l.strip_suffix('"'))
                .expect("a target's name");
            let required = entry
                .lines()
                .find_map(|l| l.strip_prefix("required-features = ["))
                .map(|l| {
                    l.split('"')
                        .skip(1)
                        .step_by(2)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            out.insert(format!("{dir}/{name}.rs"), required);
        }
    }
    out
}

/// Every name of a gated module that the target's gates do not turn on.
fn ungated(
    file: &str,
    text: &str,
    required: &BTreeSet<String>,
    features: &Features,
    modules: &BTreeSet<String>,
) -> Vec<String> {
    names(text, modules, features)
        .into_iter()
        .filter(|(_, module, held)| {
            let held: BTreeSet<String> = held.union(required).cloned().collect();
            !closure(features, &held).contains(module)
        })
        .map(|(line, module, _)| {
            format!("{file}:{line}: names `bsv_rs::{module}` with no gate that turns `{module}` on")
        })
        .collect()
}

fn targets() -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for dir in ["tests", "benches", "examples"] {
        for entry in fs::read_dir(root.join(dir)).expect("read a target directory") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                let name = path.file_name().expect("a name").to_string_lossy();
                out.push(format!("{dir}/{name}"));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn every_target_naming_a_gated_module_carries_its_gate() {
    let manifest = read("Cargo.toml");
    let features = features(&manifest);
    let modules = gated_modules(&read("src/lib.rs"));
    assert!(
        modules.len() >= 14,
        "the gated modules of src/lib.rs: {modules:?}"
    );
    let required = required_features(&manifest);
    let mut errors = Vec::new();
    let files = targets();
    for file in &files {
        let req = required.get(file).cloned().unwrap_or_default();
        errors.extend(ungated(file, &read(file), &req, &features, &modules));
    }
    assert!(files.len() > 600, "the targets read: {}", files.len());
    assert!(
        errors.is_empty(),
        "targets that do not build under every slice:\n{}",
        errors.join("\n")
    );
}

/// A planted text with `@::` read as the crate's paths (written so, the source
/// names no module of the crate for the readers of the rows).
fn planted(text: &str) -> String {
    text.replace("@::", concat!("bsv", "_rs", "::"))
}

#[test]
fn the_guard_sees_a_head_without_its_gate() {
    let manifest = read("Cargo.toml");
    let features = features(&manifest);
    let modules = gated_modules(&read("src/lib.rs"));
    let none = BTreeSet::new();
    let bare = "//! doc naming @::wallet in a comment\nuse @::script::Script;\n";
    let grouped = "use @::{primitives::hash, transaction::Transaction, Error};\n";
    let gated = "#![cfg(feature = \"script\")]\nuse @::script::Script;\n";
    let implied = "#![cfg(feature = \"wallet\")]\nuse @::{script::Script, transaction::Beef};\n";
    let either =
        "#![cfg(any(feature = \"script\", feature = \"wallet\"))]\nuse @::transaction::Beef;\n";
    let item = "#[cfg(feature = \"transaction\")]\nmod t {\n    use @::transaction::Beef;\n}\n\
                #[cfg(feature = \"transaction\")]\nuse @::transaction::Txid;\nuse @::transaction::X;\n";
    let count = |text: &str, req: &BTreeSet<String>| {
        ungated("t.rs", &planted(text), req, &features, &modules).len()
    };
    assert_eq!(count(bare, &none), 1);
    assert_eq!(count(grouped, &none), 2);
    assert_eq!(count(gated, &none), 0);
    assert_eq!(count(implied, &none), 0);
    assert_eq!(count(either, &none), 1);
    let overlays =
        "#![cfg(any(feature = \"kvstore\", feature = \"registry\"))]\nuse @::wallet::X;\n";
    assert_eq!(count(overlays, &none), 0);
    assert_eq!(count(item, &none), 1);
    assert_eq!(count(bare, &BTreeSet::from(["script".to_string()])), 0);
}

/// The words of the slices a step's text builds or lints, its loop's and the
/// `--features "<slice>"` of a line outside it. A line that builds every target
/// itself (`--all-targets`) or another target's library (`--target`) is no
/// slice of the host's library whose targets another workflow must build: the
/// Clippy step's builds of the Test Suite's own set and of the wasm32 slices,
/// made for the record of the documents a compilation reads.
fn slices(step: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let flat = step.replace("\\\n", " ");
    for line in flat.lines() {
        // a command a step runs through `sets` (#1183) is the command
        let line = line.trim();
        let line = line.strip_prefix("sets ").unwrap_or(line);
        if let Some(list) = line.strip_prefix("for slice in ") {
            let list = list.split("; do").next().unwrap_or(list);
            out.extend(
                list.split_whitespace()
                    .map(|w| w.trim_matches('"').to_string()),
            );
        } else if line.starts_with("cargo ")
            && !line.contains("\"$slice\"")
            && !line.contains("--all-targets")
            && !line.contains("--target ")
        {
            if let Some(rest) = line.split("--features \"").nth(1) {
                out.insert(rest.split('"').next().unwrap_or(rest).to_string());
            }
        }
    }
    out
}

fn step<'a>(workflow: &'a str, name: &str) -> &'a str {
    let head = format!("      - name: {name}\n");
    let rest = workflow
        .split(&head)
        .nth(1)
        .unwrap_or_else(|| panic!("no step named `{name}`"));
    rest.split("\n      - ").next().unwrap_or(rest)
}

#[test]
fn the_features_workflow_builds_every_target_under_every_clippy_slice() {
    let clippy = slices(step(&read(".github/workflows/ci.yml"), "Clippy"));
    let features_yml = read(".github/workflows/features.yml");
    let targets = step(
        &features_yml,
        "Build every test, bench and example under each feature and each Clippy slice",
    );
    assert!(clippy.len() >= 16, "the Clippy step's slices: {clippy:?}");
    let built = slices(targets);
    let missing: Vec<_> = clippy.difference(&built).collect();
    assert!(
        missing.is_empty(),
        "Clippy slices whose targets features.yml does not build: {missing:?}"
    );
    for line in [
        "sets cargo hack check --each-feature --exclude-features a8-numbers --clean-per-run --keep-going --tests --benches --examples\n",
        "sets cargo check --all-features --tests --benches --examples\n",
        "sets cargo check --no-default-features --features \"$slice\" --tests --benches --examples\n",
    ] {
        assert!(
            targets.contains(line),
            "features.yml's targets step lacks `{line}`"
        );
    }
    assert!(
        features_yml.contains("  RUSTFLAGS: -Dwarnings\n"),
        "features.yml builds under -Dwarnings"
    );
}

/// The step of `ci.yml`'s job `tests-feature-sets` that builds every target under each slice.
const TESTS_UNDER_SLICES: &str = "Build every test, bench and example under each Clippy slice";

/// The step whole, as the corpus replay's steps are held: it reads the slices from the Clippy step
/// by `feature_sets.py slices` (no list of its own), builds each one through `sets`, which records
/// each slice's verdict and goes on, and ends with the verdict over the record, so a line added
/// to it (an `exit 0`, a `|| true`), a condition on it or a failure let through would end the
/// context green with a slice unbuilt.
const TESTS_UNDER_SLICES_STEP: &str = r#"      - name: Build every test, bench and example under each Clippy slice
        if: steps.reach.outputs.run == 'true'
        shell: bash
        run: |
          set -euo pipefail
          record="$RUNNER_TEMP/feature-sets-tests.jsonl"
          rm -f "$record"
          sets() { python3 -B .github/scripts/feature_sets.py run --record "$record" -- "$@"; }
          listed=$(python3 -B .github/scripts/feature_sets.py slices .github/workflows/ci.yml)
          mapfile -t slices <<< "$listed"
          for slice in "${slices[@]}"; do
            echo "::group::$slice"
            sets cargo check --no-default-features --features "$slice" --tests --benches --examples
            echo "::endgroup::"
          done
          python3 -B .github/scripts/feature_sets.py verdict --record "$record"
"#;

/// The step of `ci.yml`'s job `tests-feature-sets` that reads what the slices' builds read.
const SLICE_READS: &str = "Refuse a file a slice's build read that the plan does not count";

/// The command of [`SLICE_READS_STEP`], after the scripts' folder.
const SLICE_READS_COMMAND: &str =
    r#"affected_tests.py slice-reads --dep-info "${CARGO_TARGET_DIR:-target}""#;

/// That step whole, after the builds: the dep-info of the target folder the builds wrote,
/// read by `affected_tests.py slice-reads`, which fails on a file of the tree a slice's build
/// read and a change of which alone would plan no build, and on a slice it finds no build of.
/// Taken on the same output as the builds; an `exit 0`, a `|| true`, a
/// `continue-on-error` or another folder would let such a file through.
const SLICE_READS_STEP: &str = r#"      - name: Refuse a file a slice's build read that the plan does not count
        if: steps.reach.outputs.run == 'true'
        run: python3 -B .github/scripts/affected_tests.py slice-reads --dep-info "${CARGO_TARGET_DIR:-target}"
"#;

/// What keeps the job's step from building the Clippy step's slices, warnings as errors, or
/// from reading what they read, or `None`: the step is [`TESTS_UNDER_SLICES_STEP`] byte for
/// byte, [`SLICE_READS_STEP`] after it byte for byte, and the job sets no `RUSTFLAGS` of its
/// own (its plan is held by `tests/arch_ci_pr_runs_the_required_set.rs`).
fn slices_job_refusal(ci: &str) -> Option<String> {
    let job = ci
        .split("\n  tests-feature-sets:\n")
        .nth(1)
        .map(|rest| rest.split("\n\n  # ").next().unwrap_or(rest))?;
    let head = format!("      - name: {TESTS_UNDER_SLICES}\n");
    let (_, after_head) = job.split_once(&head)?;
    let step = after_head.split("\n\n      ").next().unwrap_or(after_head);
    if format!("{head}{step}\n") != TESTS_UNDER_SLICES_STEP {
        return Some(format!(
            "tests-feature-sets: the step `{TESTS_UNDER_SLICES}` is not TESTS_UNDER_SLICES_STEP byte for byte"
        ));
    }
    let reads_head = format!("      - name: {SLICE_READS}\n");
    let reads = after_head
        .split_once(&reads_head)
        .map(|(_, rest)| rest.split("\n\n      ").next().unwrap_or(rest));
    if reads.map(|r| format!("{reads_head}{r}\n")).as_deref() != Some(SLICE_READS_STEP)
        || job.matches(&reads_head).count() != 1
    {
        return Some(format!(
            "tests-feature-sets: no step `{SLICE_READS}` after the builds, SLICE_READS_STEP byte for byte"
        ));
    }
    if job.contains("RUSTFLAGS") {
        return Some(
            "tests-feature-sets: the job sets RUSTFLAGS: the workflow's -Dwarnings must hold"
                .to_owned(),
        );
    }
    None
}

#[test]
fn every_pull_request_builds_every_target_under_each_clippy_slice_1772() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(slices_job_refusal(&ci), None);
    assert!(ci.contains("\nenv:\n  CARGO_TERM_COLOR: always\n  RUSTFLAGS: -Dwarnings\n"));
    // the pinned step is the one the Clippy step's slices are read and built by
    assert_eq!(
        slices(TESTS_UNDER_SLICES_STEP)
            .into_iter()
            .collect::<Vec<_>>(),
        ["${slices[@]}"]
    );
    let pinned = format!(
        "tests-feature-sets: the step `{TESTS_UNDER_SLICES}` is not TESTS_UNDER_SLICES_STEP byte for byte"
    );
    // the planted faults: a second list, the read gone, the tests left out, no verdict, an exit
    // before the work, a failure let through at the step or at a command, the step skipped, and
    // the warnings let through
    let job = ci
        .split("\n  tests-feature-sets:\n")
        .nth(1)
        .and_then(|rest| rest.split("\n\n  # ").next())
        .expect("the job");
    let loop_line = "for slice in \"${slices[@]}\"; do";
    let open = format!("      - name: {TESTS_UNDER_SLICES}\n");
    for (what, from, to) in [
        (
            "a list of its own",
            loop_line.to_owned(),
            "for slice in primitives block; do".to_owned(),
        ),
        (
            "the read gone",
            "listed=$(python3 -B .github/scripts/feature_sets.py slices .github/workflows/ci.yml)"
                .to_owned(),
            "listed=primitives".to_owned(),
        ),
        (
            "the tests left out",
            "--features \"$slice\" --tests --benches --examples".to_owned(),
            "--features \"$slice\"".to_owned(),
        ),
        (
            "no verdict",
            "python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"\n".to_owned(),
            "true\n".to_owned(),
        ),
        (
            "an exit 0 before the work",
            "          rm -f \"$record\"\n".to_owned(),
            "          rm -f \"$record\"\n          exit 0\n".to_owned(),
        ),
        (
            "continue-on-error",
            open.clone(),
            format!("{open}        continue-on-error: true\n"),
        ),
        (
            "|| true",
            "--tests --benches --examples\n".to_owned(),
            "--tests --benches --examples || true\n".to_owned(),
        ),
        (
            "the step skipped",
            format!("{open}        if: steps.reach.outputs.run == 'true'\n"),
            format!("{open}        if: false\n"),
        ),
    ] {
        assert_eq!(job.matches(from.as_str()).count(), 1, "{what}");
        let faulty = ci.replacen(job, &job.replacen(from.as_str(), &to, 1), 1);
        assert_eq!(
            slices_job_refusal(&faulty).as_deref(),
            Some(pinned.as_str()),
            "{what}"
        );
    }
    // the planted faults of the step that reads what the builds read: gone whole, before the
    // builds, an exit 0, a failure let through at the step or at the command, the step skipped,
    // and another folder read
    let reads_pinned = format!(
        "tests-feature-sets: no step `{SLICE_READS}` after the builds, SLICE_READS_STEP byte for byte"
    );
    let reads_open = format!("      - name: {SLICE_READS}\n");
    let reads_run = format!("        run: python3 -B .github/scripts/{SLICE_READS_COMMAND}\n");
    let moved_before = job
        .replacen(&format!("\n{SLICE_READS_STEP}"), "", 1)
        .replacen(&open, &format!("{SLICE_READS_STEP}\n{open}"), 1);
    for (what, faulty_job) in [
        ("gone whole", job.replacen(SLICE_READS_STEP, "", 1)),
        ("before the builds", moved_before),
        (
            "an exit 0",
            job.replacen(
                &reads_run,
                &format!(
                    "        run: exit 0 && python3 -B .github/scripts/{SLICE_READS_COMMAND}\n"
                ),
                1,
            ),
        ),
        (
            "continue-on-error",
            job.replacen(
                &reads_open,
                &format!("{reads_open}        continue-on-error: true\n"),
                1,
            ),
        ),
        (
            "|| true",
            job.replacen(
                &format!("{SLICE_READS_COMMAND}\n"),
                &format!("{SLICE_READS_COMMAND} || true\n"),
                1,
            ),
        ),
        (
            "the step skipped",
            job.replacen(
                &format!("{reads_open}        if: steps.reach.outputs.run == 'true'\n"),
                &format!("{reads_open}        if: false\n"),
                1,
            ),
        ),
        (
            "another folder",
            job.replacen(
                SLICE_READS_COMMAND,
                "affected_tests.py slice-reads --dep-info empty",
                1,
            ),
        ),
    ] {
        assert_ne!(faulty_job, job, "{what}");
        let faulty = ci.replacen(job, &faulty_job, 1);
        assert_eq!(
            slices_job_refusal(&faulty).as_deref(),
            Some(reads_pinned.as_str()),
            "{what}"
        );
    }
    let warnings = ci.replacen(
        "  tests-feature-sets:\n    name: tests (feature sets)\n",
        "  tests-feature-sets:\n    name: tests (feature sets)\n    env:\n      RUSTFLAGS: \"\"\n",
        1,
    );
    assert_eq!(
        slices_job_refusal(&warnings).as_deref(),
        Some("tests-feature-sets: the job sets RUSTFLAGS: the workflow's -Dwarnings must hold")
    );
}

/// `<module>,http` for each gated module whose features (itself included)
/// pass `keep`, in the modules' order.
fn http_pairs(keep: impl Fn(&BTreeSet<String>) -> bool) -> BTreeSet<String> {
    let features = features(&read("Cargo.toml"));
    gated_modules(&read("src/lib.rs"))
        .into_iter()
        .filter(|m| keep(&closure(&features, &BTreeSet::from([m.clone()]))))
        .map(|m| format!("{m},http"))
        .collect()
}

#[test]
fn the_module_pairs_with_http_are_linted_and_built() {
    let clippy = slices(step(&read(".github/workflows/ci.yml"), "Clippy"));
    let built = slices(step(
        &read(".github/workflows/features.yml"),
        "Build every test, bench and example under each feature and each Clippy slice",
    ));
    let without_auth = |on: &BTreeSet<String>| !on.contains("auth");
    let linted = http_pairs(|on| without_auth(on) && on.contains("overlay"));
    let pairs = http_pairs(without_auth);
    assert_eq!(
        linted.len(),
        4,
        "the module features that turn `overlay` on and not `auth`: {linted:?}"
    );
    assert!(
        pairs.len() >= 12,
        "the module features that do not turn `auth` on: {pairs:?}"
    );
    let unlinted: Vec<_> = linted.difference(&clippy).collect();
    assert!(
        unlinted.is_empty(),
        "module pairs with `http` that ci.yml's Clippy step does not lint: {unlinted:?}"
    );
    let unbuilt: Vec<_> = pairs.difference(&built).collect();
    assert!(
        unbuilt.is_empty(),
        "module pairs with `http` whose targets features.yml does not build: {unbuilt:?}"
    );
}

/// The steps of `features.yml`'s `features` job: each `- name:` to the text
/// of its step.
fn features_job_steps(workflow: &str) -> Vec<(String, String)> {
    let job = workflow
        .split("\n  features:\n")
        .nth(1)
        .expect("features.yml has the `features` job");
    let job = job.split("\n\n  # ").next().unwrap_or(job);
    job.split("\n      - ")
        .skip(1)
        .map(|s| {
            let name = s.lines().next().unwrap_or("").trim_start_matches("name: ");
            (name.to_string(), s.to_string())
        })
        .collect()
}

/// What keeps a step of the `features` job from stopping at a red
/// feature set (#1183), or `None`: every command line of the step that runs
/// cargo runs it through `sets`, the runner of `.github/scripts/feature_sets.py`
/// that records each set's verdict and goes on, defined over a record the step
/// empties before any set runs; each `cargo hack` carries `--keep-going`; and the step's last
/// line is the verdict over that record, which names every red set and fails,
/// with no `exit` or `return` before it.
fn stops_at_a_red_set(step: &str) -> Option<String> {
    const RECORD: &str = "--record \"$record\"";
    let flat = step.replace("\\\n", " ");
    let lines: Vec<&str> = flat
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let runs_cargo: Vec<&&str> = lines
        .iter()
        .filter(|l| {
            l.split_whitespace()
                .skip_while(|w| w.contains('=') && !w.starts_with('-'))
                .any(|w| w == "cargo")
        })
        .collect();
    if runs_cargo.is_empty() {
        return None;
    }
    let definition =
        format!("sets() {{ python3 -B .github/scripts/feature_sets.py run {RECORD} -- \"$@\"; }}");
    let verdict = format!("python3 -B .github/scripts/feature_sets.py verdict {RECORD}");
    if !lines.contains(&definition.as_str()) {
        return Some(format!("no `{definition}`"));
    }
    if lines.iter().filter(|l| l.contains("sets()")).count() != 1 {
        return Some("`sets` is defined more than once".into());
    }
    if !lines.contains(&"rm -f \"$record\"") {
        return Some("the record is not emptied before the first set".into());
    }
    for line in runs_cargo {
        if !line.starts_with("sets cargo ") {
            return Some(format!("`{line}` runs cargo outside `sets`"));
        }
        if line.contains(" hack ") && !line.contains("--keep-going") {
            return Some(format!("`{line}` stops at its first red set"));
        }
    }
    // An `exit` or a `return` anywhere ends the step before its verdict can
    // decide it (a trap's text and a test's right side included).
    let shell_words = |l: &str| -> bool {
        l.split(|c: char| c.is_whitespace() || ";&|(){}'\"".contains(c))
            .any(|w| w == "exit" || w == "return")
    };
    if let Some(line) = lines.iter().find(|l| shell_words(l)) {
        return Some(format!("`{line}` ends the step before its verdict"));
    }
    if lines.last() != Some(&verdict.as_str()) {
        return Some(format!("the step does not end with `{verdict}`"));
    }
    None
}

#[test]
fn the_features_job_goes_on_after_a_red_set_and_names_each_1183() {
    let steps = features_job_steps(&read(".github/workflows/features.yml"));
    let mut judged = 0;
    for (name, text) in &steps {
        if text.contains("cargo check") || text.contains("cargo hack check") {
            judged += 1;
            assert_eq!(stops_at_a_red_set(text), None, "step `{name}`");
        }
    }
    assert_eq!(
        judged, 2,
        "the features job's two steps that build feature sets: {steps:?}"
    );
}

#[test]
fn the_red_set_guard_sees_a_step_that_stops_1183() {
    let steps = features_job_steps(&read(".github/workflows/features.yml"));
    let (_, step) = steps
        .iter()
        .find(|(n, _)| n.starts_with("Build every test"))
        .expect("the targets step");
    assert_eq!(stops_at_a_red_set(step), None);
    let plants = [
        (
            "sets cargo check --all-features",
            "cargo check --all-features",
        ),
        (
            "sets cargo clean -p bsv-rs\n",
            "PATH=x cargo clean -p bsv-rs\n",
        ),
        (" --keep-going --tests", " --tests"),
        ("          rm -f \"$record\"\n", ""),
        (
            "feature_sets.py run --record",
            "feature_sets.py run --record /dev/null #",
        ),
        (
            "          sets cargo hack",
            "          sets() { \"$@\" || true; }\n          sets cargo hack",
        ),
        (
            "          python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"",
            "",
        ),
        (
            "          python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"",
            "          exit 0\n          python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"",
        ),
        (
            "          python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"",
            "          [ -s \"$record\" ] && exit 0\n          python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"",
        ),
    ];
    for (from, to) in plants {
        assert!(step.contains(from), "`{from}` is in the step");
        assert!(
            stops_at_a_red_set(&step.replacen(from, to, 1)).is_some(),
            "the guard misses `{from}` planted as `{to}`"
        );
    }
}

/// `ci.yml`'s Clippy step runs every slice through the same runner and ends
/// with its verdict, so a second red slice shows in the run of the first
/// (#1183).
#[test]
fn the_clippy_step_goes_on_after_a_red_slice_and_names_each_1183() {
    let ci = read(".github/workflows/ci.yml");
    let step = ci
        .split("\n      - name: Clippy\n")
        .nth(1)
        .expect("ci.yml has the Clippy step");
    let step = step.split("\n      - ").next().unwrap_or(step);
    assert_eq!(stops_at_a_red_set(step), None);
    let slice = "sets cargo clippy --no-default-features --features \"$slice\" -- -D warnings";
    assert!(step.contains(slice), "the slice loop runs through `sets`");
    let planted = step.replacen(
        slice,
        "cargo clippy --no-default-features --features \"$slice\" -- -D warnings",
        1,
    );
    assert!(stops_at_a_red_set(&planted).is_some());
}

/// The name the manifest keeps until 0.10, built so this file does not name it.
fn kept_name() -> String {
    ["a8", "numbers"].join("-")
}

/// Every file under `dir` (relative to the crate) whose name ends in `.rs` or is
/// `Cargo.toml`, with its text.
fn files_under(dir: &str, out: &mut Vec<(String, String)>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Ok(entries) = fs::read_dir(root.join(dir)) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let rel = format!("{dir}/{name}");
        if path.is_dir() {
            if name != "target" {
                files_under(&rel, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") || name == "Cargo.toml" {
            out.push((rel.clone(), read(&rel)));
        }
    }
}

/// The files that name the kept feature, by any of its spellings: a `cfg`, a
/// `cfg_attr`, a `cfg!`, a build script's `CARGO_FEATURE_` variable, a
/// `required-features` or a fuzz crate's feature list.
fn naming_the_kept_name(files: &[(String, String)]) -> Vec<String> {
    let name = kept_name();
    let spellings = [
        name.clone(),
        name.replace('-', "_"),
        name.replace('-', "_").to_uppercase(),
    ];
    files
        .iter()
        .filter(|(path, text)| {
            path != "tests/arch_feature_gated_targets.rs"
                && spellings.iter().any(|s| text.contains(s.as_str()))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

#[test]
fn the_kept_name_a8_numbers_does_nothing_1520() {
    let name = kept_name();
    let manifest = read("Cargo.toml");
    let line = format!("\n{name} = [\"script\"]\n");
    assert!(
        manifest.contains(&line),
        "Cargo.toml declares `{name}` turning on `script` alone, as before #1520"
    );
    assert_eq!(
        features(&manifest).get(&name).map(Vec::len),
        Some(1),
        "`{name}` turns on one feature"
    );
    let mut files = Vec::new();
    for dir in ["src", "tests", "benches", "examples", "fuzz"] {
        files_under(dir, &mut files);
    }
    files.push(("build.rs".to_string(), read("build.rs")));
    let elsewhere = manifest.replacen(&line, "\n", 1);
    files.push(("Cargo.toml without the declaration".to_string(), elsewhere));
    assert!(
        files.len() > 500,
        "the walk read the tree: {} files",
        files.len()
    );
    let naming = naming_the_kept_name(&files);
    assert!(
        naming.is_empty(),
        "`{name}` does nothing until 0.10 (#1520), so no file reads it: {naming:?}"
    );
    let features_yml = read(".github/workflows/features.yml");
    let each = features_yml
        .matches("cargo hack check --each-feature ")
        .count();
    let without = features_yml
        .matches(&format!(
            "cargo hack check --each-feature --exclude-features {name} "
        ))
        .count();
    assert!(
        each == 2 && without == 2,
        "features.yml builds `{name}` in no set of its own: {without} of {each}"
    );
}

#[test]
fn the_kept_name_guard_sees_a_file_that_names_it_1520() {
    let name = kept_name();
    for planted in [
        format!("#[cfg(feature = \"{name}\")]\nfn f() {{}}\n"),
        format!("if cfg!(feature = \"{name}\") {{}}\n"),
        format!(
            "env::var(\"CARGO_FEATURE_{}\")\n",
            name.replace('-', "_").to_uppercase()
        ),
        format!("features = [\"transaction\", \"{name}\"]\n"),
    ] {
        let files = vec![("src/planted.rs".to_string(), planted.clone())];
        assert_eq!(
            naming_the_kept_name(&files),
            vec!["src/planted.rs".to_string()],
            "unseen: {planted}"
        );
    }
}

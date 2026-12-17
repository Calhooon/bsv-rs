//! The analyzers' table of `docs/RATCHETS.md` (its section `## The analyzers`) held to the
//! workflows (#1333): every step of `.github/workflows/*.yml` that runs an analyzer is a row of
//! the table, one row for each analyzer the step runs, and every row names a step that exists
//! (its workflow file, its job and its step name), whose text holds the row's command and whose
//! workflow pins the row's version.
//!
//! An analyzer here is a tool that reads the code, its manifests, its history or the workflows
//! and reports findings without running the crate's tests: a formatter's check, a linter, the
//! documentation build with warnings denied, the supply chain checks, the semver tool, the
//! secret scanner and this repository's own checks of that kind (the public surface, the test
//! rows, the changelog fragments, the landing commit, the public text, the ratchet, the duplicate
//! versions).
//! Compiling, testing, fuzzing, mutation testing and benchmarks are not analyzers in this sense.
//!
//! A step is found by the commands it runs (`ANALYZERS`, read by `analyzers_in`): a line of the
//! step, split at `&&`, `||`, `;` and `|`, is a command when its program (after any `VAR=value`
//! words and a shell keyword) is `cargo <subcommand>` of the list (a `+toolchain` word read past),
//! a tool binary of the list by its file name, `python3` running a listed script or module, or
//! `tools/ratchet/run`. What the reading does not see: an analyzer run by a spelling outside the
//! list (a new tool joins by a line of `ANALYZERS`), one run inside a script a step calls (the
//! script's own step is the row), one run by a `uses:` action (none of the workflows does), a
//! `cargo` run with a flag before its subcommand (`cargo --locked clippy`) and a command inside
//! `sh -c` or `bash -c`. A workflow in which a job declares `steps:` whose steps the reading
//! does not find (a job not two spaces under `jobs:`, its steps not six spaces under
//! `    steps:`) is refused, never passed over, beside jobs the reading finds or alone.
//! A row may name an analyzer the reading cannot find (`ROW_ONLY`, the pin grep): its step and
//! its command are still held. Read at the string level, no network, no environment.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// The analyzers the reading finds, by the command that runs each.
#[derive(Clone, Copy)]
enum Program {
    /// `cargo <subcommand>`, a `+toolchain` word read past.
    Cargo(&'static str),
    /// A binary of this file name, by any path.
    Binary(&'static str),
    /// `python3 [flags] <path ending in this name>`, or `python3 -m <this module>`.
    Python(&'static str),
    /// A program whose path ends with this text.
    PathSuffix(&'static str),
}

/// Each analyzer's name in the table, and the commands that run it.
const ANALYZERS: &[(&str, &[Program])] = &[
    (
        "rustfmt",
        &[Program::Cargo("fmt"), Program::Binary("rustfmt")],
    ),
    (
        "Clippy",
        &[Program::Cargo("clippy"), Program::Binary("cargo-clippy")],
    ),
    (
        "rustdoc",
        &[Program::Cargo("doc"), Program::Cargo("rustdoc")],
    ),
    (
        "cargo-deny",
        &[Program::Cargo("deny"), Program::Binary("cargo-deny")],
    ),
    (
        "cargo-machete",
        &[Program::Cargo("machete"), Program::Binary("cargo-machete")],
    ),
    (
        "cargo-hack",
        &[Program::Cargo("hack"), Program::Binary("cargo-hack")],
    ),
    (
        "cargo-semver-checks",
        &[
            Program::Cargo("semver-checks"),
            Program::Binary("cargo-semver-checks"),
        ],
    ),
    (
        "cargo-udeps",
        &[Program::Cargo("udeps"), Program::Binary("cargo-udeps")],
    ),
    (
        "cargo-audit",
        &[Program::Cargo("audit"), Program::Binary("cargo-audit")],
    ),
    (
        "cargo-vet",
        &[Program::Cargo("vet"), Program::Binary("cargo-vet")],
    ),
    (
        "cargo-geiger",
        &[Program::Cargo("geiger"), Program::Binary("cargo-geiger")],
    ),
    (
        "cargo-public-api",
        &[
            Program::Cargo("public-api"),
            Program::Binary("cargo-public-api"),
        ],
    ),
    (
        "cargo-careful",
        &[Program::Cargo("careful"), Program::Binary("cargo-careful")],
    ),
    (
        "Miri",
        &[Program::Cargo("miri"), Program::Binary("cargo-miri")],
    ),
    ("actionlint", &[Program::Binary("actionlint")]),
    (
        "zizmor",
        &[Program::Binary("zizmor"), Program::Python("zizmor")],
    ),
    ("shellcheck", &[Program::Binary("shellcheck")]),
    ("ruff", &[Program::Binary("ruff"), Program::Python("ruff")]),
    ("mypy", &[Program::Binary("mypy"), Program::Python("mypy")]),
    ("pyright", &[Program::Binary("pyright")]),
    ("typos", &[Program::Binary("typos")]),
    ("taplo", &[Program::Binary("taplo")]),
    ("gitleaks", &[Program::Binary("gitleaks")]),
    ("public surface", &[Program::Python("public_surface.py")]),
    (
        "duplicate versions",
        &[Program::Python("duplicate_versions.py")],
    ),
    ("test rows", &[Program::Python("rows_from_sources.py")]),
    (
        "changelog fragments",
        &[Program::Python("changelog_fragments.py")],
    ),
    ("guides", &[Program::Python("guides_check.py")]),
    ("links", &[Program::Python("links_check.py")]),
    ("landing commit", &[Program::Python("landing_commit.py")]),
    ("public text", &[Program::Python("public_text.py")]),
    (
        "indexing allowances",
        &[Program::Python("indexing_allowed.py")],
    ),
    ("package size", &[Program::Python("package_size.py")]),
    ("ratchet", &[Program::PathSuffix("tools/ratchet/run")]),
];

/// Analyzers a row may name that the reading does not find by a command: the pin grep is a
/// `grep` over the workflows, a program too common to read as an analyzer.
const ROW_ONLY: &[&str] = &["pin grep"];

/// Words a command line may open with before its program.
/// `sets` is the runner `features.yml`'s `features` job defines in each step,
/// which runs the command after it and records its verdict (#1183).
const SHELL_WORDS: &[&str] = &[
    "run:", "-", "if", "then", "else", "elif", "do", "!", "time", "exec", "(", "{", "sets",
];

/// The table's heading in `docs/RATCHETS.md`.
const HEADING: &str = "## The analyzers";

/// The table's columns, in order.
const COLUMNS: &[&str] = &[
    "Analyzer",
    "Step",
    "Command",
    "Version",
    "Event",
    "Gates",
    "Does not prove",
];

fn root(path: &str) -> String {
    std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .replace("\r\n", "\n")
}

/// Every workflow, `(file name, text)`, in file-name order.
fn workflows() -> Vec<(String, String)> {
    let dir = format!("{}/.github/workflows", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .expect("the workflows' folder")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("a UTF-8 name")
        })
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext == "yml")
                || std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "yaml")
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let text = root(&format!(".github/workflows/{name}"));
            (name, text)
        })
        .collect()
}

/// One step of a workflow: its job, its name (`None` when it has none) and its lines without
/// the comment lines.
struct Step {
    job: String,
    name: Option<String>,
    text: String,
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn unquote(text: &str) -> String {
    let t = text.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t);
    t.to_owned()
}

/// The steps of a workflow's jobs: a job is a two-space key under `jobs:`, its steps the
/// six-space `- ` items under its four-space `steps:`.
fn steps(text: &str) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::new();
    let mut in_jobs = false;
    let mut job: Option<String> = None;
    let mut in_steps = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let at = indent(line);
        if at == 0 {
            in_jobs = line.trim_end() == "jobs:";
            job = None;
            in_steps = false;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if at == 2 && line.trim_end().ends_with(':') {
            job = Some(trimmed.trim_end().trim_end_matches(':').to_owned());
            in_steps = false;
            continue;
        }
        if at <= 4 {
            in_steps = at == 4 && line.trim_end() == "    steps:";
            continue;
        }
        let (Some(job), true) = (job.as_ref(), in_steps) else {
            continue;
        };
        if at == 6 && trimmed.starts_with("- ") {
            out.push(Step {
                job: job.clone(),
                name: None,
                text: String::new(),
            });
        }
        let Some(step) = out.last_mut() else {
            continue;
        };
        let key = trimmed.trim_start_matches("- ");
        if (at == 6 || at == 8) && step.name.is_none() {
            if let Some(name) = key.strip_prefix("name:") {
                step.name = Some(unquote(name));
            }
        }
        step.text.push_str(line);
        step.text.push('\n');
    }
    out
}

fn is_assignment(word: &str) -> bool {
    match word.split_once('=') {
        Some((name, _)) => {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

fn program_word(word: &str) -> String {
    word.trim_matches(|c| c == '"' || c == '\'' || c == '(' || c == ')')
        .to_owned()
}

fn file_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The analyzers one command (a line's segment) runs.
fn analyzers_of_command(segment: &str) -> Option<&'static str> {
    let mut words = segment.split_whitespace().peekable();
    while let Some(word) = words.peek() {
        if SHELL_WORDS.contains(word) || is_assignment(word) {
            words.next();
        } else {
            break;
        }
    }
    let program = program_word(words.next()?);
    let rest: Vec<String> = words.map(program_word).collect();
    let base = file_name(&program);
    for (name, programs) in ANALYZERS {
        for p in *programs {
            let hit = match *p {
                Program::Cargo(sub) => {
                    base == "cargo"
                        && rest
                            .iter()
                            .find(|w| !w.starts_with('+'))
                            .is_some_and(|w| w == sub)
                }
                Program::Binary(bin) => base == bin,
                Program::Python(script) => {
                    (base == "python3" || base == "python")
                        && match rest.iter().position(|w| w == "-m") {
                            Some(i) => rest.get(i + 1).is_some_and(|m| m == script),
                            None => rest
                                .iter()
                                .find(|w| !w.starts_with('-'))
                                .is_some_and(|w| file_name(w) == script),
                        }
                }
                Program::PathSuffix(suffix) => program.ends_with(suffix),
            };
            if hit {
                return Some(name);
            }
        }
    }
    None
}

/// The analyzers a step's text runs, by every command of every line.
fn analyzers_in(text: &str) -> BTreeSet<&'static str> {
    let mut found = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let line = line.replace("&&", ";").replace("||", ";").replace('|', ";");
        for segment in line.split(';') {
            if let Some(name) = analyzers_of_command(segment) {
                found.insert(name);
            }
        }
    }
    found
}

/// The code spans of a cell, in order.
fn code_spans(cell: &str) -> Vec<String> {
    cell.split('`')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, s)| s.to_owned())
        .collect()
}

/// A table line's cells, a `|` inside a code span read as text.
fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut out = Vec::new();
    let mut cell = String::new();
    let mut in_code = false;
    for c in inner.chars() {
        match c {
            '`' => {
                in_code = !in_code;
                cell.push(c);
            }
            '|' if !in_code => out.push(std::mem::take(&mut cell).trim().to_owned()),
            _ => cell.push(c),
        }
    }
    out.push(cell.trim().to_owned());
    out
}

/// One row of the table.
struct Row {
    line: usize,
    analyzer: String,
    workflow: String,
    job: String,
    step: String,
    command: String,
    versions: Vec<String>,
    rest: Vec<String>,
}

/// The table's rows, or what makes the table unreadable.
fn rows(doc: &str) -> Result<Vec<Row>, String> {
    let lines: Vec<&str> = doc.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.starts_with(HEADING))
        .ok_or_else(|| format!("docs/RATCHETS.md has no heading `{HEADING}`"))?;
    let mut table = lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .take_while(|(_, l)| !l.starts_with("## "))
        .skip_while(|(_, l)| !l.starts_with('|'))
        .take_while(|(_, l)| l.starts_with('|'));
    let (_, header) = table
        .next()
        .ok_or_else(|| format!("the section `{HEADING}` holds no table"))?;
    if cells(header) != COLUMNS {
        return Err(format!(
            "the table's columns are {:?}, not {COLUMNS:?}",
            cells(header)
        ));
    }
    let _rule = table.next();
    let mut out = Vec::new();
    for (i, line) in table {
        let n = i + 1;
        let c = cells(line);
        if c.len() != COLUMNS.len() {
            return Err(format!(
                "docs/RATCHETS.md:{n}: {} cells, not {}",
                c.len(),
                COLUMNS.len()
            ));
        }
        let step = code_spans(&c[1]);
        let [workflow, job, step] = step.as_slice() else {
            return Err(format!(
                "docs/RATCHETS.md:{n}: the Step cell is not three code spans (the workflow file, the job, the step's name)"
            ));
        };
        let command = code_spans(&c[2])
            .into_iter()
            .next()
            .ok_or_else(|| format!("docs/RATCHETS.md:{n}: the Command cell holds no code span"))?;
        out.push(Row {
            line: n,
            analyzer: c[0].clone(),
            workflow: workflow.clone(),
            job: job.clone(),
            step: step.clone(),
            command,
            versions: code_spans(&c[3]),
            rest: c[4..].to_vec(),
        });
    }
    if out.is_empty() {
        return Err(format!("the table of `{HEADING}` has no row"));
    }
    Ok(out)
}

/// What is wrong between the workflows and the table, one line each.
fn check(workflows: &[(String, String)], doc: &str) -> Vec<String> {
    let rows = match rows(doc) {
        Ok(rows) => rows,
        Err(e) => return vec![e],
    };
    let mut errors = Vec::new();
    let known: BTreeSet<&str> = ANALYZERS
        .iter()
        .map(|(name, _)| *name)
        .chain(ROW_ONLY.iter().copied())
        .collect();

    // Every analyzer step is a row, one for each analyzer it runs.
    for (file, text) in workflows {
        let found = steps(text);
        let declared = text.lines().filter(|l| l.trim() == "steps:").count();
        let read: BTreeSet<&str> = found.iter().map(|s| s.job.as_str()).collect();
        if declared != read.len() {
            errors.push(format!(
                "`{file}`: {declared} job(s) declare `steps:` and the reading finds the steps of {} (a job two spaces under `jobs:`, its steps six spaces under `    steps:`)", read.len()
            ));
        }
        for step in found {
            let found = analyzers_in(&step.text);
            if found.is_empty() {
                continue;
            }
            let Some(name) = &step.name else {
                errors.push(format!(
                    "`{file}` `{}`: a step with no name runs {found:?}; name it and add its rows",
                    step.job
                ));
                continue;
            };
            for analyzer in found {
                let listed = rows.iter().any(|r| {
                    r.workflow == *file
                        && r.job == step.job
                        && r.step == *name
                        && r.analyzer == analyzer
                });
                if !listed {
                    errors.push(format!(
                        "`{file}` `{}` `{name}` runs {analyzer}, and the table of docs/RATCHETS.md has no row for it",
                        step.job
                    ));
                }
            }
        }
    }

    // Every row names a step that exists, runs its analyzer and holds its command.
    let mut seen = BTreeSet::new();
    for row in &rows {
        let at = format!("docs/RATCHETS.md:{}", row.line);
        if !known.contains(row.analyzer.as_str()) {
            errors.push(format!(
                "{at}: `{}` is no analyzer of the test's list",
                row.analyzer
            ));
        }
        if !seen.insert((&row.analyzer, &row.workflow, &row.job, &row.step)) {
            errors.push(format!(
                "{at}: a second row for {} at that step",
                row.analyzer
            ));
        }
        if row.rest.iter().any(String::is_empty) {
            errors.push(format!("{at}: an empty cell"));
        }
        let Some((_, text)) = workflows.iter().find(|(f, _)| *f == row.workflow) else {
            errors.push(format!("{at}: no workflow `{}`", row.workflow));
            continue;
        };
        let all = steps(text);
        if !all.iter().any(|s| s.job == row.job) {
            errors.push(format!(
                "{at}: `{}` has no job `{}` with steps",
                row.workflow, row.job
            ));
            continue;
        }
        let Some(step) = all
            .iter()
            .find(|s| s.job == row.job && s.name.as_deref() == Some(row.step.as_str()))
        else {
            errors.push(format!(
                "{at}: `{}` `{}` has no step `{}`",
                row.workflow, row.job, row.step
            ));
            continue;
        };
        if !step.text.contains(&row.command) {
            errors.push(format!(
                "{at}: the step `{}` does not run `{}`",
                row.step, row.command
            ));
        }
        let finds = analyzers_in(&step.text);
        if !ROW_ONLY.contains(&row.analyzer.as_str()) && !finds.contains(row.analyzer.as_str()) {
            errors.push(format!(
                "{at}: the step `{}` runs {finds:?}, not {}",
                row.step, row.analyzer
            ));
        }
        for version in &row.versions {
            if !text.contains(version.as_str()) {
                errors.push(format!(
                    "{at}: `{}` does not name the version `{version}`",
                    row.workflow
                ));
            }
        }
    }
    errors
}

fn doc() -> String {
    root("docs/RATCHETS.md")
}

#[test]
fn every_analyzer_step_is_a_row_and_every_row_names_a_step_1333() {
    let errors = check(&workflows(), &doc());
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The workflows with `from` replaced by `to` in one file, which must hold `from` once.
fn planted(file: &str, from: &str, to: &str) -> Vec<(String, String)> {
    workflows()
        .into_iter()
        .map(|(name, text)| {
            if name == file {
                assert_eq!(text.matches(from).count(), 1, "{file} holds `{from}` once");
                let text = text.replacen(from, to, 1);
                (name, text)
            } else {
                (name, text)
            }
        })
        .collect()
}

fn refused_with(errors: &[String], words: &[&str]) {
    assert!(
        errors.iter().any(|e| words.iter().all(|w| e.contains(w))),
        "no error names {words:?}: {errors:#?}"
    );
}

#[test]
fn a_planted_analyzer_step_the_table_lacks_is_refused_1333() {
    let errors = check(
        &planted(
            "ci.yml",
            "      - name: ratchet\n",
            "      - name: unused dependencies\n        run: cargo +nightly-2026-10-19 udeps --all-targets --all-features\n\n      - name: ratchet\n",
        ),
        &doc(),
    );
    refused_with(
        &errors,
        &["`ci.yml` `lint` `unused dependencies`", "cargo-udeps"],
    );
}

#[test]
fn a_second_analyzer_in_a_listed_step_is_refused_1333() {
    let errors = check(
        &planted(
            "ci.yml",
            "          cargo doc --no-deps --all-features\n",
            "          cargo doc --no-deps --all-features\n          shellcheck .github/scripts/*.sh\n",
        ),
        &doc(),
    );
    refused_with(&errors, &["`Documentation`", "shellcheck"]);
}

#[test]
fn an_analyzer_step_with_no_name_is_refused_1333() {
    let errors = check(
        &planted(
            "machete.yml",
            "      - name: Run cargo-machete\n",
            "      - run: typos\n\n      - name: Run cargo-machete\n",
        ),
        &doc(),
    );
    refused_with(&errors, &["a step with no name", "typos"]);
}

#[test]
fn a_workflow_whose_steps_the_reading_cannot_find_is_refused_1333() {
    let mut moved = workflows();
    moved.push((
        "indented.yml".to_owned(),
        "on: push\njobs:\n    lint:\n        runs-on: ubuntu-latest\n        steps:\n            - name: Clippy\n              run: cargo clippy -- -D warnings\n".to_owned(),
    ));
    let errors = check(&moved, &doc());
    refused_with(
        &errors,
        &[
            "`indented.yml`: 1 job(s) declare",
            "the reading finds the steps of 0",
        ],
    );
}

#[test]
fn a_workflow_with_one_job_the_reading_cannot_find_is_refused_1333() {
    let mut moved = workflows();
    moved.push((
        "half.yml".to_owned(),
        "on: push\njobs:\n  fmt:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Rustfmt\n        run: cargo fmt --check\n    lint:\n        runs-on: ubuntu-latest\n        steps:\n            - name: Clippy\n              run: cargo clippy -- -D warnings\n".to_owned(),
    ));
    let errors = check(&moved, &doc());
    refused_with(
        &errors,
        &[
            "`half.yml`: 2 job(s) declare",
            "the reading finds the steps of 1",
        ],
    );
}

#[test]
fn a_row_whose_step_is_gone_is_refused_1333() {
    let errors = check(
        &planted(
            "ci.yml",
            "      - name: Documentation\n",
            "      - name: Docs\n",
        ),
        &doc(),
    );
    refused_with(&errors, &["has no step `Documentation`"]);
    refused_with(&errors, &["`Docs` runs rustdoc"]);
}

#[test]
fn a_row_whose_command_the_step_does_not_run_is_refused_1333() {
    let doc = doc();
    let from = "`cargo doc --no-deps --all-features`";
    assert!(doc.contains(from), "the table holds {from}");
    let errors = check(
        &workflows(),
        &doc.replacen(
            from,
            "`cargo doc --no-deps --all-features --document-hidden-items`",
            1,
        ),
    );
    refused_with(
        &errors,
        &["does not run `cargo doc --no-deps --all-features --document-hidden-items`"],
    );
}

#[test]
fn a_version_the_workflow_does_not_pin_is_refused_1333() {
    let moved: Vec<(String, String)> = workflows()
        .into_iter()
        .map(|(name, text)| {
            if name == "machete.yml" {
                assert!(text.contains("0.9.2"), "machete.yml pins 0.9.2");
                let text = text.replace("0.9.2", "0.9.3");
                (name, text)
            } else {
                (name, text)
            }
        })
        .collect();
    let errors = check(&moved, &doc());
    refused_with(
        &errors,
        &["`machete.yml` does not name the version `0.9.2`"],
    );
}

#[test]
fn a_row_naming_an_analyzer_its_step_does_not_run_is_refused_1333() {
    let doc = doc();
    let from = "| rustdoc | `ci.yml` `checks` `Documentation` |";
    assert!(doc.contains(from), "the table holds {from}");
    let errors = check(
        &workflows(),
        &doc.replacen(from, "| Clippy | `ci.yml` `checks` `Documentation` |", 1),
    );
    refused_with(&errors, &["the step `Documentation` runs", "not Clippy"]);
}

#[test]
fn the_reading_finds_each_spelling_and_no_install_1333() {
    let cases: &[(&str, &[&str])] = &[
        ("cargo clippy --all-targets -- -D warnings", &["Clippy"]),
        ("cargo +1.95.0 fmt --manifest-path a/Cargo.toml -- --check", &["rustfmt"]),
        ("RUSTFLAGS=--cap-lints=warn \"$RUNNER_TEMP/tools/bin/cargo-semver-checks\" check-release", &["cargo-semver-checks"]),
        ("cargo-deny --locked check bans || result=1", &["cargo-deny"]),
        ("PATH=\"$RUNNER_TEMP/tools/bin:$PATH\" cargo hack check --each-feature", &["cargo-hack"]),
        ("run: '\"$RUNNER_TEMP/bin/actionlint\" -no-color'", &["actionlint"]),
        ("python3 -B .github/scripts/public_surface.py --check", &["public surface"]),
        ("python3 -m ruff check .github/scripts", &["ruff"]),
        ("python3 -B .github/scripts/rows_from_sources.py --check", &["test rows"]),
        ("python3 -B .github/scripts/changelog_fragments.py --check", &["changelog fragments"]),
        ("python3 -B .github/scripts/landing_commit.py check --event \"$GITHUB_EVENT_PATH\"", &["landing commit"]),
        ("python3 -B -m unittest discover -s .github/scripts -p 'test_landing_commit.py'", &[]),
        ("python3 -B .github/scripts/public_text.py check --base \"$base\"", &["public text"]),
        ("python3 -B -m unittest discover -s .github/scripts -p 'test_public_text.py'", &[]),
        ("if true; then tools/ratchet/run --check; fi", &["ratchet"]),
        ("cargo fmt -- --check && cargo doc --no-deps", &["rustfmt", "rustdoc"]),
        ("run: cargo install cargo-machete --version 0.9.2 --locked", &[]),
        ("go build -o \"$RUNNER_TEMP/bin/gitleaks\" .", &[]),
        ("tool: cargo-deny@0.20.2", &[]),
        ("python3 -B -m unittest discover -s .github/scripts -p 'test_public_surface.py'", &[]),
        ("echo \"PASS Clippy\"; cargo build --lib", &[]),
        ("# cargo clippy in a comment", &[]),
    ];
    for (line, want) in cases {
        let got: Vec<&str> = analyzers_in(line).into_iter().collect();
        let mut want = want.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "{line}");
    }
}

/// What holds the spelling check's pin to its row (#1341): `.github/typos-requirements.txt`
/// pins `typos` alone, at one exact version followed by its SHA-256 hashes (nothing else but
/// `#` comments), the table's `typos` row names that version, and `ci.yml`, the row's
/// workflow, says `typos <version>`; so a pin moved without its row, or its row without the
/// pin, is refused, as the lint job's requirements are held to the step that installs them.
fn typos_pin(requirements: &str, doc: &str, ci: &str) -> Vec<String> {
    exact_pin(
        "typos",
        ".github/typos-requirements.txt",
        requirements,
        doc,
        ci,
    )
}

/// What holds the TOML check's pin to its row (#1341), by the rule the spelling check's pin is
/// held by: `.github/taplo-requirements.txt` pins `taplo` alone at one exact version with its
/// hashes, the table's `taplo` row names that version and `ci.yml` says `taplo <version>`.
fn taplo_pin(requirements: &str, doc: &str, ci: &str) -> Vec<String> {
    exact_pin(
        "taplo",
        ".github/taplo-requirements.txt",
        requirements,
        doc,
        ci,
    )
}

/// A requirements file at `path` pins `tool` alone, at one exact version followed by its
/// SHA-256 hashes, and the table's row of `tool` and its workflow name that version.
fn exact_pin(tool: &str, path: &str, requirements: &str, doc: &str, ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut version = None;
    let mut hashes = 0;
    let prefix = format!("{tool}==");
    for line in requirements.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if let Some(hash) = line.strip_prefix("    --hash=sha256:") {
            let hash = hash.trim_end_matches(" \\");
            if version.is_none()
                || hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                errors.push(format!("{path}: `{line}` is no SHA-256 hash of the pin"));
            }
            hashes += 1;
            continue;
        }
        let exact = line
            .strip_prefix(prefix.as_str())
            .and_then(|rest| rest.strip_suffix(" \\"))
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
        match (exact, version) {
            (Some(v), None) => version = Some(v),
            _ => errors.push(format!(
                "{path}: `{line}` is not the one exact version of {tool} followed by its hashes"
            )),
        }
    }
    let Some(version) = version else {
        errors.push(format!("{path} pins no exact version of {tool}"));
        return errors;
    };
    if hashes == 0 {
        errors.push(format!("{path}: the pin carries no hash"));
    }
    let row = match rows(doc) {
        Ok(rows) => rows.into_iter().find(|r| r.analyzer == tool),
        Err(e) => return [errors, vec![e]].concat(),
    };
    match row {
        Some(row) if row.versions == [version] => {
            let named = format!("{tool} {version}");
            if row.workflow != "ci.yml" || !ci.contains(&named) {
                errors.push(format!(
                    "{}: the step `{}` does not name `{named}`, the version {path} pins",
                    row.workflow, row.step
                ));
            }
        }
        Some(row) => errors.push(format!(
            "docs/RATCHETS.md:{}: the `{tool}` row names {:?}, not `{version}`, the version {path} pins",
            row.line, row.versions
        )),
        None => errors.push(format!("docs/RATCHETS.md: no `{tool}` row")),
    }
    errors
}

#[test]
fn the_typos_pin_is_one_exact_version_with_its_hash_and_its_row_names_it_1341() {
    let errors = typos_pin(
        &root(".github/typos-requirements.txt"),
        &doc(),
        &root(".github/workflows/ci.yml"),
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_typos_pin_moved_loosened_or_unhashed_is_refused_1341() {
    let requirements = root(".github/typos-requirements.txt");
    let doc = doc();
    let ci = root(".github/workflows/ci.yml");
    let pin = requirements
        .lines()
        .find(|l| l.starts_with("typos=="))
        .expect("the pin line");
    let version = pin
        .trim_start_matches("typos==")
        .trim_end_matches(" \\")
        .to_owned();
    let moved = requirements.replacen(pin, "typos==9.9.9 \\", 1);
    refused_with(
        &typos_pin(&moved, &doc, &ci),
        &["the `typos` row names", "not `9.9.9`"],
    );
    let loose = requirements.replacen(pin, &format!("typos>={version} \\"), 1);
    refused_with(
        &typos_pin(&loose, &doc, &ci),
        &["is not the one exact version of typos"],
    );
    let unhashed = requirements
        .lines()
        .filter(|l| !l.trim_start().starts_with("--hash"))
        .fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{}", l.trim_end_matches(" \\"));
            out
        });
    refused_with(
        &typos_pin(&unhashed, &doc, &ci),
        &["is not the one exact version of typos"],
    );
    let bare = requirements.replacen(pin, &format!("typos=={version}"), 1);
    refused_with(
        &typos_pin(&bare, &doc, &ci),
        &["is not the one exact version"],
    );
    let second = format!(
        "{requirements}tomli==2.0.0 \\\n    --hash=sha256:{}\n",
        "a".repeat(64)
    );
    refused_with(
        &typos_pin(&second, &doc, &ci),
        &["`tomli==2.0.0 \\` is not the one exact version of typos"],
    );
    let other = ci.replace(&format!("typos {version}"), "typos 9.9.9");
    refused_with(
        &typos_pin(&requirements, &doc, &other),
        &[&format!("does not name `typos {version}`")],
    );
}

#[test]
fn the_taplo_pin_is_one_exact_version_with_its_hash_and_its_row_names_it_1341() {
    let errors = taplo_pin(
        &root(".github/taplo-requirements.txt"),
        &doc(),
        &root(".github/workflows/ci.yml"),
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_taplo_pin_moved_loosened_or_unhashed_is_refused_1341() {
    let requirements = root(".github/taplo-requirements.txt");
    let doc = doc();
    let ci = root(".github/workflows/ci.yml");
    let pin = requirements
        .lines()
        .find(|l| l.starts_with("taplo=="))
        .expect("the pin line");
    let version = pin
        .trim_start_matches("taplo==")
        .trim_end_matches(" \\")
        .to_owned();
    let moved = requirements.replacen(pin, "taplo==9.9.9 \\", 1);
    refused_with(
        &taplo_pin(&moved, &doc, &ci),
        &["the `taplo` row names", "not `9.9.9`"],
    );
    let loose = requirements.replacen(pin, &format!("taplo>={version} \\"), 1);
    refused_with(
        &taplo_pin(&loose, &doc, &ci),
        &["is not the one exact version of taplo"],
    );
    let unhashed = requirements
        .lines()
        .filter(|l| !l.trim_start().starts_with("--hash"))
        .fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{}", l.trim_end_matches(" \\"));
            out
        });
    refused_with(
        &taplo_pin(&unhashed, &doc, &ci),
        &["is not the one exact version of taplo"],
    );
    let bare = requirements.replacen(pin, &format!("taplo=={version}"), 1);
    refused_with(
        &taplo_pin(&bare, &doc, &ci),
        &["is not the one exact version"],
    );
    let second = format!(
        "{requirements}tomli==2.0.0 \\\n    --hash=sha256:{}\n",
        "a".repeat(64)
    );
    refused_with(
        &taplo_pin(&second, &doc, &ci),
        &["`tomli==2.0.0 \\` is not the one exact version of taplo"],
    );
    let other = ci.replace(&format!("taplo {version}"), "taplo 9.9.9");
    refused_with(
        &taplo_pin(&requirements, &doc, &other),
        &[&format!("does not name `taplo {version}`")],
    );
}

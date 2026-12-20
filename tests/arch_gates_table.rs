//! The gates of `tools/gates/run` held to the required checks. Every step with a `run:` block in
//! a job of `.github/workflows/ci.yml` that the table's `jobs` names (`test-verdict`, which
//! reports the required Linux stable cell of the Test Suite, and its two parts `test` and
//! `test-integration`; `lint`; `checks-verdict`, which reports `checks`, and the two jobs it
//! needs, `checks` and `scripts-tests`; `semver`) is named by a `[[gate]]` of
//! `tools/gates/gates.toml` (its `job` and `step`, or an entry `job/step` of its `also`) or
//! listed by a `[[not-local]]` row with its reason, so a step added to one of those jobs fails
//! here until a contributor's machine runs it too or the table says why it cannot. Every row
//! that names a step of `ci.yml` names one that exists with a `run:` block, no step is both a
//! gate's and a not-local row's, every not-local row gives a reason, and every tool a gate needs
//! at a literal version is the version `ci.yml` names.
//!
//! The required checks themselves are held to the list the tree already keeps for the line,
//! `REQUIRED_ON_MAIN` of `tests/arch_ci_pr_runs_the_required_set.rs`, and the judge's check
//! beside it: each is reported by a job of `jobs` (a job's context is its `name:`, its id when it
//! has none; the jobs a reporting job needs decide with it, so they are the table's jobs too)
//! or is a `[[left-to-ci]]` row with its reason
//! (`dependents`, which builds other repositories against the tree on hosted runners;
//! `sibling-judge`, another workflow's), and each row of either kind names a required check.
//! A job made required on the line fails here until its steps are gated or the table says why
//! a machine cannot run it. Read at the string level, no network, no environment.
//!
//! What the reading does not see: a line added inside a step a gate already names (the gate
//! reads the step's block from `ci.yml` when it runs, its `source = "ci"` whole and its
//! `source = "lines"` by prefix; a `source = "table"` gate holds its own command).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

/// The required check of the line that no job of `ci.yml` reports: the node oracle judge's App
/// check, named beside `REQUIRED_ON_MAIN` in the doc of
/// `every_check_main_requires_reports_on_a_group_of_its_merge_queue`, which
/// [`the_judges_check_is_the_one_the_required_set_names_beside_its_list`] holds.
const REQUIRED_BESIDE_CI: &[&str] = &["sibling-judge"];

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The steps with a `run:` key of each required job, as `job/step name`, read by indentation
/// as `ci.yml` is written: a job two spaces under `jobs:`, its steps six spaces under
/// `    steps:`, a step's keys eight spaces in. A step with a `run:` and no name is returned
/// as `job/` (an empty name, which no row can name).
fn run_steps(ci: &str, jobs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut job: Option<String> = None;
    let mut in_jobs = false;
    let mut step: Option<(String, bool)> = None;
    let mut flush = |job: &Option<String>, step: &mut Option<(String, bool)>| {
        if let (Some(job), Some((name, true))) = (job, step.take()) {
            out.push(format!("{job}/{name}"));
        }
    };
    for line in ci.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            flush(&job, &mut step);
            in_jobs = line == "jobs:";
            job = None;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if let Some(name) = line
            .strip_prefix("  ")
            .filter(|rest| !rest.starts_with(' '))
            .and_then(|rest| rest.strip_suffix(':'))
        {
            flush(&job, &mut step);
            job = jobs.iter().any(|j| j == name).then(|| name.to_owned());
            continue;
        }
        if job.is_none() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("      - ") {
            flush(&job, &mut step);
            step = Some((String::new(), false));
            key(rest, &mut step);
        } else if let Some(rest) = line.strip_prefix("        ") {
            if !rest.starts_with(' ') {
                key(rest, &mut step);
            }
        }
    }
    flush(&job, &mut step);
    out
}

/// One key of a step: its `name:` and whether it has a `run:`.
fn key(text: &str, step: &mut Option<(String, bool)>) {
    let Some((name, has_run)) = step.as_mut() else {
        return;
    };
    if let Some(value) = text.strip_prefix("name:") {
        *name = value.trim().trim_matches(['"', '\'']).to_owned();
    } else if text.starts_with("run:") {
        *has_run = true;
    }
}

/// One row of the table: its kind (`gate`, `not-local` or `left-to-ci`), the workflow, the
/// steps it names as `job/step` (`job` and `step`, then each of `also`), the required check a
/// `left-to-ci` row names, its reason, and its needs.
#[derive(Debug, Default)]
struct Row {
    kind: String,
    workflow: String,
    check: String,
    job: String,
    step: String,
    also: Vec<String>,
    reason: String,
    needs: Vec<String>,
    env: Vec<String>,
}

impl Row {
    fn steps(&self) -> Vec<String> {
        let mut steps = vec![format!("{}/{}", self.job, self.step)];
        steps.extend(self.also.iter().cloned());
        steps
    }
}

/// The double- or single-quoted strings of a text, in order.
fn strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let mut s = String::new();
            for d in chars.by_ref() {
                if d == c {
                    break;
                }
                s.push(d);
            }
            out.push(s);
        }
    }
    out
}

/// The rows of `gates.toml`: the keys this test reads, from the lines under each `[[gate]]` and
/// `[[not-local]]` header (an array's items may run over several lines).
fn rows(table: &str) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::new();
    let mut lines = table.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(kind) = line.strip_prefix("[[").and_then(|l| l.strip_suffix("]]")) {
            out.push(Row {
                kind: kind.to_owned(),
                workflow: "ci.yml".to_owned(),
                ..Row::default()
            });
            continue;
        }
        let Some(row) = out.last_mut() else {
            continue;
        };
        let Some((name, value)) = line.split_once(" = ") else {
            continue;
        };
        let mut value = value.to_owned();
        if value.starts_with('[') {
            while !value.trim_end().ends_with(']') {
                let Some(next) = lines.next() else { break };
                value.push('\n');
                value.push_str(next);
            }
        }
        let first = strings(&value).into_iter().next().unwrap_or_default();
        match name {
            "workflow" => row.workflow = first,
            "job" => row.job = first,
            "step" => row.step = first,
            "reason" => row.reason = first,
            "check" => row.check = first,
            "also" => row.also = strings(&value),
            "needs" => row.needs = strings(&value),
            "env" => row.env = strings(&value),
            _ => {}
        }
    }
    out
}

/// The table's top-level `jobs`: the jobs of `ci.yml` whose steps it covers.
fn table_jobs(table: &str) -> Vec<String> {
    table
        .lines()
        .take_while(|line| !line.starts_with("[["))
        .find_map(|line| line.strip_prefix("jobs = "))
        .map(strings)
        .unwrap_or_default()
}

/// What the table must say of `ci.yml`, one message a refusal.
fn refusals(ci: &str, table: &str) -> Vec<String> {
    let jobs = table_jobs(table);
    let steps = run_steps(ci, &jobs);
    let have: BTreeSet<&str> = steps.iter().map(String::as_str).collect();
    let rows = rows(table);
    let mut errors = Vec::new();
    if rows.is_empty() {
        errors.push("the table holds no row".to_owned());
    }
    let mut gated = BTreeSet::new();
    let mut local_off = BTreeSet::new();
    for row in &rows {
        if row.kind == "left-to-ci" {
            continue;
        }
        if row.kind != "gate" && row.kind != "not-local" {
            errors.push(format!(
                "a row of a kind this table does not hold: [[{}]]",
                row.kind
            ));
            continue;
        }
        if row.kind == "not-local" && row.reason.trim().is_empty() {
            errors.push(format!(
                "the not-local row of `{}/{}` gives no reason",
                row.job, row.step
            ));
        }
        if row.workflow != "ci.yml" {
            continue;
        }
        for named in row.steps() {
            if !have.contains(named.as_str()) {
                errors.push(format!(
                    "the {} row names `{named}`, which is no step with a `run:` of a required job of ci.yml",
                    row.kind
                ));
            }
            if row.kind == "gate" {
                gated.insert(named);
            } else {
                local_off.insert(named);
            }
        }
    }
    for step in &steps {
        if step.ends_with('/') {
            errors.push(format!("a step of `{step}` runs a block and has no name"));
        } else if !gated.contains(step) && !local_off.contains(step) {
            errors.push(format!(
                "the step `{step}` of ci.yml is neither a gate of tools/gates/gates.toml nor a not-local row with its reason"
            ));
        }
    }
    for both in gated.intersection(&local_off) {
        errors.push(format!(
            "the step `{both}` is a gate and a not-local row at once"
        ));
    }
    for row in rows
        .iter()
        .filter(|r| r.kind == "gate" && r.workflow == "ci.yml")
    {
        for (name, value) in row.env.iter().filter_map(|e| e.split_once('=')) {
            let named: Vec<&str> = ci
                .lines()
                .filter_map(|line| line.trim_start().strip_prefix(&format!("{name}: ")))
                .map(str::trim)
                .collect();
            if !value.is_empty()
                && !value.contains('{')
                && !named.is_empty()
                && !named.contains(&value)
            {
                errors.push(format!(
                    "the gate of `{}/{}` sets {name} to `{value}`, a value ci.yml does not",
                    row.job, row.step
                ));
            }
        }
    }
    for row in rows.iter().filter(|r| r.kind == "gate") {
        for need in &row.needs {
            let words: Vec<&str> = need.split_whitespace().collect();
            if let ["tool", binary, version, ..] = words.as_slice() {
                if !version.starts_with('{') && !ci.contains(version) {
                    errors.push(format!(
                        "the gate of `{}/{}` needs {binary} {version}, a version ci.yml does not name",
                        row.job, row.step
                    ));
                }
            }
        }
    }
    errors
}

/// The contexts of a `const <name>: &[&str] = &[ ... ];` block of a Rust source, in order.
fn const_list(source: &str, name: &str) -> Vec<String> {
    let head = format!("const {name}: &[&str] = &[");
    let start = source
        .find(&head)
        .unwrap_or_else(|| panic!("no {name} in the source"));
    let body = &source[start + head.len()..];
    let end = body.find("];").expect("the list ends");
    body[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(strings)
        .collect()
}

/// The jobs of `ci.yml` in order: each id, its `name:` if it has one, and the ids it `needs`.
fn job_heads(ci: &str) -> Vec<(String, Option<String>, Vec<String>)> {
    let mut out: Vec<(String, Option<String>, Vec<String>)> = Vec::new();
    let mut in_jobs = false;
    for line in ci.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            in_jobs = line == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        if let Some(id) = line
            .strip_prefix("  ")
            .filter(|rest| !rest.starts_with(' ') && !rest.starts_with('#'))
            .and_then(|rest| rest.strip_suffix(':'))
        {
            out.push((id.to_owned(), None, Vec::new()));
        } else if let Some((_, name, needs)) = out.last_mut() {
            if let Some(n) = line.strip_prefix("    name: ") {
                *name = Some(n.trim().trim_matches(['"', '\'']).to_owned());
            } else if let Some(n) = line.strip_prefix("    needs: ") {
                *needs = n
                    .trim()
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }
    out
}

/// The job of `ci.yml` that reports a context, as GitHub names a check: the job whose `name:`
/// is the context (a matrix job's context being its name and its cell in parentheses), or,
/// for a job with no `name:`, whose id is.
fn job_of_context(ci: &str, context: &str) -> Option<String> {
    let bare = context.split(" (").next().unwrap_or(context);
    job_heads(ci)
        .into_iter()
        .find(|(id, name, _)| match name {
            Some(name) => name == context || name == bare,
            None => id == context,
        })
        .map(|(id, _, _)| id)
}

/// The jobs `id` needs, and theirs in turn: they decide its context with it.
fn needed_by(ci: &str, id: &str) -> BTreeSet<String> {
    let heads = job_heads(ci);
    let mut out = BTreeSet::new();
    let mut stack = vec![id.to_owned()];
    while let Some(id) = stack.pop() {
        if let Some((_, _, needs)) = heads.iter().find(|(j, _, _)| *j == id) {
            for need in needs {
                if out.insert(need.clone()) {
                    stack.push(need.clone());
                }
            }
        }
    }
    out
}

/// What the table must say of the line's required checks, one message a refusal: each is
/// reported by a job of the table's `jobs` or is a `left-to-ci` row with its reason, and each
/// job and row names a required check.
fn check_refusals(ci: &str, table: &str, required: &[String]) -> Vec<String> {
    let jobs = table_jobs(table);
    let rows = rows(table);
    let left: Vec<&Row> = rows.iter().filter(|r| r.kind == "left-to-ci").collect();
    let mut errors = Vec::new();
    if jobs.is_empty() {
        errors.push("the table names no `jobs`".to_owned());
    }
    let mut covered = BTreeSet::new();
    for context in required {
        let job = job_of_context(ci, context);
        if let Some(job) = job.as_ref().filter(|j| jobs.contains(j)) {
            covered.insert(job.clone());
            covered.extend(needed_by(ci, job));
        } else if !left.iter().any(|r| &r.check == context) {
            errors.push(format!(
                "the required check `{context}` is reported by no job of the table's `jobs` and is no left-to-ci row with its reason"
            ));
        }
    }
    for job in &jobs {
        if !covered.contains(job) {
            errors.push(format!(
                "the table's job `{job}` reports no required check of the line"
            ));
        }
    }
    for row in &left {
        if !required.contains(&row.check) {
            errors.push(format!(
                "the left-to-ci row `{}` names no required check of the line",
                row.check
            ));
        }
        if row.reason.trim().is_empty() {
            errors.push(format!(
                "the left-to-ci row `{}` gives no reason",
                row.check
            ));
        }
    }
    errors
}

/// The line's required checks: `REQUIRED_ON_MAIN` as the tree holds it, then the judge's.
fn required_checks() -> Vec<String> {
    let mut required = const_list(
        &read("tests/arch_ci_pr_runs_the_required_set.rs"),
        "REQUIRED_ON_MAIN",
    );
    required.extend(REQUIRED_BESIDE_CI.iter().map(|c| (*c).to_owned()));
    required
}

#[test]
fn every_required_check_is_run_by_the_tables_jobs_or_left_to_ci_with_its_reason() {
    let required = required_checks();
    assert!(
        required.iter().any(|c| c == "dependents"),
        "the required list was not read: {required:?}"
    );
    let errors = check_refusals(
        &read(".github/workflows/ci.yml"),
        &read("tools/gates/gates.toml"),
        &required,
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_judges_check_is_the_one_the_required_set_names_beside_its_list() {
    let source = read("tests/arch_ci_pr_runs_the_required_set.rs");
    for check in REQUIRED_BESIDE_CI {
        assert!(
            source.contains(&format!("`{check}`, the App's check `main` also requires")),
            "{check} is not named beside REQUIRED_ON_MAIN"
        );
    }
}

#[test]
fn a_required_check_neither_run_nor_left_to_ci_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let table = read("tools/gates/gates.toml");
    let mut required = required_checks();
    required.push("a check made required".to_owned());
    let errors = check_refusals(&ci, &table, &required);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`a check made required`") && e.contains("no left-to-ci row")),
        "{errors:?}"
    );
    let without = table.replacen("check = \"dependents\"", "check = \"gone\"", 1);
    let errors = check_refusals(&ci, &without, &required_checks());
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`dependents` is reported by no job")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("left-to-ci row `gone` names no required check")),
        "{errors:?}"
    );
    let bare = table.replacen(
        "reason = \"builds other repositories",
        "reason = \"\"\nwas = \"builds other repositories",
        1,
    );
    assert!(
        check_refusals(&ci, &bare, &required_checks())
            .iter()
            .any(|e| e.contains("`dependents` gives no reason")),
        "a left-to-ci row with no reason"
    );
    let extra = table.replacen("jobs = [", "jobs = [\"sibling\", ", 1);
    assert!(
        check_refusals(&ci, &extra, &required_checks())
            .iter()
            .any(|e| e.contains("job `sibling` reports no required check")),
        "a job of the table no required check names"
    );
    // the job reporting `checks` no longer needing the scripts' tests' job (#1773): that job
    // decides no required check, so its rows are refused with it
    let unneeded = ci.replacen(
        "    needs: [checks, scripts-tests]\n",
        "    needs: [checks]\n",
        1,
    );
    assert_ne!(unneeded, ci);
    assert!(
        check_refusals(&unneeded, &table, &required_checks())
            .iter()
            .any(|e| e.contains("job `scripts-tests` reports no required check")),
        "a needed job no longer needed"
    );
    // `checks` reported by the job named so, not the job whose id is `checks`
    assert_eq!(
        job_of_context(&ci, "checks").as_deref(),
        Some("checks-verdict")
    );
}

#[test]
fn every_run_step_of_a_required_job_is_a_gate_or_a_not_local_row() {
    let errors = refusals(
        &read(".github/workflows/ci.yml"),
        &read("tools/gates/gates.toml"),
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn the_reading_finds_the_required_jobs_steps() {
    let jobs = table_jobs(&read("tools/gates/gates.toml"));
    assert_eq!(
        jobs,
        [
            "test",
            "test-integration",
            "test-verdict",
            "lint",
            "checks",
            "scripts-tests",
            "checks-verdict",
            "semver"
        ]
    );
    let steps = run_steps(&read(".github/workflows/ci.yml"), &jobs);
    for job in &jobs {
        assert!(
            steps.iter().any(|s| s.starts_with(&format!("{job}/"))),
            "no step of the job {job} was read: {steps:?}"
        );
    }
    for step in [
        "lint/Clippy",
        "checks/Documentation",
        "test/Run unit tests",
        "scripts-tests/Run the scripts' own tests",
    ] {
        assert!(steps.iter().any(|s| s == step), "{step} not read");
    }
}

/// A planted copy of `ci.yml` with one step added after the `lint` job's `Clippy` step.
fn with_step(ci: &str, step: &str) -> String {
    let anchor = "      - name: deny\n";
    assert!(ci.contains(anchor), "the anchor is in ci.yml");
    ci.replacen(anchor, &format!("{step}{anchor}"), 1)
}

#[test]
fn a_step_added_to_a_required_job_without_a_row_is_refused() {
    let ci = with_step(
        &read(".github/workflows/ci.yml"),
        "      - name: spelling of the commits\n        run: |\n          typos --format brief\n\n",
    );
    let errors = refusals(&ci, &read("tools/gates/gates.toml"));
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`lint/spelling of the commits`") && e.contains("neither a gate")),
        "{errors:?}"
    );
}

#[test]
fn an_unnamed_step_added_is_refused() {
    let ci = with_step(
        &read(".github/workflows/ci.yml"),
        "      - run: cargo machete\n\n",
    );
    let errors = refusals(&ci, &read("tools/gates/gates.toml"));
    assert!(
        errors.iter().any(|e| e.contains("has no name")),
        "{errors:?}"
    );
}

/// A planted copy of `ci.yml` with a job of the test's own written at the head of `jobs:`,
/// the one top-level key every workflow with a job holds, so the plant names no job of the line.
fn with_job(ci: &str, job: &str) -> String {
    let at = ci
        .lines()
        .scan(0, |offset, line| {
            let start = *offset;
            *offset += line.len() + 1;
            Some((start, line))
        })
        .find(|(_, line)| *line == "jobs:")
        .map(|(start, _)| start + "jobs:\n".len())
        .expect("ci.yml has a `jobs:` key");
    format!("{}{job}{}", &ci[..at], &ci[at..])
}

#[test]
fn a_step_of_a_job_outside_the_required_set_needs_no_row() {
    let ci = with_job(
        &read(".github/workflows/ci.yml"),
        "  planted-by-the-test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Something\n        run: true\n\n",
    );
    assert!(
        run_steps(&ci, &["planted-by-the-test".to_owned()])
            .contains(&"planted-by-the-test/Something".to_owned()),
        "the planted job is not read as a job of ci.yml"
    );
    let table = read("tools/gates/gates.toml");
    assert!(
        !run_steps(&ci, &table_jobs(&table))
            .iter()
            .any(|s| s.starts_with("planted-by-the-test/")),
        "a job outside the table's jobs is read"
    );
    let errors = refusals(&ci, &table);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_row_naming_no_step_a_shared_step_or_no_reason_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let table = read("tools/gates/gates.toml");
    let stale = table.replacen("step = \"Rustfmt\"", "step = \"Rustfmt check\"", 1);
    let errors = refusals(&ci, &stale);
    assert!(
        errors.iter().any(|e| e.contains("`lint/Rustfmt check`")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|e| e.contains("`lint/Rustfmt` of ci.yml is neither")),
        "{errors:?}"
    );
    let both =
        format!("{table}\n[[not-local]]\njob = \"lint\"\nstep = \"Clippy\"\nreason = \"x\"\n");
    assert!(
        refusals(&ci, &both)
            .iter()
            .any(|e| e.contains("`lint/Clippy` is a gate and a not-local row")),
        "a step both ways"
    );
    let bare = format!("{table}\n[[not-local]]\njob = \"lint\"\nstep = \"ruff\"\nreason = \"\"\n");
    assert!(
        refusals(&ci, &bare)
            .iter()
            .any(|e| e.contains("gives no reason")),
        "a row with no reason"
    );
}

#[test]
fn a_gates_literal_value_ci_does_not_set_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let table = read("tools/gates/gates.toml").replace(
        "WASM_FEATURES=auth,wallet,transaction,overlay,socketio,wasm",
        "WASM_FEATURES=auth,wasm",
    );
    assert!(
        refusals(&ci, &table)
            .iter()
            .any(|e| e.contains("sets WASM_FEATURES to `auth,wasm`")),
        "a value moved in the table alone"
    );
}

#[test]
fn a_tool_version_ci_does_not_name_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let table = read("tools/gates/gates.toml")
        .replace("tool cargo-nextest 0.9.150 ", "tool cargo-nextest 0.9.149 ");
    assert!(
        refusals(&ci, &table)
            .iter()
            .any(|e| e.contains("cargo-nextest 0.9.149")),
        "a moved version"
    );
}

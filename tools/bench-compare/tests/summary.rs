//! What `bench.yml` says in its summary for every way this tool ends (#91): the workflow's own
//! step scripts, read from `.github/workflows/bench.yml` and run under `bash -e` as a runner
//! runs a `run:` block, with this tool on saved runs in place of a measurement. The head's
//! `tools/layouts/measure.py` is a script of this test's own in the head's worktree: it writes
//! the run planted for its output as each of its layouts (#1346), and `cargo` on the `PATH`
//! runs this tool, so every verdict line and exit here is the tool's.
//!
//! Every scenario holds two things: the summary says the verdict the tool's exit gives, and a
//! run whose A/B ends red is never said to pass (`A/B: PASS`). The scenarios are the table of
//! the tool's ends: an attempt's exit 0, 1, 2 (before and after a verdict line) and 4, two
//! attempts' 0, 1 and 5, each with the memory line passed, failed or not measured where it
//! can be, a measurement that never reached the tool, and the baseline job's exits 0, 1, 2
//! and 3. No network; `bash` and `python3` are the runner's.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

fn manifest() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn fixture(name: &str) -> Vec<Value> {
    let path = manifest().join("tests/fixtures").join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The committed baseline's one entry, used as a saved run: recorded before the families.
fn recorded() -> Value {
    let path = manifest().join("../../benches/baseline.json");
    let baseline: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    baseline["platforms"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone()
}

fn with_rows(mut run: Value, rows: Vec<Value>) -> Value {
    run["memory"].as_array_mut().unwrap().extend(rows);
    run
}

/// The tree's memory line as recorded: it passes, with its one known row.
fn flat() -> Value {
    with_rows(recorded(), fixture("memory_line_e059c7af4.json"))
}

/// The planted reader that keeps every byte: the memory line fails.
fn not_flat() -> Value {
    with_rows(recorded(), fixture("memory_line_planted_hold.json"))
}

/// Every row's median and p99 multiplied by `factor`; `only` limits it to the row named.
fn scaled(run: &Value, factor: f64, only: Option<&str>) -> Value {
    let mut out = run.clone();
    for (id, m) in out["benchmarks"].as_object_mut().unwrap() {
        if only.is_some_and(|o| o != id) {
            continue;
        }
        for key in ["p50_ns", "p99_ns"] {
            let v = m[key].as_f64().unwrap() * factor;
            m[key] = json!(v);
        }
    }
    out
}

/// `run` with the median and p99 of `id` set to `ns`.
fn with_median(run: &Value, id: &str, ns: f64) -> Value {
    let mut out = run.clone();
    out["benchmarks"][id]["p50_ns"] = json!(ns);
    out["benchmarks"][id]["p99_ns"] = json!(ns);
    out
}

/// The `run:` block of the step named `name`, as a runner hands it to its shell.
fn step_script(workflow: &str, name: &str) -> String {
    let start = workflow
        .find(&format!("      - name: {name}\n"))
        .unwrap_or_else(|| panic!("no step {name}"));
    let rest = &workflow[start..];
    let run = rest.find("        run: |\n").unwrap() + "        run: |\n".len();
    let mut script = String::new();
    for line in rest[run..].split_inclusive('\n') {
        if line.trim().is_empty() {
            script.push('\n');
        } else if let Some(body) = line.strip_prefix("          ") {
            script.push_str(body);
        } else {
            break;
        }
    }
    script
}

const FAKE_CARGO: &str = r#"#!/usr/bin/env bash
# `cargo run ... -- ARGS`: the tool's own call.
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
exec "$BENCH_COMPARE" "$@"
"#;

/// `measure.py --layouts N ... --output DIR`: the run planted for DIR's name, written as
/// `DIR/layout-K/run.json` for K = 0 to N - 1, each marked with its layout as a
/// `--measure --layout K` run is.
const FAKE_MEASURE: &str = r#"import json
import os
import sys

args = sys.argv[1:]
count = int(args[args.index("--layouts") + 1])
output = args[args.index("--output") + 1]
with open(os.path.join(os.environ["FAKE_RUNS"], os.path.basename(output) + ".json"), encoding="utf-8") as f:
    run = json.load(f)
for k in range(count):
    run["settings"]["layout"] = k
    os.makedirs(os.path.join(output, f"layout-{k}"))
    with open(os.path.join(output, f"layout-{k}", "run.json"), "w", encoding="utf-8") as f:
        json.dump(run, f)
"#;

/// A runner's folders for one scenario: the planted runs, the results, the summary.
struct Runner {
    dir: PathBuf,
    path: String,
}

impl Runner {
    fn new(name: &str) -> Runner {
        let dir = std::env::temp_dir().join(format!(
            "bench-compare-summary-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        // bench-head and bench-base: the two worktrees the A/B steps measure from (#1346).
        for sub in ["bin", "runs", "results", "bench-head", "bench-base"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let layouts = dir.join("bench-head/tools/layouts");
        std::fs::create_dir_all(&layouts).unwrap();
        std::fs::write(layouts.join("measure.py"), FAKE_MEASURE).unwrap();
        let cargo = dir.join("bin/cargo");
        std::fs::write(&cargo, FAKE_CARGO).unwrap();
        std::fs::set_permissions(&cargo, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        Runner { dir, path }
    }

    /// The run a measurement of `output` (`base1`, `head1`, `base2`, `head2`) gives.
    fn plant(&self, output: &str, run: &Value) {
        std::fs::write(
            self.dir.join("runs").join(format!("{output}.json")),
            serde_json::to_vec(run).unwrap(),
        )
        .unwrap();
    }

    /// Runs the step `name` of `bench.yml`: its exit.
    fn step(&self, name: &str) -> i32 {
        let workflow =
            std::fs::read_to_string(manifest().join("../../.github/workflows/bench.yml")).unwrap();
        let script = self.dir.join("step.sh");
        std::fs::write(&script, step_script(&workflow, name)).unwrap();
        let status = Command::new("bash")
            .arg("-e")
            .arg(&script)
            .current_dir(manifest().join("../.."))
            .env("PATH", &self.path)
            .env("FAKE_RUNS", self.dir.join("runs"))
            .env("BENCH_COMPARE", env!("CARGO_BIN_EXE_bench-compare"))
            .env("RESULTS", self.dir.join("results"))
            .env("RUNNER_TEMP", &self.dir)
            .env("AB_LAYOUTS", "3")
            .env("GITHUB_OUTPUT", self.dir.join("output"))
            .env("GITHUB_STEP_SUMMARY", self.dir.join("summary"))
            .env("MACHINE", "the runner's key")
            .env_remove("BENCH_SKIP")
            .output()
            .unwrap();
        status.status.code().unwrap()
    }

    fn summary(&self) -> String {
        std::fs::read_to_string(self.dir.join("summary")).unwrap_or_default()
    }

    fn outputs(&self) -> String {
        std::fs::read_to_string(self.dir.join("output")).unwrap_or_default()
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The A/B job as the workflow runs it: attempt 1; attempt 2 where attempt 1 asks for it; the
/// summary's step. Returns whether the job ended red and the summary.
fn ab_job(name: &str, attempts: &[(Value, Value)]) -> (bool, String) {
    let runner = Runner::new(name);
    for (i, (base, head)) in attempts.iter().enumerate() {
        runner.plant(&format!("base{}", i + 1), base);
        runner.plant(&format!("head{}", i + 1), head);
    }
    let mut red = runner.step("A/B attempt 1, the base then the head") != 0;
    if runner.outputs().contains("again=true\n") {
        red |= runner.step("A/B attempt 2, the head then the base") != 0;
    }
    assert_eq!(runner.step("Say the A/B's verdict in the summary"), 0);
    let summary = runner.summary();
    // The class (#91): a red A/B is never said to pass, whatever the tool printed.
    if red {
        assert!(
            !summary.contains("A/B: PASS"),
            "a red run said to pass:\n{summary}"
        );
    }
    (red, summary)
}

/// The verdict line: the summary's last line (the rows set apart follow it, none here).
fn said(summary: &str) -> &str {
    summary.lines().last().unwrap_or("")
}

#[test]
fn an_attempt_that_passes_is_said_to_pass_with_its_memory_line_91() {
    let (red, summary) = ab_job("pass", &[(recorded(), flat())]);
    assert!(!red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: PASS (0 rows over in attempt 1; 0 unresolved); memory line PASS: 0 rows not flat; 1 rows allowed past their factor"
    );
    let (red, summary) = ab_job("unmeasured", &[(recorded(), recorded())]);
    assert!(!red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: PASS (0 rows over in attempt 1; 0 unresolved); memory line not measured"
    );
}

/// A head recorded before the bench printed the count of retained outputs (a saved run: a
/// fresh one without the count is refused where it is measured): its memory line is said
/// not judged by its factors, never passed, beside the verdict its medians gave.
#[test]
fn a_head_recorded_before_the_count_is_said_not_judged_and_never_passed_91() {
    let mut rows = fixture("memory_line_e059c7af4.json");
    for row in &mut rows {
        row.as_object_mut()
            .unwrap()
            .remove("retained_output_script_bytes");
    }
    let (red, summary) = ab_job("not-judged", &[(recorded(), with_rows(recorded(), rows))]);
    assert!(!red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: PASS (0 rows over in attempt 1; 0 unresolved); memory line NOT JUDGED BY ITS FACTORS: 0 rows not flat; 0 rows allowed past their factor; the bytes and outputs rows not judged"
    );
    assert!(!summary.contains("memory line PASS"), "{summary}");
}

/// The finding: the medians pass, the memory line fails, the tool exits 1, and the summary
/// said `A/B: PASS` on the red run.
#[test]
fn an_attempt_whose_memory_line_fails_is_said_to_fail_whatever_its_medians_91() {
    let (red, summary) = ab_job("memory", &[(recorded(), not_flat())]);
    assert!(red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: FAIL (memory line: 10 rows not flat; 0 rows allowed past their factor)"
    );
    // Each failing row is in the summary too, ahead of the verdict.
    assert!(
        summary.contains("\nNOT FLAT bytes/structure/100 MB: ")
            || summary.starts_with("NOT FLAT bytes/structure/100 MB: ")
    );
    // An attempt that would ask for another, with the memory line failed, ends there: exit 1.
    let slow = scaled(&not_flat(), 1.2, None);
    let (red, summary) = ab_job("memory-again", &[(recorded(), slow)]);
    assert!(red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: FAIL (memory line: 10 rows not flat; 0 rows allowed past their factor)"
    );
}

#[test]
fn two_attempts_are_said_as_the_tool_ends_them_with_the_memory_line_91() {
    let slow = scaled(&recorded(), 1.2, None);
    // Over in attempt 1 alone: a pass over two attempts.
    let (red, summary) = ab_job(
        "two-pass",
        &[
            (
                recorded(),
                with_rows(slow.clone(), fixture("memory_line_e059c7af4.json")),
            ),
            (recorded(), flat()),
        ],
    );
    assert!(!red, "{summary}");
    assert!(
        said(&summary).starts_with(
            "A/B: PASS (0 rows over in both attempts; 0 unresolved; 0 read by their counts); memory line PASS: "
        ),
        "{summary}"
    );
    // The same with the last head's memory line failed: exit 1.
    let (red, summary) = ab_job(
        "two-pass-memory",
        &[(recorded(), slow.clone()), (recorded(), not_flat())],
    );
    assert!(red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: FAIL (memory line: 10 rows not flat; 0 rows allowed past their factor)"
    );
    // Over in both: a failure, with the memory line after it, passed or failed.
    let slow_flat = with_rows(slow.clone(), fixture("memory_line_e059c7af4.json"));
    let (red, summary) = ab_job(
        "two-fail",
        &[(recorded(), slow.clone()), (recorded(), slow_flat)],
    );
    assert!(red, "{summary}");
    assert!(said(&summary).starts_with("A/B: FAIL ("), "{summary}");
    assert!(
        said(&summary).contains(" rows over in both attempts; "),
        "{summary}"
    );
    assert!(
        said(&summary)
            .ends_with("; memory line PASS: 0 rows not flat; 1 rows allowed past their factor"),
        "{summary}"
    );
    let slow_hold = scaled(&not_flat(), 1.2, None);
    let (red, summary) = ab_job(
        "two-fail-memory",
        &[(recorded(), slow.clone()), (recorded(), slow_hold)],
    );
    assert!(red, "{summary}");
    assert!(said(&summary).starts_with("A/B: FAIL ("), "{summary}");
    assert!(
        said(&summary)
            .ends_with("; memory line FAIL: 10 rows not flat; 0 rows allowed past their factor"),
        "{summary}"
    );
    // Over +5% in both and not over 50 ns in both, a row of 70 ns that the counts hold: read
    // by its counts (#1346), a pass that says its count and carries the row's line.
    let short = scaled(&recorded(), 1.2, Some("sha256"));
    let short_flat = with_rows(short.clone(), fixture("memory_line_e059c7af4.json"));
    let (red, summary) = ab_job(
        "two-by-counts",
        &[(recorded(), short), (recorded(), short_flat)],
    );
    assert!(!red, "{summary}");
    assert!(
        said(&summary).starts_with(
            "A/B: PASS (0 rows over in both attempts; 0 unresolved; 1 read by their counts); memory line PASS: "
        ),
        "{summary}"
    );
    assert!(
        summary.contains("READ BY ITS COUNTS sha256: +20.00% (+14.0 ns) then +20.00% (+14.0 ns); "),
        "{summary}"
    );
    // The same disagreement on a row whose head is over 1000 ns (+5.05%, +50 ns): unresolved
    // (exit 5, the step's success).
    let base = with_median(&recorded(), "sha256", 990.0);
    let small = with_median(&recorded(), "sha256", 1040.0);
    let small_flat = with_rows(small.clone(), fixture("memory_line_e059c7af4.json"));
    let (red, summary) = ab_job(
        "two-unresolved",
        &[(base.clone(), small.clone()), (base.clone(), small_flat)],
    );
    assert!(!red, "{summary}");
    assert!(
        said(&summary).starts_with(
            "A/B: UNRESOLVED (0 rows over in both attempts; 1 unresolved; 0 read by their counts)"
        ),
        "{summary}"
    );
    // Unresolved medians and a failed memory line: exit 1, a failure.
    let small_hold = with_median(&not_flat(), "sha256", 1040.0);
    let (red, summary) = ab_job(
        "two-unresolved-memory",
        &[(base.clone(), small), (base, small_hold)],
    );
    assert!(red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: FAIL (memory line: 10 rows not flat; 0 rows allowed past their factor)"
    );
}

#[test]
fn an_end_with_no_verdict_or_a_verdict_the_exit_denies_is_a_tooling_failure_91() {
    // Exit 2 before any verdict: an A/B of two runners.
    let mut other = flat();
    other["machine"]["model"] = json!("another cpu");
    let (red, summary) = ab_job("setup", &[(recorded(), other)]);
    assert!(red, "{summary}");
    assert_eq!(
        said(&summary),
        "A/B: TOOLING FAILURE (no attempt reached a verdict; read the gate's log)"
    );
    // Exit 2 after the medians' verdict line: the count family holds no more entries at 10 MB
    // than at 1 MB, an error of the memory line's judgment, read after `PASS (A/B attempt 1)`.
    let mut rows = fixture("memory_line_e059c7af4.json");
    for row in rows
        .iter_mut()
        .filter(|r| r["family"] == "count" && r["bytes"] == 10_000_000)
    {
        row["entries"] = json!(1002);
    }
    let (red, summary) = ab_job("late-error", &[(recorded(), with_rows(recorded(), rows))]);
    assert!(red, "{summary}");
    assert!(
        said(&summary).starts_with("A/B: TOOLING FAILURE (the tool ended with exit 2 beside the verdict line `PASS (A/B attempt 1)"),
        "{summary}"
    );
    // A measurement that never reached the tool: no run planted for the head.
    let runner = Runner::new("no-run");
    runner.plant("base1", &recorded());
    assert_ne!(runner.step("A/B attempt 1, the base then the head"), 0);
    assert_eq!(runner.step("Say the A/B's verdict in the summary"), 0);
    assert_eq!(
        said(&runner.summary()),
        "A/B: TOOLING FAILURE (no attempt reached a verdict; read the gate's log)"
    );
    // Attempt 1 asks for another (exit 4) and attempt 2 never reached the tool.
    let runner = Runner::new("no-second");
    runner.plant("base1", &recorded());
    runner.plant("head1", &scaled(&flat(), 1.2, None));
    assert_eq!(runner.step("A/B attempt 1, the base then the head"), 0);
    assert!(runner.outputs().contains("again=true\n"));
    assert_ne!(runner.step("A/B attempt 2, the head then the base"), 0);
    assert_eq!(runner.step("Say the A/B's verdict in the summary"), 0);
    assert_eq!(
        said(&runner.summary()),
        "A/B: TOOLING FAILURE (no attempt reached a verdict; read the gate's log)"
    );
}

/// Each side is measured in three layouts and judged at the least of them (#1346); the head's
/// layout 0, its layout mark taken off, is kept as `head1/run.json`, the run the baseline entry
/// and the baseline job read, as a plain `--measure` wrote it before.
#[test]
fn the_heads_layout_0_is_kept_as_the_run_the_baseline_reads_1346() {
    let runner = Runner::new("layout-0");
    runner.plant("base1", &flat());
    runner.plant("head1", &flat());
    assert_eq!(runner.step("A/B attempt 1, the base then the head"), 0);
    let kept: Value =
        serde_json::from_slice(&std::fs::read(runner.dir.join("results/head1/run.json")).unwrap())
            .unwrap();
    assert_eq!(kept, flat());
    assert!(kept["settings"].get("layout").is_none());
    for side in ["base1", "head1"] {
        for k in 0..3 {
            let run: Value = serde_json::from_slice(
                &std::fs::read(
                    runner
                        .dir
                        .join(format!("results/{side}/layout-{k}/run.json")),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(run["settings"]["layout"], k);
        }
    }
    let out = std::fs::read_to_string(runner.dir.join("results/ab1.out")).unwrap();
    assert!(out.contains("LAYOUTS 3: "), "{out}");
}

/// The baseline job's comparison of the head's saved run with this runner's entry: its line
/// for each exit, a memory line that failed named in it.
#[test]
fn the_baseline_job_says_each_exit_and_a_failed_memory_line_91() {
    let compare = |name: &str, head: &Value| {
        let runner = Runner::new(name);
        let dir = runner.dir.join("evidence/bench-results/head1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("run.json"), serde_json::to_vec(head).unwrap()).unwrap();
        let code = runner.step("Compare the head's p99 with this runner's entry");
        (code, runner.summary().trim_end().to_string())
    };
    let (code, line) = compare("baseline-pass", &flat());
    assert_eq!(code, 0, "{line}");
    assert!(
        line.starts_with("baseline: compared (") && line.ends_with("rows; none over +5% in p99)"),
        "{line}"
    );
    let (code, line) = compare("baseline-memory", &not_flat());
    assert_eq!(code, 0, "{line}");
    assert!(
        line.ends_with("0 over +5% in p99, informational; memory line failed: 1)"),
        "{line}"
    );
    let (code, line) = compare("baseline-p99", &scaled(&flat(), 1.2, None));
    assert_eq!(code, 0, "{line}");
    assert!(
        line.ends_with("over +5% in p99, informational; memory line failed: 0)"),
        "{line}"
    );
    let mut other = flat();
    other["machine"]["model"] = json!("another cpu");
    let (code, line) = compare("baseline-entry", &other);
    assert_eq!(code, 3, "{line}");
    assert_eq!(line, "baseline: NO ENTRY for the runner's key");
    let mut short = fixture("memory_line_e059c7af4.json");
    short.pop();
    let (code, line) = compare("baseline-tooling", &with_rows(recorded(), short));
    assert_eq!(code, 2, "{line}");
    assert_eq!(line, "baseline: TOOLING FAILURE (bench-compare exit 2)");
}

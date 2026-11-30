//! `bench.yml`'s regression check compares like for like and never shows a comparison it did
//! not make as green (#1107).
//!
//! Until #1107 the job compared a run's p99 with `benches/baseline.json`'s entry for the
//! runner's platform, CPU model and core count, and mapped the tool's exit 3 (no entry) to a
//! green job: on the CPU models the runner pool assigns most it compared nothing, and on the one
//! model with an entry a row's p99 moved by more than the threshold between two attempts. Now:
//!
//! - the gate is an A/B on one runner: the base's tree and the head's measured back to back
//!   (`--measure`, the base by `--repo`), their medians compared (`--ab`); attempt 1 measures the
//!   base then the head, and only when it exits 4 (rows over the threshold) attempt 2 measures
//!   the head then the base and judges both attempts, a row failing only when over +5% and
//!   over 50 ns in both; the tool's exit 5 (rows over +5% in both and not over 50 ns in both,
//!   which a hosted runner cannot resolve) alone becomes the output `unresolved`, and the
//!   `resolution` job runs, green, only where the gate succeeded and no row is unresolved;
//! - the record comparison is the `baseline` job's, run only where the runner has an entry; on
//!   any other runner it is skipped, its name carrying the runner's key, and no line of the
//!   workflow turns the tool's exit 3 into a success.
//!
//! The tool's verdicts (median, threshold, two attempts, both sides slowed alike) are pinned by
//! `tools/bench-compare`'s own tests (`src/tests.rs`, `tests/ab.rs`), which `bench.yml` runs;
//! this file holds the workflow's shape on every pull request. Read at the string level; no
//! network, no environment.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::Path;

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The text of the job `id` under `jobs:`: from its `  id:` line to the next line at indent 2.
fn job<'a>(text: &'a str, id: &str) -> Option<&'a str> {
    let key = format!("\n  {id}:\n");
    let start = text.find(&key)? + 1;
    let body = start + key.len() - 1;
    let mut at = body;
    for line in text[body..].split_inclusive('\n') {
        let opens = line.len() > 2
            && line.starts_with("  ")
            && !line[2..].starts_with(' ')
            && !line[2..].starts_with('#')
            && line.trim() != "";
        if opens {
            break;
        }
        at += line.len();
    }
    Some(&text[start..at])
}

/// The steps of a job, each from its `      - ` line to the next.
fn steps(job: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut starts: Vec<usize> = job
        .match_indices("\n      - ")
        .map(|(i, _)| i + 1)
        .collect();
    starts.push(job.len());
    for pair in starts.windows(2) {
        out.push(&job[pair[0]..pair[1]]);
    }
    out
}

fn step<'a>(job: &'a str, name: &str) -> Option<&'a str> {
    steps(job)
        .into_iter()
        .find(|s| s.contains(&format!("name: {name}\n")))
}

const ATTEMPT_1: &str = "A/B attempt 1, the base then the head";
const ATTEMPT_2: &str = "A/B attempt 2, the head then the base";
const BASE_MEASURE: &str = "--measure --repo \"$RUNNER_TEMP/bench-base\"";
const HEAD_MEASURE: &str = "\"${tool[@]}\" --measure \"${skip[@]}\" --output";

/// Every way the workflow's text can stop being the A/B gate of #1107, by name.
fn refusals(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(gate) = job(text, "benchmarks") else {
        return vec!["bench.yml: no `benchmarks` job".into()];
    };
    match step(gate, ATTEMPT_1) {
        None => errors.push(format!("no step `{ATTEMPT_1}`")),
        Some(s) => {
            let base = s.find(BASE_MEASURE);
            let head = s.find(HEAD_MEASURE);
            match (base, head) {
                (Some(b), Some(h)) if b < h => {}
                _ => errors.push("attempt 1 must measure the base, then the head".into()),
            }
            if !s.contains("--ab \"$RESULTS/base1/run.json\" \"$RESULTS/head1/run.json\"") {
                errors.push("attempt 1 must judge its own pair by --ab".into());
            }
            if !s.contains("id: ab1\n") {
                errors.push("attempt 1 must carry the id ab1".into());
            }
            if !(s.contains("\"$status\" -eq 4")
                && s.contains("echo \"again=true\" >> \"$GITHUB_OUTPUT\""))
            {
                errors.push("attempt 1 must turn exit 4 alone into the output again=true".into());
            }
            if s.matches("echo \"unresolved=0\" >> \"$GITHUB_OUTPUT\"\n")
                .count()
                != 1
            {
                errors.push("attempt 1 must write unresolved=0 on exit 0".into());
            }
        }
    }
    match step(gate, ATTEMPT_2) {
        None => errors.push(format!("no step `{ATTEMPT_2}`")),
        Some(s) => {
            if !s.contains("if: steps.ab1.outputs.again == 'true'\n") {
                errors.push("attempt 2 must run exactly when attempt 1 asks for it".into());
            }
            let base = s.find(BASE_MEASURE);
            let head = s.find(HEAD_MEASURE);
            match (base, head) {
                (Some(b), Some(h)) if h < b => {}
                _ => errors.push("attempt 2 must measure the head, then the base".into()),
            }
            if s.matches("--ab ").count() != 2 {
                errors.push("attempt 2 must judge both attempts by two --ab pairs".into());
            }
            if !s.contains("--ab \"$RESULTS/base1/run.json\" \"$RESULTS/head1/run.json\" \\\n            --ab \"$RESULTS/base2/run.json\" \"$RESULTS/head2/run.json\"") {
                errors.push("attempt 2 must judge attempt 1's pair then its own, base before head".into());
            }
            // The tool's exit is the step's, save exit 5 alone (unresolved rows, named), which
            // becomes the output `unresolved` and a warning; the resolution job then never shows
            // green.
            if !s.contains("id: ab2\n") {
                errors.push("attempt 2 must carry the id ab2".into());
            }
            if s.matches("echo \"unresolved=0\" >> \"$GITHUB_OUTPUT\"\n")
                .count()
                != 1
            {
                errors.push("attempt 2 must write unresolved=0 on exit 0".into());
            }
            let five = "          if [ \"$status\" -eq 5 ]; then\n";
            let ends = s.trim_end().ends_with("exit \"$status\"");
            let only_five = s.matches("exit 0").count() == 1
                && s.find(five)
                    .zip(s.find("exit 0"))
                    .is_some_and(|(f, z)| f < z)
                && s[s.find(five).unwrap_or(0)..]
                    .contains("echo \"unresolved=$count\" >> \"$GITHUB_OUTPUT\"\n");
            let swallow = s.contains("|| true")
                || s.contains("|| :")
                || ["-eq 1", "-eq 2", "-eq 3", "-eq 4", "-ne "]
                    .iter()
                    .any(|n| s.contains(n));
            if !s.contains("status=${PIPESTATUS[0]}\n") || !ends || !only_five || swallow {
                errors.push(
                    "attempt 2's verdict must be the step's exit, exit 5 alone an output".into(),
                );
            }
        }
    }
    // No step of the gate runs the tool's absolute p99 comparison: every run of bench-compare
    // in the job is a measurement, an A/B or the explicit record.
    for s in steps(gate) {
        let runs_tool = s.contains("cargo run") && s.contains("tools/bench-compare/Cargo.toml");
        if runs_tool && !(s.contains("--measure") || s.contains("--ab ") || s.contains("--record"))
        {
            let name = s.lines().next().unwrap_or("").trim();
            errors.push(format!(
                "a step runs the p99 comparison as the gate: {name}"
            ));
        }
    }
    for (key, value) in [
        ("machine", "${{ steps.entry.outputs.machine }}"),
        ("entry", "${{ steps.entry.outputs.entry }}"),
        (
            "unresolved",
            "${{ steps.ab2.outputs.unresolved || steps.ab1.outputs.unresolved }}",
        ),
    ] {
        if !gate.contains(&format!("\n      {key}: {value}\n")) {
            errors.push(format!("the gate's output `{key}` must be `{value}`"));
        }
    }
    match step(gate, "Read this runner's baseline entry") {
        Some(s) if s.contains("id: entry\n") && s.contains("entry = key in entries") => {}
        _ => errors.push("the entry step must say whether the runner's key has an entry".into()),
    }
    match job(text, "baseline") {
        None => errors.push("no `baseline` job".into()),
        Some(b) => {
            if !b.contains(
                "    if: ${{ !cancelled() && needs.benchmarks.outputs.entry == 'true' }}\n",
            ) {
                errors.push("the baseline job must run only where the runner has an entry".into());
            }
            if !b.contains("    name: \"Baseline comparison (${{ needs.benchmarks.outputs.machine")
            {
                errors.push("the baseline job's name must carry the runner's key".into());
            }
            if !b.contains("    needs: benchmarks\n") {
                errors.push("the baseline job must need the gate".into());
            }
        }
    }
    match job(text, "resolution") {
        None => errors.push("no `resolution` job".into()),
        Some(r) => {
            if !r.contains(
                "    if: ${{ !cancelled() && needs.benchmarks.result == 'success' && needs.benchmarks.outputs.unresolved == '0' }}\n",
            ) || !r.contains("    needs: benchmarks\n")
            {
                errors.push(
                    "the resolution job must run only where the A/B left no row unresolved".into(),
                );
            }
        }
    }
    // Exit 3 is no entry: nothing compared. No line maps it to a success.
    if text.contains("-eq 3") || text.contains("== 3") {
        errors.push("a line reads the tool's exit 3 (no entry) and can end it green".into());
    }
    errors
}

#[test]
fn the_regression_check_is_an_ab_on_one_runner_and_never_green_on_an_unknown_cpu_1107() {
    let errors = refusals(&read(".github/workflows/bench.yml"));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// Each refusal shown on a planted copy of the workflow's own text.
#[test]
fn a_planted_return_to_the_old_check_is_refused_1107() {
    let text = read(".github/workflows/bench.yml");
    let planted = |from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    let cases: Vec<(String, &str)> = vec![
        (
            planted("exit \"$status\"\n\n      # Not a pass", "if [ \"$status\" -eq 3 ]; then exit 0; fi\n          exit \"$status\"\n\n      # Not a pass"),
            "exit 3",
        ),
        (
            planted("if: ${{ !cancelled() && needs.benchmarks.outputs.entry == 'true' }}", "if: ${{ !cancelled() }}"),
            "only where the runner has an entry",
        ),
        (
            planted("name: \"Baseline comparison (${{ needs.benchmarks.outputs.machine || 'no run measured' }})\"", "name: Baseline comparison"),
            "carry the runner's key",
        ),
        (
            planted("if: steps.ab1.outputs.again == 'true'", "if: always()"),
            "exactly when attempt 1 asks",
        ),
        (
            planted(
                "\"${tool[@]}\" --ab \"$RESULTS/base1/run.json\" \"$RESULTS/head1/run.json\" \\\n            --ab",
                "\"${tool[@]}\" --ab",
            ),
            "two --ab pairs",
        ),
        (
            planted(
                "--ab \"$RESULTS/base2/run.json\" \"$RESULTS/head2/run.json\"",
                "--ab \"$RESULTS/head2/run.json\" \"$RESULTS/base2/run.json\"",
            ),
            "base before head",
        ),
        (
            planted("echo \"again=true\" >> \"$GITHUB_OUTPUT\"", "echo \"again=false\" >> \"$GITHUB_OUTPUT\""),
            "exit 4 alone",
        ),
        (
            planted("entry = key in entries", "entry = True"),
            "has an entry",
        ),
        (
            planted("      entry: ${{ steps.entry.outputs.entry }}\n", "      entry: 'true'\n"),
            "output `entry`",
        ),
        (
            planted(
                "--measure --repo \"$RUNNER_TEMP/bench-base\" \"${skip[@]}\" --output \"$RESULTS/base1\"",
                "--measure \"${skip[@]}\" --output \"$RESULTS/base1\"",
            ),
            "measure the base, then the head",
        ),
        (
            planted(
                "          if [ \"$status\" -eq 5 ]; then\n            count=",
                "          if [ \"$status\" -eq 1 ]; then exit 0; fi\n          if [ \"$status\" -eq 5 ]; then\n            count=",
            ),
            "exit 5 alone an output",
        ),
        (
            planted("if: ${{ !cancelled() && needs.benchmarks.result == 'success' && needs.benchmarks.outputs.unresolved == '0' }}", "if: ${{ !cancelled() }}"),
            "no row unresolved",
        ),
        (
            planted(
                "needs.benchmarks.result == 'success' && needs.benchmarks.outputs.unresolved == '0'",
                "needs.benchmarks.outputs.unresolved == '0'",
            ),
            "no row unresolved",
        ),
        (
            planted(
                "          fi\n          if [ \"$status\" -eq 0 ]; then\n            echo \"unresolved=0\" >> \"$GITHUB_OUTPUT\"\n          fi\n          exit \"$status\"\n\n      # Not a pass",
                "          fi\n          exit \"$status\"\n\n      # Not a pass",
            ),
            "attempt 1 must write unresolved=0",
        ),
        (
            planted(
                "          fi\n          if [ \"$status\" -eq 0 ]; then\n            echo \"unresolved=0\" >> \"$GITHUB_OUTPUT\"\n          fi\n          exit \"$status\"\n\n      - name: Retain",
                "          fi\n          exit \"$status\"\n\n      - name: Retain",
            ),
            "attempt 2 must write unresolved=0",
        ),
        (
            planted(
                "      unresolved: ${{ steps.ab2.outputs.unresolved || steps.ab1.outputs.unresolved }}\n",
                "      unresolved: '0'\n",
            ),
            "output `unresolved`",
        ),
        (
            planted("  resolution:\n    name:", "  resolved:\n    name:"),
            "no `resolution` job",
        ),
        (
            planted(
                "  baseline:\n    name:",
                "  record-check:\n    name:",
            ),
            "no `baseline` job",
        ),
    ];
    for (copy, needle) in cases {
        let errors = refusals(&copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
    // The workflow before #1107 is refused on every count.
    let old = "jobs:\n  benchmarks:\n    name: Benchmark Regression Check\n    steps:\n      - name: Compare p99, or record an explicitly requested baseline\n        run: |\n          cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- \\\n            \"${args[@]}\" --output x\n          if [ \"$status\" -eq 3 ]; then\n            exit 0\n          fi\n";
    let errors = refusals(old);
    for needle in [
        "no step `A/B attempt 1",
        "as the gate",
        "exit 3",
        "no `baseline` job",
    ] {
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "{needle}: {errors:?}"
        );
    }
}

/// What the two dispatchers of `bench.yml` (`weekly.yml`, `nightly.yml`) read of a run that
/// concluded success: the conclusion of the job named as `bench.yml`'s `resolution` job is named,
/// so a run whose A/B left rows unresolved is a warning there, never a silent pass.
fn dispatcher_refusals(bench: &str, dispatchers: &[(&str, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    let name = "A/B every row resolved";
    match job(bench, "resolution") {
        Some(r) if r.contains(&format!("    name: {name}\n")) => {}
        _ => errors.push(format!("bench.yml's resolution job must be named `{name}`")),
    }
    let read = format!("select(.name == \"{name}\") | .conclusion");
    for (file, text) in dispatchers {
        if !text.contains(&read) {
            errors.push(format!(
                "{file} must read the job `{name}` of a bench run that succeeded"
            ));
        }
        if !text.contains("if [ -n \"$resolved\" ] && [ \"$resolved\" != \"success\" ]; then\n") {
            errors.push(format!(
                "{file} must warn when that job is skipped or failed"
            ));
        }
    }
    errors
}

#[test]
fn the_dispatchers_read_an_unresolved_bench_run_as_a_warning_1107() {
    let bench = read(".github/workflows/bench.yml");
    let dispatchers = vec![
        ("weekly.yml", read(".github/workflows/weekly.yml")),
        ("nightly.yml", read(".github/workflows/nightly.yml")),
    ];
    let errors = dispatcher_refusals(&bench, &dispatchers);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // Planted: the job renamed in bench.yml, and each dispatcher's read removed.
    let renamed = bench.replacen("name: A/B every row resolved\n", "name: A/B resolved\n", 1);
    assert!(dispatcher_refusals(&renamed, &dispatchers)
        .iter()
        .any(|e| e.contains("must be named")));
    for at in 0..dispatchers.len() {
        let mut copy = dispatchers.clone();
        copy[at].1 = copy[at].1.replace(
            "select(.name == \"A/B every row resolved\")",
            "select(.name == \"x\")",
        );
        let errors = dispatcher_refusals(&bench, &copy);
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with(copy[at].0) && e.contains("must read")),
            "{errors:?}"
        );
    }
}

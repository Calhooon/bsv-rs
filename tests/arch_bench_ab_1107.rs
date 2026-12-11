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
//! - since #1346 a row of that class that is under 1000 ns on both sides of both attempts and
//!   that the counts hold is no unresolved row: the tool names it `READ BY ITS COUNTS`, the
//!   run's summary carries its line and its count, and the instructions and heap counts of
//!   `speed-stage1.yml` judge it (`counts_refusals`);
//! - the record comparison is the `baseline` job's, run only where the runner has an entry; on
//!   any other runner it is skipped, its name carrying the runner's key, and no line of the
//!   workflow turns the tool's exit 3 into a success.
//!
//! The tool's verdicts (median, threshold, two attempts, both sides slowed alike) are pinned by
//! `tools/bench-compare`'s own tests (`src/tests.rs`, `src/memory_tests.rs`, `src/only_tests.rs`,
//! `src/layouts_tests.rs`, `src/counts_tests.rs`, `tests/ab.rs`, `tests/from_run.rs`, `tests/layouts.rs`,
//! `tests/builds.rs`, `tests/measure_cargo_args.rs`, `tests/memory_line.rs`, `tests/only.rs`,
//! `tests/path_to_write.rs`, `tests/summary.rs`),
//! which `bench.yml` runs
//! and, since #1247, the `lint` job of `ci.yml` on every pull request;
//! this file holds the workflow's shape on every pull request. Read at the string level; no
//! network, no environment.
//!
//! Since #1247 a dispatch can ask for the build alone (`bench_build_only`, off by default): it
//! runs the two jobs a tag's call runs (the benches' build, the scoreboard), measures and
//! compares nothing, and says so in one sentence of its summary. The weekly run dispatches it
//! so; the nightly's bench leg and a hand dispatch keep the comparison (`build_only_refusals`).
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
const BASE_MEASURE: &str = "measure base \"$RESULTS/base";
const HEAD_MEASURE: &str = "measure head \"$RESULTS/head";

/// The `--ab` pairs an attempt judges (#1346): attempts 1 to `$1`, in order, each attempt's
/// pairs holding layout k of the base then of the head, for every layout of `AB_LAYOUTS`.
const PAIRS_FN: &str = "          pairs() {\n            local n k\n            ab=()\n            for ((n = 1; n <= $1; n++)); do\n              for ((k = 0; k < AB_LAYOUTS; k++)); do\n                ab+=(--ab \"$RESULTS/base$n/layout-$k/run.json\" \"$RESULTS/head$n/layout-$k/run.json\")\n              done\n            done\n          }\n";

/// Attempt `n`'s judgement: the tool over the pairs, each side's median of a row the least of
/// its `AB_LAYOUTS` layouts, its output kept as `ab<n>.out`.
fn ab_call(n: u8) -> String {
    format!(
        "\"${{tool[@]}}\" --layouts \"$AB_LAYOUTS\" \"${{ab[@]}}\" | tee \"$RESULTS/ab{n}.out\"\n"
    )
}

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
            if !(s.contains(&format!(
                "          pairs 1\n          set +e\n          {}",
                ab_call(1)
            )) && s.matches(PAIRS_FN).count() == 1)
            {
                errors.push("attempt 1 must judge its own pairs by --ab".into());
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
            if !s.contains(&format!(
                "          pairs 2\n          set +e\n          {}",
                ab_call(2)
            )) {
                errors.push("attempt 2 must judge both attempts' pairs by --ab".into());
            }
            if s.matches(PAIRS_FN).count() != 1 {
                errors.push(
                    "attempt 2 must judge attempt 1's pairs then its own, base before head".into(),
                );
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
            errors.extend(baseline_refusals(b));
        }
    }
    errors.extend(summary_refusals(gate));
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

/// The baseline job's tool run meets the tool's rule: an output directory under `$RUNNER_TEMP`
/// (the tool refuses a run that names none and sets none of its three variables, exit 2, and
/// every dispatch's baseline job ended so until the step named one). Its summary line names
/// what it did, apart from the A/B's: compared, NO ENTRY or TOOLING FAILURE, a tool that did
/// not build named apart from an exit of the tool.
fn baseline_refusals(job: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(s) = step(job, "Compare the head's p99 with this runner's entry") else {
        return vec!["the baseline job has no comparison step".into()];
    };
    let output = s.find("--output ");
    match output {
        Some(at) if s[at..].starts_with("--output \"$RUNNER_TEMP/") => {}
        _ => errors.push(
            "the baseline comparison must pass an --output under $RUNNER_TEMP, outside the checkout"
                .into(),
        ),
    }
    if s.matches("--output").count() != 1 {
        errors.push("the baseline comparison must pass exactly one --output".into());
    }
    if !s.contains("--from-run \"$RUNNER_TEMP/evidence/bench-results/head1/run.json\"") {
        errors.push("the baseline comparison must read the gate's saved head run".into());
    }
    if !s.contains("id: compare\n") || !s.contains("status=${PIPESTATUS[0]}\n") {
        errors.push(
            "the baseline comparison must carry the id compare and read the tool's own exit".into(),
        );
    }
    for line in [
        "0) line=\"baseline: compared ($rows rows;",
        "1) line=\"baseline: compared ($rows rows;",
        "3) line=\"baseline: NO ENTRY for $MACHINE\" ;;",
        "*) line=\"baseline: TOOLING FAILURE (bench-compare exit $status)\" ;;",
    ] {
        if !s.contains(line) {
            errors.push(format!("the baseline job's summary must say `{line}`"));
        }
    }
    if !s.contains("tee -a \"$GITHUB_STEP_SUMMARY\"") {
        errors.push("the baseline job's line must reach the run's summary".into());
    }
    // Exit 3 (no entry) and every exit but 1 stay the step's: only the informational p99 is excused.
    if !s.trim_end().ends_with("exit \"$status\"") || s.matches("exit 0").count() != 1 {
        errors
            .push("the baseline comparison must end with the tool's exit, 1 alone excused".into());
    }
    match step(job, "Build the comparison tool") {
        Some(b)
            if b.contains("id: build\n")
                && b.contains(
                    "cargo build --locked --manifest-path tools/bench-compare/Cargo.toml",
                ) => {}
        _ => errors.push("the baseline job must build the tool in a step of its own".into()),
    }
    match step(job, "Say a tooling failure the comparison did not reach") {
        Some(t)
            if t.contains("if: failure() && steps.compare.outputs.said != 'true'\n")
                && t.contains("baseline: TOOLING FAILURE") => {}
        _ => errors.push(
            "the baseline job must say a tooling failure its comparison did not reach".into(),
        ),
    }
    match step(job, "Say a tooling failure the comparison did not reach") {
        Some(t)
            if t.contains("BUILD: ${{ steps.build.outcome }}\n")
                && t.contains("if [ \"$BUILD\" = failure ]; then\n")
                && t.contains("baseline: TOOLING FAILURE (bench-compare did not build;") => {}
        _ => errors.push("the baseline job must name a tool that did not build as such".into()),
    }
    errors
}

/// The gate's job says the A/B's verdict in one summary line and the entry step says a
/// runner with no entry, so a red run names which of its comparisons failed.
fn summary_refusals(gate: &str) -> Vec<String> {
    let mut errors = Vec::new();
    match step(gate, "Say the A/B's verdict in the summary") {
        None => errors.push("the gate has no step saying the A/B's verdict".into()),
        Some(s) => {
            for needle in [
                "if: ${{ !cancelled() && inputs.bench_baseline_record != true }}\n",
                "counts = re.search(r\"(\\d+) rows over in both; (\\d+) rows unresolved; (\\d+) rows read by their counts\", two or \"\")",
                "line = f\"A/B: {word} ({counts[1]} rows over in both attempts; {counts[2]} unresolved; {counts[3]} read by their counts)\"",
                "line = \"A/B: PASS (0 rows over in attempt 1; 0 unresolved)\"",
                "line = \"A/B: TOOLING FAILURE (no attempt reached a verdict; read the gate's log)\"",
                "GITHUB_STEP_SUMMARY",
            ] {
                if !s.contains(needle) {
                    errors.push(format!("the A/B's summary line must hold `{}`", needle.trim_end()));
                }
            }
            if s.contains("exit 1") || s.contains("SystemExit") {
                errors.push("the A/B's summary step must change no conclusion".into());
            }
        }
    }
    match step(gate, "Read this runner's baseline entry") {
        Some(s) if s.contains("baseline: NO ENTRY for {key}") => {}
        _ => errors
            .push("the entry step must say `baseline: NO ENTRY for <model>` in the summary".into()),
    }
    errors
}

/// The finding of the dispatches of 2026-12-02 and 2026-12-03 in UTC (runs 46896140623,
/// 47013207061): the baseline job ended at once on the tool's rule (`set --output or
/// BSV_BENCH_ARTIFACT_DIR/CARGO_TARGET_DIR/TMPDIR outside the checkout`), and the run's summary
/// did not say which of its two comparisons was red. Every path of the run that ends red leaves
/// one summary line naming it: the A/B's (a failure before attempt 1 included), the baseline
/// job's, and a tool that did not build apart from an exit of the tool.
#[test]
fn the_baseline_comparison_passes_an_output_outside_the_checkout_and_the_run_names_its_red_1107() {
    let text = read(".github/workflows/bench.yml");
    let baseline = job(&text, "baseline").expect("the baseline job");
    let gate = job(&text, "benchmarks").expect("the gate");
    let mut errors = baseline_refusals(baseline);
    errors.extend(summary_refusals(gate));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let planted = |from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    let cases: Vec<(String, &str)> = vec![
        (
            planted(
                " \\\n            --output \"$RUNNER_TEMP/bench-baseline\"",
                "",
            ),
            "--output under $RUNNER_TEMP",
        ),
        (
            planted(
                "--output \"$RUNNER_TEMP/bench-baseline\"",
                "--output \"bench-baseline\"",
            ),
            "--output under $RUNNER_TEMP",
        ),
        (
            planted(
                "3) line=\"baseline: NO ENTRY for $MACHINE\" ;;",
                "3) line=\"baseline: compared\" ;;",
            ),
            "NO ENTRY for $MACHINE",
        ),
        (
            planted(
                "          exit \"$status\"\n\n      - name: Say a tooling failure",
                "          exit 0\n\n      - name: Say a tooling failure",
            ),
            "1 alone excused",
        ),
        (
            planted(
                "if: failure() && steps.compare.outputs.said != 'true'",
                "if: false",
            ),
            "did not reach",
        ),
        (
            planted(
                "      - name: Say the A/B's verdict in the summary",
                "      - name: Say nothing",
            ),
            "saying the A/B's verdict",
        ),
        (
            planted(
                "baseline: NO ENTRY for {key}",
                "Baseline comparison: SKIPPED, no entry for {key}",
            ),
            "NO ENTRY for <model>",
        ),
        (
            planted(
                "if: ${{ !cancelled() && inputs.bench_baseline_record != true }}\n        run: |\n          python3 - <<'PY'\n          import os\n          import re\n",
                "if: always() && steps.ab1.outcome != 'skipped'\n        run: |\n          python3 - <<'PY'\n          import os\n          import re\n",
            ),
            "inputs.bench_baseline_record != true",
        ),
        (
            planted(
                "      - name: Build the comparison tool\n        id: build\n",
                "      - name: Build the comparison tool\n",
            ),
            "in a step of its own",
        ),
        (
            planted(
                "baseline: TOOLING FAILURE (bench-compare did not build;",
                "baseline: TOOLING FAILURE (the job ended;",
            ),
            "did not build as such",
        ),
    ];
    for (copy, needle) in cases {
        let errors = refusals(&copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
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
            planted("          pairs 2\n", "          pairs 1\n"),
            "both attempts' pairs",
        ),
        (
            planted("          pairs 1\n", "          pairs 0\n"),
            "its own pairs",
        ),
        (
            planted(
                "ab+=(--ab \"$RESULTS/base$n/layout-$k/run.json\" \"$RESULTS/head$n/layout-$k/run.json\")\n              done\n            done\n          }\n          measure head",
                "ab+=(--ab \"$RESULTS/head$n/layout-$k/run.json\" \"$RESULTS/base$n/layout-$k/run.json\")\n              done\n            done\n          }\n          measure head",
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
                "measure base \"$RESULTS/base1\"",
                "measure head \"$RESULTS/base1\"",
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
                "          fi\n          if [ \"$status\" -eq 0 ]; then\n            echo \"unresolved=0\" >> \"$GITHUB_OUTPUT\"\n          fi\n          exit \"$status\"\n\n      - name: Say whether the two trees",
                "          fi\n          exit \"$status\"\n\n      - name: Say whether the two trees",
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

/// What a dispatcher of `bench.yml`'s comparison (`nightly.yml`; `weekly.yml` dispatches the
/// build alone since #1247, `build_only_refusals`) reads of a run that concluded success: the conclusion of the job named as `bench.yml`'s `resolution` job is named,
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
    // The nightly's bench leg alone: the weekly run dispatches no comparison since #1247.
    let dispatchers = vec![("nightly.yml", read(".github/workflows/nightly.yml"))];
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

const BASE_STEP: &str = "Choose the base and check it out beside the head";
/// The default base's reading (#1348): the last published release behind the head, named by the
/// script `RELEASING.md` step 4 reads it with, over the registry's index (#1247 chose the newest
/// `v*` tag among the head's ancestors, which a tag never published could be).
const BASE_RULE: &str = "tag=$(python3 -I -B .github/scripts/published_base.py --head HEAD --index \"$RUNNER_TEMP/index.jsonl\") || status=$?\n";
/// The index the base is read against.
const BASE_INDEX: &str = "curl -fsS --retry 3 --max-time 60 -o \"$RUNNER_TEMP/index.jsonl\" https://index.crates.io/bs/v-/bsv-rs\n";
/// The tag listing #1247 read the base from alone, which names a tag the registry never served.
const UNPUBLISHED_RULE: &str = "--sort=-v:refname | sed -n 1p)";

/// Every way the workflow's text can stop choosing the A/B's default base by #1348's rule, or
/// stop naming the rows whose input differs, by name.
fn base_refusals(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(gate) = job(text, "benchmarks") else {
        return vec!["bench.yml has no job `benchmarks`".into()];
    };
    match step(gate, BASE_STEP) {
        None => errors.push(format!("no step `{BASE_STEP}`")),
        Some(s) => {
            if !s.contains(BASE_RULE) {
                errors.push("the default base must be the last published release among the head's ancestors, named by published_base.py, a tag on the head excepted".into());
            }
            match (s.find(BASE_INDEX), s.find(BASE_RULE)) {
                (Some(i), Some(r)) if i < r => {}
                _ => errors.push("the default base must be read against the registry's index, fetched before the script runs".into()),
            }
            if s.lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains(UNPUBLISHED_RULE))
            {
                errors.push("the default base must not be the top of the tag listing alone, which can name a tag the registry never served (#1348)".into());
            }
            if s.lines()
                .any(|l| !l.trim_start().starts_with('#') && l.contains("git describe"))
            {
                errors.push("the default base must not be read by `git describe`, which names the nearest tag of one parent".into());
            }
            if !s.contains("if [ \"$status\" -ne 0 ] || [ -z \"$tag\" ]; then\n") {
                errors.push("a head with no v* tag among its ancestors must be refused".into());
            }
        }
    }
    for name in [ATTEMPT_1, ATTEMPT_2] {
        let ok = step(gate, name).is_some_and(|s| {
            let guard = "if [ \"$status\" -eq 0 ] && [ \"$apart\" != 0 ]; then\n";
            s.contains("apart=$(awk '/^NOT COMPARABLE / { n++ } END { print n + 0 }'")
                && s.find(guard)
                    .zip(s.find("echo \"unresolved=0\" >> \"$GITHUB_OUTPUT\"\n"))
                    .is_some_and(|(g, u)| g < u)
        });
        if !ok {
            errors.push(format!(
                "`{name}` must leave unresolved unwritten on a pass that set rows apart as not comparable"
            ));
        }
    }
    match step(gate, "Say the A/B's verdict in the summary") {
        Some(s)
            if s.contains("line.startswith(\"NOT COMPARABLE \")")
                && s.contains("rows not comparable (the input differs), not judged")
                && s.contains("line = \"\\n\\n\".join([line, *named])\n") => {}
        _ => errors.push("the A/B's summary must name the rows not comparable".into()),
    }
    if !text.contains(
        "description: The A/B's base revision (default the last published release among the head's ancestors - the newest v* tag by version of the head's kind, stable or prerelease, whose version crates.io serves, the head's own excepted)\n",
    ) {
        errors.push("the bench_base input must describe the default base by #1348's rule".into());
    }
    errors
}

/// The weekly run of 2026-12-04 (47413033109): on `main`'s merge of the 0.9 line `git describe
/// --tags --abbrev=0 --match 'v*' HEAD^` named `v0.8.17`, a tree with four of the nine benches,
/// and the tool refused the whole A/B. The default base was then the newest `v*` tag by version
/// among the head's ancestors, the head's own excepted (#1247); since #1348 it is the last
/// published release among them, named by `published_base.py` over the registry's index (a tag
/// the registry never served, as `v0.9.2`, is no base; the script's own tests hold the choice,
/// the head's own tag excepted among them); a pass that set rows apart as not comparable writes
/// no `unresolved=0`, and the summary names those rows (#1247).
#[test]
fn the_default_base_is_the_last_published_release_among_the_heads_ancestors_1348() {
    let text = read(".github/workflows/bench.yml");
    let errors = base_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let planted = |from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    let cases = [
        (
            planted(
                BASE_RULE,
                "tag=$(git describe --tags --abbrev=0 --match 'v*' HEAD^)\n",
            ),
            "git describe",
        ),
        (
            // #1247's rule, the top of the tag listing alone: a tag never published is named
            planted(
                BASE_RULE,
                "tag=$(git -c versionsort.suffix=- tag --list 'v*' --merged HEAD --no-contains HEAD --sort=-v:refname | sed -n 1p)\n",
            ),
            "the registry never served",
        ),
        (
            planted(BASE_INDEX, ""),
            "against the registry's index",
        ),
        (
            planted(
                "if [ \"$status\" -ne 0 ] || [ -z \"$tag\" ]; then\n",
                "if false; then\n",
            ),
            "must be refused",
        ),
        (
            planted(
                "if [ \"$status\" -eq 0 ] && [ \"$apart\" != 0 ]; then\n",
                "if false; then\n",
            ),
            "attempt 1, the base then the head` must leave unresolved unwritten",
        ),
        (
            {
                let guard = "if [ \"$status\" -eq 0 ] && [ \"$apart\" != 0 ]; then\n";
                let at = text.rfind(guard).expect("attempt 2's guard");
                format!(
                    "{}if false; then\n{}",
                    &text[..at],
                    &text[at + guard.len()..]
                )
            },
            "attempt 2, the head then the base` must leave unresolved unwritten",
        ),
        (
            planted("the head's own excepted)\n", "the head's own excepted) \n"),
            "must describe the default base",
        ),
        (
            planted("line.startswith(\"NOT COMPARABLE \")", "False"),
            "must name the rows not comparable",
        ),
        (
            planted(
                "\"\\n\\n\".join([line, *named])",
                "\"\\n\".join([line, *named])",
            ),
            "must name the rows not comparable",
        ),
    ];
    for (copy, needle) in cases {
        let errors = base_refusals(&copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
}

/// The gate's warning on a pass that set rows apart, as its job's log carries it after the count.
const APART_WARNING: &str = " A/B rows not comparable (the input differs)";

/// What a dispatcher of the comparison (`nightly.yml`) says of a successful bench run whose `A/B every row resolved` job
/// did not succeed (#1247): they read the gate's log for its own warning's count, and a pass
/// that set rows apart is announced as rows not comparable with that count, a run with rows
/// unresolved as before, and a log they could not read as either, never as unresolved alone.
fn apart_refusals(bench: &str, dispatchers: &[(&str, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    let gate = job(bench, "benchmarks").unwrap_or_default();
    if !gate.contains("    name: Benchmark Regression Check\n")
        || gate
            .matches(&format!("echo \"::warning::$apart{APART_WARNING}"))
            .count()
            != 2
    {
        errors
            .push("bench.yml's gate must warn of the rows not comparable in both attempts".into());
    }
    let count = APART_WARNING.replace('/', "\\/");
    let needles = [
        (
            "read the gate's log",
            "select(.name == \"Benchmark Regression Check\") | .databaseId".to_string(),
        ),
        (
            "read the gate's log",
            "--job \"$gate\" --log > \"$RUNNER_TEMP/bench-gate.log\"".to_string(),
        ),
        (
            "read the count of the gate's warning",
            format!("sed -n 's/.*##\\[warning\\]\\([0-9][0-9]*\\){count}.*/\\1/p'"),
        ),
        (
            "announce the rows set apart with their count",
            "set $apart A/B rows apart as not comparable (the input differs), not judged"
                .to_string(),
        ),
        (
            "say an unread log as unresolved or not comparable",
            "unread) echo \"::warning::".to_string(),
        ),
        (
            "say an unread log as unresolved or not comparable",
            "left A/B rows unresolved or not comparable, its gate's log not read".to_string(),
        ),
        (
            "keep unresolved for a log without the warning",
            " run $run left A/B rows unresolved (A/B every row resolved: $resolved); read its summary\" ;;\n                  *) echo \"::warning::".to_string(),
        ),
        (
            "say an unread log as unresolved or not comparable",
            "                apart=unread\n                if [ -n \"$gate\" ] && gh run view \"$run\"".to_string(),
        ),
        (
            "read the count of the gate's warning",
            "\"$RUNNER_TEMP/bench-gate.log\" | sed -n '$p')\"\n".to_string(),
        ),
    ];
    for (file, text) in dispatchers {
        for (duty, needle) in &needles {
            if !text.contains(needle.as_str()) {
                errors.push(format!("{file} must {duty}"));
            }
        }
    }
    errors
}

#[test]
fn the_dispatchers_announce_a_pass_that_set_rows_apart_in_its_own_words_1247() {
    let bench = read(".github/workflows/bench.yml");
    // The nightly's bench leg alone: the weekly run dispatches no comparison since #1247.
    let dispatchers = vec![("nightly.yml", read(".github/workflows/nightly.yml"))];
    let errors = apart_refusals(&bench, &dispatchers);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // Planted: the gate's warning reworded, and in each dispatcher the log's read removed, the
    // count's words taken back to `unresolved`, and the unread log said as unresolved alone.
    let reworded = bench.replace(APART_WARNING, " A/B rows set apart");
    assert!(apart_refusals(&reworded, &dispatchers)
        .iter()
        .any(|e| e.contains("in both attempts")));
    let plants = [
        ("--job \"$gate\" --log", "--log", "read the gate's log"),
        (
            "set $apart A/B rows apart as not comparable",
            "left A/B rows unresolved",
            "with their count",
        ),
        (
            "unresolved or not comparable, its gate's log not read",
            "unresolved",
            "an unread log",
        ),
    ];
    for at in 0..dispatchers.len() {
        for (from, to, needle) in plants {
            let mut copy = dispatchers.clone();
            assert!(copy[at].1.contains(from), "the plant's anchor: {from}");
            copy[at].1 = copy[at].1.replace(from, to);
            let errors = apart_refusals(&bench, &copy);
            assert!(
                errors
                    .iter()
                    .any(|e| e.starts_with(copy[at].0) && e.contains(needle)),
                "a plant refused for `{needle}`: {errors:?}"
            );
        }
    }
}

/// The line of `ci.yml` that runs the tool's own tests.
const TOOL_TESTS: &str =
    "          cargo test --locked --manifest-path tools/bench-compare/Cargo.toml\n";

/// Why `ci.yml` does not run the tool's own tests on a pull request, or nothing.
fn tool_tests_refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let runs = job(ci, "lint")
        .and_then(|lint| step(lint, "ratchet"))
        .is_some_and(|s| s.contains("id: ratchet\n") && s.contains(TOOL_TESTS));
    if !runs {
        errors.push(
            "ci.yml's lint job must run tools/bench-compare's tests in its ratchet step".into(),
        );
    }
    errors
}

/// The tool's verdicts are held by its own tests, and a pull request runs them (#1247): until
/// then `bench.yml` alone ran them, on a dispatch and before a tag, so a change of the tool
/// was judged by none of its tests on its own pull request.
#[test]
fn a_pull_request_runs_the_tools_own_tests_1247() {
    let ci = read(".github/workflows/ci.yml");
    let errors = tool_tests_refusals(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!(ci.matches(TOOL_TESTS).count(), 1);
    // Planted: the line out of the step, and the line commented out.
    for copy in [
        ci.replacen(TOOL_TESTS, "", 1),
        ci.replacen(TOOL_TESTS, &TOOL_TESTS.replacen("cargo", "# cargo", 1), 1),
    ] {
        assert_eq!(tool_tests_refusals(&copy).len(), 1);
    }
}

/// The one sentence a build-only run writes into its summary and its log.
const BUILD_ONLY_SENTENCE: &str = "bench: BUILD ONLY at $GITHUB_SHA: every bench was built (cargo bench --no-run --all-features --locked) and the scoreboard ran, as a tag's run does; NO benchmark was measured and NO speed was compared, so this green says nothing about a regression (a comparison is a dispatch of bench.yml without bench_build_only, or the speed loop, docs/SPEED-LOOP.md).";
/// The gate's condition: never a tag, never a dispatch that asks for the build alone.
const GATE_IF: &str =
    "    if: ${{ !startsWith(github.ref, 'refs/tags/') && inputs.bench_build_only != true }}\n";
const BUILD_ONLY_STEP: &str = "Say what a build-only run judged";

/// The workflow's concurrency group: a baseline record and a build-only dispatch each marked.
const BUILD_ONLY_GROUP: &str = "\nconcurrency:\n  group: bench-${{ github.event_name }}-${{ inputs.bench_baseline_record && 'record-' || '' }}${{ inputs.bench_build_only && 'build-only-' || '' }}${{ github.ref }}\n";

/// A job's own `if:` line (indent 4), or none.
fn job_if(job: &str) -> Option<&str> {
    job.lines().find(|l| l.starts_with("    if: "))
}

/// Every way a build-only dispatch can stop being what a tag's call runs, stop saying what it
/// did not judge, or be asked for by the wrong dispatcher (#1247), by name.
fn build_only_refusals(bench: &str, weekly: &str, nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    // the input: a boolean, off unless a dispatch sets it
    let declared = bench
        .split_once("\n      bench_build_only:\n")
        .map(|(_, rest)| rest.lines().take(3).collect::<Vec<_>>());
    match declared.as_deref() {
        Some([d, "        type: boolean", "        default: false"])
            if d.starts_with("        description: ") && d.contains("no speed compared") => {}
        _ => errors.push(
            "bench.yml must declare the dispatch input `bench_build_only`, a boolean whose default is false".into(),
        ),
    }
    // the jobs: one condition turns the comparison off, on a tag and on a build-only dispatch,
    // and the jobs that hang on the gate skip with it; the build and the scoreboard always run
    let gate = job(bench, "benchmarks").unwrap_or_default();
    if !gate.contains(GATE_IF) {
        errors.push(
            "the gate must not run on a tag nor on a dispatch with bench_build_only set".into(),
        );
    }
    if job(bench, "benchmarks-build").is_none_or(|j| job_if(j).is_some()) {
        errors.push("the benches' build must run on every run, a build-only one included".into());
    }
    let board = job(bench, "scoreboard").unwrap_or_default();
    if job_if(board) != Some("    if: always()") {
        errors.push("the scoreboard must run on every run, a build-only one included".into());
    }
    if !board.contains("    needs: [benchmarks, baseline, benchmarks-build]\n") {
        errors.push(
            "the scoreboard must need the benches' build, whose result the sentence's step reads"
                .into(),
        );
    }
    for (id, cond) in [
        (
            "baseline",
            "    if: ${{ !cancelled() && needs.benchmarks.outputs.entry == 'true' }}",
        ),
        (
            "resolution",
            "    if: ${{ !cancelled() && needs.benchmarks.result == 'success' && needs.benchmarks.outputs.unresolved == '0' }}",
        ),
    ] {
        let j = job(bench, id).unwrap_or_default();
        if job_if(j) != Some(cond) || !j.contains("    needs: benchmarks\n") {
            errors.push(format!(
                "the `{id}` job must run only on what the gate measured, so it is skipped where the gate is"
            ));
        }
    }
    if bench.matches("inputs.bench_build_only").count() != 3 {
        errors.push(
            "bench_build_only must be read by the concurrency group, the gate's condition and the sentence's step alone"
                .into(),
        );
    }
    // its own concurrency mark: a build-only run never waits behind a comparison on the same ref
    if !bench.contains(BUILD_ONLY_GROUP) {
        errors.push(
            "a build-only dispatch must have its own concurrency mark, so it never waits behind a comparison on its ref"
                .into(),
        );
    }
    // the sentence: the scoreboard job's last step, on a build-only run whose build succeeded
    match steps(board).last() {
        Some(s)
            if s.contains(&format!("name: {BUILD_ONLY_STEP}\n"))
                && s.contains("        if: ${{ inputs.bench_build_only == true && needs.benchmarks-build.result == 'success' }}\n")
                && s.contains(&format!(
                    "          echo \"{BUILD_ONLY_SENTENCE}\" | tee -a \"$GITHUB_STEP_SUMMARY\"\n"
                )) => {}
        _ => errors.push(
            "a build-only run must end by saying in its summary what was built and that no speed was compared".into(),
        ),
    }
    // the dispatchers: the weekly run asks for the build alone and reads no A/B job; the
    // nightly's leg keeps the comparison, so its plumbing is still run by a dispatcher
    let starts = |text: &str| -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|l| l.starts_with("gh workflow run bench.yml "))
            .map(str::to_owned)
            .collect()
    };
    match starts(weekly).as_slice() {
        [line] if line.ends_with(" --ref \"$LINE_REF\" -f bench_build_only=true") => {}
        other => errors.push(format!(
            "weekly.yml must dispatch bench.yml once, with `-f bench_build_only=true` and no other input: {other:?}"
        )),
    }
    for name in ["A/B every row resolved", "Benchmark Regression Check"] {
        if weekly.contains(name) {
            errors.push(format!(
                "weekly.yml must not read the job `{name}`, which its build-only dispatch never runs"
            ));
        }
    }
    match starts(nightly).as_slice() {
        [line] if !line.contains("bench_build_only") && !line.contains(" -f ") => {}
        other => errors.push(format!(
            "nightly.yml must dispatch bench.yml once with the comparison on: {other:?}"
        )),
    }
    errors
}

/// The weekly run's charter is what a tag's run calls (#1025), and a tag's call of `bench.yml`
/// builds the benches and runs the scoreboard and never compares; the hosted A/B answered no
/// `PASS` in nine two-attempt runs and named rows between trees of one measured source, and the
/// week of 2026-12-05 was red on one such row with both tag-called jobs green (#1247). So a
/// dispatch can ask for the build alone, off by default; the weekly run asks for it and reads
/// no A/B job; the run says in one sentence that nothing was measured or compared.
#[test]
fn a_build_only_dispatch_runs_what_a_tags_call_runs_and_says_what_it_did_not_judge_1247() {
    let bench = read(".github/workflows/bench.yml");
    let weekly = read(".github/workflows/weekly.yml");
    let nightly = read(".github/workflows/nightly.yml");
    let errors = build_only_refusals(&bench, &weekly, &nightly);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let plant = |text: &str, from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    let input = "        type: boolean\n        default: false\n  workflow_call:";
    let bench_plants = [
        // the default on: a hand dispatch, the nightly and step 4's would compare nothing
        (input, "        type: boolean\n        default: true\n  workflow_call:", "whose default is false"),
        (input, "        type: string\n        default: false\n  workflow_call:", "whose default is false"),
        // the comparison back on for a build-only dispatch, three ways
        (" && inputs.bench_build_only != true }}", " }}", "must not run on a tag nor on a dispatch"),
        ("inputs.bench_build_only != true }}", "inputs.bench_build_only == true }}", "must not run on a tag nor on a dispatch"),
        ("!startsWith(github.ref, 'refs/tags/') && inputs", "inputs", "must not run on a tag nor on a dispatch"),
        // a job that would run without the gate
        ("    if: ${{ !cancelled() && needs.benchmarks.outputs.entry == 'true' }}", "    if: ${{ !cancelled() }}", "the `baseline` job must run only"),
        ("needs.benchmarks.result == 'success' && needs.benchmarks.outputs.unresolved == '0'", "needs.benchmarks.result != 'failure'", "the `resolution` job must run only"),
        ("    name: scoreboard\n    if: always()\n", "    name: scoreboard\n    if: ${{ inputs.bench_build_only != true }}\n", "the scoreboard must run on every run"),
        ("    name: Benchmarks Build\n", "    name: Benchmarks Build\n    if: ${{ inputs.bench_build_only != true }}\n", "the benches' build must run on every run"),
        ("    needs: [benchmarks, baseline, benchmarks-build]\n", "    needs: [benchmarks, baseline]\n", "the scoreboard must need the benches' build"),
        // the build-only run back in the comparison's concurrency group, or marked as a record is
        ("${{ inputs.bench_build_only && 'build-only-' || '' }}", "", "must have its own concurrency mark"),
        ("${{ inputs.bench_build_only && 'build-only-' || '' }}", "${{ inputs.bench_build_only && 'record-' || '' }}", "must have its own concurrency mark"),
        // the sentence: gone silent, said of a build that failed, or saying less
        ("        if: ${{ inputs.bench_build_only == true && needs.benchmarks-build.result == 'success' }}\n", "        if: ${{ false }}\n", "must end by saying"),
        (" && needs.benchmarks-build.result == 'success' }}\n        run: |\n          echo \"bench: BUILD ONLY", " }}\n        run: |\n          echo \"bench: BUILD ONLY", "must end by saying"),
        ("NO benchmark was measured and NO speed was compared, ", "", "must end by saying"),
        ("so this green says nothing about a regression ", "", "must end by saying"),
        (" | tee -a \"$GITHUB_STEP_SUMMARY\"\n", "\n", "must end by saying"),
    ];
    for (from, to, needle) in bench_plants {
        let copy = if from == " | tee -a \"$GITHUB_STEP_SUMMARY\"\n" {
            // the sentence's own line is the file's last use of the summary by `tee`
            let at = bench.rfind(from).expect("the sentence's tee");
            format!("{}{to}{}", &bench[..at], &bench[at + from.len()..])
        } else {
            plant(&bench, from, to)
        };
        let errors = build_only_refusals(&copy, &weekly, &nightly);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
    let weekly_plants = [
        // the comparison turned back on by the week, three ways
        (" -f bench_build_only=true", "", "weekly.yml must dispatch bench.yml once, with"),
        (" -f bench_build_only=true", " -f bench_build_only=false", "weekly.yml must dispatch bench.yml once, with"),
        (" -f bench_build_only=true", " -f bench_build_only=true -f bench_base=v0.9.0", "weekly.yml must dispatch bench.yml once, with"),
        // the week reading a job its dispatch never runs
        ("            success)\n", "            success)\n              gh run view \"$run\" --json jobs --jq '[.jobs[] | select(.name == \"A/B every row resolved\") | .conclusion][0]'\n", "weekly.yml must not read the job `A/B every row resolved`"),
    ];
    for (from, to, needle) in weekly_plants {
        let copy = if from == "            success)\n" {
            let at = weekly.rfind(from).expect("the bench leg's success arm");
            format!("{}{to}{}", &weekly[..at], &weekly[at + from.len()..])
        } else {
            plant(&weekly, from, to)
        };
        let errors = build_only_refusals(&bench, &copy, &nightly);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
    // the nightly's leg given the build alone: no dispatcher would run the A/B's plumbing
    let copy = plant(
        &nightly,
        "gh workflow run bench.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE\"",
        "gh workflow run bench.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE\" -f bench_build_only=true",
    );
    assert!(build_only_refusals(&bench, &weekly, &copy)
        .iter()
        .any(|e| e.contains("nightly.yml must dispatch bench.yml once with the comparison on")));
}

/// The gate's one set of flags for both trees (#1346): `-Dwarnings` kept, the lints capped at
/// warn, so a lint a newer stable adds since the base's commit stops neither build.
const AB_ENV: &str = "\n    env:\n      AB_RUSTFLAGS: -Dwarnings --cap-lints=warn\n      AB_LAYOUTS: 3\n    outputs:\n";

/// The one recipe each attempt measures both trees by (#1346): the head's layout script and
/// tool, run from the head's tree, the side's target dir, the gate's flags, `AB_LAYOUTS`
/// layouts a side; the base named by `--repo`.
const MEASURE_FN: &str = "          measure() {\n            local side=$1 output=$2\n            shift 2\n            (cd \"$RUNNER_TEMP/bench-head\" \\\n              && CARGO_TARGET_DIR=\"$RUNNER_TEMP/bsv-rs-bench-target-$side\" RUSTFLAGS=\"$AB_RUSTFLAGS\" \\\n                python3 -B tools/layouts/measure.py --layouts \"$AB_LAYOUTS\" \\\n                \"$@\" \"${skip[@]}\" --output \"$output\")\n          }\n";

/// The two worktrees the base step checks out, side by side at one depth, each given the head's
/// lockfile.
const WORKTREES: &str = "          git worktree add --detach \"$RUNNER_TEMP/bench-head\" HEAD\n          git worktree add --detach \"$RUNNER_TEMP/bench-base\" \"$base\"\n          for side in head base; do\n            cp Cargo.lock \"$RUNNER_TEMP/bench-$side/Cargo.lock\"\n            (cd \"$RUNNER_TEMP/bench-$side\" && cargo fetch)\n          done\n";

/// Every way the workflow's text can stop building the A/B's two trees by one recipe (#1346),
/// by name.
fn symmetry_refusals(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(gate) = job(text, "benchmarks") else {
        return vec!["bench.yml has no job `benchmarks`".into()];
    };
    if !gate.contains(AB_ENV) {
        errors.push("the gate must set AB_RUSTFLAGS to `-Dwarnings --cap-lints=warn`, one set of flags for both trees".into());
    }
    for side in [
        "bench-head",
        "bench-base",
        "bsv-rs-bench-target-head",
        "bsv-rs-bench-target-base",
    ] {
        if !gate.contains(side) {
            errors.push(format!(
                "the gate must name `{side}`, the two sides of one shape"
            ));
        }
    }
    match step(gate, BASE_STEP) {
        Some(s) if s.contains(WORKTREES) => {}
        _ => errors.push("the base step must check out the head and the base as worktrees side by side, each given the head's lockfile".into()),
    }
    for (name, base, head) in [(ATTEMPT_1, "base1", "head1"), (ATTEMPT_2, "base2", "head2")] {
        let Some(s) = step(gate, name) else {
            errors.push(format!("no step `{name}`"));
            continue;
        };
        if s.matches(MEASURE_FN).count() != 1 {
            errors.push(format!(
                "`{name}` must define the one recipe that measures both trees"
            ));
        }
        let base_line = format!(
            "          measure base \"$RESULTS/{base}\" --repo \"$RUNNER_TEMP/bench-base\"\n"
        );
        let head_line = format!("          measure head \"$RESULTS/{head}\"\n");
        if s.matches(&base_line).count() != 1 || s.matches(&head_line).count() != 1 {
            errors.push(format!(
                "`{name}` must measure each tree once through the recipe"
            ));
        }
        // No measurement, flag or target dir of its own beside the recipe's.
        for (needle, what) in [
            ("tools/layouts/measure.py", "a measurement"),
            ("RUSTFLAGS=", "a RUSTFLAGS"),
            ("CARGO_TARGET_DIR=", "a target dir"),
        ] {
            if s.matches(needle).count() != 1 {
                errors.push(format!("`{name}` must set {what} in the recipe alone"));
            }
        }
        // measure.py passes --measure itself, one layout at a time; a plain --measure is one
        // build a side.
        if s.lines()
            .any(|l| !l.trim_start().starts_with('#') && l.contains("--measure"))
        {
            errors.push(format!(
                "`{name}` must measure through tools/layouts/measure.py alone, never a plain --measure"
            ));
        }
    }
    for line in text.lines() {
        let code = line.trim_start();
        if code.starts_with('#') {
            continue;
        }
        if code.contains("RUSTFLAGS=''") || code.contains("RUSTFLAGS=\"\"") {
            errors.push("no tree of the A/B may be built with RUSTFLAGS emptied".into());
        }
        if code.contains("BASE_TARGET_DIR") {
            errors.push("the base's target dir must be the recipe's, of the head's shape".into());
        }
    }
    errors
}

/// Until #1346 the base was built in another directory and target dir with `RUSTFLAGS=''` and
/// the head in the checkout under `-Dwarnings`, so the two builds of one source differed in
/// their flags and their paths. Now both trees are worktrees side by side, each with a target
/// dir of one shape, both built under one set of flags through one recipe.
#[test]
fn both_trees_of_the_ab_are_built_by_one_recipe_1346() {
    let text = read(".github/workflows/bench.yml");
    let errors = symmetry_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let planted = |from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    let cases = [
        (
            planted("      AB_RUSTFLAGS: -Dwarnings --cap-lints=warn\n", "      AB_RUSTFLAGS: --cap-lints=warn\n"),
            "AB_RUSTFLAGS",
        ),
        (
            planted("      AB_RUSTFLAGS: -Dwarnings --cap-lints=warn\n", "      AB_RUSTFLAGS: -Dwarnings\n"),
            "AB_RUSTFLAGS",
        ),
        (
            // the form before #1346: the base apart, its flags emptied
            planted(
                "          measure base \"$RESULTS/base1\" --repo \"$RUNNER_TEMP/bench-base\"\n",
                "          CARGO_TARGET_DIR=\"$BASE_TARGET_DIR\" RUSTFLAGS='' \"${tool[@]}\" --measure --repo \"$RUNNER_TEMP/bench-base\" \"${skip[@]}\" --output \"$RESULTS/base1\"\n",
            ),
            "RUSTFLAGS emptied",
        ),
        (
            planted(
                "          measure head \"$RESULTS/head2\"\n",
                "          \"${tool[@]}\" --measure \"${skip[@]}\" --output \"$RESULTS/head2\"\n",
            ),
            "measure each tree once through the recipe",
        ),
        (
            planted("RUSTFLAGS=\"$AB_RUSTFLAGS\"", "RUSTFLAGS=''"),
            "one recipe",
        ),
        (
            planted("bsv-rs-bench-target-$side", "bsv-rs-bench-target-base"),
            "one recipe",
        ),
        (
            planted(
                "          git worktree add --detach \"$RUNNER_TEMP/bench-head\" HEAD\n",
                "",
            ),
            "side by side",
        ),
        (
            planted(
                "            ${{ runner.temp }}/bsv-rs-bench-target-base\n",
                "            ${{ runner.temp }}/bsv-rs-bench-target-other\n",
            ),
            "the two sides of one shape",
        ),
        (
            planted(
                "            echo \"RESULTS=$RUNNER_TEMP/bench-results\"\n",
                "            echo \"RESULTS=$RUNNER_TEMP/bench-results\"\n            echo \"BASE_TARGET_DIR=$RUNNER_TEMP/bsv-rs-bench-target-base\"\n",
            ),
            "of the head's shape",
        ),
    ];
    for (copy, needle) in cases {
        let errors = symmetry_refusals(&copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
}

/// The head's layout 0 written as the run a plain `--measure` gives, for the baseline entry
/// and the baseline job: a run of a layout enters no p99 comparison, and layout 0 is the tree
/// as cargo builds it.
const LAYOUT_0_AS_PLAIN: &str = "          python3 - \"$RESULTS/head1/layout-0/run.json\" \"$RESULTS/head1/run.json\" <<'PY'\n          import json\n          import sys\n\n          run = json.load(open(sys.argv[1], encoding=\"utf-8\"))\n          if run.get(\"settings\", {}).get(\"layout\") != 0:\n              raise SystemExit(f\"{sys.argv[1]} is no run of layout 0\")\n          del run[\"settings\"][\"layout\"]\n";

/// GitHub ends a job at 360 minutes; the gate states its own limit below that.
const JOB_LIMIT_MINUTES: u32 = 360;

/// The least limit the gate may state: two attempts of three layouts a side take about four
/// hours, and a lower limit ends a real run before its verdict.
const LEAST_LIMIT_MINUTES: u32 = 300;

/// Every way the workflow's text can stop reading each side of the hosted A/B at the least of
/// three link layouts (#1346), by name.
fn layouts_refusals(text: &str) -> Vec<String> {
    let Some(gate) = job(text, "benchmarks") else {
        return vec!["bench.yml has no job `benchmarks`".into()];
    };
    let mut errors = Vec::new();
    if !gate.contains("\n      AB_LAYOUTS: 3\n") {
        errors.push("the gate must set AB_LAYOUTS to 3, three layouts a side".into());
    }
    let limit = gate
        .lines()
        .find_map(|l| l.strip_prefix("    timeout-minutes: "))
        .and_then(|v| v.trim().parse::<u32>().ok());
    if !limit.is_some_and(|m| (LEAST_LIMIT_MINUTES..JOB_LIMIT_MINUTES).contains(&m)) {
        errors.push(format!(
            "the gate must state its timeout-minutes, at least {LEAST_LIMIT_MINUTES} (two attempts of three layouts a side) and under GitHub's {JOB_LIMIT_MINUTES}"
        ));
    }
    for (name, n) in [(ATTEMPT_1, 1), (ATTEMPT_2, 2)] {
        let Some(s) = step(gate, name) else {
            errors.push(format!("no step `{name}`"));
            continue;
        };
        if s.matches(MEASURE_FN).count() != 1 {
            errors.push(format!(
                "`{name}` must measure each side in AB_LAYOUTS layouts through tools/layouts/measure.py"
            ));
        }
        if s.matches(PAIRS_FN).count() != 1 || !s.contains(&ab_call(n)) {
            errors.push(format!(
                "`{name}` must judge a row at its least over each side's layouts (--layouts \"$AB_LAYOUTS\" over the pairs)"
            ));
        }
    }
    match step(gate, ATTEMPT_1) {
        Some(s) => {
            let head = s.find("          measure head \"$RESULTS/head1\"\n");
            let plain = s.find(LAYOUT_0_AS_PLAIN);
            let pairs = s.find("          pairs 1\n");
            if !matches!((head, plain, pairs), (Some(h), Some(p), Some(q)) if h < p && p < q) {
                errors.push("attempt 1 must write the head's layout 0, its layout mark taken off, as head1/run.json for the baseline".into());
            }
        }
        None => errors.push(format!("no step `{ATTEMPT_1}`")),
    }
    errors
}

/// Until this change the hosted A/B built each side once, so a row was judged at the layout
/// each side drew; on the quiet host the least of three layouts a side named none of 146 rows
/// where one build a side named one (`docs/SPEED-LOOP.md`, "The measurement the layouts rest
/// on"). Now each side of each attempt is measured in three layouts and a row read at its least.
#[test]
fn the_hosted_ab_reads_each_side_at_the_least_of_three_layouts_1346() {
    let text = read(".github/workflows/bench.yml");
    let errors = layouts_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let planted = |from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    let one_build_a_side = text.replace(
        "                python3 -B tools/layouts/measure.py --layouts \"$AB_LAYOUTS\" \\\n                \"$@\" \"${skip[@]}\" --output \"$output\")\n",
        "                cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- \\\n                --measure \"$@\" \"${skip[@]}\" --output \"$output\")\n",
    );
    assert_ne!(one_build_a_side, text, "the plant's anchor: the recipe");
    let cases = [
        (
            planted("      AB_LAYOUTS: 3\n", "      AB_LAYOUTS: 1\n"),
            "AB_LAYOUTS to 3",
        ),
        (planted("      AB_LAYOUTS: 3\n", ""), "AB_LAYOUTS to 3"),
        (one_build_a_side, "through tools/layouts/measure.py"),
        (
            planted(
                "\"${tool[@]}\" --layouts \"$AB_LAYOUTS\" \"${ab[@]}\" | tee \"$RESULTS/ab2.out\"",
                "\"${tool[@]}\" \"${ab[@]}\" | tee \"$RESULTS/ab2.out\"",
            ),
            "at its least",
        ),
        (
            planted(
                "for ((k = 0; k < AB_LAYOUTS; k++)); do",
                "for ((k = 0; k < 1; k++)); do",
            ),
            "at its least",
        ),
        (planted("    timeout-minutes: 345\n", ""), "timeout-minutes"),
        (
            planted("    timeout-minutes: 345\n", "    timeout-minutes: 400\n"),
            "timeout-minutes",
        ),
        (
            planted("    timeout-minutes: 345\n", "    timeout-minutes: 60\n"),
            "timeout-minutes",
        ),
        (planted(LAYOUT_0_AS_PLAIN, ""), "head1/run.json"),
        (
            planted(
                "          if run.get(\"settings\", {}).get(\"layout\") != 0:\n",
                "          if False:\n",
            ),
            "head1/run.json",
        ),
    ];
    for (copy, needle) in cases {
        let errors = layouts_refusals(&copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
}

/// The step that says whether the A/B's two trees built the same bench code (#1346).
const BUILDS_STEP: &str = "Say whether the two trees built the same bench code";
const RETAIN_STEP: &str = "Retain measurements and any proposed baseline";

/// What the step must hold, each with what it guards: both sides, each read by the bench
/// binaries its attempt 1 measured in every layout (kept by `tools/layouts/measure.py`); the
/// `.text` section digested, not the file; the record and the line written.
const BUILDS_PARTS: [(&str, &str); 8] = [
    ("for side in (\"base\", \"head\"):", "read both sides"),
    (
        "kept = results / f\"{side}1\" / \"bin\"",
        "read the bench binaries the side's attempt 1 measured",
    ),
    (
        "if drawn != set(range(layouts)):",
        "read every layout of the side",
    ),
    (
        "layouts = int(os.environ[\"AB_LAYOUTS\"])",
        "count the layouts the attempts measured",
    ),
    ("\"--only-section=.text\"", "digest the .text section alone"),
    (
        "(results / \"builds.json\")",
        "write builds.json beside the runs",
    ),
    (
        "os.environ[\"GITHUB_STEP_SUMMARY\"]",
        "write its line to the summary",
    ),
    (
        "line = f\"builds: NOT READ ({error})\"",
        "say a digest it cannot read as not read",
    ),
];

/// Every way the workflow's text can stop saying whether the A/B's two trees built the same
/// bench code (#1346), by name.
fn builds_refusals(text: &str) -> Vec<String> {
    let Some(gate) = job(text, "benchmarks") else {
        return vec!["bench.yml has no job `benchmarks`".into()];
    };
    let names: Vec<&str> = steps(gate)
        .into_iter()
        .filter_map(|s| s.lines().next())
        .collect();
    let at = |name: &str| {
        names
            .iter()
            .position(|l| *l == format!("      - name: {name}"))
    };
    let Some(own) = at(BUILDS_STEP) else {
        return vec![format!("no step `{BUILDS_STEP}`")];
    };
    let mut errors = Vec::new();
    if !at(ATTEMPT_2).is_some_and(|a| a < own) || !at(RETAIN_STEP).is_some_and(|r| own < r) {
        errors.push(format!(
            "`{BUILDS_STEP}` must stand after `{ATTEMPT_2}`, so it cannot hold attempt 2 back, and before `{RETAIN_STEP}`, so its record is kept"
        ));
    }
    let s = step(gate, BUILDS_STEP).unwrap_or_default();
    if !s.contains("\n        if: always() && steps.ab1.outcome != 'skipped'\n") {
        errors.push(format!(
            "`{BUILDS_STEP}` must run whenever attempt 1 ran: `always() && steps.ab1.outcome != 'skipped'`"
        ));
    }
    for (needle, what) in BUILDS_PARTS {
        if !s.contains(needle) {
            errors.push(format!("`{BUILDS_STEP}` must {what} (`{needle}`)"));
        }
    }
    for line in s.lines() {
        let code = line.trim_start();
        if code.starts_with('#') {
            continue;
        }
        if ["SystemExit", "sys.exit", "exit 1", "continue-on-error"]
            .iter()
            .any(|n| code.contains(n))
        {
            errors.push(format!(
                "`{BUILDS_STEP}` judges nothing: no exit of its own (`{code}`)"
            ));
        }
    }
    errors
}

/// The A/B's two trees are built by one recipe; whether that gives one code is read on the
/// runner (#1346): each side's bench binaries of every layout its attempt 1 measured, as
/// `tools/layouts/measure.py` kept them, digested by their `.text` section, one `builds:` line
/// in the summary. What the step says on
/// each answer is `tools/bench-compare/tests/builds.rs`, which runs the step itself.
#[test]
fn the_ab_names_whether_its_two_trees_built_the_same_bench_code_1346() {
    let text = read(".github/workflows/bench.yml");
    let errors = builds_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let gate = job(&text, "benchmarks").expect("the gate");
    let own = step(gate, BUILDS_STEP).expect("the step");
    let planted = |from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    // The step moved after the artifact's upload.
    let moved = {
        let without = text.replacen(own, "", 1);
        let retain =
            step(job(&without, "benchmarks").expect("the gate"), RETAIN_STEP).expect("the upload");
        without.replacen(retain, &format!("{retain}{own}"), 1)
    };
    let cases = [
        (
            planted(&format!("name: {BUILDS_STEP}\n"), "name: Say something else\n"),
            "no step",
        ),
        (moved, "before `Retain"),
        (
            planted(
                "        if: always() && steps.ab1.outcome != 'skipped'\n        run: |\n          python3 - <<'PY'\n          import hashlib\n",
                "        if: steps.ab1.outcome != 'skipped'\n        run: |\n          python3 - <<'PY'\n          import hashlib\n",
            ),
            "whenever attempt 1 ran",
        ),
        (planted("for side in (\"base\", \"head\"):", "for side in (\"head\",):"), "both sides"),
        (planted("kept = results / f\"{side}1\" / \"bin\"", "kept = results / \"head1\" / \"bin\""), "attempt 1 measured"),
        (planted("if drawn != set(range(layouts)):", "if not drawn:"), "every layout"),
        (planted("layouts = int(os.environ[\"AB_LAYOUTS\"])", "layouts = 1"), "count the layouts"),
        (planted("\"--only-section=.text\", ", ""), ".text section alone"),
        (planted("          print(line)\n          PY\n", "          print(line)\n          raise SystemExit(line.startswith(\"builds: NOT READ\"))\n          PY\n"), "judges nothing"),
        (planted("line = f\"builds: NOT READ ({error})\"", "line = \"builds: same code\""), "not read"),
    ];
    for (copy, needle) in cases {
        let errors = builds_refusals(&copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
}

/// The form of the record #1346's exit asks for: five A against A dispatches of `bench.yml` on
/// the tip, each a row with its run id and the rows it named, in `docs/SPEED-LOOP.md`.
const AA_HEADING: &str = "\n## The timing record, A against A\n";
const AA_DISPATCH: &str = "gh workflow run bench.yml --ref main -f bench_base=<base>\n";
const AA_HEADER: &str = "| Date | Run id | Head | Base | Rows named in attempt 1 | Rows named in attempt 2 | The summary's A/B line |\n";

#[test]
fn the_speed_record_holds_the_form_of_the_a_against_a_runs_1346() {
    let doc = read("docs/SPEED-LOOP.md");
    let errors = aa_refusals(&doc);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let header_and_rule = format!(
        "{AA_HEADER}{}",
        doc.split(AA_HEADER)
            .nth(1)
            .and_then(|rest| rest.lines().next())
            .map(|rule| format!("{rule}\n"))
            .expect("the table's rule under its header")
    );
    for (row, why) in [
        (
            "| 2026-12-09 | 123 | a | b | none | none |\n",
            "seven cells",
        ),
        (
            "| 2026-12-09 | run123 | a | b | none | none | PASS |\n",
            "run id",
        ),
    ] {
        let planted = doc.replacen(&header_and_rule, &format!("{header_and_rule}{row}"), 1);
        let errors = aa_refusals(&planted);
        assert!(
            errors.iter().any(|e| e.contains(why)),
            "a plant refused for `{why}`: {errors:?}"
        );
    }
}

/// Every way `docs/SPEED-LOOP.md` can stop holding the form of the A against A record, by name.
fn aa_refusals(doc: &str) -> Vec<String> {
    let Some(at) = doc.find(AA_HEADING) else {
        return vec!["docs/SPEED-LOOP.md has no A against A section".into()];
    };
    let body = &doc[at + AA_HEADING.len()..];
    let body = body.split("\n## ").next().unwrap_or(body);
    let mut errors = Vec::new();
    for (needle, what) in [
        (AA_DISPATCH, "the dispatch of an A against A run"),
        (AA_HEADER, "the table's header"),
        (
            "`both_trees_of_the_ab_are_built_by_one_recipe_1346`",
            "the test that holds the recipe",
        ),
        ("no row as `FAIL` or `UNRESOLVED`", "the record's exit"),
    ] {
        if !body.contains(needle) {
            errors.push(format!("the A against A section must hold {what}"));
        }
    }
    // Every row under the header is one run: seven cells, its run id of digits.
    let rows = body.split(AA_HEADER).nth(1).unwrap_or("");
    for line in rows.lines().skip(1).take_while(|l| l.starts_with('|')) {
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        if cells.len() != 7 {
            errors.push(format!("a run's row has seven cells: {line}"));
        } else if cells[1].is_empty() || !cells[1].bytes().all(|b| b.is_ascii_digit()) {
            errors.push(format!("a run's row names its run id of digits: {line}"));
        }
    }
    errors
}

/// The summary's row lines of attempt 2: a regression, an unresolved row, a row read by its
/// counts and a memory row that is not flat.
const SUMMARY_ROWS: &str = "          awk '/^(REGRESSION|UNRESOLVED|READ BY ITS COUNTS|NOT FLAT) /' \"$RESULTS/ab2.out\" >> \"$GITHUB_STEP_SUMMARY\"\n";
/// The time floor, derived from the rule's two bars and written nowhere as a number.
const TIME_FLOOR: &str = "pub(crate) const TIME_FLOOR_NS: f64 = FLOOR_NS / MARGIN;\n";
/// The benches the tool holds as read by no count.
const NOT_COUNTED: &str = "pub(crate) const NOT_COUNTED: [&str; 1] = [HOSTED_SKIP];\n";
/// The floor of change takes its rows before the counts take theirs.
const FLOOR_FIRST: &str = "        .partition(|id| over_one[**id].over_floor() && over_two[**id].over_floor());\n    let (by_counts, unresolved): (Vec<&String>, Vec<&String>) = rest\n        .into_iter()\n        .partition(|id| counts::judges(id, &over_one[*id], &over_two[*id]));\n";

/// The quoted names a list opens with, one a line, from the line `open` to the next line
/// that closes it.
fn listed<'a>(text: &'a str, open: &str) -> Vec<&'a str> {
    text.split_once(open)
        .map(|(_, rest)| {
            rest.lines()
                .take_while(|line| !matches!(line.trim(), "}" | "];"))
                .filter_map(|line| line.trim().strip_prefix('"')?.split('"').next())
                .collect()
        })
        .unwrap_or_default()
}

/// What #1346's counts rule rests on, read from the tool, the counts' script and the
/// workflow: the time floor is the floor of change over the share; a regression is taken out
/// before the counts read a row; the benches the tool holds as not counted are the benches of
/// its inventory that the counts' script excludes; and the run's summary carries each row
/// read by its counts.
fn counts_refusals(tool: &str, counts: &str, stage1: &str, bench: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !counts.contains(TIME_FLOOR) || counts.matches("TIME_FLOOR_NS: f64").count() != 1 {
        errors.push("the time floor must be the floor of change over the share".into());
    }
    if !tool.contains(FLOOR_FIRST) || tool.matches("counts::judges(").count() != 1 {
        errors.push(
            "a row over the floor of change in both attempts must be taken before the counts read one"
                .into(),
        );
    }
    let benches = listed(tool, "const BENCHES: [&str; 11] = [\n");
    let excluded = listed(stage1, "\nEXCLUDED = {\n");
    let skip = tool
        .split_once("const HOSTED_SKIP: &str = \"")
        .and_then(|(_, rest)| rest.split('"').next());
    let uncounted: Vec<&str> = benches
        .iter()
        .copied()
        .filter(|b| excluded.contains(b))
        .collect();
    if benches.len() != 11
        || excluded.is_empty()
        || !counts.contains(NOT_COUNTED)
        || skip.is_none_or(|skip| uncounted != [skip])
    {
        errors.push(format!(
            "the tool's not counted benches must be the benches of its inventory the counts exclude: {uncounted:?}"
        ));
    }
    match job(bench, "benchmarks").and_then(|gate| step(gate, ATTEMPT_2)) {
        Some(s) if s.contains(SUMMARY_ROWS) => {}
        _ => errors.push("attempt 2 must put each row read by its counts in the summary".into()),
    }
    errors
}

#[test]
fn a_short_row_is_read_by_its_counts_and_the_summary_names_it_1346() {
    let tool = read("tools/bench-compare/src/main.rs");
    let counts = read("tools/bench-compare/src/counts.rs");
    let stage1 = read(".github/scripts/speed_stage1.py");
    let bench = read(".github/workflows/bench.yml");
    let errors = counts_refusals(&tool, &counts, &stage1, &bench);
    assert!(errors.is_empty(), "{}", errors.join("\n"));

    let planted = |text: &str, from: &str, to: &str| {
        assert!(text.contains(from), "the plant's anchor: {from}");
        text.replacen(from, to, 1)
    };
    // The floor set by hand.
    let by_hand = planted(
        &counts,
        TIME_FLOOR,
        "pub(crate) const TIME_FLOOR_NS: f64 = 5000.0;\n",
    );
    // The counts reading a row before the floor of change has taken the regressions.
    let counts_first = planted(
        &tool,
        ".partition(|id| over_one[**id].over_floor() && over_two[**id].over_floor());",
        ".partition(|id| !counts::judges(id, &over_one[**id], &over_two[**id]) && over_one[**id].over_floor() && over_two[**id].over_floor());",
    );
    // A bench the counts' script stops reading, and one it reads again, the tool's list as it was.
    let one_more = planted(
        &stage1,
        "\nEXCLUDED = {\n",
        "\nEXCLUDED = {\n    \"wire_codec\": \"planted\",\n",
    );
    let one_fewer = planted(&stage1, "    \"numbers_large\": ", "    \"numbers_huge\": ");
    // The tool's list emptied.
    let none = planted(
        &counts,
        NOT_COUNTED,
        "pub(crate) const NOT_COUNTED: [&str; 0] = [];\n",
    );
    // The summary without the rows read by their counts.
    let silent = planted(
        &bench,
        "REGRESSION|UNRESOLVED|READ BY ITS COUNTS|NOT FLAT",
        "REGRESSION|UNRESOLVED|NOT FLAT",
    );
    for (errors, needle) in [
        (
            counts_refusals(&tool, &by_hand, &stage1, &bench),
            "the floor of change over the share",
        ),
        (
            counts_refusals(&counts_first, &counts, &stage1, &bench),
            "taken before the counts read one",
        ),
        (
            counts_refusals(&tool, &counts, &one_more, &bench),
            "the counts exclude",
        ),
        (
            counts_refusals(&tool, &counts, &one_fewer, &bench),
            "the counts exclude",
        ),
        (
            counts_refusals(&tool, &none, &stage1, &bench),
            "the counts exclude",
        ),
        (
            counts_refusals(&tool, &counts, &stage1, &silent),
            "in the summary",
        ),
    ] {
        assert_eq!(errors.len(), 1, "{needle}: {errors:?}");
        assert!(errors[0].contains(needle), "{needle}: {errors:?}");
    }
}

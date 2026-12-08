//! The counts of every bench row on a speed change's two commits are read by one hosted
//! workflow, `speed-stage1.yml` (#1345; `docs/SPEED-LOOP.md`, "The counts before the timing").
//! This file pins what the workflow is:
//!
//! - its trigger: `workflow_dispatch` alone, with the inputs `base` and `head` required and
//!   `rows` and `benches` beside them, so no pull request, push, tag, schedule or call starts
//!   it; the plan hands `benches` to the script, and the comparison is told the benches the
//!   plan left out;
//! - its permissions: none at the workflow's level, and in each job `contents: read` alone; no
//!   line reads a secret and no job dispatches a workflow;
//! - its counts: the job `counts` installs valgrind and runs `speed_stage1.py measure` on three
//!   sides, A, B and A' (`again`, A counted a second time on a runner of its own), and the
//!   script runs both tools (`--tool=callgrind` and `--tool=dhat`) by one recipe on every side
//!   (the counted process under `setarch -R`, in an environment it writes whole, with its
//!   entropy library preloaded) and reads A' beside A; the last job, `stage1`,
//!   needs the plan and the counts, runs under `always()` and writes the comparison
//!   (`speed_stage1.py compare`) into the artifact `stage1`;
//! - the scripts that judge: every job but the plan runs the dispatched commit's copy of the
//!   script (`guards/.github/scripts/...`), never the copy of a commit under test;
//! - that it gates nothing: no other workflow names it on a line of code.
//!
//! Read at the string level; no network, no environment. Each refusal is shown on a planted
//! text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/nightly_cap_rules.rs"]
mod rules;

use rules::{block, code, dispatches, field, root, workflows};
use std::fs;

const FILE: &str = "speed-stage1.yml";

/// The jobs the workflow holds, in its order.
const JOBS: [&str; 3] = ["plan", "counts", "stage1"];

/// Each job's deciding lines, held in its code.
const DECIDING: &[(&str, &str)] = &[
    (
        "plan",
        ".github/scripts/speed_stage1.py benches --tree \"$RUNNER_TEMP/b\" --only=\"$ONLY\"",
    ),
    (
        "counts",
        "sudo apt-get install -y --no-install-recommends valgrind",
    ),
    (
        "counts",
        "../guards/.github/scripts/speed_stage1.py measure",
    ),
    ("counts", "side: [base, head, again]"),
    ("stage1", "guards/.github/scripts/speed_stage1.py compare"),
    ("stage1", "--not-run \"$NOT_RUN\""),
];

/// The tools the script runs each row under.
const TOOLS: [&str; 2] = ["--tool=callgrind", "--tool=dhat"];

/// The script's lines of the one recipe and of A's second count, each held in its text.
const RECIPE: [&str; 4] = [
    "platform.machine(), \"-R\", valgrind",
    "env[\"LD_PRELOAD\"] = str(shim)",
    "SIDES = (\"base\", \"head\", \"again\")",
    "a[0] != again[0]",
];

/// The keys under a job's `permissions:` (at six spaces), as `name: value`.
fn permissions(lines: &[&str]) -> Option<Vec<String>> {
    let at = lines.iter().position(|line| *line == "    permissions:")?;
    Some(
        lines[at + 1..]
            .iter()
            .take_while(|line| line.starts_with("      ") && !line.starts_with("       "))
            .map(|line| line.trim().to_owned())
            .collect(),
    )
}

/// What is wrong with the workflow, given every workflow's text and the script's.
fn errors(files: &[(String, String)], script: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some((_, text)) = files.iter().find(|(name, _)| name == FILE) else {
        return vec![format!("{FILE}: not found")];
    };
    let text = text.as_str();

    // the trigger and its inputs
    let triggers: Vec<String> = block(text, "on").into_iter().map(|(key, _)| key).collect();
    if triggers != ["workflow_dispatch"] {
        errors.push(format!(
            "{FILE}: started by {triggers:?}, not a dispatch alone"
        ));
    }
    for input in ["base", "head"] {
        let declared = format!("      {input}:\n");
        let required = text
            .split_once(&declared)
            .map(|(_, rest)| rest.lines().take(3).any(|l| l.trim() == "required: true"));
        if required != Some(true) {
            errors.push(format!(
                "{FILE}: the input `{input}` is not declared required"
            ));
        }
    }
    for input in ["rows", "benches"] {
        if !text.contains(&format!("      {input}:\n")) {
            errors.push(format!("{FILE}: no input `{input}`"));
        }
    }

    // the permissions, the secrets, the dispatches and the scripts that judge
    if !text.lines().any(|line| line == "permissions: {}") {
        errors.push(format!("{FILE}: the workflow's level grants permissions"));
    }
    let jobs = block(text, "jobs");
    let names: Vec<&str> = jobs.iter().map(|(job, _)| job.as_str()).collect();
    if names != JOBS {
        errors.push(format!("{FILE}: jobs {names:?}, not {JOBS:?}"));
    }
    for (job, lines) in &jobs {
        match permissions(lines) {
            None => errors.push(format!("{FILE} {job}: names no permissions")),
            Some(have) => {
                if have != ["contents: read"] {
                    errors.push(format!(
                        "{FILE} {job}: permissions {have:?}, not [\"contents: read\"]"
                    ));
                }
            }
        }
        let lines_code = code(lines);
        if lines_code.iter().any(|line| line.contains("secrets.")) {
            errors.push(format!("{FILE} {job}: reads a secret"));
        }
        let started = dispatches(lines);
        if !started.is_empty() {
            errors.push(format!("{FILE} {job}: dispatches {started:?}"));
        }
        // the plan's checkout is the dispatched commit, so it reads its own tree
        if job != "plan" {
            for line in lines_code.iter().filter(|line| line.contains("python3 ")) {
                if !(line.contains(" guards/.github/scripts/")
                    || line.contains(" ../guards/.github/scripts/"))
                {
                    errors.push(format!(
                        "{FILE} {job}: runs a script that is not the dispatched copy: `{line}`"
                    ));
                }
            }
        }
    }

    // the deciding lines, the tools and the record
    for (job, needle) in DECIDING {
        let held = jobs
            .iter()
            .find(|(name, _)| name == job)
            .is_some_and(|(_, lines)| code(lines).iter().any(|line| line.contains(needle)));
        if !held {
            errors.push(format!("{FILE} {job}: no longer runs `{needle}`"));
        }
    }
    for tool in TOOLS {
        if !script.contains(&format!("\"{tool}\"")) {
            errors.push(format!("speed_stage1.py: runs no row under `{tool}`"));
        }
    }
    for needle in RECIPE {
        if !script.contains(needle) {
            errors.push(format!("speed_stage1.py: no longer holds `{needle}`"));
        }
    }
    if let Some((_, lines)) = jobs.iter().find(|(job, _)| job == "stage1") {
        let needs = rules::needs_of(lines);
        for need in ["plan", "counts"] {
            if !needs.iter().any(|n| n == need) {
                errors.push(format!("{FILE} stage1: does not need {need}"));
            }
        }
        if !field(lines, "if").is_some_and(|cond| cond.contains("always()")) {
            errors.push(format!(
                "{FILE} stage1: does not run under `always()`, so a refused comparison writes no record"
            ));
        }
        // the upload's `name:` (ten spaces), never the job's own (four)
        if !lines.contains(&"          name: stage1") {
            errors.push(format!("{FILE} stage1: uploads no artifact `stage1`"));
        }
    }

    // it gates nothing: no other workflow names it on a line of code
    for (name, other) in files.iter().filter(|(name, _)| name != FILE) {
        let lines: Vec<&str> = other.lines().collect();
        if code(&lines)
            .iter()
            .any(|line| line.contains("speed-stage1"))
        {
            errors.push(format!("{name}: names {FILE} on a line of code"));
        }
    }
    errors
}

fn script() -> String {
    fs::read_to_string(root().join(".github/scripts/speed_stage1.py")).expect("the script")
}

fn planted(edit: impl Fn(&str) -> String) -> Vec<String> {
    let files = rules::with(FILE, edit);
    errors(&files, &script())
}

fn refused(errors: &[String], needle: &str) {
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "no refusal naming `{needle}` in {errors:?}"
    );
}

#[test]
fn the_counts_workflow_reads_both_tools_under_its_permissions_1345() {
    assert_eq!(errors(&workflows(), &script()), Vec::<String>::new());
}

#[test]
fn a_trigger_or_an_input_changed_is_refused_1345() {
    refused(
        &planted(|t| {
            t.replacen(
                "on:\n  workflow_dispatch:\n",
                "on:\n  push:\n  workflow_dispatch:\n",
                1,
            )
        }),
        "not a dispatch alone",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "      base:\n        description: A, the commit without the change - a full sha, or a branch of this repository\n        required: true\n",
                "      base:\n        description: A\n        required: false\n",
                1,
            )
        }),
        "the input `base` is not declared required",
    );
    refused(
        &planted(|t| t.replacen("      rows:\n", "      claims:\n", 1)),
        "no input `rows`",
    );
    refused(
        &planted(|t| t.replacen("      benches:\n", "      targets:\n", 1)),
        "no input `benches`",
    );
    refused(
        &planted(|t| t.replacen(" --only=\"$ONLY\"", "", 1)),
        "plan: no longer runs",
    );
    refused(
        &planted(|t| t.replacen(" --not-run \"$NOT_RUN\"", "", 1)),
        "stage1: no longer runs",
    );
}

#[test]
fn a_permission_widened_or_a_secret_read_is_refused_1345() {
    refused(
        &planted(|t| t.replacen("permissions: {}\n", "permissions:\n  contents: read\n", 1)),
        "the workflow's level grants permissions",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "counts",
                "      contents: read\n",
                "      actions: write\n      contents: read\n",
            )
        }),
        "counts: permissions [\"actions: write\", \"contents: read\"]",
    );
    refused(
        &planted(|t| rules::in_job(t, "stage1", "    permissions:\n      contents: read\n", "")),
        "stage1: names no permissions",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "counts",
                "          set -euo pipefail\n          sudo apt-get update\n",
                "          set -euo pipefail\n          echo \"${{ secrets.BSV_SCRIPT_CORPUS_TOKEN }}\"\n          sudo apt-get update\n",
            )
        }),
        "counts: reads a secret",
    );
}

#[test]
fn a_count_or_the_record_dropped_is_refused_1345() {
    refused(
        &planted(|t| {
            t.replacen(
                "sudo apt-get install -y --no-install-recommends valgrind",
                "true",
                1,
            )
        }),
        "counts: no longer runs `sudo apt-get install",
    );
    refused(
        &planted(|t| t.replacen("speed_stage1.py measure", "speed_stage1.py benches", 1)),
        "counts: no longer runs `../guards/.github/scripts/speed_stage1.py measure`",
    );
    refused(
        &planted(|t| t.replacen("speed_stage1.py compare", "speed_stage1.py benches", 1)),
        "stage1: no longer runs",
    );
    refused(
        &planted(|t| t.replacen("needs: [plan, counts]", "needs: [plan]", 1)),
        "stage1: does not need counts",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "if: ${{ always() && needs.plan.result == 'success' }}",
                "if: ${{ needs.plan.result == 'success' }}",
                1,
            )
        }),
        "does not run under `always()`",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "stage1",
                "          name: stage1\n",
                "          name: counts\n",
            )
        }),
        "uploads no artifact `stage1`",
    );
    refused(
        &errors(
            &workflows(),
            &script().replace("\"--tool=dhat\"", "\"--tool=massif\""),
        ),
        "runs no row under `--tool=dhat`",
    );
}

#[test]
fn a_second_count_of_a_or_the_one_recipe_dropped_is_refused_1345() {
    refused(
        &planted(|t| t.replacen("side: [base, head, again]", "side: [base, head]", 1)),
        "counts: no longer runs `side: [base, head, again]`",
    );
    for needle in RECIPE {
        refused(
            &errors(&workflows(), &script().replace(needle, "")),
            &format!("speed_stage1.py: no longer holds `{needle}`"),
        );
    }
}

#[test]
fn a_dispatch_or_a_script_of_the_tree_under_test_is_refused_1345() {
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "counts",
                "python3 -I -B ../guards/.github/scripts/speed_stage1.py",
                "python3 -I -B .github/scripts/speed_stage1.py",
            )
        }),
        "counts: runs a script that is not the dispatched copy",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "stage1",
                "      - name: Compare the counts\n",
                "      - name: Tell the bench\n        run: gh workflow run bench.yml\n\n      - name: Compare the counts\n",
            )
        }),
        "stage1: dispatches [\"bench.yml\"]",
    );
    refused(
        &planted(|t| t.replacen("\n  stage1:\n", "\n  compare:\n", 1)),
        "jobs [\"plan\", \"counts\", \"compare\"]",
    );
}

#[test]
fn another_workflow_naming_it_is_refused_1345() {
    let files: Vec<(String, String)> = workflows()
        .into_iter()
        .map(|(name, text)| {
            let text = if name == "weekly.yml" {
                text.replacen(
                    "jobs:\n",
                    "jobs:\n  counts:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh workflow run speed-stage1.yml\n",
                    1,
                )
            } else {
                text
            };
            (name, text)
        })
        .collect();
    refused(
        &errors(&files, &script()),
        "weekly.yml: names speed-stage1.yml",
    );
}

#[test]
fn the_workflow_removed_is_refused_1345() {
    let files: Vec<(String, String)> = workflows()
        .into_iter()
        .filter(|(name, _)| name != FILE)
        .collect();
    assert_eq!(
        errors(&files, &script()),
        vec![format!("{FILE}: not found")]
    );
}

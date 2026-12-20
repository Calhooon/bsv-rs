//! The guards of a speed change run in one hosted workflow, `speed-guards.yml` (#1344;
//! `docs/SPEED-LOOP.md`, "The rule", item 5). This file pins what the workflow is:
//!
//! - its trigger: `workflow_dispatch` alone, with the inputs `base` and `head` required and
//!   `rows` beside them, so no pull request, push, tag, schedule or call starts it;
//! - its permissions: none at the workflow's level, and in each job `contents: read`, the one
//!   job `mutation-probe` holding `actions: write` beside it for the probe's dispatch alone; no
//!   job names any other permission and no line reads a secret;
//! - its guards: the three the script judges (`GUARDS` of `.github/scripts/speed_guards.py`),
//!   each a job of the same name whose step `id: guard` runs it and whose cell names it, and the
//!   last job, `guards`, needing the plan and each guard, running under `always()` and writing
//!   the verdict (`speed_guards.py verdict`) into the artifact `guards`;
//! - the probe: `mutation-probe` dispatches `nightly.yml` alone, with `probe_base` and
//!   `probe_head`, and no other job dispatches a workflow;
//! - the scripts that judge: every guard job runs the dispatched commit's copy of the scripts
//!   (`guards/.github/scripts/...`), never the copy of a commit under test;
//! - that it gates nothing: no other workflow names it on a line of code;
//! - that it runs no timed fuzz: no guard and no job of that name, and no line of code that
//!   names `fuzz` (a target, its path under `fuzz/`, `cargo fuzz`, a dispatch of the nightly's
//!   fuzz alone) or gives a libFuzzer flag (a target's binary run directly) (the timed fuzz
//!   judges the line, not the change, and runs on its own, `nightly.yml`'s `fuzz_only`, since
//!   2026-12-19).
//!
//! The waits' bounds are `tests/arch_nightly_cap.rs`' rules, read over every workflow, this
//! one among them. Read at the string level; no network, no environment. Each refusal is shown
//! on a planted text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/nightly_cap_rules.rs"]
mod rules;

use rules::{block, code, dispatches, field, root, workflows};
use std::fs;

const FILE: &str = "speed-guards.yml";
const PROBE_JOB: &str = "mutation-probe";

/// The libFuzzer flags a timed run is given, each refused on a line of code of the guards.
const LIBFUZZER_FLAGS: [&str; 5] = [
    "-max_total_time",
    "-runs=",
    "-fork=",
    "-artifact_prefix",
    "-ignore_crashes",
];

/// Each guard's deciding line, held in its job: a guard step that no longer runs its check, or
/// whose check no longer turns the step red, is refused by name.
const GUARD_COMMANDS: &[(&str, &str)] = &[
    ("conformance", "bash \"$RUNNER_TEMP/vectors.sh\""),
    ("node-oracle", "--column tree/tests/sibling/column.json"),
    ("mutation-probe", "speed_guards.py probe-wait --repository"),
];

/// The guards the script judges, in its order, read from its `GUARDS` tuple.
fn guards_of(script: &str) -> Vec<String> {
    let line = script
        .lines()
        .find(|line| line.starts_with("GUARDS = ("))
        .expect("the script's GUARDS");
    line.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// The keys under a job's `permissions:` (at six spaces), as `name: value`, each line's comment
/// (what needs it, #1340) set aside.
fn permissions(lines: &[&str]) -> Option<Vec<String>> {
    let at = lines.iter().position(|line| *line == "    permissions:")?;
    Some(
        lines[at + 1..]
            .iter()
            .take_while(|line| line.starts_with("      ") && !line.starts_with("       "))
            .map(|line| {
                line.split_once(" #")
                    .map_or(*line, |(v, _)| v)
                    .trim()
                    .to_owned()
            })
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
    if !text.contains("      rows:\n") {
        errors.push(format!("{FILE}: no input `rows`"));
    }

    // the permissions
    if !text.lines().any(|line| line == "permissions: {}") {
        errors.push(format!("{FILE}: the workflow's level grants permissions"));
    }
    let jobs = block(text, "jobs");
    for (job, lines) in &jobs {
        let expected: Vec<&str> = if job == PROBE_JOB {
            vec!["actions: write", "contents: read"]
        } else {
            vec!["contents: read"]
        };
        match permissions(lines) {
            None => errors.push(format!("{FILE} {job}: names no permissions")),
            Some(mut have) => {
                have.sort();
                if have != expected {
                    errors.push(format!(
                        "{FILE} {job}: permissions {have:?}, not {expected:?}"
                    ));
                }
            }
        }
        if code(lines).iter().any(|line| line.contains("secrets.")) {
            errors.push(format!("{FILE} {job}: reads a secret"));
        }
        let started = dispatches(lines);
        if job == PROBE_JOB {
            if started != ["nightly.yml"] {
                errors.push(format!(
                    "{FILE} {job}: dispatches {started:?}, not nightly.yml alone"
                ));
            }
            let lines = code(lines);
            for input in ["-f probe_base=", "-f probe_head="] {
                if !lines.iter().any(|line| line.contains(input)) {
                    errors.push(format!("{FILE} {job}: the dispatch passes no `{input}`"));
                }
            }
        } else if !started.is_empty() {
            errors.push(format!("{FILE} {job}: dispatches {started:?}"));
        }
        // the scripts that judge are the dispatched commit's (the plan's checkout is that
        // commit, so it reads its own tree)
        if job != "plan" {
            for line in code(lines).iter().filter(|line| line.contains("python3 ")) {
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

    // the guards
    let guards = guards_of(script);
    if guards.is_empty() {
        errors.push("speed_guards.py: no guard in GUARDS".to_owned());
    }
    for guard in &guards {
        let Some((_, lines)) = jobs.iter().find(|(job, _)| job == guard) else {
            errors.push(format!("{FILE}: no job runs the guard {guard}"));
            continue;
        };
        if !lines.iter().any(|line| line.trim() == "id: guard") {
            errors.push(format!("{FILE} {guard}: no step `id: guard`"));
        }
        let cell = format!("--guard {guard} ");
        if !code(lines).iter().any(|line| line.contains(&cell)) {
            errors.push(format!("{FILE} {guard}: no cell names the guard {guard}"));
        }
    }
    for (job, needle) in GUARD_COMMANDS {
        let held = jobs
            .iter()
            .find(|(name, _)| name == job)
            .is_some_and(|(_, lines)| code(lines).iter().any(|line| line.contains(needle)));
        if !held {
            errors.push(format!(
                "{FILE} {job}: its guard step no longer runs `{needle}`"
            ));
        }
    }
    match jobs.iter().find(|(job, _)| job == "guards") {
        None => errors.push(format!("{FILE}: no job `guards`")),
        Some((_, lines)) => {
            let needs = rules::needs_of(lines);
            for need in std::iter::once("plan").chain(guards.iter().map(String::as_str)) {
                if !needs.iter().any(|n| n == need) {
                    errors.push(format!("{FILE} guards: does not need {need}"));
                }
            }
            if !field(lines, "if").is_some_and(|cond| cond.contains("always()")) {
                errors.push(format!(
                    "{FILE} guards: does not run under `always()`, so a red guard writes no record"
                ));
            }
            let lines_code = code(lines);
            if !lines_code
                .iter()
                .any(|line| line.contains("speed_guards.py verdict"))
            {
                errors.push(format!("{FILE} guards: writes no verdict"));
            }
            // the upload's `name:` (ten spaces), never the job's own (four)
            if !lines.contains(&"          name: guards") {
                errors.push(format!("{FILE} guards: uploads no artifact `guards`"));
            }
        }
    }

    // it runs no timed fuzz: no guard or job of that name, no line of code that fuzzes
    if guards.iter().any(|guard| guard.contains("fuzz")) {
        errors.push("speed_guards.py: a fuzz guard in GUARDS".to_owned());
    }
    for (job, lines) in &jobs {
        if job.contains("fuzz") {
            errors.push(format!("{FILE}: a job `{job}`"));
        }
        // what a line runs, not a list of commands: every fuzz target, its path under `fuzz/`,
        // `cargo fuzz` and the nightly's `fuzz_only` name `fuzz`, which no line of code of the
        // guards does, and a libFuzzer flag names a binary run directly under any path
        for line in code(lines) {
            if line.to_ascii_lowercase().contains("fuzz")
                || LIBFUZZER_FLAGS.iter().any(|flag| line.contains(flag))
            {
                errors.push(format!("{FILE} {job}: fuzzes: `{}`", line.trim()));
            }
        }
    }

    // it gates nothing: no other workflow names it on a line of code
    for (name, other) in files.iter().filter(|(name, _)| name != FILE) {
        let lines: Vec<&str> = other.lines().collect();
        if code(&lines)
            .iter()
            .any(|line| line.contains("speed-guards"))
        {
            errors.push(format!("{name}: names {FILE} on a line of code"));
        }
    }
    errors
}

fn script() -> String {
    fs::read_to_string(root().join(".github/scripts/speed_guards.py")).expect("the script")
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
fn the_speed_guards_workflow_runs_the_three_guards_under_its_permissions_1344() {
    assert_eq!(errors(&workflows(), &script()), Vec::<String>::new());
    assert_eq!(
        guards_of(&script()),
        ["conformance", "node-oracle", "mutation-probe"]
    );
}

/// The timed fuzz left the guards on 2026-12-19: a fuzz guard named in the script, a fuzz job,
/// or a step of another job that runs a fuzz target (through `cargo fuzz` or its binary
/// directly), is refused by name.
#[test]
fn the_speed_guards_run_no_timed_fuzz() {
    let fuzz_guard = script().replacen(
        "GUARDS = (\"conformance\", \"node-oracle\", \"mutation-probe\")",
        "GUARDS = (\"conformance\", \"node-oracle\", \"fuzz\", \"mutation-probe\")",
        1,
    );
    assert_ne!(fuzz_guard, script());
    refused(
        &errors(&workflows(), &fuzz_guard),
        "speed_guards.py: a fuzz guard in GUARDS",
    );
    let fuzz_job = "  fuzz:\n    name: fuzz\n    needs: plan\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n      - run: echo\n\n";
    refused(
        &planted(|t| {
            t.replacen(
                "  mutation-probe:\n",
                &format!("{fuzz_job}  mutation-probe:\n"),
                1,
            )
        }),
        "speed-guards.yml: a job `fuzz`",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "conformance",
                "        id: guard\n",
                "        id: guard\n        run: cargo fuzz run fuzz_base58 -- -max_total_time=600\n",
            )
        }),
        "speed-guards.yml conformance: fuzzes: `run: cargo fuzz run fuzz_base58 -- -max_total_time=600`",
    );
    // a target's binary run directly: by its path, and by a path that names no fuzz at all
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "conformance",
                "        id: guard\n",
                "        id: guard\n        run: ./fuzz/target/x86_64-unknown-linux-gnu/release/fuzz_base58 corpus\n",
            )
        }),
        "speed-guards.yml conformance: fuzzes: `run: ./fuzz/target/",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "node-oracle",
                "        id: guard\n",
                "        id: guard\n        run: \"$BIN\" -max_total_time=600 \"$CORPUS\"\n",
            )
        }),
        "speed-guards.yml node-oracle: fuzzes: `run: \"$BIN\" -max_total_time=600",
    );
    refused(
        &planted(|t| rules::in_job(t, PROBE_JOB, "-f mode=incremental", "-f fuzz_only=true")),
        "speed-guards.yml mutation-probe: fuzzes: `gh workflow run nightly.yml",
    );
}

#[test]
fn a_trigger_or_an_input_changed_is_refused_1344() {
    refused(
        &planted(|t| {
            t.replacen(
                "on:\n  workflow_dispatch:\n",
                "on:\n  pull_request:\n  workflow_dispatch:\n",
                1,
            )
        }),
        "not a dispatch alone",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "      head:\n        description: B, the commit with the change - a full sha on a branch of this repository, or such a branch (the probe refuses a head of another repository)\n        required: true\n",
                "      head:\n        description: B\n        required: false\n",
                1,
            )
        }),
        "the input `head` is not declared required",
    );
    refused(
        &planted(|t| t.replacen("      rows:\n", "      claims:\n", 1)),
        "no input `rows`",
    );
}

#[test]
fn a_permission_widened_or_moved_is_refused_1344() {
    refused(
        &planted(|t| t.replacen("permissions: {}\n", "permissions:\n  contents: read\n", 1)),
        "the workflow's level grants permissions",
    );
    // actions: write on a job that is not the probe's
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "conformance",
                "    permissions:\n      contents: read\n",
                "    permissions:\n      actions: write\n      contents: read\n",
            )
        }),
        "conformance: permissions [\"actions: write\", \"contents: read\"]",
    );
    // the probe without its write, and a write of issues beside it
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                PROBE_JOB,
                "      actions: write # the dispatch of the nightly's probe and the watch of its run\n",
                "",
            )
        }),
        "mutation-probe: permissions [\"contents: read\"]",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "guards",
                "      contents: read\n",
                "      contents: read\n      issues: write\n",
            )
        }),
        "guards: permissions",
    );
    refused(
        &planted(|t| rules::in_job(t, "plan", "    permissions:\n      contents: read\n", "")),
        "plan: names no permissions",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                PROBE_JOB,
                "GH_TOKEN: ${{ github.token }}",
                "GH_TOKEN: ${{ secrets.ADMIN_TOKEN }}",
            )
        }),
        "mutation-probe: reads a secret",
    );
}

#[test]
fn a_guard_dropped_or_unnamed_is_refused_1344() {
    refused(
        &planted(|t| t.replacen("\n  node-oracle:\n", "\n  oracle:\n", 1)),
        "no job runs the guard node-oracle",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "conformance",
                "        id: guard\n",
                "        id: vectors\n",
            )
        }),
        "conformance: no step `id: guard`",
    );
    refused(
        &planted(|t| rules::in_job(t, "node-oracle", "--guard node-oracle ", "--guard oracle ")),
        "node-oracle: no cell names the guard node-oracle",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "needs: [plan, conformance, node-oracle, mutation-probe]",
                "needs: [plan, conformance, node-oracle]",
                1,
            )
        }),
        "guards: does not need mutation-probe",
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
        &planted(|t| t.replacen("speed_guards.py verdict", "speed_guards.py cell", 1)),
        "guards: writes no verdict",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "guards",
                "          name: guards\n",
                "          name: verdict\n",
            )
        }),
        "uploads no artifact `guards`",
    );
}

#[test]
fn a_guard_step_that_no_longer_judges_is_refused_1344() {
    refused(
        &planted(|t| {
            t.replacen(
                "          bash \"$RUNNER_TEMP/vectors.sh\"\n",
                "          true\n",
                1,
            )
        }),
        "conformance: its guard step no longer runs",
    );
    refused(
        &planted(|t| {
            t.replacen(
                " \\\n            --column tree/tests/sibling/column.json\n",
                "\n",
                1,
            )
        }),
        "node-oracle: its guard step no longer runs",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "speed_guards.py probe-wait --repository",
                "speed_guards.py cell --repository",
                1,
            )
        }),
        "mutation-probe: its guard step no longer runs",
    );
}

#[test]
fn a_dispatch_moved_or_a_script_of_the_tree_under_test_is_refused_1344() {
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                PROBE_JOB,
                "gh workflow run nightly.yml",
                "gh workflow run bench.yml",
            )
        }),
        "mutation-probe: dispatches [\"bench.yml\"], not nightly.yml alone",
    );
    refused(
        &planted(|t| rules::in_job(t, PROBE_JOB, "-f probe_head=", "-f commit=")),
        "the dispatch passes no `-f probe_head=`",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "node-oracle",
                "python3 -I -B guards/.github/scripts/sibling_harness.py",
                "python3 -I -B tree/.github/scripts/sibling_harness.py",
            )
        }),
        "node-oracle: runs a script that is not the dispatched copy",
    );
    refused(
        &planted(|t| {
            rules::in_job(
                t,
                "conformance",
                "      - name: Read the tree's pins\n",
                "      - name: Tell the probe\n        run: gh workflow run nightly.yml\n\n      - name: Read the tree's pins\n",
            )
        }),
        "conformance: dispatches [\"nightly.yml\"]",
    );
}

#[test]
fn another_workflow_naming_it_is_refused_1344() {
    let files: Vec<(String, String)> = workflows()
        .into_iter()
        .map(|(name, text)| {
            let text = if name == "weekly.yml" {
                text.replacen(
                    "jobs:\n",
                    "jobs:\n  guards:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh workflow run speed-guards.yml\n",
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
        "weekly.yml: names speed-guards.yml",
    );
}

#[test]
fn the_workflow_removed_is_refused_1344() {
    let files: Vec<(String, String)> = workflows()
        .into_iter()
        .filter(|(name, _)| name != FILE)
        .collect();
    assert_eq!(
        errors(&files, &script()),
        vec![format!("{FILE}: not found")]
    );
}

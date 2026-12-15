//! The counts of every bench row on a speed change's two commits are read by one hosted
//! workflow, `speed-stage1.yml` (#1345; `docs/SPEED-LOOP.md`, "The judge is the counts").
//! This file pins what the workflow is:
//!
//! - its trigger: `workflow_dispatch` alone, with the inputs `base` and `head` required and
//!   `rows` and `benches` beside them, so no pull request, push, tag, schedule or call starts
//!   it; the plan hands `benches` to the script, and the comparison is told the benches the
//!   plan left out; the input `narrow` fills an empty `benches` with the targets the change can
//!   reach (`speed_stage1.py affected`), and the input `codegen_units`, one unit by default,
//!   reaches the build of every side through the one `measure` line: the plan takes a whole
//!   number or the word `manifest` (the build as each commit's manifest sets it) and nothing
//!   else, and the counts hand `measure` an empty setting for the word; the input `diagnose`,
//!   off by default, reaches `measure` through the same line, and so does the input
//!   `link_layout`, a choice of the script's two link layouts whose default links by the system's
//!   linker; the inputs `base_features` and `head_features` (#1519) reach the plan's script, which
//!   checks them, and each side's set reaches that side's `measure` line;
//! - its permissions: none at the workflow's level, and in each job `contents: read` alone; no
//!   line reads a secret and no job dispatches a workflow;
//! - its counts: the job `counts` installs valgrind and runs `speed_stage1.py measure` on three
//!   sides, A, B and A' (`again`, A counted a second time on a runner of its own), and the
//!   script runs both tools (`--tool=callgrind` and `--tool=dhat`) by one recipe on every side
//!   (the counted process under `setarch -R`, in an environment it writes whole, with its
//!   entropy library preloaded) and reads A' beside A; the last job, `stage1`,
//!   needs the plan and the counts, runs under `always()`, writes the comparison
//!   (`speed_stage1.py compare`) into the artifact `stage1` and ends by the run's verdict
//!   (`speed_stage1.py verdict`, #1183; the step's order and `if:` held by the script's own
//!   test, `test_speed_stage1.py`'s `RunVerdict`);
//! - the scripts that judge: every job but the plan runs the dispatched commit's copy of the
//!   script (`guards/.github/scripts/...`), never the copy of a commit under test;
//! - that it gates nothing: no other workflow names it on a line of code.
//!
//! Since #1348 its counts are the one reading that holds a release's tag: `RELEASING.md` step 4
//! runs it with the last published release (named by `.github/scripts/published_base.py`) as A
//! and the release's head as B, holds the tag on a slower row its changelog entry does not state,
//! and reads `bench.yml`'s timing comparisons as the record alone; the step's phrases are held
//! here, each refused when taken out, and the step's text before #1348 refused. The workflow
//! itself still gates nothing: the release's reading of it is a step of the ritual.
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

/// The plan's check of the input `codegen_units`, whole: a whole number from 1 to 256 or the
/// word `manifest`, and the run ended on anything else, an empty value among them.
const UNITS_CHECK: &str = "[[ \"$CODEGEN_UNITS\" == manifest || ( \"$CODEGEN_UNITS\" =~ ^[1-9][0-9]{0,2}$ && \"$CODEGEN_UNITS\" -le 256 ) ]] || { echo \"::error::codegen_units \\`$CODEGEN_UNITS\\` is neither a whole number from 1 to 256 nor the word \\`manifest\\`\" >&2; exit 1; }";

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
        "plan",
        "speed_stage1.py affected --repo . \"$BASE\" \"$HEAD\"",
    ),
    (
        "counts",
        "../guards/.github/scripts/speed_stage1.py measure",
    ),
    ("plan", UNITS_CHECK),
    ("counts", "units=\"$CODEGEN_UNITS\""),
    (
        "counts",
        "if [[ \"$units\" == manifest ]]; then units=\"\"; fi",
    ),
    ("counts", "--codegen-units \"$units\""),
    ("counts", "--diagnose \"$DIAGNOSE\""),
    ("counts", "--link-layout \"$LINK_LAYOUT\""),
    (
        "plan",
        "--base-features=\"$BASE_FEATURES\" --head-features=\"$HEAD_FEATURES\" --narrow=\"$NARROWED\"",
    ),
    ("counts", "--features \"$FEATURES\""),
    ("counts", "side: [base, head, again]"),
    ("stage1", "guards/.github/scripts/speed_stage1.py compare"),
    ("stage1", "--not-run \"$NOT_RUN\""),
    (
        "stage1",
        "python3 -I -B guards/.github/scripts/speed_stage1.py verdict \"$RUNNER_TEMP/stage1/stage1.json\"",
    ),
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

/// Every input of the dispatch this test reads: a rule above or below holds each.
const INPUTS: [&str; 10] = [
    "base",
    "head",
    "rows",
    "benches",
    "narrow",
    "codegen_units",
    "diagnose",
    "link_layout",
    "base_features",
    "head_features",
];

/// The inputs the workflow declares: the keys at six spaces under `    inputs:`, in its order.
fn declared_inputs(text: &str) -> Vec<String> {
    text.split_once("\n    inputs:\n")
        .map(|(_, rest)| {
            rest.lines()
                .take_while(|line| line.is_empty() || line.starts_with("      "))
                .filter(|line| !line.starts_with("       "))
                .filter_map(|line| line.trim().strip_suffix(':'))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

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
    // every input the workflow declares, read from its own text, is one this test reads, so an
    // input added unread is refused
    let declared = declared_inputs(text);
    for input in INPUTS {
        if !declared.iter().any(|name| name == input) {
            errors.push(format!("{FILE}: no input `{input}`"));
        }
    }
    for name in declared
        .iter()
        .filter(|name| !INPUTS.contains(&name.as_str()))
    {
        errors.push(format!(
            "{FILE}: the input `{name}` is read by no rule of this test"
        ));
    }
    // the counts build under one codegen unit unless a dispatch asks for another number, so a
    // pull request's counts and a release's are read from the same build
    let units_default = text
        .split_once("      codegen_units:\n")
        .map(|(_, rest)| rest.lines().take(3).any(|l| l == "        default: '1'"));
    if units_default != Some(true) {
        errors.push(format!(
            "{FILE}: the input `codegen_units` does not default to one unit"
        ));
    }
    // the diagnostic of a row that counts is asked for, never run by default
    let diagnose_default = text
        .split_once("      diagnose:\n")
        .map(|(_, rest)| rest.lines().take(5).any(|l| l == "        default: false"));
    if diagnose_default != Some(true) {
        errors.push(format!(
            "{FILE}: the input `diagnose` is not off by default"
        ));
    }
    // every side's bench build is linked by the system's linker unless a dispatch asks for the
    // build's own layout, and nothing else
    let layout = text
        .split_once("      link_layout:\n")
        .map(|(_, rest)| rest.split("\n\n").next().unwrap_or("").to_owned());
    let layout_options: Option<Vec<&str>> = layout.as_deref().map(|block| {
        block
            .lines()
            .filter_map(|l| l.strip_prefix("          - "))
            .collect()
    });
    let layout_default = layout
        .as_deref()
        .map(|block| block.lines().any(|l| l == "        default: system-linker"));
    if layout_default != Some(true)
        || layout_options.as_deref() != Some(&["system-linker", "unchanged"][..])
    {
        errors.push(format!(
            "{FILE}: the input `link_layout` is not a choice of the script's two layouts with the system's linker by default"
        ));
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
        &planted(|t| t.replacen("      narrow:\n", "      reach:\n", 1)),
        "no input `narrow`",
    );
    refused(
        &planted(|t| t.replacen("      base_features:\n", "      a_features:\n", 1)),
        "no input `base_features`",
    );
    refused(
        &planted(|t| t.replacen("      head_features:\n", "      b_features:\n", 1)),
        "no input `head_features`",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "      base_features:\n",
                "      extra_features:\n        description: planted\n        required: false\n        default: ''\n      base_features:\n",
                1,
            )
        }),
        "the input `extra_features` is read by no rule of this test",
    );
    refused(
        &planted(|t| t.replacen("      codegen_units:\n", "      units:\n", 1)),
        "no input `codegen_units`",
    );
    refused(
        &planted(|t| t.replacen("      diagnose:\n", "      probe:\n", 1)),
        "no input `diagnose`",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "it changes no count\n        required: false\n        type: boolean\n        default: false\n",
                "it changes no count\n        required: false\n        type: boolean\n        default: true\n",
                1,
            )
        }),
        "the input `diagnose` is not off by default",
    );
    refused(
        &planted(|t| t.replacen(" --diagnose \"$DIAGNOSE\"", "", 1)),
        "counts: no longer runs `--diagnose",
    );
    refused(
        &planted(|t| t.replacen("      link_layout:\n", "      layout:\n", 1)),
        "no input `link_layout`",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "        default: system-linker\n",
                "        default: unchanged\n",
                1,
            )
        }),
        "the input `link_layout` is not a choice",
    );
    refused(
        &planted(|t| t.replacen("          - unchanged\n", "", 1)),
        "the input `link_layout` is not a choice",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "          - unchanged\n",
                "          - unchanged\n          - separate-segments\n",
                1,
            )
        }),
        "the input `link_layout` is not a choice",
    );
    refused(
        &planted(|t| t.replacen(" --link-layout \"$LINK_LAYOUT\"", "", 1)),
        "counts: no longer runs `--link-layout",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "the word manifest builds as each commit's manifest sets it\n        required: false\n        default: '1'\n",
                "the word manifest builds as each commit's manifest sets it\n        required: false\n        default: ''\n",
                1,
            )
        }),
        "does not default to one unit",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "speed_stage1.py affected --repo . \"$BASE\" \"$HEAD\"",
                "speed_stage1.py benches",
                1,
            )
        }),
        "plan: no longer runs `speed_stage1.py affected",
    );
    refused(
        &planted(|t| t.replacen(" --codegen-units \"$units\"", "", 1)),
        "counts: no longer runs `--codegen-units",
    );
    // the input's check: the one of before this word (an empty value taken, the word
    // refused), one that takes an empty value beside the word, one that takes anything and one
    // that ends no run
    for (from, to) in [
        (
            "[[ \"$CODEGEN_UNITS\" == manifest || (",
            "[[ -z \"$CODEGEN_UNITS\" || (",
        ),
        (
            "[[ \"$CODEGEN_UNITS\" == manifest || (",
            "[[ -z \"$CODEGEN_UNITS\" || \"$CODEGEN_UNITS\" == manifest || (",
        ),
        (
            "            || { echo \"::error::codegen_units",
            "            || true || { echo \"::error::codegen_units",
        ),
        (
            "nor the word \\`manifest\\`\" >&2; exit 1; }",
            "nor the word \\`manifest\\`\" >&2; }",
        ),
    ] {
        refused(
            &planted(|t| t.replacen(from, to, 1)),
            "plan: no longer runs `[[ \"$CODEGEN_UNITS\" == manifest",
        );
    }
    // the word handed to `measure` unread, and a build that no longer follows the input
    refused(
        &planted(|t| {
            t.replacen(
                "          if [[ \"$units\" == manifest ]]; then units=\"\"; fi\n",
                "",
                1,
            )
        }),
        "counts: no longer runs `if [[ \"$units\" == manifest ]]",
    );
    refused(
        &planted(|t| {
            t.replacen(
                "          units=\"$CODEGEN_UNITS\"\n",
                "          units=1\n",
                1,
            )
        }),
        "counts: no longer runs `units=\"$CODEGEN_UNITS\"`",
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
                "          parts=/etc/apt/sources.list.d\n",
                "          echo \"${{ secrets.BSV_SCRIPT_CORPUS_TOKEN }}\"\n          parts=/etc/apt/sources.list.d\n",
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

/// The sentence of `RELEASING.md` step 4 that names the one reading holding a tag (#1348).
const STEP_4_READING: &str = "One reading holds a tag (#1348): the stage-1 counts of `speed-stage1.yml`, the last published release against the release's head.";

/// The step's other holds, each a phrase of its text: the base's script and its kind, a run of
/// every target, the three cases a row is read by (a row one side holds, a row not exact, every
/// other row by the rule's bounds), a stated row, and the timing comparisons that hold no tag.
const STEP_4_HOLDS: [(&str, &str); 16] = [
    (
        "save that the head's own tag is excepted",
        "the step does not say what differs from the semver job's baseline",
    ),
    (
        "with no `benches` input, so every bench target is counted: a release is never read from a run narrowed by `benches`",
        "the step does not count every bench target",
    ),
    (
        "(a) A row the release's head holds alone is new and a row the base holds alone is removed: neither is compared and neither holds the tag.",
        "the step does not set apart a row one side holds",
    ),
    (
        "so a run whose only finding is such rows is green and is read for every other row",
        "the step does not read the rest of a run that names a new or removed row",
    ),
    (
        "`NEW <row>` or `REMOVED <row>` in its output and under `new` and `removed` in `stage1.json`, never as a refusal",
        "the step does not say how the script names a new or removed row",
    ),
    (
        "a bench target that B's manifest no longer declares is not counted at all (the plan reads B's manifest), so the script names none of its rows: its rows are the removed list, named by the reader from A's run or A's bench list",
        "the step does not say how a removed bench target's rows are named",
    ),
    (
        "the release's changelog entry names both lists when they are not empty",
        "the step does not name the new and removed rows in the entry",
    ),
    (
        "(b) A row whose counts are not exact on the run (a side's own two runs, or A and A', disagree) is read once more by the run's own repeat",
        "the step does not read a row not exact once more",
    ),
    (
        "a row not exact on both runs is judged for that release by the timing record of the dispatch of `bench.yml` above for that row alone, slower only past that record's own bounds in both of its attempts",
        "the step does not judge a row not exact on both runs by the timing",
    ),
    (
        "the entry names it as read by the timing",
        "the step does not name a row read by the timing",
    ),
    (
        "(c) Every other row is read by the counts",
        "the step does not read every other row by the counts",
    ),
    (
        "python3 -B .github/scripts/published_base.py --head <the release's commit>",
        "the base is not named by published_base.py",
    ),
    (
        "a row is slower when its instructions rise by more than 1 percent and by more than 50 instructions, or its heap blocks or bytes rise at all",
        "the step does not state the rule's bounds",
    ),
    (
        "No row may be slower unless the release's changelog entry states it",
        "the step does not hold a slower row unless the changelog states it",
    ),
    (
        "are the record and hold no tag, whatever their colour",
        "the step does not say bench.yml's timing comparisons hold no tag",
    ),
    (
        "never a gate of a release",
        "the step does not say the quiet host's timing is no gate",
    ),
];

/// What step 4 said until #1348: `bench.yml`'s A/B as the gate, against the newest `v*` tag; and
/// what it said before the three cases: a row not exact dispatched again for ever, and a parity
/// with the semver job's baseline it did not hold; and what it said until the script named a new
/// or removed row itself: such a row a refusal of the run.
const STEP_4_OLD: [(&str, &str); 5] = [
    (
        "The run names each such row as a refusal",
        "still names a new or removed row as a refusal",
    ),
    (
        "Its `Benchmark Regression Check` is the gate",
        "still reads the timing A/B as a gate",
    ),
    (
        "against the newest `v*` tag before it",
        "still reads the timing A/B as a gate",
    ),
    (
        "is no reading of that row and is dispatched again",
        "still holds a row not exact for ever",
    ),
    (
        "as `release-checks.yml`'s `semver` reads its baseline, so",
        "still claims the semver job's baseline whole",
    ),
];

/// What step 14 says of a slowdown and a claim (#1348): the counts decide them, as step 4 says,
/// and no machine does; and the sentence it said until then, the quiet host deciding.
const STEP_14_COUNTS: &str = "a claim or a loss of speed is decided by those counts";
const STEP_14_OLD: &str = "a claim or a loss of speed is decided on the quiet host";

/// Every way the text of `RELEASING.md` departs from step 4's one reading.
fn step_4_refusals(releasing: &str) -> Vec<String> {
    let Some(step) = releasing.lines().find(|l| l.starts_with("4. ")) else {
        return vec!["RELEASING.md has no step 4".into()];
    };
    let mut errors = Vec::new();
    if !step.contains(STEP_4_READING) {
        errors.push(format!(
            "step 4 does not name its one reading: {STEP_4_READING}"
        ));
    }
    for (phrase, why) in STEP_4_HOLDS {
        if !step.contains(phrase) {
            errors.push(format!("{why}: `{phrase}`"));
        }
    }
    for (phrase, why) in STEP_4_OLD {
        if step.contains(phrase) {
            errors.push(format!("step 4 {why}: `{phrase}`"));
        }
    }
    if step.contains("-f benches") {
        errors.push("step 4 narrows a release's run by `benches`".into());
    }
    // one unit and nothing else: no other number, not the word for the manifest's build, and
    // not an empty value, which a dispatch is given the default for and a reader is not
    let given = |rest: &str| -> String { rest.chars().take_while(char::is_ascii_digit).collect() };
    if step
        .split("codegen_units=")
        .skip(1)
        .any(|rest| given(rest) != "1")
    {
        errors.push("step 4 builds a release's run with another codegen-unit setting".into());
    }
    if !releasing.contains(STEP_14_COUNTS) {
        errors.push(format!(
            "step 14 does not say the counts decide a slowdown or a claim: `{STEP_14_COUNTS}`"
        ));
    }
    if releasing.contains(STEP_14_OLD) {
        errors.push(format!(
            "step 14 still decides a claim on the quiet host: `{STEP_14_OLD}`"
        ));
    }
    errors
}

/// `RELEASING.md` step 4 names one reading as the one that holds a tag: the stage-1 counts of the
/// last published release against the release's head (#1348), and `bench.yml`'s timing
/// comparisons hold none. Each phrase is refused when taken out, and the step's text before
/// #1348 is refused.
#[test]
fn releasing_step_4_holds_a_tag_by_the_counts_against_the_last_published_release_1348() {
    let releasing = fs::read_to_string(root().join("RELEASING.md"))
        .expect("RELEASING.md")
        .replace("\r\n", "\n");
    assert_eq!(step_4_refusals(&releasing), Vec::<String>::new());
    let mut planted = vec![(STEP_4_READING, "does not name its one reading")];
    planted.extend(STEP_4_HOLDS.iter().map(|(phrase, why)| (*phrase, *why)));
    for (phrase, needle) in planted {
        assert!(releasing.contains(phrase), "the plant's anchor: {phrase}");
        refused(&step_4_refusals(&releasing.replacen(phrase, "", 1)), needle);
    }
    let old = releasing.replacen(
        STEP_4_READING,
        "Its `Benchmark Regression Check` is the gate, an A/B of the line's tip against the newest `v*` tag before it measured on one runner.",
        1,
    );
    refused(
        &step_4_refusals(&old),
        "still reads the timing A/B as a gate",
    );
    for (phrase, needle) in [
        (
            "Any other refusal of the run",
            "A row whose counts are not exact on the run is no reading of that row and is dispatched again; any other refusal of the run",
        ),
        (
            "save that the head's own tag is excepted",
            "as `release-checks.yml`'s `semver` reads its baseline, so a tag",
        ),
        (
            "with no `benches` input",
            "-f benches='<target>' with no `benches` input",
        ),
        (
            "The script names each such row, `NEW <row>`",
            "The run names each such row as a refusal (`<row>: not read on ...`), The script names each such row, `NEW <row>`",
        ),
    ] {
        let planted = releasing.replacen(phrase, needle, 1);
        assert_ne!(planted, releasing, "the plant's anchor: {phrase}");
        refused(&step_4_refusals(&planted), "step 4 ");
    }
    refused(
        &step_4_refusals(&releasing.replacen(
            "-f head=<the release's commit>`",
            "-f head=<the release's commit> -f benches='script_bench'`",
            1,
        )),
        "narrows a release's run",
    );
    let with_setting = |setting: &str| {
        let planted = releasing.replacen(
            "-f head=<the release's commit>`",
            &format!("-f head=<the release's commit> {setting}`"),
            1,
        );
        assert!(planted.contains(setting), "the plant's anchor: {setting}");
        planted
    };
    for setting in [
        "-f codegen_units=16",
        "-f codegen_units=",
        "-f codegen_units=manifest",
        "--field codegen_units=2",
    ] {
        refused(
            &step_4_refusals(&with_setting(setting)),
            "another codegen-unit setting",
        );
    }
    // the default said out loud is taken: the guard refuses a setting, not the input's name
    assert_eq!(
        step_4_refusals(&with_setting("-f codegen_units=1")),
        Vec::<String>::new()
    );
    refused(
        &step_4_refusals(&releasing.replacen(STEP_14_COUNTS, STEP_14_OLD, 1)),
        "step 14 still decides a claim on the quiet host",
    );
    refused(
        &step_4_refusals(&releasing.replacen(STEP_14_COUNTS, "", 1)),
        "step 14 does not say the counts decide",
    );
    refused(
        &step_4_refusals("1. A step.\n2. Another.\n"),
        "has no step 4",
    );
}

/// The section of `benches/README.md` that maps each bench target to the subtrees of `src/` it
/// can reach (#1348).
const MAP_HEADING: &str = "## Which benches reach which modules (#1348)";

/// The bench targets `Cargo.toml` declares, in its order.
fn bench_targets(manifest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_bench = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_bench = line == "[[bench]]";
        } else if in_bench {
            if let Some(name) = line.strip_prefix("name = \"") {
                out.push(name.trim_end_matches('"').to_string());
            }
        }
    }
    out
}

/// The top-level modules of `src/`: each folder and each `.rs` file but `lib.rs`, by name.
fn top_modules(src: &std::path::Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(src)
        .expect("src")
        .filter_map(|entry| {
            let entry = entry.expect("an entry of src");
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_dir() {
                Some(name)
            } else {
                name.strip_suffix(".rs")
                    .filter(|stem| *stem != "lib")
                    .map(str::to_string)
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The text inside each pair of backticks of `text`.
fn ticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// A backticked name of the map as a module of `src/`: `src/x/`, `src/x.rs`, `x.rs` or `x`.
fn as_module(token: &str) -> &str {
    let token = token.strip_prefix("src/").unwrap_or(token);
    let token = token.strip_suffix('/').unwrap_or(token);
    token.strip_suffix(".rs").unwrap_or(token)
}

/// Every way the bench map departs from the tree: a target of `Cargo.toml` with no row (or with
/// two), a row naming no target, a path or subtree that does not exist, and a top-level module of
/// `src/` the section does not name (in a row, under every module, or as unreached).
fn map_refusals(readme: &str, manifest: &str, src: &std::path::Path) -> Vec<String> {
    let Some(start) = readme.find(MAP_HEADING) else {
        return vec![format!("benches/README.md has no section `{MAP_HEADING}`")];
    };
    let rest = &readme[start + MAP_HEADING.len()..];
    let end = rest.find("\n| bench |").unwrap_or(rest.len());
    let section = &rest[..end];
    let mut errors = Vec::new();
    let mut rows: Vec<(Vec<&str>, Vec<&str>)> = Vec::new();
    for line in section.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').collect();
        if cells.len() < 4 {
            errors.push(format!("a row of the map has no two cells: {line}"));
            continue;
        }
        rows.push((ticked(cells[1]), ticked(cells[2])));
    }
    let targets = bench_targets(manifest);
    for target in &targets {
        let count = rows
            .iter()
            .filter(|(names, _)| names.contains(&target.as_str()))
            .count();
        if count != 1 {
            errors.push(format!(
                "the bench target `{target}` has {count} rows in the map, not one"
            ));
        }
    }
    // A name exists when `src/` holds its folder or its file; a file's name written with a `*`
    // (a row that names paths below a subtree, `numbers_mib`'s) when a file of its folder
    // matches it, the `*` any run of characters.
    let exists = |module: &str| match module.rsplit_once('/') {
        Some((folder, name)) if name.contains('*') => {
            let (opens, ends) = name.split_once('*').unwrap_or((name, ""));
            fs::read_dir(src.join(folder)).is_ok_and(|entries| {
                entries.flatten().any(|entry| {
                    let file = entry.file_name().to_string_lossy().into_owned();
                    file.strip_suffix(".rs").is_some_and(|stem| {
                        stem.len() >= opens.len() + ends.len()
                            && stem.starts_with(opens)
                            && stem.ends_with(ends)
                    })
                })
            })
        }
        _ => src.join(module).is_dir() || src.join(format!("{module}.rs")).is_file(),
    };
    for (names, subtrees) in &rows {
        for name in names {
            if !targets.iter().any(|t| t == name) {
                errors.push(format!(
                    "the map names `{name}`, no bench target of Cargo.toml"
                ));
            }
        }
        for subtree in subtrees {
            if !exists(as_module(subtree)) {
                errors.push(format!(
                    "the map names the subtree `{subtree}`, which src/ does not hold"
                ));
            }
        }
    }
    let mut named: Vec<&str> = Vec::new();
    for token in ticked(section) {
        if token.contains(' ') || token.contains('<') || token.contains(':') {
            continue;
        }
        if (token.starts_with("src/")
            || (!token.contains('/')
                && std::path::Path::new(token)
                    .extension()
                    .is_some_and(|ext| ext == "rs")))
            && !exists(as_module(token))
        {
            errors.push(format!("the map names `{token}`, which src/ does not hold"));
        }
        if token.starts_with("src/") || !token.contains('/') {
            named.push(as_module(token));
        }
    }
    for module in top_modules(src) {
        if !named.contains(&module.as_str()) {
            errors.push(format!(
                "the top-level module `{module}` of src/ is named nowhere in the map (a row, under every module, or as unreached)"
            ));
        }
    }
    errors
}

/// The bench map of `benches/README.md` is held to the tree (#1348): every bench target of
/// `Cargo.toml` has one row, every path and subtree it names exists (a path below a subtree and a
/// file's name written with a `*` among them), and every top-level module of `src/` is named, a
/// module no row names standing as unreached. Each is refused on a plant.
#[test]
fn the_bench_map_names_every_target_and_every_module_1348() {
    let readme = fs::read_to_string(root().join("benches/README.md"))
        .expect("benches/README.md")
        .replace("\r\n", "\n");
    let manifest = fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml");
    let src = root().join("src");
    assert_eq!(map_refusals(&readme, &manifest, &src), Vec::<String>::new());
    let row = "| `wire_codec` | `wallet`, `transaction`, `script`, `block`, `primitives` | `tests/fixtures/wire/` |\n";
    assert!(readme.contains(row), "the plant's anchor: {row}");
    refused(
        &map_refusals(&readme.replacen(row, "", 1), &manifest, &src),
        "`wire_codec` has 0 rows",
    );
    refused(
        &map_refusals(
            &readme.replacen("`compat`, `totp`,", "`compat`,", 1),
            &manifest,
            &src,
        ),
        "the top-level module `totp`",
    );
    refused(
        &map_refusals(
            &readme.replacen("`src/outward_client.rs`", "`src/outbound_client.rs`", 1),
            &manifest,
            &src,
        ),
        "`src/outbound_client.rs`, which src/ does not hold",
    );
    refused(
        &map_refusals(
            &readme.replacen("| `wallet`, `transaction`", "| `wallets`, `transaction`", 1),
            &manifest,
            &src,
        ),
        "the subtree `wallets`",
    );
    // A row that names paths: a pattern no file matches, and a folder `src/` does not hold.
    refused(
        &map_refusals(
            &readme.replacen(
                "| `src/primitives/bignum*.rs`,",
                "| `src/primitives/bigint*.rs`,",
                1,
            ),
            &manifest,
            &src,
        ),
        "the subtree `src/primitives/bigint*.rs`",
    );
    refused(
        &map_refusals(
            &readme.replacen(
                ", `src/primitives/number/` |",
                ", `src/primitives/numbers/` |",
                1,
            ),
            &manifest,
            &src,
        ),
        "the subtree `src/primitives/numbers/`",
    );
    refused(
        &map_refusals(
            &readme,
            &format!("{manifest}\n[[bench]]\nname = \"new_bench\"\n"),
            &src,
        ),
        "`new_bench` has 0 rows",
    );
    refused(
        &map_refusals(
            &readme.replacen(MAP_HEADING, "## The map", 1),
            &manifest,
            &src,
        ),
        "has no section",
    );
}

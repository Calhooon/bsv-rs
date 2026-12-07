//! Every wasm32 slice's size record is made and kept (#96): `features.yml` measures each slice of
//! `docs/wasm-budgets.json`, then measures what a Worker reaches through the probe of
//! `tools/wasm-probe/`, then uploads both files the two steps write.
//!
//! The seven cells of the `wasm32-slices` matrix share that job's steps, so the job is held: its
//! measure step, its probe step and its upload of `wasm-sizes.json` and `wasm-attribution.json`,
//! in that order and with no condition on any of them. The combined slice is held the same way
//! in the job `wasm32-combined-sizes`, beside the probe's build test. The matrix's cells and the
//! combined slice together are every slice of the file.

use std::path::Path;

const SLICES_JOB: &str = "wasm32-slices";
const COMBINED_JOB: &str = "wasm32-combined-sizes";
const SIZES: &str = "wasm-sizes/wasm-sizes.json";
const ATTRIBUTION: &str = "wasm-sizes/wasm-attribution.json";

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A job's text: its key line to the next key at the jobs' indent.
fn job<'a>(workflow: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("\n  {name}:\n");
    let start = workflow.find(&key)? + 1;
    let rest = &workflow[start + key.len() - 1..];
    let mut end = rest.len();
    let mut at = 0;
    for line in rest.split_inclusive('\n') {
        let indented_two = line.starts_with("  ") && !line.starts_with("   ");
        if indented_two && !line.trim_start().starts_with('#') && line.trim_end().ends_with(':') {
            end = at;
            break;
        }
        at += line.len();
    }
    Some(&workflow[start..start + key.len() - 1 + end])
}

/// A job's steps, each its text from its `- ` line to the next.
fn steps(job: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    let mut at = 0;
    for line in job.split_inclusive('\n') {
        if line.starts_with("      - ") {
            if let Some(s) = start {
                out.push(&job[s..at]);
            }
            start = Some(at);
        }
        at += line.len();
    }
    if let Some(s) = start {
        out.push(&job[s..]);
    }
    out
}

/// The matrix's cells of the slices job, as its `consumer:` line lists them.
fn cells(job: &str) -> Vec<String> {
    job.lines()
        .find_map(|l| l.trim().strip_prefix("consumer: ["))
        .and_then(|l| l.strip_suffix(']'))
        .map(|l| l.split(',').map(|c| c.trim().to_string()).collect())
        .unwrap_or_default()
}

/// The slices `docs/wasm-budgets.json` names.
fn budget_names(budgets: &str) -> Vec<String> {
    let value: serde_json::Value = serde_json::from_str(budgets).expect("the budgets parse");
    value["slices"]
        .as_array()
        .expect("a slices list")
        .iter()
        .map(|s| s["name"].as_str().expect("a name").to_string())
        .collect()
}

/// What one job must hold: a step running each command, in order, the last an upload of both
/// files under `artifact`, none of them conditional.
fn job_errors(job_name: &str, job: &str, commands: &[&str], artifact: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for line in job.lines() {
        let t = line.trim_start();
        if line.starts_with("    ")
            && !line.starts_with("     ")
            && (t.starts_with("if:") || t.starts_with("continue-on-error:"))
        {
            errors.push(format!("{job_name}: the job carries `{t}`"));
        }
    }
    let steps = steps(job);
    let mut last = None;
    for command in commands {
        match steps.iter().position(|s| s.contains(command)) {
            None => errors.push(format!("{job_name}: no step runs `{command}`")),
            Some(i) => {
                if last.is_some_and(|l| i <= l) {
                    errors.push(format!(
                        "{job_name}: `{command}` runs before the step it follows"
                    ));
                }
                last = Some(i);
            }
        }
    }
    let upload = steps.iter().position(|s| {
        s.contains("uses: actions/upload-artifact@") && s.contains(&format!("name: {artifact}\n"))
    });
    match upload {
        None => errors.push(format!("{job_name}: no step uploads `{artifact}`")),
        Some(i) => {
            if last.is_some_and(|l| i <= l) {
                errors.push(format!("{job_name}: the upload runs before the size steps"));
            }
            let paths: Vec<&str> = steps[i]
                .lines()
                .skip_while(|l| l.trim() != "path: |")
                .skip(1)
                .take_while(|l| l.starts_with("            "))
                .map(str::trim)
                .collect();
            for file in [SIZES, ATTRIBUTION] {
                if !paths.contains(&file) {
                    errors.push(format!("{job_name}: the upload's paths lack `{file}`"));
                }
            }
            if !steps[i].contains("if-no-files-found: error") {
                errors.push(format!("{job_name}: the upload lets a missing file pass"));
            }
        }
    }
    for step in &steps {
        let held = commands.iter().any(|c| step.contains(c))
            || step.contains(&format!("name: {artifact}\n"));
        if held
            && step.lines().any(|l| {
                let t = l.trim_start();
                t.starts_with("if:") || t.starts_with("continue-on-error:")
            })
        {
            errors.push(format!(
                "{job_name}: a size step is conditional or may fail unseen"
            ));
        }
    }
    errors
}

fn workflow_errors(workflow: &str, budgets: &str) -> Vec<String> {
    let mut errors = Vec::new();
    match job(workflow, SLICES_JOB) {
        None => errors.push(format!("no job `{SLICES_JOB}`")),
        Some(j) => {
            if !j.contains("      SLICE_NAME: ${{ matrix.consumer }}\n") {
                errors.push(format!("{SLICES_JOB}: SLICE_NAME is not the cell's name"));
            }
            errors.extend(job_errors(
                SLICES_JOB,
                j,
                &[
                    &format!("python3 -B .github/scripts/wasm_sizes.py measure \"$SLICE_NAME\" --out {SIZES}\n"),
                    &format!("python3 -B .github/scripts/wasm_sizes.py probe \"$SLICE_NAME\" --out {SIZES} --attribution {ATTRIBUTION}\n"),
                ],
                "wasm-sizes-${{ matrix.consumer }}",
            ));
            let mut named = cells(j);
            named.push("combined".to_string());
            named.sort();
            let mut listed = budget_names(budgets);
            listed.sort();
            if named != listed {
                errors.push(format!(
                    "the cells and `combined` are {named:?}, the file's slices {listed:?}"
                ));
            }
        }
    }
    match job(workflow, COMBINED_JOB) {
        None => errors.push(format!("no job `{COMBINED_JOB}`")),
        Some(j) => errors.extend(job_errors(
            COMBINED_JOB,
            j,
            &[
                "cargo test --manifest-path tools/wasm-probe/Cargo.toml --features \"block,transaction,wallet,auth,overlay,socketio\"\n",
                &format!("python3 -B .github/scripts/wasm_sizes.py measure combined --out {SIZES}\n"),
                &format!("python3 -B .github/scripts/wasm_sizes.py probe combined --out {SIZES} --attribution {ATTRIBUTION}\n"),
            ],
            "wasm-sizes-combined",
        )),
    }
    errors
}

#[test]
fn every_slice_is_measured_probed_and_uploaded_whole() {
    let errors = workflow_errors(
        &read(".github/workflows/features.yml"),
        &read("docs/wasm-budgets.json"),
    );
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn a_size_step_dropped_or_changed_on_a_planted_copy_is_refused() {
    let workflow = read(".github/workflows/features.yml");
    let budgets = read("docs/wasm-budgets.json");
    let mut planted = 0;
    for job_name in [SLICES_JOB, COMBINED_JOB] {
        let j = job(&workflow, job_name).expect("the job");
        for step in steps(j) {
            let size_step = step.contains("wasm_sizes.py measure")
                || step.contains("wasm_sizes.py probe")
                || step.contains("cargo test --manifest-path tools/wasm-probe")
                || step.contains("upload-artifact");
            if !size_step {
                continue;
            }
            planted += 1;
            let dropped = workflow.replacen(step, "", 1);
            assert!(
                !workflow_errors(&dropped, &budgets).is_empty(),
                "{job_name}: dropped unnoticed:\n{step}"
            );
            let conditional =
                workflow.replacen(step, &step.replacen("\n", "\n        if: false\n", 1), 1);
            assert!(
                !workflow_errors(&conditional, &budgets).is_empty(),
                "{job_name}: made conditional unnoticed:\n{step}"
            );
            let tolerated = workflow.replacen(
                step,
                &step.replacen("\n", "\n        continue-on-error: true\n", 1),
                1,
            );
            assert!(
                !workflow_errors(&tolerated, &budgets).is_empty(),
                "{job_name}: continue-on-error unnoticed:\n{step}"
            );
        }
        for file in [SIZES, ATTRIBUTION] {
            let upload = steps(j)
                .into_iter()
                .find(|s| s.contains("upload-artifact"))
                .expect("an upload");
            let narrowed = workflow.replacen(
                upload,
                &upload.replacen(&format!("            {file}\n"), "", 1),
                1,
            );
            assert!(
                !workflow_errors(&narrowed, &budgets).is_empty(),
                "{job_name}: the upload without {file} unnoticed"
            );
        }
    }
    assert_eq!(
        planted, 7,
        "three size steps of the slices job and four of the combined job"
    );
    let swapped = workflow.replacen(
        "python3 -B .github/scripts/wasm_sizes.py probe \"$SLICE_NAME\"",
        "python3 -B .github/scripts/wasm_sizes.py probe chaintracks",
        1,
    );
    assert!(
        !workflow_errors(&swapped, &budgets).is_empty(),
        "a cell probing another slice unnoticed"
    );
}

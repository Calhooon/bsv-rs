//! Every wasm32 slice's size record is made and kept (#96): `features.yml` measures each slice of
//! `docs/wasm-budgets.json`, then measures what a Worker reaches through the probe of
//! `tools/wasm-probe/`, then uploads both files the two steps write, then holds the probe's size
//! to the slice's ceiling in that file (#1353).
//!
//! The seven cells of the `wasm32-slices` matrix share that job's steps, so the job is held: its
//! measure step, its probe step, its upload of `wasm-sizes.json` and `wasm-attribution.json` and
//! its check against the ceiling, in that order and with no condition on any of them; and the
//! matrix is `fail-fast: false`, since a raise of the ceilings takes every cell's figure from
//! one run, so a red cell must not cancel the others. The combined slice is held the same way
//! in the job `wasm32-combined-sizes`, beside the probe's build test. The matrix's cells and the
//! combined slice together are every slice of the file.
//!
//! What `bench.yml`'s scoreboard makes of those sizes is held too (#1352): its repository
//! records name `docs/wasm-budgets.json` under `wasm_sizes`, so its wasm32 cell is read on every
//! run, and its input from a run's own artifacts is the `wasm-sizes.json` of the uploads above;
//! on a tag, `release.yml`'s `bench` needs `features`, so the scoreboard reads that run's sizes.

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

/// What one job must hold: a step running each command, in order, then an upload of both files
/// under `artifact`, then the check of the ceiling, none of them conditional. The one condition
/// the job itself may carry is the dispatch's selection of it by its own id
/// (`arch_features_jobs_input.rs`), which a tag's call and the weekly run always meet.
fn job_errors(
    job_name: &str,
    job: &str,
    commands: &[&str],
    artifact: &str,
    check: &str,
) -> Vec<String> {
    let mut errors = Vec::new();
    for line in job.lines() {
        let t = line.trim_start();
        if line.starts_with("    ")
            && !line.starts_with("     ")
            && (t.starts_with("if:") || t.starts_with("continue-on-error:"))
            && t != format!("if: contains(fromJSON(needs.select.outputs.jobs), '{job_name}')")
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
            match steps.iter().position(|s| s.contains(check)) {
                None => errors.push(format!("{job_name}: no step runs `{check}`")),
                Some(c) if c <= i => errors.push(format!(
                    "{job_name}: the check of the ceiling runs before the upload"
                )),
                Some(_) => {}
            }
        }
    }
    for step in &steps {
        let held = commands.iter().any(|c| step.contains(c))
            || step.contains(check)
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
            if !j.contains("\n      fail-fast: false\n") {
                errors.push(format!(
                    "{SLICES_JOB}: a red cell may cancel the others before their upload; a raise needs every slice of one run"
                ));
            }
            errors.extend(job_errors(
                SLICES_JOB,
                j,
                &[
                    &format!("python3 -B .github/scripts/wasm_sizes.py measure \"$SLICE_NAME\" --out {SIZES}\n"),
                    &format!("python3 -B .github/scripts/wasm_sizes.py probe \"$SLICE_NAME\" --out {SIZES} --attribution {ATTRIBUTION}\n"),
                ],
                "wasm-sizes-${{ matrix.consumer }}",
                &format!("python3 -B .github/scripts/wasm_sizes.py check \"$SLICE_NAME\" --sizes {SIZES} --attribution {ATTRIBUTION}\n"),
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
            &format!("python3 -B .github/scripts/wasm_sizes.py check combined --sizes {SIZES} --attribution {ATTRIBUTION}\n"),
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
                || step.contains("wasm_sizes.py check")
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
                workflow.replacen(step, &step.replacen('\n', "\n        if: false\n", 1), 1);
            assert!(
                !workflow_errors(&conditional, &budgets).is_empty(),
                "{job_name}: made conditional unnoticed:\n{step}"
            );
            let tolerated = workflow.replacen(
                step,
                &step.replacen('\n', "\n        continue-on-error: true\n", 1),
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
        planted, 9,
        "four size steps of the slices job and five of the combined job"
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
    let checks_another = workflow.replacen(
        "python3 -B .github/scripts/wasm_sizes.py check \"$SLICE_NAME\"",
        "python3 -B .github/scripts/wasm_sizes.py check chaintracks",
        1,
    );
    assert_ne!(checks_another, workflow, "the plant found no check step");
    assert!(
        !workflow_errors(&checks_another, &budgets).is_empty(),
        "a cell checking another slice's ceiling unnoticed"
    );
    let fast = workflow.replacen("fail-fast: false", "fail-fast: true", 1);
    assert_ne!(fast, workflow, "the plant found no fail-fast line");
    assert!(
        !workflow_errors(&fast, &budgets).is_empty(),
        "a matrix that cancels its cells unnoticed"
    );
    let unset = workflow.replacen("      fail-fast: false\n", "", 1);
    assert_ne!(unset, workflow, "the plant found no fail-fast line");
    assert!(
        !workflow_errors(&unset, &budgets).is_empty(),
        "a matrix left to the default, which cancels its cells, unnoticed"
    );
}

#[test]
fn the_check_of_the_ceiling_before_the_upload_is_refused() {
    let workflow = read(".github/workflows/features.yml");
    let budgets = read("docs/wasm-budgets.json");
    for job_name in [SLICES_JOB, COMBINED_JOB] {
        let j = job(&workflow, job_name).expect("the job");
        let all = steps(j);
        let upload = all
            .iter()
            .find(|s| s.contains("upload-artifact"))
            .expect("an upload");
        let check = all
            .iter()
            .find(|s| s.contains("wasm_sizes.py check"))
            .expect("a check");
        let moved =
            workflow
                .replacen(check, "", 1)
                .replacen(upload, &format!("{check}{upload}"), 1);
        let errors = workflow_errors(&moved, &budgets);
        assert!(
            errors
                .iter()
                .any(|e| e.contains("the check of the ceiling runs before the upload")),
            "{job_name}: {errors:?}"
        );
    }
}

/// The record the scoreboard reads for its wasm32 cell, beside `benches/baseline.json` and
/// `docs/ratchets/tree.json` (#1352).
const WASM_BASELINE: &str = "(\"wasm_sizes\", \"docs/wasm-budgets.json\")";

/// What keeps the scoreboard's wasm32 cell read on every run of `bench.yml` (#1352): its
/// repository records name `docs/wasm-budgets.json` under `wasm_sizes`, and the input it reads
/// from a run's own artifacts is the `wasm-sizes.json` of an artifact whose name holds `wasm`,
/// the file and the stem of the uploads above.
fn scoreboard_errors(bench: &str, features: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(board) = job(bench, "scoreboard") else {
        return vec!["bench.yml: no job `scoreboard`".to_owned()];
    };
    let code: Vec<&str> = board
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    if code
        .iter()
        .filter(|l| l.trim().starts_with("baselines ="))
        .count()
        != 1
    {
        errors.push("the scoreboard: `baselines` is not assigned once".to_owned());
    }
    // the first list of the statement, the one that names every repository record
    let first = code
        .iter()
        .find_map(|l| l.trim().strip_prefix("baselines = ["))
        .and_then(|rest| rest.split(']').next());
    match first {
        None => errors.push("the scoreboard: no `baselines = [...]` list".to_owned()),
        Some(list) if !list.contains(WASM_BASELINE) => errors.push(format!(
            "the scoreboard's repository records lack {WASM_BASELINE}: its wasm32 cell reads `not yet measured` on a run without the size artifacts"
        )),
        Some(_) => {}
    }
    if !code
        .iter()
        .any(|l| l.trim() == "for key, filename in baselines:")
        || !code
            .iter()
            .any(|l| l.trim() == "\"kind\": \"repository_baseline\",")
    {
        errors.push("the scoreboard does not record its repository records".to_owned());
    }
    let file = SIZES.rsplit('/').next().unwrap_or(SIZES);
    let row = format!("\"wasm_sizes\": (\"wasm32 (#80/#96)\", (\"wasm\",), (\"{file}\",)),");
    if !code.iter().any(|l| l.trim() == row) {
        errors.push(format!(
            "the scoreboard's `wasm_sizes` input is not read from `{file}` under the stem `wasm`"
        ));
    }
    if !code
        .iter()
        .any(|l| l.trim().starts_with("pattern: ") && l.contains("*wasm*"))
    {
        errors.push("the scoreboard does not download the `*wasm*` artifacts".to_owned());
    }
    for (job_name, artifact) in [
        (SLICES_JOB, "wasm-sizes-${{ matrix.consumer }}"),
        (COMBINED_JOB, "wasm-sizes-combined"),
    ] {
        let named = job(features, job_name)
            .is_some_and(|j| j.contains(&format!("          name: {artifact}\n")));
        if !named || !artifact.contains("wasm") {
            errors.push(format!(
                "features.yml: `{job_name}` uploads no `{artifact}` the scoreboard's `*wasm*` reads"
            ));
        }
    }
    errors
}

/// What makes a tag's scoreboard read that run's own sizes (#1352): `release.yml`'s `bench`
/// calls `bench.yml` after the job that calls `features.yml`, and still after `version`.
fn tag_bench_errors(release: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let needs: Vec<String> = job(release, "bench")
        .and_then(|j| j.lines().find_map(|l| l.strip_prefix("    needs:")))
        .map(|list| {
            list.trim()
                .trim_matches(|c| c == '[' || c == ']')
                .split(',')
                .map(|n| n.trim().to_owned())
                .collect()
        })
        .unwrap_or_default();
    if job(release, "bench").is_some_and(|j| j.lines().any(|l| l.starts_with("    if:"))) {
        errors.push(
            "release.yml: `bench` carries a condition, so a tag may run no scoreboard".to_owned(),
        );
    }
    for wanted in ["version", "features"] {
        if !needs.iter().any(|n| n == wanted) {
            errors.push(format!(
                "release.yml: `bench` does not name `{wanted}` in its `needs:` ({needs:?})"
            ));
        }
    }
    for (job_name, called) in [("bench", "bench.yml"), ("features", "features.yml")] {
        let calls = job(release, job_name).is_some_and(|j| {
            j.lines()
                .any(|l| l.starts_with(&format!("    uses: ./.github/workflows/{called} ")))
        });
        if !calls {
            errors.push(format!(
                "release.yml: job `{job_name}` does not call `{called}`"
            ));
        }
    }
    errors
}

#[test]
fn the_scoreboard_reads_the_size_record_beside_the_other_records_1352() {
    let bench = read(".github/workflows/bench.yml");
    let features = read(".github/workflows/features.yml");
    let errors = scoreboard_errors(&bench, &features);
    assert!(errors.is_empty(), "{errors:#?}");
    // the record it names is there and is the slices' file
    assert_ne!(
        budget_names(&read("docs/wasm-budgets.json")),
        <[std::string::String; 0]>::default()
    );

    let with_record = format!(", {WASM_BASELINE}");
    let plants = [
        // the form before #1352
        bench.replacen(&with_record, "", 1),
        // the record kept in a comment only
        bench.replacen(&with_record, "", 1).replacen(
            "              baselines = [",
            &format!("              # {WASM_BASELINE}\n              baselines = ["),
            1,
        ),
        // another key, another file
        bench.replacen(WASM_BASELINE, "(\"wasm\", \"docs/wasm-budgets.json\")", 1),
        bench.replacen(
            WASM_BASELINE,
            "(\"wasm_sizes\", \"docs/wasm-budget.json\")",
            1,
        ),
        // the input read from another file, or not downloaded
        bench.replacen("(\"wasm-sizes.json\",)", "(\"wasm-size.json\",)", 1),
        bench.replacen("*wasm*,", "", 1),
        // the list assigned again without the record
        bench.replacen(
            "              for key, filename in baselines:\n",
            "              baselines = [(\"benchmarks\", \"benches/baseline.json\")]\n              for key, filename in baselines:\n",
            1,
        ),
    ];
    for (i, planted) in plants.iter().enumerate() {
        assert_ne!(planted, &bench, "plant {i} found nothing to change");
        assert!(
            !scoreboard_errors(planted, &features).is_empty(),
            "plant {i} unnoticed"
        );
    }
    let renamed = features.replacen("name: wasm-sizes-combined\n", "name: sizes-combined\n", 1);
    assert_ne!(
        renamed, features,
        "the upload plant found nothing to change"
    );
    assert!(
        !scoreboard_errors(&bench, &renamed).is_empty(),
        "an upload the scoreboard's pattern misses unnoticed"
    );
}

#[test]
fn a_tags_bench_waits_for_the_slices_sizes_1352() {
    let release = read(".github/workflows/release.yml");
    let errors = tag_bench_errors(&release);
    assert!(errors.is_empty(), "{errors:#?}");

    let now = "    needs: [version, features]\n";
    let plants = [
        // the form before #1352
        release.replacen(now, "    needs: version\n", 1),
        release.replacen(now, "    needs: [version, msrv]\n", 1),
        release.replacen(now, "    needs: [features]\n", 1),
        // a job that waits, then runs on no tag
        release.replacen(now, &format!("{now}    if: false\n"), 1),
        // a `features` job that calls another workflow
        release.replacen(
            "    uses: ./.github/workflows/features.yml ",
            "    uses: ./.github/workflows/msrv.yml ",
            1,
        ),
    ];
    for (i, planted) in plants.iter().enumerate() {
        assert_ne!(planted, &release, "plant {i} found nothing to change");
        assert!(!tag_bench_errors(planted).is_empty(), "plant {i} unnoticed");
    }
}

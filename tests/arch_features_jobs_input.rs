//! `features.yml`'s `jobs` input and its build cache.
//!
//! A dispatch of `features.yml` takes `jobs`, a list of job ids: empty, every job runs; a list,
//! exactly the jobs it names; a name that is no job of the file, the run fails at its `select`
//! job before any other starts, so a misspelt dispatch never runs nothing and reads green. A
//! tag's call (release.yml passes no input, and the event of a called run is the tag's push) and
//! the weekly run (a dispatch with no field) run every job, whatever the input.
//!
//! The selection is held by running it: the `select` job's script is lifted out of the workflow
//! as it stands and run under `bash` with the job's own `KNOWN` list and a requested list, and
//! each job's `if:` is read against the list the script wrote; a job runs exactly when its
//! condition names its own id and that id is in the list. The script is a bash script, as the
//! runner runs it, so a test that runs it returns at once on Windows (where `bash` may be
//! another program) and says so; the Linux cell of the required set runs it on every pull
//! request. The rest is read at the string level: the trigger block, the guard on the event,
//! what release.yml and weekly.yml pass, and the cache step of every job (the action and its
//! pin as ci.yml's Test Suite uses it, a key of the job's own, saved from `main` alone, after
//! the lockfile is resolved and before the job's own build). Each rule is refused on a planted
//! copy. No network, no `gh`, no git.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const FEATURES: &str = ".github/workflows/features.yml";
const SELECT: &str = "select";
const ON: &str = "\non:\n  workflow_dispatch:\n    inputs:\n      jobs:\n        description: \"The jobs to run, by id, separated by commas or spaces (empty: every job)\"\n        required: false\n        default: \"\"\n        type: string\n  workflow_call:\n\n";
const REQUESTED: &str =
    "          REQUESTED: ${{ github.event_name == 'workflow_dispatch' && inputs.jobs || '' }}\n";
const SAVE_IF: &str = "          save-if: ${{ github.ref == 'refs/heads/main' }}\n";
const LOCKFILE: &str = "        run: test -f Cargo.lock || cargo generate-lockfile\n";
const TARGET: &str =
    "        run: echo \"CARGO_TARGET_DIR=$GITHUB_WORKSPACE/target\" >> \"$GITHUB_ENV\"\n";

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The workflow's jobs, in order: each id and its text from its key line to the next key at the
/// jobs' indent (a comment above a job stays with the job before it).
fn jobs(workflow: &str) -> Vec<(String, String)> {
    let body = workflow.split("\njobs:\n").nth(1).unwrap_or_default();
    let mut out: Vec<(String, String)> = Vec::new();
    for line in body.split_inclusive('\n') {
        let key = line
            .strip_prefix("  ")
            .filter(|r| !r.starts_with(' ') && !r.starts_with('#') && r.trim_end().ends_with(':'));
        match (key, out.last_mut()) {
            (Some(k), _) => out.push((k.trim_end().trim_end_matches(':').to_owned(), line.into())),
            (None, Some((_, text))) => text.push_str(line),
            (None, None) => {}
        }
    }
    out
}

/// A job's steps, each its text from its `- ` line to the next.
fn steps(job: &str) -> Vec<&str> {
    let mut starts: Vec<usize> = Vec::new();
    let mut at = 0;
    for line in job.split_inclusive('\n') {
        if line.starts_with("      - ") {
            starts.push(at);
        }
        at += line.len();
    }
    let ends = starts.iter().skip(1).copied().chain([job.len()]);
    starts.iter().zip(ends).map(|(s, e)| &job[*s..e]).collect()
}

/// The `select` job's script, as the runner gets it: the step's block with its indent removed.
fn script(select: &str) -> Option<String> {
    let block = select.split("        run: |\n").nth(1)?;
    let lines: Vec<&str> = block
        .lines()
        .take_while(|l| l.is_empty() || l.starts_with("          "))
        .map(|l| l.get(10..).unwrap_or_default())
        .collect();
    Some(lines.join("\n") + "\n")
}

/// The ids the `select` job's `KNOWN` names.
fn known(select: &str) -> Vec<String> {
    select
        .lines()
        .find_map(|l| l.strip_prefix("          KNOWN: "))
        .map(|l| l.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The id a job's condition selects it by, when its one job-level `if:` is the selection's form.
fn selected_by(job: &str) -> Option<&str> {
    let conditions: Vec<&str> = job
        .lines()
        .filter_map(|l| l.strip_prefix("    if: "))
        .collect();
    match conditions.as_slice() {
        [one] => one
            .strip_prefix("contains(fromJSON(needs.select.outputs.jobs), '")?
            .strip_suffix("')"),
        _ => None,
    }
}

/// What the run of `script` gives for `requested`: the list it wrote, or the error it printed.
fn run(script: &str, known: &[String], requested: &str) -> Result<Vec<String>, String> {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let output: PathBuf = std::env::temp_dir().join(format!(
        "bsv-rs-features-select-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&output, "").expect("the output file");
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .env("REQUESTED", requested)
        .env("KNOWN", known.join(" "))
        .env("GITHUB_OUTPUT", &output)
        .output()
        .expect("bash");
    let written = std::fs::read_to_string(&output).expect("the output file");
    std::fs::remove_file(&output).expect("the output file removed");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.status.success() {
        return Err(stdout);
    }
    let list = written
        .strip_prefix("jobs=[")
        .and_then(|l| l.strip_suffix("]\n"))
        .ok_or_else(|| format!("no list written: {written:?}"))?;
    Ok(list
        .split(',')
        .filter(|n| !n.is_empty())
        .map(|n| n.trim_matches('"').to_owned())
        .collect())
}

/// Every breach of the rules in `features` (with release.yml's and weekly.yml's texts beside
/// it and ci.yml's cache pin), the selection read as text.
fn text_errors(features: &str, release: &str, weekly: &str, ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !features.contains(ON) {
        errors.push(
            "the triggers are not a dispatch with the `jobs` input and a call with none".into(),
        );
    }
    let all = jobs(features);
    let Some((_, select)) = all.iter().find(|(id, _)| id == SELECT) else {
        errors.push("no `select` job".into());
        return errors;
    };
    if !select.contains(REQUESTED) {
        errors.push("the input is not read on a dispatch of this file alone".into());
    }
    if select.contains("    needs:") || select.contains("    if:") {
        errors.push("the `select` job is conditional".into());
    }
    let others: Vec<String> = all
        .iter()
        .map(|(id, _)| id.clone())
        .filter(|id| id != SELECT)
        .collect();
    if known(select) != others {
        errors.push(format!(
            "KNOWN is {:?}, the jobs but `select` {others:?}",
            known(select)
        ));
    }
    let pin = ci
        .lines()
        .find(|l| l.trim_start().starts_with("uses: Swatinem/rust-cache@"))
        .map_or("ci.yml has no rust-cache step", str::trim_start);
    for (id, job) in all.iter().filter(|(id, _)| id != SELECT) {
        if !job.contains("\n    needs: select\n") {
            errors.push(format!("{id}: does not need `select`"));
        }
        if selected_by(job) != Some(id.as_str()) {
            errors.push(format!(
                "{id}: its one condition is not its selection by its own id"
            ));
        }
        let all_steps = steps(job);
        let key = if id == "wasm32-slices" {
            "features-wasm32-${{ matrix.consumer }}".to_owned()
        } else {
            format!("features-{id}")
        };
        let cache = all_steps.iter().position(|s| s.contains(pin));
        let Some(cache) = cache else {
            errors.push(format!("{id}: no cache step at ci.yml's pin `{pin}`"));
            continue;
        };
        let step = all_steps[cache];
        for line in [
            &format!("          shared-key: {key}\n"),
            "          cache-bin: \"false\"\n",
            SAVE_IF,
        ] {
            if !step.contains(line) {
                errors.push(format!("{id}: the cache step lacks `{}`", line.trim()));
            }
        }
        if step.contains("    if:") || step.contains("continue-on-error") {
            errors.push(format!("{id}: the cache step is conditional"));
        }
        if !cache
            .checked_sub(1)
            .is_some_and(|i| all_steps[i].contains(LOCKFILE))
        {
            errors.push(format!(
                "{id}: the lockfile is not resolved just before the cache"
            ));
        }
        if !all_steps[..cache].iter().any(|s| s.contains(TARGET)) {
            errors.push(format!(
                "{id}: the build output is not where the cache keeps it"
            ));
        }
        if job.contains("RUNNER_TEMP/bsv-rs-") {
            errors.push(format!("{id}: the build output is outside the cache"));
        }
        let earliest_build = all_steps.iter().position(|s| {
            s.lines().any(|l| {
                let t = l.trim_start();
                (t.starts_with("cargo ")
                    || t.starts_with("run: cargo ")
                    || t.contains("wasm_sizes.py measure")
                    || t.contains("wasm_sizes.py probe"))
                    && !t.contains("generate-lockfile")
            })
        });
        if earliest_build.is_some_and(|b| b < cache) {
            errors.push(format!("{id}: a build runs before the cache is restored"));
        }
    }
    let call = release
        .split("\n  features:\n")
        .nth(1)
        .and_then(|j| j.split("\n\n").next())
        .unwrap_or_default();
    if !call.contains("uses: ./.github/workflows/features.yml") || call.contains("    with:") {
        errors.push("release.yml's call passes an input or calls another file".into());
    }
    let dispatch = weekly
        .lines()
        .find(|l| l.contains("gh workflow run features.yml"))
        .unwrap_or_default();
    if dispatch.is_empty()
        || [" -f", " -F", "--field", "--raw-field", "--json"]
            .iter()
            .any(|flag| dispatch.contains(flag))
    {
        errors.push(format!(
            "weekly.yml's dispatch passes a field or is gone: {dispatch:?}"
        ));
    }
    errors
}

/// Every breach of the selection as it runs: for each requested list, the jobs whose
/// condition holds against the script's list are exactly the ones asked (every job for an empty
/// or blank list), and an unknown name fails the script with no list.
fn run_errors(features: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let all = jobs(features);
    let Some((_, select)) = all.iter().find(|(id, _)| id == SELECT) else {
        return vec!["no `select` job".into()];
    };
    let Some(script) = script(select) else {
        return vec!["the `select` job has no script".into()];
    };
    let known = known(select);
    let others: Vec<&str> = all
        .iter()
        .map(|(id, _)| id.as_str())
        .filter(|id| *id != SELECT)
        .collect();
    let running = |list: &[String]| -> Vec<&str> {
        all.iter()
            .filter(|(id, _)| id != SELECT)
            .filter(|(_, job)| selected_by(job).is_some_and(|s| list.iter().any(|n| n == s)))
            .map(|(id, _)| id.as_str())
            .collect()
    };
    let mut cases: Vec<(String, Vec<&str>)> = vec![
        (String::new(), others.clone()),
        (" , \n".into(), others.clone()),
        (others.join(","), others.clone()),
    ];
    for id in &others {
        cases.push(((*id).to_owned(), vec![*id]));
        cases.push((format!(" {id},{id}\n"), vec![*id]));
    }
    cases.push((
        "tests-a8-read-in-place, tests-32-bit".into(),
        vec!["tests-32-bit", "tests-a8-read-in-place"],
    ));
    for (requested, expected) in cases {
        match run(&script, &known, &requested) {
            Err(e) => errors.push(format!("{requested:?}: the script failed: {e}")),
            Ok(list) => {
                let ran = running(&list);
                if ran != expected {
                    errors.push(format!("{requested:?}: ran {ran:?}, asked {expected:?}"));
                }
            }
        }
    }
    for unknown in [
        "tests-32bit",
        "tests-32-bit,wasm32",
        "*",
        "select",
        "features;true",
        "tests-32-bit\nbogus",
    ] {
        match run(&script, &known, unknown) {
            Ok(list) => errors.push(format!("{unknown:?}: accepted, ran {:?}", running(&list))),
            Err(e) if !e.starts_with("::error::") => {
                errors.push(format!("{unknown:?}: failed without an error line: {e:?}"));
            }
            Err(_) => {}
        }
    }
    errors
}

fn texts() -> (String, String, String, String) {
    (
        read(FEATURES),
        read(".github/workflows/release.yml"),
        read(".github/workflows/weekly.yml"),
        read(".github/workflows/ci.yml"),
    )
}

/// `bash` is the runner's; on Windows it may be another program.
fn no_bash() -> bool {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the script is the runner's bash");
        return true;
    }
    false
}

#[test]
fn the_dispatch_selects_its_jobs_and_every_other_run_runs_all() {
    let (features, release, weekly, ci) = texts();
    let errors = text_errors(&features, &release, &weekly, &ci);
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn a_named_job_runs_alone_an_empty_input_runs_all_and_an_unknown_name_fails() {
    if no_bash() {
        return;
    }
    let errors = run_errors(&read(FEATURES));
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn each_planted_breach_of_the_text_is_refused() {
    let (features, release, weekly, ci) = texts();
    let plant = |from: &str, to: &str| {
        assert!(features.contains(from), "the plant found no `{from}`");
        features.replacen(from, to, 1)
    };
    let planted: Vec<(&str, String)> = vec![
        (
            "a call that takes the input",
            plant(
                "  workflow_call:\n",
                "  workflow_call:\n    inputs:\n      jobs:\n        type: string\n",
            ),
        ),
        (
            "the input read on every event",
            plant(
                REQUESTED,
                "          REQUESTED: ${{ inputs.jobs }}\n",
            ),
        ),
        (
            "a job that runs whatever is asked",
            plant(
                "    if: contains(fromJSON(needs.select.outputs.jobs), 'tests-32-bit')\n",
                "",
            ),
        ),
        (
            "a job selected by another's id",
            plant(
                "    if: contains(fromJSON(needs.select.outputs.jobs), 'tests-a8-read-in-place')\n",
                "    if: contains(fromJSON(needs.select.outputs.jobs), 'tests-32-bit')\n",
            ),
        ),
        (
            "a second condition beside the selection",
            plant(
                "    if: contains(fromJSON(needs.select.outputs.jobs), 'features')\n",
                "    if: contains(fromJSON(needs.select.outputs.jobs), 'features')\n    if: false\n",
            ),
        ),
        (
            "a job missing from KNOWN",
            plant(" tests-a8-read-in-place\n", "\n"),
        ),
        (
            "KNOWN naming no job",
            plant(
                " tests-a8-read-in-place\n",
                " tests-a8-read-in-place tests-64-bit\n",
            ),
        ),
        (
            "a cache saved from any branch",
            plant(SAVE_IF, "          save-if: true\n"),
        ),
        (
            "a cache shared between two jobs",
            plant(
                "          shared-key: features-tests-32-bit\n",
                "          shared-key: features-tests-a8-read-in-place\n",
            ),
        ),
        (
            "a job without its cache",
            plant(
                "          shared-key: features-tests-a8-read-in-place\n",
                "          shared-ky: features-tests-a8-read-in-place\n",
            ),
        ),
        (
            "the build output kept outside the cache",
            plant(
                TARGET,
                "        run: echo \"CARGO_TARGET_DIR=$RUNNER_TEMP/bsv-rs-features\" >> \"$GITHUB_ENV\"\n",
            ),
        ),
    ];
    for (what, copy) in &planted {
        assert!(
            !text_errors(copy, &release, &weekly, &ci).is_empty(),
            "{what}: passed"
        );
    }
    let release_with = release.replacen(
        "uses: ./.github/workflows/features.yml # zizmor: ignore[self-repository] a local path calls the workflow at this run's commit, the one form actionlint reads\n",
        "uses: ./.github/workflows/features.yml\n    with:\n      jobs: tests-32-bit\n",
        1,
    );
    assert_ne!(release_with, release, "the plant found release.yml's call");
    assert_ne!(
        text_errors(&features, &release_with, &weekly, &ci),
        <[String; 0]>::default()
    );
    let weekly_with = weekly.replacen(
        "gh workflow run features.yml",
        "gh workflow run features.yml -f jobs=tests-32-bit",
        1,
    );
    assert_ne!(weekly_with, weekly, "the plant found weekly.yml's dispatch");
    assert_ne!(
        text_errors(&features, &release, &weekly_with, &ci),
        <[String; 0]>::default()
    );
}

#[test]
fn each_planted_breach_of_the_script_is_refused() {
    if no_bash() {
        return;
    }
    let features = read(FEATURES);
    let plant = |from: &str, to: &str| {
        assert!(features.contains(from), "the plant found no `{from}`");
        features.replacen(from, to, 1)
    };
    let planted = [
        (
            "an unknown name let through",
            plant("                exit 1\n", ""),
        ),
        (
            "an empty input running nothing",
            plant("            asked=(\"${known[@]}\")\n", "            :\n"),
        ),
        (
            "every request running every job",
            plant(
                "          echo \"jobs=[$jobs]\" >> \"$GITHUB_OUTPUT\"\n",
                "          echo \"jobs=[\\\"features\\\",\\\"wasm32-slices\\\",\\\"wasm32-combined-sizes\\\",\\\"tests-32-bit\\\",\\\"tests-a8-read-in-place\\\"]\" >> \"$GITHUB_OUTPUT\"\n",
            ),
        ),
        (
            "a newline ending the list",
            plant(
                "          words=$(printf '%s' \"$REQUESTED\" | tr ',\\r\\n\\t' '    ')\n",
                "          words=$(printf '%s' \"$REQUESTED\" | tr ',' ' ')\n",
            ),
        ),
    ];
    for (what, copy) in &planted {
        assert!(!run_errors(copy).is_empty(), "{what}: passed");
    }
}

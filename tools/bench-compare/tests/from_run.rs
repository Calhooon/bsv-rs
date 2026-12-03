//! The binary's verdicts and exit codes on saved evidence (`--from-run`): no bench runs.
#![allow(clippy::unwrap_used, clippy::expect_used)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

/// The committed baseline's one entry, used as the saved run.
fn recorded() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benches/baseline.json");
    let baseline: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    baseline["platforms"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bench-compare-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn compare(name: &str, run: &Value, platforms: Value) -> Output {
    let dir = scratch(name);
    let run_path = dir.join("run.json");
    let baseline_path = dir.join("baseline.json");
    std::fs::write(&run_path, serde_json::to_vec(run).unwrap()).unwrap();
    let baseline = json!({"schema_version": 1, "platforms": platforms});
    std::fs::write(&baseline_path, serde_json::to_vec(&baseline).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .arg("--from-run")
        .arg(&run_path)
        .arg("--baseline")
        .arg(&baseline_path)
        .arg("--output")
        .arg(dir.join("out"))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    out
}

#[test]
fn a_platform_with_no_baseline_entry_exits_three_and_names_its_key() {
    let run = recorded();
    let out = compare("no-entry", &run, json!({}));
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let key = format!(
        "{} / {} / {} cores",
        run["platform"].as_str().unwrap(),
        run["machine"]["model"].as_str().unwrap(),
        run["machine"]["cores"]
    );
    assert!(
        stdout.contains(&format!("NO BASELINE ENTRY: {key}")),
        "{stdout}"
    );
}

#[test]
fn a_matching_entry_passes_and_a_skipped_bench_is_named_not_passed() {
    let run = recorded();
    let key = format!(
        "{} / {} / {} cores",
        run["platform"].as_str().unwrap(),
        run["machine"]["model"].as_str().unwrap(),
        run["machine"]["cores"]
    );
    let out = compare("match", &run, json!({ key.clone(): run.clone() }));
    assert_eq!(out.status.code(), Some(0));

    let mut skipped = run.clone();
    skipped["benchmarks"]
        .as_object_mut()
        .unwrap()
        .retain(|id, _| !id.starts_with("script_spend/"));
    skipped["corpus"] = Value::Null;
    skipped["skipped"] = json!(["script_spend"]);
    let out = compare("skip", &skipped, json!({ key: run }));
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("| script_spend/"), "{stdout}");
    assert!(
        stdout.contains("PASS (8 of 9 benches measured)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("SKIPPED script_spend: not measured, neither a pass nor a regression"),
        "{stdout}"
    );
}

/// The entries the committed baseline holds, by key. A record on a machine
/// with no entry adds one here in the same pull request.
const RECORDED_KEYS: [&str; 3] = [
    "linux-x86_64 / AMD EPYC 7763 64-Core Processor / 4 cores",
    "macos-aarch64 / Apple M1 / 8 cores",
    "macos-aarch64 / Apple M1 Max / 10 cores",
];

/// Every entry of `benches/baseline.json`, not only the one whose key sorts
/// ahead (#911): each is a saved run the binary reads and judges against the
/// committed file whole, so the tool's strict reader, `validate_run` and the
/// inventory check reach the M1 Max entry as they reach the Linux one.
#[test]
fn every_committed_baseline_entry_is_a_run_the_tool_passes_against_the_file_911() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benches/baseline.json");
    let baseline: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let platforms = baseline["platforms"].as_object().unwrap();
    let keys: Vec<&str> = platforms.keys().map(String::as_str).collect();
    assert_eq!(keys, RECORDED_KEYS, "the entries of {}", path.display());

    let inventory = |run: &Value| -> Vec<String> {
        run["benchmarks"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    let expected = inventory(&platforms[RECORDED_KEYS[0]]);
    for (key, run) in platforms {
        let own = format!(
            "{} / {} / {} cores",
            run["platform"].as_str().unwrap(),
            run["machine"]["model"].as_str().unwrap(),
            run["machine"]["cores"]
        );
        assert_eq!(&own, key, "an entry is filed under its own machine's key");
        assert_eq!(
            inventory(run),
            expected,
            "{key}: the same benchmark rows as every entry"
        );

        let dir = scratch(&format!("entry-{}", run["platform"].as_str().unwrap()));
        let run_path = dir.join("run.json");
        std::fs::write(&run_path, serde_json::to_vec(run).unwrap()).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
            .arg("--from-run")
            .arg(&run_path)
            .arg("--baseline")
            .arg(&path)
            .arg("--output")
            .arg(dir.join("out"))
            .output()
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(0), "{key}: {stderr}{stdout}");
        assert!(
            stdout.contains("PASS (9 of 9 benches measured)"),
            "{key}: {stdout}"
        );
    }
}

/// The baseline job of `bench.yml` runs on a hosted Linux runner where neither
/// `BSV_BENCH_ARTIFACT_DIR`, `CARGO_TARGET_DIR` nor `TMPDIR` is set: there `--from-run` alone ends
/// at the output rule (exit 2, every dispatch's baseline job until the step named `--output`), and
/// with an `--output` named it compares every row of the entry. The tool checks where an output
/// lies only for a measuring run, so this test holds the presence of the output, not its place.
/// The row lines are the ones the step counts (`| ... | PASS |` and `| ... | REGRESSION |`).
#[test]
fn the_baseline_jobs_command_compares_only_with_an_output_named() {
    let run = recorded();
    let key = format!(
        "{} / {} / {} cores",
        run["platform"].as_str().unwrap(),
        run["machine"]["model"].as_str().unwrap(),
        run["machine"]["cores"]
    );
    let dir = scratch("runner-env");
    let run_path = dir.join("run.json");
    let baseline_path = dir.join("baseline.json");
    std::fs::write(&run_path, serde_json::to_vec(&run).unwrap()).unwrap();
    let baseline = json!({"schema_version": 1, "platforms": { key: run.clone() }});
    std::fs::write(&baseline_path, serde_json::to_vec(&baseline).unwrap()).unwrap();
    let job = |output: Option<&Path>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bench-compare"));
        command
            .env_remove("BSV_BENCH_ARTIFACT_DIR")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("TMPDIR")
            .arg("--from-run")
            .arg(&run_path)
            .arg("--baseline")
            .arg(&baseline_path);
        if let Some(output) = output {
            command.arg("--output").arg(output);
        }
        command.output().unwrap()
    };
    let bare = job(None);
    assert_eq!(bare.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bare.stderr).contains(
            "set --output or BSV_BENCH_ARTIFACT_DIR/CARGO_TARGET_DIR/TMPDIR outside the checkout"
        ),
        "{}",
        String::from_utf8_lossy(&bare.stderr)
    );
    let named = job(Some(&dir.join("bench-baseline")));
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(named.status.code(), Some(0));
    let stdout = String::from_utf8(named.stdout).unwrap();
    let rows = stdout
        .lines()
        .filter(|l| {
            l.starts_with("| ") && (l.ends_with(" | PASS |") || l.ends_with(" | REGRESSION |"))
        })
        .count();
    assert_eq!(
        rows,
        run["benchmarks"].as_object().unwrap().len(),
        "{stdout}"
    );
}

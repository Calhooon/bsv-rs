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
        stdout.contains("PASS (8 of 11 benches measured)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("SKIPPED script_spend: not measured, neither a pass nor a regression"),
        "{stdout}"
    );
}

/// The bench an entry may leave out by name (`--record --skip numbers_large`): a hosted runner
/// does not measure it (#514).
const HOSTED_SKIP: &str = "numbers_large";

/// Every entry holds the rows the entry that sorts ahead holds, less the rows of
/// [`HOSTED_SKIP`] where either of the two skipped it by name. An entry that lacks a row for any
/// other reason, or that names another skip, is refused.
fn same_rows(platforms: &serde_json::Map<String, Value>) -> Result<(), String> {
    let skips_large = |run: &Value| {
        run["skipped"]
            .as_array()
            .is_some_and(|a| a.iter().any(|b| b == HOSTED_SKIP))
    };
    let large = format!("{HOSTED_SKIP}/");
    let inventory = |run: &Value, drop_large: bool| -> Vec<String> {
        run["benchmarks"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|id| !(drop_large && id.starts_with(&large)))
            .cloned()
            .collect()
    };
    let Some(first) = platforms.values().next() else {
        return Ok(());
    };
    for (key, run) in platforms {
        let skipped = run["skipped"].as_array().cloned().unwrap_or_default();
        if skipped.iter().any(|b| b != HOSTED_SKIP) {
            return Err(format!("{key}: an entry leaves out {HOSTED_SKIP} alone"));
        }
        let drop_large = skips_large(run) || skips_large(first);
        if inventory(run, drop_large) != inventory(first, drop_large) {
            return Err(format!(
                "{key}: the same benchmark rows as every entry, less {HOSTED_SKIP} where skipped"
            ));
        }
    }
    Ok(())
}

/// The entries the committed baseline holds, by key. A record on a machine
/// with no entry adds one here in the same pull request.
const RECORDED_KEYS: [&str; 2] = [
    "linux-x86_64 / AMD EPYC 7763 64-Core Processor / 4 cores",
    "macos-aarch64 / Apple M1 / 8 cores",
];

/// Every entry of `benches/baseline.json`, not only the one whose key sorts
/// ahead (#911): each is a saved run the binary reads and judges against the
/// committed file whole, so the tool's strict reader, `validate_run` and the
/// inventory check reach every entry as they reach the one that sorts ahead.
#[test]
fn every_committed_baseline_entry_is_a_run_the_tool_passes_against_the_file_911() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benches/baseline.json");
    let baseline: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let platforms = baseline["platforms"].as_object().unwrap();
    let keys: Vec<&str> = platforms.keys().map(String::as_str).collect();
    assert_eq!(keys, RECORDED_KEYS, "the entries of {}", path.display());

    same_rows(platforms).unwrap();
    for (key, run) in platforms {
        let own = format!(
            "{} / {} / {} cores",
            run["platform"].as_str().unwrap(),
            run["machine"]["model"].as_str().unwrap(),
            run["machine"]["cores"]
        );
        assert_eq!(&own, key, "an entry is filed under its own machine's key");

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
        // Both entries were recorded before the number benches (#514): neither is counted, and
        // each is named, until the recording that follows the inventory change.
        assert!(
            stdout.contains("PASS (9 of 11 benches measured)"),
            "{key}: {stdout}"
        );
        for bench in ["numbers", "numbers_large"] {
            assert!(
                stdout.contains(&format!(
                    "NOT IN THE RUN {bench}: recorded before the bench"
                )),
                "{key}: {stdout}"
            );
        }
    }
}

/// The rows of a number bench, as `benches/numbers.rs` and `benches/numbers_large.rs` name them.
fn number_rows(bench: &str) -> Vec<String> {
    const MIB: usize = 1 << 20;
    let mut ids = Vec::new();
    if bench == "numbers" {
        for op in ["add", "mul", "div", "numequal"] {
            for n in [4, 8, 9, 16] {
                ids.push(format!("numbers/small/{op}/{n}"));
            }
        }
        for op in ["OP_ADD", "OP_MUL", "OP_DIV"] {
            for n in [8, 9] {
                ids.push(format!("numbers/spend_loop/{op}/{n}"));
            }
        }
        for side in ["oracle", "engine"] {
            for n in [1024, 16_384, 262_144] {
                ids.push(format!("numbers/mul/{side}/{n}"));
                ids.push(format!("numbers/divrem/{side}/{n}"));
            }
            ids.push(format!("numbers/mod/{side}/16384"));
        }
    } else {
        for side in ["oracle", "engine"] {
            for n in [MIB, 4 * MIB, 16 * MIB] {
                ids.push(format!("numbers_large/mul/{side}/{n}"));
            }
            for n in [MIB, 4 * MIB, 8 * MIB] {
                ids.push(format!("numbers_large/divrem/{side}/{n}"));
            }
            for n in [MIB, 8 * MIB] {
                ids.push(format!("numbers_large/mod/{side}/{n}"));
            }
        }
        ids.push(format!("numbers_large/op_mul_step/{}", 16 * MIB));
    }
    ids
}

fn key_of(run: &Value) -> String {
    format!(
        "{} / {} / {} cores",
        run["platform"].as_str().unwrap(),
        run["machine"]["model"].as_str().unwrap(),
        run["machine"]["cores"]
    )
}

/// An entry recorded on a hosted runner with `--skip numbers_large` (#514) beside an entry that
/// measured both number benches: the same rows, less the skipped bench's, so each passes against
/// the file whole. An entry that lacks a row for any other reason, or names another skip, does not.
#[test]
fn an_entry_recorded_with_the_hosted_skip_holds_the_same_rows_514() {
    let base = recorded();
    let row = base["benchmarks"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let with = |run: &mut Value, bench: &str| {
        for id in number_rows(bench) {
            run["benchmarks"][id] = row.clone();
        }
    };
    let mut whole = base.clone();
    with(&mut whole, "numbers");
    with(&mut whole, "numbers_large");
    let mut hosted = base.clone();
    with(&mut hosted, "numbers");
    hosted["skipped"] = json!(["numbers_large"]);
    hosted["machine"]["cores"] = json!(base["machine"]["cores"].as_u64().unwrap() + 1);

    let platforms = json!({ key_of(&whole): whole.clone(), key_of(&hosted): hosted.clone() });
    same_rows(platforms.as_object().unwrap()).unwrap();
    for (run, measured) in [(&whole, "11 of 11"), (&hosted, "10 of 11")] {
        let out = compare("hosted-skip", run, platforms.clone());
        let stdout = String::from_utf8(out.stdout).unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(0), "{stderr}{stdout}");
        assert!(
            stdout.contains(&format!("PASS ({measured} benches measured)")),
            "{stdout}"
        );
    }

    let mut short = hosted.clone();
    short["benchmarks"]
        .as_object_mut()
        .unwrap()
        .remove("numbers/small/add/4");
    let refused = json!({ key_of(&whole): whole.clone(), key_of(&short): short });
    assert!(same_rows(refused.as_object().unwrap()).is_err());

    let mut other_skip = hosted.clone();
    other_skip["benchmarks"]
        .as_object_mut()
        .unwrap()
        .retain(|id, _| !id.starts_with("script_spend/"));
    other_skip["skipped"] = json!(["numbers_large", "script_spend"]);
    let refused = json!({ key_of(&whole): whole, key_of(&other_skip): other_skip });
    assert!(same_rows(refused.as_object().unwrap()).is_err());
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

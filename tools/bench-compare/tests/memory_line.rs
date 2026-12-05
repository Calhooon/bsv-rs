//! The binary's verdict on a saved run's memory line (#91): no bench runs. The rows are
//! recordings of `beef_stream_memory` on one tree, as it is and with a planted source that
//! keeps every byte it has handed out.
#![allow(clippy::unwrap_used, clippy::expect_used)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{json, Value};

fn fixture(name: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The committed baseline's one entry, used as the saved run: recorded before the families.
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

/// The saved run with the families' rows beside its sampled ones.
fn with_rows(rows: Vec<Value>) -> Value {
    let mut run = recorded();
    run["memory"].as_array_mut().unwrap().extend(rows);
    run
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bench-compare-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn key(run: &Value) -> String {
    format!(
        "{} / {} / {} cores",
        run["platform"].as_str().unwrap(),
        run["machine"]["model"].as_str().unwrap(),
        run["machine"]["cores"]
    )
}

/// `--from-run` of `run` against a baseline holding the entry as recorded.
fn from_run(name: &str, run: &Value) -> (Option<i32>, String) {
    let dir = scratch(name);
    let run_path = dir.join("run.json");
    let baseline_path = dir.join("baseline.json");
    std::fs::write(&run_path, serde_json::to_vec(run).unwrap()).unwrap();
    let entry = recorded();
    let baseline = json!({"schema_version": 1, "platforms": {key(&entry): entry}});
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
    text(out)
}

fn text(out: Output) -> (Option<i32>, String) {
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn a_run_whose_planted_reader_holds_every_byte_fails_the_comparison_91() {
    let run = with_rows(fixture("memory_line_planted_hold.json"));
    let (code, stdout) = from_run("planted", &run);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("NOT FLAT bytes/structure: the peak grows 133330626 bytes"));
    assert!(stdout.contains("NOT FLAT bytes/scripts: "));
    assert!(stdout.contains("FAIL (memory line): 4 rows not flat; 0 rows known not flat"));
    // Every time row is the baseline's own: the memory line alone fails the run.
    assert!(stdout.contains("PASS (9 of 9 benches measured)"));
}

#[test]
fn the_tree_as_recorded_passes_and_names_its_known_row_91() {
    let run = with_rows(fixture("memory_line_180673878.json"));
    let (code, stdout) = from_run("tree", &run);
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("FLAT bytes/structure: the peak grows 161474 bytes"));
    assert!(stdout.contains("KNOWN NOT FLAT bytes/scripts: the peak grows 490547 bytes"));
    assert!(stdout.contains("FLAT PER ENTRY count/structure: "));
    assert!(stdout.contains("MEASURED outputs/scripts: "));
    assert!(stdout.contains("PASS (memory line): 0 rows not flat; 1 rows known not flat"));
}

#[test]
fn a_run_recorded_before_the_families_says_its_memory_line_was_not_measured_91() {
    let (code, stdout) = from_run("older", &recorded());
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("MEMORY LINE NOT MEASURED: "));
    assert!(!stdout.contains("(memory line)"));
}

#[test]
fn an_incomplete_set_of_rows_is_a_setup_error_91() {
    let mut rows = fixture("memory_line_180673878.json");
    rows.pop();
    let (code, _) = from_run("incomplete", &with_rows(rows));
    assert_eq!(code, Some(2));
}

#[test]
fn an_a_b_whose_head_is_not_flat_fails_whatever_its_medians_91() {
    let dir = scratch("ab");
    let base = dir.join("base.json");
    let head = dir.join("head.json");
    std::fs::write(&base, serde_json::to_vec(&recorded()).unwrap()).unwrap();
    let ab = |rows: &str| {
        let run = with_rows(fixture(rows));
        std::fs::write(&head, serde_json::to_vec(&run).unwrap()).unwrap();
        text(
            Command::new(env!("CARGO_BIN_EXE_bench-compare"))
                .arg("--ab")
                .arg(&base)
                .arg(&head)
                .output()
                .unwrap(),
        )
    };
    let (code, stdout) = ab("memory_line_planted_hold.json");
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("PASS (A/B attempt 1)"));
    assert!(stdout.contains("FAIL (memory line): 4 rows not flat"));
    let (code, stdout) = ab("memory_line_180673878.json");
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("PASS (memory line): 0 rows not flat; 1 rows known not flat"));
    std::fs::remove_dir_all(&dir).unwrap();
}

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

/// `--from-run` of `run` against a baseline holding the entry as recorded: the exit, the
/// standard output and the standard error.
fn from_run_full(name: &str, run: &Value) -> (Option<i32>, String, String) {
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
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// [`from_run_full`]'s exit and standard output.
fn from_run(name: &str, run: &Value) -> (Option<i32>, String) {
    let (code, stdout, _) = from_run_full(name, run);
    (code, stdout)
}

fn text(out: Output) -> (Option<i32>, String) {
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn a_run_whose_planted_reader_holds_every_byte_fails_the_comparison_91() {
    let run = with_rows(fixture("memory_line_planted_hold.json"));
    let (code, stdout) = from_run("planted", &run);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("NOT FLAT bytes/structure/100 MB: the peak grows 133330626 bytes"));
    assert!(stdout.contains("NOT FLAT bytes/scripts/100 MB: "));
    assert!(stdout.contains("NOT FLAT outputs/scripts/100 MB: "));
    assert!(stdout.contains("FAIL (memory line): 10 rows not flat"));
    // Every time row is the baseline's own: the memory line alone fails the run.
    assert!(stdout.contains("PASS (9 of 11 benches measured)"));
}

#[test]
fn the_tree_as_recorded_passes_with_every_row_flat_91() {
    let run = with_rows(fixture("memory_line_lent_scripts.json"));
    let (code, stdout) = from_run("tree", &run);
    assert_eq!(code, Some(0), "{stdout}");
    let line = |start: &str| stdout.lines().any(|l| l.starts_with(start));
    assert!(line(
        "FLAT bytes/structure/100 MB: the peak grows 161474 bytes"
    ));
    assert!(line(
        "FLAT bytes/scripts/100 MB: the peak grows 190372 bytes"
    ));
    // The one-pass row that keeps every unspent output's script: judged with them off.
    assert!(line(
        "FLAT outputs/scripts/100 MB: the peak grows 94795 bytes from 1 MB (355308) to 100 MB \
         (450103)"
    ));
    assert!(line(
        "FLAT outputs/two_pass/100 MB: the peak grows 190367 bytes"
    ));
    assert!(stdout.contains("FLAT PER ENTRY count/structure: "));
    // Every row of the two families at 10 and at 100 MB is judged; none is only measured.
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.starts_with("FLAT bytes/") || l.starts_with("FLAT outputs/"))
            .count(),
        8
    );
    assert!(!stdout.contains("MEASURED outputs/"));
    assert!(!stdout.contains("KNOWN NOT FLAT"));
    assert!(stdout.contains("PASS (memory line): 0 rows not flat"));
}

/// The recording of a tree whose reader copied an input's scripts for the run: its one row
/// past its factor fails the binary's run.
#[test]
fn a_run_whose_reader_copies_the_scripts_it_runs_fails_the_comparison_91() {
    let run = with_rows(fixture("memory_line_e059c7af4.json"));
    let (code, stdout) = from_run("copied", &run);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(
        stdout.contains("NOT FLAT bytes/scripts/100 MB: the peak grows 490547 bytes"),
        "{stdout}"
    );
    assert!(stdout.contains("FAIL (memory line): 1 rows not flat"));
}

#[test]
fn a_run_recorded_before_the_families_says_its_memory_line_was_not_measured_91() {
    let (code, stdout) = from_run("older", &recorded());
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("MEMORY LINE NOT MEASURED: "));
    assert!(!stdout.contains("(memory line)"));
}

/// The tree's recording with the count of retained outputs taken out of every row: a run
/// recorded before the bench printed it.
fn before_the_count() -> Vec<Value> {
    let mut rows = fixture("memory_line_lent_scripts.json");
    for row in &mut rows {
        row.as_object_mut()
            .unwrap()
            .remove("retained_output_script_bytes");
    }
    rows
}

/// A run recorded before the bench printed the count, every row without its
/// `retained_output_script_bytes`: a row with no count cannot be held to a factor, so the
/// run is neither passed nor failed. The binary says so in the rows' place and in the
/// verdict's line, whose first word is neither `PASS` nor `FAIL`, prints no judgement of a
/// `bytes` or an `outputs` row, judges the `count` family, and exits 0.
#[test]
fn a_run_recorded_before_the_count_says_its_factor_rows_were_not_judged_91() {
    let (code, stdout) = from_run("before-the-count", &with_rows(before_the_count()));
    assert_eq!(code, Some(0), "{stdout}");
    let line = |start: &str| stdout.lines().any(|l| l.starts_with(start));
    assert!(line(
        "NOT JUDGED BY ITS FACTORS: no memory row of this run carries \
         retained_output_script_bytes"
    ));
    let verdict = "NOT JUDGED BY ITS FACTORS (memory line): 0 rows not flat; the \
                   bytes and outputs rows not judged";
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.contains(" (memory line): "))
            .collect::<Vec<_>>(),
        [verdict],
        "{stdout}"
    );
    assert!(!line("PASS (memory line)") && !line("FAIL (memory line)"));
    assert!(!line("FLAT bytes/") && !line("FLAT outputs/"));
    assert!(!line("NOT FLAT "));
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.starts_with("FLAT PER ENTRY count/"))
            .count(),
        2
    );
}

/// Such a run whose `count` family fails is failed by it: the word is `FAIL`, the exit 1,
/// and the line still says which rows were not judged.
#[test]
fn a_run_recorded_before_the_count_still_fails_by_its_count_family_91() {
    let mut rows = before_the_count();
    let dear = rows
        .iter_mut()
        .find(|r| r["family"] == "count" && r["mode"] == "structure" && r["bytes"] == 100_000_000)
        .unwrap();
    dear["peak_alloc_bytes"] = json!(dear["peak_alloc_bytes"].as_u64().unwrap() * 4);
    let (code, stdout) = from_run("before-the-count-dear", &with_rows(rows));
    assert_eq!(code, Some(1), "{stdout}");
    assert!(
        stdout.lines().any(|l| l
            == "FAIL (memory line): 1 rows not flat; the \
                bytes and outputs rows not judged"),
        "{stdout}"
    );
}

#[test]
fn an_incomplete_set_of_rows_is_a_setup_error_91() {
    let mut rows = fixture("memory_line_lent_scripts.json");
    rows.pop();
    let (code, stdout, stderr) = from_run_full("incomplete", &with_rows(rows));
    assert_eq!(code, Some(2), "{stdout}");
    assert!(
        stderr.contains("need every family at 1, 10 and 100 MB in both of its modes"),
        "{stderr}"
    );
}

/// The families' rows put ahead of the four sampled ones: each row is printed under its own
/// label (`RSS` for a sampled row, `MEMORY` for a family's), and the sampled slope reads the
/// sampled rows alone, so a family's row of the same mode and size is never taken for one.
#[test]
fn the_families_rows_ahead_of_the_sampled_ones_leave_the_slope_and_the_labels_91() {
    let mut run = recorded();
    let sampled = run["memory"].as_array().unwrap().clone();
    assert_eq!(sampled.len(), 4);
    let mut memory = fixture("memory_line_lent_scripts.json");
    assert_eq!(memory.len(), 18);
    memory.extend(sampled);
    run["memory"] = Value::Array(memory);
    let (code, stdout) = from_run("ahead", &run);
    assert_eq!(code, Some(0), "{stdout}");
    assert_eq!(stdout.lines().filter(|l| l.starts_with("RSS: ")).count(), 4);
    assert_eq!(
        stdout.lines().filter(|l| l.starts_with("MEMORY: ")).count(),
        18
    );
    assert!(
        stdout.contains("BEEF sampled RSS slope (structure): "),
        "{stdout}"
    );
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
    assert!(stdout.contains("FAIL (memory line): 10 rows not flat"));
    let (code, stdout) = ab("memory_line_lent_scripts.json");
    assert_eq!(code, Some(0), "{stdout}");
    assert!(stdout.contains("PASS (memory line): 0 rows not flat"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_help_names_the_memory_line_91() {
    let (code, stdout) = text(
        Command::new(env!("CARGO_BIN_EXE_bench-compare"))
            .arg("--help")
            .output()
            .unwrap(),
    );
    assert_eq!(code, Some(0), "{stdout}");
    assert!(
        stdout.contains(
            "Every mode but --measure also judges the run's memory line (beef_stream_memory"
        ),
        "{stdout}"
    );
}

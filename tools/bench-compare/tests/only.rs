//! The binary's `--only` (#1183) on saved runs and arguments alone: no bench runs. A narrowed
//! run is the committed baseline's entry with the named rows kept, as `--measure --only` writes it.
#![allow(clippy::unwrap_used, clippy::expect_used)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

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

/// The recorded run narrowed to `rows` (sorted), each kept row's times multiplied by `factor`.
fn narrowed(rows: &[&str], factor: f64) -> Value {
    let mut run = recorded();
    let benchmarks = run["benchmarks"].as_object_mut().unwrap();
    benchmarks.retain(|id, _| rows.contains(&id.as_str()));
    for m in benchmarks.values_mut() {
        for key in ["p50_ns", "p99_ns"] {
            let v = m[key].as_f64().unwrap() * factor;
            m[key] = json!(v);
        }
    }
    let mut sorted: Vec<&str> = rows.to_vec();
    sorted.sort_unstable();
    run["memory"] = json!([]);
    run["only"] = json!(sorted);
    run
}

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("bench-compare-only-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn tool(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    (out.status.code(), text)
}

fn ab(name: &str, attempts: &[(Value, Value)]) -> (Option<i32>, String) {
    let dir = scratch(name);
    let mut args = Vec::new();
    for (i, (base, head)) in attempts.iter().enumerate() {
        let b = dir.join(format!("base{i}.json"));
        let h = dir.join(format!("head{i}.json"));
        std::fs::write(&b, serde_json::to_vec(base).unwrap()).unwrap();
        std::fs::write(&h, serde_json::to_vec(head).unwrap()).unwrap();
        args.extend([
            "--ab".to_string(),
            b.display().to_string(),
            h.display().to_string(),
        ]);
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = tool(&refs);
    std::fs::remove_dir_all(&dir).unwrap();
    result
}

const ROWS: [&str; 2] = ["merkle_path/verify_depth20_10000", "sha256"];

#[test]
fn only_narrows_a_measure_run_alone_1183() {
    let (code, text) = tool(&["--only", "sha256"]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--only narrows a --measure run"), "{text}");
    let (code, text) = tool(&["--measure", "--only", "sha256", "--skip", "wire_codec"]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("cannot use --skip"), "{text}");
    let (code, text) = tool(&["--measure", "--only"]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--only needs a row id"), "{text}");
}

#[test]
fn a_narrowed_pair_judges_the_named_rows_and_says_so_1183() {
    let base = narrowed(&ROWS, 1.0);
    let (code, text) = ab(
        "alike",
        &[(base.clone(), base.clone()), (base.clone(), base.clone())],
    );
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("PASS (A/B, two attempts)"), "{text}");
    assert!(
        text.contains(
            "NARROWED to 2 rows (--only): merkle_path/verify_depth20_10000, sha256; no other row was measured, neither a pass nor a regression"
        ),
        "{text}"
    );
    assert!(!text.contains("GONE"), "{text}");
    assert!(!text.contains("NEW"), "{text}");

    // The head slowed by a fifth: one attempt asks for another, two fail on the large row
    // and leave the 70 ns row unresolved under the floor.
    let head = narrowed(&ROWS, 1.2);
    let (code, text) = ab("once", &[(base.clone(), head.clone())]);
    assert_eq!(code, Some(4), "{text}");
    assert!(text.contains("AGAIN (A/B attempt 1)"), "{text}");
    assert!(text.contains("NARROWED to 2 rows"), "{text}");
    let (code, text) = ab("twice", &[(base.clone(), head.clone()), (base, head)]);
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("REGRESSION merkle_path/verify_depth20_10000: +20.00%"),
        "{text}"
    );
    assert!(text.contains("FAIL (A/B, two attempts)"), "{text}");
    assert!(text.contains("NARROWED to 2 rows"), "{text}");
}

#[test]
fn runs_narrowed_to_other_rows_are_never_compared_1183() {
    let one = narrowed(&["sha256"], 1.0);
    let two = narrowed(&ROWS, 1.0);
    let (code, text) = ab("other", &[(one.clone(), two)]);
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("an A/B's runs were narrowed to other rows (--only)"),
        "{text}"
    );
    let (code, text) = ab("whole", &[(recorded(), one)]);
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("an A/B's runs were narrowed to other rows (--only)"),
        "{text}"
    );
}

#[test]
fn a_narrowed_run_enters_no_p99_comparison_1183() {
    let dir = scratch("from-run");
    let path = dir.join("run.json");
    std::fs::write(&path, serde_json::to_vec(&narrowed(&ROWS, 1.0)).unwrap()).unwrap();
    let (code, text) = tool(&["--from-run", path.to_str().unwrap()]);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("a run narrowed by --only is no whole run"),
        "{text}"
    );
}

#[test]
fn a_narrowed_run_without_the_corpus_names_the_row_not_skip_1183() {
    let output =
        std::env::temp_dir().join(format!("bench-compare-only-corpus-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .args(["--measure", "--only", "script_spend/seed_block", "--output"])
        .arg(&output)
        .env_remove("BSV_SCRIPT_CORPUS")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(
        text.contains("BSV_SCRIPT_CORPUS is required for a script_spend row named by --only"),
        "{text}"
    );
    assert!(!text.contains("--skip"), "{text}");
    assert!(!output.exists(), "{text}");
}

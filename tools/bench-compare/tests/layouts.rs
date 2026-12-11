//! The binary's A/B over link layouts (`--layouts N`, #1346) on saved runs: no bench runs.
//! The fixtures are the committed baseline's own entry, each layout a copy naming its layout.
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

/// Layout `k` of a tree whose every row is the entry's times `factor`.
fn layout(k: u32, factor: f64) -> Value {
    let mut out = recorded();
    out["settings"]["layout"] = json!(k);
    for m in out["benchmarks"].as_object_mut().unwrap().values_mut() {
        for key in ["p50_ns", "p99_ns"] {
            let v = m[key].as_f64().unwrap() * factor;
            m[key] = json!(v);
        }
    }
    out
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bench-compare-layouts-{name}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs the tool with `args` before the `--ab` pairs given.
fn run(name: &str, args: &[&str], pairs: &[(Value, Value)]) -> (Option<i32>, String) {
    let dir = scratch(name);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bench-compare"));
    command.args(args);
    for (i, (base, head)) in pairs.iter().enumerate() {
        let b = dir.join(format!("base{i}.json"));
        let h = dir.join(format!("head{i}.json"));
        std::fs::write(&b, serde_json::to_vec(base).unwrap()).unwrap();
        std::fs::write(&h, serde_json::to_vec(head).unwrap()).unwrap();
        command.arg("--ab").arg(&b).arg(&h);
    }
    let out = command.output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    (out.status.code(), text)
}

/// Two attempts of three layouts a side; `head` gives each head layout's factor.
fn two_attempts(head: [f64; 3]) -> Vec<(Value, Value)> {
    let mut pairs = Vec::new();
    for _ in 0..2 {
        for (k, f) in (0u32..3).zip(head) {
            pairs.push((layout(k, if k == 2 { 1.07 } else { 1.0 }), layout(k, f)));
        }
    }
    pairs
}

#[test]
fn the_binary_judges_each_side_by_its_least_layout_1346() {
    // The head's one slow layout and the base's other: an unchanged tree, a pass.
    let (code, text) = run(
        "unchanged",
        &["--layouts", "3"],
        &two_attempts([1.0, 1.07, 1.0]),
    );
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("LAYOUTS 3:"), "{text}");
    assert!(text.contains("PASS (A/B, two attempts)"), "{text}");
    // Every layout of the head slowed by a fifth: a regression.
    let (code, text) = run(
        "planted",
        &["--layouts", "3"],
        &two_attempts([1.2, 1.25, 1.2]),
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("FAIL (A/B, two attempts)"), "{text}");
}

#[test]
fn the_binary_refuses_mixed_layout_counts_and_misplaced_options_1346() {
    let pairs = two_attempts([1.0, 1.0, 1.0]);
    let (code, text) = run("five", &["--layouts", "3"], &pairs[..5]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("not 5"), "{text}");
    let (code, text) = run("one", &["--layouts", "1"], &pairs[..1]);
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("one layout a side is the plain --ab"),
        "{text}"
    );
    let (code, text) = run("no-ab", &["--layouts", "3"], &[]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--layouts reads the runs of --ab"), "{text}");
    let (code, text) = run("layout-alone", &["--layout", "1"], &pairs[..1]);
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains("--layout records the layout a --measure run timed"),
        "{text}"
    );
    // Each option given once.
    let (code, text) = run(
        "layouts-twice",
        &["--layouts", "3", "--layouts", "3"],
        &pairs[..3],
    );
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--layouts is given once"), "{text}");
    let (code, text) = run(
        "layout-twice",
        &["--measure", "--layout", "1", "--layout", "2"],
        &[],
    );
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--layout is given once"), "{text}");
    // Three pairs with no --layouts: more than two attempts, as before.
    let (code, text) = run("plain-three", &[], &pairs[..3]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("--ab takes one or two attempts"), "{text}");
}

/// The layout scripts' own tests (`tools/layouts/test_layouts.py`), run here so that every run
/// of this tool's tests runs them: each script parses as Python 3.9 and refuses an older one in
/// words, a bad argument is refused in words, and a layout run, ended or failed, leaves the
/// bench sources newer than every binary it relinked, so a later plain `--measure` in that
/// target folder times the tree as cargo builds it; and the bench executables and the
/// comparison tool are the ones cargo's JSON answer names, wherever cargo wrote them; the order
/// file is each linker's own option (ld64's on macOS, lld's on x86_64 Linux), every other
/// platform refused in words, and the symbols are named as `nm` prints them.
#[test]
fn the_layout_scripts_own_tests_pass_1346() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../layouts");
    let out = Command::new("python3")
        .args(["-B", "-m", "unittest", "discover", "-s"])
        .arg(&folder)
        .args(["-p", "test_layouts.py"])
        .output()
        .expect("python3 runs");
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{text}");
    assert!(text.contains("Ran 27 tests"), "{text}");
}

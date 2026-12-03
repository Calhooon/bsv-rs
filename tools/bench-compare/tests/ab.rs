//! The binary's A/B verdicts and exit codes on saved runs (`--ab`), and the unknown CPU's
//! exit (#1107): no bench runs. The fixtures are the committed baseline's own entry, a run the
//! tool wrote, scaled.
#![allow(clippy::unwrap_used, clippy::expect_used)] // checked fixtures for the gate itself

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

/// Every row's median and p99 multiplied by `factor`; `only` limits it to the rows named.
fn scaled(run: &Value, factor: f64, only: Option<&str>) -> Value {
    let mut out = run.clone();
    for (id, m) in out["benchmarks"].as_object_mut().unwrap() {
        if only.is_some_and(|o| o != id) {
            continue;
        }
        for key in ["p50_ns", "p99_ns"] {
            let v = m[key].as_f64().unwrap() * factor;
            m[key] = json!(v);
        }
    }
    out
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bench-compare-ab-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `--ab` over the attempts given, each a (base, head) pair.
fn ab(name: &str, attempts: &[(Value, Value)]) -> (Option<i32>, String) {
    let dir = scratch(name);
    let mut command = Command::new(env!("CARGO_BIN_EXE_bench-compare"));
    for (i, (base, head)) in attempts.iter().enumerate() {
        let b = dir.join(format!("base{i}.json"));
        let h = dir.join(format!("head{i}.json"));
        std::fs::write(&b, serde_json::to_vec(base).unwrap()).unwrap();
        std::fs::write(&h, serde_json::to_vec(head).unwrap()).unwrap();
        command.arg("--ab").arg(&b).arg(&h);
    }
    let out: Output = command.output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    (out.status.code(), text)
}

#[test]
fn both_sides_slowed_by_one_factor_pass_and_the_head_alone_slowed_fails_1107() {
    let run = recorded();
    // Both sides slowed alike, as a slower CPU model or a loaded runner slows them.
    let slow = scaled(&run, 1.6, None);
    let (code, text) = ab("alike", &[(slow.clone(), slow)]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("PASS (A/B attempt 1)"), "{text}");

    // The head alone slowed: attempt 1 asks for attempt 2, two attempts fail.
    let head = scaled(&run, 1.2, None);
    let (code, text) = ab("head-once", &[(run.clone(), head.clone())]);
    assert_eq!(code, Some(4), "{text}");
    let (code, text) = ab(
        "head-twice",
        &[(run.clone(), head.clone()), (run.clone(), head)],
    );
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("FAIL (A/B, two attempts)"), "{text}");
    // A 2.2 us row slowed by +20% (443 ns) fails; the 70 ns `sha256` slowed by +20% (14 ns) is
    // under the floor of absolute change and is named unresolved beside the regressions.
    assert!(text.contains("REGRESSION Hashing/sha512 (1KB):"), "{text}");
    assert!(
        text.contains("UNRESOLVED sha256: +20.00% (+14.0 ns) then +20.00% (+14.0 ns)"),
        "{text}"
    );
}

/// The red run of 2026-11-30 (run 46375297132): its two tables, from the job's log by
/// `tests/fixtures/ab_tables_from_log.py`, written as saved runs on the recorded entry's
/// shape, answer exit 5 with the one row over in both named and its numbers, never `FAIL`
/// (exit 1, the run's answer before the floor) and never `PASS`.
#[test]
fn the_red_run_answers_unresolved_with_its_row_named_1107() {
    let tables: Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/run_46375297132_ab.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let side = |table: &Value| {
        let mut run = recorded();
        let rows = run["benchmarks"].as_object_mut().unwrap();
        assert_eq!(rows.len(), table.as_object().unwrap().len());
        for (id, m) in rows {
            let p50 = table[id.as_str()].as_f64().unwrap();
            m["p50_ns"] = json!(p50);
            m["p99_ns"] = json!(p50);
        }
        run
    };
    let attempts: Vec<(Value, Value)> = tables["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (side(&a["base"]), side(&a["head"])))
        .collect();
    let (code, text) = ab("red-run", &attempts);
    assert_eq!(code, Some(5), "{text}");
    assert!(
        text.contains(
            "UNRESOLVED wire_codec/proveCertificate/request_decode: +5.32% (+29.2 ns) then +6.50% (+35.4 ns)"
        ),
        "{text}"
    );
    assert!(
        text.contains("UNRESOLVED (A/B, two attempts): median threshold is +5% and +50 ns; 0 rows over in both; 1 rows unresolved"),
        "{text}"
    );
    assert!(!text.contains("FAIL ("), "{text}");
}

#[test]
fn a_row_slowed_in_one_attempt_alone_passes_as_noise_1107() {
    let run = recorded();
    let once = scaled(&run, 1.3, Some("sha256"));
    let (code, text) = ab("noise", &[(run.clone(), once), (run.clone(), run.clone())]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("NOISE sha256: over the threshold in one attempt alone"),
        "{text}"
    );
}

#[test]
fn an_ab_of_two_runners_is_a_setup_error_1107() {
    let run = recorded();
    let mut other = run.clone();
    other["machine"]["model"] = json!("another cpu");
    let (code, text) = ab("runners", &[(run, other)]);
    assert_eq!(code, Some(2), "{text}");
}

/// A run on a CPU model with no baseline entry compares nothing: the tool never answers it
/// with exit 0, which the workflow would show green.
#[test]
fn a_run_on_an_unknown_cpu_does_not_end_green_1107() {
    let mut run = recorded();
    run["machine"]["model"] = json!("a CPU model no entry names");
    let dir = scratch("unknown");
    let run_path = dir.join("run.json");
    std::fs::write(&run_path, serde_json::to_vec(&run).unwrap()).unwrap();
    let baseline = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benches/baseline.json");
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .arg("--from-run")
        .arg(&run_path)
        .arg("--baseline")
        .arg(&baseline)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("NO BASELINE ENTRY: "), "{stdout}");
    assert!(stdout.contains("a CPU model no entry names"), "{stdout}");
}

/// The new modes refuse each other and their misuse before any bench runs: each answer is a
/// setup error (exit 2) naming its refusal.
#[test]
fn the_new_modes_refuse_each_other_1107() {
    let cases: [(&[&str], &str); 5] = [
        (
            &["--ab", "a", "b", "--ab", "a", "b", "--ab", "a", "b"],
            "one or two attempts",
        ),
        (
            &["--ab", "a", "b", "--skip", "wire_codec"],
            "cannot use --skip",
        ),
        (&["--repo", "x"], "--repo names the tree"),
        (&["--measure", "--from-run", "r"], "separate modes"),
        (&["--ab", "a", "b", "--record"], "separate modes"),
    ];
    for (args, words) in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains(words), "{args:?}: {stderr}");
    }
}

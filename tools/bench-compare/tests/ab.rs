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

/// Two trees whose script corpus differs (#1247): the binary judges the rows that read no
/// corpus, names each `script_spend` row as not comparable in the table and after the verdict,
/// and counts them in the verdict's line; a slowed row that reads no corpus still fails in two
/// attempts. RED before #1247: exit 2, `an A/B's base and head read other script corpora`.
#[test]
fn a_corpus_that_differs_names_its_rows_and_judges_the_rest_1247() {
    let base = recorded();
    let mut head = scaled(&base, 3.0, Some("script_spend/seed_block"));
    head["corpus"]["rows"] = json!(head["corpus"]["rows"].as_u64().unwrap() + 1);
    let (code, text) = ab("corpus-pass", &[(base.clone(), head.clone())]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("PASS (A/B attempt 1): median threshold is +5%; 0 rows over; 1 rows not comparable (the input differs)"),
        "{text}"
    );
    assert!(
        text.contains("| NOT COMPARABLE (the input differs) |"),
        "{text}"
    );
    assert!(
        text.contains("NOT COMPARABLE script_spend/seed_block: the input differs"),
        "{text}"
    );
    assert!(!text.contains("REGRESSION"), "{text}");
    let slowed = scaled(&head, 1.2, Some("Hashing/sha512 (1KB)"));
    let attempts = [(base.clone(), slowed.clone()), (base, slowed)];
    let (code, text) = ab("corpus-fail", &attempts);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("REGRESSION Hashing/sha512 (1KB):"), "{text}");
    assert!(
        text.contains(
            "1 rows over in both; 0 rows unresolved; 1 rows not comparable (the input differs)"
        ),
        "{text}"
    );
    assert!(
        text.contains("NOT COMPARABLE script_spend/seed_block: the input differs"),
        "{text}"
    );
}

/// Nothing comparable is a setup error, exit 2, in the tool's words, never exit 0 (#1247): a
/// base whose one row the head does not have. RED before #1247: exit 0, `PASS`.
#[test]
fn an_ab_with_nothing_comparable_is_a_setup_error_1247() {
    let head = recorded();
    let mut base = head.clone();
    let row = base["benchmarks"]["sha256"].clone();
    base["benchmarks"] = json!({ "a_bench_the_head_lacks": row });
    let (code, text) = ab("nothing", &[(base, head)]);
    assert_eq!(code, Some(2), "{text}");
    assert!(
        text.contains(
            "bench-compare: an A/B's base and head share no row whose input is the same in both"
        ),
        "{text}"
    );
    assert!(!text.contains("PASS ("), "{text}");
}

/// A row set apart in one attempt alone is judged in neither (#1247): over the threshold in the
/// attempt that compared it, it is not named as noise, and it is counted and named once.
#[test]
fn a_row_set_apart_in_one_attempt_alone_is_judged_in_neither_1247() {
    let base = recorded();
    let slowed = scaled(&base, 3.0, Some("script_spend/seed_block"));
    let mut apart = slowed.clone();
    apart["corpus"]["rows"] = json!(apart["corpus"]["rows"].as_u64().unwrap() + 1);
    let orders = [
        (
            "apart-then-over",
            [
                (base.clone(), apart.clone()),
                (base.clone(), slowed.clone()),
            ],
        ),
        (
            "over-then-apart",
            [(base.clone(), slowed), (base.clone(), apart)],
        ),
    ];
    for (name, attempts) in orders {
        let (code, text) = ab(name, &attempts);
        assert_eq!(code, Some(0), "{text}");
        assert!(
            text.contains(
                "0 rows over in both; 0 rows unresolved; 1 rows not comparable (the input differs)"
            ),
            "{text}"
        );
        assert_eq!(
            text.matches("\nNOT COMPARABLE script_spend/seed_block:")
                .count(),
            1,
            "{text}"
        );
        assert!(!text.contains("NOISE script_spend/seed_block"), "{text}");
    }
}

/// The tool's help says what `--ab` does with a row whose input differs and with an A/B that
/// has nothing to compare (#1247).
#[test]
fn the_help_names_the_rows_set_apart_and_the_empty_comparison_1247() {
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .arg("--help")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(
        text.contains("is NOT COMPARABLE: named, not judged"),
        "{text}"
    );
    assert!(
        text.contains("an A/B with no row left to compare is a setup error (exit 2)"),
        "{text}"
    );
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

/// The rows set apart over two attempts are named in one order, by name (#1247): a row
/// attempt 2 alone set apart is not left after the rows attempt 1 named.
#[test]
fn the_rows_set_apart_over_two_attempts_are_named_in_order_1247() {
    let base = recorded();
    let mut head = base.clone();
    head["corpus"]["rows"] = json!(head["corpus"]["rows"].as_u64().unwrap() + 1);
    let row = base["benchmarks"]["script_spend/seed_block"].clone();
    let mut base_two = base.clone();
    base_two["benchmarks"]["script_spend/a_row_ahead"] = row.clone();
    let mut head_two = head.clone();
    head_two["benchmarks"]["script_spend/a_row_ahead"] = row;
    let (code, text) = ab("order", &[(base, head), (base_two, head_two)]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("2 rows not comparable (the input differs)"),
        "{text}"
    );
    let ahead = text.find("\nNOT COMPARABLE script_spend/a_row_ahead:");
    let after = text.find("\nNOT COMPARABLE script_spend/seed_block:");
    assert!(ahead.is_some() && ahead < after, "{text}");
}

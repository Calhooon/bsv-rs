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

/// The rows `numbers` gained after its opening rows (#514), as `NUMBER_BENCHES_HELD` names
/// them: the product, the square and the quotient at 4 KiB, 64 KiB and 1 MiB, and the sum,
/// the product, the square and the quotient at 32 to 512 bytes.
const COUNT_ROWS: &str = "numbers at the counts' sizes";

/// The rows `Script Parsing` gained after the entries of 2026-12-06 and 2026-12-07 were
/// recorded: the two walkers over each script of pushes `benches/script_bench.rs` builds. An
/// entry holds them whole or not at all.
fn walk_rows() -> Vec<String> {
    let mut scripts = vec![
        "10,000 one-byte opcodes".to_string(),
        "1,000 pushes of 32 bytes".to_string(),
    ];
    for name in ["OP_PUSHDATA1", "OP_PUSHDATA2", "OP_PUSHDATA4"] {
        scripts.push(format!("1,000 {name} pushes of 100 bytes"));
    }
    let mut ids = Vec::new();
    for script in &scripts {
        ids.push(format!("Script Parsing/Script::chunks ({script})"));
        if script != "10,000 one-byte opcodes" {
            ids.push(format!("Script Parsing/Script::truncated_push ({script})"));
        }
    }
    ids
}

/// Every entry holds the rows the entry that sorts ahead holds, less the rows of
/// [`HOSTED_SKIP`] where either of the two skipped it by name, less the rows of a number
/// bench that either of the two holds none of (an entry recorded before the number benches,
/// which the tool reads as `NOT IN THE RUN`), and less [`COUNT_ROWS`] where either holds none
/// of them (an entry recorded before those rows), and less the rows of [`walk_rows`] where
/// either holds none of them. An entry that lacks a row for any other reason, that holds some
/// of [`walk_rows`] alone, or that names another skip, is refused.
fn same_rows(platforms: &serde_json::Map<String, Value>) -> Result<(), String> {
    let skips_large = |run: &Value| {
        run["skipped"]
            .as_array()
            .is_some_and(|a| a.iter().any(|b| b == HOSTED_SKIP))
    };
    let holds_none = |run: &Value, bench: &str| {
        let prefix = format!("{bench}/");
        !run["benchmarks"]
            .as_object()
            .unwrap()
            .keys()
            .any(|id| id.starts_with(&prefix))
    };
    let count_rows = number_rows(COUNT_ROWS);
    let holds_no_count_row = |run: &Value| {
        let rows = run["benchmarks"].as_object().unwrap();
        !count_rows.iter().any(|id| rows.contains_key(id))
    };
    let walk = walk_rows();
    let walk_held = |run: &Value| {
        let rows = run["benchmarks"].as_object().unwrap();
        walk.iter().filter(|id| rows.contains_key(*id)).count()
    };
    let inventory = |run: &Value, dropped: &[String], less: (bool, bool)| -> Vec<String> {
        run["benchmarks"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|id| !dropped.iter().any(|prefix| id.starts_with(prefix)))
            .filter(|id| !(less.0 && count_rows.contains(id)))
            .filter(|id| !(less.1 && walk.contains(id)))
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
        let mut dropped = Vec::new();
        if skips_large(run) || skips_large(first) {
            dropped.push(format!("{HOSTED_SKIP}/"));
        }
        for bench in ["numbers", HOSTED_SKIP] {
            if holds_none(run, bench) || holds_none(first, bench) {
                dropped.push(format!("{bench}/"));
            }
        }
        if !matches!(walk_held(run), 0 | 9) {
            return Err(format!("{key}: the walkers' rows whole or none"));
        }
        let less = (
            holds_no_count_row(run) || holds_no_count_row(first),
            walk_held(run) == 0 || walk_held(first) == 0,
        );
        if inventory(run, &dropped, less) != inventory(first, &dropped, less) {
            return Err(format!(
                "{key}: the same benchmark rows as every entry, less {HOSTED_SKIP} where skipped"
            ));
        }
    }
    Ok(())
}

/// The entries the committed baseline holds, by key. A record on a machine
/// with no entry adds one here in the same pull request.
const RECORDED_KEYS: [&str; 4] = [
    "linux-x86_64 / AMD EPYC 7763 64-Core Processor / 4 cores",
    "linux-x86_64 / AMD EPYC 9V74 80-Core Processor / 4 cores",
    "linux-x86_64 / INTEL(R) XEON(R) PLATINUM 8573C / 4 cores",
    "macos-aarch64 / Apple M1 / 8 cores",
];

/// The number benches each committed entry holds, by key: the AMD EPYC
/// 7763 entry was recorded before them, the Intel Xeon entry with `numbers` (a hosted record
/// skips `numbers_large` by name), the Apple M1 entry with both (#1347), the AMD EPYC 9V74
/// entry with `numbers` and [`COUNT_ROWS`]. A number bench an entry holds, it holds whole
/// (every row `number_rows` names), and [`COUNT_ROWS`] whole where it is named here.
/// Recording an entry again moves its row here.
const NUMBER_BENCHES_HELD: [(&str, &[&str]); 4] = [
    (
        "linux-x86_64 / AMD EPYC 7763 64-Core Processor / 4 cores",
        &[],
    ),
    (
        "linux-x86_64 / AMD EPYC 9V74 80-Core Processor / 4 cores",
        &["numbers", COUNT_ROWS],
    ),
    (
        "linux-x86_64 / INTEL(R) XEON(R) PLATINUM 8573C / 4 cores",
        &["numbers"],
    ),
    (
        "macos-aarch64 / Apple M1 / 8 cores",
        &["numbers", "numbers_large"],
    ),
];

/// The entries that hold the rows of [`walk_rows`], by key: each other entry was recorded
/// before them. Recording an entry again moves its key here.
const WALKERS_HELD: [&str; 1] = ["linux-x86_64 / AMD EPYC 9V74 80-Core Processor / 4 cores"];

/// The entries that name [`HOSTED_SKIP`] as skipped, by key: the hosted records since that
/// skip. Each other entry names no skip.
const HOSTED_SKIP_NAMED: [&str; 2] = [
    "linux-x86_64 / AMD EPYC 9V74 80-Core Processor / 4 cores",
    "linux-x86_64 / INTEL(R) XEON(R) PLATINUM 8573C / 4 cores",
];

/// The number benches `run` holds any row of, and an error naming the first row a held bench
/// lacks.
fn number_benches_held(run: &Value) -> Result<Vec<&'static str>, String> {
    let rows = run["benchmarks"].as_object().unwrap();
    let mut held = Vec::new();
    for bench in ["numbers", "numbers_large"] {
        let prefix = format!("{bench}/");
        if rows.keys().any(|id| id.starts_with(&prefix)) {
            if let Some(id) = number_rows(bench)
                .into_iter()
                .find(|id| !rows.contains_key(id))
            {
                return Err(format!("{bench} lacks {id}"));
            }
            held.push(bench);
        }
    }
    let count_rows = number_rows(COUNT_ROWS);
    if count_rows.iter().any(|id| rows.contains_key(id)) {
        if let Some(id) = count_rows.iter().find(|id| !rows.contains_key(*id)) {
            return Err(format!("{COUNT_ROWS} lacks {id}"));
        }
        if !held.contains(&"numbers") {
            return Err(format!("{COUNT_ROWS} without the opening rows"));
        }
        held.push(COUNT_ROWS);
    }
    Ok(held)
}

/// The entries recorded with the count of retained outputs on a tree whose reader copied an
/// input's scripts for the run (#91): the memory line fails such a run by one row, as it
/// should, and the entry stands as the record of its tree until its machine records it
/// again. A comparison judges the head's memory line, never the entry's.
const NOT_FLAT_HELD: [&str; 1] = ["linux-x86_64 / AMD EPYC 9V74 80-Core Processor / 4 cores"];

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
        let pinned = NUMBER_BENCHES_HELD
            .iter()
            .find(|(k, _)| k == key)
            .unwrap()
            .1;
        assert_eq!(
            number_benches_held(run),
            Ok(pinned.to_vec()),
            "{key}: the number benches this entry holds"
        );
        let rows = run["benchmarks"].as_object().unwrap();
        assert_eq!(
            walk_rows().iter().all(|id| rows.contains_key(id)),
            WALKERS_HELD.contains(&key.as_str()),
            "{key}: the walker rows this entry holds"
        );
        let skips = if HOSTED_SKIP_NAMED.contains(&key.as_str()) {
            json!([HOSTED_SKIP])
        } else {
            Value::Null
        };
        assert_eq!(
            run.get("skipped").unwrap_or(&Value::Null),
            &skips,
            "{key}: the skips this entry names"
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
        let not_flat: Vec<&str> = stdout
            .lines()
            .filter(|l| l.starts_with("NOT FLAT"))
            .map(|l| l.split(':').next().unwrap())
            .collect();
        if NOT_FLAT_HELD.contains(&key.as_str()) {
            assert_eq!(not_flat, ["NOT FLAT bytes/scripts/100 MB"], "{key}");
            let recorded = "NOT FLAT bytes/scripts/100 MB: the peak grows 490531 bytes ";
            assert!(stdout.contains(recorded), "{key}: {stdout}");
            assert_eq!(out.status.code(), Some(1), "{key}: {stderr}{stdout}");
        } else {
            assert_eq!(not_flat, [""; 0], "{key}");
            assert_eq!(out.status.code(), Some(0), "{key}: {stderr}{stdout}");
        }
        // An entry recorded before the number benches (#514) holds none of their rows: they are
        // not counted, and each is named, until that machine's entry is recorded again. An entry
        // recorded with them counts each it holds or skipped by name.
        let held = |bench: &str| {
            let prefix = format!("{bench}/");
            run["benchmarks"]
                .as_object()
                .unwrap()
                .keys()
                .any(|id| id.starts_with(&prefix))
        };
        let skipped = |bench: &str| {
            run["skipped"]
                .as_array()
                .is_some_and(|a| a.iter().any(|b| b == bench))
        };
        let mut measured = 11;
        for bench in ["numbers", "numbers_large"] {
            let named = format!("NOT IN THE RUN {bench}: recorded before the bench");
            if held(bench) || skipped(bench) {
                assert!(!stdout.contains(&named), "{key}: {stdout}");
                measured -= usize::from(skipped(bench));
            } else {
                assert!(stdout.contains(&named), "{key}: {stdout}");
                measured -= 1;
            }
        }
        assert!(
            stdout.contains(&format!("PASS ({measured} of 11 benches measured)")),
            "{key}: {stdout}"
        );
        // An entry that holds `numbers` without the rows it gained later names them.
        let named = "NOT IN THE RUN numbers/{mul,sqr,divrem}/{oracle,engine}/{4096,65536,1048576} and numbers/{add,mul,sqr,divrem}/{oracle,engine}/{32,64,128,256,512}: recorded before the rows";
        assert_eq!(
            stdout.contains(named),
            pinned.contains(&"numbers") && !pinned.contains(&COUNT_ROWS),
            "{key}: {stdout}"
        );
    }
}

/// The rows of a number bench, as `benches/numbers.rs` and `benches/numbers_large.rs` name them:
/// the opening rows of `numbers`, [`COUNT_ROWS`] (the rows that bench gained later), or the
/// rows of `numbers_large`.
fn number_rows(bench: &str) -> Vec<String> {
    const MIB: usize = 1 << 20;
    let mut ids = Vec::new();
    if bench == COUNT_ROWS {
        for op in ["mul", "sqr", "divrem"] {
            for side in ["oracle", "engine"] {
                for n in [4096, 65_536, MIB] {
                    ids.push(format!("numbers/{op}/{side}/{n}"));
                }
            }
        }
        for op in ["add", "mul", "sqr", "divrem"] {
            for side in ["oracle", "engine"] {
                for n in [32, 64, 128, 256, 512] {
                    ids.push(format!("numbers/{op}/{side}/{n}"));
                }
            }
        }
    } else if bench == "numbers" {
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
    with(&mut whole, COUNT_ROWS);
    with(&mut whole, "numbers_large");
    let mut hosted = base.clone();
    with(&mut hosted, "numbers");
    with(&mut hosted, COUNT_ROWS);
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

/// An entry recorded before the number benches beside one recorded with both (#1347, the quiet
/// host's entry recorded again while the hosted one waits for its dispatch): the same rows, less
/// the number benches' that the older entry holds none of. An entry that holds some of a number
/// bench's rows and not all of them is still refused.
#[test]
fn an_entry_recorded_before_the_number_benches_stands_beside_a_whole_one_1347() {
    let base = recorded();
    let row = base["benchmarks"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let mut before = base.clone();
    before["benchmarks"]
        .as_object_mut()
        .unwrap()
        .retain(|id, _| !id.starts_with("numbers/") && !id.starts_with("numbers_large/"));
    let mut whole = base.clone();
    for bench in ["numbers", "numbers_large"] {
        for id in number_rows(bench) {
            whole["benchmarks"][id] = row.clone();
        }
    }
    whole["machine"]["cores"] = json!(base["machine"]["cores"].as_u64().unwrap() + 1);
    let platforms = json!({ key_of(&before): before.clone(), key_of(&whole): whole.clone() });
    same_rows(platforms.as_object().unwrap()).unwrap();

    let mut partial = before.clone();
    partial["benchmarks"]["numbers/small/add/4"] = row;
    let refused = json!({ key_of(&partial): partial, key_of(&whole): whole });
    assert!(same_rows(refused.as_object().unwrap()).is_err());
}

/// An entry recorded before the rows `numbers` gained for the counts beside one recorded with
/// them (#514, one machine's entry recorded again while another's waits): the same rows, less
/// those. An entry that holds some of them and not all is refused, by the file's test and by
/// the tool, and so is one that holds them without the bench's opening rows.
#[test]
fn an_entry_recorded_before_the_rows_of_the_counts_stands_beside_a_whole_one_514() {
    let base = recorded();
    let row = base["benchmarks"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    let mut before = base.clone();
    before["benchmarks"]
        .as_object_mut()
        .unwrap()
        .retain(|id, _| !id.starts_with("numbers/") && !id.starts_with("numbers_large/"));
    for id in number_rows("numbers") {
        before["benchmarks"][id] = row.clone();
    }
    before["skipped"] = json!(["numbers_large"]);
    let mut whole = before.clone();
    for id in number_rows(COUNT_ROWS) {
        whole["benchmarks"][id] = row.clone();
    }
    whole["machine"]["cores"] = json!(base["machine"]["cores"].as_u64().unwrap() + 1);
    assert_eq!(number_benches_held(&before), Ok(vec!["numbers"]));
    assert_eq!(number_benches_held(&whole), Ok(vec!["numbers", COUNT_ROWS]));
    let platforms = json!({ key_of(&before): before.clone(), key_of(&whole): whole.clone() });
    same_rows(platforms.as_object().unwrap()).unwrap();
    // Each passes against the file whole; the older one is named, the whole one is not.
    let named = "NOT IN THE RUN numbers/{mul,sqr,divrem}/{oracle,engine}/{4096,65536,1048576} and numbers/{add,mul,sqr,divrem}/{oracle,engine}/{32,64,128,256,512}: recorded before the rows";
    for (run, says) in [(&before, true), (&whole, false)] {
        let out = compare("count-rows", run, platforms.clone());
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(0), "{stdout}");
        assert_eq!(stdout.contains(named), says, "{stdout}");
    }
    // A fresh run's rows against the older entry of its own machine: the inventory changed.
    let mut fresh = whole.clone();
    fresh["machine"] = before["machine"].clone();
    let out = compare("count-rows-fresh", &fresh, platforms.clone());
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("benchmark inventory changed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    for id in number_rows(COUNT_ROWS) {
        let mut partial = before.clone();
        partial["benchmarks"][id.as_str()] = row.clone();
        assert!(number_benches_held(&partial).is_err(), "{id}");
        let out = compare("count-rows-partial", &partial, platforms.clone());
        assert_eq!(out.status.code(), Some(2), "{id}");
        let refused = json!({ key_of(&partial): partial, key_of(&whole): whole.clone() });
        assert!(same_rows(refused.as_object().unwrap()).is_err(), "{id}");

        let mut cut = whole.clone();
        cut["benchmarks"].as_object_mut().unwrap().remove(&id);
        assert!(number_benches_held(&cut).is_err(), "{id}");
        let mut other = whole.clone();
        other["machine"]["cores"] = json!(base["machine"]["cores"].as_u64().unwrap() + 2);
        let refused = json!({ key_of(&other): other, key_of(&cut): cut });
        assert!(same_rows(refused.as_object().unwrap()).is_err(), "{id}");
    }
    let mut alone = whole.clone();
    for id in number_rows("numbers") {
        alone["benchmarks"].as_object_mut().unwrap().remove(&id);
    }
    assert!(number_benches_held(&alone).is_err());
}

/// The pin of [`NUMBER_BENCHES_HELD`] on the committed Apple M1 entry (#1347): that entry with
/// every row of one number bench deleted holds another set of number benches, and with one row
/// of it deleted is refused, so neither hand edit passes the file's test.
#[test]
fn an_entry_that_loses_the_rows_of_a_number_bench_no_longer_matches_its_pin_1347() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../benches/baseline.json");
    let baseline: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let key = "macos-aarch64 / Apple M1 / 8 cores";
    let entry = &baseline["platforms"][key];
    let pinned = NUMBER_BENCHES_HELD
        .iter()
        .find(|(k, _)| *k == key)
        .unwrap()
        .1;
    assert_eq!(number_benches_held(entry), Ok(pinned.to_vec()));
    for bench in ["numbers", "numbers_large"] {
        let prefix = format!("{bench}/");
        let mut gone = entry.clone();
        gone["benchmarks"]
            .as_object_mut()
            .unwrap()
            .retain(|id, _| !id.starts_with(&prefix));
        assert_ne!(number_benches_held(&gone), Ok(pinned.to_vec()), "{bench}");

        let mut cut = entry.clone();
        let one = number_rows(bench).pop().unwrap();
        cut["benchmarks"].as_object_mut().unwrap().remove(&one);
        assert!(number_benches_held(&cut).is_err(), "{bench}");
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

/// A run measured in a relinked layout (`--measure --layout K`, #1346) enters no record and no
/// p99 comparison, as a run of an extra feature enters neither: `--from-run --record` refuses it
/// with exit 2 and writes no baseline (a recorded run is a fresh one, and `--layout` is
/// `--measure`'s alone), and the comparison refuses it in its own words, against the matching
/// entry and against an entry that names the same layout.
#[test]
fn a_run_of_a_layout_enters_no_record_and_no_comparison_1346() {
    let run = recorded();
    let key = key_of(&run);
    let mut relinked = run.clone();
    relinked["settings"]["layout"] = json!(1);
    let words = "a run measured with --layout enters no record and no p99 comparison";

    let dir = scratch("layout-record");
    let run_path = dir.join("run.json");
    let baseline_path = dir.join("baseline.json");
    std::fs::write(&run_path, serde_json::to_vec(&relinked).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
        .arg("--from-run")
        .arg(&run_path)
        .arg("--record")
        .arg("--baseline")
        .arg(&baseline_path)
        .output()
        .unwrap();
    let written = baseline_path.exists();
    std::fs::remove_dir_all(&dir).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(!written, "a refused run writes no baseline");

    let out = compare("layout-compare", &relinked, json!({ key.clone(): run }));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains(words), "{stderr}");
    // An entry written by hand with the same layout: the run is still refused.
    let out = compare("layout-entry", &relinked, json!({ key: relinked.clone() }));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains(words), "{stderr}");
}

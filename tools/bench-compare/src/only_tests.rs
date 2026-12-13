//! `--measure --only ID` (#1183): the filter, the inventory's refusal with near ids, the cargo
//! arguments of a whole run unchanged, and what a narrowed run's `run.json` holds.
#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
use super::*;

fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

/// The unit fixture narrowed to `rows`: those rows alone, no memory line, `only` named.
fn narrowed(rows: &[&str]) -> Run {
    let mut run = tests::fixture();
    run.benchmarks.retain(|id, _| rows.contains(&id.as_str()));
    run.memory.clear();
    run.only = only::normalized(&ids(rows)).unwrap();
    run
}

#[test]
fn the_filter_is_anchored_and_escapes_the_regex_meta_characters_1183() {
    assert_eq!(only::filter(&ids(&["sha256"])), "^(sha256)$");
    assert_eq!(
        only::filter(&ids(&[
            "Hashing/sha256 (1KB)",
            "Key Derivation/PrivateKey::derive_child",
            "a.b|c*d+e?[f]{g}^h$i#j&k-l~m\\n",
        ])),
        "^(Hashing/sha256 \\(1KB\\)|Key Derivation/PrivateKey::derive_child|\
         a\\.b\\|c\\*d\\+e\\?\\[f\\]\\{g\\}\\^h\\$i\\#j\\&k\\-l\\~m\\\\n)$"
    );
}

#[test]
fn the_list_output_is_read_as_the_benches_ids_1183() {
    let stdout =
        "BSV_BENCH_CORPUS {}\nsha256: benchmark\nHashing/sha256 (1KB): benchmark\n\nnoise\n";
    assert_eq!(
        only::listed(stdout),
        ids(&["sha256", "Hashing/sha256 (1KB)"])
    );
}

#[test]
fn an_id_is_looked_for_in_its_prefix_bench_or_the_four_unprefixed_1183() {
    assert_eq!(
        only::candidates("merkle_path/verify_depth20_10000"),
        ["merkle_path"]
    );
    assert_eq!(
        only::candidates("script_spend/seed_block"),
        ["script_spend"]
    );
    assert_eq!(
        only::candidates("sha256"),
        [
            "hash_bench",
            "primitives_bench",
            "script_bench",
            "memory_bench"
        ]
    );
    // A bench name without the slash is no prefix.
    assert_eq!(only::candidates("wire_codecs/x").len(), 4);
    // A row of `numbers` is looked for in the bench that holds its 1 MiB rows too, whose ids
    // carry `numbers` as their prefix; a row of the large bench in that bench alone.
    assert_eq!(
        only::candidates("numbers/mul/engine/1048576"),
        ["numbers", "numbers_mib"]
    );
    assert_eq!(
        only::candidates("numbers_large/mul/engine/1048576"),
        ["numbers_large"]
    );
}

/// A 1 MiB row of `numbers` is found in the bench that holds it and run from there, after
/// `numbers` where a row of each is named, whichever is named earlier.
#[test]
fn a_mib_row_of_numbers_is_run_from_its_own_bench_514() {
    let mut inventory = inventory();
    inventory.insert("numbers", vec!["numbers/mul/engine/65536".to_string()]);
    inventory.insert(
        "numbers_mib",
        vec!["numbers/mul/engine/1048576".to_string()],
    );
    let mib = ids(&["numbers/mul/engine/1048576"]);
    assert_eq!(
        only::benches_for(&mib, &inventory).unwrap(),
        ["numbers_mib"]
    );
    let both = ids(&[
        "numbers/mul/engine/1048576",
        "sha256",
        "numbers/mul/engine/65536",
    ]);
    assert_eq!(
        only::benches_for(&both, &inventory).unwrap(),
        ["hash_bench", "numbers", "numbers_mib"]
    );
    // A base tree before the split lists the row in `numbers` itself.
    inventory.insert("numbers_mib", Vec::new());
    inventory.insert("numbers", vec!["numbers/mul/engine/1048576".to_string()]);
    assert_eq!(only::benches_for(&mib, &inventory).unwrap(), ["numbers"]);
}

fn inventory() -> BTreeMap<&'static str, Vec<String>> {
    BTreeMap::from([
        (
            "hash_bench",
            ids(&["sha256", "sha512", "sha256d", "hash160", "sha256_hmac"]),
        ),
        (
            "primitives_bench",
            ids(&["Hashing/sha256 (1KB)", "Hashing/sha512 (1KB)"]),
        ),
        (
            "script_bench",
            ids(&["Script Parsing/Script::from_hex (P2PKH)"]),
        ),
        ("memory_bench", Vec::new()),
        ("merkle_path", ids(&["merkle_path/verify_depth20_10000"])),
    ])
}

#[test]
fn the_named_rows_run_their_own_benches_in_the_whole_runs_order_1183() {
    let benches = only::benches_for(
        &ids(&[
            "merkle_path/verify_depth20_10000",
            "Hashing/sha512 (1KB)",
            "sha256",
        ]),
        &inventory(),
    )
    .unwrap();
    assert_eq!(benches, ["hash_bench", "primitives_bench", "merkle_path"]);
}

#[test]
fn an_id_that_names_no_row_is_refused_with_the_ids_near_it_1183() {
    let error = only::benches_for(&ids(&["sha256", "Hashing/sha265 (1KB)"]), &inventory())
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("--only Hashing/sha265 (1KB): no bench of this tree lists such a row; the ids near it: Hashing/sha256 (1KB), Hashing/sha512 (1KB)"),
        "{error}"
    );
    let error = only::benches_for(&ids(&["merkle_path/verify_depth20"]), &inventory())
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "--only merkle_path/verify_depth20: no bench of this tree lists such a row; the ids near it: merkle_path/verify_depth20_10000"
    );
    // A bench that listed nothing (a tree without it, or a corpus not set) names no near id.
    let error = only::benches_for(&ids(&["script_spend/seed_block"]), &inventory())
        .unwrap_err()
        .to_string();
    assert!(
        error.ends_with("the ids near it: none (no bench that could hold it listed a row)"),
        "{error}"
    );
}

#[test]
fn a_whole_runs_cargo_arguments_are_unchanged_1183() {
    let targets = ["hash_bench", "beef_stream", "beef_stream_memory"];
    let expected = [
        "bench",
        "--locked",
        "--features",
        "wallet",
        "--bench",
        "hash_bench",
        "--bench",
        "beef_stream",
        "--bench",
        "beef_stream_memory",
        "--",
        "--noplot",
        "--sample-size",
        "100",
        "--warm-up-time",
        "1",
        "--measurement-time",
        "3",
    ];
    assert_eq!(
        only::bench_args(&targets, &Settings::default(), &[]),
        expected
    );
    let narrowed = only::bench_args(&["hash_bench"], &Settings::default(), &ids(&["sha256"]));
    assert_eq!(narrowed.last().unwrap(), "^(sha256)$");
    assert_eq!(narrowed.len(), 15);
}

#[test]
fn a_whole_runs_json_is_written_byte_for_byte_as_before_1183() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/whole_run.json");
    let bytes = fs::read(path).unwrap();
    let run: Run = serde_json::from_slice(&bytes).unwrap();
    assert!(run.only.is_empty());
    validate_run(&run).unwrap();
    assert_eq!(serde_json::to_vec_pretty(&run).unwrap(), bytes);
}

#[test]
fn a_narrowed_runs_json_holds_the_named_rows_alone_and_its_only_member_1183() {
    let run = narrowed(&["sha512", "sha256"]);
    validate_measured(&run).unwrap();
    let json: Value = serde_json::from_slice(&serde_json::to_vec_pretty(&run).unwrap()).unwrap();
    assert_eq!(json["only"], serde_json::json!(["sha256", "sha512"]));
    let rows: Vec<&String> = json["benchmarks"].as_object().unwrap().keys().collect();
    assert_eq!(rows, ["sha256", "sha512"]);
    assert_eq!(json["memory"], serde_json::json!([]));
    // Read back, it is the same run.
    let back: Run = serde_json::from_value(json).unwrap();
    assert_eq!(back.only, run.only);
}

#[test]
fn a_narrowed_run_holding_another_row_or_missing_one_is_refused_1183() {
    let mut extra = narrowed(&["sha256"]);
    extra.benchmarks.insert(
        "sha512".into(),
        tests::fixture().benchmarks["sha512"].clone(),
    );
    let error = validate_measured(&extra).unwrap_err().to_string();
    assert!(error.contains("not named [\"sha512\"]"), "{error}");
    let mut missing = narrowed(&["sha256"]);
    missing.only = ids(&["sha256", "sha512"]);
    let error = validate_measured(&missing).unwrap_err().to_string();
    assert!(error.contains("missing [\"sha512\"]"), "{error}");
    let mut unsorted = narrowed(&["sha256", "sha512"]);
    unsorted.only.reverse();
    assert!(validate_measured(&unsorted).is_err());
    let mut skipping = narrowed(&["sha256"]);
    skipping.skipped = ids(&["wire_codec"]);
    assert!(validate_measured(&skipping).is_err());
}

#[test]
fn a_narrowed_run_is_no_whole_run_and_enters_no_record_1183() {
    let error = validate_run(&narrowed(&["sha256"]))
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("a run narrowed by --only is no whole run"),
        "{error}"
    );
}

#[test]
fn a_narrowed_script_spend_row_needs_the_corpus_reported_1183() {
    let mut run = tests::fixture();
    run.benchmarks
        .retain(|id, _| id == "script_spend/seed_block");
    run.memory.clear();
    run.only = ids(&["script_spend/seed_block"]);
    validate_measured(&run).unwrap();
    run.corpus = Value::Null;
    assert!(validate_measured(&run).is_err());
}

#[test]
fn the_ids_are_held_sorted_each_once_and_an_empty_id_is_refused_1183() {
    assert_eq!(
        only::normalized(&ids(&["sha512", "sha256", "sha512"])).unwrap(),
        ids(&["sha256", "sha512"])
    );
    assert!(only::normalized(&ids(&[""])).is_err());
}

#[test]
fn an_ab_over_runs_narrowed_to_other_rows_is_refused_1183() {
    let a = narrowed(&["sha256"]);
    let b = narrowed(&["sha512"]);
    let error = ab_gate(&[(a.clone(), b)]).unwrap_err().to_string();
    assert!(
        error.starts_with("an A/B's runs were narrowed to other rows"),
        "{error}"
    );
    // A whole run against a narrowed one, in either place and either attempt.
    let whole = tests::fixture();
    assert!(ab_gate(&[(whole.clone(), a.clone())]).is_err());
    assert!(ab_gate(&[(a.clone(), whole.clone())]).is_err());
    assert!(ab_gate(&[(a.clone(), a.clone()), (whole.clone(), a)]).is_err());
}

#[test]
fn an_ab_over_runs_narrowed_alike_judges_the_named_rows_1183() {
    let a = narrowed(&["sha256", "sha512"]);
    assert_eq!(ab_gate(&[(a.clone(), a.clone())]).unwrap(), Outcome::Pass);
    let mut slow = a.clone();
    for m in slow.benchmarks.values_mut() {
        m.p50_ns *= 1.5;
        m.p99_ns *= 1.5;
    }
    assert_eq!(
        ab_gate(&[(a.clone(), slow.clone())]).unwrap(),
        Outcome::Again
    );
}

#[test]
fn a_runs_cargo_arguments_are_recorded_in_order_1346() {
    let targets = ["hash_bench", "beef_stream"];
    let args = only::bench_args(&targets, &Settings::default(), &["a/b".to_string()]);
    let dir = std::env::temp_dir().join(format!("bench-compare-args-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    only::record_args(&dir, &args).unwrap();
    let text = std::fs::read(dir.join(only::CARGO_ARGS_FILE)).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let read: Vec<String> = serde_json::from_slice(&text).unwrap();
    assert_eq!(read, args);
    assert_eq!(only::CARGO_ARGS_FILE, "cargo.json");
}

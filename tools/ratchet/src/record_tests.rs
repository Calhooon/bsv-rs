use super::*;
use crate::model::Snapshot;

/// The seven counters' slots of `metrics`, in the order `Metrics::counters` names them.
fn slot(metrics: &mut Metrics, index: usize) -> &mut usize {
    match index {
        0 => &mut metrics.files_over_800,
        1 => &mut metrics.unwrap_expect,
        2 => &mut metrics.functions_over_60,
        3 => &mut metrics.cognitive_complexity_over_25,
        4 => &mut metrics.missing_docs,
        5 => &mut metrics.duplicate_windows_40,
        _ => &mut metrics.pedantic_warnings,
    }
}

/// A record of the modules `auth` and `wallet`, the counter `index` of `module` at `value` and
/// every other counter 0.
fn one_counter(module: &str, index: usize, value: usize) -> Record {
    let mut record = Record::default();
    record.module("auth");
    record.module("wallet");
    let entry = record.module(module);
    *slot(&mut entry.metrics, index) = value;
    record
}

fn name(index: usize) -> &'static str {
    Metrics::default().counters()[index].0
}

#[test]
fn a_module_record_equal_to_the_measurement_passes_for_every_counter() {
    for index in 0..7 {
        let record = one_counter("auth", index, 5);
        assert!(record.verdict(&record, None).is_empty(), "{index}");
        assert!(
            record.verdict(&record, Some(&record.totals())).is_empty(),
            "{index}"
        );
    }
}

#[test]
fn a_module_record_above_the_measurement_is_refused_naming_the_module_and_counter() {
    for index in 0..7 {
        let measured = one_counter("wallet", index, 5);
        let record = one_counter("wallet", index, 6);
        let failures = measured.verdict(&record, None);
        let expected = format!(
            "module wallet: {}: the record 6 stands above the measured 5 (-1); lower the record \
             to what the tree measures",
            name(index)
        );
        assert_eq!(failures, [expected], "{index}");
    }
}

#[test]
fn a_module_measured_above_its_record_is_refused_naming_the_module_and_counter() {
    for index in 0..7 {
        let measured = one_counter("auth", index, 6);
        let record = one_counter("auth", index, 5);
        let failures = measured.verdict(&record, None);
        let expected = format!("module auth: {}: 6 > 5 (+1)", name(index));
        assert!(failures.contains(&expected), "{index}: {failures:?}");
        assert!(
            failures
                .iter()
                .all(|failure| !failure.contains("stands above")),
            "{failures:?}"
        );
    }
}

/// A count moved from one module's file to another's, the totals unchanged, is refused on both
/// modules: each module's file holds that module's measurement.
#[test]
fn a_count_filed_under_the_wrong_module_is_refused_though_the_totals_agree() {
    let measured = one_counter("auth", 1, 3);
    let record = one_counter("wallet", 1, 3);
    assert_eq!(measured.totals(), record.totals());
    let failures = measured.verdict(&record, None);
    assert_eq!(
        failures,
        [
            "module auth: unwrap_expect: 3 > 0 (+3)",
            "module wallet: unwrap_expect: the record 3 stands above the measured 0 (-3); lower \
             the record to what the tree measures",
        ]
    );
}

#[test]
fn a_module_on_one_side_alone_is_refused_even_with_no_count() {
    let measured = one_counter("auth", 1, 0);
    let mut record = measured.clone();
    record.module("storage");
    assert_eq!(
        measured.verdict(&record, None),
        [
            "module storage: the record has a file for a module the tree does not hold; write \
             the record again"
        ]
    );
    assert_eq!(
        record.verdict(&measured, None),
        [
            "module storage: the tree holds the module and the record has no file for it; write \
             the record again"
        ]
    );
}

#[test]
fn the_cross_module_number_must_equal_its_measurement() {
    let mut measured = one_counter("auth", 5, 2);
    measured.tree.duplicate_windows_40_across_modules = 4;
    let mut record = measured.clone();
    record.tree.duplicate_windows_40_across_modules = 5;
    assert_eq!(
        measured.verdict(&record, None),
        [
            "duplicate_windows_40_across_modules: the record 5 stands above the measured 4 (-1); \
             lower the record to what the tree measures"
        ]
    );
    assert_eq!(
        record.verdict(&measured, None),
        ["duplicate_windows_40_across_modules: 5 > 4 (+1)"]
    );
    assert!(measured.verdict(&measured, None).is_empty());
}

/// `--against` compares the totals: a count that moves from one module to another, or a
/// duplicate window that moves between a module's part and the cross-module part, is no rise;
/// a total above the line's is refused, named by the counter.
#[test]
fn the_check_against_the_line_reads_the_totals() {
    let line = one_counter("auth", 2, 4);
    let moved = one_counter("wallet", 2, 4);
    assert!(moved.verdict(&moved, Some(&line.totals())).is_empty());

    let mut within = one_counter("auth", 5, 3);
    within.tree.duplicate_windows_40_across_modules = 1;
    let mut across = one_counter("auth", 5, 1);
    across.tree.duplicate_windows_40_across_modules = 3;
    assert!(across.verdict(&across, Some(&within.totals())).is_empty());

    let raised = one_counter("wallet", 2, 5);
    assert_eq!(
        raised.verdict(&raised, Some(&line.totals())),
        ["recorded baseline: functions_over_60: 5 > 4 (+1)"]
    );
    let mut grown = across.clone();
    grown.tree.duplicate_windows_40_across_modules = 4;
    assert_eq!(
        grown.verdict(&grown, Some(&within.totals())),
        ["recorded baseline: duplicate_windows_40: 5 > 4 (+1)"]
    );
}

/// A file over 800 lines is refused by its count against its module's record and against the
/// line's; and where the record and the line hold it, the hard limit refuses it
/// (`Details::hard_limit_failures`; `main.rs`, the 801-line test), so no record admits one.
#[test]
fn a_new_file_over_800_lines_is_refused_in_its_module_and_against_the_line() {
    let measured = one_counter("auth", 0, 1);
    let record = one_counter("auth", 0, 0);
    assert_eq!(
        measured.verdict(&record, None),
        ["module auth: files_over_800: 1 > 0 (+1)"]
    );
    assert_eq!(
        measured.verdict(&measured, Some(&record.totals())),
        ["recorded baseline: files_over_800: 1 > 0 (+1)"]
    );
    let mut details = crate::details::Details::default();
    details.files_over_800.push(LargeFile {
        path: "src/auth/file_0.rs".into(),
        lines: 900,
    });
    assert_eq!(
        details.hard_limit_failures(&measured.totals().metrics),
        [
            "files_over_800: 1 > 0 (+1); a hard limit, which no record can raise",
            "files_over_800: src/auth/file_0.rs: 900 lines > 800",
        ]
    );
}

#[test]
fn a_floor_lowered_against_the_line_is_refused() {
    let floor = |percent| MutationFloor {
        percent,
        issue: "https://github.com/Calhooon/bsv-rs/issues/602".into(),
    };
    let mut line = Record::default();
    line.tree
        .mutation_floors
        .insert("src/wallet/wire/mod.rs".into(), floor(60));
    let mut lowered = line.clone();
    lowered
        .tree
        .mutation_floors
        .insert("src/wallet/wire/mod.rs".into(), floor(59));
    assert_eq!(
        lowered.verdict(&lowered, Some(&line.totals())),
        [
            "recorded baseline: mutation floor lowered: src/wallet/wire/mod.rs: 59% < 60% (-1; \
             a floor is never lowered)"
        ]
    );
    assert!(line.verdict(&line, Some(&line.totals())).is_empty());
}

#[test]
fn the_totals_sum_the_modules_and_add_the_cross_module_part() {
    let mut record = one_counter("auth", 5, 2);
    record.module("wallet").metrics.duplicate_windows_40 = 3;
    record.module("wallet").metrics.unwrap_expect = 1;
    record.tree.duplicate_windows_40_across_modules = 4;
    let totals = record.totals();
    assert_eq!(totals.metrics.duplicate_windows_40, 9);
    assert_eq!(totals.metrics.unwrap_expect, 1);
}

#[test]
fn a_module_file_that_names_another_module_or_another_schema_is_refused() -> crate::Result<()> {
    let record = one_counter("auth", 0, 1);
    record.validate()?;
    let mut renamed = record.clone();
    renamed.module("auth").module = "wallet".into();
    assert!(renamed.validate().is_err());
    assert!(renamed.validate_at_line().is_err());
    for old in [1, 2, 4] {
        let mut schema = record.clone();
        schema.tree.schema = old;
        assert!(schema.validate().is_err(), "schema {old}");
    }
    Ok(())
}

/// The bytes of a record of schema 2: the tree file, and the module `auth` holding `counted`
/// files over 800 lines in its counter and `files` in its inventory.
fn schema_2(counted: usize, files: &serde_json::Value) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
    let mut tree = serde_json::to_value(TreeRecord::default()).unwrap_or_default();
    tree["schema"] = serde_json::json!(2);
    let metrics = Metrics {
        files_over_800: counted,
        ..Metrics::default()
    };
    let module = serde_json::json!({
        "module": "auth",
        "metrics": serde_json::to_value(metrics).unwrap_or_default(),
        "files_over_800": files,
    });
    (
        tree.to_string().into_bytes(),
        vec![("auth.json".into(), module.to_string().into_bytes())],
    )
}

/// A record of schema 2 is read at the line, its inventory found well formed and set aside;
/// never as the record of today, and an inventory out of its rule is refused as before.
#[test]
fn a_record_of_schema_2_is_read_at_the_line_with_its_inventory_set_aside() -> crate::Result<()> {
    let big = serde_json::json!([{"path": "src/auth/big.rs", "lines": 900}]);
    let (tree, modules) = schema_2(1, &big);
    let read = Record::from_contents(&tree, modules)?;
    read.validate_at_line()?;
    assert!(read.validate().is_err(), "schema 2 read as today's record");
    assert_eq!(read.totals().metrics.files_over_800, 1);
    let words = |counted, files: serde_json::Value| {
        let (tree, modules) = schema_2(counted, &files);
        Record::from_contents(&tree, modules)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    assert_eq!(
        words(2, big.clone()),
        "modules/auth.json: invalid oversized-file inventory"
    );
    assert_eq!(
        words(
            1,
            serde_json::json!([{"path": "src/auth/big.rs", "lines": 800}])
        ),
        "modules/auth.json: invalid oversized-file inventory"
    );
    assert_eq!(
        words(
            1,
            serde_json::json!([{"path": "src/wallet/big.rs", "lines": 900}])
        ),
        "modules/auth.json: src/wallet/big.rs is no file of the module auth"
    );
    // A module file of today carries no inventory.
    let mut today = serde_json::to_value(TreeRecord::default())?;
    today["schema"] = serde_json::json!(3);
    let (_, modules) = schema_2(0, &serde_json::json!([]));
    assert!(Record::from_contents(today.to_string().as_bytes(), modules).is_err());
    Ok(())
}

#[test]
fn every_path_is_filed_under_its_top_level_module() -> crate::Result<()> {
    assert_eq!(module_of("src/lib.rs")?, CRATE_MODULE);
    assert_eq!(module_of("src/error.rs")?, CRATE_MODULE);
    assert_eq!(module_of("src/error/decline.rs")?, "error");
    assert_eq!(module_of("src/wallet/wire/reader.rs")?, "wallet");
    for path in ["tests/x.rs", "src/", "src//x.rs", "/abs/src/x.rs"] {
        assert!(module_of(path).is_err(), "{path}");
    }
    Ok(())
}

fn snapshot_of(dir: &Path) -> crate::Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    for sub in ["", MODULES_DIR] {
        for entry in std::fs::read_dir(dir.join(sub))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let key = if sub.is_empty() {
                    name
                } else {
                    format!("{sub}/{name}")
                };
                files.insert(key, std::fs::read(entry.path())?);
            }
        }
    }
    Ok(files)
}

/// `--record` rewrites only the files whose numbers changed: a change inside one module leaves
/// every other file byte for byte, two changes in two modules write two disjoint files, and the
/// file of a module the tree no longer holds is removed.
#[test]
fn a_recording_rewrites_only_the_files_whose_numbers_changed() -> crate::Result<()> {
    let dir = crate::test_support::folder("ratchet-record-write")?;
    let mut record = one_counter("auth", 1, 2);
    record.module("crate").metrics.pedantic_warnings = 7;
    record.tree.duplicate_windows_40_across_modules = 3;
    assert_eq!(
        record.write(&dir)?,
        [
            "modules/auth.json",
            "modules/crate.json",
            "modules/wallet.json",
            "tree.json"
        ]
    );
    let before = snapshot_of(&dir)?;
    assert_eq!(Record::read(&dir)?, record);
    assert!(record.write(&dir)?.is_empty(), "an unchanged record wrote");
    assert_eq!(snapshot_of(&dir)?, before);

    let mut one = record.clone();
    one.module("auth").metrics.unwrap_expect = 1;
    assert_eq!(one.write(&dir)?, ["modules/auth.json"]);
    let after = snapshot_of(&dir)?;
    for (path, bytes) in &before {
        if path != "modules/auth.json" {
            assert_eq!(after.get(path), Some(bytes), "{path} was rewritten");
        }
    }

    let mut wallet = one.clone();
    wallet.module("wallet").metrics.functions_over_60 = 1;
    let mut crate_side = one.clone();
    crate_side.module("crate").metrics.pedantic_warnings = 6;
    let wallet_side = wallet.write(&dir)?;
    one.write(&dir)?;
    let second = crate_side.write(&dir)?;
    assert_eq!(wallet_side, ["modules/wallet.json"]);
    assert_eq!(second, ["modules/crate.json"]);

    assert_eq!(one.write(&dir)?, ["modules/crate.json"]);
    let mut gone = one.clone();
    gone.modules.remove("wallet");
    assert_eq!(gone.write(&dir)?, ["modules/wallet.json"]);
    assert!(!dir.join("modules/wallet.json").try_exists()?);
    assert_eq!(Record::read(&dir)?, gone);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn a_one_file_record_is_read_as_its_totals() -> crate::Result<()> {
    let mut expected = Snapshot::new();
    expected.metrics.unwrap_expect = 6;
    expected.metrics.duplicate_windows_40 = 10;
    let text = format!(
        r#"{{"schema": 1, "source_commit": "{}", "toolchain": "{TOOLCHAIN}",
            "metrics": {}, "files_over_800": []}}"#,
        "c".repeat(40),
        serde_json::to_string(&expected.metrics)?
    );
    assert_eq!(legacy_totals(text.as_bytes())?, expected);
    assert!(legacy_totals(text.replace("\"schema\": 1", "\"schema\": 2").as_bytes()).is_err());
    // An inventory that counts a file over 800 lines and lists none is refused in words.
    let inconsistent = text.replace("\"files_over_800\":0", "\"files_over_800\":1");
    assert_ne!(inconsistent, text, "the count was not set");
    let words = legacy_totals(inconsistent.as_bytes())
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert_eq!(words, "invalid oversized-file inventory");
    Ok(())
}

#[test]
fn a_file_whose_name_starts_with_a_dot_is_passed_over_in_the_records_folders() -> crate::Result<()>
{
    let dir = crate::test_support::folder("ratchet-record-dot")?;
    let record = one_counter("auth", 1, 2);
    record.write(&dir)?;
    std::fs::write(dir.join(".DS_Store"), b"\0\x01")?;
    std::fs::write(dir.join(MODULES_DIR).join(".DS_Store"), b"\0\x01")?;
    assert_eq!(Record::read(&dir)?, record);
    // A recording leaves it where it is.
    assert!(record.write(&dir)?.is_empty(), "an unchanged record wrote");
    assert!(dir.join(MODULES_DIR).join(".DS_Store").try_exists()?);
    let contents = vec![
        (".DS_Store".to_string(), b"\0\x01".to_vec()),
        (
            "auth.json".to_string(),
            serde_json::to_vec(&record.modules["auth"])?,
        ),
        (
            "wallet.json".to_string(),
            serde_json::to_vec(&record.modules["wallet"])?,
        ),
    ];
    let tree = serde_json::to_vec(&record.tree)?;
    assert_eq!(Record::from_contents(&tree, contents)?, record);
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn any_other_file_in_the_records_folders_is_refused_naming_it() -> crate::Result<()> {
    let words = |dir: &Path| {
        Record::read(dir)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    let record = one_counter("auth", 1, 2);
    let dir = crate::test_support::folder("ratchet-record-stray")?;
    record.write(&dir)?;
    std::fs::write(dir.join("notes.txt"), "x")?;
    assert_eq!(
        words(&dir),
        "docs/ratchets/notes.txt is no file of the record, which holds tree.json and modules/ \
         alone"
    );
    std::fs::remove_file(dir.join("notes.txt"))?;
    std::fs::write(dir.join(MODULES_DIR).join("notes.txt"), "x")?;
    assert_eq!(
        words(&dir),
        "docs/ratchets/modules/notes.txt is no module file (*.json)"
    );
    std::fs::remove_file(dir.join(MODULES_DIR).join("notes.txt"))?;
    std::fs::create_dir(dir.join(MODULES_DIR).join("old.json"))?;
    assert_eq!(
        words(&dir),
        "docs/ratchets/modules/old.json is no module file (*.json)"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
use serde_json::Value;

use super::*;

/// The rows `beef_stream_memory` printed on the tree at `e059c7af4`.
fn tree() -> Vec<Value> {
    serde_json::from_str(include_str!("../tests/fixtures/memory_line_e059c7af4.json")).unwrap()
}

/// The growth of `bytes/scripts` from 1 MB to 100 MB on that tree, the retained output
/// scripts taken off: the ceiling the allowance was granted at. It only falls.
const GRANTED_AT: u64 = 490_547;

/// The rows it printed on the same tree with `BSV_BEEF_PLANT=hold`: a source that keeps
/// every byte it has handed out.
fn planted() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../tests/fixtures/memory_line_planted_hold.json"
    ))
    .unwrap()
}

fn set(rows: &mut [Value], family: &str, mode: &str, bytes: u64, field: &str, value: Value) {
    let row = rows
        .iter_mut()
        .find(|m| m["family"] == family && m["mode"] == mode && m["bytes"] == bytes)
        .unwrap();
    row[field] = value;
}

fn get(rows: &[Value], family: &str, mode: &str, bytes: u64, field: &str) -> u64 {
    rows.iter()
        .find(|m| m["family"] == family && m["mode"] == mode && m["bytes"] == bytes)
        .unwrap()[field]
        .as_u64()
        .unwrap()
}

/// `row`'s peak set so that it grows `growth` bytes from its 1 MB row once the retained
/// output scripts of both are taken off.
fn grow(rows: &mut [Value], family: &str, mode: &str, bytes: u64, growth: u64) {
    let retained = |rows: &[Value], at| {
        rows.iter()
            .find(|m| m["family"] == family && m["mode"] == mode && m["bytes"] == at)
            .unwrap()["retained_output_script_bytes"]
            .as_u64()
            .unwrap_or(0)
    };
    let small = get(rows, family, mode, MB, "peak_alloc_bytes") - retained(rows, MB);
    let peak = small + growth + retained(rows, bytes);
    set(rows, family, mode, bytes, "peak_alloc_bytes", peak.into());
}

fn bound(rows: &[Value], family: &str, mode: &str, bytes: u64, factor: u64) -> u64 {
    factor * get(rows, family, mode, bytes, "largest_element_bytes") + CHUNK + SLACK
}

/// Was `the_recorded_rows_of_the_tree_pass_with_the_scripts_row_known_not_flat_91`: the
/// standing exception is gone, and the one row past its factor is held by its allowance.
#[test]
fn the_recorded_rows_of_the_tree_pass_with_one_row_allowed_past_its_factor_91() {
    let line = judge(&tree()).unwrap().unwrap();
    assert_eq!(line.failures, Vec::<String>::new());
    assert_eq!(line.allowed.len(), 1);
    assert!(
        line.allowed[0].starts_with(&format!(
            "ALLOWED PAST ITS FACTOR bytes/scripts/100 MB: the peak grows {GRANTED_AT} bytes"
        )),
        "{}",
        line.allowed[0]
    );
    assert!(line.allowed[0].contains(
        "the allowance 91-scripts-row-above-two-elements of 2026-12-18, for this row alone"
    ));
    assert!(!fails(&tree()).unwrap());
}

/// The allowance is one row, and its ceiling is the growth recorded on the tree it was
/// granted on: a ceiling raised, a second row or another row fails here.
#[test]
fn the_allowance_is_the_scripts_row_at_100_mb_alone_and_its_ceiling_only_falls_91() {
    assert_eq!(ALLOWED.len(), 1);
    let a = &ALLOWED[0];
    assert_eq!(
        (a.name, a.granted, a.family, a.mode, a.bytes),
        (
            "91-scripts-row-above-two-elements",
            "2026-12-18",
            "bytes",
            "scripts",
            100 * MB
        )
    );
    assert!(a.ceiling <= GRANTED_AT, "the ceiling only falls");
    assert!(!a.why.is_empty());
    // The recorded growth is under the ceiling and past the factor of two.
    let rows = tree();
    let held = |bytes| {
        get(&rows, "bytes", "scripts", bytes, "peak_alloc_bytes")
            - get(
                &rows,
                "bytes",
                "scripts",
                bytes,
                "retained_output_script_bytes",
            )
    };
    let growth = held(100 * MB) - held(MB);
    assert_eq!(growth, GRANTED_AT);
    assert!(growth <= a.ceiling);
    assert!(growth > bound(&rows, "bytes", "scripts", 100 * MB, 2));
}

#[test]
fn a_planted_reader_that_holds_every_byte_is_refused_91() {
    let line = judge(&planted()).unwrap().unwrap();
    let named: Vec<&str> = line
        .failures
        .iter()
        .map(|text| text.split(':').next().unwrap())
        .collect();
    assert_eq!(
        named,
        [
            "NOT FLAT bytes/structure/10 MB",
            "NOT FLAT bytes/structure/100 MB",
            "NOT FLAT bytes/scripts/10 MB",
            "NOT FLAT bytes/scripts/100 MB",
            "NOT FLAT outputs/scripts/10 MB",
            "NOT FLAT outputs/scripts/100 MB",
            "NOT FLAT outputs/two_pass/10 MB",
            "NOT FLAT outputs/two_pass/100 MB",
            "NOT FLAT PER ENTRY count/structure",
            "NOT FLAT PER ENTRY count/scripts"
        ]
    );
    assert!(line.allowed.is_empty());
    assert!(fails(&planted()).unwrap());
}

/// Each mode's factor, on a row no allowance names: flat at the factor's elements, one
/// chunk and the slack, and not flat one byte past them.
#[test]
fn a_row_is_flat_at_its_modes_factor_and_not_flat_one_byte_past_it_91() {
    for (family, mode, bytes, factor) in [
        ("bytes", "structure", 100 * MB, 1),
        ("bytes", "structure", 10 * MB, 1),
        ("bytes", "scripts", 10 * MB, 2),
        ("outputs", "scripts", 100 * MB, 2),
        ("outputs", "two_pass", 100 * MB, 2),
    ] {
        let mut rows = tree();
        let bound = bound(&rows, family, mode, bytes, factor);
        grow(&mut rows, family, mode, bytes, bound);
        let line = judge(&rows).unwrap().unwrap();
        assert_eq!(line.failures, Vec::<String>::new(), "{family}/{mode}");
        grow(&mut rows, family, mode, bytes, bound + 1);
        let line = judge(&rows).unwrap().unwrap();
        assert_eq!(line.failures.len(), 1, "{family}/{mode}");
        assert!(
            line.failures[0].starts_with(&format!("NOT FLAT {family}/{mode}/{} MB: ", bytes / MB)),
            "{}",
            line.failures[0]
        );
        assert!(line.failures[0].ends_with("; 1 bytes past it"));
    }
}

/// A row of structure mode at the bound of the script-executing mode is refused: the
/// factor is the mode's own.
#[test]
fn a_structure_row_is_not_given_the_scripts_factor_91() {
    let mut rows = tree();
    let two = bound(&rows, "bytes", "structure", 100 * MB, 2);
    grow(&mut rows, "bytes", "structure", 100 * MB, two);
    let line = judge(&rows).unwrap().unwrap();
    assert_eq!(line.failures.len(), 1);
    assert!(line.failures[0].starts_with("NOT FLAT bytes/structure/100 MB: "));
}

/// The rows that hold outputs are judged after the retained output scripts are taken off:
/// the one-pass `outputs` row, whose peak is the body's, is flat with them off and refused
/// when its count reads none; and a row that cannot say its count is not judged at all.
#[test]
fn the_retained_output_scripts_are_taken_off_before_a_row_is_judged_91() {
    let rows = tree();
    let retained = get(
        &rows,
        "outputs",
        "scripts",
        100 * MB,
        "retained_output_script_bytes",
    );
    let peak = get(&rows, "outputs", "scripts", 100 * MB, "peak_alloc_bytes");
    assert!(retained > 99 * MB && peak > 100 * MB);
    assert!(judge(&rows).unwrap().unwrap().failures.is_empty());
    // The counts not taken off: both rows of the family in this mode are past their factor.
    let mut rows = tree();
    for bytes in SIZES {
        let field = "retained_output_script_bytes";
        set(&mut rows, "outputs", "scripts", bytes, field, 0.into());
    }
    let line = judge(&rows).unwrap().unwrap();
    let named: Vec<&str> = line
        .failures
        .iter()
        .map(|text| text.split(':').next().unwrap())
        .collect();
    assert_eq!(
        named,
        [
            "NOT FLAT outputs/scripts/10 MB",
            "NOT FLAT outputs/scripts/100 MB"
        ]
    );
    // A count that grows with the body is what is taken off: one byte fewer at 100 MB on a
    // row at its bound is one byte past it.
    let mut rows = tree();
    let at_bound = bound(&rows, "outputs", "scripts", 100 * MB, 2);
    grow(&mut rows, "outputs", "scripts", 100 * MB, at_bound);
    set(
        &mut rows,
        "outputs",
        "scripts",
        100 * MB,
        "retained_output_script_bytes",
        (retained - 1).into(),
    );
    assert_eq!(judge(&rows).unwrap().unwrap().failures.len(), 1);
    // No count on a row whose reader lends its index, a count on the row of the reader
    // that lends none, or more retained than the peak: the run is not judged.
    for (mode, value) in [
        ("scripts", Value::Null),
        ("two_pass", Value::from(1)),
        ("scripts", Value::from(peak)),
    ] {
        let mut rows = tree();
        let field = "retained_output_script_bytes";
        set(&mut rows, "outputs", mode, 100 * MB, field, value);
        assert!(validate(&rows).is_ok(), "{mode}");
        assert!(judge(&rows).is_err(), "{mode}");
    }
}

/// Was `a_known_row_fails_past_its_ceiling_and_fails_once_it_is_flat_91`.
#[test]
fn the_allowed_row_fails_past_its_ceiling_and_fails_once_it_is_within_its_factor_91() {
    let ceiling = ALLOWED[0].ceiling;
    let mut rows = tree();
    grow(&mut rows, "bytes", "scripts", 100 * MB, ceiling);
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures.is_empty());
    assert_eq!(line.allowed.len(), 1);
    grow(&mut rows, "bytes", "scripts", 100 * MB, ceiling + 1);
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures[0].starts_with("NOT FLAT bytes/scripts/100 MB: the peak grows"));
    assert!(line.failures[0].contains("and 1 past the ceiling"));
    assert!(line.allowed.is_empty());
    // One byte past the factor is still the allowance's; at the factor the row is mended,
    // and the list still names it.
    let within = bound(&rows, "bytes", "scripts", 100 * MB, 2);
    grow(&mut rows, "bytes", "scripts", 100 * MB, within + 1);
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures.is_empty());
    assert_eq!(line.allowed.len(), 1);
    grow(&mut rows, "bytes", "scripts", 100 * MB, within);
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures[0].contains("take the allowance off the list"));
    assert!(line.allowed.is_empty());
    // The allowance is that row's alone: the same growth in the same mode at 10 MB, or in
    // the other family, fails.
    for (family, bytes) in [("bytes", 10 * MB), ("outputs", 100 * MB)] {
        let mut rows = tree();
        grow(&mut rows, family, "scripts", bytes, ceiling);
        let line = judge(&rows).unwrap().unwrap();
        assert_eq!(line.failures.len(), 1, "{family}");
        assert_eq!(line.allowed.len(), 1, "{family}");
    }
}

/// A run recorded before the bench printed the count: its factor rows are said not to be
/// judged, in the rows' place and in the verdict's line, and its count rows still are. The
/// bench of this tree prints the count, so a run of it is never such a run.
#[test]
fn a_run_recorded_before_the_count_is_said_not_judged_by_its_factors_91() {
    let mut rows = tree();
    for row in &mut rows {
        row.as_object_mut().unwrap().remove(RETAINED);
    }
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.before_the_count);
    assert!(line.failures.is_empty() && line.allowed.is_empty());
    let per_entry = get(&rows, "count", "structure", MB, "peak_alloc_bytes") + 400_000_000;
    set(
        &mut rows,
        "count",
        "structure",
        100 * MB,
        "peak_alloc_bytes",
        per_entry.into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert_eq!(line.failures.len(), 1);
    // One row that names the field makes the run one of the bench as it is: every row
    // must then carry its count.
    rows[6][RETAINED] = 0.into();
    assert!(judge(&rows).is_err());
    assert!(!judge(&tree()).unwrap().unwrap().before_the_count);
    let bench = include_str!("../../../benches/beef_stream_memory.rs");
    assert!(bench.contains(&format!("\"{RETAINED}\": lent")));
}

#[test]
fn an_entry_over_the_pin_or_dearer_at_the_larger_size_is_refused_91() {
    let base = get(&tree(), "count", "structure", MB, "peak_alloc_bytes");
    let entries = |rows: &[Value], bytes| get(rows, "count", "structure", bytes, "entries");
    // 400 bytes an added entry at 10 MB is the pin; one byte more in all is over it.
    let mut rows = tree();
    let added = entries(&rows, 10 * MB) - entries(&rows, MB);
    let at_pin = base + 400 * added;
    set(
        &mut rows,
        "count",
        "structure",
        10 * MB,
        "peak_alloc_bytes",
        at_pin.into(),
    );
    assert!(judge(&rows).unwrap().unwrap().failures.is_empty());
    set(
        &mut rows,
        "count",
        "structure",
        10 * MB,
        "peak_alloc_bytes",
        (at_pin + 1).into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures[0].starts_with("NOT FLAT PER ENTRY count/structure: "));
    // Under the pin at both sizes, and dearer at 100 MB than at 10 MB.
    let mut rows = tree();
    let added = entries(&rows, 100 * MB) - entries(&rows, MB);
    set(
        &mut rows,
        "count",
        "structure",
        100 * MB,
        "peak_alloc_bytes",
        (base + 300 * added).into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert_eq!(line.failures.len(), 1);
    assert!(line.failures[0].starts_with("NOT FLAT PER ENTRY count/structure: "));
}

#[test]
fn a_row_missing_repeated_or_not_read_as_valid_is_refused_91() {
    let mut rows = tree();
    rows.pop();
    assert!(validate(&rows).is_err());
    let mut rows = tree();
    rows.push(rows[0].clone());
    assert!(validate(&rows).is_err());
    let mut rows = tree();
    rows[17] = rows[0].clone();
    assert!(validate(&rows).is_err());
    for (field, value) in [
        ("verdict", Value::from("Invalid")),
        ("peak_alloc_bytes", Value::Null),
        ("peak_alloc_bytes", Value::from(0)),
        ("largest_element_bytes", Value::Null),
        ("entries", Value::Null),
    ] {
        let mut rows = tree();
        set(&mut rows, "count", "scripts", 10 * MB, field, value);
        assert!(validate(&rows).is_err(), "{field}");
        assert!(judge(&rows).is_err(), "{field}");
    }
}

#[test]
fn a_run_with_no_row_of_the_families_is_judged_by_nothing_and_does_not_fail_91() {
    let sampled = [serde_json::json!({"mode": "structure", "bytes": MB, "peak_rss_bytes": 2})];
    assert!(rows(&sampled).is_empty());
    assert_eq!(judge(&sampled).unwrap(), None);
    assert!(!fails(&sampled).unwrap());
}

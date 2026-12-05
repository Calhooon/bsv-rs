#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
use serde_json::Value;

use super::*;

/// The rows `beef_stream_memory` printed on the tree at `18067387`.
fn tree() -> Vec<Value> {
    serde_json::from_str(include_str!("../tests/fixtures/memory_line_180673878.json")).unwrap()
}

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

#[test]
fn the_recorded_rows_of_the_tree_pass_with_the_scripts_row_known_not_flat_91() {
    let line = judge(&tree()).unwrap().unwrap();
    assert_eq!(line.failures, Vec::<String>::new());
    assert_eq!(line.known.len(), 1);
    assert!(line.known[0].starts_with("KNOWN NOT FLAT bytes/scripts: the peak grows 490547 bytes"));
    assert!(!fails(&tree()).unwrap());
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
            "NOT FLAT bytes/structure",
            "NOT FLAT bytes/scripts",
            "NOT FLAT PER ENTRY count/structure",
            "NOT FLAT PER ENTRY count/scripts"
        ]
    );
    assert!(line.known.is_empty());
    assert!(fails(&planted()).unwrap());
}

#[test]
fn a_bytes_row_is_flat_at_the_bound_and_not_flat_one_byte_past_it_91() {
    let mut rows = tree();
    let small = get(&rows, "bytes", "structure", MB, "peak_alloc_bytes");
    let element = get(
        &rows,
        "bytes",
        "structure",
        100 * MB,
        "largest_element_bytes",
    );
    let bound = small + element + CHUNK + SLACK;
    set(
        &mut rows,
        "bytes",
        "structure",
        100 * MB,
        "peak_alloc_bytes",
        bound.into(),
    );
    assert!(judge(&rows).unwrap().unwrap().failures.is_empty());
    set(
        &mut rows,
        "bytes",
        "structure",
        100 * MB,
        "peak_alloc_bytes",
        (bound + 1).into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert_eq!(line.failures.len(), 1);
    assert!(line.failures[0].starts_with("NOT FLAT bytes/structure: "));
}

#[test]
fn a_known_row_fails_past_its_ceiling_and_fails_once_it_is_flat_91() {
    let mut rows = tree();
    let small = get(&rows, "bytes", "scripts", MB, "peak_alloc_bytes");
    let element = get(&rows, "bytes", "scripts", 100 * MB, "largest_element_bytes");
    let ceiling = small + 6 * element + CHUNK + SLACK;
    set(
        &mut rows,
        "bytes",
        "scripts",
        100 * MB,
        "peak_alloc_bytes",
        ceiling.into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures.is_empty());
    assert_eq!(line.known.len(), 1);
    set(
        &mut rows,
        "bytes",
        "scripts",
        100 * MB,
        "peak_alloc_bytes",
        (ceiling + 1).into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures[0].starts_with("NOT FLAT bytes/scripts: the peak grows"));
    assert!(line.known.is_empty());
    // Mended: the row is flat, and the list still names it.
    let flat = small + element + CHUNK + SLACK;
    set(
        &mut rows,
        "bytes",
        "scripts",
        100 * MB,
        "peak_alloc_bytes",
        flat.into(),
    );
    let line = judge(&rows).unwrap().unwrap();
    assert!(line.failures[0].contains("listed as known not flat and is flat"));
    assert!(line.known.is_empty());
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

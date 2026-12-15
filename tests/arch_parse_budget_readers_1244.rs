//! The parse-side budget carries no default or recommended figure, and the
//! in-memory `from_binary` doors (`Beef`, `Transaction`, `MerklePath`) and the
//! three `Transaction` BEEF doors each keep a budget sibling (bsv-rs #1244); a
//! `from_hex` or `from_reader` caller reaches the budget through the matching
//! `from_binary` door. A source read, so a change that adds a default figure or
//! drops a budget door fails here.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;

fn parse_budget_source() -> String {
    let path = format!(
        "{}/src/transaction/beef/parse_budget.rs",
        env!("CARGO_MANIFEST_DIR")
    );
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"))
}

/// The budget is off by default and the module names no default or recommended
/// figure: its [`Default`] returns the unbounded form, and no constant stands in
/// as a default cap.
#[test]
fn the_parse_budget_carries_no_default_or_recommended_figure_1244() {
    let src = parse_budget_source();
    assert!(
        src.contains("fn default() -> Self {") && src.contains("Self::unbounded()"),
        "the default budget is the unbounded (off) form"
    );
    for banned in [
        "DEFAULT_MAX",
        "DEFAULT_PARSE",
        "RECOMMENDED",
        "fn per_parse(",
    ] {
        assert!(
            !src.contains(banned),
            "the module carries no default budget figure, but names `{banned}`"
        );
    }
    // The per-element weights are the `size_of` of the structures the reader
    // builds, not a figure written into the source: a cap is the caller's.
    assert!(
        src.contains("size_of::<MerklePathLeaf>()") && src.contains("size_of::<Transaction>()"),
        "the per-element weights are the struct sizes, not a written figure"
    );
}

/// Every in-memory reader door keeps a budget sibling: the three `from_binary`
/// doors (Beef, Transaction, `MerklePath`) and the three BEEF doors.
#[test]
fn every_in_memory_reader_keeps_a_budget_door_1244() {
    let src = parse_budget_source();
    for door in [
        "pub fn from_beef_with_parse_budget",
        "pub fn from_atomic_beef_with_parse_budget",
        "pub fn from_beef_subject_with_budget",
    ] {
        assert!(src.contains(door), "the budget door `{door}` is present");
    }
    let from_binary_doors = src.matches("pub fn from_binary_with_parse_budget").count();
    assert_eq!(
        from_binary_doors, 3,
        "Beef, Transaction and MerklePath each keep a from_binary budget door"
    );
}

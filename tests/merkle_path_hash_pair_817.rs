//! #817, line 11 of the bucket: a merkle walk pairs two hashes as the
//! reference's `hashPair` does (`ts-stack@edf6e03` `MerklePath.ts:30-32`):
//! the two texts concatenated as text, one leading `0` when the total length
//! is odd (`utils.ts:125-128`), the bytes decoded once, reversed whole and
//! hashed. From #817 until #843 a leaf's hash was a text of any length and
//! this crate paired such a text as the reference does.
//!
//! Since #843 a leaf holds 32 bytes (`MerkleNode`), so a hash of another
//! length is a state no leaf holds: of the fourteen recorded cells the two
//! whose every hash is 64 hex digits are replayed against the reference's
//! roots, and the twelve that hold a text of another length are counted by
//! name, each held against the recording (a leaf of it that no
//! `MerklePathLeaf` can be). No wire byte moves.
//!
//! The reference's side is recorded in `tests/vectors/transaction_fold_817.json`
//! (group `hash_pair`) by `tests/support/transaction_fold_817.mjs` (Node 22,
//! the bundle at the pin), each cell a path held through the public fields:
//! `computeRoot()` and both constructors.

#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/merkle_leaf_843.rs"]
mod merkle_leaf_843;

use bsv_rs::transaction::{MerklePath, MerklePathLeaf};
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/transaction_fold_817.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).expect("the vector is JSON")
}

fn cell(name: &str) -> Value {
    vector()["hash_pair"]
        .as_array()
        .expect("hash_pair")
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no cell {name}"))
        .clone()
}

/// The cell's path, or `None` where a leaf of it is a state no
/// `MerklePathLeaf` holds (#843).
fn levels(cell: &Value) -> Option<Vec<Vec<MerklePathLeaf>>> {
    cell["path"]
        .as_array()
        .expect("path")
        .iter()
        .map(|level| {
            level
                .as_array()
                .expect("level")
                .iter()
                .map(|leaf| {
                    merkle_leaf_843::typed_leaf(
                        leaf["offset"].as_u64().expect("offset"),
                        leaf["hash"].as_str(),
                        leaf["txid"].as_bool().unwrap_or(false),
                        leaf["duplicate"].as_bool().unwrap_or(false),
                    )
                })
                .collect()
        })
        .collect()
}

fn block_height() -> u32 {
    vector()["block_height"].as_u64().expect("height") as u32
}

/// The cell's root on every door, against the reference's: the held path's
/// `compute_root`, and both constructors accepting as the reference's do.
fn agrees(name: &str) {
    let c = cell(name);
    for door in ["compute_root", "checked", "unchecked"] {
        assert_eq!(
            c[door]["accepted"], true,
            "{name}: the reference's {door} accepts (a refusal is a cell to state)"
        );
    }
    let root = c["compute_root"]["result"].as_str().expect("root");
    let held = MerklePath {
        block_height: block_height(),
        path: levels(&c).expect("every leaf is typed"),
    };
    assert_eq!(
        held.compute_root(None).unwrap(),
        root,
        "{name}: compute_root"
    );
    let checked = MerklePath::new(block_height(), levels(&c).expect("typed"))
        .unwrap_or_else(|e| panic!("{name}: new refused: {e:?}"));
    assert_eq!(checked.compute_root(None).unwrap(), root, "{name}: new");
    let unchecked = MerklePath::new_unchecked(block_height(), levels(&c).expect("typed"))
        .unwrap_or_else(|e| panic!("{name}: new_unchecked refused: {e:?}"));
    assert_eq!(
        unchecked.compute_root(None).unwrap(),
        root,
        "{name}: new_unchecked"
    );
}

/// The cells whose every hash is 64 hex digits: a sibling, and a node
/// computed from two such children.
const TYPED: [&str; 2] = ["sibling_of_64_digits", "computed_node_of_64_digits"];

/// The cells that hold a hash text of another length (63, 1, 65, 62, 66
/// digits, the empty text), which a leaf held as written until #843 and no
/// leaf holds since.
const UNBUILDABLE_843: [&str; 12] = [
    "sibling_of_63_digits",
    "txid_of_63_digits",
    "sibling_of_1_digit",
    "sibling_of_65_digits",
    "both_of_63_digits",
    "txid_of_63_digits_beside_a_duplicate",
    "computed_node_leaf0_of_63_digits",
    "computed_node_leaf1_of_63_digits",
    "computed_node_leaf0_of_63_digits_beside_a_duplicate",
    "sibling_of_62_digits",
    "sibling_of_66_digits",
    "empty_sibling",
];

/// 64-digit hashes pair as the reference pairs them: green before #817,
/// after it, and on the typed leaf.
#[test]
fn a_hash_of_64_digits_pairs_as_the_reference_pairs_it_817() {
    for name in TYPED {
        agrees(name);
    }
}

/// A hash text of another length is a state no leaf holds (#843): each such
/// recorded cell has a leaf the typed leaf cannot be, so the walk is never
/// handed one.
#[test]
fn a_hash_of_another_length_is_held_by_no_leaf_843() {
    for name in UNBUILDABLE_843 {
        assert!(
            levels(&cell(name)).is_none(),
            "{name}: every leaf of the cell is one a `MerklePathLeaf` holds"
        );
    }
}

/// Every recorded cell is replayed or counted by name.
#[test]
fn every_recorded_hash_pair_cell_is_judged_817() {
    let mut named: Vec<&str> = TYPED.iter().chain(&UNBUILDABLE_843).copied().collect();
    named.sort_unstable();
    let mut recorded: Vec<String> = vector()["hash_pair"]
        .as_array()
        .expect("hash_pair")
        .iter()
        .map(|c| c["name"].as_str().expect("name").to_string())
        .collect();
    recorded.sort_unstable();
    assert_eq!(recorded.len(), 14);
    assert_eq!(recorded, named);
}

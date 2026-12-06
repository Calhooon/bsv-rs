//! The opt-in parse-side struct-overhead budget (bsv-rs #1244): with a budget
//! set, a parse whose per-element struct overhead would cross it is refused
//! before the allocation, in a resource class of its own; with nothing set every
//! door reads a valid bundle of any size, exactly as the plain door does. The
//! budget is on the per-element struct overhead a parse adds, not a script's own
//! bytes, so a budget below an input's own size still admits a large
//! single-script output.
//!
//! Every fixture is built by this crate's own writers.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput,
    TransactionOutput,
};
use bsv_rs::{Error, Result};

fn is_resource_limit<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::BeefResourceLimit(_)))
}

fn source_input() -> TransactionInput {
    TransactionInput::new("11".repeat(32).parse().unwrap(), 0)
}

/// A one-transaction BEEF whose transaction has `n` empty-script outputs: a
/// bundle whose per-element struct overhead grows with the output count while
/// its bytes stay small.
fn many_output_beef(n: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    for _ in 0..n {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// A one-transaction BEEF whose transaction has a single output of a large
/// locking script: its bytes are large but its per-element overhead is one
/// output's struct.
fn large_script_beef(script_bytes: usize) -> Vec<u8> {
    let script = LockingScript::from_hex(&"51".repeat(script_bytes)).unwrap();
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// The bytes of one BUMP of `n` hash leaves at level 0, written by the merkle
/// path writer. A wide level is not a valid tree, so the plain reader refuses
/// it; the point is the leaf count the pre-scan reads.
fn wide_bump_bytes(n: u64) -> Vec<u8> {
    let leaves = (0..n)
        .map(|i| MerklePathLeaf::new(i, MerkleHash::from_wire_bytes([7; 32])))
        .collect();
    MerklePath {
        block_height: 800_000,
        path: vec![leaves],
    }
    .to_binary()
    .unwrap()
}

/// A valid single-leaf BUMP's bytes (a coinbase txid path).
fn valid_bump_bytes() -> Vec<u8> {
    MerklePath::from_coinbase_txid("22".repeat(32).parse().unwrap(), 800_000)
        .to_binary()
        .unwrap()
}

const MODEST_CAP: u64 = 64 * 1024;

/// A bundle of many tiny outputs is refused under a modest cap, in the resource
/// class of its own, before the reader builds the outputs.
#[test]
fn a_tiny_element_bundle_is_refused_under_a_modest_cap_1244() {
    let bytes = many_output_beef(20_000);
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    let refused = Beef::from_binary_with_parse_budget(&bytes, &budget);
    assert!(
        is_resource_limit(&refused),
        "a bundle of many tiny outputs is refused under a modest cap"
    );
}

/// The same bundle is admitted with no cap set, by the default and the
/// unbounded budget alike, exactly as the plain door reads it.
#[test]
fn the_same_bundle_is_admitted_with_no_cap_set_1244() {
    let bytes = many_output_beef(20_000);
    let plain = Beef::from_binary(&bytes);
    assert!(plain.is_ok(), "the bundle is a valid BEEF");
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &BeefParseBudget::default()).is_ok(),
        "the default budget admits it"
    );
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded()).is_ok(),
        "the unbounded budget admits it"
    );
}

/// A single large-script output is admitted under a cap far below its own bytes:
/// the budget counts the one output's struct overhead, not the script's bytes.
#[test]
fn a_large_script_output_is_admitted_under_a_cap_below_its_bytes_1244() {
    let script_bytes = 512 * 1024;
    let bytes = large_script_beef(script_bytes);
    assert!(
        bytes.len() > 2 * (MODEST_CAP as usize),
        "the fixture's bytes are well above the cap"
    );
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &budget).is_ok(),
        "a large single-script output is admitted under a cap below its bytes"
    );
}

/// A wide BUMP is refused under a modest cap at the standalone merkle-path door,
/// before the reader builds the leaves.
#[test]
fn a_wide_bump_is_refused_under_a_modest_cap_1244() {
    let bytes = wide_bump_bytes(6_000);
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    let refused = MerklePath::from_binary_with_parse_budget(&bytes, &budget);
    assert!(
        is_resource_limit(&refused),
        "a wide BUMP is refused under a modest cap"
    );
}

/// The unbounded merkle-path door returns exactly what the plain door returns,
/// and never the resource decline: the default path is unchanged.
#[test]
fn the_unbounded_merkle_path_door_matches_the_plain_door_1244() {
    for bytes in [wide_bump_bytes(6_000), valid_bump_bytes()] {
        let plain = MerklePath::from_binary(&bytes);
        let unbounded =
            MerklePath::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded());
        assert_eq!(
            plain.is_ok(),
            unbounded.is_ok(),
            "the unbounded door matches the plain door's verdict"
        );
        assert!(
            !is_resource_limit(&unbounded),
            "the unbounded door never declines for the budget"
        );
    }
    // A valid BUMP is admitted under a generous cap.
    let valid = valid_bump_bytes();
    let generous = BeefParseBudget::per_parse_bytes(Some(16 * 1024 * 1024));
    assert!(
        MerklePath::from_binary_with_parse_budget(&valid, &generous).is_ok(),
        "a valid BUMP is admitted under a generous cap"
    );
}

/// The transaction and the four BEEF doors take a budget and, unbounded, read
/// the subject exactly as their plain siblings do.
#[test]
fn every_door_takes_a_budget_and_is_unchanged_unbounded_1244() {
    let bytes = large_script_beef(4096);
    let unbounded = BeefParseBudget::unbounded();

    let subject_plain = Transaction::from_beef_subject(&bytes, None);
    let subject_budget = Transaction::from_beef_subject_with_budget(&bytes, None, &unbounded);
    assert_eq!(subject_plain.is_ok(), subject_budget.is_ok());

    let beef_plain = Transaction::from_beef(&bytes, None);
    let beef_budget = Transaction::from_beef_with_parse_budget(&bytes, None, &unbounded);
    assert_eq!(beef_plain.is_ok(), beef_budget.is_ok());

    // A standalone raw transaction door.
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    tx.add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();
    let raw = tx.to_binary();
    let raw_plain = Transaction::from_binary(&raw);
    let raw_budget = Transaction::from_binary_with_parse_budget(&raw, &unbounded);
    assert_eq!(raw_plain.is_ok(), raw_budget.is_ok());
}

/// A shared pool refuses a parse that would overdraw it and admits one that
/// fits, and the pool is whole again once each parse returns (a decline leaves
/// no partial state).
#[test]
fn a_shared_pool_bounds_a_parse_and_is_whole_after_it_1244() {
    let bytes = many_output_beef(20_000);

    let small = BeefParseBudget::shared(MODEST_CAP);
    assert!(
        is_resource_limit(&Beef::from_binary_with_parse_budget(&bytes, &small)),
        "a shared pool below the parse refuses it"
    );
    assert_eq!(
        small.remaining(),
        Some(MODEST_CAP),
        "the pool is whole again once the refused parse returns"
    );

    let large = BeefParseBudget::shared(64 * 1024 * 1024);
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &large).is_ok(),
        "a shared pool above the parse admits it"
    );
    assert_eq!(
        large.remaining(),
        Some(64 * 1024 * 1024),
        "the pool is whole again once the admitted parse returns"
    );
}

// Past a 32-bit platform index, within the `u64` the decoder reads and the
// writer writes. On a 32-bit build the premise is held by a `const` assertion,
// so a target check proves it where this host cannot run a 32-bit target; the
// decline it drives is observable only on a 32-bit `usize`, the 32-bit test job
// its run (#1457).
const WIDE_OFFSET: u64 = 1u64 << 32;
#[cfg(target_pointer_width = "32")]
const _: () = assert!(WIDE_OFFSET > usize::MAX as u64);

/// A one-level BUMP carrying two hash leaves, one at a wide offset, serialized
/// by this crate's BUMP writer.
fn wide_offset_bump_bytes() -> Vec<u8> {
    let hash = MerkleHash::from_wire_bytes([0x11; 32]);
    let path = MerklePath {
        block_height: 800_000,
        path: vec![vec![
            MerklePathLeaf::new(WIDE_OFFSET, hash),
            MerklePathLeaf::new(WIDE_OFFSET + 1, hash),
        ]],
    };
    path.to_binary().expect("the writer writes any offset")
}

/// The opt-in parse budget reaches a BUMP leaf whose offset sits at the full
/// varint width (#1457): the pre-scan reads each count, length, leaf count,
/// block height and leaf offset at the width the decoder reads it at (a `u64`;
/// a BUMP leaf offset is `MerklePathLeaf::offset`, read by the reference as a
/// number, `MerklePath.ts:125`), narrowing to the platform index only where a
/// byte read needs one. So a caller's cap declines a BUMP whose leaf offset
/// sits past a 32-bit index at the standalone door (the decline is the
/// pre-scan's, before the decoder, so the BUMP's own tree validity does not
/// bear on the charge), and an unbounded budget reads it as the plain reader.
#[test]
fn a_cap_declines_a_wide_offset_bump_at_the_standalone_door_1457() {
    let bytes = wide_offset_bump_bytes();

    let capped = MerklePath::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_parse_bytes(Some(0)),
    );
    assert!(
        matches!(capped, Err(ref e) if e.is_decline()),
        "a zero cap declines the BUMP whatever its leaf offset width"
    );

    let unbounded =
        MerklePath::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded());
    let plain = MerklePath::from_binary(&bytes);
    assert_eq!(
        unbounded.is_ok(),
        plain.is_ok(),
        "the unbounded budget is the plain reader"
    );
}

/// The whole-frame pre-scan reaches the wide-offset BUMP's leaves at the full
/// varint width, so a zero cap declines at the BEEF door and at the `from_beef`
/// door, where an unbounded budget reads the frame as the plain reader does
/// (#1457).
#[test]
fn a_cap_declines_a_wide_offset_bump_in_a_beef_1457() {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();

    let hash = MerkleHash::from_wire_bytes([0x33; 32]);
    let path = MerklePath {
        block_height: 800_000,
        path: vec![vec![
            MerklePathLeaf::new(WIDE_OFFSET, hash),
            MerklePathLeaf::new(WIDE_OFFSET + 1, hash),
        ]],
    };

    let mut beef = Beef::new();
    beef.merge_bump(path);
    beef.merge_raw_tx(tx.to_binary(), Some(0)).unwrap();
    let bytes = beef.to_binary().expect("the writer writes the frame");

    let zero = BeefParseBudget::per_parse_bytes(Some(0));
    assert!(
        matches!(Beef::from_binary_with_parse_budget(&bytes, &zero), Err(ref e) if e.is_decline()),
        "a zero cap declines the BEEF frame at its door"
    );
    assert!(
        matches!(
            Transaction::from_beef_with_parse_budget(&bytes, None, &zero),
            Err(ref e) if e.is_decline()
        ),
        "a zero cap declines the frame at the from_beef door"
    );

    let unbounded = BeefParseBudget::unbounded();
    assert_eq!(
        Beef::from_binary_with_parse_budget(&bytes, &unbounded).is_ok(),
        Beef::from_binary(&bytes).is_ok(),
        "the unbounded budget is the plain reader"
    );
}

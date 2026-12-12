//! The opt-in parse budget (bsv-rs #1244): with a fixed or shared budget set, a
//! parse whose retained heap would cross it is refused before the allocation, in
//! a resource class of its own; with nothing set every door reads a valid bundle
//! of any size, exactly as the plain door does. The fixed and shared forms count
//! the whole heap an admitted parse keeps alive -- the parsed structs, the
//! cached input-txid lists at their growth slot, the structure index rows and
//! the copies of each transaction's own bytes the reader retains -- so a cap
//! below a large single-script transaction's retained heap refuses it, and a cap
//! above it admits it.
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

/// A BEEF of `n` distinct single-leaf coinbase BUMPs and no transactions, built
/// by this crate's own BUMP writer and `Beef::to_binary`: a bundle whose heap is
/// dominated by what the structure-check index keeps for the whole parse (one
/// row per BUMP and one per level-0 hash it proves), not by what any one BUMP
/// holds. Each BUMP is at a distinct height so none is folded away.
fn many_bump_beef(n: u32) -> Vec<u8> {
    let mut beef = Beef::new();
    for h in 1..=n {
        let mut txb = [0u8; 32];
        txb[..4].copy_from_slice(&h.to_le_bytes());
        beef.merge_bump(MerklePath::from_coinbase_txid(
            bsv_rs::transaction::Txid::from_wire_bytes(txb),
            h,
        ));
    }
    beef.to_binary().unwrap()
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

/// A bundle of many distinct single-leaf BUMPs is refused under a cap that sits
/// above the whole bundle's leaves yet below the long-lived rows the
/// structure-check index keeps for the parse, in the resource class of its own,
/// before the reader builds the BUMPs (bsv-rs #1609). Each such BUMP keeps far
/// more in the index (its root rows and its proven-hash slot) than its one leaf
/// holds, so a budget that counted a BUMP's leaves alone admits this bundle at
/// this cap, where the charge that counts the index rows refuses it: this is RED
/// on a charge that leaves the index rows out and GREEN once it counts them.
#[test]
fn a_many_bump_bundle_is_refused_for_its_index_overhead_1609() {
    let n = 2_000u32;
    let bytes = many_bump_beef(n);
    // A cap several times the bundle's leaf-only charge (a single-leaf coinbase
    // path holds a few dozen bytes per BUMP) yet well below the index rows the
    // parse keeps for two thousand of them, so only a charge that counts those
    // rows crosses it.
    let cap = 256 * 1024;
    let budget = BeefParseBudget::per_parse_bytes(Some(cap));
    let refused = Beef::from_binary_with_parse_budget(&bytes, &budget);
    assert!(
        is_resource_limit(&refused),
        "a many-BUMP bundle is refused for the index overhead the whole parse keeps"
    );
    assert!(
        matches!(refused, Err(ref e) if e.is_decline()),
        "the refusal is a resource decline, never an invalid or absent BEEF"
    );
    // The same bundle is a valid BEEF and is admitted once the cap covers the
    // index overhead the parse keeps: the bound is honest, not merely stricter.
    assert!(
        Beef::from_binary(&bytes).is_ok(),
        "the bundle is a valid BEEF"
    );
    let generous = BeefParseBudget::per_parse_bytes(Some(64 * 1024 * 1024));
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &generous).is_ok(),
        "a cap above the index overhead admits the same bundle"
    );
}

/// A version-1 BEEF of a small unproven transaction followed by a transaction of
/// many tiny outputs is refused under a modest cap, as the many-output
/// transaction alone is: an entry's "no BUMP" byte is read as the end of that
/// entry, so the budget charges the entry after it. The bundle is a valid BEEF,
/// admitted with no cap set.
#[test]
fn a_version_1_bundle_charges_the_entry_after_an_unproven_one_1609() {
    let mut parent = Transaction::new();
    parent.add_input(source_input()).unwrap();
    parent
        .add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();
    let mut child = Transaction::new();
    child
        .add_input(TransactionInput::new(parent.txid(), 0))
        .unwrap();
    for _ in 0..20_000 {
        child
            .add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let mut beef = Beef::with_version(bsv_rs::transaction::BEEF_V1);
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let bytes = beef.to_binary().unwrap();

    assert!(
        Beef::from_binary(&bytes).is_ok(),
        "the bundle is a valid BEEF"
    );
    let budget = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    assert!(
        is_resource_limit(&Beef::from_binary_with_parse_budget(&bytes, &budget)),
        "the many-output entry after an unproven one is charged and refused"
    );
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded()).is_ok(),
        "the unbounded budget admits it, exactly as the plain door does"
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

/// A single large-script transaction is refused under a cap below the heap it
/// retains and admitted under a cap above it: the budget counts the copies of the
/// transaction's own bytes the reader keeps, a script's bytes among them.
#[test]
fn a_large_script_transaction_is_bounded_by_its_retained_heap_1609() {
    let script_bytes = 512 * 1024;
    let bytes = large_script_beef(script_bytes);
    assert!(
        bytes.len() > 2 * (MODEST_CAP as usize),
        "the fixture's bytes are well above the modest cap"
    );
    let modest = BeefParseBudget::per_parse_bytes(Some(MODEST_CAP));
    assert!(
        is_resource_limit(&Beef::from_binary_with_parse_budget(&bytes, &modest)),
        "a cap below the retained heap refuses the large-script transaction"
    );
    let generous = BeefParseBudget::per_parse_bytes(Some(16 * 1024 * 1024));
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &generous).is_ok(),
        "a cap above the retained heap admits it"
    );
    assert!(
        Beef::from_binary_with_parse_budget(&bytes, &BeefParseBudget::unbounded()).is_ok(),
        "the unbounded budget admits it, exactly as the plain door does"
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

/// The bytes of one raw transaction (no BEEF frame) with a single output of a
/// large locking script, built by this crate's transaction writer: its bytes are
/// large, so the two copies of them the reader keeps dominate its retained heap.
fn large_script_tx(script_bytes: usize) -> Vec<u8> {
    let script = LockingScript::from_hex(&"51".repeat(script_bytes)).unwrap();
    let mut tx = Transaction::new();
    tx.add_input(source_input()).unwrap();
    tx.add_output(TransactionOutput::new(1, script)).unwrap();
    tx.to_binary()
}

/// The bytes of one BUMP of `n` duplicate leaves at level 0 (flag `01`, no hash),
/// written by the merkle path writer: the same leaf count as `wide_bump_bytes`,
/// yet proving no level-0 hash, so the structure-check index keeps no per-hash
/// row for it. A wide level is not a valid tree; the point is the counts the
/// pre-scan reads.
fn wide_duplicate_bump_bytes(n: u64) -> Vec<u8> {
    let leaves = (0..n).map(MerklePathLeaf::new_duplicate).collect();
    MerklePath {
        block_height: 800_000,
        path: vec![leaves],
    }
    .to_binary()
    .unwrap()
}

/// The least fixed cap the standalone merkle-path door admits `bytes` under,
/// found by bisection: a cap at or above the BUMP's charge admits (the parse is
/// not the budget's resource decline), one below refuses. The door's charge is
/// well under the high bound. No struct weight is read here, so the pin holds on
/// any target.
fn least_admitting_cap_merkle_path(bytes: &[u8]) -> u64 {
    let admitted = |cap: u64| {
        !is_resource_limit(&MerklePath::from_binary_with_parse_budget(
            bytes,
            &BeefParseBudget::per_parse_bytes(Some(cap)),
        ))
    };
    let mut lo = 0u64; // refused: a BUMP's charge is positive
    let mut hi = 256 * 1024 * 1024; // admitted: far above any charge here
    assert!(!admitted(lo), "a zero cap refuses the BUMP's charge");
    assert!(admitted(hi), "the high bound admits the BUMP's charge");
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if admitted(mid) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    hi
}

/// The standalone raw-transaction door charges the heap the read keeps, the two
/// copies of the transaction's own bytes among them (bsv-rs #1609): a cap below
/// twice the transaction's byte span refuses it, a cap above its whole retained
/// heap admits it, and the unbounded budget reads it as the plain door. RED on a
/// charge that counts the per-element structs alone, where the dominant
/// twice-over byte term is absent, so the cap below twice the span then admits.
#[test]
fn the_standalone_transaction_door_charges_the_bytes_it_keeps_1609() {
    let raw = large_script_tx(512 * 1024);
    let span = raw.len() as u64;

    let under = BeefParseBudget::per_parse_bytes(Some(2 * span - 1));
    assert!(
        is_resource_limit(&Transaction::from_binary_with_parse_budget(&raw, &under)),
        "a cap below twice the transaction's byte span refuses the standalone read"
    );
    assert!(
        matches!(
            Transaction::from_binary_with_parse_budget(&raw, &under),
            Err(ref e) if e.is_decline()
        ),
        "the refusal is a resource decline, never an invalid or absent transaction"
    );

    let over = BeefParseBudget::per_parse_bytes(Some(4 * span));
    assert!(
        Transaction::from_binary_with_parse_budget(&raw, &over).is_ok(),
        "a cap above the retained heap admits it"
    );
    assert!(
        Transaction::from_binary_with_parse_budget(&raw, &BeefParseBudget::unbounded()).is_ok(),
        "the unbounded budget reads it exactly as the plain door does"
    );
}

/// The standalone merkle-path door charges the structure-check index rows a BUMP
/// keeps, one slot per level-0 hash it proves (bsv-rs #1609): a wide BUMP of
/// level-0 hash leaves needs a larger cap at the door than the same count of
/// leaves that prove no hash (duplicate-flagged), the difference being the
/// per-level-0-hash index rows. RED on a charge that counts a BUMP's leaves alone
/// and leaves the index rows out, where the two then need the same cap.
#[test]
fn the_standalone_merkle_path_door_charges_the_level0_hash_index_rows_1609() {
    let n = 4_000u64;
    let hash_bump = wide_bump_bytes(n); // n level-0 hash leaves
    let dup_bump = wide_duplicate_bump_bytes(n); // n leaves, none a level-0 hash

    let hash_cap = least_admitting_cap_merkle_path(&hash_bump);
    let dup_cap = least_admitting_cap_merkle_path(&dup_bump);
    assert!(
        hash_cap > dup_cap,
        "the door charges a slot per level-0 hash: {hash_cap} admits a wide BUMP of \
         level-0 hashes, {dup_cap} the same leaf count proving none"
    );
}

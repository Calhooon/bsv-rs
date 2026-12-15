//! One transaction's merkle root is computed with no heap allocation, and a
//! root's or a txid's text is one (#93). The walk built a list of per-level
//! indexes on every `compute_root`, one block even when every level is short
//! enough to scan; the text was 32 two-digit writes, which grew the `String`
//! four times. The text is pinned to `to_hex` of the display bytes for every
//! byte value at every position, so the count cannot fall by a wrong text.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions

use bsv_rs::primitives::{sha256d, to_hex};
use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf, Txid};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The one dhat profiler of this process, whose heap figures are the whole
/// process's: EVERY test of this binary takes this guard as its opening
/// statement and holds it for its whole body, so no neighbour allocates while
/// another counts its blocks (under `cargo test` the tests are threads of one
/// process). `tests/arch_heap_measuring_tests_take_the_guard.rs` holds the rule.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the guard; a poisoned lock still serializes the next test.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A proof of the shape `benches/merkle_path.rs` times: the txid and its
/// sibling at the bottom, one sibling at each level above.
fn one_transaction_path(depth: usize, offset: u64) -> (Txid, MerklePath) {
    let node = |height: usize, at: u64| {
        let mut seed = [0_u8; 16];
        seed[..8].copy_from_slice(&(height as u64).to_le_bytes());
        seed[8..].copy_from_slice(&at.to_le_bytes());
        sha256d(&seed)
    };
    let txid = Txid::from_wire_bytes(node(0, offset));
    let mut path = vec![vec![
        MerklePathLeaf::new_txid(offset, txid),
        MerklePathLeaf::new(offset ^ 1, MerkleHash::from_wire_bytes(node(0, offset ^ 1))),
    ]];
    for height in 1..depth {
        let sibling = (offset >> height) ^ 1;
        path.push(vec![MerklePathLeaf::new(
            sibling,
            MerkleHash::from_wire_bytes(node(height, sibling)),
        )]);
    }
    (
        txid,
        MerklePath {
            block_height: 800_000,
            path,
        },
    )
}

#[test]
fn a_root_of_short_levels_allocates_nothing_93() {
    let _serial = serial();
    for (depth, offset) in [(1, 0), (10, 97 * 5), (20, 97 * 9_999)] {
        let (txid, path) = one_transaction_path(depth, offset);
        let (counted, root) = heap_count::least_heap(
            || (),
            |()| path.compute_root(Some(txid)).expect("the path's root"),
        );
        assert_eq!(
            (counted.blocks, counted.bytes),
            (0, 0),
            "compute_root over a depth-{depth} proof allocated"
        );
        // The same root as the walk gives with no txid named.
        assert_eq!(root, path.compute_root(None).expect("the path's root"));
    }
}

/// A level is scanned when it holds at most 16 leaves (`SCAN_MAX` of
/// `merkle_path_walk.rs`) and indexed when it holds more, so a path whose
/// longest level holds 15 or 16 leaves allocates nothing and one of 17 builds
/// its list of per-level indexes.
#[test]
fn a_root_whose_longest_level_holds_sixteen_leaves_allocates_nothing_93() {
    let _serial = serial();
    for (leaves, allocates) in [(15_u64, false), (16, false), (17, true)] {
        let (txid, mut path) = one_transaction_path(10, 5);
        for at in (0..leaves).filter(|at| *at != 4 && *at != 5) {
            path.path[0].push(MerklePathLeaf::new(
                at,
                MerkleHash::from_wire_bytes(sha256d(&at.to_le_bytes())),
            ));
        }
        assert_eq!(path.path[0].len() as u64, leaves);
        let (counted, root) = heap_count::least_heap(
            || (),
            |()| path.compute_root(Some(txid)).expect("the path's root"),
        );
        assert_eq!(
            counted.blocks > 0,
            allocates,
            "a level of {leaves} leaves: {} blocks, {} bytes",
            counted.blocks,
            counted.bytes
        );
        if !allocates {
            assert_eq!(counted.bytes, 0, "a level of {leaves} leaves");
        }
        // The added leaves are off the txid's climb: the root is the short
        // path's.
        assert_eq!(
            root,
            one_transaction_path(10, 5).1.compute_root(None).unwrap()
        );
    }
}

#[test]
fn a_root_and_a_txid_are_written_as_text_in_one_allocation_93() {
    let _serial = serial();
    let (txid, path) = one_transaction_path(20, 4_242);
    let root = path.compute_root(Some(txid)).expect("the path's root");
    let (as_root, text) = heap_count::least_heap(|| (), |()| root.to_string());
    assert_eq!((as_root.blocks, as_root.bytes), (1, 64), "{text}");
    let (as_txid, text) = heap_count::least_heap(|| (), |()| txid.to_string());
    assert_eq!((as_txid.blocks, as_txid.bytes), (1, 64), "{text}");
    // The text a tracker is asked, a root's, with the walk: one block.
    let (asked, _) = heap_count::least_heap(
        || (),
        |()| path.compute_root(Some(txid)).expect("root").to_string(),
    );
    assert_eq!(asked.blocks, 1);
}

#[test]
fn a_root_and_a_txid_are_written_as_the_hex_of_their_display_bytes_93() {
    let _serial = serial();
    for position in 0..32 {
        for value in 0..=u8::MAX {
            let mut wire = [0x5a_u8; 32];
            wire[position] = value;
            let txid = Txid::from_wire_bytes(wire);
            let want = to_hex(&txid.to_display_bytes());
            assert_eq!(txid.to_string(), want);
            assert_eq!(MerkleHash::from_wire_bytes(wire).to_string(), want);
        }
    }
    // No width, fill or precision is honoured, as before.
    let txid = Txid::from_wire_bytes([0xab; 32]);
    let text = txid.to_string();
    assert_eq!(format!("{txid:>70}"), text);
    assert_eq!(format!("{txid:.4}"), text);
    assert_eq!(
        format!("{:-<70}", MerkleHash::from_wire_bytes([0xab; 32])),
        text
    );
    assert_eq!(format!("{txid:?}"), format!("Txid({text})"));
}

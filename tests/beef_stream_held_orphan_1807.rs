//! The streaming index's end-of-stream orphan check holds whatever the held
//! transactions' offsets are (#1807).
//!
//! A transaction read ahead of a parent is held by its index entry until each
//! txid its inputs name is folded in (bsv-rs#240), and refused at the end when
//! one never is ([`Kind::InputNamesNoElement`]). The index keeps a separate
//! record of every (parent, held) edge, cleared only when the parent is folded
//! in, so the end refuses a held transaction whose parent was never carried
//! regardless of the held transactions' offsets. The full (spends-checked) path
//! refuses the same bundle while it folds, before the end. Each element is built
//! through the public [`BeefIndex::fold`] door.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::sha256d;
use bsv_rs::transaction::beef_stream::{
    BeefIndex, Bump, Element, HeadersFn, InputRef, Kind, Leaf, Node, OutputRef, TxBody,
};

type H = [u8; 32];

fn h(b: u8) -> H {
    [b; 32]
}

/// Headers that carry every root asked of them.
const HDR: HeadersFn<fn(u64, &H) -> bool> = HeadersFn(|_h, _r| true);

/// A 1-in 1-out transaction element at `offset` whose single input names
/// `parent`; `salt` makes its txid and bytes unique. Its fields are
/// self-consistent with `offset`, so the public fold's rederivation accepts it.
fn tx_element(offset: u64, parent: H, salt: u8) -> Element {
    let mut raw = Vec::new();
    raw.extend_from_slice(&2u32.to_le_bytes()); // version                     (0..4)
    raw.push(0x01); // input count                                            (4)
    raw.extend_from_slice(&parent); // prev                                   (5..37)
    raw.extend_from_slice(&0u32.to_le_bytes()); // vout                       (37..41)
    raw.push(0x00); // unlocking script length                               (41)
    raw.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence         (42..46)
    raw.push(0x01); // output count                                          (46)
    raw.extend_from_slice(&1000u64.to_le_bytes()); // value                   (47..55)
    raw.push(0x01); // locking script length                                 (55)
    raw.push(salt); // locking script                                        (56..57)
    raw.extend_from_slice(&0u32.to_le_bytes()); // lock time                  (57..61)
    let txid = sha256d(&raw);
    let body = TxBody {
        raw,
        version: 2,
        inputs: vec![InputRef {
            at: offset + 5,
            prev: parent,
            vout: 0,
            script: 42..42,
            sequence: 0xffff_ffff,
        }],
        outputs: vec![OutputRef {
            at: offset + 47,
            satoshis: 1000,
            script: 56..57,
        }],
        lock_time: 0,
    };
    Element::Tx {
        offset,
        txid,
        bump_index: None,
        body,
    }
}

/// A lone-leaf BUMP whose only level-0 leaf is `txid`: its root is that txid,
/// so the fold accepts it and the index proves `txid`.
fn bump_proving(txid: H) -> Element {
    Element::Bump(Bump {
        offset: 0,
        block_height: 100,
        levels: vec![vec![Leaf {
            at: 0,
            offset: 0,
            node: Node::Hash(txid),
            client: false,
        }]],
        root: txid,
        wire_len: 0,
    })
}

#[test]
fn a_held_child_naming_an_uncarried_parent_is_refused_when_two_share_an_offset_1807() {
    let proven = h(0x11);
    let uncarried = h(0x22);
    let mut index = BeefIndex::structure_only();
    index.fold(&bump_proving(proven), &HDR).unwrap();
    // One held child whose parent the bundle carries, and one held at the same
    // offset whose parent it never carries.
    index.fold(&tx_element(100, proven, 0xA0), &HDR).unwrap();
    index.fold(&tx_element(100, uncarried, 0xB0), &HDR).unwrap();
    // The carried parent arrives; its wake must not fold the other child in.
    index
        .fold(
            &Element::TxidOnly {
                offset: 200,
                txid: proven,
            },
            &HDR,
        )
        .unwrap();
    let refusal = index
        .finish(None, 0)
        .expect_err("a held child names a parent the bundle never carried");
    assert_eq!(refusal.kind(), Kind::InputNamesNoElement);
}

#[test]
fn a_held_child_naming_an_uncarried_parent_is_refused_at_a_distinct_offset_1807() {
    let proven = h(0x11);
    let uncarried = h(0x22);
    let mut index = BeefIndex::structure_only();
    index.fold(&bump_proving(proven), &HDR).unwrap();
    index.fold(&tx_element(100, proven, 0xA0), &HDR).unwrap();
    index.fold(&tx_element(101, uncarried, 0xB0), &HDR).unwrap();
    index
        .fold(
            &Element::TxidOnly {
                offset: 200,
                txid: proven,
            },
            &HDR,
        )
        .unwrap();
    let refusal = index
        .finish(None, 0)
        .expect_err("the held child names no element");
    assert_eq!(refusal.kind(), Kind::InputNamesNoElement);
}

#[test]
fn the_spends_checked_path_refuses_a_held_child_naming_an_uncarried_parent_1807() {
    let proven = h(0x11);
    let uncarried = h(0x22);
    let mut index = BeefIndex::new();
    index.fold(&bump_proving(proven), &HDR).unwrap();
    index.fold(&tx_element(100, proven, 0xA0), &HDR).unwrap();
    index.fold(&tx_element(100, uncarried, 0xB0), &HDR).unwrap();
    // The full path refuses as it folds: the released child's input names no
    // element of the index.
    let released = index.fold(
        &Element::TxidOnly {
            offset: 200,
            txid: proven,
        },
        &HDR,
    );
    assert!(released.is_err(), "the full path refuses before the end");
}

#[test]
fn a_bundle_whose_held_children_both_resolve_stays_valid_1807() {
    let proven = h(0x11);
    let mut index = BeefIndex::structure_only();
    index.fold(&bump_proving(proven), &HDR).unwrap();
    // Two children held at one offset, both naming the one carried parent: the
    // bundle is structurally sound and must still be accepted.
    index.fold(&tx_element(100, proven, 0xA0), &HDR).unwrap();
    index.fold(&tx_element(100, proven, 0xB0), &HDR).unwrap();
    index
        .fold(
            &Element::TxidOnly {
                offset: 200,
                txid: proven,
            },
            &HDR,
        )
        .unwrap();
    index
        .finish(None, 0)
        .expect("every held child names a carried element");
}

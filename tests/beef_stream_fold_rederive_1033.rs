//! #1033: the index's public `fold` and `fold_bump` work out again what an
//! element derives from its own fields (a BUMP's root from its levels, a
//! transaction's txid and body from its raw bytes) and refuse an element
//! whose own value is another, `ElementDisagrees` at its offset, the index
//! unchanged and the headers not asked. Until #1033 both doors trusted the
//! derived fields, so a decoded element with one field changed was folded
//! in: each refusal test here was RED on the tree before it (the kind is read
//! by its name, so the file compiles there).
//!
//! The BEEF is written by this crate's own writer and read by its decoder.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::cell::Cell;
use std::collections::HashMap;

use bsv_rs::primitives::sha256d;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::beef_stream::{
    BeefIndex, Bump, Hash32, HeadersFn, Leaf, Node, Stop, TxBody,
};
use bsv_rs::transaction::{
    BeefStream, Element, MerklePath, MerklePathLeaf, StreamVerifier, Transaction, TransactionInput,
    TransactionOutput, Verdict,
};

#[path = "support/element_from_raw_1033.rs"]
mod element_from_raw;
use element_from_raw::element_from_raw;

const HEIGHT: u32 = 800_000;

/// A proven parent (its BUMP of two leaves, the parent at offset 0) and an
/// unproven child spending it, as this crate's writer writes them.
fn beef() -> Vec<u8> {
    let op_true = || LockingScript::from_hex("51").unwrap();
    let mut parent = Transaction::new();
    let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    parent.add_input(input).unwrap();
    parent
        .add_output(TransactionOutput::new(1_000, op_true()))
        .unwrap();
    parent.merkle_path = Some(
        MerklePath::new(
            HEIGHT,
            vec![vec![
                MerklePathLeaf::new_txid(0, parent.id().parse().unwrap()),
                MerklePathLeaf::new(1, "bb".repeat(32).parse().unwrap()),
            ]],
        )
        .unwrap(),
    );
    let mut child = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.set_unlocking_script(UnlockingScript::new());
    child.add_input(input).unwrap();
    child
        .add_output(TransactionOutput::new(900, op_true()))
        .unwrap();
    child.to_beef(false).unwrap()
}

/// The decoder's elements: the BUMP, the parent, the child.
fn decoded() -> (Bump, Element, Element) {
    let bytes = beef();
    let mut elements = BeefStream::new(bytes.as_slice()).map(Result::unwrap);
    let Some(Element::Bump(bump)) = elements.next() else {
        panic!("a BUMP leads")
    };
    let (parent, child) = (elements.next().unwrap(), elements.next().unwrap());
    assert!(elements.next().is_none());
    (bump, parent, child)
}

/// The refusal's offset and its kind's name, the index left as it was.
fn refused(folded: Result<(), Stop>, index: &BeefIndex, before: &BeefIndex) -> (u64, String) {
    assert_eq!(index, before, "a refusal leaves the index unchanged");
    match folded {
        Err(Stop::Invalid(refusal)) => (refusal.offset, format!("{:?}", refusal.kind())),
        other => panic!("expected a refusal of the element, got {other:?}"),
    }
}

/// An index holding the decoded BUMP, and the roots that carry it.
fn after_the_bump(bump: &Bump) -> (BeefIndex, HashMap<u64, Hash32>) {
    let roots = HashMap::from([(bump.block_height, bump.root)]);
    let mut index = BeefIndex::structure_only();
    index.fold(&Element::Bump(bump.clone()), &roots).unwrap();
    (index, roots)
}

#[test]
fn fold_refuses_a_bump_whose_root_does_not_follow_from_its_levels_1033() {
    let (bump, ..) = decoded();
    let changed = Bump {
        root: [7; 32],
        ..bump.clone()
    };
    // Headers that would carry the changed root, and count being asked.
    let asked = Cell::new(0u32);
    let headers = HeadersFn(|_height: u64, root: &Hash32| {
        asked.set(asked.get() + 1);
        *root == [7; 32]
    });
    let mut index = BeefIndex::structure_only();
    let before = index.clone();
    let folded = index.fold(&Element::Bump(changed), &headers);
    assert_eq!(
        refused(folded, &index, &before),
        (bump.offset, "ElementDisagrees".into())
    );
    assert_eq!(asked.get(), 0, "the headers are not asked for such a root");
    assert!(index.roots().is_empty());
}

#[test]
fn fold_bump_refuses_a_bump_whose_root_does_not_follow_from_its_levels_1033() {
    let (bump, ..) = decoded();
    let mut index = BeefIndex::structure_only();
    let before = index.clone();
    // The root changed, the levels as read.
    let changed = Bump {
        root: [7; 32],
        ..bump.clone()
    };
    let folded = index.fold_bump(&changed, true);
    assert_eq!(
        refused(folded, &index, &before),
        (bump.offset, "ElementDisagrees".into())
    );
    // A level changed, the root as read: the sibling's hash is another.
    let mut changed = bump.clone();
    changed.levels[0][1].node = Node::Hash([9; 32]);
    let folded = index.fold_bump(&changed, true);
    assert_eq!(
        refused(folded, &index, &before),
        (bump.offset, "ElementDisagrees".into())
    );
    // A txid put in the place of the proven one: the BUMP would prove it.
    let mut changed = bump.clone();
    changed.levels[0][0].node = Node::Hash([3; 32]);
    let folded = index.fold_bump(&changed, true);
    assert_eq!(
        refused(folded, &index, &before),
        (bump.offset, "ElementDisagrees".into())
    );
}

#[test]
fn levels_that_climb_to_no_root_are_refused_as_the_decoder_refuses_them_1033() {
    let (bump, ..) = decoded();
    let mut index = BeefIndex::structure_only();
    let before = index.clone();
    // The leaf at offset 0 removed: the one at offset 1 needs it as its
    // sibling.
    let mut changed = bump.clone();
    changed.levels[0].remove(0);
    let at = changed.levels[0][0].at;
    let folded = index.fold_bump(&changed, true);
    assert_eq!(
        refused(folded, &index, &before),
        (at, "MissingSibling".into())
    );
    // No level at all, built by hand.
    let empty = Bump {
        offset: 5,
        block_height: 1,
        levels: Vec::new(),
        root: [0; 32],
        wire_len: 0,
    };
    let folded = index.fold(&Element::Bump(empty), &HeadersFn(|_, _: &Hash32| true));
    assert_eq!(
        refused(folded, &index, &before),
        (5, "TreeHeightZero".into())
    );
    // Level 0 holding no hash.
    let no_txid = Bump {
        offset: 5,
        block_height: 1,
        levels: vec![vec![Leaf {
            at: 9,
            offset: 0,
            node: Node::Duplicate,
            client: false,
        }]],
        root: [0; 32],
        wire_len: 0,
    };
    let folded = index.fold_bump(&no_txid, true);
    assert_eq!(
        refused(folded, &index, &before),
        (5, "NoTxidAtLevelZero".into())
    );
}

#[test]
fn fold_refuses_a_transaction_whose_txid_is_not_its_bytes_hash_1033() {
    let (bump, parent, child) = decoded();
    let (mut index, roots) = after_the_bump(&bump);
    let before = index.clone();
    let Element::Tx {
        txid: proven,
        offset: parent_at,
        ..
    } = parent
    else {
        panic!("the parent is a transaction")
    };
    // The child's bytes under the parent's txid and the BUMP's index: the
    // index would take the child's bytes as the transaction the BUMP proves.
    let Element::Tx { offset, body, .. } = child.clone() else {
        panic!("the child is a transaction")
    };
    let renamed = Element::Tx {
        offset,
        txid: proven,
        bump_index: Some(0),
        body,
    };
    let folded = index.fold(&renamed, &roots);
    assert_eq!(
        refused(folded, &index, &before),
        (offset, "ElementDisagrees".into())
    );
    // The parent under a txid of the caller's.
    let mut renamed = parent.clone();
    if let Element::Tx { txid, .. } = &mut renamed {
        *txid = [1; 32];
    }
    let folded = index.fold(&renamed, &roots);
    assert_eq!(
        refused(folded, &index, &before),
        (parent_at, "ElementDisagrees".into())
    );
}

/// The child with one edit of its body, its txid as read.
fn child_with(edit: impl FnOnce(&mut TxBody)) -> Element {
    let (.., mut child) = decoded();
    if let Element::Tx { body, .. } = &mut child {
        edit(body);
    }
    child
}

#[test]
fn fold_refuses_a_transaction_whose_body_is_not_its_bytes_1033() {
    let (bump, parent, child) = decoded();
    let (mut index, roots) = after_the_bump(&bump);
    index.fold(&parent, &roots).unwrap();
    let before = index.clone();
    let cells: Vec<(&str, Element)> = vec![
        (
            "an output's amount",
            child_with(|b| b.outputs[0].satoshis = 1),
        ),
        ("the version", child_with(|b| b.version = 2)),
        ("the lock time", child_with(|b| b.lock_time = 9)),
        (
            "an input's outpoint txid",
            child_with(|b| b.inputs[0].prev = [4; 32]),
        ),
        (
            "an input's outpoint index",
            child_with(|b| b.inputs[0].vout = 1),
        ),
        (
            "an input's sequence",
            child_with(|b| b.inputs[0].sequence = 0),
        ),
        ("an input's offset", child_with(|b| b.inputs[0].at += 1)),
        (
            "an input's script range",
            child_with(|b| b.inputs[0].script = 0..4),
        ),
        ("an output's offset", child_with(|b| b.outputs[0].at += 1)),
        (
            "an output's script range",
            child_with(|b| b.outputs[0].script = 0..23),
        ),
        (
            "an input more",
            child_with(|b| b.inputs.push(b.inputs[0].clone())),
        ),
        (
            "an output more",
            child_with(|b| b.outputs.push(b.outputs[0].clone())),
        ),
        ("an output fewer", child_with(|b| b.outputs.clear())),
    ];
    assert_eq!(cells.len(), 13);
    for (name, element) in cells {
        let folded = index.fold(&element, &roots);
        assert_eq!(
            refused(folded, &index, &before),
            (child.offset(), "ElementDisagrees".into()),
            "{name}"
        );
    }
    // The bytes changed and hashed again, the fields as read: a byte after
    // the lock time, a byte short, and bytes that are another transaction.
    let Element::Tx { body, .. } = &child else {
        panic!("the child is a transaction")
    };
    let mut longer = body.raw.clone();
    longer.push(0);
    let shorter = body.raw[..body.raw.len() - 1].to_vec();
    let mut other = body.raw.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    for (name, raw) in [
        ("a byte after", longer),
        ("a byte short", shorter),
        ("another", other),
    ] {
        let element = Element::Tx {
            offset: child.offset(),
            txid: sha256d(&raw),
            bump_index: None,
            body: TxBody {
                raw,
                ..body.clone()
            },
        };
        let folded = index.fold(&element, &roots);
        assert_eq!(
            refused(folded, &index, &before),
            (child.offset(), "ElementDisagrees".into()),
            "{name}"
        );
    }
    // The child as read still folds in.
    index.fold(&child, &roots).unwrap();
    assert_eq!(index.steps(), 3);
}

#[test]
fn every_element_the_decoder_yields_folds_as_the_reader_folds_it_1033() {
    let bytes = beef();
    let (bump, parent, child) = decoded();
    let roots = HashMap::from([(bump.block_height, bump.root)]);
    for structure in [false, true] {
        // The crate's reader, which trusts its own decoder.
        let mut reader = if structure {
            StreamVerifier::structure_only(bytes.as_slice(), &roots, None)
        } else {
            StreamVerifier::new(bytes.as_slice(), &roots, None)
        };
        let mut index = if structure {
            BeefIndex::structure_only()
        } else {
            BeefIndex::new()
        };
        // The public doors on the same elements, the BUMP through each.
        let mut by_fold_bump = index.clone();
        index.fold(&Element::Bump(bump.clone()), &roots).unwrap();
        by_fold_bump.fold_bump(&bump, true).unwrap();
        assert_eq!(index, by_fold_bump);
        index.fold(&parent, &roots).unwrap();
        index.fold(&child, &roots).unwrap();
        for _ in 0..3 {
            reader.step().unwrap();
        }
        assert_eq!(&index, reader.index());
        assert!(matches!(reader.run().unwrap(), Verdict::Valid { .. }));
    }
    // A root the headers do not carry is still `RootNotCarried`.
    let mut index = BeefIndex::new();
    let before = index.clone();
    let folded = index.fold_bump(&bump, false);
    assert_eq!(
        refused(folded, &index, &before),
        (bump.offset, "RootNotCarried".into())
    );
}

#[test]
fn an_element_built_by_hand_that_agrees_with_itself_folds_in_1033() {
    let (bump, parent, child) = decoded();
    let (mut index, roots) = after_the_bump(&bump);
    let mut expected = index.clone();
    for element in [&parent, &child] {
        let Element::Tx {
            offset,
            bump_index,
            body,
            ..
        } = element
        else {
            panic!("a transaction")
        };
        // The same element, built from its bytes by the test's own reader.
        let built = element_from_raw(*offset, &body.raw, *bump_index);
        assert_eq!(&built, element);
        index.fold(&built, &roots).unwrap();
        expected.fold(element, &roots).unwrap();
    }
    assert_eq!(index, expected);
    // A txid-only entry derives nothing: judged by the index alone.
    let Element::Tx { txid, .. } = parent else {
        panic!("a transaction")
    };
    index
        .fold(&Element::TxidOnly { offset: 400, txid }, &roots)
        .unwrap();
    let before = index.clone();
    let folded = index.fold(
        &Element::TxidOnly {
            offset: 432,
            txid: [2; 32],
        },
        &roots,
    );
    assert_eq!(
        refused(folded, &index, &before),
        (432, "StubNotProven".into())
    );
}

#[test]
fn a_bump_whose_wire_len_is_set_by_hand_to_the_largest_count_folds_1033() {
    // `wire_len` is not worked out again: it feeds the index's work count
    // alone, which saturates instead of overflowing on a hand-set length.
    let (bump, ..) = decoded();
    let changed = Bump {
        wire_len: u64::MAX,
        ..bump.clone()
    };
    let mut index = BeefIndex::structure_only();
    index.fold_bump(&changed, true).unwrap();
    assert_eq!(index.model_work(), u64::MAX);
    assert_eq!(index.roots().len(), 1);
}

#[test]
fn a_transaction_whose_offset_sum_overflows_is_refused_1033() {
    // The body's offsets are the element's offset plus a place in its bytes;
    // a sum past the largest offset is a disagreement, never a panic.
    let (bump, _, child) = decoded();
    let (mut index, roots) = after_the_bump(&bump);
    let Element::Tx {
        txid,
        bump_index,
        body,
        ..
    } = child
    else {
        panic!("a transaction")
    };
    let changed = Element::Tx {
        offset: u64::MAX - 1,
        txid,
        bump_index,
        body,
    };
    let before = index.clone();
    let folded = index.fold(&changed, &roots);
    assert_eq!(
        refused(folded, &index, &before),
        (u64::MAX - 1, "ElementDisagrees".into())
    );
}

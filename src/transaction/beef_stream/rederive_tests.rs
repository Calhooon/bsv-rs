//! #1033: the crate's own readers fold what their decoder yielded through the
//! trusted path, so no reading works a root, a txid or a body out twice; the
//! public doors do, once an element. The count is this thread's
//! (`rederive.rs`' `REDERIVED`), read before and after each reading.
#![cfg(test)]
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use super::super::*;
use super::rederived;
use crate::primitives::SeededHashMap;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{
    Beef, MerklePath, MerklePathLeaf, MockChainTracker, Transaction, TransactionInput,
    TransactionOutput,
};

const HEIGHT: u32 = 800_000;

/// A proven parent under a BUMP of two leaves and an unproven child, by the
/// crate's writer, with the parent's path.
fn beef() -> (Vec<u8>, MerklePath) {
    let op_true = || LockingScript::from_hex("51").unwrap();
    let mut parent = Transaction::new();
    let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    parent.add_input(input).unwrap();
    parent
        .add_output(TransactionOutput::new(1_000, op_true()))
        .unwrap();
    let path = MerklePath::new(
        HEIGHT,
        vec![vec![
            MerklePathLeaf::new_txid(0, parent.id().parse().unwrap()),
            MerklePathLeaf::new(1, "bb".repeat(32).parse().unwrap()),
        ]],
    )
    .unwrap();
    parent.merkle_path = Some(path.clone());
    let mut child = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.set_unlocking_script(UnlockingScript::new());
    child.add_input(input).unwrap();
    child
        .add_output(TransactionOutput::new(900, op_true()))
        .unwrap();
    (child.to_beef(false).unwrap(), path)
}

struct Whole(Option<Vec<u8>>);

impl AsyncByteSource for Whole {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        core::future::ready(Ok(self.0.take()))
    }
}

#[test]
fn the_crates_readers_work_nothing_out_twice_1033() {
    let (bytes, path) = beef();
    let elements: Vec<Element> = BeefStream::new(bytes.as_slice())
        .map(Result::unwrap)
        .collect();
    let Element::Bump(bump) = &elements[0] else {
        panic!("a BUMP leads")
    };
    let roots = SeededHashMap::from_iter([(bump.block_height, bump.root)]);
    let valid = |verdict: Verdict| assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
    let before = rederived();

    // The whole-BEEF reader and its judge, and `merge_beef`'s pre-pass.
    let mut whole = Beef::from_binary(&bytes).unwrap();
    whole.verify_structure().unwrap();
    Beef::new().merge_beef(&whole).unwrap();
    // A BUMP read alone.
    MerklePath::from_binary(&path.to_binary().unwrap()).unwrap();
    // The stream, with and without its spend checks, in two passes, resumed.
    valid(verify_stream(bytes.as_slice(), &roots, None).unwrap());
    valid(verify_stream_structure(bytes.as_slice(), &roots, None).unwrap());
    valid(verify_stream_two_pass(std::io::Cursor::new(&bytes), &roots, None).unwrap());
    let mut reader = StreamVerifier::new(bytes.as_slice(), &roots, None);
    reader.step().unwrap();
    let cursor = reader.cursor();
    let rest = &bytes[cursor.offset() as usize..];
    valid(resume(cursor, rest, &roots).unwrap());
    // The asynchronous reader.
    let mut tracker = MockChainTracker::new(HEIGHT + 200);
    tracker.add_root(HEIGHT, display_hex(&bump.root));
    let mut source = Whole(Some(bytes.clone()));
    valid(
        futures::executor::block_on(AsyncStreamVerifier::new(None).run(&mut source, &tracker))
            .unwrap(),
    );
    assert_eq!(
        rederived(),
        before,
        "a reader worked a decoded value out again"
    );

    // The public doors work each BUMP and each transaction out once.
    let mut index = BeefIndex::new();
    index.fold_bump(bump, true).unwrap();
    assert_eq!(rederived(), before + 1);
    for element in &elements[1..] {
        index.fold(element, &roots).unwrap();
    }
    assert_eq!(rederived(), before + 3);
    let mut index = BeefIndex::new();
    index.fold(&elements[0], &roots).unwrap();
    assert_eq!(rederived(), before + 4);
    // A txid-only entry derives nothing.
    let Element::Tx { txid, .. } = elements[1] else {
        panic!("a transaction")
    };
    index
        .fold(&Element::TxidOnly { offset: 0, txid }, &roots)
        .unwrap();
    assert_eq!(rederived(), before + 4);
}

/// The trusted path reads a script through the range the decoder wrote; a
/// range past the body's bytes (no bytes reach one: the decoder writes each,
/// the public doors read each again) is refused as an element that disagrees
/// with itself before a script is read, where it was read as an empty script.
#[test]
fn a_script_range_past_the_body_is_refused_on_the_trusted_path_1335() {
    let (bytes, _) = beef();
    let elements: Vec<Element> = BeefStream::new(bytes.as_slice())
        .map(Result::unwrap)
        .collect();
    let Element::Bump(bump) = &elements[0] else {
        panic!("a BUMP leads")
    };
    let roots = SeededHashMap::from_iter([(bump.block_height, bump.root)]);
    for side in ["input", "output"] {
        let mut index = BeefIndex::new();
        index.fold_decoded(&elements[0], &roots).unwrap();
        index.fold_decoded(&elements[1], &roots).unwrap();
        let mut child = elements[2].clone();
        let Element::Tx { offset, body, .. } = &mut child else {
            panic!("the child is a transaction")
        };
        let past = body.raw.len() + 1..body.raw.len() + 2;
        match side {
            "input" => body.inputs[0].script = past,
            _ => body.outputs[0].script = past,
        }
        let offset = *offset;
        let answer = index.fold_decoded(&child, &roots);
        assert_eq!(
            answer,
            Err(Stop::Invalid(Refusal::new(
                offset,
                Reason::ElementDisagrees
            ))),
            "{side}"
        );
        // The index is unchanged: the child, as written, still folds.
        index.fold_decoded(&elements[2], &roots).unwrap();
    }
}

/// A script length past a 32-bit index is no range at a 64-bit width and at a
/// 32-bit one alike (#1650): the length is read by `Reader::read_count`, and
/// the bytes that follow cannot hold it on either.
#[test]
fn a_script_length_past_a_32_bit_index_is_no_range_at_both_widths_1650() {
    let bytes = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xab];
    let range = || super::script_range(&mut crate::primitives::Reader::new(&bytes));
    assert_eq!(range(), None);
    assert_eq!(crate::primitives::at_index_width(32, range), None);
}

//! The held set (`deferred.rs`, bsv-rs#240) at the doors a caller reaches it
//! through: the bytes `BeefIndex::deferred` answers, the verdict of a child
//! released from it, and `Cursor::from_binary` on a cursor that carries held
//! entries. Each cursor is this crate's writer's: a field of the state it
//! serializes is changed and written again by the same writer, or its bytes
//! are cut. The survivors of the 0.9.0 complete mutation run in `deferred.rs`
//! (#817) and of the line #1320's cut added there (`underflow`), each test RED
//! on the mutants its comment names.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use super::super::deferred::HeldOutput;
use super::*;

/// `OP_1 OP_EQUAL`: spent by a push of 1 (`51`), refused for a push of 2.
const ONE_EQUAL: &str = "5187";

/// A proven parent of two outputs locked [`ONE_EQUAL`] and a child spending
/// the leading `inputs` of them (each unlocked by `51`) into two outputs
/// whose locking scripts are 1 and 2 bytes.
fn family(inputs: u32) -> (Transaction, Transaction) {
    let mut parent = Transaction::new();
    parent.add_input(unlocked(&"aa".repeat(32), 0, "")).unwrap();
    for _ in 0..2 {
        let lock = LockingScript::from_hex(ONE_EQUAL).unwrap();
        parent
            .add_output(TransactionOutput::new(1_000, lock))
            .unwrap();
    }
    let mut child = Transaction::new();
    for vout in 0..inputs {
        child.add_input(unlocked(&parent.id(), vout, "51")).unwrap();
    }
    child.add_output(spendable(300)).unwrap();
    let data = LockingScript::from_hex("006a").unwrap();
    child.add_output(TransactionOutput::new(200, data)).unwrap();
    (parent, child)
}

/// The BEEF of `child` written ahead of its proven `parent`, and its headers.
fn child_first(parent: &Transaction, child: &Transaction) -> (Vec<u8>, SeededHashMap<u64, Hash32>) {
    let bytes = beef(&[bump(parent, HEIGHT)], &[(child, None), (parent, Some(0))]);
    (bytes, headers(&[(parent, HEIGHT)]))
}

/// The cursor after the BUMP and the child: the child held for its parent,
/// by a reader that checks spends or by the structure-only one.
fn holding(parent: &Transaction, child: &Transaction, spends: bool) -> Cursor {
    let (bytes, headers) = child_first(parent, child);
    let mut reader = if spends {
        StreamVerifier::new(bytes.as_slice(), &headers, None)
    } else {
        StreamVerifier::structure_only(bytes.as_slice(), &headers, None)
    };
    for _ in 0..2 {
        assert_eq!(reader.step().unwrap(), Progress::Stepped);
    }
    let cursor = reader.cursor();
    assert_eq!(cursor.index().deferred().0, 1, "the child is held");
    cursor
}

/// The one held entry of `cursor`, to change.
fn held_entry(cursor: &mut Cursor) -> &mut deferred::HeldTx {
    cursor.index.deferred.held.values_mut().next().unwrap()
}

/// The cursor of the reading of `family(2)` paused between the released
/// child's two inputs, with the bytes after it and the headers.
fn paused_in_the_child() -> (Cursor, Transaction, Vec<u8>, SeededHashMap<u64, Hash32>) {
    let (parent, child) = family(2);
    let (bytes, headers) = child_first(&parent, &child);
    // Steps counted: a release that does not resume at the input a pause
    // names pauses there again at every step and never ends.
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    let mut seen = Vec::new();
    let ended = (0..64).any(|_| match reader.step_until(&mut || true).unwrap() {
        Timed::Paused | Timed::Progress(Progress::Stepped) => {
            seen.push(reader.cursor());
            false
        }
        Timed::Progress(Progress::Verdict(verdict)) => verdict.is_valid(),
    });
    assert!(ended, "the reading ends valid within 64 steps");
    let paused = seen
        .into_iter()
        .find(|c| c.pending.is_some())
        .expect("the released child pauses between its two inputs");
    let pending = paused.pending.unwrap();
    assert_eq!((pending.txid, pending.input), (child.hash(), 1));
    let rest = bytes[paused.offset() as usize..].to_vec();
    (paused, child, rest, headers)
}

/// `BeefIndex::deferred` answers what a held entry adds to the index's figure,
/// at the fixed rates (`deferred::held_figure`): 96 for its place, 137 an
/// input, and with spends checked 40 for its box of spends, 16 an unlocking
/// script and its bytes, 32 an output and its locking script's bytes. Two
/// inputs unlocked by one byte each and outputs locked by 1 and 2 bytes: one
/// number on every target. Read back from the cursor's bytes, the same.
#[test]
fn the_bytes_held_are_the_entry_fields_counted_817() {
    let (parent, child) = family(2);
    let inputs = 96 + 2 * 137;
    let with_spends = inputs + 40 + 2 * 16 + 2 + 2 * 32 + 1 + 2;
    assert_eq!((inputs, with_spends), (370, 511));
    for (spends, bytes) in [(false, inputs), (true, with_spends)] {
        let cursor = holding(&parent, &child, spends);
        assert_eq!(cursor.index().deferred(), (1, bytes), "spends {spends}");
        let read = reread(&cursor).unwrap();
        assert_eq!(read.index().deferred(), (1, bytes), "spends {spends}");
    }
}

/// A held child keeps its lock time: one that is not final (a lock time and
/// an input below the last sequence) is declined for the mining context a
/// plain header map does not carry, released from the held set as it is read
/// in order, where a lock time read as 0 would be final.
///
/// Kills: `<impl TxFields for HeldTx>::lock_time` 199:9.
#[test]
fn a_released_child_keeps_its_lock_time_817() {
    let (parent, mut child) = family(2);
    child.set_lock_time(5);
    child.inputs_mut()[0].sequence = 0;
    let (held, headers) = child_first(&parent, &child);
    let ordered = beef(
        &[bump(&parent, HEIGHT)],
        &[(&parent, Some(0)), (&child, None)],
    );
    for bytes in [ordered, held] {
        match verify_stream(bytes.as_slice(), &headers, None).unwrap() {
            Verdict::Unverifiable {
                txid,
                input: None,
                check: MiningCheck::Finality,
                ..
            } => assert_eq!(txid, child.hash()),
            other => panic!("not declined for its finality: {other:?}"),
        }
    }
}

/// A cursor's held entry carries its spends exactly when the index checks
/// spends: a structure-only cursor reads back as written, and an entry
/// without spends in a spend-checking cursor, or with them in a
/// structure-only one, is refused.
///
/// Kills: `read_held` 566:18 (the three) and 567:18.
#[test]
fn a_held_entry_carries_its_spends_exactly_when_the_index_checks_them_817() {
    let (parent, child) = family(2);
    let plain = holding(&parent, &child, false);
    let mut checked = holding(&parent, &child, true);
    for cursor in [&plain, &checked] {
        assert_eq!(&reread(cursor).unwrap(), cursor);
    }
    let refused = not_a_cursor("a held transaction's spends byte");
    let mut stripped = checked.clone();
    held_entry(&mut stripped).spends = None;
    assert_eq!(reread(&stripped).unwrap_err(), refused);
    let mut given = plain;
    held_entry(&mut given).spends = held_entry(&mut checked).spends.clone();
    assert_eq!(reread(&given).unwrap_err(), refused);
}

/// The held count is bounded by the bytes left over the smallest entry, 91
/// bytes (an offset, a txid, a one-byte length, one input and its count, the
/// spends byte). A structure-only cursor holding a one-input child ends with
/// that entry and the work presence byte: cut by two bytes, 90 are left for
/// a count of 1 and the count is refused, before any entry is read.
///
/// Kills: `count` 517:26 and `read_held` 539:29 (both), 539:33 (both),
/// 539:37, 539:42 (both).
#[test]
fn a_held_count_past_the_bytes_left_is_refused_at_the_count_817() {
    let (parent, child) = family(1);
    let cursor = holding(&parent, &child, false);
    let bytes = cursor.to_binary();
    assert_eq!(Cursor::from_binary(&bytes).unwrap(), cursor);
    let end = bytes.len();
    // The held presence byte, the count of 1 and the entry's 91 bytes, then
    // the work presence byte.
    assert_eq!(bytes[end - 94..end - 92], [1, 1]);
    assert_eq!(bytes[end - 1], 0);
    assert_eq!(
        Cursor::from_binary(&bytes[..end - 2]).unwrap_err(),
        not_a_cursor("a count past the bytes")
    );
    // The entry whole, the presence byte cut: the count is read.
    assert_ne!(
        Cursor::from_binary(&bytes[..end - 1]).unwrap_err(),
        not_a_cursor("a count past the bytes")
    );
}

/// A held entry's output values hold under `MoneyRange`, each and their sum,
/// as the decoder checked them of the bytes the entry was held from: one
/// output of exactly the bound is read, and a satoshi beside it, in either
/// order, is refused.
///
/// Kills: `read_held` 584:33 (both), 584:45, 584:57 (both), 584:69, 587:27.
#[test]
fn a_held_entry_output_values_hold_under_money_range_817() {
    let (parent, child) = family(2);
    let cursor = holding(&parent, &child, true);
    let with_values = |values: &[u64]| {
        let mut changed = cursor.clone();
        let outputs = values.iter().map(|&satoshis| HeldOutput {
            at: 0,
            satoshis,
            script: Box::default(),
        });
        held_entry(&mut changed).spends.as_mut().unwrap().outputs = outputs.collect();
        reread(&changed)
    };
    assert!(with_values(&[MAX_MONEY]).is_ok());
    assert!(with_values(&[MAX_MONEY - 1, 1]).is_ok());
    let refused = not_a_cursor("an output value outside MoneyRange");
    for values in [[MAX_MONEY, 1], [1, MAX_MONEY], [MAX_MONEY + 1, 0]] {
        assert_eq!(with_values(&values).unwrap_err(), refused, "{values:?}");
    }
}

/// A pause before the frame names a held transaction that waits on nothing
/// by its offset and its txid, both: the released child's offset under
/// another txid is refused.
///
/// Kills: `Deferred::is_ready` 286:34.
#[test]
fn a_pause_naming_a_ready_offset_under_another_txid_is_refused_817() {
    let (paused, child, _, _) = paused_in_the_child();
    assert!(reread(&paused).is_ok());
    let mut changed = paused;
    let pending = changed.pending.as_mut().unwrap();
    assert_eq!(pending.txid, child.hash());
    pending.txid = [0x5a; 32];
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("a pause before its frame")
    );
}

/// A pause is resumed in the held transaction it names, by its offset and
/// its txid, and in no other: with the child held twice (one txid at two
/// offsets, both waiting on nothing) and the pause naming the later copy at
/// its input 1, the earlier copy is released from its input 0, whose script
/// (a push of 2 under `OP_1 OP_EQUAL`) refuses it.
///
/// Kills: `Judge::release_next` 416:24 and 416:39, each at the fixture's
/// 64-step bound (`paused_in_the_child`): under either a reading pauses again
/// at the same input without end, so the test is RED there, not at the verdict.
#[test]
fn a_pause_is_resumed_in_the_held_transaction_it_names_and_no_other_817() {
    let (paused, child, rest, headers) = paused_in_the_child();
    let pending = paused.pending.unwrap();
    let mut changed = paused;
    let earlier = held_entry(&mut changed);
    let mut later = earlier.clone();
    earlier.spends.as_mut().unwrap().unlocking[0] = vec![0x52].into();
    later.offset += 1;
    later.wire_len -= 1;
    let offset = later.offset;
    changed.index.deferred.held.insert(offset, later);
    changed.pending = Some(Pending { offset, ..pending });
    let read = reread(&changed).unwrap();
    assert_eq!(read.index().deferred().0, 2);
    match resume(read, rest.as_slice(), &headers).unwrap() {
        Verdict::SpendRefused { txid, input, .. } => {
            assert_eq!((txid, input), (child.hash(), Some(0)));
        }
        other => panic!("the earlier copy's input 0 was not judged: {other:?}"),
    }
}

/// A cursor whose bytes end inside a held entry is refused in the held set's
/// words: the work presence byte and one byte of the entry's last output
/// script are cut, so the count is read and the script is not.
///
/// Kills: `underflow` 585:5 (both).
#[test]
fn a_cursor_cut_inside_a_held_entry_is_refused_as_bytes_cut_short_1320() {
    let (parent, child) = family(2);
    let cursor = holding(&parent, &child, true);
    let bytes = cursor.to_binary();
    assert_eq!(Cursor::from_binary(&bytes).unwrap(), cursor);
    let end = bytes.len();
    // The last output's script (`006a` behind its length), then the work
    // presence byte.
    assert_eq!(bytes[end - 4..], [2, 0, 0x6a, 0]);
    assert_eq!(
        Cursor::from_binary(&bytes[..end - 2]).unwrap_err(),
        not_a_cursor("bytes cut short")
    );
}

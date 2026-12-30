//! The cursor reader refuses a field outside the range its writer produces,
//! before any use (`cursor_ranges.rs`). Each test reads a BEEF this crate's
//! writers build, takes the cursor this crate's writer writes, changes ONE
//! field of the state the writer serializes, writes it again with the same
//! writer (so the field is found by the writer's own layout) and reads it.
#![cfg(test)]
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use super::cursor_ranges::{fit, var_bytes};
use super::*;
use crate::primitives::SeededHashMap;
use crate::primitives::{Reader, Writer};
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{MerklePath, Transaction, TransactionInput, TransactionOutput};

// The coinbase branch's index of the re-proven set (#1170).
mod coinbase;
// The held set at the cursor's and the index's doors (#817's complete run).
mod held;
// The cross-bundle single-spend rule carried on a resume cursor (BSC7).
mod bsc7;

const HEIGHT: u64 = 1_000;
const LATER: u64 = 1_001;

fn not_a_cursor(what: &str) -> crate::Error {
    crate::Error::BeefError(format!("not a cursor: {what}"))
}

fn unlocked(txid: &str, vout: u32, script: &str) -> TransactionInput {
    let mut input = TransactionInput::new(txid.parse().unwrap(), vout);
    input.set_unlocking_script(UnlockingScript::from_hex(script).unwrap());
    input
}

fn spendable(satoshis: u64) -> TransactionOutput {
    TransactionOutput::new(satoshis, LockingScript::from_hex("51").unwrap())
}

/// A proven parent of two outputs and a child spending both.
fn parent_and_child() -> (Transaction, Transaction) {
    let mut parent = Transaction::new();
    parent.add_input(unlocked(&"aa".repeat(32), 0, "")).unwrap();
    parent.add_output(spendable(1_000)).unwrap();
    parent.add_output(spendable(1_000)).unwrap();
    let mut child = Transaction::new();
    child.add_input(unlocked(&parent.id(), 0, "")).unwrap();
    child.add_input(unlocked(&parent.id(), 1, "")).unwrap();
    child.add_output(spendable(1_500)).unwrap();
    (parent, child)
}

fn bump(tx: &Transaction, height: u64) -> Vec<u8> {
    MerklePath::from_coinbase_txid(tx.txid(), height as u32)
        .to_binary()
        .unwrap()
}

/// A V2 BEEF of the BUMPs given, then each entry: `Some(i)` a transaction
/// proven by BUMP `i`, `None` an unproven one.
fn beef(bumps: &[Vec<u8>], txs: &[(&Transaction, Option<u64>)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(bumps.len() as u64);
    for b in bumps {
        w.write_bytes(b);
    }
    w.write_var_int(txs.len() as u64);
    for (tx, index) in txs {
        match index {
            Some(i) => {
                w.write_u8(1);
                w.write_var_int(*i);
            }
            None => {
                w.write_u8(0);
            }
        }
        w.write_bytes(&tx.to_binary());
    }
    w.into_bytes()
}

fn headers(txs: &[(&Transaction, u64)]) -> SeededHashMap<u64, Hash32> {
    txs.iter()
        .map(|(tx, height)| (*height, tx.hash()))
        .collect()
}

/// The cursor after every step, until the verdict, which must be valid.
fn cursors(bytes: &[u8], headers: &SeededHashMap<u64, Hash32>, pause: bool) -> Vec<Cursor> {
    let mut reader = StreamVerifier::new(bytes, headers, None);
    let mut seen = Vec::new();
    loop {
        match reader.step_until(&mut || pause).unwrap() {
            Timed::Paused => seen.push(reader.cursor()),
            Timed::Progress(Progress::Stepped) => seen.push(reader.cursor()),
            Timed::Progress(Progress::Verdict(verdict)) => {
                assert!(verdict.is_valid(), "{verdict:?}");
                return seen;
            }
        }
    }
}

/// Writes `cursor` with this crate's writer and reads it back.
fn reread(cursor: &Cursor) -> crate::Result<Cursor> {
    Cursor::from_binary(&cursor.to_binary())
}

/// Every cursor the writer produced reads back to the same bytes.
fn round_trips(seen: &[Cursor]) {
    for cursor in seen {
        let bytes = cursor.to_binary();
        let again = Cursor::from_binary(&bytes).unwrap();
        assert_eq!(again.to_binary(), bytes);
    }
}

/// Two BUMPs carrying one txid and no transaction: the proven set and the
/// later carrier stand alone, with no raw entry whose proof word names them.
fn twice_proven() -> (Vec<u8>, SeededHashMap<u64, Hash32>, Transaction) {
    let (parent, _) = parent_and_child();
    let bytes = beef(&[bump(&parent, HEIGHT), bump(&parent, LATER)], &[]);
    let headers = headers(&[(&parent, HEIGHT), (&parent, LATER)]);
    (bytes, headers, parent)
}

fn last_with_proofs() -> (Cursor, Hash32) {
    let (bytes, headers, parent) = twice_proven();
    let seen = cursors(&bytes, &headers, false);
    round_trips(&seen);
    let last = seen.last().unwrap().clone();
    assert_eq!(last.index.proven.get(&parent.hash()), Some(&0));
    assert!(last.index.proven_again.contains(&(parent.hash(), 1)));
    assert!(last.index.last_raw.is_none());
    (last, parent.hash())
}

#[test]
fn a_cursor_whose_proven_position_names_no_bump_is_refused() {
    let (cursor, txid) = last_with_proofs();
    assert!(reread(&cursor).is_ok());
    let mut changed = cursor;
    changed.index.proven.insert(txid, 2);
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("a proven position")
    );
}

#[test]
fn a_cursor_whose_proven_position_exceeds_the_address_width_is_refused() {
    // On a 32-bit target `u32::MAX + 1` cut to a `usize` names BUMP 0.
    let (cursor, txid) = last_with_proofs();
    for place in [u64::from(u32::MAX) + 1, u64::MAX] {
        let mut changed = cursor.clone();
        changed.index.proven.insert(txid, place);
        assert_eq!(
            reread(&changed).unwrap_err(),
            not_a_cursor("a proven position"),
            "{place}"
        );
    }
}

#[test]
fn a_cursor_whose_later_proven_position_is_not_later_or_names_no_bump_is_refused() {
    let (cursor, txid) = last_with_proofs();
    let other = [0x5a; 32];
    let changes: [(Hash32, u64); 4] = [
        (txid, 0),
        (txid, 2),
        (txid, u64::from(u32::MAX) + 1),
        (other, 1),
    ];
    for (named, place) in changes {
        let mut edited = cursor.clone();
        edited.index.proven_again.remove(&(txid, 1));
        edited.index.proven_again.insert((named, place));
        assert_eq!(
            reread(&edited).unwrap_err(),
            not_a_cursor("a later proven position"),
            "{place}"
        );
    }
}

fn held_cursors() -> (Vec<Cursor>, Transaction, Transaction) {
    let (parent, child) = parent_and_child();
    let bytes = beef(
        &[bump(&parent, HEIGHT)],
        &[(&child, None), (&parent, Some(0))],
    );
    let headers = headers(&[(&parent, HEIGHT)]);
    (cursors(&bytes, &headers, false), parent, child)
}

#[test]
fn a_cursor_whose_txid_only_entry_is_not_proven_is_refused() {
    let (seen, _, child) = held_cursors();
    round_trips(&seen);
    let last = seen.last().unwrap().clone();
    let mut changed = last;
    changed.index.txs.get_mut(&child.hash()).unwrap().raw = false;
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("a txid-only entry")
    );
}

#[test]
fn a_cursor_whose_held_transaction_ends_past_its_frame_is_refused() {
    let (seen, _, child) = held_cursors();
    let holding = seen
        .iter()
        .find(|c| !c.index.deferred.held.is_empty())
        .expect("the child is held for its parent")
        .clone();
    assert!(reread(&holding).is_ok());
    let at = *holding.index.deferred.held.keys().next().unwrap();
    assert_eq!(holding.index.deferred.held[&at].txid, child.hash());
    for wire_len in [holding.frame.pos - at + 1, u64::MAX] {
        let mut changed = holding.clone();
        changed.index.deferred.held.get_mut(&at).unwrap().wire_len = wire_len;
        let expected =
            crate::Error::BeefError("not a cursor: a held transaction past its frame".into());
        assert_eq!(reread(&changed).unwrap_err(), expected, "{wire_len}");
    }
}

#[test]
fn a_cursor_whose_pause_names_an_input_past_its_held_transaction_is_refused() {
    let (parent, child) = parent_and_child();
    let bytes = beef(
        &[bump(&parent, HEIGHT)],
        &[(&child, None), (&parent, Some(0))],
    );
    let headers = headers(&[(&parent, HEIGHT)]);
    let seen = cursors(&bytes, &headers, true);
    round_trips(&seen);
    let paused = seen
        .iter()
        .find(|c| c.pending.is_some())
        .expect("the released child pauses between its two inputs")
        .clone();
    let pending = paused.pending.unwrap();
    assert_eq!((pending.txid, pending.input), (child.hash(), 1));
    assert!(pending.offset < paused.frame.pos);
    // The written pause resumes to the verdict of the whole.
    let rest = &bytes[paused.offset() as usize..];
    let resumed = resume(reread(&paused).unwrap(), rest, &headers).unwrap();
    assert!(resumed.is_valid(), "{resumed:?}");
    for input in [2, u32::MAX] {
        let mut changed = paused.clone();
        changed.pending = Some(Pending { input, ..pending });
        assert_eq!(
            reread(&changed).unwrap_err(),
            not_a_cursor("a pause past its inputs"),
            "{input}"
        );
    }
}

fn coinbase() -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(unlocked(&"00".repeat(32), u32::MAX, "03010203"))
        .unwrap();
    tx.add_output(spendable(5_000)).unwrap();
    tx
}

#[test]
fn a_cursor_whose_coinbase_height_no_bump_carries_is_refused() {
    let tx = coinbase();
    let bytes = beef(&[bump(&tx, HEIGHT)], &[(&tx, Some(0))]);
    let headers = headers(&[(&tx, HEIGHT)]);
    let seen = cursors(&bytes, &headers, false);
    round_trips(&seen);
    let last = seen.last().unwrap().clone();
    let entry = &last.index.txs[&tx.hash()];
    assert_eq!(entry.coinbase_height, Some(HEIGHT));
    for height in [HEIGHT + 1, u64::MAX] {
        let mut changed = last.clone();
        changed
            .index
            .txs
            .get_mut(&tx.hash())
            .unwrap()
            .coinbase_height = Some(height);
        assert_eq!(
            reread(&changed).unwrap_err(),
            not_a_cursor("a coinbase height"),
            "{height}"
        );
    }
}

#[test]
fn a_cursor_whose_unproven_entry_carries_a_coinbase_height_is_refused() {
    let (seen, _, child) = held_cursors();
    let last = seen.last().unwrap().clone();
    let mut changed = last;
    changed
        .index
        .txs
        .get_mut(&child.hash())
        .unwrap()
        .coinbase_height = Some(HEIGHT);
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("a coinbase height")
    );
}

#[test]
fn a_length_past_the_address_width_is_refused_at_any_width() {
    assert_eq!(fit(u64::from(u32::MAX), 32), Some(u32::MAX as usize));
    assert_eq!(fit(u64::from(u32::MAX) + 1, 32), None);
    assert_eq!(fit(u64::MAX, 32), None);
    assert_eq!(fit(u64::MAX, 64), usize::try_from(u64::MAX).ok());
    // A length the bytes cannot hold is the reader's underflow, whatever the
    // width: never a conversion error on one target and an underflow on another.
    for len in [u64::from(u32::MAX) + 1, u64::MAX] {
        let mut w = Writer::new();
        w.write_var_int(len);
        w.write_u8(7);
        let bytes = w.into_bytes();
        let mut r = Reader::new(&bytes);
        assert!(
            matches!(
                var_bytes(&mut r),
                Err(crate::Error::ReaderUnderflow { available: 1, .. })
            ),
            "{len}"
        );
    }
}

#[test]
fn a_resume_from_a_cursor_whose_counters_stand_at_their_limit_never_wraps() {
    // The writer writes the bytes read, the elements, the steps, the work and
    // the inputs counted with no bound, so no value of them is refused at the
    // read; a resume adds to them by saturating sums (no panic, no wrap).
    let (parent, child) = parent_and_child();
    let bytes = beef(
        &[bump(&parent, HEIGHT)],
        &[(&parent, Some(0)), (&child, None)],
    );
    let headers = headers(&[(&parent, HEIGHT)]);
    let seen = cursors(&bytes, &headers, false);
    let first = seen.first().unwrap().clone();
    let rest = &bytes[first.offset() as usize..];
    let fields: [fn(&mut Cursor); 5] = [
        |c| c.frame.pos = u64::MAX,
        |c| c.frame.k = u64::MAX,
        |c| c.index.steps = u64::MAX,
        |c| c.index.work = u64::MAX,
        |c| c.index.inputs = u64::MAX,
    ];
    for (n, set) in fields.iter().enumerate() {
        let mut changed = first.clone();
        set(&mut changed);
        let back = reread(&changed).unwrap();
        let _ = back.index().spec_size(); // a sum of the counters never wraps
        let verdict = resume(back, rest, &headers).unwrap();
        if n > 0 {
            assert!(verdict.is_valid(), "field {n}: {verdict:?}");
        }
    }
}

/// A V2 BEEF of one BUMP of `parent` at `HEIGHT`, `parent` as a txid-only
/// entry, then `child` unproven.
fn txid_only_parent_and_child() -> (
    Vec<u8>,
    SeededHashMap<u64, Hash32>,
    Transaction,
    Transaction,
) {
    let (parent, child) = parent_and_child();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    w.write_bytes(&bump(&parent, HEIGHT));
    w.write_var_int(2);
    w.write_u8(2);
    w.write_bytes(&parent.hash());
    w.write_u8(0);
    w.write_bytes(&child.to_binary());
    let headers = headers(&[(&parent, HEIGHT)]);
    (w.into_bytes(), headers, parent, child)
}

#[test]
fn a_resume_from_the_start_with_counters_at_their_limit_folds_every_element_without_wrapping() {
    // The cursor taken before any element, so every fold a resume runs (a BUMP,
    // a txid-only entry, a raw transaction) and the atomic end add to the
    // counters set to their limit (structure only: a txid-only parent).
    let (bytes, headers, _, child) = txid_only_parent_and_child();
    let subject = Some(child.hash());
    let start = StreamVerifier::structure_only(bytes.as_slice(), &headers, subject).cursor();
    let fields: [fn(&mut Cursor); 4] = [
        |c| c.frame.k = u64::MAX,
        |c| c.index.steps = u64::MAX,
        |c| c.index.work = u64::MAX,
        |c| c.index.inputs = u64::MAX,
    ];
    for (n, set) in fields.iter().enumerate() {
        let mut changed = start.clone();
        set(&mut changed);
        let back = reread(&changed).unwrap();
        let _ = back.index().spec_size(); // a sum of the counters never wraps
        let verdict = resume(back, &bytes[start.offset() as usize..], &headers).unwrap();
        assert!(verdict.is_valid(), "field {n}: {verdict:?}");
    }
}

#[test]
fn a_resume_under_a_subject_from_a_cursor_whose_counters_stand_at_their_limit_never_wraps() {
    // The scripts run and the atomic end counted (`count_end`) on a resume
    // whose inputs and work stand at their limit: the work stays at its limit.
    let (parent, child) = parent_and_child();
    let bytes = beef(
        &[bump(&parent, HEIGHT)],
        &[(&parent, Some(0)), (&child, None)],
    );
    let headers = headers(&[(&parent, HEIGHT)]);
    let subject = Some(child.hash());
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, subject);
    let stepped = match reader.step_until(&mut || false).unwrap() {
        Timed::Progress(Progress::Stepped) => reader.cursor(),
        other => panic!("{other:?}"),
    };
    let fields: [fn(&mut Cursor); 2] = [|c| c.index.inputs = u64::MAX, |c| c.index.work = u64::MAX];
    for (n, set) in fields.iter().enumerate() {
        let mut changed = stepped.clone();
        set(&mut changed);
        let back = reread(&changed).unwrap();
        let rest = &bytes[stepped.offset() as usize..];
        let mut resumed = StreamVerifier::resume(back, rest, &headers);
        loop {
            if let Timed::Progress(Progress::Verdict(verdict)) =
                resumed.step_until(&mut || false).unwrap()
            {
                assert!(verdict.is_valid(), "field {n}: {verdict:?}");
                break;
            }
        }
        assert_eq!(resumed.cursor().index().model_work(), u64::MAX, "field {n}");
    }
}

#[test]
fn a_cursor_whose_txid_only_entry_carries_a_coinbase_height_is_refused() {
    // One BUMP of `parent` at `HEIGHT` and `parent` as a txid-only entry.
    let (parent, _) = parent_and_child();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    w.write_bytes(&bump(&parent, HEIGHT));
    w.write_var_int(1);
    w.write_u8(2);
    w.write_bytes(&parent.hash());
    let bytes = w.into_bytes();
    let headers = headers(&[(&parent, HEIGHT)]);
    let seen = cursors(&bytes, &headers, false);
    round_trips(&seen);
    let last = seen.last().unwrap().clone();
    assert!(!last.index.txs[&parent.hash()].raw);
    let mut changed = last;
    // The height of the BUMP that carries it, so the coinbase check holds and
    // the txid-only clause alone refuses.
    changed
        .index
        .txs
        .get_mut(&parent.hash())
        .unwrap()
        .coinbase_height = Some(HEIGHT);
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("a txid-only entry")
    );
}

#[test]
fn a_length_that_fills_the_bytes_left_exactly_is_read() {
    let mut w = Writer::new();
    w.write_var_int(1);
    w.write_u8(7);
    let bytes = w.into_bytes();
    let mut r = Reader::new(&bytes);
    assert_eq!(var_bytes(&mut r).unwrap(), &[7u8][..]);
}

#[test]
fn a_coinbase_height_of_a_later_carrier_is_read() {
    let tx = coinbase();
    let bytes = beef(&[bump(&tx, HEIGHT), bump(&tx, LATER)], &[(&tx, Some(1))]);
    let headers = headers(&[(&tx, HEIGHT), (&tx, LATER)]);
    let seen = cursors(&bytes, &headers, false);
    let last = seen.last().unwrap();
    assert_eq!(last.index.proven.get(&tx.hash()), Some(&0));
    assert_eq!(last.index.txs[&tx.hash()].coinbase_height, Some(LATER));
    round_trips(&seen);
}

#[test]
fn the_cursor_reader_reads_no_length_through_the_target_width_conversion() {
    // On a 64-bit host the shared reader and `var_bytes` answer alike, so the
    // call site is held by its text: the cursor reader reads an output script
    // through `var_bytes`, never through the reader's own conversion. The
    // text read is the whole file: the reader, the private functions it reads
    // through and the writer's, which read nothing.
    let src = include_str!("cursor.rs");
    assert!(src.contains("pub fn from_binary(bin: &[u8]) -> crate::Result<Self>"));
    assert!(src.contains("fn read_outputs(") && src.contains("fn read_pending("));
    assert!(src.contains("cursor_ranges::var_bytes(r)"));
    assert!(!src.contains("read_var_bytes") && !src.contains("read_var_int_num"));
}

#[test]
fn a_cursor_with_faults_in_two_entries_is_named_by_the_lower_txid_on_every_read() {
    // The child made txid-only (no BUMP proves it) and the parent given a
    // coinbase height no BUMP carries: the entry of the lower txid is named,
    // whatever order the table's hash map keeps on a given read.
    let (seen, parent, child) = held_cursors();
    let mut changed = seen.last().unwrap().clone();
    changed.index.txs.get_mut(&child.hash()).unwrap().raw = false;
    changed
        .index
        .txs
        .get_mut(&parent.hash())
        .unwrap()
        .coinbase_height = Some(HEIGHT + 1);
    let expected = if child.hash() < parent.hash() {
        not_a_cursor("a txid-only entry")
    } else {
        not_a_cursor("a coinbase height")
    };
    for read in 0..64 {
        assert_eq!(reread(&changed).unwrap_err(), expected, "read {read}");
    }
}

#[test]
fn a_cursor_naming_edges_of_a_txid_only_entry_is_refused_817() {
    // Edges are kept for a raw transaction alone, under a subject; the writer
    // writes an entry's edges as they stand, so a txid-only entry given one is
    // written and its reader refuses it (the guard's two survivors of the
    // complete run read it as an edge of a raw entry).
    let (bytes, headers, parent, child) = txid_only_parent_and_child();
    let mut reader = StreamVerifier::structure_only(bytes.as_slice(), &headers, Some(child.hash()));
    let mut last = reader.cursor();
    loop {
        match reader.step_until(&mut || false).unwrap() {
            Timed::Progress(Progress::Verdict(verdict)) => {
                assert!(verdict.is_valid(), "{verdict:?}");
                break;
            }
            _ => last = reader.cursor(),
        }
    }
    let entry = last.index.txs.get(&parent.hash()).unwrap();
    assert!(!entry.raw && entry.prevs.is_empty());
    assert!(!last.index.txs.get(&child.hash()).unwrap().prevs.is_empty());
    assert!(reread(&last).is_ok());
    let mut changed = last.clone();
    changed.index.txs.get_mut(&parent.hash()).unwrap().prevs = vec![[0x5a; 32]].into_boxed_slice();
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("edges of no raw transaction")
    );
}

#[test]
fn a_many_entry_cursors_bytes_are_pinned_so_each_sort_of_its_writer_holds() {
    // Eight entries in each set the writer sorts before it writes (the proven
    // txids, the txids proven again, the transactions, their edges and the
    // outputs wanted), each set a table whose order is the process key's: a
    // writer that dropped one sort writes these entries in an order that
    // differs from run to run, and the digest below is the sorted bytes'. The
    // folded bundle leaves one coin an entry spent whose maker is not of it, so
    // the cursor opens with the BSC7 word and carries that coin.
    let (parent, child) = parent_and_child();
    let bytes = beef(
        &[bump(&parent, HEIGHT)],
        &[(&parent, Some(0)), (&child, None)],
    );
    let headers = headers(&[(&parent, HEIGHT)]);
    let mut cursor = cursors(&bytes, &headers, false).pop().unwrap();
    let raw = cursor.index.txs.get(&child.hash()).unwrap().clone();
    let mut wanted = SeededHashSet::default();
    for i in 0..8u8 {
        let txid = [i.wrapping_mul(37).wrapping_add(1); 32];
        cursor.index.proven.insert(txid, u64::from(i));
        cursor.index.proven_again.insert((txid, u64::from(i) + 1));
        let mut entry = raw.clone();
        entry.at = 1_000 + u64::from(i);
        entry.prevs = vec![[i; 32], [0xee; 32]].into_boxed_slice();
        cursor.index.txs.insert(txid, entry);
        wanted.insert((txid, u32::from(i)));
    }
    cursor.index.wanted = Some(wanted);
    let written = cursor.to_binary();
    assert_eq!(
        to_hex(&crate::primitives::sha256(&written)),
        "46185fe5cc6ef52e233439e6b5f265322854c55bf4539de7dd030e12d3d44042",
        "the cursor's bytes ({} of them) are not the sorted writer's",
        written.len()
    );
}

#[test]
fn the_work_presence_bits_are_one_bit_each_and_share_none_1724() {
    // The writer joins the two presence values of the charged work's byte by
    // `|` (`Cursor::to_binary`); `^` writes the same byte only while each value
    // is one bit and the two are different bits. This holds that fact on the
    // byte the writer writes, so the equivalence entry of
    // `.cargo/mutants.d/transaction-beef_stream-cursor.toml` is true while it
    // stands.
    let (parent, child) = parent_and_child();
    let bytes = beef(
        &[bump(&parent, HEIGHT)],
        &[(&parent, Some(0)), (&child, None)],
    );
    let headers = headers(&[(&parent, HEIGHT)]);
    let first = cursors(&bytes, &headers, false).first().unwrap().clone();
    assert!(first.pending.is_none());
    // The presence byte, found from the end: after it come the current
    // transaction's hash and total (40 bytes) and the stream's total (8).
    let presence = |metered: bool, stream: bool| -> u8 {
        let mut changed = first.clone();
        changed.index.script_work.txid = metered.then_some([7; 32]);
        changed.index.script_work.total = 5;
        changed.index.script_work.stream = u64::from(stream) * 9;
        let written = changed.to_binary();
        let tail = usize::from(metered) * 40 + usize::from(stream) * 8;
        written[written.len() - 1 - tail]
    };
    let current = presence(true, false);
    let stream = presence(false, true);
    assert_eq!(presence(false, false), 0);
    assert_eq!(
        current.count_ones(),
        1,
        "the current work's value {current:#04x}"
    );
    assert_eq!(stream.count_ones(), 1, "the stream's value {stream:#04x}");
    assert_eq!(
        current & stream,
        0,
        "{current:#04x} and {stream:#04x} share a bit"
    );
    assert_eq!(presence(true, true), current | stream);
    // The byte found is the one the reader reads: each state reads back.
    for (metered, total) in [(true, 0), (false, 9), (true, 9)] {
        let mut changed = first.clone();
        changed.index.script_work.txid = metered.then_some([7; 32]);
        changed.index.script_work.total = 5;
        changed.index.script_work.stream = total;
        let back = reread(&changed).unwrap();
        assert_eq!(back.index.script_work.txid, changed.index.script_work.txid);
        assert_eq!(back.index.script_work.stream, total);
    }
}

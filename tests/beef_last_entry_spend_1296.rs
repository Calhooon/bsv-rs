//! Whether the last-written transaction of a non-Atomic BEEF is spent by
//! another entry of the same bundle (bsv-rs#1296): `Beef::last_entry_spend`
//! (the whole-buffer reader) and `StreamVerifier::last_entry_spend` /
//! `AsyncStreamVerifier::last_entry_spend` (the streaming reader) answer one
//! `LastEntrySpend`, so the two readers cannot differ.
//!
//! Since the reader accepts a BEEF in any entry order (bsv-rs#240), the last
//! entry is not guaranteed to be the dependency sink: a child written ahead of
//! its parent spends the last (parent) entry. This answer names that, so a
//! caller need not keep one source id per input to learn it at the stream's
//! end (a caller's flat-memory need). ORDER is not judged and no ordered mode
//! is offered: the reference's writers produce bundles out of dependency order
//! (0.8.1), so refusing on order would refuse honest bundles.
//!
//! Where a shape cannot be answered within the streaming reader's flat memory
//! the answer is `NotDetermined` by its type, never a guessed `NoUnprovenSpender`: a
//! reader resumed from a cursor taken after the last transaction folded, and a
//! bundle whose last-written txid appears more than once (a spender may have
//! folded against an earlier entry, raw or txid-only). A proven entry naming
//! the last entry as an input is scoped out (only an unproven entry's inputs
//! count). The readers' agreement with the definition over generated bundles is
//! `beef_last_entry_spend_property_1296.rs`.
//!
//! Every fixture is built by this crate's own writers (`BeefTx::to_writer`,
//! `MerklePath`): hermetic, no network, no default port. The answer is drawn
//! from the held set the reader already keeps (bsv-rs#240) plus one `Option`;
//! the memory pledge (no per-link growth) is argued by construction and
//! measured off-suite (not pinned here).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use std::collections::HashMap;
use std::future::Future;

use bsv_rs::primitives::{sha256d, to_hex, Writer};
use bsv_rs::transaction::{
    Beef, BeefTx, LastEntrySpend, LastEntryUndetermined, MerklePath, MockChainTracker, Progress,
    StreamVerifier, Txid, Verdict, BEEF_V2,
};

#[path = "support/beef_chain.rs"]
mod beef_chain;
use beef_chain::{varint, Hash32, HEIGHT, SATS};

const OP_TRUE: u8 = 0x51;
const HEIGHT2: u64 = HEIGHT + 1;

/// A hash in display (reversed) order.
fn display(hash: &Hash32) -> String {
    let mut b = *hash;
    b.reverse();
    to_hex(&b)
}

/// The txid of a raw transaction, as a [`Txid`].
fn txid_of(raw: &[u8]) -> Txid {
    display(&sha256d(raw)).parse().unwrap()
}

/// A transaction spending `prev:vout` with an empty unlock, paying `outputs`
/// `OP_TRUE` outputs of `SATS` each. Like `beef_chain::spend`, but for a vout
/// other than 0 (so two distinct children can spend one parent's two outputs).
fn spend_vout(prev: &Hash32, vout: u32, outputs: usize) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend_from_slice(prev);
    v.extend_from_slice(&vout.to_le_bytes());
    v.push(0);
    v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    v.extend(varint(outputs as u64));
    for _ in 0..outputs {
        v.extend_from_slice(&SATS.to_le_bytes());
        v.push(1);
        v.push(OP_TRUE);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// The funding transaction's one-leaf BUMP at the chain's height.
fn funding_bump() -> MerklePath {
    MerklePath::from_coinbase_txid(
        display(&beef_chain::funding_root()).parse().unwrap(),
        HEIGHT as u32,
    )
}

/// Headers carrying the funding transaction's root at its height.
fn headers() -> HashMap<u64, Hash32> {
    HashMap::from([(HEIGHT, beef_chain::funding_root())])
}

/// The proven funding transaction and a child spending its output 0.
fn parent_and_child() -> (Vec<u8>, Vec<u8>) {
    let parent = beef_chain::funding();
    let child = beef_chain::spend(&sha256d(&parent), 1);
    (parent, child)
}

/// A BEEF frame of the funding BUMP and `raws` in the order given, each entry
/// written by this crate's writer with no sort; an entry is proven when it is
/// the funding transaction (the writer helper of `beef_order_held.rs`).
fn written(raws: &[Vec<u8>]) -> Vec<u8> {
    let bump = funding_bump();
    let root = beef_chain::funding_root();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    bump.to_writer(&mut w).expect("the BUMP is writable");
    w.write_var_int(raws.len() as u64);
    for raw in raws {
        let proven = sha256d(raw) == root;
        BeefTx::from_raw_tx(raw.clone(), proven.then_some(0))
            .expect("the bytes are one transaction")
            .to_writer(&mut w, BEEF_V2)
            .expect("the entry is writable");
    }
    w.into_bytes()
}

/// A BEEF frame of the funding BUMP, the `raws` in order, then a trailing
/// txid-only entry of `stub` (proven by the BUMP).
fn written_with_trailing_stub(raws: &[Vec<u8>], stub: Txid) -> Vec<u8> {
    let bump = funding_bump();
    let root = beef_chain::funding_root();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    bump.to_writer(&mut w).expect("the BUMP is writable");
    w.write_var_int(raws.len() as u64 + 1);
    for raw in raws {
        let proven = sha256d(raw) == root;
        BeefTx::from_raw_tx(raw.clone(), proven.then_some(0))
            .expect("the bytes are one transaction")
            .to_writer(&mut w, BEEF_V2)
            .expect("the entry is writable");
    }
    BeefTx::from_txid(stub)
        .to_writer(&mut w, BEEF_V2)
        .expect("the txid-only entry is writable");
    w.into_bytes()
}

/// A bundle in which a PROVEN entry `E` names the last-written (unproven)
/// transaction `T` as one of its inputs: funding (proven), `E` (proven, its
/// own BUMP, written before `T` so it is not the last entry) and `T`
/// (unproven, spends the funding). Returns the bytes, headers carrying both
/// roots, and the txids of `T` and `E`.
fn proven_spender_bundle() -> (Vec<u8>, HashMap<u64, Hash32>, Txid, Txid) {
    let funding = beef_chain::funding();
    let funding_root = sha256d(&funding);
    let t = spend_vout(&funding_root, 0, 1);
    let t_root = sha256d(&t);
    let e = spend_vout(&t_root, 0, 1);
    let e_root = sha256d(&e);

    let bump_f = funding_bump();
    let bump_e = MerklePath::from_coinbase_txid(display(&e_root).parse().unwrap(), HEIGHT2 as u32);

    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(2);
    bump_f.to_writer(&mut w).unwrap();
    bump_e.to_writer(&mut w).unwrap();
    w.write_var_int(3);
    BeefTx::from_raw_tx(funding, Some(0))
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    BeefTx::from_raw_tx(e.clone(), Some(1))
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    BeefTx::from_raw_tx(t.clone(), None)
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();

    let hdrs = HashMap::from([(HEIGHT, funding_root), (HEIGHT2, e_root)]);
    (w.into_bytes(), hdrs, txid_of(&t), txid_of(&e))
}

/// Drives the sync stream reader to its verdict and reads its answer.
fn stream_answer_with(bytes: &[u8], hdrs: HashMap<u64, Hash32>) -> (Verdict, LastEntrySpend) {
    let mut reader = StreamVerifier::new(bytes, hdrs, None);
    let verdict = loop {
        match reader.step().expect("the source never fails") {
            Progress::Verdict(v) => break v,
            Progress::Stepped => {}
        }
    };
    (verdict, reader.last_entry_spend())
}

fn stream_answer(bytes: &[u8]) -> (Verdict, LastEntrySpend) {
    stream_answer_with(bytes, headers())
}

/// The whole-buffer reader's answer for the same bytes.
fn beef_answer(bytes: &[u8]) -> LastEntrySpend {
    Beef::from_binary(bytes)
        .expect("the BEEF parses")
        .last_entry_spend()
}

/// Drives the async stream reader over `bytes` in small chunks and reads its
/// answer, against a mock tracker carrying `roots` (display hex by height).
async fn async_answer(bytes: &[u8], roots: &HashMap<u64, Hash32>) -> (Verdict, LastEntrySpend) {
    use bsv_rs::transaction::{AsyncByteSource, AsyncStreamVerifier};

    struct Chunks {
        bytes: Vec<u8>,
        at: usize,
    }
    impl AsyncByteSource for Chunks {
        fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
            if self.at == self.bytes.len() {
                return std::future::ready(Ok(None));
            }
            let end = (self.at + 7).min(self.bytes.len());
            let chunk = self.bytes[self.at..end].to_vec();
            self.at = end;
            std::future::ready(Ok(Some(chunk)))
        }
    }

    let mut tracker = MockChainTracker::new(900_000);
    for (h, root) in roots {
        tracker.add_root(*h as u32, display(root));
    }
    let mut reader = AsyncStreamVerifier::new(None);
    let mut source = Chunks {
        bytes: bytes.to_vec(),
        at: 0,
    };
    let verdict = reader
        .run(&mut source, &tracker)
        .await
        .expect("the source never fails");
    (verdict, reader.last_entry_spend())
}

fn assert_valid(verdict: &Verdict) {
    assert!(
        matches!(verdict, Verdict::Valid { .. }),
        "expected a valid verdict, got {verdict:?}"
    );
}

/// A child written ahead of its parent (bsv-rs#240): the last entry (the
/// parent) is spent by the earlier child, so both readers answer `UnprovenSpender` with
/// the child's txid, and the bundle is valid.
#[test]
fn a_reversed_beef_reports_the_last_entry_spent_by_the_earlier_child_1296() {
    let (parent, child) = parent_and_child();
    let bytes = written(&[child.clone(), parent]);
    let child_txid = txid_of(&child);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::UnprovenSpender { by: child_txid });
    assert_eq!(
        beef_answer(&bytes),
        LastEntrySpend::UnprovenSpender { by: child_txid }
    );
}

/// A BEEF in dependency order (parent first): the last entry (the child) is
/// the sink; nothing spends it, so both readers answer `NoUnprovenSpender`.
#[test]
fn a_dependency_order_beef_reports_the_last_entry_unspent_1296() {
    let family: [_; 2] = parent_and_child().into();
    let bytes = written(&family);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::NoUnprovenSpender);
    assert_eq!(beef_answer(&bytes), LastEntrySpend::NoUnprovenSpender);
}

/// A bundle of only a txid-only entry has no full transaction, so there is
/// none to ask about: both readers answer `NoTransaction`.
#[test]
fn a_txid_only_only_bundle_has_no_last_transaction_1296() {
    let funding_txid = txid_of(&beef_chain::funding());
    let bump = funding_bump();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    bump.to_writer(&mut w).unwrap();
    w.write_var_int(1);
    BeefTx::from_txid(funding_txid)
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    let bytes = w.into_bytes();

    let (_verdict, stream) = stream_answer(&bytes);
    assert_eq!(stream, LastEntrySpend::NoTransaction);
    assert_eq!(beef_answer(&bytes), LastEntrySpend::NoTransaction);
}

/// A trailing txid-only proof stub is not a transaction and does not change
/// the answer: the last FULL transaction is still the child, which nothing
/// spends, so both readers answer `NoUnprovenSpender`.
#[test]
fn a_trailing_txid_only_entry_does_not_change_the_answer_1296() {
    let family: [_; 2] = parent_and_child().into();
    let funding_txid = txid_of(&beef_chain::funding());
    let bytes = written_with_trailing_stub(&family, funding_txid);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::NoUnprovenSpender);
    assert_eq!(beef_answer(&bytes), LastEntrySpend::NoUnprovenSpender);
    // The answer concerns the last full transaction (the child), which is not
    // what a no-txid `from_beef` returns here: that door targets the trailing
    // txid-only entry and refuses.
    assert!(bsv_rs::transaction::Transaction::from_beef(&bytes, None).is_err());
}

/// Two entries written ahead of the last (parent) entry each spend one of its
/// outputs: `UnprovenSpender` names the EARLIEST in wire order (the first child), on both
/// readers.
#[test]
fn two_spenders_report_the_earliest_in_wire_order_1296() {
    let funding = beef_chain::funding();
    let funding_root = sha256d(&funding);
    let child0 = spend_vout(&funding_root, 0, 1); // spends funding:0
    let child1 = spend_vout(&funding_root, 1, 1); // spends funding:1
    let bytes = written(&[child0.clone(), child1, funding]);
    let first = txid_of(&child0);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::UnprovenSpender { by: first });
    assert_eq!(
        beef_answer(&bytes),
        LastEntrySpend::UnprovenSpender { by: first }
    );
}

/// The last-written transaction is itself proven (the funding), with an earlier
/// unproven child spending it: the proven target does not block detection of
/// its unproven spender, so both readers answer `UnprovenSpender`.
#[test]
fn a_proven_last_entry_spent_by_an_earlier_child_is_reported_1296() {
    // `written(&[child, parent])` already makes the parent (funding, proven)
    // the last entry; assert it reads as proven-and-spent here for the record.
    let (parent, child) = parent_and_child();
    assert_eq!(
        sha256d(&parent),
        beef_chain::funding_root(),
        "parent proven"
    );
    let bytes = written(&[child.clone(), parent]);
    let child_txid = txid_of(&child);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::UnprovenSpender { by: child_txid });
    assert_eq!(
        beef_answer(&bytes),
        LastEntrySpend::UnprovenSpender { by: child_txid }
    );
}

/// A PROVEN entry naming the last-written transaction as an input is NOT
/// reflected (only an unproven entry's inputs count): both readers answer
/// `NoUnprovenSpender`, alike. This is the documented scope (a proven ancestor sits in
/// every ordinary bundle, so the answer cannot refuse whenever one is present);
/// a caller that must exclude a proven spender names the subject or uses Atomic BEEF.
#[test]
fn a_proven_spender_of_the_last_entry_is_scoped_out_and_both_readers_agree_1296() {
    let (bytes, hdrs, _t, _e) = proven_spender_bundle();

    let (verdict, stream) = stream_answer_with(&bytes, hdrs);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::NoUnprovenSpender);
    assert_eq!(beef_answer(&bytes), LastEntrySpend::NoUnprovenSpender);
    assert_eq!(beef_answer(&bytes), stream, "the two readers agree");
}

/// A bundle whose last-written txid appears more than once: an unproven spender
/// written between the two copies folds against the first copy without being
/// held, leaving no trace in the stream's flat state. Rather than a guessed
/// `NoUnprovenSpender`, both readers answer `NotDetermined(RepeatedLastEntry)`, alike.
#[test]
fn a_repeated_last_entry_is_not_determined_on_both_readers_1296() {
    let funding = beef_chain::funding();
    let funding_root = sha256d(&funding);
    let t = spend_vout(&funding_root, 0, 1);
    let t_root = sha256d(&t);
    // E (unproven) spends T:0, written between the two copies of T.
    let e = spend_vout(&t_root, 0, 1);
    // [funding, T, E, T]: T's txid appears twice.
    let bytes = written(&[funding, t.clone(), e, t]);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(
        stream,
        LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::RepeatedLastEntry
        }
    );
    assert_eq!(beef_answer(&bytes), stream, "the two readers agree");
}

/// A reader resumed from a cursor taken AFTER the last-written transaction
/// folded cannot recover the spend candidate (it is read before the fold wakes
/// its waiters and is not carried in the cursor), so it answers
/// `NotDetermined(Resumed)` rather than a wrong `NoUnprovenSpender`. A single pass of the
/// same bytes answers `UnprovenSpender`.
#[test]
fn a_resume_past_the_last_entry_is_not_determined_1296() {
    let (parent, child) = parent_and_child();
    let funding_txid = txid_of(&beef_chain::funding());
    // A trailing stub so there are bytes left to resume with AFTER the last
    // full transaction (the parent) has folded.
    let bytes = written_with_trailing_stub(&[child.clone(), parent], funding_txid);
    let child_txid = txid_of(&child);

    // One pass sees the whole bundle and answers UnprovenSpender.
    let (verdict, one_pass) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(one_pass, LastEntrySpend::UnprovenSpender { by: child_txid });

    // Step until the parent (last entry) has folded and the candidate is set
    // (UnprovenSpender), then take a cursor and resume with the rest (only the stub).
    let mut reader = StreamVerifier::new(bytes.as_slice(), headers(), None);
    loop {
        match reader.step().unwrap() {
            Progress::Verdict(_) => panic!("reached the end before the candidate was set"),
            Progress::Stepped => {}
        }
        if matches!(
            reader.last_entry_spend(),
            LastEntrySpend::UnprovenSpender { .. }
        ) {
            break;
        }
    }
    let cursor = reader.cursor();
    let rest = &bytes[cursor.offset() as usize..];
    let mut resumed = StreamVerifier::resume(cursor, rest, headers());
    let verdict = loop {
        match resumed.step().unwrap() {
            Progress::Verdict(v) => break v,
            Progress::Stepped => {}
        }
    };
    assert_valid(&verdict);
    assert_eq!(
        resumed.last_entry_spend(),
        LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::Resumed
        }
    );
}

/// A resume whose remaining bytes DO carry the last-written transaction
/// recovers the answer (the candidate is set after the resume), so the door is
/// not needlessly conservative: it answers `UnprovenSpender`, not `NotDetermined`.
#[test]
fn a_resume_before_the_last_entry_recovers_the_answer_1296() {
    let (parent, child) = parent_and_child();
    let bytes = written(&[child.clone(), parent]);
    let child_txid = txid_of(&child);

    // Take the cursor after the first element (the held child) only, so the
    // parent (last entry) is read AFTER the resume.
    let mut reader = StreamVerifier::new(bytes.as_slice(), headers(), None);
    reader.step().unwrap(); // the child (held)
    let cursor = reader.cursor();
    let rest = &bytes[cursor.offset() as usize..];
    let mut resumed = StreamVerifier::resume(cursor, rest, headers());
    let verdict = loop {
        match resumed.step().unwrap() {
            Progress::Verdict(v) => break v,
            Progress::Stepped => {}
        }
    };
    assert_valid(&verdict);
    assert_eq!(
        resumed.last_entry_spend(),
        LastEntrySpend::UnprovenSpender { by: child_txid }
    );
}

/// The asynchronous door mirrors the synchronous one's answer on each shape here.
#[tokio::test]
async fn the_async_door_mirrors_the_sync_answer_1296() {
    let (parent, child) = parent_and_child();
    let funding_txid = txid_of(&beef_chain::funding());
    let funding = beef_chain::funding();
    let funding_root = sha256d(&funding);
    let t = spend_vout(&funding_root, 0, 1);
    let e = spend_vout(&sha256d(&t), 0, 1);

    let one_root = headers();
    let shapes: Vec<(Vec<u8>, &HashMap<u64, Hash32>)> = vec![
        (written(&[child.clone(), parent.clone()]), &one_root), // reversed -> UnprovenSpender
        (written(&[parent.clone(), child.clone()]), &one_root), // ordered -> NoUnprovenSpender
        (written(&[funding.clone(), t.clone(), e, t]), &one_root), // repeated -> NotDetermined
        (
            written_with_trailing_stub(&[parent, child], funding_txid),
            &one_root,
        ), // trailing stub -> NoUnprovenSpender
    ];

    for (i, (bytes, roots)) in shapes.iter().enumerate() {
        let (_sv, sync) = stream_answer_with(bytes, (*roots).clone());
        let (_av, async_ans) = async_answer(bytes, roots).await;
        assert_eq!(async_ans, sync, "async != sync on shape {i}");
    }

    // The proven-spender bundle needs its two roots.
    let (pbytes, phdrs, _t, _e) = proven_spender_bundle();
    let (_sv, sync) = stream_answer_with(&pbytes, phdrs.clone());
    let (_av, async_ans) = async_answer(&pbytes, &phdrs).await;
    assert_eq!(async_ans, sync, "async != sync on the proven-spender shape");
    assert_eq!(async_ans, LastEntrySpend::NoUnprovenSpender);
}

/// The whole-buffer reader answers on a BEEF in the order read; once it is
/// sorted in place (e.g. by `verify_valid`), the last-WRITTEN transaction can
/// no longer be told from the entry list, so it answers
/// `NotDetermined(NotInWireOrder)` rather than a wrong target (the dependency
/// sink the sort moves last). The streaming reader, tracking the last entry by
/// its wire position, is unaffected.
#[test]
fn a_sorted_whole_buffer_beef_cannot_tell_its_last_written_entry_1296() {
    let (parent, child) = parent_and_child();
    let bytes = written(&[child.clone(), parent]);
    let child_txid = txid_of(&child);

    // Fresh (in the order read): the real answer, matching the stream.
    let mut beef = Beef::from_binary(&bytes).unwrap();
    assert_eq!(
        beef.last_entry_spend(),
        LastEntrySpend::UnprovenSpender { by: child_txid }
    );

    // After `verify_valid` sorts the entries in place, the wire order is lost.
    assert!(beef.verify_valid(false).valid);
    assert_eq!(
        beef.last_entry_spend(),
        LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::NotInWireOrder
        }
    );
}

/// A trailing txid-only proof stub carrying the SAME txid as the last full
/// transaction is not a second raw copy of it, so it does not read as a
/// repeated last entry: the whole-buffer reader counts only full entries
/// (`tx().is_some()`) and the streaming reader records its candidate only at a
/// raw transaction (`Element::Tx`), not at a stub. Both readers answer the real
/// spend relationship of the last full transaction (here `UnprovenSpender`, the
/// proven funding written last and spent by the earlier child), alike, not
/// `NotDetermined(RepeatedLastEntry)`.
#[test]
fn a_trailing_stub_of_the_txid_of_the_last_entry_is_not_a_repeat_1296() {
    let (parent, child) = parent_and_child();
    let funding_txid = txid_of(&beef_chain::funding());
    // funding (proven) written last, then a txid-only stub of its own proven
    // txid; the child, written first, spends it.
    let bytes = written_with_trailing_stub(&[child.clone(), parent], funding_txid);
    let child_txid = txid_of(&child);

    let (verdict, stream) = stream_answer(&bytes);
    assert_valid(&verdict);
    assert_eq!(stream, LastEntrySpend::UnprovenSpender { by: child_txid });
    assert_eq!(
        beef_answer(&bytes),
        LastEntrySpend::UnprovenSpender { by: child_txid }
    );
    assert_eq!(beef_answer(&bytes), stream, "the two readers agree");
}

/// The asynchronous door, resumed from a cursor taken past the last-written
/// transaction, cannot recover the spend candidate either (as the synchronous
/// door cannot: the candidate is read before the fold wakes its waiters and is
/// not carried in the cursor), so it answers `NotDetermined(Resumed)` rather
/// than a wrong `NoUnprovenSpender`. A single asynchronous pass answers
/// `UnprovenSpender`.
#[tokio::test]
async fn an_async_resume_past_the_last_entry_is_not_determined_1296() {
    use bsv_rs::transaction::{AsyncByteSource, AsyncStreamVerifier};

    struct Once(Option<Vec<u8>>);
    impl AsyncByteSource for Once {
        fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
            std::future::ready(Ok(self.0.take()))
        }
    }

    let (parent, child) = parent_and_child();
    let funding_txid = txid_of(&beef_chain::funding());
    // A trailing stub so the cursor, taken when the whole frame has been read,
    // is past the last full transaction (the parent).
    let bytes = written_with_trailing_stub(&[child.clone(), parent], funding_txid);
    let child_txid = txid_of(&child);
    let roots = headers();

    // One asynchronous pass sees the whole bundle and answers UnprovenSpender.
    let (verdict, one_pass) = async_answer(&bytes, &roots).await;
    assert_valid(&verdict);
    assert_eq!(one_pass, LastEntrySpend::UnprovenSpender { by: child_txid });

    // Run to the end, take a cursor past the last transaction, and resume with
    // no more bytes: a resumed reader does not carry the candidate, so it
    // answers NotDetermined(Resumed), not a wrong NoUnprovenSpender.
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(HEIGHT as u32, display(&beef_chain::funding_root()));
    let mut reader = AsyncStreamVerifier::new(None);
    let mut source = Once(Some(bytes.clone()));
    drop(
        reader
            .run(&mut source, &tracker)
            .await
            .expect("the source never fails"),
    );
    let cursor = reader.cursor();

    let mut resumed = AsyncStreamVerifier::resume(cursor);
    let mut empty = Once(None);
    let verdict = resumed
        .run(&mut empty, &tracker)
        .await
        .expect("the source never fails");
    assert_valid(&verdict);
    assert_eq!(
        resumed.last_entry_spend(),
        LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::Resumed
        }
    );
}

/// The two readers agree on each shape here, whatever the order and whatever the
/// verdict (one walk for both, as the atomic rule has).
#[test]
fn the_two_readers_agree_on_every_shape_1296() {
    let (parent, child) = parent_and_child();
    let funding_txid = txid_of(&beef_chain::funding());
    let funding = beef_chain::funding();
    let funding_root = sha256d(&funding);
    let t = spend_vout(&funding_root, 0, 1);
    let e = spend_vout(&sha256d(&t), 0, 1);

    // A three-link chain (funding, spend of it, spend of that), newest first
    // and oldest first.
    let a = beef_chain::funding();
    let b = beef_chain::spend(&sha256d(&a), 1);
    let c = beef_chain::spend(&sha256d(&b), 1);

    let shapes: Vec<Vec<u8>> = vec![
        written(&[child.clone(), parent.clone()]), // reversed pair
        written(&[parent.clone(), child.clone()]), // ordered pair
        written(&[c.clone(), b.clone(), a.clone()]), // reversed chain
        written(&[a, b, c]),                       // ordered chain
        written_with_trailing_stub(&[parent, child], funding_txid), // txid-only last
        written(&[funding, t.clone(), e, t]),      // repeated last entry
    ];

    for (i, bytes) in shapes.iter().enumerate() {
        let (_v, stream) = stream_answer(bytes);
        let whole = beef_answer(bytes);
        assert_eq!(stream, whole, "readers disagree on shape {i}");
    }
}

/// A txid-only entry of the last entry's own txid written AHEAD of it, with a
/// transaction between that spends it: the spender folds against the
/// txid-only entry without being held, so the streaming reader keeps no trace
/// of it. The last-written txid is written twice, so every reader answers
/// `NotDetermined(RepeatedLastEntry)`: the whole-buffer reader, the
/// synchronous streaming reader and the asynchronous one (both structure-only,
/// as the spend-checking readers refuse a spend of a txid-only parent).
#[tokio::test]
async fn a_leading_stub_of_the_txid_of_the_last_entry_is_not_determined_1296() {
    use bsv_rs::transaction::AsyncStreamVerifier;

    struct Once(Option<Vec<u8>>);
    impl bsv_rs::transaction::AsyncByteSource for Once {
        fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
            std::future::ready(Ok(self.0.take()))
        }
    }

    let (parent, child) = parent_and_child();
    let bump = funding_bump();
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    bump.to_writer(&mut w).unwrap();
    w.write_var_int(3);
    BeefTx::from_txid(txid_of(&parent))
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    BeefTx::from_raw_tx(child, None)
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    BeefTx::from_raw_tx(parent, Some(0))
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    let bytes = w.into_bytes();
    let repeated = LastEntrySpend::NotDetermined {
        reason: LastEntryUndetermined::RepeatedLastEntry,
    };

    let mut beef = Beef::from_binary(&bytes).unwrap();
    assert_eq!(beef.last_entry_spend(), repeated, "the whole-buffer reader");
    assert!(beef.verify_valid(false).valid);

    let mut reader = StreamVerifier::structure_only(bytes.as_slice(), headers(), None);
    let verdict = loop {
        match reader.step().unwrap() {
            Progress::Verdict(v) => break v,
            Progress::Stepped => {}
        }
    };
    assert_valid(&verdict);
    assert_eq!(reader.last_entry_spend(), repeated, "the streaming reader");

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(HEIGHT as u32, display(&beef_chain::funding_root()));
    let mut reader = AsyncStreamVerifier::structure_only(None);
    let verdict = reader
        .run(&mut Once(Some(bytes.clone())), &tracker)
        .await
        .unwrap();
    assert_valid(&verdict);
    assert_eq!(
        reader.last_entry_spend(),
        repeated,
        "the asynchronous streaming reader"
    );
}

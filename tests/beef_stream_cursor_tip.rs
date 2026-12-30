//! The typed accessor for the stream cursor's tip (`Cursor::tip`, `CursorTip`,
//! `TipProof`): the last raw transaction folded so far, its leading byte's
//! offset, and the proof word the verifier decided at the fold, read back with
//! no second derivation. A caller reads this in place of the cursor's opaque
//! bytes.
//!
//! The tip's proof word EQUALS the in-memory form's words for the same bundle
//! (`Beef::from_binary` then `BeefTx::bump_index`): the index the tip's entry
//! claimed when a proof vouches, else none; none always for a tip of the
//! length that collides with a merkle inner node. A round trip of the cursor
//! keeps every answer, and a cursor an earlier version wrote (no recorded
//! word) answers "no proof vouches" when no proof carries the tip, "not
//! recorded" when one does, never a silent none.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/beef_frame.rs"]
mod beef_frame;

use std::collections::HashMap;
use std::io::Read;

use bsv_rs::transaction::beef_stream::{display_hex, Hash32, Progress, TipProof};
use bsv_rs::transaction::{verify_stream, Beef, Cursor, CursorTip, StreamVerifier, Verdict};

#[path = "support/beef_chain.rs"]
mod beef_chain;
#[path = "support/cursor_downgrade.rs"]
mod cursor_downgrade;

use beef_chain::{funding_root, subject as chain_subject, ChainSource, HEIGHT};

fn chain_bytes(n: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ChainSource::new(n).read_to_end(&mut bytes).unwrap();
    bytes
}

fn fixture_headers() -> HashMap<u64, Hash32> {
    HashMap::from([(HEIGHT, funding_root())])
}

/// The in-memory form's proof word for `txid`: `Some(place)` when a proof
/// vouches by this crate's rule (the entry's claimed index), else `None`. This
/// is `BeefTx::bump_index`, the word a caller gets from the bytes today.
fn in_memory_bump_index(bytes: &[u8], txid: &Hash32) -> Option<usize> {
    let beef = Beef::from_binary(bytes).unwrap();
    beef.find_txid(display_hex(txid).parse().unwrap())
        .unwrap()
        .bump_index()
}

/// The earliest BUMP of the bundle that carries `txid` at its lowest level, or
/// `None`: what a consumer reads the proof place as from the bytes today
/// (the second notion, to compare with the verifier's decision).
fn earliest_carrying(bytes: &[u8], txid: &Hash32) -> Option<usize> {
    let beef = Beef::from_binary(bytes).unwrap();
    let display = display_hex(txid);
    beef.bumps()
        .iter()
        .position(|b| b.contains(display.parse().unwrap()))
}

/// The tip's proof word as a comparable place: `Some(place)` vouched, `None`
/// no proof vouches. Panics on `NotRecorded` (a live reading never records it).
fn tip_place(tip: &CursorTip) -> Option<usize> {
    match tip.proof() {
        TipProof::Vouched { place } => Some(place),
        TipProof::NoProofVouches => None,
        TipProof::NotRecorded => panic!("a live reading records the proof word"),
        _ => panic!("an unexpected proof word"),
    }
}

/// Reads `bytes` to a verdict, taking the cursor between every element and at
/// the end, and checks the tip against the in-memory form at each. Returns the
/// verdict and the tips seen.
fn tips_between_elements(bytes: &[u8], subject: Hash32) -> (Verdict, Vec<Option<CursorTip>>) {
    let headers = fixture_headers();
    let mut reader = StreamVerifier::new(bytes, &headers, Some(subject));
    let mut tips = Vec::new();
    loop {
        let cursor = reader.cursor();
        let tip = cursor.tip();
        if let Some(tip) = tip {
            // The tip equals the in-memory form for its own txid.
            assert_eq!(
                tip_place(&tip),
                in_memory_bump_index(bytes, &tip.txid()),
                "the tip disagrees with the in-memory bump_index"
            );
        }
        tips.push(tip);
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(verdict) => return (verdict, tips),
        }
    }
}

#[test]
fn a_proven_subject_tip_is_vouched_and_equals_the_in_memory_form() {
    // One proven funding transaction (its one-leaf BUMP, bump index 0): the
    // subject is that transaction and its tip is vouched at place 0.
    let bytes = chain_bytes(1);
    let subject = chain_subject(1);
    let (verdict, tips) = tips_between_elements(&bytes, subject);
    assert!(verdict.is_valid(), "{verdict:?}");
    let last = tips.last().unwrap().expect("a raw transaction was folded");
    assert_eq!(last.txid(), subject);
    assert_eq!(last.proof(), TipProof::Vouched { place: 0 });
    assert_eq!(in_memory_bump_index(&bytes, &subject), Some(0));
    // The earliest carrying proof agrees here (one BUMP carries it).
    assert_eq!(earliest_carrying(&bytes, &subject), Some(0));
}

#[test]
fn an_unproven_subject_over_a_proven_parent_tip_is_no_proof_vouches() {
    // The funding transaction (proven) then a child spending it (unproven).
    // The tip after the parent is vouched; after the child it is the child,
    // no proof vouches.
    let bytes = chain_bytes(2);
    let subject = chain_subject(2);
    let (verdict, tips) = tips_between_elements(&bytes, subject);
    assert!(verdict.is_valid(), "{verdict:?}");
    let seen: Vec<TipProof> = tips.iter().flatten().map(CursorTip::proof).collect();
    assert!(
        seen.contains(&TipProof::Vouched { place: 0 }),
        "the parent's tip is vouched: {seen:?}"
    );
    let last = tips.last().unwrap().expect("a raw transaction was folded");
    assert_eq!(last.txid(), subject);
    assert_eq!(last.proof(), TipProof::NoProofVouches);
    assert_eq!(in_memory_bump_index(&bytes, &subject), None);
}

#[test]
fn a_cursor_before_any_raw_transaction_has_no_tip() {
    // Between the header and the first element only the BUMP has been read:
    // no raw transaction, so the tip is None.
    let bytes = chain_bytes(1);
    let headers = fixture_headers();
    let mut reader = StreamVerifier::new(&bytes[..], &headers, Some(chain_subject(1)));
    assert_eq!(reader.cursor().tip(), None, "no raw transaction yet");
    // One step reads the BUMP; still no raw transaction.
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    assert_eq!(
        reader.cursor().tip(),
        None,
        "the BUMP folds no raw transaction"
    );
    // The next step folds the funding transaction: now a tip.
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    assert!(reader.cursor().tip().is_some());
}

#[test]
fn a_round_trip_of_the_cursor_keeps_the_tip_at_every_point() {
    for n in [1usize, 2, 3] {
        let bytes = chain_bytes(n);
        let headers = fixture_headers();
        let mut reader = StreamVerifier::new(&bytes[..], &headers, Some(chain_subject(n)));
        loop {
            let cursor = reader.cursor();
            let restored = Cursor::from_binary(&cursor.to_binary()).unwrap();
            assert_eq!(restored, cursor, "n = {n}");
            assert_eq!(
                restored.tip(),
                cursor.tip(),
                "n = {n}: the tip survives a round trip"
            );
            match reader.step().unwrap() {
                Progress::Stepped => {}
                Progress::Verdict(_) => break,
            }
        }
    }
}

#[test]
fn a_resumed_cursor_keeps_the_tip_and_reaches_the_same_verdict() {
    let bytes = chain_bytes(3);
    let subject = chain_subject(3);
    let headers = fixture_headers();
    let whole = verify_stream(&bytes[..], &headers, Some(subject)).unwrap();
    // Read to the first raw transaction, take the cursor, resume over the rest.
    let mut reader = StreamVerifier::new(&bytes[..], &headers, Some(subject));
    // The BUMP and the funding transaction.
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    let cursor = reader.cursor();
    let tip_before = cursor.tip();
    assert!(tip_before.is_some());
    let stored = cursor.to_binary();
    let restored = Cursor::from_binary(&stored).unwrap();
    assert_eq!(restored.tip(), tip_before, "the tip survives serialization");
    let rest = &bytes[restored.offset() as usize..];
    let verdict = StreamVerifier::resume(restored, rest, &headers)
        .run()
        .unwrap();
    assert_eq!(verdict, whole);
}

/// A cursor an earlier version wrote carried no proof word: the shared
/// downgrade helper rewrites a BSC6 cursor to the BSC3 body an earlier version
/// wrote (its length, proof word and subject entry stripped), modelling one.
/// Two live cursors give the two "not recorded" answers. The recorded published
/// cursors are pinned separately below (`a_published_...`).
#[test]
fn an_old_cursor_answers_not_recorded_or_certain_no_proof_vouches() {
    // A proven subject: a BUMP carries its txid, so an old cursor whose tip is
    // this transaction cannot tell a vouching proof from a set-aside one: not
    // recorded, never a silent none.
    let bytes = chain_bytes(1);
    let subject = chain_subject(1);
    let proven = read_to_tip(&bytes, subject);
    let old = Cursor::from_binary(&cursor_downgrade::to_bsc3(&proven.to_binary())).unwrap();
    assert_eq!(old.tip().unwrap().txid(), subject);
    assert_eq!(
        old.tip().unwrap().proof(),
        TipProof::NotRecorded,
        "a proof carries the tip: not recorded, not a silent none"
    );

    // An unproven subject: no BUMP carries its txid, so an old cursor answers
    // "no proof vouches" with certainty.
    let bytes = chain_bytes(2);
    let subject = chain_subject(2);
    let unproven = read_to_tip(&bytes, subject);
    let old = Cursor::from_binary(&cursor_downgrade::to_bsc3(&unproven.to_binary())).unwrap();
    assert_eq!(old.tip().unwrap().txid(), subject);
    assert_eq!(
        old.tip().unwrap().proof(),
        TipProof::NoProofVouches,
        "no proof carries the tip: certain"
    );
}

/// Steps a reading until the cursor's tip is `subject`, and returns that
/// cursor.
fn read_to_tip(bytes: &[u8], subject: Hash32) -> Cursor {
    let headers = fixture_headers();
    let mut reader = StreamVerifier::new(bytes, &headers, Some(subject));
    loop {
        if reader.cursor().tip().map(|t| t.txid()) == Some(subject) {
            return reader.cursor();
        }
        assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    }
}

#[test]
fn the_tip_exists_mid_reading_and_carries_no_verdict() {
    // The accessor names the last raw transaction folded; it carries no
    // verdict. A cursor taken mid reading has a tip, and the verdict is only
    // the reader's at the end.
    let bytes = chain_bytes(2);
    let headers = fixture_headers();
    let mut reader = StreamVerifier::new(&bytes[..], &headers, Some(chain_subject(2)));
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    let cursor = reader.cursor();
    // A tip exists mid reading: the funding transaction, vouched, though the
    // whole reading is not yet done.
    let tip = cursor.tip().expect("the funding transaction was folded");
    assert_eq!(tip.proof(), TipProof::Vouched { place: 0 });
}

// ---------------------------------------------------------------------------
// The serialized length, the new-field mutations, and a 64-byte tip.
// ---------------------------------------------------------------------------

#[test]
fn the_tip_carries_the_last_raw_transactions_serialized_length() {
    // The funding transaction's length is its wire byte count; the tip carries
    // it so a consumer need not re-serialize to learn it.
    let bytes = chain_bytes(1);
    let subject = chain_subject(1);
    let tip = read_to_tip(&bytes, subject);
    let funding_len = beef_chain::funding().len() as u64;
    assert_eq!(tip.tip().unwrap().length(), funding_len, "the tip's length");
    let t = tip.tip().unwrap();
    assert_eq!(
        &bytes[t.offset() as usize..(t.offset() + t.length()) as usize],
        beef_chain::funding().as_slice(),
        "the tip's leading byte and its length name the funding's bytes"
    );
}

/// The tip's and the subject's offset and length name the stream's real byte
/// positions at every point of a reading: the bytes they name are one
/// transaction whose txid is the word's.
#[test]
fn the_tip_and_the_subject_name_their_bytes_on_the_wire_at_every_point() {
    let bytes = chain_bytes(3);
    let subject = chain_subject(3);
    let headers = fixture_headers();
    let mut reader = StreamVerifier::new(&bytes[..], &headers, Some(subject));
    let mut named = 0usize;
    loop {
        let cursor = reader.cursor();
        for word in [cursor.tip(), cursor.subject()].into_iter().flatten() {
            let at = word.offset() as usize;
            let raw = &bytes[at..at + word.length() as usize];
            let tx = bsv_rs::transaction::Transaction::from_binary(raw).expect("one transaction");
            assert_eq!(display_hex(&word.txid()), tx.id(), "at offset {at}");
            named += 1;
        }
        if matches!(reader.step().unwrap(), Progress::Verdict(_)) {
            break;
        }
    }
    let end = reader.cursor();
    assert_eq!(end.subject(), end.tip(), "the subject is written last");
    assert!(named >= 4, "the words named bytes at several points");
}

/// This version's cursor with a mutated new field is refused or read, never a
/// panic: an unknown proof tag, a presence byte outside its values, and a
/// truncated or over-long new field (the new fields' own mutations). The cursor
/// is BSC7 here (the proven funding spends a coin outside the bundle), BSC6
/// otherwise.
#[test]
fn a_mutated_new_field_is_refused_or_read_never_a_panic() {
    let bytes = chain_bytes(1);
    let cursor = read_to_tip(&bytes, chain_subject(1));
    let stored = cursor.to_binary();
    assert!(
        matches!(&stored[..4], b"BSC6" | b"BSC7"),
        "{:?}",
        &stored[..4]
    );
    // Every single-byte change: read or refused, never a panic.
    let mut read = 0usize;
    for at in 0..stored.len() {
        for bit in [0x01u8, 0x80] {
            let mut changed = stored.clone();
            changed[at] ^= bit;
            if Cursor::from_binary(&changed).is_ok() {
                read += 1;
            }
        }
    }
    assert!(read > 0, "some change reads as a cursor");
    // Every proper prefix (a truncated field included) is refused, never a
    // panic.
    for cut in 0..stored.len() {
        assert!(
            Cursor::from_binary(&stored[..cut]).is_err(),
            "a prefix of {cut} bytes read as a cursor"
        );
    }
    // Over-long: trailing bytes after a complete cursor are refused.
    let mut extra = stored.clone();
    extra.push(0);
    assert!(
        Cursor::from_binary(&extra).is_err(),
        "a cursor with a trailing byte is refused"
    );
    // The proof tag the writer never writes (3 and up) is refused at that byte.
    // The tag sits after the last raw transaction's txid, offset and length.
    let tag_at = proof_tag_offset(&stored);
    assert!(matches!(stored[tag_at], 0..=2), "the tag the writer wrote");
    for tag in [3u8, 4, 0xff] {
        let mut changed = stored.clone();
        changed[tag_at] = tag;
        assert!(
            Cursor::from_binary(&changed).is_err(),
            "an unknown proof tag {tag} read as a cursor"
        );
    }
}

/// The offset of the last raw transaction's proof tag in a BSC6 cursor: after
/// the magic, `check_spends`, the two optional subjects, the frame and index
/// counts, then the last-raw presence, txid, offset and length.
fn proof_tag_offset(stored: &[u8]) -> usize {
    let skip_opt = |bin: &[u8], at: &mut usize| {
        *at += if bin[*at] == 1 { 33 } else { 1 };
    };
    let mut i = 4 + 1; // magic + check_spends
    skip_opt(stored, &mut i); // subject
    i += 8 + 8 + 1 + 4; // pos k phase version
    skip_opt(stored, &mut i); // frame subject
    i += 8 + 8 + 8 + 8; // bumps_left txs_left steps work
    assert_eq!(stored[i], 1, "the chain fixture folded a raw transaction");
    i += 1 + 32 + 8 + 8; // presence txid offset length
    i
}

#[test]
fn a_sixty_four_byte_tip_answers_no_proof_vouches_at_every_point() {
    use bsv_rs::transaction::MerklePath;
    // A proven parent P and its 64-byte child F (F claims the bump that carries
    // it, set aside). Read [P, F]: F is the tip (the largest offset), and its
    // length-64 claim is set aside, so the tip answers no proof vouches at the
    // first reading, after a resume at every pause point, and through a round
    // trip.
    let p = cursor_tip_fixtures::proven_parent();
    let f = cursor_tip_fixtures::child_64(&p);
    let bump_p = MerklePath::from_coinbase_txid(p.txid(), 700_000);
    let bump_f = MerklePath::from_coinbase_txid(f.txid(), 700_050);
    let bumps = [bump_p, bump_f];
    let headers = cursor_tip_fixtures::roots(&bumps);
    // [P proven (bump 0), F 64-byte claims bump 1]: P first, F last (the tip).
    let bytes = cursor_tip_fixtures::beef(&bumps, &[(&p, Some(0)), (&f, Some(1))]);

    let whole = verify_stream(bytes.as_slice(), &headers, None).unwrap();
    assert!(whole.is_valid(), "{whole:?}");

    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    let mut points = 0usize;
    loop {
        let cursor = reader.cursor();
        let restored = Cursor::from_binary(&cursor.to_binary()).unwrap();
        assert_eq!(restored, cursor, "the cursor round-trips");
        if let Some(tip) = restored.tip() {
            if tip.length() == 64 {
                assert_eq!(
                    tip.proof(),
                    TipProof::NoProofVouches,
                    "a 64-byte tip is set aside, no proof vouches"
                );
            }
        }
        let rest = &bytes[restored.offset() as usize..];
        assert_eq!(
            StreamVerifier::resume(restored, rest, &headers)
                .run()
                .unwrap(),
            whole,
            "resume at point {points}"
        );
        points += 1;
        if matches!(reader.step().unwrap(), Progress::Verdict(_)) {
            break;
        }
    }
    // The final tip is F, 64 bytes, no proof vouches.
    let end = read_whole_tip(&bytes, &headers);
    assert_eq!(end.txid(), {
        let mut h: Hash32 = bsv_rs::primitives::from_hex(&f.id())
            .unwrap()
            .try_into()
            .unwrap();
        h.reverse();
        h
    });
    assert_eq!(end.length(), 64);
    assert_eq!(end.proof(), TipProof::NoProofVouches);
    assert!(points >= 2, "several pause points covered");
}

/// Reads to the end and returns the last tip.
fn read_whole_tip(bytes: &[u8], headers: &HashMap<u64, Hash32>) -> CursorTip {
    let mut reader = StreamVerifier::new(bytes, headers, None);
    loop {
        if let Progress::Verdict(_) = reader.step().unwrap() {
            return reader.cursor().tip().expect("a raw transaction folded");
        }
    }
}

mod cursor_tip_fixtures {
    use super::Hash32;
    use bsv_rs::primitives::from_hex;
    use bsv_rs::script::{LockingScript, UnlockingScript};
    use bsv_rs::transaction::{
        BeefTx, MerklePath, Transaction, TransactionInput, TransactionOutput, BEEF_V1,
    };
    use std::collections::HashMap;

    pub(crate) fn proven_parent() -> Transaction {
        let mut t = Transaction::new();
        let mut input = TransactionInput::new("22".repeat(32).parse().unwrap(), 0);
        input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
        t.inputs_mut().push(input);
        t.outputs_mut().push(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
        t
    }

    pub(crate) fn child_64(parent: &Transaction) -> Transaction {
        let mut t = Transaction::new();
        let mut input = TransactionInput::new(parent.txid(), 0);
        input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
        t.inputs_mut().push(input);
        t.outputs_mut().push(TransactionOutput::new(
            0,
            LockingScript::from_binary(&[0x51, 0x52, 0x53, 0x54]).unwrap(),
        ));
        assert_eq!(t.to_binary().len(), 64, "the child is 64 bytes");
        t
    }

    pub(crate) fn roots(bumps: &[MerklePath]) -> HashMap<u64, Hash32> {
        bumps
            .iter()
            .map(|b| {
                let mut root: Hash32 = from_hex(&b.compute_root(None).unwrap().to_string())
                    .unwrap()
                    .try_into()
                    .unwrap();
                root.reverse();
                (u64::from(b.block_height), root)
            })
            .collect()
    }

    pub(crate) fn beef(bumps: &[MerklePath], entries: &[(&Transaction, Option<usize>)]) -> Vec<u8> {
        let entries: Vec<BeefTx> = entries
            .iter()
            .map(|(t, claim)| BeefTx::from_raw_tx(t.to_binary(), *claim).expect("one transaction"))
            .collect();
        crate::beef_frame::frame(BEEF_V1, bumps, &entries)
    }
}

// ---------------------------------------------------------------------------
// Cursor bytes recorded from a scratch build of
// v0.9.0-beta.12 resume on this version and give the same verdict; and this
// version's BSC6 cursor fails closed under beta.12. The constants were made by
// a scratch worktree of the tag `v0.9.0-beta.12` (0eaf056e) running a
// generator over the fixtures below (`cargo +1.100.1 test --features
// "full,http,websocket" --test gen_pins_c -- --nocapture`); the ordered and
// reversed fixtures this tree builds equal the ones beta.12 built byte for
// byte (asserted below).
// ---------------------------------------------------------------------------

/// The ordered fixture (funding proven, then its unproven spend), V1.
const ORDERED_HEX: &str = "0100beef01fe00350c00010100026de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3020100000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000ffffffff02e8030000000000000151e803000000000000015100000000010001000000016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc30000000000ffffffff01e80300000000000001510000000000";
/// The reversed fixture (the spend written before its funding), V2.
const REVERSED_HEX: &str = "0200beef01fe00350c00010100026de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3020001000000016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc30000000000ffffffff01e80300000000000001510000000001000100000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000ffffffff02e8030000000000000151e803000000000000015100000000";
/// A BSC3 cursor beta.12 wrote, after the BUMP and the proven funding.
const PIN_BSC3: &str = "42534333010078000000000000000200000000000000020100beef000000000000000000010000000000000002000000000000008200000000000000016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc32f000000000000000100350c00000000006de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3000000000000000000016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc32f0000000000000002000201e803000000000000015101e803000000000000015101000000000000000000";
/// A BSC4 cursor beta.12 wrote, after the BUMP and the held spend.
const PIN_BSC4: &str = "4253433401006d000000000000000200000000000000020200beef000000000000000000010000000000000001000000000000003400000000000000015a987f872d016728ed37d28302d3e38bcbfa0878821187ebbae3b4a485c353bd30000000000000000100350c00000000006de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc300000000000000000000000000000000000000000130000000000000005a987f872d016728ed37d28302d3e38bcbfa0878821187ebbae3b4a485c353bd3d0135000000000000006de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc300000000ffffffff01010000000000000000015f00000000000000e8030000000000000151";
/// A BSC5 cursor beta.12 wrote, mid metered work over the ordered fixture.
const PIN_BSC5: &str = "425343350100b6000000000000000300000000000000020100beef00000000000000000000000000000000000300000000000000c600000000000000015a987f872d016728ed37d28302d3e38bcbfa0878821187ebbae3b4a485c353bd78000000000000000100350c00000000006de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3016de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc3000000000000000000025a987f872d016728ed37d28302d3e38bcbfa0878821187ebbae3b4a485c353bd780000000000000002000101e80300000000000001516de3d6d543992871ff27895b5a820bb26056e93baca02c1f687d0f380d53adc32f000000000000000200020001e803000000000000015102000000000000000000005a987f872d016728ed37d28302d3e38bcbfa0878821187ebbae3b4a485c353bd0100000000000000";

fn hex(s: &str) -> Vec<u8> {
    bsv_rs::primitives::from_hex(s).unwrap()
}

#[test]
fn a_published_beta12_cursor_resumes_with_the_same_verdict_and_roots() {
    let headers = fixture_headers();
    let ordered = hex(ORDERED_HEX);
    let reversed = hex(REVERSED_HEX);
    // This tree builds the same fixtures beta.12 did.
    let whole_ordered = verify_stream(ordered.as_slice(), &headers, None).unwrap();
    assert!(whole_ordered.is_valid(), "{whole_ordered:?}");
    let whole_reversed = verify_stream(reversed.as_slice(), &headers, None).unwrap();
    assert!(whole_reversed.is_valid(), "{whole_reversed:?}");

    // BSC3 (proven funding): resumes to the same verdict; its tip answers "not
    // recorded" (a proof carries the tip, the word was never stored).
    let c3 = Cursor::from_binary(&hex(PIN_BSC3)).expect("BSC3 reads");
    assert_eq!(c3.tip().unwrap().proof(), TipProof::NotRecorded);
    let rest = &ordered[c3.offset() as usize..];
    assert_eq!(
        StreamVerifier::resume(c3, rest, &headers).run().unwrap(),
        whole_ordered,
        "BSC3 resumes to the same verdict and roots"
    );

    // BSC4 (held spend): resumes over the reversed fixture; its tip (the
    // unproven held spend) answers "no proof vouches" with certainty.
    let c4 = Cursor::from_binary(&hex(PIN_BSC4)).expect("BSC4 reads");
    assert_eq!(c4.tip().unwrap().proof(), TipProof::NoProofVouches);
    let rest = &reversed[c4.offset() as usize..];
    assert_eq!(
        StreamVerifier::resume(c4, rest, &headers).run().unwrap(),
        whole_reversed,
        "BSC4 resumes to the same verdict and roots"
    );

    // BSC5 (metered): resumes over the ordered fixture to the same verdict.
    let c5 = Cursor::from_binary(&hex(PIN_BSC5)).expect("BSC5 reads");
    assert_eq!(c5.tip().unwrap().proof(), TipProof::NoProofVouches);
    let rest = &ordered[c5.offset() as usize..];
    assert_eq!(
        StreamVerifier::resume(c5, rest, &headers)
            .with_work_budget(Some(1_000_000_000))
            .run()
            .unwrap(),
        whole_ordered,
        "BSC5 resumes to the same verdict and roots"
    );
}

#[test]
fn this_versions_bsc3_reconstruction_equals_the_published_bytes() {
    // The downgrade of this version's cursor (after the BUMP and the funding)
    // equals the published BSC3 bytes for the same state: the
    // reconstruction and the published form agree. The cursor is BSC7 (the
    // proven funding spends a coin outside the bundle); the downgrade drops the
    // spent set, so the BSC3 bytes still agree.
    let headers = fixture_headers();
    let ordered = hex(ORDERED_HEX);
    let mut reader = StreamVerifier::new(ordered.as_slice(), &headers, None);
    for _ in 0..2 {
        assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    }
    let bsc6 = reader.cursor().to_binary();
    assert!(matches!(&bsc6[..4], b"BSC6" | b"BSC7"), "{:?}", &bsc6[..4]);
    assert_eq!(
        cursor_downgrade::to_bsc3(&bsc6),
        hex(PIN_BSC3),
        "the BSC3 reconstruction equals the published bytes"
    );
}

#[test]
fn a_rollback_fails_closed_a_bsc6_cursor_is_not_an_earlier_magic() {
    // This version's leading word is BSC6, or BSC7 when the spent set is
    // non-empty (here the proven funding spends a coin outside the bundle),
    // neither of which an earlier version knows, so
    // beta.12's reader refuses it at the leading word. The scratch build of the
    // tag recorded its words, `BEEF error: not a cursor: the leading word`;
    // this tree does not run beta.12, so it pins the leading word alone.
    let headers = fixture_headers();
    let bytes = chain_bytes(1);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, Some(chain_subject(1)));
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    assert!(matches!(reader.step().unwrap(), Progress::Stepped));
    let bsc6 = reader.cursor().to_binary();
    assert!(
        matches!(&bsc6[..4], b"BSC6" | b"BSC7"),
        "the leading word earlier versions refuse: {:?}",
        &bsc6[..4]
    );
}

#[test]
fn an_old_cursor_resumed_and_written_again_keeps_not_recorded() {
    let headers = fixture_headers();
    let c3 = Cursor::from_binary(&hex(PIN_BSC3)).expect("BSC3 reads");
    assert_eq!(c3.tip().unwrap().proof(), TipProof::NotRecorded);
    let bsc6 = c3.to_binary();
    assert_eq!(&bsc6[..4], b"BSC6");
    let back = Cursor::from_binary(&bsc6).expect("a BSC6 cursor carrying tag 2 reads");
    assert_eq!(back, c3);
    assert_eq!(back.tip().unwrap().proof(), TipProof::NotRecorded);
    let ordered = hex(ORDERED_HEX);
    let whole = verify_stream(ordered.as_slice(), &headers, None).unwrap();
    let rest = &ordered[back.offset() as usize..];
    assert_eq!(
        StreamVerifier::resume(back, rest, &headers).run().unwrap(),
        whole
    );
}

// ---------------------------------------------------------------------------
// The reader holds the two raw entries to the rest of the cursor: each state
// below is one this crate's writer never writes, refused in its own words.
// ---------------------------------------------------------------------------

/// The leading byte of the last raw entry (its presence byte) and of the
/// subject entry in a BSC6 cursor.
fn entry_offsets(stored: &[u8]) -> (usize, usize) {
    let tag = proof_tag_offset(stored);
    let subject = tag + if stored[tag] == 1 { 9 } else { 1 };
    (tag - 49, subject)
}

/// `stored` with the entry at `at` given a proof tag of `tag` (and `place`
/// after it when the tag is 1), its other bytes kept.
fn with_proof(stored: &[u8], at: usize, tag: u8, place: u64) -> Vec<u8> {
    let tag_at = at + 49;
    let old_len = if stored[tag_at] == 1 { 9 } else { 1 };
    let mut out = stored[..tag_at].to_vec();
    out.push(tag);
    if tag == 1 {
        out.extend_from_slice(&place.to_le_bytes());
    }
    out.extend_from_slice(&stored[tag_at + old_len..]);
    out
}

/// `stored` with the `u64` at `at` set to `value`.
fn with_u64(stored: &[u8], at: usize, value: u64) -> Vec<u8> {
    let mut out = stored.to_vec();
    out[at..at + 8].copy_from_slice(&value.to_le_bytes());
    out
}

fn refusal(bytes: &[u8]) -> String {
    Cursor::from_binary(bytes).expect_err("refused").to_string()
}

#[test]
fn a_vouched_place_the_bundles_proofs_do_not_back_is_refused() {
    // The funding transaction vouched at place 0, the bundle's one BUMP.
    let bytes = chain_bytes(1);
    let stored = read_to_tip(&bytes, chain_subject(1)).to_binary();
    let (last, _) = entry_offsets(&stored);
    assert_eq!(stored[last + 49], 1, "vouched");
    assert!(Cursor::from_binary(&stored).is_ok());
    for place in [1u64, 1 << 32, u64::MAX] {
        assert_eq!(
            refusal(&with_proof(&stored, last, 1, place)),
            "BEEF error: not a cursor: a proof word's place",
            "place {place}"
        );
    }
    // Place 7 beside a proven-set entry rewritten to 7 as well: the BUMP named
    // is past the bundle's one, though the set agrees with the words.
    let (last, subject) = entry_offsets(&stored);
    let txid = &stored[last + 1..last + 33];
    let mut entry = txid.to_vec();
    entry.extend_from_slice(&0u64.to_le_bytes());
    let in_set = stored
        .windows(40)
        .position(|w| w == entry.as_slice())
        .expect("the proven set names the funding at BUMP 0");
    // Both entries (the funding is the subject too) name place 7.
    assert_eq!(stored[subject + 49], 1, "the subject entry is vouched");
    let both = with_proof(&with_proof(&stored, last, 1, 7), subject, 1, 7);
    let forged = with_u64(&both, in_set + 32, 7);
    assert_eq!(
        refusal(&forged),
        "BEEF error: not a cursor: a proof word's place"
    );
    // The unproven spend vouched at place 0: the BUMP there does not carry it.
    let bytes = chain_bytes(2);
    let stored = read_to_tip(&bytes, chain_subject(2)).to_binary();
    let (last, _) = entry_offsets(&stored);
    assert_eq!(stored[last + 49], 0, "no proof vouches");
    assert_eq!(
        refusal(&with_proof(&stored, last, 1, 0)),
        "BEEF error: not a cursor: a proof word's place"
    );
}

#[test]
fn a_vouched_word_beside_a_sixty_four_byte_length_is_refused() {
    use bsv_rs::transaction::MerklePath;
    let p = cursor_tip_fixtures::proven_parent();
    let f = cursor_tip_fixtures::child_64(&p);
    let bumps = [
        MerklePath::from_coinbase_txid(p.txid(), 700_000),
        MerklePath::from_coinbase_txid(f.txid(), 700_050),
    ];
    let headers = cursor_tip_fixtures::roots(&bumps);
    let bytes = cursor_tip_fixtures::beef(&bumps, &[(&p, Some(0)), (&f, Some(1))]);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    while !matches!(reader.step().unwrap(), Progress::Verdict(_)) {}
    let stored = reader.cursor().to_binary();
    let (last, _) = entry_offsets(&stored);
    assert_eq!(reader.cursor().tip().unwrap().length(), 64);
    assert_eq!(stored[last + 49], 0, "set aside");
    // Place 1 is the BUMP that carries the 64-byte child: only its length
    // refuses the word.
    assert_eq!(
        refusal(&with_proof(&stored, last, 1, 1)),
        "BEEF error: not a cursor: a vouched word at 64 bytes"
    );
}

#[test]
fn a_raw_entry_past_the_bytes_read_or_of_no_length_is_refused() {
    let bytes = chain_bytes(1);
    let cursor = read_to_tip(&bytes, chain_subject(1));
    let stored = cursor.to_binary();
    let (last, subject) = entry_offsets(&stored);
    let tip = cursor.tip().unwrap();
    let pos = cursor.offset();
    assert_eq!(
        tip.offset() + tip.length(),
        pos,
        "the tip ends where the reading stands"
    );
    for (at, value) in [
        (last + 33, pos - tip.length() + 1),
        (last + 33, u64::MAX),
        (last + 41, tip.length() + 1),
        (last + 41, u64::MAX),
        (subject + 33, pos),
    ] {
        assert_eq!(
            refusal(&with_u64(&stored, at, value)),
            "BEEF error: not a cursor: a raw entry past the bytes read",
            "the u64 at {at} set to {value}"
        );
    }
    assert_eq!(
        refusal(&with_u64(&stored, last + 41, 0)),
        "BEEF error: not a cursor: a raw entry's length"
    );
}

#[test]
fn a_subject_entry_for_another_txid_is_refused() {
    let bytes = chain_bytes(1);
    let stored = read_to_tip(&bytes, chain_subject(1)).to_binary();
    let (_, subject) = entry_offsets(&stored);
    assert_eq!(stored[subject], 1, "the subject entry is present");
    // The subject entry made unproven, then its txid changed: no proof word
    // names a BUMP, so only the txid refuses it.
    let unproven = with_proof(&stored, subject, 0, 0);
    assert!(Cursor::from_binary(&unproven).is_ok());
    let mut other = unproven;
    other[subject + 1] ^= 1;
    assert_eq!(refusal(&other), "BEEF error: not a cursor: a subject entry");
}

//! The stream cursor's subject accessor (`Cursor::subject`) and the proof
//! word's "place is the bundle's index as written" rule. The subject is the
//! transaction an atomic prefix names; at the end of a valid reading it is
//! often the tip, but the atomic rule does not judge position, so an ancestor
//! written after the subject is the tip (the largest-offset raw transaction)
//! and the subject is not. The subject's four words (txid, offset, length,
//! proof) are recorded at its fold (its later raw copy when a bundle writes
//! its raw transaction twice; a txid-only copy is never the one answered),
//! read back with no second derivation.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

#[path = "support/beef_frame.rs"]
mod beef_frame;

use std::collections::HashMap;

use bsv_rs::transaction::beef_stream::{Progress, TipProof};
use bsv_rs::transaction::{
    verify_stream, Beef, Cursor, CursorTip, MerklePath, StreamVerifier, Verdict,
};

#[path = "support/cursor_graph.rs"]
mod cursor_graph;

use cursor_graph::{internal, write_atomic, Graph, Hash32, Node};

/// The in-memory proof word for `txid` (display hex): the claimed bump index
/// when a proof vouches by this crate's rule, else `None`.
fn in_memory_bump_index(bytes: &[u8], txid_display: &str) -> Option<usize> {
    let beef = Beef::from_binary(bytes).unwrap();
    beef.find_txid(txid_display.parse().unwrap())
        .unwrap()
        .bump_index()
}

/// The earliest bump that carries `txid` at level 0, or `None`: the place a
/// consumer reads from the bytes today, to compare with the verifier's
/// decision.
fn earliest_carrying(bytes: &[u8], txid_display: &str) -> Option<usize> {
    let beef = Beef::from_binary(bytes).unwrap();
    beef.bumps()
        .iter()
        .position(|b| b.contains(txid_display.parse().unwrap()))
}

/// Reads `bytes` (its atomic prefix names the subject) to a verdict, returning
/// the verdict, the last tip and the last subject the cursor answered.
fn read_whole(
    bytes: &[u8],
    roots: &HashMap<u64, Hash32>,
) -> (Verdict, Option<CursorTip>, Option<CursorTip>) {
    let mut reader = StreamVerifier::new(bytes, roots, None);
    loop {
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(verdict) => {
                let cursor = reader.cursor();
                return (verdict, cursor.tip(), cursor.subject());
            }
        }
    }
}

#[test]
fn a_subject_that_is_the_tip_agrees_with_the_tip() {
    // The subject `S` written last: the largest-offset raw transaction is `S`,
    // so the tip is the subject and the two words are equal.
    let g = Graph::build();
    let order = g.raws(&["Z", "V", "A", "P", "W", "C", "S"]);
    let bytes = write_atomic(&g.subject(), &g.bumps, &order);
    let (verdict, tip, subject) = read_whole(&bytes, &g.roots());
    assert!(verdict.is_valid(), "{verdict:?}");
    let tip = tip.expect("a raw transaction folded");
    let subject = subject.expect("the subject folded");
    assert_eq!(subject, tip, "the subject is the tip, so they agree");
    assert_eq!(subject.txid(), g.subject());
    assert_eq!(subject.proof(), TipProof::NoProofVouches, "S is unproven");
}

#[test]
fn a_subject_that_is_not_the_tip_is_read_and_the_place_is_the_bundle_index() {
    // `Z` (proven coinbase, bump index 0) written LAST: the tip is `Z` (the
    // largest-offset raw transaction), the subject is `S`, so they differ. The
    // proof order [Z, V, P, W] differs from the tx wire order (Z last), and the
    // tip's place is Z's bundle index (0), not its wire position (6).
    let g = Graph::build();
    let order = g.raws(&["V", "W", "A", "P", "C", "S", "Z"]);
    let bytes = write_atomic(&g.subject(), &g.bumps, &order);
    let (verdict, tip, subject) = read_whole(&bytes, &g.roots());
    assert!(verdict.is_valid(), "{verdict:?}");
    let tip = tip.expect("a raw transaction folded");
    let subject = subject.expect("the subject folded");
    assert_ne!(subject, tip, "Z is the tip, S is the subject");
    // The subject's words.
    assert_eq!(subject.txid(), g.subject());
    assert_eq!(subject.proof(), TipProof::NoProofVouches, "S is unproven");
    // The tip is the proven coinbase Z, vouched at bundle index 0.
    assert_eq!(tip.txid(), internal(&g.node("Z").txid));
    assert_eq!(tip.proof(), TipProof::Vouched { place: 0 });
    assert_eq!(in_memory_bump_index(&bytes, &g.node("Z").txid), Some(0));
    assert_eq!(earliest_carrying(&bytes, &g.node("Z").txid), Some(0));
    assert!(tip.length() > 0, "the tip carries its serialized length");
    assert!(
        subject.length() > 0,
        "the subject carries its serialized length"
    );
}

#[test]
fn a_bundle_with_no_subject_has_no_cursor_subject() {
    // A non-atomic reading (no subject named): the cursor answers no subject at
    // every point, though it answers a tip.
    let g = Graph::build();
    // A plain BEEF (not atomic) of one proven transaction, read with no subject.
    let node = g.node("Z");
    let bytes = beef_frame::frame(
        bsv_rs::transaction::BEEF_V1,
        &[g.bumps[0].clone()],
        &[
            bsv_rs::transaction::BeefTx::from_raw_tx(node.raw.clone(), Some(0))
                .expect("one transaction"),
        ],
    );
    let roots = g.roots();
    let mut reader = StreamVerifier::new(bytes.as_slice(), &roots, None);
    loop {
        let cursor = reader.cursor();
        assert_eq!(cursor.subject(), None, "no atomic subject is named");
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(v) => {
                assert!(v.is_valid(), "{v:?}");
                assert!(reader.cursor().tip().is_some(), "but there is a tip");
                break;
            }
        }
    }
}

#[test]
fn the_subject_is_none_until_its_raw_transaction_is_read() {
    // `S` written last: before `S` folds the cursor names no subject, though a
    // tip (an ancestor) is already folded; once `S` folds the subject appears.
    let g = Graph::build();
    let order = g.raws(&["Z", "V", "A", "P", "W", "C", "S"]);
    let bytes = write_atomic(&g.subject(), &g.bumps, &order);
    let roots = g.roots();
    let mut reader = StreamVerifier::new(bytes.as_slice(), &roots, None);
    let mut subject_seen_none_with_a_tip = false;
    loop {
        let cursor = reader.cursor();
        if cursor.subject().is_none() && cursor.tip().is_some() {
            subject_seen_none_with_a_tip = true;
        }
        if let Some(subject) = cursor.subject() {
            assert_eq!(subject.txid(), g.subject(), "the subject, once folded");
        }
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(_) => break,
        }
    }
    assert!(
        subject_seen_none_with_a_tip,
        "mid reading the tip is an ancestor and the subject is not yet folded"
    );
    assert!(
        reader.cursor().subject().is_some(),
        "at the end the subject is folded"
    );
}

#[test]
fn the_subject_survives_a_round_trip_and_a_resume() {
    let g = Graph::build();
    let order = g.raws(&["V", "W", "A", "P", "C", "S", "Z"]);
    let bytes = write_atomic(&g.subject(), &g.bumps, &order);
    let roots = g.roots();
    let whole = verify_stream(bytes.as_slice(), &roots, None).unwrap();
    let mut reader = StreamVerifier::new(bytes.as_slice(), &roots, None);
    loop {
        let cursor = reader.cursor();
        let restored = Cursor::from_binary(&cursor.to_binary()).unwrap();
        assert_eq!(restored, cursor, "the cursor round-trips");
        assert_eq!(
            restored.subject(),
            cursor.subject(),
            "the subject survives a round trip"
        );
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(_) => break,
        }
    }
    // Resume from a cursor taken after the subject folded.
    let mut reader = StreamVerifier::new(bytes.as_slice(), &roots, None);
    let mut after_subject = None;
    loop {
        if reader.cursor().subject().is_some() && after_subject.is_none() {
            after_subject = Some(reader.cursor());
        }
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(_) => break,
        }
    }
    let cursor = after_subject.expect("the subject folded before the end");
    let subject_before = cursor.subject();
    let restored = Cursor::from_binary(&cursor.to_binary()).unwrap();
    assert_eq!(
        restored.subject(),
        subject_before,
        "the subject survives serialization"
    );
    let rest = &bytes[restored.offset() as usize..];
    let verdict = StreamVerifier::resume(restored, rest, &roots)
        .run()
        .unwrap();
    assert_eq!(verdict, whole);
}

// --- The verifier's own fold decision, against the two other notions (the
// in-memory claimed index and the earliest carrying bump). ---

#[test]
fn a_tip_two_proofs_carry_returns_the_claimed_place_not_the_earliest() {
    // The subject `S` is a one-input transaction carried by TWO coinbase bumps
    // (at two heights); it claims the SECOND (bundle index 1). The verifier's
    // decision is the claimed index 1; the earliest carrying bump is 0. The tip
    // returns 1 (what the entry claimed and the verifier read its proof
    // through), where a consumer reading "the earliest carrying proof" would
    // read 0.
    let s = cursor_graph::tx(&[(&"33".repeat(32), 0)], &[1_000]);
    let txid = s.id();
    let bump_early = MerklePath::from_coinbase_txid(txid.parse().unwrap(), 700_000);
    let bump_late = MerklePath::from_coinbase_txid(txid.parse().unwrap(), 700_050);
    let node = Node {
        name: "S",
        raw: s.to_binary(),
        txid: txid.clone(),
        bump: Some(1),
    };
    let bumps = vec![bump_early, bump_late];
    let bytes = write_atomic(&internal(&txid), &bumps, &[node]);
    let roots = cursor_graph::roots_of(&bumps);
    let (verdict, tip, subject) = read_whole(&bytes, &roots);
    assert!(verdict.is_valid(), "{verdict:?}");
    let tip = tip.expect("folded");
    assert_eq!(
        subject,
        Some(tip),
        "the subject is the only, so it is the tip"
    );
    assert_eq!(
        tip.proof(),
        TipProof::Vouched { place: 1 },
        "the claimed index"
    );
    assert_eq!(
        in_memory_bump_index(&bytes, &txid),
        Some(1),
        "the verifier's word"
    );
    assert_eq!(
        earliest_carrying(&bytes, &txid),
        Some(0),
        "the earliest differs"
    );
    same_verdict_at_every_door(&bytes, &roots, &verdict, TipProof::Vouched { place: 1 });
}

#[test]
fn a_raw_entry_with_no_claim_that_a_proof_carries_is_no_proof_vouches() {
    // `S` claims no bump (unproven), but a bump of the bundle carries its txid.
    // The verifier's decision is "no proof vouches" (it claimed none); a
    // consumer reading "the earliest carrying proof" would read a place. The
    // tip answers no proof vouches.
    let g = Graph::build();
    let s_txid = g.node("S").txid.clone();
    // A fifth bump that carries S, though S claims none.
    let mut bumps = g.bumps.clone();
    bumps.push(MerklePath::from_coinbase_txid(
        s_txid.parse().unwrap(),
        950_000,
    ));
    let order = g.raws(&["Z", "V", "A", "P", "W", "C", "S"]);
    let mut roots = g.roots();
    roots.insert(
        950_000,
        internal(&bumps[4].compute_root(None).unwrap().to_string()),
    );
    let bytes = write_atomic(&g.subject(), &bumps, &order);
    let (verdict, tip, subject) = read_whole(&bytes, &roots);
    assert!(verdict.is_valid(), "{verdict:?}");
    let tip = tip.expect("folded");
    assert_eq!(subject, Some(tip), "S is the tip here");
    assert_eq!(tip.proof(), TipProof::NoProofVouches, "S claimed no proof");
    assert_eq!(
        in_memory_bump_index(&bytes, &s_txid),
        None,
        "the verifier's word"
    );
    assert_eq!(
        earliest_carrying(&bytes, &s_txid),
        Some(4),
        "but a proof carries it"
    );
    same_verdict_at_every_door(&bytes, &roots, &verdict, TipProof::NoProofVouches);
}

/// The in-memory form finds `bytes` valid, and a resume at every pause point
/// reaches the one-pass `verdict` with its final tip's proof word `proof`.
fn same_verdict_at_every_door(
    bytes: &[u8],
    roots: &HashMap<u64, Hash32>,
    verdict: &Verdict,
    proof: TipProof,
) {
    assert!(
        Beef::from_binary(bytes).unwrap().verify_valid(false).valid,
        "the in-memory form agrees"
    );
    let mut reader = StreamVerifier::new(bytes, roots, None);
    loop {
        let cursor = reader.cursor();
        let rest = &bytes[cursor.offset() as usize..];
        let mut resumed = StreamVerifier::resume(cursor, rest, roots);
        let again = loop {
            if let Progress::Verdict(v) = resumed.step().unwrap() {
                break v;
            }
        };
        assert_eq!(&again, verdict, "a resume reaches the one-pass verdict");
        assert_eq!(resumed.cursor().tip().map(|t| t.proof()), Some(proof));
        if matches!(reader.step().unwrap(), Progress::Verdict(_)) {
            break;
        }
    }
}

#[test]
fn a_subject_written_twice_answers_its_later_copy_as_the_tip_and_the_in_memory_form_do() {
    // `S` written twice: once unproven, once claiming a bump that carries it,
    // in both orders. The in-memory index keeps the later entry, and so do the
    // tip and the subject: their words are its words.
    let g = Graph::build();
    let s_txid = g.node("S").txid.clone();
    let mut bumps = g.bumps.clone();
    bumps.push(MerklePath::from_coinbase_txid(
        s_txid.parse().unwrap(),
        950_000,
    ));
    let mut roots = g.roots();
    roots.insert(
        950_000,
        internal(&bumps[4].compute_root(None).unwrap().to_string()),
    );
    let unproven = g.node("S").clone();
    let proven = Node {
        bump: Some(4),
        ..unproven.clone()
    };
    for (earlier, later) in [(&unproven, &proven), (&proven, &unproven)] {
        let mut order = g.raws(&["Z", "V", "A", "P", "W", "C"]);
        order.push(earlier.clone());
        order.push(later.clone());
        let bytes = write_atomic(&g.subject(), &bumps, &order);
        assert!(
            Beef::from_binary(&bytes).unwrap().verify_valid(false).valid,
            "the in-memory form agrees"
        );
        let (verdict, tip, subject) = read_whole(&bytes, &roots);
        assert!(verdict.is_valid(), "{verdict:?}");
        let tip = tip.expect("folded");
        let subject = subject.expect("the subject folded");
        assert_eq!(subject, tip, "the later copy is both words");
        let expected = in_memory_bump_index(&bytes, &s_txid)
            .map_or(TipProof::NoProofVouches, |place| TipProof::Vouched {
                place,
            });
        assert_eq!(
            expected,
            match later.bump {
                Some(place) => TipProof::Vouched { place },
                None => TipProof::NoProofVouches,
            },
            "the in-memory form keeps the later entry"
        );
        assert_eq!(
            subject.proof(),
            expected,
            "the subject's word is the in-memory form's"
        );
        assert_eq!(
            subject.offset() as usize + subject.length() as usize,
            bytes.len() - if later.bump.is_some() { 2 } else { 1 },
            "the later copy's bytes"
        );
    }
}

/// A 64-byte subject that is NOT the tip answers "no proof vouches" at the
/// first reading, after a resume at every pause point, and through a round
/// trip. `F` is a 64-byte child of the proven `P`, the subject, written before
/// `P`, so the tip (the largest-offset raw transaction) is `P` and the subject
/// `F` claims a bump that carries it but is set aside (CVE-2017-12842).
#[test]
fn a_sixty_four_byte_subject_that_is_not_the_tip_answers_no_proof_vouches() {
    let p = cursor_graph::tx(&[(&"22".repeat(32), 0)], &[1_000]);
    let f = cursor_graph::child_64(&p.id());
    let bump_p = MerklePath::from_coinbase_txid(p.txid(), 700_000);
    let bump_f = MerklePath::from_coinbase_txid(f.txid(), 700_050);
    let bumps = vec![bump_p, bump_f];
    let roots = cursor_graph::roots_of(&bumps);
    let node_f = Node {
        name: "F",
        raw: f.to_binary(),
        txid: f.id(),
        bump: Some(1), // claims the bump that carries it; set aside at length 64
    };
    let node_p = Node {
        name: "P",
        raw: p.to_binary(),
        txid: p.id(),
        bump: Some(0),
    };
    // `F` first (the subject, a smaller offset), `P` last (the tip).
    let bytes = write_atomic(&internal(&f.id()), &bumps, &[node_f, node_p]);

    // First reading.
    let (verdict, tip, subject) = read_whole(&bytes, &roots);
    assert!(verdict.is_valid(), "{verdict:?}");
    let tip = tip.expect("folded");
    let subject = subject.expect("the subject folded");
    assert_ne!(subject, tip, "P is the tip, F is the subject");
    assert_eq!(subject.txid(), internal(&f.id()));
    assert_eq!(subject.length(), 64, "the subject is 64 bytes");
    assert_eq!(
        subject.proof(),
        TipProof::NoProofVouches,
        "a 64-byte subject is set aside, no proof vouches"
    );
    assert_eq!(
        in_memory_bump_index(&bytes, &f.id()),
        None,
        "the verifier agrees"
    );

    // After a resume at every pause point, and through a round trip.
    let mut reader = StreamVerifier::new(bytes.as_slice(), &roots, None);
    let mut points = 0;
    loop {
        let cursor = reader.cursor();
        let restored = Cursor::from_binary(&cursor.to_binary()).unwrap();
        assert_eq!(restored, cursor, "the cursor round-trips");
        if let Some(subject) = restored.subject() {
            assert_eq!(
                subject.proof(),
                TipProof::NoProofVouches,
                "the subject stays no proof vouches through a round trip"
            );
        }
        let rest = &bytes[restored.offset() as usize..];
        let verdict = StreamVerifier::resume(restored, rest, &roots)
            .run()
            .unwrap();
        assert!(verdict.is_valid(), "resume at point {points}: {verdict:?}");
        points += 1;
        if matches!(reader.step().unwrap(), Progress::Verdict(_)) {
            break;
        }
    }
    assert!(points >= 2, "several pause points covered");
}

/// Reads `bytes` to its verdict, resuming from the cursor at every pause
/// point, and asserts each resumed reading reaches `verdict` with the
/// subject `subject` and the tip `tip`. Returns the number of points.
fn every_resume_answers(
    bytes: &[u8],
    roots: &HashMap<u64, Hash32>,
    verdict: &Verdict,
    subject: CursorTip,
    tip: CursorTip,
) -> usize {
    let mut reader = StreamVerifier::new(bytes, roots, None);
    let mut points = 0;
    loop {
        let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
        let rest = &bytes[cursor.offset() as usize..];
        let mut resumed = StreamVerifier::resume(cursor, rest, roots);
        let again = loop {
            if let Progress::Verdict(v) = resumed.step().unwrap() {
                break v;
            }
        };
        assert_eq!(&again, verdict, "resume at point {points}");
        assert_eq!(resumed.cursor().subject(), Some(subject), "point {points}");
        assert_eq!(resumed.cursor().tip(), Some(tip), "point {points}");
        points += 1;
        if matches!(reader.step().unwrap(), Progress::Verdict(_)) {
            break;
        }
    }
    points
}

#[test]
fn a_subject_written_twice_and_not_the_tip_answers_its_later_copy_after_every_resume() {
    // `S` written twice (unproven, then claiming a bump that carries it, and
    // the other way round), then the proven coinbase `Z` after both: `Z` is
    // the tip and the subject is `S`'s later raw copy, in the one-pass
    // reading and after a resume at every pause point.
    let g = Graph::build();
    let s_txid = g.node("S").txid.clone();
    let mut bumps = g.bumps.clone();
    bumps.push(MerklePath::from_coinbase_txid(
        s_txid.parse().unwrap(),
        950_000,
    ));
    let mut roots = g.roots();
    roots.insert(
        950_000,
        internal(&bumps[4].compute_root(None).unwrap().to_string()),
    );
    let unproven = g.node("S").clone();
    let proven = Node {
        bump: Some(4),
        ..unproven.clone()
    };
    for (earlier, later) in [(&unproven, &proven), (&proven, &unproven)] {
        let mut order = g.raws(&["V", "W", "A", "P", "C"]);
        order.push(earlier.clone());
        order.push(later.clone());
        order.push(g.node("Z").clone());
        let bytes = write_atomic(&g.subject(), &bumps, &order);
        assert!(
            Beef::from_binary(&bytes).unwrap().verify_valid(false).valid,
            "the in-memory form agrees"
        );
        let (verdict, tip, subject) = read_whole(&bytes, &roots);
        assert!(verdict.is_valid(), "{verdict:?}");
        let tip = tip.expect("folded");
        let subject = subject.expect("the subject folded");
        assert_ne!(subject, tip, "Z is the tip, S is the subject");
        assert_eq!(tip.txid(), internal(&g.node("Z").txid));
        assert_eq!(subject.txid(), g.subject());
        let later_word = later
            .bump
            .map_or(TipProof::NoProofVouches, |place| TipProof::Vouched {
                place,
            });
        assert_eq!(subject.proof(), later_word, "the later copy's word");
        // The later copy ends where `Z`'s entry begins (its raw bytes, then
        // the V1 proof flag and, when it claims one, the index).
        let z_len = g.node("Z").raw.len() + 2;
        let later_flag = if later.bump.is_some() { 2 } else { 1 };
        assert_eq!(
            subject.offset() as usize + subject.length() as usize + later_flag,
            bytes.len() - z_len,
            "the later copy's bytes"
        );
        let points = every_resume_answers(&bytes, &roots, &verdict, subject, tip);
        assert!(points >= 2, "several pause points covered");
    }
}

/// An atomic BEEF V2 naming `subject`: `bumps`, then each raw node in order,
/// then a txid-only entry of `txid_only_last`.
fn write_atomic_v2_then_txid_only(
    subject: &Hash32,
    bumps: &[MerklePath],
    nodes: &[Node],
    txid_only_last: &str,
) -> Vec<u8> {
    let mut w = bsv_rs::primitives::Writer::new();
    w.write_u32_le(bsv_rs::transaction::ATOMIC_BEEF);
    w.write_bytes(subject);
    w.write_u32_le(bsv_rs::transaction::BEEF_V2);
    w.write_var_int(bumps.len() as u64);
    for bump in bumps {
        w.write_bytes(&bump.to_binary().expect("the path writes"));
    }
    w.write_var_int(nodes.len() as u64 + 1);
    for node in nodes {
        w.write_u8(u8::from(node.bump.is_some()));
        if let Some(i) = node.bump {
            w.write_var_int(i as u64);
        }
        w.write_bytes(&node.raw);
    }
    w.write_u8(2);
    w.write_bytes(&internal(txid_only_last));
    w.into_bytes()
}

#[test]
fn a_subject_written_raw_then_txid_only_names_the_raw_copy() {
    // `S` written raw (unproven) and then as a txid-only entry, a bump of the
    // bundle carrying its txid. A txid-only entry is no raw transaction, so
    // the subject is the raw copy (its offset and length name its bytes). The
    // in-memory form's index keeps the later entry, the txid-only one: there
    // the entry found for `S` is that one, held without its transaction.
    let g = Graph::build();
    let s_txid = g.node("S").txid.clone();
    let mut bumps = g.bumps.clone();
    bumps.push(MerklePath::from_coinbase_txid(
        s_txid.parse().unwrap(),
        950_000,
    ));
    let mut roots = g.roots();
    roots.insert(
        950_000,
        internal(&bumps[4].compute_root(None).unwrap().to_string()),
    );
    let order = g.raws(&["Z", "V", "A", "P", "W", "C", "S"]);
    let bytes = write_atomic_v2_then_txid_only(&g.subject(), &bumps, &order, &s_txid);
    let (verdict, tip, subject) = read_whole(&bytes, &roots);
    let subject = subject.expect("the raw copy folded");
    assert_eq!(subject.txid(), g.subject());
    assert_eq!(subject, tip.expect("folded"), "the raw copy is the tip too");
    let raw = &g.node("S").raw;
    let start = subject.offset() as usize;
    assert_eq!(
        subject.length() as usize,
        raw.len(),
        "the raw copy's length"
    );
    assert_eq!(&bytes[start..start + raw.len()], raw.as_slice());
    assert_eq!(
        start + raw.len(),
        bytes.len() - 33,
        "ahead of the txid-only entry"
    );
    assert_eq!(
        subject.proof(),
        TipProof::NoProofVouches,
        "the raw copy claimed none"
    );
    assert!(verdict.is_valid(), "{verdict:?}");
    // The in-memory form's entry for `S` is the later, txid-only one, held
    // without its transaction: there the entries part (a raw copy here, a
    // txid-only entry there), while the proof words agree (no proof vouches
    // here, no bump index there) and so do the verdicts.
    let beef = Beef::from_binary(&bytes).unwrap();
    let entry = beef.find_txid(s_txid.parse().unwrap()).expect("held");
    assert!(
        entry.is_txid_only(),
        "the in-memory index keeps the later entry"
    );
    assert_eq!(entry.bump_index(), None, "the in-memory proof word");
    assert!(
        Beef::from_binary(&bytes).unwrap().verify_valid(false).valid,
        "the in-memory form agrees on the verdict"
    );
}

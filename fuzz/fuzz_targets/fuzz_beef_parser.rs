#![no_main]
#![allow(deprecated)]
use std::collections::HashMap;

use bsv_rs::transaction::beef_stream::{BeefIndex, Stop};
use bsv_rs::transaction::{
    verify_stream, verify_stream_structure, Beef, BeefStream, BeefTx, Cursor, Element, Headers,
    Kind, MerkleHash, MerklePath, MerklePathLeaf, Progress, StreamVerifier, Transaction, Txid,
    Verdict, BEEF_V1, BEEF_V2,
};
use libfuzzer_sys::fuzz_target;

#[path = "support/identity_law.rs"]
mod identity_law;
#[path = "support/parse_budget_law.rs"]
mod parse_budget_law;
#[path = "support/rows_law.rs"]
mod rows_law;
#[path = "support/stream_budget_law.rs"]
mod stream_budget_law;

/// A reader resumed from `cursor` over the bytes of `data` after it.
fn resumed_over(data: &[u8], cursor: Cursor) -> Option<StreamVerifier<&[u8], EveryRoot>> {
    let rest = data.get(usize::try_from(cursor.offset()).ok()?..)?;
    Some(StreamVerifier::resume(cursor, rest, EveryRoot))
}

/// Headers that carry every root, so a BUMP's root is never the refusal and
/// the reader walks on to the doors after it (the Lean's `Reason`s).
struct EveryRoot;

impl Headers for EveryRoot {
    fn carries(&self, _height: u64, _root: &[u8; 32]) -> bool {
        true
    }
}

/// The root of the leading BUMP at each height: the one root a chain
/// carries there, the rule the whole path reads from the BEEF alone.
fn leading_roots(data: &[u8]) -> HashMap<u64, [u8; 32]> {
    let mut roots = HashMap::new();
    for element in BeefStream::new(data) {
        match element {
            // A chain's heights: the in-memory height is a `u32`.
            Ok(Element::Bump(bump)) if u32::try_from(bump.block_height).is_ok() => {
                roots.entry(bump.block_height).or_insert(bump.root);
            }
            Ok(Element::Bump(_)) => {}
            _ => break,
        }
    }
    roots
}

fn display(hash: &[u8; 32]) -> String {
    let mut bytes = *hash;
    bytes.reverse();
    bsv_rs::primitives::to_hex(&bytes)
}

/// The kind and offset a parse refusal names, in the stream's words.
fn named(text: &str) -> Option<(u64, Kind)> {
    let rest = &text[text.find("invalid BEEF at byte ")? + "invalid BEEF at byte ".len()..];
    let (offset, reason) = rest.split_once(": ")?;
    let name: String = reason
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let kind = Kind::ALL
        .iter()
        .copied()
        .find(|k| format!("{k:?}") == name)?;
    Some((offset.parse().ok()?, kind))
}

/// The two entry points agree (bsv-rs#86; `tests/beef_two_readers_agree.rs`):
/// `Beef::from_binary` then `verify_structure`, and `verify_stream_structure`
/// under the leading roots, accept the same inputs with the same roots and
/// refuse the rest with the same kind, at the same offset when the parse
/// names one. No difference is stated: an input naming a parent held after
/// it is refused by both.
fn the_two_readers_agree(data: &[u8]) {
    let stream = verify_stream_structure(data, &leading_roots(data), None).expect("a slice reads");
    let parsed = Beef::from_binary(data);
    match (parsed, &stream) {
        (Err(e), Verdict::Invalid { offset, kind, .. }) => {
            let text = e.to_string();
            assert_eq!(
                named(&text),
                Some((*offset, *kind)),
                "the parse refuses as the stream: {text}; {stream:?}"
            );
        }
        (Err(e), _) => panic!("the parse refused what the stream accepts: {e}; {stream:?}"),
        (Ok(mut beef), _) => match (beef.verify_structure(), &stream) {
            (
                Ok(roots),
                Verdict::Valid {
                    roots: streamed, ..
                },
            ) => {
                let mut whole: Vec<(u64, String)> =
                    roots.into_iter().map(|(h, r)| (u64::from(h), r)).collect();
                let mut streamed: Vec<(u64, String)> =
                    streamed.iter().map(|(h, r)| (*h, display(r))).collect();
                whole.sort();
                streamed.sort();
                streamed.dedup();
                assert_eq!(whole, streamed, "the roots");
            }
            (Err(kind), Verdict::Invalid { kind: k, .. }) => {
                assert_eq!(kind, *k, "the structure refuses as the stream");
            }
            (answer, _) => panic!("the two readers disagree: {answer:?}; {stream:?}"),
        },
    }
}

/// The two readers answer alike whether the last-written transaction is
/// spent (bsv-rs#1296): on bytes both accept, the structure-only streaming
/// reader's `last_entry_spend` at its verdict equals the whole-buffer
/// reader's, read before any sort.
fn the_readers_agree_on_the_last_entry(data: &[u8]) {
    let mut reader = StreamVerifier::structure_only(data, leading_roots(data), None);
    let verdict = loop {
        match reader.step().expect("a slice reads") {
            Progress::Verdict(v) => break v,
            Progress::Stepped => {}
        }
    };
    if !matches!(verdict, Verdict::Valid { .. }) {
        return;
    }
    let Ok(beef) = Beef::from_binary(data) else {
        return;
    };
    let whole = beef.last_entry_spend();
    if beef.clone().verify_structure().is_err() {
        return;
    }
    assert_eq!(
        reader.last_entry_spend(),
        whole,
        "the readers part on the last entry's spend"
    );
}

/// `merge_beef`'s verdict from its pre-pass is the literal round trip's
/// (#621, after #817): the oracle (`Beef::merge_snapshot_oracle`, built
/// under the `internal-test-doors` feature this crate turns on, #869's
/// second fold) refuses in the same words, and after an `Ok`
/// the target merged from the source writes the bytes of the target merged
/// from the oracle's snapshot.
fn the_pre_pass_is_the_round_trip(source: &Beef) {
    let oracle = source.merge_snapshot_oracle();
    let mut merged = Beef::new();
    let ours = merged.merge_beef(source);
    match (ours, oracle) {
        (Ok(()), Ok(snapshot)) => {
            let mut by_snapshot = Beef::new();
            by_snapshot
                .merge_beef(&snapshot)
                .expect("the snapshot read back merges");
            assert_eq!(
                merged.to_binary().expect("a merged BEEF writes"),
                by_snapshot.to_binary().expect("a merged BEEF writes"),
                "the merged bytes are the snapshot's (#621)"
            );
        }
        (Err(ours), Err(oracle)) => assert_eq!(ours, oracle, "the refusal (#621)"),
        (ours, oracle) => panic!(
            "the pre-pass {ours:?} where the round trip {:?} (#621)",
            oracle.map(drop)
        ),
    }
}

/// `Beef::merge_beefs` (the key-value store's token merge, reached through its
/// door `merge_beefs_for_fuzz` under the `internal-test-doors` feature) answers
/// as a loop of `merge_beef` over the same sources (#1165): the same refusal,
/// and the same bytes after it, whether it folds a block's proofs in one pass
/// or falls back to the loop.
fn the_batch_merge_is_the_loop(sources: &[Beef]) {
    let (mut batch, answer) = Beef::merge_beefs_for_fuzz(sources);
    let mut fold = Beef::new();
    let expected = sources.iter().try_for_each(|src| fold.merge_beef(src));
    assert_eq!(answer, expected, "merge_beefs answers as the loop (#1165)");
    assert_eq!(
        batch.to_binary(),
        fold.to_binary(),
        "merge_beefs writes the loop's bytes (#1165)"
    );
}

/// A copy of `beef` with its rows changed by hand, through the test door
/// (`Beef::with_rows_for_test`, the `internal-test-doors` feature; #843b: a
/// write of the public `txs` and `bumps` until then): a state no public
/// door builds.
fn with_rows(beef: &Beef, change: impl FnOnce(&mut Vec<BeefTx>, &mut Vec<MerklePath>)) -> Beef {
    let (mut txs, mut bumps) = (beef.txs().to_vec(), beef.bumps().to_vec());
    change(&mut txs, &mut bumps);
    let mut state = Beef::with_rows_for_test(beef.version, txs, bumps);
    state.atomic_txid = beef.atomic_txid;
    state
}

/// The states a source can be put in, chosen by the input's bytes: a BUMP
/// the reader refuses (no levels, an empty level 0, 65 levels, a second
/// leaf at an offset, an offset outside the tree, a duplicate at an even
/// offset, a leaf removed), each edited through `edit_bump`; a BUMP of a
/// held height with another root ahead of a refused one (the test door); a
/// bad version word; a txid-only entry of a txid from the input's bytes,
/// under the BEEF's word and under the other one (until #843b a txid-only
/// entry of a text of 62 digits, a state no door builds since the txid is a
/// `Txid`: the writers' refusal of a txid-only entry outside V2 is the one
/// this pair reaches); an entry edited through `edit_tx` (the deprecated
/// `tx_mut` until #843b); a parsed entry whose cached bytes are a held
/// transaction twice (#621's fold: the state `Transaction::from_binary` of
/// such a buffer left until #840, built since through
/// `Transaction::with_cached_bytes_for_test`; put in by `merge_transaction`
/// and by the test door); and an output of 2^53 satoshis or more in an
/// entry edited through `edit_tx`, merged by `merge_transaction` and put in
/// through the test door, never hashed (#844).
fn hand_states(beef: &Beef, data: &[u8]) -> Vec<Beef> {
    let pick = |i: usize| data.get(i).copied().unwrap_or(0) as usize;
    let mut states = Vec::new();
    let n = beef.bumps().len();
    if n > 0 {
        let at = pick(0) % n;
        for k in 0..7 {
            let mut b = beef.clone();
            let _ = b.edit_bump(at, |bump| {
                let path = &mut bump.path;
                match k {
                    0 => path.clear(),
                    1 => {
                        if let Some(level) = path.first_mut() {
                            level.clear();
                        }
                    }
                    2 => path.resize_with(65, Vec::new),
                    3 => {
                        let level = pick(1) % path.len().max(1);
                        if let Some(leaves) = path.get_mut(level) {
                            if let Some(leaf) = leaves.first().cloned() {
                                leaves.push(leaf);
                            }
                        }
                    }
                    4 => {
                        if let Some(leaf) = path.first_mut().and_then(|l| l.last_mut()) {
                            leaf.offset = u64::MAX >> (pick(2) % 64);
                        }
                    }
                    5 => {
                        if let Some(level) = path.first_mut() {
                            level.push(MerklePathLeaf::new_duplicate((pick(3) as u64) * 2));
                        }
                    }
                    _ => {
                        let height = pick(4) % path.len().max(1);
                        if let Some(level) = path.get_mut(height) {
                            if !level.is_empty() {
                                let i = pick(5) % level.len();
                                level.remove(i);
                            }
                        }
                    }
                }
            });
            states.push(b);
        }
        let mut other = beef.bumps()[at].clone();
        if let Some(leaf) = other
            .path
            .first_mut()
            .and_then(|l| l.iter_mut().find(|l| !l.is_duplicate()))
        {
            // Another hash at the leaf, its form (a txid or a hash) kept.
            *leaf = if leaf.is_txid() {
                MerklePathLeaf::new_txid(leaf.offset, Txid::from_wire_bytes([0x11; 32]))
            } else {
                MerklePathLeaf::new(leaf.offset, MerkleHash::from_wire_bytes([0x11; 32]))
            };
        }
        let mut broken = beef.bumps()[at].clone();
        broken.path.clear();
        states.push(with_rows(beef, |_, bumps| {
            bumps.push(other);
            bumps.push(broken);
        }));
    }
    let mut b = beef.clone();
    b.version = 0xEFBE_0003;
    states.push(b);
    // A txid-only entry of a txid from the input's bytes (wire order), under
    // the BEEF's word and under the other of V1 and V2.
    let mut wire = [0u8; 32];
    for (i, byte) in wire.iter_mut().enumerate() {
        *byte = pick(8 + i) as u8;
    }
    let mut b = beef.clone();
    b.merge_txid_only(Txid::from_wire_bytes(wire));
    let mut other_word = b.clone();
    other_word.version = if b.version == BEEF_V2 {
        BEEF_V1
    } else {
        BEEF_V2
    };
    states.push(b);
    states.push(other_word);
    let mut b = beef.clone();
    let editable = b.txs().iter().find(|t| !t.is_txid_only()).map(BeefTx::txid);
    if let Some(txid) = editable {
        if b.edit_tx(txid, |tx| tx.set_lock_time(tx.lock_time() ^ 1))
            .is_ok()
        {
            states.push(b);
        }
    }
    if let Some(raw) = beef
        .txs()
        .iter()
        .find_map(|t| t.raw_tx().map(<[u8]>::to_vec))
    {
        // A parsed entry caching a transaction and more (#621's fold): the
        // state `Transaction::from_binary` left on a doubled buffer until
        // #840, built through the test door of the cache since no public
        // door reaches it.
        let doubled = [raw.as_slice(), raw.as_slice()].concat();
        for door in 0..2 {
            let tx = Transaction::from_binary(&raw)
                .expect("a raw entry the reader collected is one transaction")
                .with_cached_bytes_for_test(doubled.clone());
            if door == 0 {
                let mut b = beef.clone();
                b.merge_transaction(tx);
                states.push(b);
            } else {
                states.push(with_rows(beef, |txs, _| {
                    txs.push(BeefTx::from_tx(tx, None))
                }));
            }
        }
    }
    // An output of 2^53 satoshis or more (#844), its amount from the input's
    // bytes: a read entry edited through `edit_tx`, and a transaction built
    // by hand merged as a parsed entry and put in by the test door.
    let amount = (1u64 << 53) + (pick(6) as u64) * (pick(7) as u64 + 1);
    let mut b = beef.clone();
    let edited = b
        .txs()
        .iter()
        .find(|t| t.tx().is_some_and(|tx| !tx.outputs().is_empty()))
        .map(BeefTx::txid);
    if let Some(txid) = edited {
        if b.edit_tx(txid, |tx| tx.outputs_mut()[0].satoshis = Some(amount))
            .is_ok()
        {
            states.push(b);
        }
    }
    if let Some(tx) = beef.txs().iter().find_map(|t| t.tx()) {
        let mut outputs = tx.outputs().to_vec();
        outputs.push(bsv_rs::transaction::TransactionOutput::new(
            amount,
            bsv_rs::script::LockingScript::new(),
        ));
        let by_hand =
            Transaction::with_params(tx.version(), tx.inputs().to_vec(), outputs, tx.lock_time());
        let mut b = beef.clone();
        b.merge_transaction(by_hand.clone());
        states.push(b);
        states.push(with_rows(beef, |txs, _| {
            txs.push(BeefTx::from_tx(by_hand, None))
        }));
    }
    states
}

/// Every element the decoder yields agrees with itself (#1033): the index's
/// public `fold`, which works a BUMP's root, a transaction's txid and its
/// body out again, never refuses one as `ElementDisagrees`.
fn every_decoded_element_agrees_with_itself(data: &[u8]) {
    let mut index = BeefIndex::structure_only();
    for element in BeefStream::new(data) {
        let Ok(element) = element else { break };
        match index.fold(&element, &EveryRoot) {
            Err(Stop::Invalid(refusal)) => {
                assert_ne!(
                    refusal.kind(),
                    Kind::ElementDisagrees,
                    "a decoded element disagrees with itself at {}",
                    refusal.offset
                );
                break;
            }
            Err(_) => break,
            Ok(()) => {}
        }
    }
}

/// #1033: an element changed by hand (a BUMP's levels cut or reversed, its
/// root or an offset changed; a transaction's raw bytes cut, grown or
/// extended, its txid hashed again or left) never panics the public `fold`.
/// The last byte chooses the change; the bytes are the BEEF. The answer is
/// not read: a change may leave an element that agrees with itself.
fn an_edited_element_never_panics_the_fold(data: &[u8]) {
    let Some(&choice) = data.last() else {
        return;
    };
    let mut index = BeefIndex::structure_only();
    for element in BeefStream::new(data) {
        let Ok(mut element) = element else { break };
        match &mut element {
            Element::Bump(bump) => match choice % 5 {
                0 => {
                    let keep = bump.levels.len() / 2;
                    bump.levels.truncate(keep);
                }
                1 => bump.levels.reverse(),
                2 => bump.root[0] ^= 1,
                3 => {
                    for leaf in bump.levels.iter_mut().flatten() {
                        leaf.offset = leaf.offset.wrapping_add(u64::from(choice));
                    }
                }
                _ => bump.offset = u64::MAX - u64::from(choice),
            },
            Element::Tx {
                txid, body, offset, ..
            } => {
                match choice % 4 {
                    0 => {
                        let keep = body.raw.len() / 2;
                        body.raw.truncate(keep);
                    }
                    1 => body.raw.push(choice),
                    2 => body.raw.extend_from_slice(data),
                    _ => *offset = u64::MAX - u64::from(choice),
                }
                if choice & 0x80 != 0 {
                    *txid = bsv_rs::primitives::sha256d(&body.raw);
                }
            }
            Element::TxidOnly { offset, .. } => *offset = offset.wrapping_add(u64::from(choice)),
        }
        let _ = index.fold(&element, &EveryRoot);
    }
}

fuzz_target!(|data: &[u8]| {
    // The proportional parse budget's law (#1293).
    parse_budget_law::beef(data);
    the_two_readers_agree(data);
    the_readers_agree_on_the_last_entry(data);
    every_decoded_element_agrees_with_itself(data);
    an_edited_element_never_panics_the_fold(data);

    // The streaming reader gives a verdict on any bytes and never panics;
    // with no header it accepts no BUMP.
    let headers: HashMap<u64, [u8; 32]> = HashMap::new();
    if let Ok(Verdict::Valid { roots, .. }) = verify_stream_structure(data, &headers, None) {
        assert!(roots.is_empty(), "a root was accepted with no header");
    }
    let structure = verify_stream_structure(data, EveryRoot, None).expect("a slice reads");
    let spends = verify_stream(data, EveryRoot, None).expect("a slice reads");

    // The caller's memory budget (#91), a small one drawn from the bytes: it
    // moves no verdict but to the reader's decline, on either reader and at
    // the element door.
    let budget = stream_budget_law::drawn_from(data);
    let bounded = StreamVerifier::structure_only(data, EveryRoot, None)
        .with_stream_memory_budget(budget.clone())
        .run()
        .expect("a slice reads");
    stream_budget_law::holds(&structure, &bounded, &budget);
    let bounded = StreamVerifier::new(data, EveryRoot, None)
        .with_stream_memory_budget(budget.clone())
        .run()
        .expect("a slice reads");
    stream_budget_law::holds(&spends, &bounded, &budget);
    stream_budget_law::holds_for_the_elements(data, &budget);
    // The same budget set mid-reading, and the cursor a decline leaves resumed.
    stream_budget_law::holds_at_every_moment(
        data,
        &spends,
        &budget,
        || StreamVerifier::new(data, EveryRoot, None),
        |cursor| resumed_over(data, cursor),
    );
    stream_budget_law::holds_at_every_moment(
        data,
        &structure,
        &budget,
        || StreamVerifier::structure_only(data, EveryRoot, None),
        |cursor| resumed_over(data, cursor),
    );
    // A reader of two passes, and one resumed from its cursor.
    if let Ok(referenced) = bsv_rs::transaction::referenced_outpoints(data) {
        let two_pass = || StreamVerifier::retaining(data, EveryRoot, None, referenced.clone());
        let plain = two_pass().run().expect("a slice reads");
        stream_budget_law::holds_at_every_moment(data, &plain, &budget, two_pass, |cursor| {
            resumed_over(data, cursor)
        });
    }

    // Fuzz the BEEF parse and every walk over it - none may panic
    let Ok(mut beef) = Beef::from_binary(data) else {
        return;
    };

    // #817: every BEEF the parse returns writes `Ok`, an `Ok` write reads
    // back to the same entries and BUMPs and is a fixed point, and so the
    // BEEF merges (`merge_beef`'s verdict is that round trip).
    let written = beef
        .to_binary()
        .expect("a BEEF the parse returned is refused by the writer (#817)");
    let mut back = Beef::from_binary(&written).expect("an Ok write does not read back (#817)");
    assert_eq!(back.txs().len(), beef.txs().len(), "the entries read back");
    assert_eq!(
        back.bumps().len(),
        beef.bumps().len(),
        "the BUMPs read back"
    );
    assert_eq!(
        back.to_binary().expect("the read-back BEEF writes"),
        written,
        "a write of the read-back BEEF is the same bytes"
    );
    Beef::new()
        .merge_beef(&beef)
        .expect("a BEEF the parse returned merges (#817)");
    the_pre_pass_is_the_round_trip(&beef);
    the_batch_merge_is_the_loop(&[beef.clone(), beef.clone()]);
    for state in hand_states(&beef, data) {
        the_pre_pass_is_the_round_trip(&state);
        the_batch_merge_is_the_loop(&[beef.clone(), state.clone(), beef.clone()]);
    }

    // #843's law over every copy the BEEF stores, merged or not (#869's
    // second fold).
    identity_law::beef_copies_keep_the_law(&beef);

    // #843b's law under edits through the public doors, chosen by the
    // input's bytes: the index and every entry's BUMP position are the
    // rows' after each.
    rows_law::edits_keep_the_rows_law(&beef, data);

    // Link every subject (the iterative walk), serialize, clone and drop it
    let txids: Vec<Txid> = beef.txs().iter().map(|t| t.txid()).collect();
    for txid in &txids {
        let found = beef.find_atomic_transaction(*txid);
        assert!(
            !matches!(found, Err(ref e) if !matches!(e, bsv_rs::Error::BeefResourceLimit(_))),
            "find_atomic_transaction refuses only by the link bound: {:?}",
            found.as_ref().map(|tx| tx.as_ref().map(|t| t.id()))
        );
        if let Ok(Some(tx)) = found {
            let _ = tx.to_beef(true);
            let _ = tx.to_atomic_beef(true);
            let copy = tx.clone();
            drop(tx);
            // #843's law on the linked transaction under edits the input
            // chooses, its linked sources included (#869's fold).
            identity_law::edits_keep_the_law(copy, data);
        }
    }

    // Sort, validate and round-trip
    let _ = beef.verify_valid(true);
    if let Ok(bytes) = beef.to_binary() {
        Beef::from_binary(&bytes).expect("an Ok write does not read back (#817)");
    }
    // The writer's order (BRC-62): a transaction read from a BEEF carries
    // its linked sources, and the BEEF its door writes ends with it — the
    // no-txid read of those bytes takes the same transaction back; the atomic
    // door's closure ends with the subject (the sorted closure, the subject
    // moved last; 0.8.8's fold), so the same read of them takes it too.
    if let Ok(tx) = Transaction::from_beef(data, None) {
        let id = tx.id();
        if let Ok(bytes) = tx.to_beef(true) {
            assert_eq!(
                Transaction::from_beef(&bytes, None).map(|t| t.id()),
                Ok(id.clone()),
                "the transaction door's BEEF ends with the transaction"
            );
        }
        if let Ok(bytes) = tx.to_atomic_beef(true) {
            assert_eq!(
                Transaction::from_beef(&bytes, None).map(|t| t.id()),
                Ok(id.clone()),
                "the atomic door's BEEF ends with the transaction"
            );
            assert_eq!(
                Beef::from_binary(&bytes).map(|b| b.txs().last().map(|t| t.id())),
                Ok(Some(id)),
                "the atomic door's closure ends with the transaction"
            );
        }
    }
    let _ = Transaction::from_atomic_beef(data);
});

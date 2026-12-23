#![cfg(test)]
//! #1793: the walk is the truth; a kept floor is read only on a state a
//! straight reading reaches. A cursor whose unproven entry names a parent
//! that is absent or txid-only, or whose edges close a cycle, and a BUMP
//! folded while entries stand, turn the kept floors off, and each floor is
//! then the walk's. The witnesses are era-sensitive (an `OP_2MUL` coin spent
//! in the Chronicle era: its verdict is the floor's), the sequences compare
//! every floor the index reads with the walk run fresh, and the steps of the
//! floor code ([`floor_steps`]) are bounded by the entries and edges.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use super::door::Boxed;
use super::proven_floor_1793_tests::{any_root, atomic, chain, graph, proven, spend, Seeded};
use super::spends::floor_steps;
use super::*;
use crate::block::ChainParams;
use crate::primitives::saturating_usize;
use crate::script::{LockingScript, NotJudgedCause, UnlockingScript};
use crate::transaction::{
    Beef, MerklePath, Transaction, TransactionInput, TransactionOutput, Txid,
};

/// Disabled before Chronicle, enabled after: its verdict is its era's.
const OP_2MUL: &str = "8d";

/// Every root carried, the mining tip at Chronicle's height: a spend is
/// judged in the Chronicle era, and a coin whose floor is below it straddles.
struct AtChronicle;

impl Headers for AtChronicle {
    fn carries(&self, _: u64, _: &Hash32) -> bool {
        true
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        Some(ChainTip::new(ChainParams::mainnet().chronicle_height, 0))
    }
}

/// A height after Genesis and before Chronicle.
fn low() -> u32 {
    ChainParams::mainnet().genesis_height + 1_000
}

/// A height after Chronicle.
fn high() -> u32 {
    ChainParams::mainnet().chronicle_height + 10
}

fn h(tx: &Transaction) -> Hash32 {
    *tx.txid().as_wire_bytes()
}

/// A 64-byte transaction spending `parent`'s output 0, a BUMP at `height`
/// carrying it: read raw, its path is set aside (CVE-2017-12842) and it
/// proves no height; as a txid-only entry it is proven at `height`.
fn sixty_four(parent: &Transaction, height: u32) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent.clone(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    // OP_NOP OP_NOP OP_NOP OP_TRUE: four bytes make the transaction 64.
    tx.add_output(TransactionOutput::new(
        900_000,
        LockingScript::from_hex("61616151").unwrap(),
    ))
    .unwrap();
    assert_eq!(tx.to_binary().len(), 64);
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

/// The coin in question (an `OP_2MUL` output over `parent`'s output 0) and
/// the subject spending it with `OP_2`: valid in the Chronicle era, refused
/// before it, so the coin's verdict is settled only by a floor at or after
/// Chronicle.
fn coin_and_subject(parent: &Transaction) -> (Transaction, Transaction) {
    let mut coin = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent.clone(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    coin.add_input(input).unwrap();
    coin.add_output(TransactionOutput::new(
        800_000,
        LockingScript::from_hex(OP_2MUL).unwrap(),
    ))
    .unwrap();
    let mut subject = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(coin.clone(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("52").unwrap());
    subject.add_input(input).unwrap();
    subject
        .add_output(TransactionOutput::new(
            700_000,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    (coin, subject)
}

/// `bytes` (a BEEF of BUMPs then raw transactions) with a second copy of
/// `repeat`'s record written before `before`'s, the count raised by one.
fn with_repeat(bytes: &[u8], repeat: &Hash32, before: &Hash32) -> Vec<u8> {
    let elements: Vec<Element> = BeefStream::new(bytes).map(Result::unwrap).collect();
    let end = |e: &Element| match e {
        Element::Bump(b) => saturating_usize(b.offset + b.wire_len),
        Element::Tx { offset, body, .. } => saturating_usize(*offset) + body.raw.len(),
        Element::TxidOnly { .. } => panic!("no txid-only entry here"),
    };
    let first = elements
        .iter()
        .position(|e| matches!(e, Element::Tx { .. }))
        .unwrap();
    let count_at = end(&elements[first - 1]);
    let start = |i: usize| {
        if i == first {
            count_at + 1
        } else {
            end(&elements[i - 1])
        }
    };
    let at = |txid: &Hash32| {
        elements
            .iter()
            .position(|e| matches!(e, Element::Tx { txid: t, .. } if t == txid))
            .unwrap()
    };
    let r = at(repeat);
    let record = &bytes[start(r)..end(&elements[r])];
    let insert = start(at(before));
    assert!(bytes[count_at] < 0xfc);
    let mut out = bytes[..count_at].to_vec();
    out.push(bytes[count_at] + 1);
    out.extend_from_slice(&bytes[count_at + 1..insert]);
    out.extend_from_slice(record);
    out.extend_from_slice(&bytes[insert..]);
    out
}

fn reader(bytes: &[u8], subject: Hash32) -> StreamVerifier<&[u8], AtChronicle> {
    StreamVerifier::new(bytes, AtChronicle, Some(subject)).with_chain_params(ChainParams::mainnet())
}

fn run<R: std::io::Read>(mut reader: StreamVerifier<R, AtChronicle>) -> Verdict {
    loop {
        if let Progress::Verdict(v) = reader.step().unwrap() {
            return v;
        }
    }
}

/// A straight reading of `bytes` stepped until `txid`'s raw entry stands.
fn stepped_to<'b>(
    bytes: &'b [u8],
    subject: Hash32,
    txid: &Hash32,
) -> StreamVerifier<&'b [u8], AtChronicle> {
    let mut r = reader(bytes, subject);
    while !r.judge.index.txs.get(txid).is_some_and(|e| e.raw) {
        assert!(!matches!(r.step().unwrap(), Progress::Verdict(_)));
    }
    r
}

/// `cursor` written, read back (the floors found again from what it holds)
/// and resumed over the rest of `bytes`: its verdict.
fn resumed_verdict(cursor: &Cursor, bytes: &[u8]) -> Verdict {
    let back = Cursor::from_binary(&cursor.to_binary()).unwrap();
    let at = saturating_usize(back.offset());
    run(StreamVerifier::resume(back, &bytes[at..], AtChronicle)
        .with_chain_params(ChainParams::mainnet()))
}

fn unsettled(v: &Verdict) -> bool {
    matches!(
        v,
        Verdict::NotJudged {
            cause: NotJudgedCause::CoinEraUnsettled { .. },
            ..
        }
    )
}

/// A BUMP at `height` carrying `txid`, as the stream yields it.
fn bump_proving(txid: &Hash32, height: u32) -> Bump {
    let mut beef = Beef::new();
    beef.merge_bump(MerklePath::from_coinbase_txid(
        Txid::from_wire_bytes(*txid),
        height,
    ));
    let bytes = beef.to_binary().unwrap();
    BeefStream::new(&bytes[..])
        .find_map(|e| match e.unwrap() {
            Element::Bump(b) => Some(b),
            _ => None,
        })
        .unwrap()
}

/// The witness of a stale floor: a proven parent `p0` before
/// Chronicle, the 64-byte `t64` over it (carried by a BUMP after Chronicle),
/// the coin over `t64` and the subject; the BEEF carries `t64`'s record again
/// before the subject. A straight reading sets `t64`'s path aside, so the
/// coin's floor is `p0`'s and its eras disagree.
fn sixty_four_witness(salt: u8) -> (Vec<u8>, Hash32, Transaction, Transaction, Transaction) {
    let p0 = proven(low(), salt, 1);
    let t64 = sixty_four(&p0, high());
    let (coin, subject) = coin_and_subject(&t64);
    let (plain, sid) = atomic(&subject);
    let bytes = with_repeat(&plain, &h(&t64), &sid);
    (bytes, sid, p0, t64, coin)
}

/// The cursor after the coin of [`sixty_four_witness`], `t64`'s entry made
/// txid-only (`absent`: taken away) and `p0`'s output back, so the repeat of
/// `t64` is read raw again after the resume.
fn crafted_before_the_repeat(
    bytes: &[u8],
    sid: Hash32,
    p0: &Transaction,
    t64: &Transaction,
    coin: &Transaction,
    absent: bool,
) -> Cursor {
    let mut cursor = stepped_to(bytes, sid, &h(coin)).cursor();
    if absent {
        cursor.index.txs.remove(&h(t64));
    } else {
        let e = cursor.index.txs.get_mut(&h(t64)).unwrap();
        e.raw = false;
        e.prevs = Boxed::empty();
        e.outputs = None;
        e.live = 0;
        e.proof_set_aside = false;
    }
    let p = cursor.index.txs.get_mut(&h(p0)).unwrap();
    let kept = Retained {
        satoshis: 1_000_000,
        script: vec![0x51].into(),
    };
    p.outputs = Some(vec![Some(kept)].into());
    p.live = 1;
    cursor
}

#[test]
fn a_resumed_unproven_entry_naming_a_txid_only_parent_is_judged_by_the_walks_floor_1793() {
    let (bytes, sid, p0, t64, coin) = sixty_four_witness(0xd1);
    let straight = run(reader(&bytes, sid));
    assert!(unsettled(&straight), "{straight:?}");
    let cursor = crafted_before_the_repeat(&bytes, sid, &p0, &t64, &coin, false);
    // The kept floor would be t64's BUMP (after Chronicle): Valid. The walk,
    // once t64 stands raw and set aside, reads p0's (before it): unsettled.
    let resumed = resumed_verdict(&cursor, &bytes);
    assert!(unsettled(&resumed), "{resumed:?}");
}

#[test]
fn a_resumed_unproven_entry_naming_an_absent_parent_is_judged_by_the_walks_floor_1793() {
    let (bytes, sid, p0, t64, coin) = sixty_four_witness(0xd2);
    let cursor = crafted_before_the_repeat(&bytes, sid, &p0, &t64, &coin, true);
    let resumed = resumed_verdict(&cursor, &bytes);
    assert!(unsettled(&resumed), "{resumed:?}");
}

#[test]
fn a_bump_folded_after_entries_stand_is_read_by_the_walk_1793() {
    // An unproven parent over a proven one before Chronicle: the coin's
    // floor is before Chronicle and its eras disagree.
    let p0 = proven(low(), 0xd3, 1);
    let u = spend(&[(p0, 0)], 1);
    let (coin, subject) = coin_and_subject(&u);
    let (bytes, sid) = atomic(&subject);
    assert!(unsettled(&run(reader(&bytes, sid))));
    // A BUMP after Chronicle carrying the unproven parent, folded while the
    // coin stands: the walk's floor is the BUMP's, so the era settles.
    let mut r = stepped_to(&bytes, sid, &h(&coin));
    r.judge
        .index
        .fold_bump(&bump_proving(&h(&u), high()), true)
        .unwrap();
    assert_eq!(r.judge.index.floors_against_walk().1, 0);
    let verdict = run(r);
    assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
}

/// A proven root after Chronicle, `n` unproven links over it, the coin and
/// the subject; and the cursor after the coin with every link's edges both
/// ways and the last naming the opening one: a ring of `n`.
fn ring(n: usize) -> (Vec<u8>, Cursor, usize) {
    let mut links = vec![proven(high(), 0xd4, 1)];
    for _ in 0..n {
        let next = spend(&[(links.last().unwrap().clone(), 0)], 1);
        links.push(next);
    }
    let (coin, subject) = coin_and_subject(links.last().unwrap());
    let (bytes, sid) = atomic(&subject);
    let mut cursor = stepped_to(&bytes, sid, &h(&coin)).cursor();
    let ids: Vec<Hash32> = links[1..].iter().map(h).collect();
    for (i, id) in ids.iter().enumerate() {
        let next = ids[(i + 1) % ids.len()];
        let e = cursor.index.txs.get_mut(id).unwrap();
        let mut prevs = e.prevs.to_vec();
        prevs.push(next);
        e.prevs = prevs.into();
    }
    (bytes, cursor, n)
}

/// The reading of `bytes` from `cursor` under `limit` on the index: its
/// verdict, and the most the index held at once in the steps read.
fn bounded(cursor: &Cursor, bytes: &[u8], limit: Option<u64>) -> (Verdict, u64) {
    let at = saturating_usize(cursor.offset());
    let mut r = StreamVerifier::resume(cursor.clone(), &bytes[at..], AtChronicle)
        .with_chain_params(ChainParams::mainnet())
        .with_stream_memory_budget(StreamMemoryBudget::new().with_index_bytes(limit));
    let mut most = 0;
    loop {
        let step = r.step().unwrap();
        most = most.max(r.index().held_peak_bytes());
        if let Progress::Verdict(v) = step {
            return (v, most);
        }
    }
}

// The third part of the index bound's contract (#91): the walk's two lists are
// a spend check's own. Its room is bounded by the edges the index holds, and it
// moves no decline: a reader whose floors are off declines where one that keeps
// them does, with the same fields, under every bound down to nothing.
#[test]
fn the_floor_walks_lists_are_bounded_by_the_edges_and_move_no_decline_91() {
    for n in [3, 40, 400] {
        let (bytes, ringed, _) = ring(n);
        let ringed = Cursor::from_binary(&ringed.to_binary()).unwrap();
        assert!(!ringed.index.floors_kept);
        let edges: usize = ringed.index.txs.values().map(|e| e.prevs.len()).sum();
        for txid in ringed.index.txs.keys() {
            // A step is a place taken off the list or an edge read, and a place
            // is put on it by an edge read alone, the start aside: so at most
            // twice the edges and one say each list holds at most one an edge
            // and one more.
            let before = floor_steps();
            ringed.index.proven_floor(txid);
            let steps = floor_steps() - before;
            assert!(
                steps <= 2 * edges as u64 + 1,
                "{steps} steps, {edges} edges"
            );
        }

        let sid = h_of_the_last(&bytes);
        let coin = ringed.index.txs.iter().max_by_key(|(_, e)| e.at).unwrap().0;
        let kept = stepped_to(&bytes, sid, coin).cursor();
        assert!(kept.index.floors_kept);
        let mut off = kept.clone();
        off.index.floors_off();
        for (cursor, twin) in [(&kept, &off), (&ringed, &ringed)] {
            let (whole, most) = bounded(cursor, &bytes, None);
            assert!(matches!(whole, Verdict::Valid { .. }), "{whole:?}");
            assert_eq!(bounded(twin, &bytes, Some(most)).0, whole);
            for limit in (0..16).map(|part| (most - 1) / 15 * part).chain([most - 1]) {
                let (declined, _) = bounded(cursor, &bytes, Some(limit));
                assert!(declined.is_decline(), "{limit} of {most}: {declined:?}");
                assert_eq!(bounded(twin, &bytes, Some(limit)).0, declined);
            }
        }
    }
}

/// The txid of the last transaction of `bytes`: the subject.
fn h_of_the_last(bytes: &[u8]) -> Hash32 {
    match BeefStream::new(bytes).last() {
        Some(Ok(Element::Tx { txid, .. })) => txid,
        other => panic!("no transaction last: {other:?}"),
    }
}

/// The entries and edges of `index`.
fn size(index: &BeefIndex) -> u64 {
    let edges: usize = index.txs.values().map(|e| e.prevs.len()).sum();
    (index.txs.len() + edges) as u64
}

/// The floor code's steps to read `cursor` back, and the entries and edges
/// read.
fn read_steps(cursor: &Cursor) -> (u64, u64, Cursor) {
    let bytes = cursor.to_binary();
    let before = floor_steps();
    let back = Cursor::from_binary(&bytes).unwrap();
    (floor_steps() - before, size(&back.index), back)
}

#[test]
fn a_ring_cursor_is_read_in_linear_steps_and_judged_by_the_walk_1793() {
    let (bytes, cursor, n) = ring(400);
    let (steps, read, _) = read_steps(&cursor);
    assert!(read > 3 * n as u64);
    assert!(
        steps <= 4 * read,
        "{steps} steps over {read} entries and edges"
    );
    // The floor is the proven root's (after Chronicle): the era settles.
    let verdict = resumed_verdict(&cursor, &bytes);
    assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
}

#[test]
fn every_cursor_shape_is_read_in_linear_steps_1793() {
    let (bytes, sid, p0, t64, coin) = sixty_four_witness(0xd5);
    let mut shapes = vec![
        ("writer's own", stepped_to(&bytes, sid, &h(&coin)).cursor()),
        (
            "txid-only parent",
            crafted_before_the_repeat(&bytes, sid, &p0, &t64, &coin, false),
        ),
        (
            "absent parent",
            crafted_before_the_repeat(&bytes, sid, &p0, &t64, &coin, true),
        ),
        ("ring", ring(200).1),
    ];
    // A raw parent written after its child (harmless: a raw entry is final).
    let mut inverted = stepped_to(&bytes, sid, &h(&coin)).cursor();
    inverted.index.txs.get_mut(&h(&t64)).unwrap().at = u64::MAX / 2;
    shapes.push(("parent after child", inverted));
    // A self-edge.
    let mut own = stepped_to(&bytes, sid, &h(&coin)).cursor();
    let e = own.index.txs.get_mut(&h(&coin)).unwrap();
    e.prevs = vec![e.prevs[0], h(&coin)].into();
    shapes.push(("self-edge", own));
    for (name, cursor) in shapes {
        let (steps, read, _) = read_steps(&cursor);
        eprintln!("cursor read, {name}: {steps} steps over {read} entries and edges");
        assert!(steps <= 4 * read + 4, "{name}: {steps} steps over {read}");
    }
}

#[test]
fn a_straight_reading_and_every_resume_take_linear_steps_1793() {
    for n in [64usize, 256] {
        let (bytes, subject) = atomic(&chain(n));
        let before = floor_steps();
        let mut r = StreamVerifier::new(&bytes[..], any_root(), Some(subject))
            .with_chain_params(ChainParams::mainnet());
        let verdict = loop {
            if let Progress::Verdict(v) = r.step().unwrap() {
                break v;
            }
        };
        assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
        let steps = floor_steps() - before;
        let read = size(r.index());
        eprintln!("straight reading of {n} links: {steps} steps over {read} entries and edges");
        assert!(
            steps <= 8 * read,
            "a straight reading of {n}: {steps} steps over {read}"
        );
        // A resume of the writer's own cursor at every element.
        let mut r = StreamVerifier::new(&bytes[..], any_root(), Some(subject))
            .with_chain_params(ChainParams::mainnet());
        let mut resumes = 0;
        loop {
            let (steps, read, back) = read_steps(&r.cursor());
            assert!(steps <= 4 * read + 4, "a resume: {steps} steps over {read}");
            let at = saturating_usize(back.offset());
            r = StreamVerifier::resume(back, &bytes[at..], any_root())
                .with_chain_params(ChainParams::mainnet());
            resumes += 1;
            if let Progress::Verdict(v) = r.step().unwrap() {
                assert_eq!(v, verdict);
                break;
            }
        }
        assert!(resumes > n);
    }
}

/// One crafted change of `index` of a shape no straight reading reaches (a
/// cycle, an edge to an absent txid, a parent made txid-only, a parent
/// written after its child); `false` when the index has nothing to craft.
fn craft(index: &mut BeefIndex, rng: &mut Seeded) -> bool {
    let mut unproven: Vec<Hash32> = index
        .txs
        .iter()
        .filter(|(t, e)| e.raw && index.proven_source_height(t).is_none() && !e.prevs.is_empty())
        .map(|(t, _)| *t)
        .collect();
    unproven.sort_unstable();
    if unproven.is_empty() {
        return false;
    }
    let a = unproven[rng.below(unproven.len())];
    let push = |index: &mut BeefIndex, prev: Hash32| {
        let e = index.txs.get_mut(&a).unwrap();
        let mut prevs = e.prevs.to_vec();
        prevs.push(prev);
        e.prevs = prevs.into();
    };
    match rng.below(4) {
        0 => push(index, unproven[rng.below(unproven.len())]),
        1 => push(index, [u8::try_from(rng.below(256)).unwrap(); 32]),
        2 => {
            let p = index.txs[&a].prevs[0];
            let Some(e) = index.txs.get_mut(&p) else {
                return false;
            };
            e.raw = false;
            e.prevs = Boxed::empty();
            e.outputs = None;
            e.live = 0;
            e.proof_set_aside = false;
            e.coinbase_height = None;
        }
        _ => {
            let p = index.txs[&a].prevs[0];
            let at = index.txs[&a].at;
            if let Some(e) = index.txs.get_mut(&p) {
                e.at = at.saturating_add(1);
            }
        }
    }
    true
}

#[test]
fn every_floor_read_equals_the_walk_over_generated_sequences_1793() {
    let heights = [low(), high(), ChainParams::mainnet().genesis_height - 1];
    let mut rng = Seeded(0x1793_05e9);
    let (mut compared, mut differing, mut kept) = (0usize, 0usize, 0usize);
    let (mut resumes, mut crafted, mut bumps) = (0usize, 0usize, 0usize);
    for _ in 0..150 {
        let (bytes, sid) = atomic(&graph(&mut rng));
        let mut r = reader(&bytes, sid);
        loop {
            let (c, d) = r.judge.index.floors_against_walk();
            compared += c;
            differing += d;
            if r.judge.index.floors_kept {
                kept += c;
            }
            match rng.below(10) {
                0..=2 => {
                    let mut cursor = r.cursor();
                    if rng.below(3) == 0 && craft(&mut cursor.index, &mut rng) {
                        crafted += 1;
                    }
                    if let Ok(back) = Cursor::from_binary(&cursor.to_binary()) {
                        let (c, d) = back.index.floors_against_walk();
                        compared += c;
                        differing += d;
                        let at = saturating_usize(back.offset());
                        r = StreamVerifier::resume(back, &bytes[at..], AtChronicle)
                            .with_chain_params(ChainParams::mainnet());
                        resumes += 1;
                    }
                }
                3 => {
                    let mut raw: Vec<Hash32> = r
                        .judge
                        .index
                        .txs
                        .iter()
                        .filter(|(_, e)| e.raw)
                        .map(|(t, _)| *t)
                        .collect();
                    raw.sort_unstable();
                    if !raw.is_empty() {
                        let t = raw[rng.below(raw.len())];
                        let bump = bump_proving(&t, heights[rng.below(heights.len())]);
                        if r.judge.index.fold_bump(&bump, true).is_ok() {
                            bumps += 1;
                            let (c, d) = r.judge.index.floors_against_walk();
                            compared += c;
                            differing += d;
                        }
                    }
                }
                _ => {}
            }
            match r.step() {
                Ok(Progress::Stepped) => {}
                Ok(Progress::Verdict(_)) | Err(_) => break,
            }
        }
        let (c, d) = r.judge.index.floors_against_walk();
        compared += c;
        differing += d;
    }
    eprintln!(
        "sequences: {compared} compared ({kept} with the floors kept), {differing} differing; {resumes} resumes, {crafted} crafted, {bumps} BUMPs folded after entries"
    );
    assert!(compared > 5_000 && kept > 1_000 && crafted > 50 && bumps > 50);
    assert_eq!(differing, 0);
}

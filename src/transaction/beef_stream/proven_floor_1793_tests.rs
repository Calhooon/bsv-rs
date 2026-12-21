#![cfg(test)]
//! #1793: the proven floor of an unproven transaction is found once, when its
//! entry is written, and read in constant time by each spend of it. The count
//! the index keeps ([`floor_reads`]) pins one floor read per unproven
//! transaction in a reading (the walk it replaced read the whole unproven
//! ancestry at every spend, the square of a chain's length); a resumed reading
//! rebuilds the same floors from a cursor whose bytes carry none and gives the
//! same verdict; and on the tree's BEEF fixtures and a generated set of small
//! graphs the kept floor equals the walk's on every unproven entry. No clock
//! is read.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use super::spends::{floor_reads, FLOOR_UNKEPT};
use super::*;
use crate::block::ChainParams;
use crate::script::{LockingScript, NotJudgedCause, UnlockingScript};
use crate::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

/// Every root is carried: the floor, not the roots, is under test.
pub(in crate::transaction) fn any_root() -> HeadersFn<fn(u64, &Hash32) -> bool> {
    HeadersFn(|_, _| true)
}

/// A proven transaction at `height` with `outputs` `OP_TRUE` outputs; `salt`
/// keeps two of them apart.
pub(in crate::transaction) fn proven(height: u32, salt: u8, outputs: usize) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new(format!("{salt:02x}").repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    for _ in 0..outputs {
        tx.add_output(TransactionOutput::new(
            1_000_000,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    }
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

/// An unproven transaction spending `spends` (each a source and its output)
/// into `outputs` `OP_TRUE` outputs sharing the inputs' amount.
pub(in crate::transaction) fn spend(spends: &[(Transaction, u32)], outputs: usize) -> Transaction {
    let mut tx = Transaction::new();
    for (source, vout) in spends {
        let mut input = TransactionInput::with_source_transaction(source.clone(), *vout);
        input.set_unlocking_script(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    let total: u64 = spends
        .iter()
        .map(|(s, v)| s.outputs()[*v as usize].satoshis.unwrap())
        .sum();
    for _ in 0..outputs {
        let each = total / outputs as u64;
        tx.add_output(TransactionOutput::new(
            each,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    }
    tx
}

/// A chain of `n` unproven links over one proven root below Chronicle.
pub(in crate::transaction) fn chain(n: usize) -> Transaction {
    let mut tx = proven(800_000, 0xa1, 1);
    for _ in 0..n {
        tx = spend(&[(tx, 0)], 1);
    }
    tx
}

/// `tx`'s atomic BEEF and its txid in wire order.
pub(in crate::transaction) fn atomic(tx: &Transaction) -> (Vec<u8>, Hash32) {
    (tx.to_atomic_beef(true).unwrap(), *tx.txid().as_wire_bytes())
}

/// A straight reading under mainnet's parameters (no tip: the latest era),
/// its verdict and the index it ended with.
fn read(bytes: &[u8], subject: Option<Hash32>) -> (Verdict, BeefIndex) {
    let mut reader =
        StreamVerifier::new(bytes, any_root(), subject).with_chain_params(ChainParams::mainnet());
    loop {
        if let Progress::Verdict(v) = reader.step().unwrap() {
            return (v, reader.index().clone());
        }
    }
}

impl BeefIndex {
    /// The unproven raw entries compared, and those whose kept floor differs
    /// from the walk's.
    pub(in crate::transaction) fn floors_against_walk(&self) -> (usize, usize) {
        let found = self.txs.values().filter(|e| e.floor != 0).count();
        FLOORS_FOUND.with(|c| c.set(c.get() + found));
        let unproven: Vec<&Hash32> = self
            .txs
            .iter()
            .filter(|(t, e)| e.raw && self.proven_source_height(t).is_none())
            .map(|(t, _)| t)
            .collect();
        let differing = unproven
            .iter()
            .filter(|t| self.proven_floor(t) != self.proven_floor_walk(t))
            .count();
        (unproven.len(), differing)
    }
}

thread_local! {
    /// The kept floors the comparisons met that were not "none".
    static FLOORS_FOUND: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn the_floor_costs_the_index_entry_no_byte_on_a_64_bit_target_1793() {
    // 72 bytes before the floor: it sits in the entry's padding.
    if cfg!(target_pointer_width = "64") {
        assert_eq!(size_of::<TxEntry>(), 72);
        assert_eq!(INDEX_TX_ENTRY_HEAP, 104);
    }
}

#[test]
fn each_unproven_transactions_floor_is_read_once_in_a_reading_1793() {
    for n in [64usize, 256] {
        let (bytes, subject) = atomic(&chain(n));
        let before = floor_reads();
        let (verdict, index) = read(&bytes, Some(subject));
        let reads = floor_reads() - before;
        assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
        // One read a link; the walk read n(n+1)/2 entries.
        assert_eq!(reads, n as u64, "floor reads at {n} links");
        assert_eq!(index.floors_against_walk(), (n, 0));
    }
}

#[test]
fn a_resumed_reading_rebuilds_the_same_floors_and_gives_the_same_verdict_1793() {
    // A chain beside a diamond, with a proven parent beside an unproven one.
    let low = proven(700_000, 0xb1, 2);
    let high = proven(900_000, 0xb2, 1);
    let left = spend(&[(low.clone(), 0)], 2);
    let right = spend(&[(low, 1)], 1);
    let join = spend(&[(left.clone(), 0), (right, 0), (high, 0)], 1);
    let mut tip = spend(&[(join, 0), (left, 1)], 1);
    for _ in 0..8 {
        tip = spend(&[(tip, 0)], 1);
    }
    let (bytes, subject) = atomic(&tip);
    let (straight, _) = read(&bytes, Some(subject));
    assert!(matches!(straight, Verdict::Valid { .. }), "{straight:?}");
    let mut reader = StreamVerifier::new(&bytes[..], any_root(), Some(subject))
        .with_chain_params(ChainParams::mainnet());
    let mut resumes = 0;
    let verdict = loop {
        let cursor = reader.cursor();
        let written = cursor.to_binary();
        let back = Cursor::from_binary(&written).unwrap();
        // The bytes carry no floor; the read-back rebuilds every kept floor.
        assert_eq!(back.to_binary(), written);
        assert_eq!(back.index(), cursor.index());
        let at = crate::primitives::saturating_usize(back.offset());
        reader = StreamVerifier::resume(back, &bytes[at..], any_root())
            .with_chain_params(ChainParams::mainnet());
        resumes += 1;
        if let Progress::Verdict(v) = reader.step().unwrap() {
            break v;
        }
    };
    assert!(resumes > 10);
    assert_eq!(verdict, straight);
}

/// A small deterministic generator (xorshift), so the graphs are the same on
/// every run.
pub(in crate::transaction) struct Seeded(pub u64);

impl Seeded {
    pub(in crate::transaction) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }
}

/// A small graph: proven roots at heights on each side of every era's height
/// (and on it), unproven transactions spending one to three outputs of
/// earlier ones (diamonds, a proven parent beside an unproven one), and a
/// subject spending every output left, so every entry is reached.
pub(in crate::transaction) fn graph(rng: &mut Seeded) -> Transaction {
    let chain = ChainParams::mainnet();
    let eras = [chain.genesis_height, chain.chronicle_height];
    let heights: Vec<u32> = eras
        .iter()
        .flat_map(|h| [h - 1, *h, h + 1, h - 1000, h + 1000])
        .collect();
    let mut unspent: Vec<(Transaction, u32)> = Vec::new();
    let roots = 1 + rng.below(3);
    for r in 0..roots {
        let tx = proven(heights[rng.below(heights.len())], 0x40 + r as u8, 3);
        unspent.extend((0..3).map(|v| (tx.clone(), v)));
    }
    for _ in 0..2 + rng.below(10) {
        let k = (1 + rng.below(3)).min(unspent.len());
        let spends: Vec<(Transaction, u32)> = (0..k)
            .map(|_| unspent.swap_remove(rng.below(unspent.len())))
            .collect();
        let tx = spend(&spends, 3);
        unspent.extend((0..3).map(|v| (tx.clone(), v)));
    }
    spend(&unspent, 1)
}

/// Every transaction of every BEEF in `tests/vectors`, linked to its ancestry.
pub(in crate::transaction) fn fixture_transactions() -> Vec<Transaction> {
    fn hex_strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| hex_strings(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| hex_strings(x, out)),
            _ => {}
        }
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let mut found = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    names.sort();
    for path in names {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let mut strings = Vec::new();
        hex_strings(&json, &mut strings);
        for s in strings {
            let Ok(bin) = crate::primitives::from_hex(&s) else {
                continue;
            };
            let Ok(beef) = Beef::from_binary(&bin) else {
                continue;
            };
            for btx in beef.txs() {
                let Ok(Some(tx)) = beef.find_atomic_transaction(btx.txid()) else {
                    continue;
                };
                found.push(tx);
            }
        }
    }
    found
}

#[test]
fn the_kept_floor_equals_the_walk_on_every_fixture_and_generated_graph_1793() {
    let mut compared = 0;
    let mut differing = 0;
    let mut readings = 0;
    let fixtures: Vec<Vec<u8>> = fixture_transactions()
        .iter()
        .filter_map(|tx| tx.to_atomic_beef(true).ok())
        .collect();
    for bytes in fixtures {
        let (_, index) = read(&bytes, None);
        let (c, d) = index.floors_against_walk();
        compared += c;
        differing += d;
        readings += 1;
    }
    let fixtures = readings;
    let mut rng = Seeded(0x1793_f100);
    for _ in 0..400 {
        let (bytes, subject) = atomic(&graph(&mut rng));
        let (verdict, index) = read(&bytes, Some(subject));
        // A coin proven below Genesis is not judged at its direct spend.
        let pre_genesis = matches!(
            verdict,
            Verdict::NotJudged {
                cause: NotJudgedCause::PreGenesisCoin { .. },
                ..
            }
        );
        assert!(
            matches!(verdict, Verdict::Valid { .. }) || pre_genesis,
            "{verdict:?}"
        );
        let (c, d) = index.floors_against_walk();
        compared += c;
        differing += d;
        readings += 1;
    }
    eprintln!(
        "stream floors: {readings} readings ({fixtures} fixture), {compared} compared, {differing} differing"
    );
    assert!(fixtures > 0);
    let found = FLOORS_FOUND.with(std::cell::Cell::get);
    eprintln!("stream floors: {found} entries kept a floor that is not none");
    assert!(compared > 2_000 && found > 1_000);
    assert_eq!(differing, 0);
}

#[test]
fn an_unkept_or_cyclic_floor_is_walked_as_before_1793() {
    let (bytes, subject) = atomic(&graph(&mut Seeded(7)));
    let (_, mut index) = read(&bytes, Some(subject));
    let unproven: Vec<Hash32> = index
        .txs
        .iter()
        .filter(|(t, e)| e.raw && index.proven_source_height(t).is_none())
        .map(|(t, _)| *t)
        .collect();
    let want: Vec<Option<u64>> = unproven
        .iter()
        .map(|t| index.proven_floor_walk(t))
        .collect();
    // Every floor unkept: each read walks, taking no kept floor.
    for t in &unproven {
        index.txs.get_mut(t).unwrap().floor = FLOOR_UNKEPT;
    }
    let got: Vec<Option<u64>> = unproven.iter().map(|t| index.proven_floor(t)).collect();
    assert_eq!(got, want);
    // Cycles a cursor's edges could draw: a back edge from an unproven entry
    // to one of its descendants, over generated graphs. Each read after the
    // rebuild answers the walk's, whichever end the rebuild meets earlier.
    let mut rng = Seeded(0xc1c1e);
    let (mut compared, mut differing) = (0, 0);
    for _ in 0..200 {
        let (bytes, subject) = atomic(&graph(&mut rng));
        let (_, mut index) = read(&bytes, Some(subject));
        let mut unproven: Vec<Hash32> = index
            .txs
            .iter()
            .filter(|(t, e)| e.raw && index.proven_source_height(t).is_none())
            .map(|(t, _)| *t)
            .collect();
        unproven.sort_unstable();
        // A reading a pre-Genesis coin stopped early has too few to join.
        if unproven.len() < 2 {
            continue;
        }
        for _ in 0..2 {
            let a = unproven[rng.below(unproven.len())];
            let b = unproven[rng.below(unproven.len())];
            let mut prevs = index.txs[&a].prevs.to_vec();
            prevs.push(b);
            index.txs.get_mut(&a).unwrap().prevs = prevs.into();
        }
        index.rebuild_floors();
        for t in &unproven {
            compared += 1;
            differing += usize::from(index.proven_floor(t) != index.proven_floor_walk(t));
        }
    }
    eprintln!("cyclic floors: {compared} compared, {differing} differing");
    assert_eq!(differing, 0);
}

#[test]
fn a_pass_stopped_by_a_late_back_edge_leaves_no_mark_in_a_floor_1793() {
    let (bytes, subject) = atomic(&chain(400));
    let (_, mut index) = read(&bytes, Some(subject));
    let mut links: Vec<(u64, Hash32)> = index
        .txs
        .iter()
        .filter(|(t, e)| e.raw && index.proven_source_height(t).is_none())
        .map(|(t, e)| (e.at, *t))
        .collect();
    links.sort_unstable();
    let (oldest, newest) = (links[0].1, links[links.len() - 1].1);
    let want: Vec<Option<u64>> = links
        .iter()
        .map(|(_, t)| index.proven_floor_walk(t))
        .collect();
    // The oldest link names the newest: a ring of 400 the pass walks most
    // of, marking each entry, before it meets the edge that closes it.
    let mended = index.txs[&oldest].prevs.clone();
    let mut prevs = mended.to_vec();
    prevs.push(newest);
    index.txs.get_mut(&oldest).unwrap().prevs = prevs.into();
    index.rebuild_floors();
    assert!(!index.floors_kept);
    let marked = index.txs.values().filter(|e| e.floor != 0).count();
    assert_eq!(marked, 0, "a floor field kept a pass's mark");
    let got: Vec<Option<u64>> = links.iter().map(|(_, t)| index.proven_floor(t)).collect();
    assert_eq!(got, want);
    // A later pass over the ring opened again keeps every floor, the walk's.
    index.txs.get_mut(&oldest).unwrap().prevs = mended;
    index.rebuild_floors();
    assert!(index.floors_kept);
    assert_eq!(index.floors_against_walk(), (links.len(), 0));
}

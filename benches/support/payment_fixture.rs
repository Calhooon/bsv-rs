//! The two payment shapes of `beef_payment`, built by this crate's own writers
//! at set-up from fixed keys and a fixed seed (no file is checked in):
//!
//! - [`common_payment`]: a payment-sized Atomic BEEF. One unproven subject with
//!   a pay-to-public-key-hash payment output and a change output, spending two
//!   pay-to-public-key-hash outputs of two parents the BEEF carries, each
//!   parent proven by a BUMP of [`TREE_HEIGHT`] levels.
//! - [`large_payment`]: a large payment held under a 600 KiB bound, its sizes the ones
//!   `tests/bench_payment_fixtures.rs` holds. Proven funding transactions, then
//!   [`LAYERS`] layers of unproven pay-to-public-key-hash transactions, then
//!   the subject: thousands of inputs, each script run by the reader.
//!
//! The reading both rows are timed by, [`check`] under [`WORK_LIMIT`] and
//! [`MEMORY_LIMIT`], is defined here alone, so the bench and
//! `tests/bench_payment_fixtures.rs` read each shape the same way; the test
//! holds each shape's bytes and counts, so the rows cannot drift.
#![allow(dead_code)] // the bench and the test each use their own part

use bsv_rs::primitives::{sha256, sha256d, PrivateKey};
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplate, SignOutputs};
use bsv_rs::transaction::{
    Beef, Headers, MerkleHash, MerklePath, MerklePathLeaf, StreamVerifier, Transaction,
    TransactionOutput, Txid, Verdict,
};

/// The seed every key, sibling hash and outpoint of the fixtures is drawn from.
const SEED: &[u8] = b"bsv-rs beef_payment fixture";
/// The levels of every BUMP: a block of 4,096 transactions.
pub(crate) const TREE_HEIGHT: usize = 12;
/// The block height of the first BUMP; each further BUMP one block on.
pub(crate) const FIRST_HEIGHT: u32 = 900_000;
/// The bound [`large_payment`] is held under: 600 KiB.
pub(crate) const BOUND: usize = 600 * 1024;

/// The proven funding transactions of [`large_payment`].
pub(crate) const FUNDING: usize = 4;
/// The outputs of each funding transaction.
pub(crate) const COINS_PER_FUNDING: usize = 250;
/// The layers of unproven transactions between the funding and the subject.
pub(crate) const LAYERS: usize = 3;
/// The transactions of each layer.
pub(crate) const WIDTH: usize = 100;
/// The inputs, and the outputs, of each transaction of a layer.
pub(crate) const FAN: usize = 10;

/// A shape as written: its Atomic BEEF and what it holds.
pub(crate) struct Payment {
    /// The Atomic BEEF.
    pub bytes: Vec<u8>,
    /// Each BUMP's block height and the root it computes, in wire order.
    pub roots: Vec<(u64, [u8; 32])>,
    /// The transactions a BUMP proves.
    pub proven: usize,
    /// The transactions no BUMP proves, the subject among them.
    pub unproven: usize,
    /// The inputs of every transaction of the BEEF.
    pub inputs: usize,
    /// The inputs whose scripts the reader runs: the unproven transactions'.
    pub inputs_run: usize,
}

/// The bench's chain tracker: it carries exactly the roots the fixture's
/// BUMPs compute, at their heights.
pub(crate) struct Roots(pub Vec<(u64, [u8; 32])>);

impl Headers for Roots {
    fn carries(&self, height: u64, root: &[u8; 32]) -> bool {
        self.0.iter().any(|(h, r)| *h == height && r == root)
    }
}

/// The per-input work limit a payment check sets.
pub(crate) const WORK_LIMIT: u64 = 1_000_000;
/// The stack memory budget a payment check sets, in bytes per stack.
pub(crate) const MEMORY_LIMIT: usize = 1_000_000;

/// One reading of `bytes`, as a payment check reads it: the streaming reader
/// in the default mode, every unproven input's script run, under
/// [`WORK_LIMIT`] and [`MEMORY_LIMIT`].
pub(crate) fn check(bytes: &[u8], roots: &Roots) -> Verdict {
    let mut reader = StreamVerifier::new(bytes, roots, None).with_work_budget(Some(WORK_LIMIT));
    reader.set_memory_limit(Some(MEMORY_LIMIT));
    reader.run().expect("an in-memory source does not fail")
}

/// 32 bytes drawn from the seed for `label` and `index`.
fn draw(label: &str, index: usize) -> [u8; 32] {
    let mut data = SEED.to_vec();
    data.extend_from_slice(label.as_bytes());
    data.extend_from_slice(&(index as u64).to_le_bytes());
    sha256(&data)
}

/// The fixed key `index`.
fn key(index: usize) -> PrivateKey {
    PrivateKey::from_bytes(&draw("key", index)).expect("a scalar in range")
}

fn lock(key: &PrivateKey) -> LockingScript {
    P2PKH::new()
        .lock(&key.public_key().hash160())
        .expect("a P2PKH lock")
}

/// One coin a transaction spends: its outpoint, its lock, its amount and the
/// key that signs for it.
struct Coin {
    txid: Txid,
    vout: u32,
    satoshis: u64,
    key: usize,
}

/// A signed transaction spending `coins` to one P2PKH output each of
/// `outputs` (amount, key).
fn spend(coins: &[Coin], outputs: &[(u64, usize)]) -> Transaction {
    let mut tx = Transaction::new();
    for coin in coins {
        let key = key(coin.key);
        tx.add_input_from(
            coin.txid,
            coin.vout,
            &lock(&key),
            coin.satoshis,
            P2PKH::unlock(&key, SignOutputs::All, false),
        )
        .expect("an input");
    }
    for &(satoshis, payee) in outputs {
        tx.outputs_mut()
            .push(TransactionOutput::new(satoshis, lock(&key(payee))));
    }
    futures::executor::block_on(tx.sign()).expect("every input signs");
    tx
}

/// A coin of no transaction of the BEEF: a proven transaction's own input.
fn outside(index: usize, satoshis: u64) -> Coin {
    Coin {
        txid: Txid::from_wire_bytes(sha256d(&draw("outside", index))),
        vout: 0,
        satoshis,
        key: 1_000 + index,
    }
}

fn txid(tx: &Transaction) -> Txid {
    Txid::from_wire_bytes(tx.hash())
}

/// A BUMP of [`TREE_HEIGHT`] levels proving `txid` at block `height`, its
/// siblings drawn from the seed, and the root it computes in wire order.
fn bump(txid: Txid, height: u32, index: usize) -> (MerklePath, [u8; 32]) {
    let offset = u64::from(draw("offset", index)[0]) * 13 + 7;
    let sibling = |level: usize| MerkleHash::from_wire_bytes(draw("sibling", index * 64 + level));
    let mut levels = Vec::with_capacity(TREE_HEIGHT);
    let mut bottom = vec![
        MerklePathLeaf::new_txid(offset, txid),
        MerklePathLeaf::new(offset ^ 1, sibling(0)),
    ];
    bottom.sort_by_key(|leaf| leaf.offset);
    levels.push(bottom);
    for level in 1..TREE_HEIGHT {
        levels.push(vec![MerklePathLeaf::new(
            (offset >> level) ^ 1,
            sibling(level),
        )]);
    }
    let path = MerklePath::new(height, levels).expect("a BUMP");
    let root = *path
        .compute_root(Some(txid))
        .expect("the root computes")
        .as_wire_bytes();
    (path, root)
}

/// The BEEF of `proven` (each with its own BUMP), then `unproven` in order,
/// the last of them the subject, written as an Atomic BEEF.
fn write(proven: &[Transaction], unproven: &[Transaction]) -> Payment {
    let mut beef = Beef::new();
    let mut roots = Vec::new();
    for (i, tx) in proven.iter().enumerate() {
        let height = FIRST_HEIGHT + i as u32;
        let (path, root) = bump(txid(tx), height, i);
        roots.push((u64::from(height), root));
        let index = beef.merge_bump(path);
        beef.merge_raw_tx(tx.to_binary(), Some(index))
            .expect("the bytes are one transaction");
    }
    for tx in unproven {
        beef.merge_raw_tx(tx.to_binary(), None)
            .expect("the bytes are one transaction");
    }
    let subject = txid(unproven.last().expect("a subject"));
    let count = |txs: &[Transaction]| txs.iter().map(|tx| tx.inputs().len()).sum::<usize>();
    Payment {
        bytes: beef.to_binary_atomic(subject).expect("an Atomic BEEF"),
        roots,
        proven: proven.len(),
        unproven: unproven.len(),
        inputs: count(proven) + count(unproven),
        inputs_run: count(unproven),
    }
}

/// A payment-sized Atomic BEEF: two proven parents, one unproven subject.
pub(crate) fn common_payment() -> Payment {
    let parents: Vec<Transaction> = (0..2)
        .map(|i| {
            spend(
                &[outside(i, 100_000)],
                &[(60_000, 10 + i), (39_900, 20 + i)],
            )
        })
        .collect();
    let coins: Vec<Coin> = parents
        .iter()
        .enumerate()
        .map(|(i, parent)| Coin {
            txid: txid(parent),
            vout: 0,
            satoshis: 60_000,
            key: 10 + i,
        })
        .collect();
    // The payment, then the change.
    let subject = spend(&coins, &[(100_000, 30), (19_800, 31)]);
    write(&parents, &[subject])
}

/// A large payment held under a 600 KiB bound, its sizes chosen: [`FUNDING`] proven funding
/// transactions, [`LAYERS`] layers of [`WIDTH`] unproven transactions of
/// [`FAN`] inputs and outputs, and a subject spending one output of each
/// transaction of the last layer.
pub(crate) fn large_payment() -> Payment {
    const COIN: u64 = 10_000;
    const FEE: u64 = 100;
    let funding: Vec<Transaction> = (0..FUNDING)
        .map(|f| {
            let outputs: Vec<(u64, usize)> = (0..COINS_PER_FUNDING)
                .map(|c| (COIN, 100 + (f * COINS_PER_FUNDING + c) % 7))
                .collect();
            spend(
                &[outside(f, COIN * COINS_PER_FUNDING as u64 + FEE)],
                &outputs,
            )
        })
        .collect();
    let mut unproven: Vec<Transaction> = Vec::new();
    // The coins of the layer below: `previous[t][o]` is output `o` of transaction `t`.
    let mut previous: Vec<Vec<Coin>> = Vec::new();
    let mut value = COIN;
    for layer in 0..LAYERS {
        let next_value = value - FEE;
        let mut coins: Vec<Vec<Coin>> = Vec::with_capacity(WIDTH);
        for t in 0..WIDTH {
            let inputs: Vec<Coin> = (0..FAN)
                .map(|k| {
                    if layer == 0 {
                        let c = t * FAN + k;
                        let f = c / COINS_PER_FUNDING;
                        Coin {
                            txid: txid(&funding[f]),
                            vout: (c % COINS_PER_FUNDING) as u32,
                            satoshis: value,
                            key: 100 + (f * COINS_PER_FUNDING + c % COINS_PER_FUNDING) % 7,
                        }
                    } else {
                        // Output `k` of transaction `t + k`: every output of the
                        // layer below spent once, every transaction reached.
                        let p = (t + k) % WIDTH;
                        let coin = &previous[p][k];
                        Coin {
                            txid: coin.txid,
                            vout: coin.vout,
                            satoshis: coin.satoshis,
                            key: coin.key,
                        }
                    }
                })
                .collect();
            let payee = |o: usize| 200 + (layer * WIDTH * FAN + t * FAN + o) % 11;
            let outputs: Vec<(u64, usize)> = (0..FAN).map(|o| (next_value, payee(o))).collect();
            let tx = spend(&inputs, &outputs);
            let id = txid(&tx);
            coins.push(
                (0..FAN)
                    .map(|o| Coin {
                        txid: id,
                        vout: o as u32,
                        satoshis: next_value,
                        key: payee(o),
                    })
                    .collect(),
            );
            unproven.push(tx);
        }
        previous = coins;
        value = next_value;
    }
    let last: Vec<Coin> = previous
        .iter()
        .map(|outputs| Coin {
            txid: outputs[0].txid,
            vout: 0,
            satoshis: value,
            key: outputs[0].key,
        })
        .collect();
    let total = value * last.len() as u64;
    let subject = spend(&last, &[(total - 20_000, 300), (10_000, 301)]);
    unproven.push(subject);
    write(&funding, &unproven)
}

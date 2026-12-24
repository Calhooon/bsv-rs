//! An entry that names no proof is judged as unmined, whoever spends it: a
//! spender proven in the same bytes changes no verdict (#1833, the BEEF
//! contract of `docs/CONTRACTS.md`).
//!
//! The witness: G is proven, X spends G and names no proof, S spends X and is
//! proven, D spends S and X and is unproven. X's input runs `OP_1` over `OP_1`,
//! which leaves two items: the node's standard word refuses it
//! (`SCRIPT_ERR_CLEANSTACK`) and its block word takes it, so S on the chain and
//! X refused here are both right. The stream answers so in either order of the
//! entries: a verdict that read S's proof would turn on whether S was read yet.
//! The remedy is the sender's: X was mined no later than S, so X's own proof
//! exists, and a bundle that carries it is valid.
//!
//! Every transaction, path and BEEF is written by this crate's own writers.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::block::ChainParams;
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptFlags, Spend, SpendParams, UnlockingScript,
};
use bsv_rs::transaction::beef_stream::{display_hex, ChainTip, Hash32, Headers, SpendRefusal};
use bsv_rs::transaction::{
    verify_stream, Beef, BeefStream, Element, MerkleHash, MerklePath, MerklePathLeaf,
    MockChainTracker, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Verdict,
    BEEF_V1,
};

const OP_1: &str = "51";
const CLEAN_STACK: &str = "The clean stack rule requires exactly one item to be on the stack \
                           after script execution, found 2.";

/// The roots the BEEF's own BUMPs state, and the tip the finality rule asks.
struct Chain {
    roots: Vec<(u64, Hash32)>,
    tip: ChainTip,
}

impl Headers for Chain {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.contains(&(height, *root))
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        Some(self.tip)
    }
}

/// A transaction spending each `(source, vout, unlocking script)`, its outputs
/// locked by `OP_1`.
fn tx(spends: &[(&Transaction, u32, &str)], outputs: &[u64]) -> Transaction {
    let mut tx = Transaction::new();
    for (source, vout, unlock) in spends {
        let mut input = TransactionInput::with_source_transaction((*source).clone(), *vout);
        input.set_unlocking_script(UnlockingScript::from_hex(unlock).unwrap());
        tx.add_input(input).unwrap();
    }
    pay(tx, outputs)
}

fn pay(mut tx: Transaction, outputs: &[u64]) -> Transaction {
    for satoshis in outputs {
        let lock = LockingScript::from_hex(OP_1).unwrap();
        tx.add_output(TransactionOutput::new(*satoshis, lock))
            .unwrap();
    }
    tx
}

/// `tx` proven as the second of a block of two at `height`.
fn proven(mut tx: Transaction, height: u32) -> Transaction {
    let leaves = vec![
        MerklePathLeaf::new(0, MerkleHash::from_wire_bytes([0x5a; 32])),
        MerklePathLeaf::new_txid(1, tx.txid()),
    ];
    tx.merkle_path = Some(MerklePath::new(height, vec![leaves]).unwrap());
    tx
}

/// G, X, S and D, every height past Chronicle.
struct Family {
    g: Transaction,
    x: Transaction,
    s: Transaction,
    d: Transaction,
}

impl Family {
    /// The family with X's own proof carried (`true`) or not named (`false`).
    fn new(x_carries_its_proof: bool) -> Self {
        let base = ChainParams::mainnet().chronicle_height;
        let mut funding = Transaction::new();
        let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::new());
        funding.add_input(input).unwrap();
        let g = proven(pay(funding, &[1_000]), base + 5);
        let mut x = tx(&[(&g, 0, OP_1)], &[400, 400]);
        if x_carries_its_proof {
            x = proven(x, base + 15);
        }
        let s = proven(tx(&[(&x, 0, "")], &[300]), base + 20);
        let d = tx(&[(&s, 0, ""), (&x, 1, "")], &[600]);
        Self { g, x, s, d }
    }

    fn entries(&self) -> [&Transaction; 4] {
        [&self.g, &self.x, &self.s, &self.d]
    }

    /// The BEEF as `Beef::to_binary` writes it: the proven entries first, so S
    /// stands before X.
    fn spender_first(&self) -> Vec<u8> {
        let mut beef = Beef::with_version(BEEF_V1);
        for tx in self.entries() {
            let bump = tx.merkle_path.clone().map(|path| beef.merge_bump(path));
            beef.merge_raw_tx(tx.to_binary(), bump).unwrap();
        }
        beef.to_binary().unwrap()
    }

    /// The same entries, parents first (BRC-62's order), so X stands before S:
    /// each part by its own writer, in a frame whose counts are one byte each.
    fn spender_last(&self) -> Vec<u8> {
        let entries = self.entries();
        let paths: Vec<_> = entries
            .iter()
            .filter_map(|tx| tx.merkle_path.as_ref())
            .collect();
        let mut out = BEEF_V1.to_le_bytes().to_vec();
        out.push(u8::try_from(paths.len()).unwrap());
        for path in paths {
            out.extend(path.to_binary().unwrap());
        }
        out.push(u8::try_from(entries.len()).unwrap());
        let mut bump = 0;
        for tx in entries {
            out.extend(tx.to_binary());
            if tx.merkle_path.is_some() {
                out.extend([1, bump]);
                bump += 1;
            } else {
                out.push(0);
            }
        }
        out
    }

    /// The BEEF in both wire orders, each held to the order it is named for
    /// and to X alone of G, X and S naming no proof.
    fn both_orders(&self) -> [(&'static str, Vec<u8>); 2] {
        let [g, x, s, d] = self.entries().map(|tx| *tx.txid().as_wire_bytes());
        let (first, last) = (self.spender_first(), self.spender_last());
        let (yes, no) = (true, false);
        assert_eq!(named(&first), [(g, yes), (s, yes), (x, no), (d, no)]);
        assert_eq!(named(&last), [(g, yes), (x, no), (s, yes), (d, no)]);
        [("S before X", first), ("X before S", last)]
    }
}

/// The height and root each BUMP of a BEEF states.
fn roots(bytes: &[u8]) -> Vec<(u64, Hash32)> {
    BeefStream::new(bytes)
        .filter_map(|element| match element.unwrap() {
            Element::Bump(bump) => Some((bump.block_height, bump.root)),
            _ => None,
        })
        .collect()
}

/// A BEEF's transactions in wire order, each with whether it names a proof.
fn named(bytes: &[u8]) -> Vec<(Hash32, bool)> {
    BeefStream::new(bytes)
        .filter_map(|element| match element.unwrap() {
            Element::Tx {
                txid, bump_index, ..
            } => Some((txid, bump_index.is_some())),
            _ => None,
        })
        .collect()
}

fn tip() -> ChainTip {
    ChainTip::new(ChainParams::mainnet().chronicle_height + 500, 0)
}

/// The stream's verdict by default and under the chain's parameters (the
/// standard word for an unmined transaction).
fn stream_verdicts(bytes: &[u8]) -> [(&'static str, Verdict); 2] {
    let chain = || Chain {
        roots: roots(bytes),
        tip: tip(),
    };
    let under_params =
        StreamVerifier::new(bytes, chain(), None).with_chain_params(ChainParams::mainnet());
    [
        ("default", verify_stream(bytes, chain(), None).unwrap()),
        ("chain parameters", under_params.run().unwrap()),
    ]
}

/// `Transaction::verify`, by a tracker that holds every root of the bundle.
async fn verify(subject: &Transaction, family: &Family) -> Result<bool, String> {
    let mut tracker = MockChainTracker::new(tip().height).with_mining_tip(Some(tip()));
    for (height, root) in roots(&family.spender_last()) {
        tracker.add_root(u32::try_from(height).unwrap(), display_hex(&root));
    }
    let answer = subject.verify(&tracker, None, None).await;
    answer.map_err(|e| e.to_string())
}

/// What makes the witness one: the standard word refuses X's input and the
/// block word takes it.
#[test]
fn the_standard_word_refuses_the_input_and_the_block_word_takes_it_1833() {
    let run = |word| {
        let g = Family::new(false).g;
        let mut spend = Spend::new(SpendParams {
            source_txid: *g.txid().as_wire_bytes(),
            source_output_index: 0,
            source_satoshis: 1_000,
            locking_script: LockingScript::from_hex(OP_1).unwrap(),
            transaction_version: 1,
            other_inputs: vec![],
            outputs: vec![], // no signature reads them
            input_index: 0,
            unlocking_script: UnlockingScript::from_hex(OP_1).unwrap(),
            input_sequence: u32::MAX,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        });
        spend.set_flags(word);
        spend.validate().map_err(|e| e.message)
    };
    let era = ProtocolEra::PostChronicle;
    assert_eq!(run(ScriptFlags::block(era)), Ok(true));
    assert_eq!(run(ScriptFlags::standard(era)), Err(CLEAN_STACK.into()));
}

/// The stream refuses the bundle at X, input 0, in both wire orders and both
/// modes; the structure alone, which runs no script, is valid.
#[test]
fn an_entry_that_names_no_proof_is_refused_in_both_wire_orders_1833() {
    let family = Family::new(false);
    for (order, bytes) in family.both_orders() {
        for (mode, verdict) in stream_verdicts(&bytes) {
            let Verdict::SpendRefused {
                txid,
                input,
                why: SpendRefusal::Script(words),
                ..
            } = verdict
            else {
                panic!("{order}, {mode}: {verdict:?}");
            };
            assert_eq!(txid, *family.x.txid().as_wire_bytes(), "{order}, {mode}");
            assert_eq!(input, Some(0), "{order}, {mode}");
            assert_eq!(words, CLEAN_STACK, "{order}, {mode}");
        }
        let mut beef = Beef::from_binary(&bytes).unwrap();
        assert!(beef.verify_valid(false).valid, "{order}");
    }
}

/// `Transaction::verify` stops at a proof, so from S it never reaches X; from
/// D, which spends X itself, it judges X as the stream does.
#[tokio::test]
async fn the_linked_verifier_reaches_the_entry_only_past_no_proof_1833() {
    let family = Family::new(false);
    assert_eq!(verify(&family.s, &family).await, Ok(true));
    assert_eq!(
        verify(&family.d, &family).await,
        Err(format!(
            "transaction error: Script validation failed for input 0: {CLEAN_STACK}"
        ))
    );
}

/// The control and the remedy: the same bundle with X's own proof is valid at
/// every door.
#[tokio::test]
async fn the_entry_with_its_own_proof_is_valid_1833() {
    let family = Family::new(true);
    let bytes = family.spender_first();
    for (mode, verdict) in stream_verdicts(&bytes) {
        assert!(verdict.is_valid(), "{mode}: {verdict:?}");
    }
    let mut beef = Beef::from_binary(&bytes).unwrap();
    assert!(beef.verify_valid(false).valid);
    assert_eq!(verify(&family.d, &family).await, Ok(true));
}

//! Test-only fixtures for the stream cursor's subject and proof accessors: an
//! atomic BEEF whose entries are written in a chosen order. The atomic rule
//! judges the subject's graph, not position, and the cursor's tip is the raw
//! transaction at the largest wire offset, so writing the subject before one of
//! its ancestors makes the subject NOT the tip at a valid end. Coinbase proofs
//! let a transaction be carried by one or more bumps and claim any bundle index.
//!
//! Built by this crate's own writer (`Transaction::to_binary`,
//! `MerklePath::to_binary`) so the bytes cannot drift from the wire format.
//! The graph is the one `tests/beef_atomic_graph.rs` pins; the shared copy
//! lives here so the accessor tests can order its entries freely.
#![allow(dead_code)]

use std::collections::HashMap;

use bsv_rs::primitives::{from_hex, Writer};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    MerklePath, Transaction, TransactionInput, TransactionOutput, ATOMIC_BEEF, BEEF_V1,
};

pub(crate) type Hash32 = [u8; 32];

#[derive(Clone)]
pub(crate) struct Node {
    pub name: &'static str,
    pub raw: Vec<u8>,
    pub txid: String,
    pub bump: Option<usize>,
}

/// A transaction with an `OP_TRUE` output per amount, spending each `(txid,
/// vout)` with an empty unlocking script.
pub(crate) fn tx(inputs: &[(&str, u32)], amounts: &[u64]) -> Transaction {
    let mut t = Transaction::new();
    for (txid, vout) in inputs {
        let mut input = TransactionInput::new(txid.parse().unwrap(), *vout);
        input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
        t.inputs_mut().push(input);
    }
    for amount in amounts {
        t.outputs_mut().push(TransactionOutput::new(
            *amount,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
    }
    t
}

/// The wire (internal, little-endian) form of a display-hex txid.
pub(crate) fn internal(txid: &str) -> Hash32 {
    let mut h: Hash32 = from_hex(txid).unwrap().try_into().unwrap();
    h.reverse();
    h
}

/// The headers each BUMP's root at its height, for an arbitrary bump slice.
pub(crate) fn roots_of(bumps: &[MerklePath]) -> HashMap<u64, Hash32> {
    bumps
        .iter()
        .map(|b| {
            (
                u64::from(b.block_height),
                internal(&b.compute_root(None).unwrap().to_string()),
            )
        })
        .collect()
}

/// The graph, subject `S` (as `tests/beef_atomic_graph.rs`):
///
/// ```text
/// Z (proven) ──0──> A (raw) ──0──> P (proven) ──0──> S (raw, the subject)
///   └──────────1──────────> C (raw) ─────────0────────┘
/// V (proven) ──0──> W (proven) ─────────0─────────────┘
/// ```
///
/// `Z`, `V` and `A` are spent by no input of `S`, so they may sit after it in
/// wire order; then the tip (the largest-offset raw transaction) is one of them
/// and the subject `S` is not the tip.
pub(crate) struct Graph {
    pub nodes: Vec<Node>,
    pub bumps: Vec<MerklePath>,
}

impl Graph {
    pub(crate) fn build() -> Self {
        let mut nodes = Vec::new();
        let mut bumps = Vec::new();
        let mut add = |name, t: Transaction, proven: bool| {
            let txid = t.id();
            let bump = proven.then(|| {
                bumps.push(MerklePath::from_coinbase_txid(
                    txid.parse().unwrap(),
                    900_000 + bumps.len() as u32,
                ));
                bumps.len() - 1
            });
            nodes.push(Node {
                name,
                raw: t.to_binary(),
                txid: txid.clone(),
                bump,
            });
            txid
        };
        let z = add("Z", tx(&[(&"2a".repeat(32), 0)], &[1_000, 500, 5]), true);
        let v = add("V", tx(&[(&"2b".repeat(32), 0)], &[1_000]), true);
        let a = add("A", tx(&[(&z, 0)], &[400]), false);
        let p = add("P", tx(&[(&a, 0)], &[350]), true);
        let w = add("W", tx(&[(&v, 0)], &[900]), true);
        let c = add("C", tx(&[(&z, 1)], &[300]), false);
        add("S", tx(&[(&p, 0), (&c, 0), (&w, 0)], &[1_000]), false);
        Self { nodes, bumps }
    }

    pub(crate) fn node(&self, name: &str) -> &Node {
        self.nodes.iter().find(|n| n.name == name).unwrap()
    }

    pub(crate) fn subject(&self) -> Hash32 {
        internal(&self.node("S").txid)
    }

    pub(crate) fn roots(&self) -> HashMap<u64, Hash32> {
        self.bumps
            .iter()
            .map(|b| {
                (
                    u64::from(b.block_height),
                    internal(&b.compute_root(None).unwrap().to_string()),
                )
            })
            .collect()
    }

    /// The raw bytes of the named nodes, in order.
    pub(crate) fn raws(&self, names: &[&str]) -> Vec<Node> {
        names.iter().map(|n| self.node(n).clone()).collect()
    }
}

/// A transaction that serializes to exactly 64 bytes, spending `parent_txid`
/// output 0 with an empty unlocking script and one zero-value 4-byte output:
/// 4 + 1 + (32+4+1+4) + 1 + (8+1+4) + 4 = 64. Its txid collides with a merkle
/// inner node, so a BUMP that carries it is set aside (CVE-2017-12842).
pub(crate) fn child_64(parent_txid: &str) -> Transaction {
    let mut t = Transaction::new();
    let mut input = TransactionInput::new(parent_txid.parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
    t.inputs_mut().push(input);
    t.outputs_mut().push(TransactionOutput::new(
        0,
        LockingScript::from_binary(&[0x51, 0x52, 0x53, 0x54]).unwrap(),
    ));
    assert_eq!(t.to_binary().len(), 64, "the child is 64 bytes");
    t
}

/// An atomic BEEF V1 naming `subject` (the wire-order 32 bytes), with `bumps`
/// and `nodes` in the order given, no sort. Each node carries its own claimed
/// bump index.
pub(crate) fn write_atomic(subject: &Hash32, bumps: &[MerklePath], nodes: &[Node]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32_le(ATOMIC_BEEF);
    w.write_bytes(subject);
    w.write_u32_le(BEEF_V1);
    w.write_var_int(bumps.len() as u64);
    for bump in bumps {
        w.write_bytes(&bump.to_binary().expect("the path writes"));
    }
    w.write_var_int(nodes.len() as u64);
    for node in nodes {
        w.write_bytes(&node.raw);
        match node.bump {
            Some(i) => {
                w.write_u8(1);
                w.write_var_int(i as u64);
            }
            None => {
                w.write_u8(0);
            }
        }
    }
    w.into_bytes()
}

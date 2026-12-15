//! #731: the BEEFs of `tests/vectors/identity_evidence_731.json`, built by
//! this crate's writer as `tests/support/identity_evidence_731.mjs` builds
//! them with the reference's: an Atomic BEEF prefix naming the subject X
//! (`0x01010101`, X's txid reversed) by `primitives::Writer`, then the
//! frame written element by element (`MerklePath::to_writer`,
//! `BeefTx::to_writer`), unsorted, X written raw and txid-only in the
//! order the shape names (no merge writes both entries: `merge_raw_tx` and
//! `merge_txid_only` deduplicate, as the reference's do; until #843b the
//! entries were set by hand on the public `txs` and written by
//! `Beef::to_writer`). Over #725's transactions: `alone` proven at 900 alone, or `parent`
//! proven at 900 and the unproven `subject` spending it. Shared by the door
//! test (`tests/identity_evidence_731.rs`, `use bsv_rs as sdk;`) and the
//! check's unit pins (`src/identity/evidence_731_tests.rs`,
//! `use crate as sdk;`).
#![allow(dead_code, clippy::unwrap_used)]

use super::sdk::primitives::{from_hex, Writer};
use super::sdk::script::{LockingScript, UnlockingScript};
use super::sdk::transaction::{
    BeefTx, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use serde_json::Value;

/// The vector.
pub(crate) fn vector() -> Value {
    serde_json::from_str(include_str!("../vectors/identity_evidence_731.json")).unwrap()
}

/// The vector's shape `name`.
pub(crate) fn case(name: &str) -> Value {
    vector()["shapes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("no shape {name}"))
        .clone()
}

/// The vector's four shape names, in its order.
pub(crate) fn names() -> Vec<String> {
    vector()["shapes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect()
}

/// The reference's own revelation token (#553's vector).
fn token() -> LockingScript {
    let v: Value = serde_json::from_str(include_str!(
        "../vectors/identity_certificate_record_553.json"
    ))
    .unwrap();
    LockingScript::from_hex(v["cases"][0]["locking_script"].as_str().unwrap()).unwrap()
}

/// One input spending `txid:0` with `unlocking`, one 1-satoshi output.
fn spending(txid: &str, unlocking: &str, lock: LockingScript) -> Transaction {
    let mut input = TransactionInput::new(txid.parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex(unlocking).unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(1, lock)).unwrap();
    tx
}

/// A block of `txid` alone at `height`: its BUMP a lone leaf at offset 0.
fn lone_leaf(txid: &str, height: u32) -> MerklePath {
    MerklePath::new(
        height,
        vec![vec![MerklePathLeaf::new_txid(
            0,
            txid.to_string().parse().unwrap(),
        )]],
    )
    .unwrap()
}

/// #725's `alone`: `11..11:0` spent with `OP_TRUE`, locked by the token.
pub(crate) fn alone() -> Transaction {
    spending(&"11".repeat(32), "51", token())
}

/// #725's `parent`: `11..11:0` spent with `OP_TRUE`, locked by `OP_TRUE`.
pub(crate) fn parent() -> Transaction {
    spending(
        &"11".repeat(32),
        "51",
        LockingScript::from_hex("51").unwrap(),
    )
}

/// #725's `subject`: `parent:0` spent with an empty script, locked by the
/// token.
pub(crate) fn subject() -> Transaction {
    spending(&parent().id(), "", token())
}

/// A shape's BEEF and subject.
pub(crate) struct Built {
    /// The bytes.
    pub beef: Vec<u8>,
    /// X's txid.
    pub subject: String,
}

/// A V2 BEEF frame of `bumps` and `entries` as given, each written by this
/// crate's own writer (`MerklePath::to_writer`, `BeefTx::to_writer`), in
/// the order given: the form that carries one txid twice, which no merge
/// door holds (#843b: until then the entries were pushed by hand onto the
/// public `txs` and written by `Beef::to_writer`).
fn frame(writer: &mut Writer, bumps: &[MerklePath], entries: &[BeefTx]) {
    const BEEF_V2: u32 = 0xEFBE_0002;
    writer.write_u32_le(BEEF_V2);
    writer.write_var_int(bumps.len() as u64);
    for bump in bumps {
        bump.to_writer(writer).expect("the BUMP is writable");
    }
    writer.write_var_int(entries.len() as u64);
    for entry in entries {
        entry
            .to_writer(writer, BEEF_V2)
            .expect("the entry is writable");
    }
}

/// The shape `name` built.
pub(crate) fn build(name: &str) -> Built {
    let (proven_subject, raw_first) = match name {
        "proven_subject_raw_then_txid_only" => (true, true),
        "proven_subject_txid_only_then_raw" => (true, false),
        "unproven_subject_raw_then_txid_only" => (false, true),
        "unproven_subject_txid_only_then_raw" => (false, false),
        other => panic!("no shape {other}"),
    };
    let (proven, x) = if proven_subject {
        (alone(), alone())
    } else {
        (parent(), subject())
    };
    let bump = lone_leaf(&proven.id(), 900);
    let index = 0;
    // X's raw entry: proven by the BUMP when X is `alone`, unproven else.
    let x_raw = BeefTx::from_raw_tx(x.to_binary(), proven_subject.then_some(index))
        .expect("the bytes are one transaction");
    let x_txid_only = BeefTx::from_txid(x.txid());
    let mut entries = Vec::new();
    if !proven_subject {
        entries.push(
            BeefTx::from_raw_tx(proven.to_binary(), Some(index))
                .expect("the bytes are one transaction"),
        );
    }
    if raw_first {
        entries.extend([x_raw, x_txid_only]);
    } else {
        entries.extend([x_txid_only, x_raw]);
    }
    let mut writer = Writer::new();
    writer.write_u32_le(0x0101_0101);
    let mut reversed = from_hex(&x.id()).unwrap();
    reversed.reverse();
    writer.write_bytes(&reversed);
    frame(&mut writer, &[bump], &entries);
    Built {
        beef: writer.into_bytes(),
        subject: x.id(),
    }
}

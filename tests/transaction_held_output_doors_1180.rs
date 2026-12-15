//! The held spent output (#1180) moves no byte of the doors that set it,
//! against the answers recorded on the commit before it. `add_input_from`,
//! `add_inputs_from_utxos`, `from_ef` and `from_hex_ef` build inputs over
//! four spent outputs (three output numbers, two amounts and two locking
//! scripts) at two versions, sign them under the six sighash scopes, and every
//! answer is folded into one SHA-256: the wire bytes, the id, the Extended
//! Format bytes and hex, the JSON, the input total, the fee and change of
//! `fee`, the size estimate, and each unlocking script. The digest was taken
//! on `beta` at `7e930a70`, where these doors built a source transaction to
//! hold the spent output; the test is RED when any answer moves.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // Test assertions.

use bsv_rs::primitives::{sha256, to_hex, PrivateKey};
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, SignOutputs};
use bsv_rs::transaction::{ChangeDistribution, Transaction, TransactionOutput, Txid, Utxo};

/// The SHA-256 of every answer, taken on `beta` at `7e930a70`.
const BASE_DIGEST: &str = "f36708851061091d5d805e344bf9b838e25d5f1c58f25812fc8c483f4c67e89f";

const SPENT: [(u32, u64); 4] = [(0, 1_000), (3, 75_000), (9, 21_000_000), (255, 5_000)];

fn key() -> PrivateKey {
    PrivateKey::from_hex(&"11".repeat(32)).unwrap()
}

fn lock(n: usize) -> LockingScript {
    let pkh = key().public_key().hash160();
    let p2pkh = format!("76a914{}88ac", to_hex(&pkh));
    if n.is_multiple_of(2) {
        LockingScript::from_hex(&p2pkh).unwrap()
    } else {
        // The same key's lock with a leading push the signer does not read.
        LockingScript::from_hex(&format!("0101 75{p2pkh}").replace(' ', "")).unwrap()
    }
}

fn txid(n: usize) -> Txid {
    Txid::from_hex(&format!("{:02x}", n + 1).repeat(32)).unwrap()
}

fn scopes() -> [(SignOutputs, bool); 6] {
    [
        (SignOutputs::All, false),
        (SignOutputs::None, false),
        (SignOutputs::Single, false),
        (SignOutputs::All, true),
        (SignOutputs::None, true),
        (SignOutputs::Single, true),
    ]
}

fn outputs(tx: &mut Transaction) {
    tx.add_output(TransactionOutput::new(500, lock(0))).unwrap();
    tx.add_output(TransactionOutput::new(700, lock(1))).unwrap();
    tx.add_output(TransactionOutput::new_change(lock(0)))
        .unwrap();
}

/// The four doors' transactions, each unsigned, at `version`.
fn built(version: u32) -> Vec<Transaction> {
    let mut from = Transaction::new();
    from.set_version(version);
    for (n, &(vout, sats)) in SPENT.iter().enumerate() {
        let template = P2PKH::unlock(&key(), SignOutputs::All, false);
        from.add_input_from(txid(n), vout, &lock(n), sats, template)
            .unwrap();
    }
    outputs(&mut from);

    let mut utxos = Transaction::new();
    utxos.set_version(version);
    let list: Vec<Utxo> = SPENT
        .iter()
        .enumerate()
        .map(|(n, &(vout, satoshis))| Utxo {
            txid: txid(n),
            vout,
            satoshis,
            locking_script: lock(n),
        })
        .collect();
    utxos.add_inputs_from_utxos(&list).unwrap();
    outputs(&mut utxos);

    // The EF doors read the signed `from` transaction's Extended Format.
    let mut signed = from.clone();
    for input in signed.inputs_mut() {
        input.set_unlocking_script_template(P2PKH::unlock(&key(), SignOutputs::All, false));
    }
    futures::executor::block_on(signed.fee(Some(200), ChangeDistribution::Equal)).unwrap();
    futures::executor::block_on(signed.sign()).unwrap();
    let ef = signed.to_ef().unwrap();
    let from_ef = Transaction::from_ef(&ef).unwrap();
    let from_hex_ef = Transaction::from_hex_ef(&signed.to_hex_ef().unwrap()).unwrap();
    vec![from, utxos, from_ef, from_hex_ef]
}

fn fold(out: &mut Vec<u8>, label: &str, bytes: &[u8]) {
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn answers() -> Vec<u8> {
    let mut out = Vec::new();
    for version in [1u32, 2] {
        for (door, tx) in built(version).into_iter().enumerate() {
            let tag = format!("v{version}d{door}");
            fold(&mut out, &format!("{tag}bin"), &tx.to_binary());
            fold(&mut out, &format!("{tag}id"), tx.id().as_bytes());
            fold(
                &mut out,
                &format!("{tag}ef"),
                &format!("{:?}", tx.to_ef()).into_bytes(),
            );
            fold(
                &mut out,
                &format!("{tag}json"),
                &format!("{:?}", tx.to_json()).into_bytes(),
            );
            fold(
                &mut out,
                &format!("{tag}total"),
                &format!("{:?}", tx.total_input_satoshis()).into_bytes(),
            );
            fold(
                &mut out,
                &format!("{tag}size"),
                &(tx.estimate_size() as u64).to_le_bytes(),
            );
            for (s, &(outputs, anyone)) in scopes().iter().enumerate() {
                let mut tx = tx.clone();
                for input in tx.inputs_mut() {
                    input.set_unlocking_script_template(P2PKH::unlock(&key(), outputs, anyone));
                }
                let fee = futures::executor::block_on(tx.fee(Some(150), ChangeDistribution::Equal));
                fold(
                    &mut out,
                    &format!("{tag}s{s}fee"),
                    &format!("{fee:?}").into_bytes(),
                );
                fold(
                    &mut out,
                    &format!("{tag}s{s}getfee"),
                    &format!("{:?}", tx.get_fee()).into_bytes(),
                );
                let signed = futures::executor::block_on(tx.sign());
                fold(
                    &mut out,
                    &format!("{tag}s{s}sign"),
                    &format!("{signed:?}").into_bytes(),
                );
                for (i, input) in tx.inputs().iter().enumerate() {
                    let script = input
                        .unlocking_script
                        .as_ref()
                        .map(bsv_rs::UnlockingScript::to_hex);
                    fold(
                        &mut out,
                        &format!("{tag}s{s}u{i}"),
                        &format!("{script:?}").into_bytes(),
                    );
                }
                fold(
                    &mut out,
                    &format!("{tag}s{s}ef"),
                    &format!("{:?}", tx.to_ef()).into_bytes(),
                );
                fold(&mut out, &format!("{tag}s{s}bin"), &tx.to_binary());
            }
        }
    }
    out
}

#[test]
fn the_doors_answer_as_they_did_before_the_held_output_1180() {
    assert_eq!(to_hex(&sha256(&answers())), BASE_DIGEST);
}

/// The answers folded are answers: every fee, signature and signed Extended
/// Format succeeds; the four refusals are the unsigned builder transactions'
/// Extended Format (two doors at two versions), which needs unlocking scripts.
#[test]
fn every_folded_door_answers_ok_but_the_unsigned_ef_1180() {
    let text = String::from_utf8_lossy(&answers()).into_owned();
    let unsigned = "Err(TransactionError(\"unlockingScript is undefined\"))";
    assert_eq!(text.matches(unsigned).count(), 4);
    assert_eq!(text.matches("Err(").count(), 4, "no other refusal");
    assert!(text.contains("Ok(())"));
}

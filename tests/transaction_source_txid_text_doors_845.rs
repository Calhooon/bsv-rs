//! #845, the doors that take a source txid as text and that the base has
//! too (`add_input_from`, `add_inputs_from_utxos`, `to_json`): this file
//! compiles on both trees, so its RED is a run of the base.
//!
//! Until #845 the two builders checked the text (hex of 32 bytes) and then
//! held it as given, so one txid in upper case was another string than its
//! lower-case twin (a BEEF's index keys on the text) and `to_json` wrote it
//! in the case given. They hold a `Txid` now: the same input whatever the
//! case, read back in lower case, as the reference's `addInput` lower-cases
//! (`ts-stack@edf6e03` `Transaction.ts:708-709`, `:99`).
//!
//! Since #843 the two builders and `Utxo` take a `Txid` and the text is
//! parsed where the caller holds it, `Txid::from_hex(text)?` (the helpers
//! below): every text they refused is refused there, in its words, where the
//! builders refused it in theirs until then (the last test).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, SignOutputs};
use bsv_rs::transaction::{Transaction, Txid, Utxo};
use serde_json::Value;

fn lock() -> LockingScript {
    LockingScript::from_hex("51").unwrap()
}

fn from(text: &str) -> bsv_rs::Result<Transaction> {
    let mut tx = Transaction::new();
    let template = P2PKH::unlock(
        &PrivateKey::from_hex(&"01".repeat(32)).unwrap(),
        SignOutputs::All,
        false,
    );
    tx.add_input_from(Txid::from_hex(text)?, 0, &lock(), 5, template)?;
    Ok(tx)
}

fn from_utxo(text: &str) -> bsv_rs::Result<Transaction> {
    let mut tx = Transaction::new();
    tx.add_inputs_from_utxos(&[Utxo {
        txid: Txid::from_hex(text)?,
        vout: 0,
        satoshis: 5,
        locking_script: lock(),
    }])?;
    Ok(tx)
}

#[test]
fn add_input_from_holds_an_upper_or_mixed_case_txid_in_lower_case_845() {
    let lower = "ab".repeat(32);
    for text in [lower.clone(), "AB".repeat(32), "aB".repeat(32)] {
        let tx = from(&text).unwrap();
        assert_eq!(tx.inputs()[0].get_source_txid().unwrap(), lower, "{text}");
        assert_eq!(tx.to_binary(), from(&lower).unwrap().to_binary(), "{text}");
    }
}

#[test]
fn add_inputs_from_utxos_holds_an_upper_or_mixed_case_txid_in_lower_case_845() {
    let lower = "cd".repeat(32);
    for text in [lower.clone(), "CD".repeat(32), "cD".repeat(32)] {
        let tx = from_utxo(&text).unwrap();
        assert_eq!(tx.inputs()[0].get_source_txid().unwrap(), lower, "{text}");
        assert_eq!(
            tx.to_binary(),
            from_utxo(&lower).unwrap().to_binary(),
            "{text}"
        );
    }
}

#[test]
fn to_json_writes_a_txid_given_in_upper_case_in_lower_case_845() {
    for tx in [
        from(&"EF".repeat(32)).unwrap(),
        from_utxo(&"EF".repeat(32)).unwrap(),
    ] {
        let json: Value = serde_json::from_str(&tx.to_json().unwrap()).unwrap();
        assert_eq!(json["inputs"][0]["txid"], "ef".repeat(32));
    }
}

/// The texts the two builders refused are refused where the caller parses
/// them, in `Txid::from_hex`'s words (#843): until then `add_input_from` said
/// `Previous TXID must not be empty` and `Invalid TXID length: expected 32
/// bytes (64 hex chars), got N bytes`, `add_inputs_from_utxos` the same with
/// `UTXO`, and a text that was not hex `InvalidHex`.
#[test]
fn every_text_the_builders_refused_is_refused_at_txid_from_hex_843() {
    let words = "transaction error: txid must be a 32-byte hexadecimal transaction ID.";
    for text in [
        "abcd".to_string(),
        "aa".repeat(33),
        String::new(),
        "zz".repeat(32),
        "a".repeat(63),
        format!(" {} ", "a".repeat(62)),
    ] {
        for refused in [from(&text).map(|_| ()), from_utxo(&text).map(|_| ())] {
            assert_eq!(
                refused.map_err(|e| e.to_string()),
                Err(words.to_string()),
                "{text:?}"
            );
        }
    }
}

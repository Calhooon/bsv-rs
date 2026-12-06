//! #843, the input's three doors that carried a transaction id as text
//! (the census rows 66, 67 and 69): `Utxo::txid` is a `Txid`,
//! `Transaction::add_input_from` takes a `Txid`, and
//! `TransactionInput::get_source_txid` answers `Result<Txid>`. A text is
//! parsed where the caller holds it, `Txid::from_hex(text)?`, and a text that
//! names no txid is refused there in its words.
//!
//! The byte pin: a transaction built through `add_input_from` and
//! `add_inputs_from_utxos` (a txid given in mixed case, one in lower case, one
//! of every digit), unsigned and signed, serializes as the same transaction
//! built through the text doors did on the base (`6de2929e`: its plain bytes,
//! its JSON, the SHA-256 of its signed bytes and of its Extended Format),
//! recorded there by the same steps through the text doors. No wire byte moves.
//!
//! RED: compile-RED on the base (`add_input_from` takes `&str`, `Utxo::txid`
//! a `String`, `get_source_txid` a `String`), the byte pin green there in its
//! text form.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::{sha256, to_hex, PrivateKey};
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplateUnlock, SignOutputs};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid, Utxo};

const UNSIGNED_HEX: &str = "0100000003abababababababababababababababababababababababababababababababab0200000000ffffffffcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd0100000000ffffffffefcdab8967452301efcdab8967452301efcdab8967452301efcdab89674523010000000000ffffffff01a00f0000000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac00000000";
const JSON: &str = r#"{"txid":"f2ebcf2bbc8aa93c3f021150ffe4b9069b0e490c66d5414868f29adefe86508d","hex":"0100000003abababababababababababababababababababababababababababababababab0200000000ffffffffcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd0100000000ffffffffefcdab8967452301efcdab8967452301efcdab8967452301efcdab89674523010000000000ffffffff01a00f0000000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac00000000","inputs":[{"unlockingScript":"","txid":"abababababababababababababababababababababababababababababababab","vout":2,"sequence":4294967295},{"unlockingScript":"","txid":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","vout":1,"sequence":4294967295},{"unlockingScript":"","txid":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","vout":0,"sequence":4294967295}],"outputs":[{"satoshis":4000,"lockingScript":"76a914000102030405060708090a0b0c0d0e0f1011121388ac"}],"version":1,"lockTime":0}"#;
const SIGNED_SHA256: &str = "d1ec9e65d758ea1ca53274925188dc840e8bdfe8bf6f8d02be7d94a4558c20ca";
const EF_SHA256: &str = "6c29ec9ec83b39f210fb274b5c1c37f71b5816c44ab20dd2c5a1929ece756459";
const NOT_A_TXID: &str = "transaction error: txid must be a 32-byte hexadecimal transaction ID.";

fn lock() -> LockingScript {
    LockingScript::from_hex("76a914000102030405060708090a0b0c0d0e0f1011121388ac").unwrap()
}

fn template() -> ScriptTemplateUnlock {
    P2PKH::unlock(
        &PrivateKey::from_hex(&"01".repeat(32)).unwrap(),
        SignOutputs::All,
        false,
    )
}

fn txid(text: &str) -> Txid {
    Txid::from_hex(text).unwrap()
}

fn built() -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input_from(txid(&"Ab".repeat(32)), 2, &lock(), 5000, template())
        .unwrap();
    tx.add_inputs_from_utxos(&[
        Utxo {
            txid: txid(&"cd".repeat(32)),
            vout: 1,
            satoshis: 7000,
            locking_script: lock(),
        },
        Utxo {
            txid: txid(&"0123456789abcdef".repeat(4)),
            vout: 0,
            satoshis: 1,
            locking_script: lock(),
        },
    ])
    .unwrap();
    tx.add_output(TransactionOutput::new(4000, lock())).unwrap();
    tx
}

#[test]
fn a_transaction_built_through_the_typed_doors_serializes_as_before_843() {
    let mut tx = built();
    assert_eq!(tx.to_hex(), UNSIGNED_HEX);
    assert_eq!(tx.to_json().unwrap(), JSON);
    for i in 1..3 {
        tx.inputs_mut()[i].set_unlocking_script_template(template());
    }
    futures::executor::block_on(tx.sign()).unwrap();
    assert_eq!(to_hex(&sha256(&tx.to_binary())), SIGNED_SHA256);
    assert_eq!(to_hex(&sha256(&tx.to_ef().unwrap())), EF_SHA256);
}

#[test]
fn a_utxo_holds_a_txid_and_its_input_names_it_843() {
    let id = txid(&"0123456789ABCDEF".repeat(4));
    let utxo = Utxo {
        txid: id,
        vout: 3,
        satoshis: 9,
        locking_script: lock(),
    };
    let mut tx = Transaction::new();
    tx.add_inputs_from_utxos(std::slice::from_ref(&utxo))
        .unwrap();
    assert_eq!(tx.inputs()[0].source_txid, Some(id));
    assert_eq!(tx.inputs()[0].get_source_txid().unwrap(), utxo.txid);
    assert_eq!(utxo.txid.to_string(), "0123456789abcdef".repeat(4));
}

#[test]
fn add_input_from_takes_a_txid_and_holds_it_843() {
    let id = txid(&"0123456789abcdef".repeat(4));
    let mut tx = Transaction::new();
    tx.add_input_from(id, 1, &lock(), 50, template()).unwrap();
    let input = &tx.inputs()[0];
    assert_eq!(input.source_txid, Some(id));
    assert_eq!(input.source_output_index, 1);
    assert_eq!(input.source_satoshis(), Some(50));
}

#[test]
fn get_source_txid_answers_the_named_txid_else_the_linked_sources_843() {
    let id = txid(&"fedcba9876543210".repeat(4));
    let named: Txid = TransactionInput::new(id, 0).get_source_txid().unwrap();
    assert_eq!(named, id);

    let source = built();
    let linked = TransactionInput::with_source_transaction(source.clone(), 0);
    assert_eq!(linked.get_source_txid().unwrap(), source.txid());
    // The text a caller formats at its own edge is the text this door
    // answered until #843: 64 lower-case digits.
    assert_eq!(linked.get_source_txid().unwrap().to_string(), source.id());

    // Both set and disagreeing: the named txid is answered, the linked
    // source's id unread (`Transaction::verify` refuses the pair).
    let mut both = TransactionInput::with_source_transaction(source.clone(), 0);
    both.source_txid = Some(id);
    assert_ne!(id, source.txid());
    assert_eq!(both.get_source_txid().unwrap(), id);

    assert_eq!(
        TransactionInput::default()
            .get_source_txid()
            .unwrap_err()
            .to_string(),
        "transaction error: Input has neither sourceTXID nor sourceTransaction"
    );
}

/// The `Migration:` line, compiled: a caller with text parses it, and a text
/// that names no txid is refused there in `Txid::from_hex`'s words.
#[test]
fn a_caller_with_text_parses_it_with_txid_from_hex_843() {
    fn with_text(text: &str) -> bsv_rs::Result<Transaction> {
        let mut tx = Transaction::new();
        tx.add_input_from(Txid::from_hex(text)?, 0, &lock(), 5, template())?;
        tx.add_inputs_from_utxos(&[Utxo {
            txid: Txid::from_hex(text)?,
            vout: 1,
            satoshis: 5,
            locking_script: lock(),
        }])?;
        Ok(tx)
    }
    let tx = with_text(&"aB".repeat(32)).unwrap();
    for input in tx.inputs() {
        assert_eq!(
            input.get_source_txid().unwrap().to_string(),
            "ab".repeat(32)
        );
    }
    for text in [
        "",
        "abcd",
        "not_valid_hex!",
        &"zz".repeat(32),
        &"a".repeat(63),
    ] {
        assert_eq!(
            with_text(text).unwrap_err().to_string(),
            NOT_A_TXID,
            "{text:?}"
        );
    }
}

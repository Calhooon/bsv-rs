//! The probe's build test: built natively with every feature a slice names, each exported door
//! answers as its documentation says on an input this crate's own writers make (so a door whose
//! body is hollowed to answer its refusal value turns a test red), and no door's body panics on
//! an empty or a junk input. The wasm32 build of each slice and its export list are
//! `wasm_sizes.py probe`'s.
//!
//! The lookup door is built without the library's `http` feature (no slice names it), so its
//! resolver's facilitator refuses a question before any host is asked: the test runs it on a
//! question and on an empty input, which it refuses before it builds anything.

#![cfg(all(
    feature = "block",
    feature = "transaction",
    feature = "wallet",
    feature = "auth",
    feature = "overlay",
    feature = "socketio"
))]
// A fixture the crate's writers cannot build is a broken test, not an answer to judge.
#![allow(clippy::unwrap_used)]

use bsv_rs::auth::Certificate;
use bsv_rs::overlay::{create_signed_overlay_admin_token, Protocol};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{MerklePath, Transaction, TransactionInput, TransactionOutput, Txid};
use bsv_rs_wasm_probe::*;

/// The genesis block's header.
const GENESIS_HEADER: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";

/// The genesis block's coinbase transaction.
const GENESIS_TX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or(0))
        .collect()
}

fn set_input(bytes: &[u8]) {
    probe_input_clear();
    for &b in bytes {
        probe_input_push(u32::from(b));
    }
}

fn key(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32]).unwrap()
}

/// The genesis coinbase with a proof built by `MerklePath::from_coinbase_txid` at height 0.
fn proven_coinbase() -> (Transaction, MerklePath) {
    let mut tx = Transaction::from_binary(&hex(GENESIS_TX)).unwrap();
    let path = MerklePath::from_coinbase_txid(tx.txid(), 0);
    tx.merkle_path = Some(path.clone());
    (tx, path)
}

/// A door's body, as `door` holds it.
type Body = fn() -> u32;

/// An exported door, as the module exports it.
type Export = extern "C" fn() -> u32;

/// Every door's body but the lookup's, which would ask a host.
const LOCAL_BODIES: &[(&str, Body)] = &[
    ("probe_key_sign", door::key_sign),
    ("probe_block_header", door::block_header),
    ("probe_script_parse", door::script_parse),
    ("probe_transaction_parse", door::transaction_parse),
    ("probe_transaction_verify", door::transaction_verify),
    ("probe_beef_verify", door::beef_verify),
    ("probe_merkle_path_root", door::merkle_path_root),
    ("probe_input_verify", door::input_verify),
    ("probe_beef_read", door::beef_read),
    ("probe_wallet_signature", door::wallet_signature),
    ("probe_wallet_wire", door::wallet_wire),
    ("probe_certificate_verify", door::certificate_verify),
    ("probe_auth_nonce", door::auth_nonce),
    ("probe_message_sign", door::message_sign),
    ("probe_socketio_decode", door::socketio_decode),
    ("probe_overlay_token", door::overlay_token),
];

/// Every exported door, as the module exports it.
const EXPORTED: &[(&str, Export)] = &[
    ("probe_key_sign", probe_key_sign),
    ("probe_block_header", probe_block_header),
    ("probe_script_parse", probe_script_parse),
    ("probe_transaction_parse", probe_transaction_parse),
    ("probe_transaction_verify", probe_transaction_verify),
    ("probe_beef_verify", probe_beef_verify),
    ("probe_merkle_path_root", probe_merkle_path_root),
    ("probe_input_verify", probe_input_verify),
    ("probe_beef_read", probe_beef_read),
    ("probe_wallet_signature", probe_wallet_signature),
    ("probe_wallet_wire", probe_wallet_wire),
    ("probe_certificate_verify", probe_certificate_verify),
    ("probe_auth_nonce", probe_auth_nonce),
    ("probe_message_sign", probe_message_sign),
    ("probe_socketio_decode", probe_socketio_decode),
    ("probe_overlay_token", probe_overlay_token),
    ("probe_overlay_lookup", probe_overlay_lookup),
];

#[test]
fn the_export_list_names_every_door_once() {
    let mut names: Vec<&str> = EXPORTS.iter().map(|(_, n)| *n).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), EXPORTS.len(), "a door is listed twice");
    let mut exported: Vec<&str> = EXPORTED.iter().map(|(n, _)| *n).collect();
    exported.sort_unstable();
    assert_eq!(exported, names, "the test's doors are not the export list");
    let mut local: Vec<&str> = LOCAL_BODIES.iter().map(|(n, _)| *n).collect();
    local.push("probe_overlay_lookup");
    local.sort_unstable();
    assert_eq!(local, names, "the test's bodies are not the export list");
}

#[test]
fn no_door_panics_on_an_empty_or_a_junk_input() {
    for input in [
        &b""[..],
        &[0xff; 9][..],
        &[0u8; 80][..],
        b"42/probe,[\"x\"]",
    ] {
        set_input(input);
        for (name, body) in LOCAL_BODIES {
            let ran = std::panic::catch_unwind(body);
            assert!(ran.is_ok(), "{name} panicked on {input:?}");
        }
    }
    set_input(b"");
    assert!(
        std::panic::catch_unwind(door::overlay_lookup).is_ok(),
        "the lookup panicked on an empty input"
    );
}

#[test]
fn an_empty_input_is_refused_by_every_door_that_reads_one() {
    set_input(b"");
    for (name, door) in EXPORTED {
        if matches!(
            *name,
            "probe_key_sign"
                | "probe_wallet_signature"
                | "probe_message_sign"
                | "probe_auth_nonce"
                | "probe_wallet_wire"
        ) {
            // these sign whatever they are given, the empty message included; the wire
            // processor answers every input with a frame, an error frame for an empty one
            continue;
        }
        assert_eq!(door(), 0, "{name} answered on an empty input");
    }
}

#[test]
fn the_doors_answer_on_their_own_wire_forms() {
    set_input(&hex(GENESIS_HEADER));
    assert_eq!(probe_block_header(), 64, "the header's id is 64 hex digits");
    set_input(&hex(GENESIS_TX));
    assert_eq!(
        probe_transaction_parse(),
        1,
        "the transaction writes back the same bytes"
    );
    set_input(&[0x76, 0xa9, 0x01, 0x02, 0x87]);
    assert_eq!(probe_script_parse(), 4, "OP_DUP OP_HASH160 <02> OP_EQUAL");
    set_input(b"a message");
    assert_eq!(probe_key_sign(), 1);
    assert_eq!(probe_wallet_signature(), 1);
    assert_eq!(probe_message_sign(), 2, "signed and sealed, each read back");
    assert_eq!(
        probe_auth_nonce(),
        1,
        "the wallet's own nonce verifies and the text is no nonce"
    );
    set_input(b"2/probe,[\"event\"]");
    assert_eq!(
        probe_socketio_decode(),
        1 + "/probe".len() as u32,
        "an engine packet, and an event in the namespace `/probe`"
    );
}

#[test]
fn the_proof_doors_answer_on_a_proven_coinbase() {
    let (tx, path) = proven_coinbase();
    let beef = tx.to_beef(false).unwrap();
    set_input(&beef);
    assert_eq!(probe_beef_verify(), 1, "the BEEF is structurally valid");
    assert_eq!(probe_beef_read(), 2, "one entry, and its one output");
    assert_eq!(
        probe_transaction_verify(),
        1,
        "the subject verifies against its own proof's root"
    );
    set_input(&path.to_binary().unwrap());
    assert_eq!(probe_merkle_path_root(), 1, "the path's root computes");
}

#[test]
fn the_input_door_answers_on_a_spend_of_op_true() {
    let mut tx = Transaction::new();
    tx.set_version(1);
    let mut input = TransactionInput::new(Txid::from_wire_bytes([1; 32]), 0);
    input.set_unlocking_script(UnlockingScript::new());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    set_input(&tx.to_binary());
    assert_eq!(
        probe_input_verify(),
        1,
        "an empty unlocking script over OP_TRUE"
    );
}

#[test]
fn the_wallet_wire_door_answers_a_frame() {
    // getVersion (call 28) with no originator: the result frame is written back.
    set_input(&[28, 0]);
    assert!(probe_wallet_wire() > 0, "a result frame");
    // an unknown call code is answered too, with an error frame.
    set_input(&[0xff, 0]);
    assert!(probe_wallet_wire() > 0, "an error frame");
}

#[test]
fn the_certificate_door_answers_a_signed_certificate() {
    let certifier = key(7);
    let mut cert = Certificate::new(
        [3u8; 32],
        [5u8; 32],
        key(9).public_key(),
        certifier.public_key(),
    );
    cert.set_field("name", "YQ==");
    cert.sign(&certifier).unwrap();
    set_input(&cert.to_binary(true).unwrap());
    assert_eq!(
        probe_certificate_verify(),
        1,
        "the certifier's signature verifies"
    );
}

#[test]
fn the_overlay_token_door_answers_a_signed_advertisement() {
    let script = create_signed_overlay_admin_token(
        &key(11),
        Protocol::Ship,
        "https://example.com",
        "tm_probe",
    );
    set_input(&script.to_binary());
    assert_eq!(probe_overlay_token(), 1, "a valid advertisement");
}

#[test]
fn the_lookup_door_answers_a_question_with_no_host_asked() {
    set_input(b"");
    assert_eq!(probe_overlay_lookup(), 0, "an empty input is no question");
    set_input(b"{\"name\":\"probe\"}");
    assert_eq!(
        probe_overlay_lookup(),
        2,
        "the broadcaster built, and the question refused by a facilitator without `http`"
    );
}

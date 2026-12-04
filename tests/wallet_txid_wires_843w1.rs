//! #843, W1: no wire byte moved when the wallet's `TxId` alias went.
//!
//! Every wallet type holds the crate's one `Txid` (wire order inside) and the
//! wallet wire and the certificate binary convert at one codec pair
//! (`src/wallet/wire/txid_codec.rs`), the display order being those wires'
//! own: the reference writes the decoded hex unreversed (`ts-stack@edf6e03`
//! `WalletWireTransceiver.ts:724-726,732,1211`, `Certificate.ts:271,351-354`).
//!
//! The values are built through text doors alone
//! (`support/wallet_txid_843w1.rs`), so this source compiles on the tree
//! before the alias went (`60a91b1c`, a commit of #845's branch whose code
//! under `src/` is `63e544c4`'s, this change's parent on `beta`), where the
//! vector was recorded (`BSV_RECORD_843W1=1 cargo test --features "full" --test
//! wallet_txid_wires_843w1 record`, on a scratch copy of that commit). It is
//! recorded on a tree that still has the alias, never on one without it:
//! the bytes are the base's.
//!
//! RED is three plants on a scratch copy of the tip (the change's record):
//! `write_txid` writing the wire order, `read_txid` reading it, and one site
//! bypassing the pair with `as_wire_bytes`.

#![cfg(all(feature = "wallet", feature = "auth"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/wallet_txid_843w1.rs"]
mod support;

use serde_json::Value;
use support::{compute, recorded, IDS};

/// The JSON doors of types removed since the recording, each with the change
/// that removed it: the vector keeps the base's answers, and the tree has no
/// door to answer them.
const DOORS_GONE: &[(&str, &str)] = &[(
    "wallet Certificate.revocationOutpoint",
    "`wallet::Certificate` removed by #843 (its users read `wallet::WalletCertificate`)",
)];

/// Removes every [`DOORS_GONE`] member from the recorded JSON forms, and
/// requires each to have been there.
fn remove_doors_gone(base: &mut Value) {
    for (door, why) in DOORS_GONE {
        let mut removed = 0;
        for key in ["ids", "cells"] {
            for entry in base[key].as_array_mut().expect(key) {
                for form in ["json", "json_upper"] {
                    if let Some(members) = entry.get_mut(form).and_then(Value::as_object_mut) {
                        removed += usize::from(members.remove(*door).is_some());
                    }
                }
            }
        }
        assert!(removed > 0, "{door} ({why}) is in the recording");
    }
}

/// The cells whose answer moved after the recording, each with the change
/// that moved it: the cell, the reader, the recording's answer (still the
/// vector's), the answer since, and why.
const CELLS_MOVED: &[(&str, &str, &str, &str, &str)] = &[(
    "empty",
    "hex_txid (ReviewActionResult.txid)",
    r#"{"err":"expected 32 bytes for txid, got 0"}"#,
    r#"{"ok":"{\"txid\":\"\",\"status\":\"success\"}"}"#,
    "`ReviewActionResult.txid` is an `Option<Txid>` since #843's review-txid change: \
     the empty text is no txid, written back as the empty text",
)];

/// Takes every [`CELLS_MOVED`] answer out of both sides, holding the
/// recording to its recorded answer and the tree to the answer since.
fn take_cells_moved(now: &mut Value, base: &mut Value) {
    fn take(value: &mut Value, cell: &str, reader: &str) -> Option<String> {
        let entry = value["cells"]
            .as_array_mut()
            .expect("cells")
            .iter_mut()
            .find(|entry| entry["cell"] == cell)?;
        let answer = entry["json"].as_object_mut()?.remove(reader)?;
        Some(answer.to_string())
    }
    for (cell, reader, recorded, since, why) in CELLS_MOVED {
        assert_eq!(
            take(base, cell, reader).as_deref(),
            Some(*recorded),
            "{reader} at {cell:?} ({why}): the recording"
        );
        assert_eq!(
            take(now, cell, reader).as_deref(),
            Some(*since),
            "{reader} at {cell:?} ({why}): the tree"
        );
    }
}

fn entries(value: &Value, key: &str) -> Vec<Value> {
    value[key].as_array().expect(key).clone()
}

/// Compares one member of every entry, naming the entry and the member that
/// differs.
fn same(key: &str, name: &str, member: &str, now: &Value, base: &Value) {
    let (now, base) = (entries(now, key), entries(base, key));
    assert_eq!(now.len(), base.len(), "{key}: the count");
    for (now, base) in now.iter().zip(&base) {
        assert_eq!(now[name], base[name], "{key}: the {name}");
        let (now_members, base_members) = (
            now[member].as_object().expect(member),
            base[member].as_object().expect(member),
        );
        assert_eq!(
            now_members.keys().collect::<Vec<_>>(),
            base_members.keys().collect::<Vec<_>>(),
            "{key} {}: the members of {member}",
            now[name]
        );
        for (door, answer) in now_members {
            assert_eq!(
                answer, &base_members[door],
                "{key} {}, {member}, {door}",
                now[name]
            );
        }
    }
}

/// The recorder: writes the vector. Run once, on the base.
#[tokio::test]
async fn record() {
    if std::env::var("BSV_RECORD_843W1").is_err() {
        return;
    }
    let text = serde_json::to_string_pretty(&compute().await).unwrap();
    std::fs::write(support::VECTOR, text + "\n").unwrap();
}

#[tokio::test]
async fn every_wire_door_writes_and_reads_the_bases_bytes_843w1() {
    let (now, base) = (compute().await, recorded());
    assert_eq!(entries(&base, "ids").len(), IDS as usize);
    same("ids", "id", "wires", &now, &base);
    // The reading is not vacuous: each call answered a value.
    for entry in entries(&now, "ids") {
        for call in [
            "create_action_result",
            "sign_action_result",
            "relinquish_output_result",
            "list_actions_result",
            "list_outputs_result",
        ] {
            assert!(
                entry["wires"][call].get("ok").is_some(),
                "{call} of {}: {}",
                entry["id"],
                entry["wires"][call]
            );
        }
    }
}

#[tokio::test]
async fn every_frame_carries_the_decoded_text_of_its_id_unreversed_843w1() {
    // With no recording: `compute` asserts, door by door, that each frame's
    // 32 bytes are `hex::decode` of the id's text, and that no id is its own
    // reverse. Here the same on the plainest door, read back.
    let now = compute().await;
    for entry in entries(&now, "ids") {
        let id = entry["id"].as_str().unwrap();
        let wires = &entry["wires"];
        assert_eq!(wires["txid_hex"], id, "the wire's 32 bytes are the text's");
        assert_eq!(wires["txid_hex_read"], id);
        assert!(wires["outpoint"].as_str().unwrap().starts_with(id));
        assert!(wires["outpoint_read"].as_str().unwrap().starts_with(id));
        let reversed: String = hex::encode(
            hex::decode(id)
                .unwrap()
                .into_iter()
                .rev()
                .collect::<Vec<_>>(),
        );
        for (door, bytes) in wires.as_object().unwrap() {
            let bytes = bytes.to_string();
            assert!(
                !bytes.contains(&reversed),
                "{door} of {id} carries the id reversed"
            );
        }
    }
}

#[tokio::test]
async fn the_whole_recording_is_what_the_tree_answers_843w1() {
    let (mut now, mut base) = (compute().await, recorded());
    for value in [&mut now, &mut base] {
        value.as_object_mut().unwrap().remove("source");
    }
    remove_doors_gone(&mut base);
    take_cells_moved(&mut now, &mut base);
    assert!(now == base, "compute() is not the recorded vector");
}

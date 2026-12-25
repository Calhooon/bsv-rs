//! Every byte member of the wallet's JSON forms reads what the reference's
//! reader reads (#1859): an array of byte numbers, or the object
//! `JSON.stringify` writes of a `Uint8Array`, `{"0":1,"1":2}`.
//!
//! The rows are the reference's own answers (`normalizeBRC100ByteArray`,
//! `ts-stack@edf6e03` `BRC100ByteEncoding.ts:45-86`), recorded by
//! `support/wallet_byte_object_1859.mjs`. Here each is read through the ten
//! members a caller of this crate can read; the four answers of the key calls,
//! private to the HTTP substrate, read the same rows in
//! `src/wallet/substrates/http_json/key_requests_1859_tests.rs`, and
//! `wallet_json_byte_members.rs` holds the list of the fourteen.
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::wallet::{
    CreateActionArgs, CreateActionResult, InternalizeActionArgs, ListOutputsResult,
    RevealCounterpartyKeyLinkageResult, RevealSpecificKeyLinkageResult, ReviewActionResult,
    SignActionResult, SignableTransaction,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

#[path = "support/raw_bytes_1859.rs"]
mod raw_bytes;
#[path = "support/wallet_byte_object_1859.rs"]
mod recorded;

/// A member's bytes read from a body, or the words of the refusal.
type Read = Result<Option<Vec<u8>>, String>;

/// A member: its name, whether it still reads the hex text this crate wrote
/// through 0.9.1, a body with the member at `$`, and its two readings: the
/// body as text, as a `Value`, and from a deserializer that hands raw bytes.
struct Member {
    name: &'static str,
    hex: bool,
    body: &'static str,
    text: fn(&str) -> Read,
    value: fn(Value) -> Read,
    raw: fn(raw_bytes::Handed<'_>) -> Read,
}

impl Member {
    fn body(&self, member: &str) -> String {
        self.body.replace('$', member)
    }
}

fn text<T: DeserializeOwned>(body: &str, member: fn(T) -> Option<Vec<u8>>) -> Read {
    serde_json::from_str(body)
        .map(member)
        .map_err(|e| e.to_string())
}

fn value<T: DeserializeOwned>(body: Value, member: fn(T) -> Option<Vec<u8>>) -> Read {
    serde_json::from_value(body)
        .map(member)
        .map_err(|e| e.to_string())
}

fn raw<'de, T: serde::Deserialize<'de>>(
    body: raw_bytes::Handed<'de>,
    member: fn(T) -> Option<Vec<u8>>,
) -> Read {
    T::deserialize(body).map(member).map_err(|e| e.to_string())
}

macro_rules! member {
    ($name:literal, $hex:literal, $body:expr, $ty:ty, $member:expr) => {
        Member {
            name: $name,
            hex: $hex,
            body: $body,
            text: |body| text::<$ty>(body, $member),
            value: |body| value::<$ty>(body, $member),
            raw: |body| raw::<$ty>(body, $member),
        }
    };
}

const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

/// The linkage bodies carry a key at `KEY`, written in by [`members`].
const COUNTERPARTY: &str = r#"{"prover":"KEY","verifier":"KEY","counterparty":"KEY","revelationTime":"t","encryptedLinkage":$,"encryptedLinkageProof":[1]}"#;
const SPECIFIC: &str = r#"{"prover":"KEY","verifier":"KEY","counterparty":"KEY","protocolID":[2,"a protocol"],"keyID":"1","proofType":0,"encryptedLinkage":[1],"encryptedLinkageProof":$}"#;

fn members() -> [Member; 10] {
    [
        member!(
            "CreateActionArgs.inputBEEF",
            false,
            r#"{"description":"d","inputBEEF":$}"#,
            CreateActionArgs,
            |read| read.input_beef
        ),
        member!(
            "CreateActionResult.tx",
            false,
            r#"{"tx":$}"#,
            CreateActionResult,
            |read| read.tx
        ),
        member!(
            "CreateActionResult.beef",
            true,
            r#"{"beef":$}"#,
            CreateActionResult,
            |read| read.beef
        ),
        member!(
            "SignableTransaction.tx",
            false,
            r#"{"reference":"","tx":$}"#,
            SignableTransaction,
            |read| Some(read.tx)
        ),
        member!(
            "SignActionResult.tx",
            false,
            r#"{"tx":$}"#,
            SignActionResult,
            |read| read.tx
        ),
        member!(
            "InternalizeActionArgs.tx",
            false,
            r#"{"tx":$,"outputs":[],"description":"d"}"#,
            InternalizeActionArgs,
            |read| Some(read.tx)
        ),
        member!(
            "ListOutputsResult.BEEF",
            false,
            r#"{"totalOutputs":0,"BEEF":$,"outputs":[]}"#,
            ListOutputsResult,
            |read| read.beef
        ),
        member!(
            "ReviewActionResult.competingBeef",
            true,
            r#"{"txid":"","status":"success","competingBeef":$}"#,
            ReviewActionResult,
            |read| read.competing_beef
        ),
        member!(
            "KeyLinkageResult.encryptedLinkage",
            false,
            COUNTERPARTY,
            RevealCounterpartyKeyLinkageResult,
            |read| Some(read.linkage.encrypted_linkage)
        ),
        member!(
            "KeyLinkageResult.encryptedLinkageProof",
            false,
            SPECIFIC,
            RevealSpecificKeyLinkageResult,
            |read| Some(read.linkage.encrypted_linkage_proof)
        ),
    ]
}

fn body(member: &Member, text: &str) -> String {
    member.body(text).replace("KEY", KEY)
}

#[test]
fn every_member_reads_each_recorded_row_as_the_reference_does() {
    let mut differ = std::collections::BTreeSet::new();
    let rows = recorded::rows();
    let mut read_same = 0;
    let mut refused_by_both = 0;
    for row in &rows {
        for member in members() {
            let ours = (member.text)(&body(&member, &row.text));
            // The hex text of the two older members, stated in docs/DIVERGENCES.md
            let expected = match (member.hex, row.text.as_str()) {
                (true, r#""0102""#) => Some(vec![1, 2]),
                (true, r#""""#) => Some(Vec::new()),
                _ => row.bytes.clone(),
            };
            let name = format!("{} of {}", member.name, row.name());
            if recorded::STATED.contains(&row.text.as_str()) {
                assert!(ours.is_err() && expected.is_some(), "{name}: {ours:?}");
                differ.insert(row.text.clone());
                continue;
            }
            // A null optional member is an absent one; the reference reads no bytes there.
            assert_eq!(ours.clone().ok().flatten(), expected, "{name}: {ours:?}");
        }
        match (&row.bytes, differ.contains(&row.text)) {
            (_, true) => {}
            (Some(_), _) => read_same += 1,
            (None, _) => refused_by_both += 1,
        }
    }
    assert_eq!(
        differ.len(),
        recorded::STATED.len(),
        "a stated row is not recorded"
    );
    assert_eq!(
        (rows.len(), read_same, refused_by_both, differ.len()),
        (85, 29, 51, 5),
        "rows recorded, read to the same bytes, refused by both, stated"
    );
}

#[test]
fn a_body_held_as_a_value_reads_as_its_text_does() {
    for row in recorded::rows() {
        // What serde_json cannot hold as a value is refused before a member is asked.
        let Ok(held) = serde_json::from_str::<Value>(&row.text) else {
            continue;
        };
        for member in members() {
            let mut whole: Value = serde_json::from_str(&body(&member, "null")).unwrap();
            let name = member.name.split('.').nth(1).unwrap();
            whole[name] = held.clone();
            assert_eq!(
                (member.value)(whole).ok(),
                (member.text)(&body(&member, &row.text)).ok(),
                "{} of {}",
                member.name,
                row.name()
            );
        }
    }
}

/// A deserializer that is no text hands a byte buffer as bytes, not as a
/// sequence (`visit_bytes`, `visit_byte_buf`): every member reads them, as the
/// reference's reader takes a `Uint8Array` as it stands
/// (`BRC100ByteEncoding.ts:82`), an empty one included.
#[test]
fn every_member_reads_raw_bytes_from_a_deserializer_that_is_no_text() {
    let mut refused = Vec::new();
    for member in members() {
        let text = body(&member, &serde_json::to_string(raw_bytes::RAW).unwrap());
        let value: Value = serde_json::from_str(&text).unwrap();
        for bytes in [&[1, 2, 255][..], &[]] {
            for owned in [false, true] {
                let handed = raw_bytes::Handed {
                    value: &value,
                    bytes,
                    owned,
                };
                let read = (member.raw)(handed);
                if read != Ok(Some(bytes.to_vec())) {
                    refused.push(format!(
                        "{} of {bytes:?}, owned {owned}: {read:?}",
                        member.name
                    ));
                }
            }
        }
    }
    assert!(refused.is_empty(), "{} of 40: {refused:#?}", refused.len());
}

/// What these members refused before is refused in the same words, save where
/// in an object the refusal stands: serde's own `Vec<u8>` reader is the judge.
#[test]
fn a_refusal_keeps_the_words_of_serdes_own_reader() {
    #[derive(serde::Deserialize)]
    struct Before {
        #[serde(rename = "tx")]
        _tx: Vec<u8>,
    }
    let words = |error: serde_json::Error| {
        let text = error.to_string();
        (error.is_eof(), error.is_syntax(), text)
    };
    let mut refused = 0;
    let truncated = ["{\"0\":", "{\"0\":1", "[1,", "{\"0\" 1}", "\"01"].map(String::from);
    for text in (recorded::rows().into_iter().map(|row| row.text)).chain(truncated) {
        let whole = format!(r#"{{"reference":"","tx":{text}}}"#);
        let Err(now) = serde_json::from_str::<SignableTransaction>(&whole) else {
            continue;
        };
        refused += 1;
        let before = serde_json::from_str::<Before>(&whole).err().unwrap();
        if text.trim_start().starts_with('{') {
            // The object is read before it is judged: a truncated or malformed
            // one is answered as such, one that is no bytes in the older words.
            let kept = now
                .to_string()
                .starts_with("invalid type: map, expected a sequence at line ");
            assert!(kept || now.is_syntax() || now.is_eof(), "{text}: {now}");
        } else {
            assert_eq!(words(now), words(before), "{text}");
        }
    }
    assert!(refused > 40, "{refused}");
}

/// The object is read before it is judged, so a value in it that the JSON
/// reader refuses in any document is refused in that reader's words, where
/// serde's own `Vec<u8>` reader refused the object unread.
#[test]
fn a_value_no_json_document_may_hold_is_refused_in_the_json_readers_words() {
    for (text, words) in [
        (r#"{"0":1e400}"#, "number out of range at line "),
        (r#"{"0":"\ud800"}"#, "unexpected end of hex escape at line "),
        (
            r#"{"0":[256]}"#,
            "invalid type: map, expected a sequence at line ",
        ),
    ] {
        let whole = format!(r#"{{"reference":"","tx":{text}}}"#);
        let refused = serde_json::from_str::<SignableTransaction>(&whole).err();
        let refused = refused.unwrap().to_string();
        assert!(refused.starts_with(words), "{text}: {refused}");
    }
}

#[test]
fn the_writer_writes_an_array_whichever_form_was_read() {
    for member in ["[1,2]", r#"{"0":1,"1":2}"#, r#"{"1":2,"0":1}"#] {
        let read: InternalizeActionArgs = serde_json::from_str(&format!(
            r#"{{"tx":{member},"description":"d","outputs":[]}}"#
        ))
        .unwrap();
        assert_eq!(
            serde_json::to_string(&read).unwrap(),
            r#"{"tx":[1,2],"outputs":[],"description":"d"}"#
        );
        let linkage = COUNTERPARTY.replace("KEY", KEY).replace('$', member);
        let read: RevealCounterpartyKeyLinkageResult = serde_json::from_str(&linkage).unwrap();
        let written = serde_json::to_value(&read).unwrap();
        assert_eq!(written["encryptedLinkage"], serde_json::json!([1, 2]));
        let read: CreateActionResult =
            serde_json::from_str(&format!(r#"{{"tx":{member},"beef":{member}}}"#)).unwrap();
        assert_eq!(
            serde_json::to_string(&read).unwrap(),
            r#"{"tx":[1,2],"beef":[1,2]}"#
        );
    }
}

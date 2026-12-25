//! The members of the wallet's JSON forms that hold bytes, each in the form
//! the reference writes and reads (`ts-stack@a970d46b`,
//! `packages/sdk/src/wallet/Wallet.interfaces.ts`).
//!
//! A review result's `competingBeef` is the reference's `BEEF`, `Byte[] |
//! Uint8Array` (`Wallet.interfaces.ts:161,357`), written as an array of byte
//! numbers and read only as one (`byteArray` in the toolbox's
//! `WalletErrorFromJson.ts:62-81,110-113`; the form of the member in the
//! SDK's own fixture, `wallet/substrates/__tests/HTTPWalletJSON.test.ts:606-611`,
//! `competingBeef: [1, 2, 3]`, a fixture that shows the JSON form, its bytes
//! refused there as a malformed bundle). Through 0.9.1 this crate's serde wrote it as
//! one hex text, so a reader that follows the reference could not read a
//! review result this crate wrote. `CreateActionResult.beef`, a member the
//! reference does not declare, carries a name the reference reads as bytes
//! wherever it stands (`walletByteFieldNames`, `BRC100ByteEncoding.ts:5-23`),
//! and was written as hex too. Both are written as arrays now, and both are
//! still read from the hex text this crate wrote before.
//!
//! What each member reads of the two JSON forms of a byte sequence is
//! `wallet_json_byte_object_1859.rs`.
//!
//! The last test holds the class: every field of a serde struct under
//! `src/wallet` that holds bytes is a row of `MEMBERS`, with the helper that
//! writes it and the reference's form beside it, so a member added or changed
//! without a row fails here.

#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::wallet::{CreateActionResult, ReviewActionResult, ReviewActionResultStatus, Txid};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;

const TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const COMPETING: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn txid(text: &str) -> Txid {
    text.parse().unwrap()
}

fn review(beef: Option<Vec<u8>>) -> ReviewActionResult {
    ReviewActionResult {
        txid: Some(txid(TXID)),
        status: ReviewActionResultStatus::DoubleSpend,
        competing_txs: Some(vec![txid(COMPETING)]),
        competing_beef: beef,
    }
}

#[test]
fn a_review_result_writes_its_competing_beef_as_an_array_of_byte_numbers() {
    // The form of the reference's member in its own fixture
    // (`HTTPWalletJSON.test.ts:606-611`, `competingBeef: [1, 2, 3]`): the
    // fixture shows the member's JSON form; in the reference's test those
    // bytes are refused as a malformed bundle.
    let reference = json!({
        "txid": TXID,
        "status": "doubleSpend",
        "competingTxs": [COMPETING],
        "competingBeef": [1, 2, 3]
    });
    let written = serde_json::to_value(review(Some(vec![1, 2, 3]))).unwrap();
    assert_eq!(written, reference);
    let read: ReviewActionResult = serde_json::from_value(reference).unwrap();
    assert_eq!(read, review(Some(vec![1, 2, 3])));
}

#[test]
fn a_review_result_reads_the_hex_competing_beef_this_crate_wrote_through_0_9_1() {
    let legacy = json!({
        "txid": TXID,
        "status": "doubleSpend",
        "competingTxs": [COMPETING],
        "competingBeef": "0102ff"
    });
    let read: ReviewActionResult = serde_json::from_value(legacy).unwrap();
    assert_eq!(read.competing_beef, Some(vec![1, 2, 0xff]));
}

#[test]
fn a_review_result_round_trips_and_refuses_what_is_no_bytes() {
    for beef in [None, Some(vec![]), Some((0..=255).collect::<Vec<u8>>())] {
        let value = review(beef);
        let text = serde_json::to_string(&value).unwrap();
        assert_eq!(
            serde_json::from_str::<ReviewActionResult>(&text).unwrap(),
            value
        );
    }
    let absent = serde_json::to_value(review(None)).unwrap();
    assert!(absent.get("competingBeef").is_none(), "{absent}");
    let null = json!({"txid": TXID, "status": "success", "competingBeef": null});
    let read: ReviewActionResult = serde_json::from_value(null).unwrap();
    assert_eq!(read.competing_beef, None);
    for bad in [
        json!([256]),
        json!([-1]),
        json!([1.5]),
        json!("0g"),
        json!(7),
        json!({}),
    ] {
        let value = json!({"txid": TXID, "status": "doubleSpend", "competingBeef": bad});
        assert!(
            serde_json::from_value::<ReviewActionResult>(value).is_err(),
            "{bad} read as bytes"
        );
    }
}

#[test]
fn a_create_action_result_writes_its_beef_as_an_array_and_reads_the_older_hex() {
    let result = CreateActionResult {
        beef: Some(vec![0xbe, 0xef]),
        ..Default::default()
    };
    let written = serde_json::to_value(&result).unwrap();
    assert_eq!(written, json!({"beef": [0xbe, 0xef]}));
    let back: CreateActionResult = serde_json::from_value(written).unwrap();
    assert_eq!(back.beef, Some(vec![0xbe, 0xef]));
    let legacy: CreateActionResult = serde_json::from_value(json!({"beef": "beef"})).unwrap();
    assert_eq!(legacy.beef, Some(vec![0xbe, 0xef]));
    let absent = serde_json::to_value(CreateActionResult::default()).unwrap();
    assert_eq!(absent, json!({}));
}

/// Reads `value` as the member `name` of each of the two types that carry
/// the helper, and answers the bytes each read or the words each refused with.
fn read_both(name: &str, value: serde_json::Value) -> [Result<Option<Vec<u8>>, String>; 2] {
    let review = |value: serde_json::Value| {
        let mut body = json!({"txid": TXID, "status": "doubleSpend"});
        if name == "competingBeef" {
            body["competingBeef"] = value;
        }
        serde_json::from_value::<ReviewActionResult>(body)
            .map(|read| read.competing_beef)
            .map_err(|e| e.to_string())
    };
    let create = |value: serde_json::Value| {
        let mut body = json!({});
        if name == "beef" {
            body["beef"] = value;
        }
        serde_json::from_value::<CreateActionResult>(body)
            .map(|read| read.beef)
            .map_err(|e| e.to_string())
    };
    [review(value.clone()), create(value)]
}

/// Each case for both members: the member's value, then what is read.
fn both(value: serde_json::Value) -> [Result<Option<Vec<u8>>, String>; 2] {
    let [review, _] = read_both("competingBeef", value.clone());
    let [_, create] = read_both("beef", value);
    [review, create]
}

#[test]
fn both_members_read_an_array_and_the_hex_text_and_none_for_null_or_absent() {
    for read in both(json!([0, 1, 255])) {
        assert_eq!(read, Ok(Some(vec![0, 1, 255])));
    }
    for read in both(json!([])) {
        assert_eq!(read, Ok(Some(vec![])));
    }
    for read in both(json!("00a1FF")) {
        assert_eq!(read, Ok(Some(vec![0, 0xa1, 0xff])));
    }
    for read in both(json!("")) {
        assert_eq!(read, Ok(Some(vec![])));
    }
    for read in both(json!(null)) {
        assert_eq!(read, Ok(None));
    }
    // Absent: neither member written.
    for read in read_both("none", json!(null)) {
        assert_eq!(read, Ok(None));
    }
    // The same through text, where the reader streams the member.
    let text = r#"{"txid":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","status":"doubleSpend","competingBeef":[7,8]}"#;
    let read: ReviewActionResult = serde_json::from_str(text).unwrap();
    assert_eq!(read.competing_beef, Some(vec![7, 8]));
    let read: CreateActionResult = serde_json::from_str(r#"{"beef":"0708"}"#).unwrap();
    assert_eq!(read.beef, Some(vec![7, 8]));
}

#[test]
fn both_members_refuse_a_number_that_is_no_byte_in_the_element_words() {
    for (bad, words) in [
        (json!([256]), "invalid value: integer `256`, expected u8"),
        (json!([1, -1]), "invalid value: integer `-1`, expected u8"),
        (
            json!([1.5]),
            "invalid type: floating point `1.5`, expected u8",
        ),
        (json!(["01"]), "invalid type: string \"01\", expected u8"),
    ] {
        for read in both(bad.clone()) {
            assert_eq!(read, Err(words.to_string()), "{bad}");
        }
    }
}

#[test]
fn both_members_refuse_a_value_of_another_json_type_in_the_helpers_words() {
    for (bad, words) in [
        (
            json!(7),
            "invalid type: integer `7`, expected an array of byte numbers or a hex text",
        ),
        (
            json!(true),
            "invalid type: boolean `true`, expected an array of byte numbers or a hex text",
        ),
        (
            json!({}),
            "invalid type: map, expected an array of byte numbers or a hex text",
        ),
        (json!("0g"), "Invalid character 'g' at position 1"),
        (json!("abc"), "Odd number of digits"),
    ] {
        for read in both(bad.clone()) {
            assert_eq!(read, Err(words.to_string()), "{bad}");
        }
    }
}

/// A field of a serde struct under `src/wallet` that holds bytes: its file,
/// struct, field and type as the source writes them, the serde helper that
/// writes or reads it (`default` for serde's own, an array of byte numbers), and the
/// reference's form of the member at `ts-stack@a970d46b` (the line of
/// `Wallet.interfaces.ts`, or the reason there is none).
struct Member {
    file: &'static str,
    holder: &'static str,
    field: &'static str,
    ty: &'static str,
    helper: &'static str,
    reference: &'static str,
}

const fn m(
    file: &'static str,
    holder: &'static str,
    field: &'static str,
    ty: &'static str,
    helper: &'static str,
    reference: &'static str,
) -> Member {
    Member {
        file,
        holder,
        field,
        ty,
        helper,
        reference,
    }
}

const T: &str = "src/wallet/types.rs";
const A: &str = "src/wallet/types/actions.rs";
const G: &str = "src/wallet/types/action_args.rs";
const O: &str = "src/wallet/types/outputs.rs";
const L: &str = "src/wallet/types/linkage.rs";
const K: &str = "src/wallet/substrates/http_json/key_requests.rs";
const W: &str = "src/wallet/substrates/result_values/wire.rs";
const OV: &str = "Option<Vec<u8>>";
const V: &str = "Vec<u8>";
const HEX: &str = "HexString, hex text";
const BYTES: &str = "Byte[], array of byte numbers";

/// The one reader of a `Byte[]` member, which takes the array and the object
/// `JSON.stringify` writes of a `Uint8Array` (#1859).
const REQUIRED: &str = "byte_array::byte_member";
const OPTIONAL: &str = "byte_array::optional_byte_member";

/// Every row is equal to the reference's form: a script as hex text, the
/// signable reference as base64, every other member an array of byte numbers.
const MEMBERS: &[Member] = &[
    m(
        A,
        "CreateActionInput",
        "unlocking_script",
        OV,
        "hex_bytes_option",
        HEX,
    ),
    m(
        A,
        "CreateActionOutput",
        "locking_script",
        V,
        "hex_bytes",
        HEX,
    ),
    m(
        A,
        "ReviewActionResult",
        "competing_beef",
        OV,
        "byte_array_option",
        "BEEF :357",
    ),
    m(
        A,
        "SignableTransaction",
        "tx",
        V,
        REQUIRED,
        "AtomicBEEF :370",
    ),
    m(
        A,
        "SignableTransaction",
        "reference",
        V,
        "base64_bytes",
        "Base64String :371",
    ),
    m(
        A,
        "CreateActionResult",
        "tx",
        OV,
        OPTIONAL,
        "AtomicBEEF :393",
    ),
    m(
        A,
        "CreateActionResult",
        "beef",
        OV,
        "byte_array_option",
        "no member; a byte name, BRC100ByteEncoding.ts:7",
    ),
    m(
        A,
        "WalletActionInput",
        "source_locking_script",
        OV,
        "hex_bytes_option",
        HEX,
    ),
    m(
        A,
        "WalletActionInput",
        "unlocking_script",
        OV,
        "hex_bytes_option",
        HEX,
    ),
    m(
        A,
        "WalletActionOutput",
        "locking_script",
        OV,
        "hex_bytes_option",
        HEX,
    ),
    m(
        O,
        "WalletOutput",
        "locking_script",
        OV,
        "hex_bytes_option",
        HEX,
    ),
    m(
        G,
        "CreateActionArgs",
        "input_beef",
        OV,
        OPTIONAL,
        "BEEF :411",
    ),
    m(
        G,
        "SignActionSpend",
        "unlocking_script",
        V,
        "hex_bytes",
        HEX,
    ),
    m(G, "SignActionResult", "tx", OV, OPTIONAL, "AtomicBEEF :460"),
    m(
        T,
        "InternalizeActionArgs",
        "tx",
        V,
        REQUIRED,
        "AtomicBEEF :622",
    ),
    m(O, "ListOutputsResult", "beef", OV, OPTIONAL, "BEEF :671"),
    m(
        L,
        "KeyLinkageResult",
        "encrypted_linkage",
        V,
        REQUIRED,
        BYTES,
    ),
    m(
        L,
        "KeyLinkageResult",
        "encrypted_linkage_proof",
        V,
        REQUIRED,
        BYTES,
    ),
    m(K, "JsonEncryptRequest", "plaintext", V, "default", BYTES),
    m(K, "JsonEncryptResponse", "ciphertext", V, REQUIRED, BYTES),
    m(K, "JsonDecryptRequest", "ciphertext", V, "default", BYTES),
    m(K, "JsonDecryptResponse", "plaintext", V, REQUIRED, BYTES),
    m(K, "JsonCreateHmacRequest", "data", V, "default", BYTES),
    m(K, "JsonCreateHmacResponse", "hmac", V, REQUIRED, BYTES),
    m(K, "JsonVerifyHmacRequest", "data", V, "default", BYTES),
    m(K, "JsonVerifyHmacRequest", "hmac", V, "default", BYTES),
    m(
        K,
        "JsonCreateSignatureRequest",
        "data",
        OV,
        "default",
        BYTES,
    ),
    m(
        K,
        "JsonCreateSignatureRequest",
        "hash_to_directly_sign",
        OV,
        "default",
        BYTES,
    ),
    m(
        K,
        "JsonCreateSignatureResponse",
        "signature",
        V,
        REQUIRED,
        BYTES,
    ),
    m(
        K,
        "JsonVerifySignatureRequest",
        "data",
        OV,
        "default",
        BYTES,
    ),
    m(
        K,
        "JsonVerifySignatureRequest",
        "hash_to_directly_verify",
        OV,
        "default",
        BYTES,
    ),
    m(
        K,
        "JsonVerifySignatureRequest",
        "signature",
        V,
        "default",
        BYTES,
    ),
    m(
        W,
        "Signable",
        "tx",
        "[u8; 0]",
        "default",
        "presence only, no bytes read",
    ),
    m(
        W,
        "Action",
        "tx",
        "Option<[u8; 0]>",
        "default",
        "presence only, no bytes read",
    ),
    m(
        W,
        "Outputs",
        "beef",
        "Option<[u8; 0]>",
        "default",
        "presence only, no bytes read",
    ),
];

/// Every field of a struct deriving `Serialize` or `Deserialize` under
/// `src/wallet` (test files aside) whose type holds bytes, with the `with`
/// helper of its serde attribute: `file holder field type helper`.
fn scanned() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut stack = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wallet")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap();
            if Path::new(name).extension().is_none_or(|ext| ext != "rs")
                || name.ends_with("_tests.rs")
                || name == "tests.rs"
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let rel = path
                .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            scan_file(&rel, &text, &mut found);
        }
    }
    found
}

fn scan_file(rel: &str, text: &str, found: &mut BTreeSet<String>) {
    let (mut serde_derive, mut holder, mut attr) = (false, None::<String>, String::new());
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("#[derive(") {
            serde_derive = t.contains("Serialize") || t.contains("Deserialize");
            continue;
        }
        let words: Vec<&str> = t.split_whitespace().collect();
        if let Some(i) = words.iter().position(|w| *w == "struct") {
            let named = words
                .get(i + 1)
                .map(|w| w.split(['<', '{', ';', '(']).next().unwrap());
            holder = (serde_derive && t.ends_with('{')).then(|| named.unwrap().to_string());
            serde_derive = false;
            attr.clear();
            continue;
        }
        if t == "}" {
            holder = None;
            continue;
        }
        let Some(holder) = holder.as_deref() else {
            continue;
        };
        if t.starts_with("#[serde(") || (!attr.is_empty() && !attr.ends_with(")]")) {
            attr.push_str(t);
            continue;
        }
        if t.starts_with("///") || t.starts_with("//") {
            continue;
        }
        let field = t
            .trim_start_matches("pub(super) ")
            .trim_start_matches("pub(crate) ");
        let field = field.trim_start_matches("pub ");
        if let Some((name, ty)) = field.split_once(": ") {
            let ty = ty.trim_end_matches(',');
            if (ty.contains("Vec<u8>") || ty.contains("[u8;")) && !ty.contains("Vec<Vec") {
                let helper = attr
                    .split("with = \"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    .unwrap_or("default");
                found.insert(format!("{rel} {holder} {name} {ty} {helper}"));
            }
            attr.clear();
        }
    }
}

#[test]
fn every_byte_member_of_the_wallet_json_forms_is_a_row_with_the_references_form() {
    let table: BTreeSet<String> = MEMBERS
        .iter()
        .map(|r| format!("{} {} {} {} {}", r.file, r.holder, r.field, r.ty, r.helper))
        .collect();
    assert_eq!(table.len(), MEMBERS.len(), "a row is written twice");
    let found = scanned();
    let unlisted: Vec<_> = found.difference(&table).collect();
    let gone: Vec<_> = table.difference(&found).collect();
    assert!(
        unlisted.is_empty() && gone.is_empty(),
        "a byte member of the wallet's JSON forms without its row (add it to MEMBERS beside the \
         reference's form at its head): {unlisted:#?}\nrows naming no member: {gone:#?}"
    );
    assert_eq!(MEMBERS.len(), 35);
    // Of the reference's `Byte[]` members, the fourteen this crate reads go
    // through the one reader of both JSON forms (#1859): twelve by its own
    // helper, two by the one that also takes the older hex text. Serde's own
    // reader is left the requests, which are written alone, and the presences.
    let read = |helpers: &[&str]| {
        MEMBERS
            .iter()
            .filter(|r| helpers.contains(&r.helper))
            .count()
    };
    assert_eq!(read(&[REQUIRED, OPTIONAL]), 12);
    assert_eq!(read(&["byte_array_option"]), 2);
    for row in MEMBERS.iter().filter(|r| r.helper == "default") {
        assert!(
            row.holder.ends_with("Request") || row.ty.contains("[u8; 0]"),
            "{} {} is read by serde's own reader, which refuses the object form",
            row.holder,
            row.field
        );
    }
    for row in MEMBERS {
        assert!(
            !row.reference.is_empty(),
            "{} {} names no reference form",
            row.holder,
            row.field
        );
        // A member the reference holds as bytes is never written as hex by
        // this crate: hex text is the reference's form for a script alone.
        let hex_written = row.helper.starts_with("hex_");
        assert_eq!(
            hex_written,
            row.reference == HEX,
            "{} {}",
            row.holder,
            row.field
        );
    }
}

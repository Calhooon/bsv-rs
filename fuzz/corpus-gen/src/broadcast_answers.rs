//! `fuzz_broadcast_answers`' seeds for its WhatsOnChain door (byte 0 is 2)
//! and its fee policy door (byte 0 is 3), #1322: byte 1 the target's index of
//! the status, the rest the body. WhatsOnChain: the bodies on either side of
//! its acknowledgment rule, over the id of the transaction the target submits
//! (built here as the target builds it). The fee policy: a policy at each
//! place the reader finds a mining fee, each absent member, and each refusal
//! of `policy_rate`. Then one body for the ARC door (byte 0 is 0) and one for
//! the fee policy door that the door's typed reader takes and a
//! `serde_json::Value` refuses.
use super::Corpus;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};

/// The id of the transaction `fuzz_broadcast_answers` submits.
fn submitted_id() -> String {
    let source_script =
        LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
    let mut source = Transaction::new();
    source
        .add_output(TransactionOutput::new(1_000, source_script.clone()))
        .unwrap();
    let mut input = TransactionInput::with_source_transaction(source, 0);
    input.unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(900, source_script))
        .unwrap();
    tx.id()
}

/// The target's index of a status: 200, 201, 202, 204 or 400.
const OK: u8 = 0;
const CREATED: u8 = 2;
const NO_CONTENT: u8 = 4;
const BAD_REQUEST: u8 = 5;

pub(crate) fn add_seeds(answers: &mut Corpus) {
    let id = submitted_id();
    let another = "4d76b00f29e480e0a933cef9d9ffe303d6ab919e2cdb265dd2cea41089baa85a";
    let whatsonchain: [(&str, u8, String); 12] = [
        ("woc-200_id", OK, id.clone()),
        ("woc-200_id_quoted", OK, format!("\"{id}\"")),
        ("woc-200_id_upper_case", OK, id.to_ascii_uppercase()),
        ("woc-200_id_line_ended", OK, format!("\"{id}\"\n")),
        ("woc-201_id", CREATED, id.clone()),
        ("woc-200_empty", OK, String::new()),
        ("woc-200_quotes_alone", OK, "\"\"".to_string()),
        ("woc-200_another_id", OK, another.to_string()),
        ("woc-200_id_cut", OK, id[..63].to_string()),
        ("woc-200_text", OK, "accepted".to_string()),
        ("woc-204_another_id", NO_CONTENT, another.to_string()),
        (
            "woc-400_refusal",
            BAD_REQUEST,
            "unexpected response code 500: 257: txn-already-known".to_string(),
        ),
    ];
    for (name, status, body) in whatsonchain {
        let mut seed = vec![2u8, status];
        seed.extend_from_slice(body.as_bytes());
        answers.add(name, &seed);
    }
    let policy: [(&str, u8, &str); 17] = [
        (
            "policy-200_own_mining_fee",
            OK,
            r#"{"miningFee":{"satoshis":1,"bytes":1000}}"#,
        ),
        (
            "policy-200_nested_mining_fee",
            OK,
            r#"{"policy":{"miningFee":{"satoshis":100,"bytes":1000}},"timestamp":"2026-10-08T12:00:00Z"}"#,
        ),
        (
            "policy-200_own_null_beside_nested",
            OK,
            r#"{"miningFee":null,"policy":{"miningFee":{"satoshis":5,"bytes":10}}}"#,
        ),
        ("policy-200_members_absent", OK, r#"{"miningFee":{}}"#),
        (
            "policy-200_satoshis_zero",
            OK,
            r#"{"miningFee":{"satoshis":0,"bytes":1000}}"#,
        ),
        (
            "policy-200_rate_floored",
            OK,
            r#"{"miningFee":{"satoshis":1,"bytes":3}}"#,
        ),
        (
            "policy-200_rate_rounded_up",
            OK,
            r#"{"miningFee":{"satoshis":3,"bytes":2000}}"#,
        ),
        (
            "policy-200_bytes_zero",
            OK,
            r#"{"miningFee":{"satoshis":1,"bytes":0}}"#,
        ),
        (
            "policy-200_bytes_past_the_bound",
            OK,
            r#"{"miningFee":{"satoshis":1,"bytes":1000000001}}"#,
        ),
        (
            "policy-200_satoshis_past_the_bound",
            OK,
            r#"{"miningFee":{"satoshis":2100000000000001,"bytes":1000000000}}"#,
        ),
        (
            "policy-200_rate_at_the_ceiling",
            OK,
            r#"{"miningFee":{"satoshis":1000000,"bytes":1}}"#,
        ),
        (
            "policy-200_rate_past_the_ceiling",
            OK,
            r#"{"miningFee":{"satoshis":1000001,"bytes":1}}"#,
        ),
        ("policy-200_no_mining_fee", OK, r#"{"policy":{}}"#),
        (
            "policy-200_satoshis_a_fraction",
            OK,
            r#"{"miningFee":{"satoshis":0.5,"bytes":1000}}"#,
        ),
        (
            "policy-200_members_in_a_list",
            OK,
            r#"[{"satoshis":7,"bytes":1000}]"#,
        ),
        ("policy-200_not_json", OK, "<html>busy</html>"),
        (
            "policy-400_refusal",
            BAD_REQUEST,
            r#"{"miningFee":{"satoshis":1,"bytes":1000}}"#,
        ),
    ];
    for (name, status, body) in policy {
        let mut seed = vec![3u8, status];
        seed.extend_from_slice(body.as_bytes());
        answers.add(name, &seed);
    }
    // Two bodies a typed reader takes and a `serde_json::Value` refuses, each
    // found by a run of the target against its own oracle: bytes that are not
    // UTF-8 under a member ARC's reader does not read, and a number past the
    // double range under one the policy's does not.
    let mut seed = vec![0u8, OK];
    seed.extend_from_slice(br#"{"extraInfo":"seen","txStatus":"SEEN_ON_NETWORK","note":""#);
    seed.extend_from_slice(&[0xc8, 0xc6]);
    seed.extend_from_slice(br#""}"#);
    answers.add("arc-200_unread_member_not_utf8", &seed);
    let mut seed = vec![3u8, OK];
    seed.extend_from_slice(br#"{"miningFee":{"satoshis":1,"bytes":1000,"note":1e7000000}}"#);
    answers.add("policy-200_unread_number_past_the_double_range", &seed);
}

/// A tracker door's index of a status in the target's table of its own:
/// 200, 404, 204, 400 or 503.
const TRACKER_OK: u8 = 0;
const TRACKER_NOT_FOUND: u8 = 2;
const TRACKER_NO_CONTENT: u8 = 3;
const TRACKER_BAD_REQUEST: u8 = 4;
const TRACKER_UNAVAILABLE: u8 = 5;

/// The trackers' doors (#1328): byte 0 is 4 (WhatsOnChain's root question),
/// 5 (its height question), 6 (the headers service's root question) or 7
/// (its height question). The root asked is the id of the transaction the
/// target submits, so a body names it, names it in upper case or names
/// another; each field name a tracker reads, a `null` before the other name,
/// a body past the target's cap of 256 bytes, each status of the table.
pub(crate) fn add_tracker_seeds(answers: &mut Corpus) {
    let id = submitted_id();
    let upper = id.to_ascii_uppercase();
    let another = "4d76b00f29e480e0a933cef9d9ffe303d6ab919e2cdb265dd2cea41089baa85a";
    let past_the_cap = format!(r#"{{"merkleroot":"{id}","note":"{}"}}"#, "a".repeat(256));
    let root: [(&str, u8, u8, String); 16] = [
        (
            "tracker-woc_root-200_named",
            4,
            TRACKER_OK,
            format!(r#"{{"merkleroot":"{id}"}}"#),
        ),
        (
            "tracker-woc_root-200_upper_case",
            4,
            TRACKER_OK,
            format!(r#"{{"merkleroot":"{upper}"}}"#),
        ),
        (
            "tracker-woc_root-200_another",
            4,
            TRACKER_OK,
            format!(r#"{{"merkleroot":"{another}"}}"#),
        ),
        (
            "tracker-woc_root-200_missing",
            4,
            TRACKER_OK,
            r#"{"hash":"00"}"#.to_string(),
        ),
        (
            "tracker-woc_root-200_past_the_cap",
            4,
            TRACKER_OK,
            past_the_cap.clone(),
        ),
        (
            "tracker-woc_root-404",
            4,
            TRACKER_NOT_FOUND,
            "Not Found".to_string(),
        ),
        ("tracker-woc_root-204", 4, TRACKER_NO_CONTENT, String::new()),
        (
            "tracker-woc_root-503",
            4,
            TRACKER_UNAVAILABLE,
            "busy".to_string(),
        ),
        (
            "tracker-headers_root-200_named",
            6,
            TRACKER_OK,
            format!(r#"{{"merkleroot":"{id}"}}"#),
        ),
        (
            "tracker-headers_root-200_other_name",
            6,
            TRACKER_OK,
            format!(r#"{{"merkleRoot":"{upper}"}}"#),
        ),
        (
            "tracker-headers_root-200_null_before_other_name",
            6,
            TRACKER_OK,
            format!(r#"{{"merkleroot":null,"merkleRoot":"{id}"}}"#),
        ),
        (
            "tracker-headers_root-200_both_names",
            6,
            TRACKER_OK,
            format!(r#"{{"merkleroot":"{another}","merkleRoot":"{id}"}}"#),
        ),
        (
            "tracker-headers_root-200_neither_name",
            6,
            TRACKER_OK,
            "{}".to_string(),
        ),
        (
            "tracker-headers_root-200_past_the_cap",
            6,
            TRACKER_OK,
            past_the_cap,
        ),
        (
            "tracker-headers_root-404",
            6,
            TRACKER_NOT_FOUND,
            String::new(),
        ),
        (
            "tracker-headers_root-400",
            6,
            TRACKER_BAD_REQUEST,
            "bad height".to_string(),
        ),
    ];
    let height: [(&str, u8, u8, &str); 12] = [
        (
            "tracker-woc_height-200",
            5,
            TRACKER_OK,
            r#"{"chain":"main","blocks":800000}"#,
        ),
        (
            "tracker-woc_height-200_past_u32",
            5,
            TRACKER_OK,
            r#"{"blocks":4294967296}"#,
        ),
        (
            "tracker-woc_height-200_a_fraction",
            5,
            TRACKER_OK,
            r#"{"blocks":1.5}"#,
        ),
        (
            "tracker-woc_height-200_not_json",
            5,
            TRACKER_OK,
            "<html>busy</html>",
        ),
        ("tracker-woc_height-404", 5, TRACKER_NOT_FOUND, "Not Found"),
        ("tracker-woc_height-503", 5, TRACKER_UNAVAILABLE, ""),
        (
            "tracker-headers_height-200_height",
            7,
            TRACKER_OK,
            r#"{"height":800000}"#,
        ),
        (
            "tracker-headers_height-200_block_height",
            7,
            TRACKER_OK,
            r#"{"blockHeight":800001}"#,
        ),
        (
            "tracker-headers_height-200_blocks",
            7,
            TRACKER_OK,
            r#"{"blocks":800002}"#,
        ),
        (
            "tracker-headers_height-200_null_before_others",
            7,
            TRACKER_OK,
            r#"{"height":null,"blockHeight":null,"blocks":7}"#,
        ),
        (
            "tracker-headers_height-200_none",
            7,
            TRACKER_OK,
            r#"{"hash":"00"}"#,
        ),
        ("tracker-headers_height-404", 7, TRACKER_NOT_FOUND, ""),
    ];
    for (name, door, status, body) in root {
        let mut seed = vec![door, status];
        seed.extend_from_slice(body.as_bytes());
        answers.add(name, &seed);
    }
    for (name, door, status, body) in height {
        let mut seed = vec![door, status];
        seed.extend_from_slice(body.as_bytes());
        answers.add(name, &seed);
    }
}

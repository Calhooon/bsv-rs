//! The default mode's splice operand and `OP_SPLIT` position bounds are the
//! reference head's (bsv-rs#1079; `ts-stack@57c5f130`
//! `packages/sdk/src/script/Spend.ts:29-34`, `#readSpliceOperand` at
//! `:552-570`, `OP_SPLIT` at `:1915-1938`).
//!
//! At its head the reference reads an `OP_SUBSTR`, `OP_LEFT` or `OP_RIGHT`
//! operand by the node's checked `int64` path in every mode: the
//! minimal-encoding check when MINIMALDATA holds, an operand longer than nine
//! bytes refused before it is decoded, a sign-magnitude value outside the
//! signed 64-bit range refused, both in `script number overflow`, the value
//! then saturated to the `int` range. `OP_SPLIT` refuses a position above
//! `INT32_MAX` beside its range check, in one sentence that names the bound.
//! Until #1079 this crate's default mode read the pin's reader (`edf6e03`,
//! bsv-rs#382: an operand past 8 bytes by its first 8 in two's complement,
//! the rest unread) and the pin's `OP_SPLIT` sentence.
//!
//! Every cell is `vectors/script_splice_bounds_1079.json`, recorded by
//! `support/script_splice_bounds_1079.mjs` from the unmodified reference at
//! the pin and at the head under Node v22.18.0; each test asserts the head's
//! verdict and words, and the vector's pin column says what moved. Under a
//! word nothing moves: the node's reading of 0.3.33 (bsv-rs#41,
//! `tests/script_int64_operand_witness.rs`).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
use bsv_rs::primitives::from_hex;
use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};
use serde_json::Value;

const PREFIX: &str = "Script evaluation error: ";

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/script_splice_bounds_1079.json")).unwrap()
}

/// A push of `hex` (at most 75 bytes; the empty push is `OP_0`).
fn push(hex: &str) -> String {
    let n = hex.len() / 2;
    assert!(n < 76);
    if n == 0 {
        "00".to_string()
    } else {
        format!("{n:02x}{hex}")
    }
}

/// The default mode (no word) on the cell's pushes and locking script.
fn default_mode(version: i32, pushes: &[String], lock: &str) -> Result<bool, String> {
    let unlock: String = pushes.iter().map(|p| push(p)).collect();
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_binary(&from_hex(lock).unwrap()).unwrap(),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(&from_hex(&unlock).unwrap()).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
    .validate()
    .map_err(|e| e.message)
}

/// A recorded outcome as `default_mode` answers it.
fn outcome(recorded: &Value) -> Result<bool, String> {
    match recorded.get("valid") {
        Some(v) => Ok(v.as_bool().unwrap()),
        None => {
            let text = recorded["error"].as_str().unwrap();
            Err(text.strip_prefix(PREFIX).unwrap_or(text).to_string())
        }
    }
}

/// Every cell whose name starts with `prefix`, each run in the default mode
/// and compared with the head's recorded outcome; the count of cells whose
/// pin outcome differs is returned (so a test says how many moved).
fn judge(prefix: &str) -> usize {
    let v = vector();
    let mut moved = 0;
    let mut seen = 0;
    for case in v["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if !name.starts_with(prefix) {
            continue;
        }
        seen += 1;
        let pushes: Vec<String> = case["pushes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_string())
            .collect();
        let version = i32::try_from(case["version"].as_i64().unwrap()).unwrap();
        let got = default_mode(version, &pushes, case["lock"].as_str().unwrap());
        let head = outcome(&case["head"]);
        assert_eq!(
            got, head,
            "{name}: the default mode against the reference head"
        );
        if outcome(&case["pin"]) != head {
            moved += 1;
        }
    }
    assert!(seen > 0, "no cell named {prefix}*");
    moved
}

/// An operand of nine bytes whose sign-magnitude value is outside `int64`
/// (2^64 + 2, 2^64, 2^64 + 2^63 - 2, 2^63, -(2^64 - 1)) is refused in
/// `script number overflow`; one inside it (`INT64_MIN` at versions 1 and 2,
/// a non-minimal -2 and -(2^63 - 1) at version 2) is its value, saturated.
/// Before #1079 the default mode read each by its first 8 bytes in two's
/// complement (`ok true`, the empty element, `OP_LEFT length (-2) ...`).
#[test]
fn a_nine_byte_left_operand_outside_int64_is_a_script_number_overflow_1079() {
    assert_eq!(judge("left_nine_bytes_"), 7);
}

/// An operand longer than nine bytes is refused in `script number overflow`
/// before it is decoded, after the minimal-encoding check (a non-minimal one
/// at version 1 still refused in that check's words). Before #1079 it was its
/// first 8 bytes (`ok true`).
#[test]
fn a_left_operand_longer_than_nine_bytes_is_a_script_number_overflow_1079() {
    assert_eq!(judge("left_ten_bytes_"), 2);
    assert_eq!(judge("left_eight_bytes_"), 0);
}

/// `OP_RIGHT` and `OP_SUBSTR` read their operands by the same reader: a
/// nine-byte 2^64 + 1 and a 100-byte operand refused, the length read before
/// the offset, a non-minimal 1 of nine bytes at version 2 read as 1.
#[test]
fn right_and_substr_operands_take_the_same_bounds_1079() {
    assert_eq!(judge("right_"), 2);
    assert_eq!(judge("substr_"), 2);
}

/// `OP_SPLIT` refuses a position outside its range, `INT32_MAX` among its
/// bounds, in the head's sentence; a non-minimal 1 of 8 bytes at version 2
/// still splits. Before #1079 the default mode's refusal was the pin's
/// sentence (the same verdict: no element here passes 1 GiB, so a position
/// above `INT32_MAX` is past the data anyway).
#[test]
fn an_op_split_position_out_of_range_is_refused_in_the_heads_words_1079() {
    assert_eq!(judge("split_"), 6);
}

/// `tests/script_int64_operand_witness.rs`'s four default-mode locking
/// scripts and `tests/script_int64_fold_witness.rs`'s two: a nine-byte -4
/// (the sign in the ninth byte) is -4 at the head, a range refusal at
/// `OP_SUBSTR`, `OP_LEFT` and `OP_RIGHT`, the node's verdict; a ten-byte
/// operand a script number overflow. Before #1079 each was its first 8 bytes
/// (4, `ok true`, or a range refusal at another value).
/// `witness_substr_ten_byte_4` and `witness_fold_ten_byte_4` are one script,
/// recorded once for each witness file that holds it.
#[test]
fn the_int64_witness_scripts_take_the_heads_reading_in_the_default_mode_1079() {
    assert_eq!(judge("witness_"), 6);
}

/// The vector's provenance and size, so a cell dropped is noticed.
#[test]
fn the_vector_records_both_references_1079() {
    let v = vector();
    assert!(v["pin"].as_str().unwrap().contains("edf6e03"));
    assert!(v["head"]
        .as_str()
        .unwrap()
        .contains("57c5f13055b555b83c1ef368fff3650abd21b6ef"));
    assert_eq!(v["cases"].as_array().unwrap().len(), 33);
}

/// `n` bytes counting up from 0, in hex.
fn counting(n: u8) -> String {
    (0..n).map(|b| format!("{b:02x}")).collect()
}

/// A lock that runs `opcode` and compares its result with bytes `from..to`
/// of [`counting`]'s data.
fn expecting(opcode: &str, from: u8, to: u8) -> String {
    let want: String = (from..to).map(|b| format!("{b:02x}")).collect();
    format!("{opcode}{}87", push(&want))
}

/// `OP_SUBSTR`'s edges, each the node's own bound (bitcoin-sv v1.2.3
/// `interpreter.cpp:609-641`: the offset in `[0, size)`, the length in
/// `[0, size - offset]`) and the reference head's (`ts-stack@57c5f130`
/// `Spend.ts`, the same two ranges): an offset of 0, a length of 0 and a
/// length that ends at the data's last byte are each inside it (the complete
/// mutation run of 2026-12-02, #705: `splice.rs:240:27`, `240:56`, `240:67`).
/// The data is 40 bytes and every operand 0 (the empty push) or above 16, so
/// each push is minimal at version 1 too.
#[test]
fn a_substring_at_each_edge_of_its_ranges_is_read_705() {
    let data = counting(40);
    let substr = |version: i32, offset: &str, len: &str, from: u8, to: u8| {
        default_mode(
            version,
            &[data.clone(), offset.to_string(), len.to_string()],
            &expecting("b3", from, to),
        )
    };
    for version in [1, 2] {
        // offset 0, length 17: the leading 17 bytes
        assert_eq!(substr(version, "", "11", 0, 17), Ok(true), "v{version}");
        // offset 17, length 0: the empty element
        assert_eq!(substr(version, "11", "", 0, 0), Ok(true), "v{version}");
        // offset 17, length 23: to the data's last byte
        assert_eq!(substr(version, "11", "17", 17, 40), Ok(true), "v{version}");
        // one byte past the end is the range refusal
        assert_eq!(
            substr(version, "11", "18", 17, 40),
            Err(
                "OP_SUBSTR offset (17) must be in range [0, 40) and length (24) must be in range [0, 23]"
                    .to_string()
            ),
            "v{version}"
        );
    }
}

/// `OP_LEFT` and `OP_RIGHT` of the data's whole length are the data
/// (`interpreter.cpp:642-691`: the length in `[0, size]`), one byte more the
/// range refusal (#705: `splice.rs:257:35`).
#[test]
fn left_and_right_of_the_whole_length_are_the_data_705() {
    let data = counting(40);
    for version in [1, 2] {
        for (opcode, name) in [("b4", "OP_LEFT"), ("b5", "OP_RIGHT")] {
            assert_eq!(
                default_mode(
                    version,
                    &[data.clone(), "28".into()],
                    &expecting(opcode, 0, 40)
                ),
                Ok(true),
                "{name} at version {version}"
            );
            assert_eq!(
                default_mode(
                    version,
                    &[data.clone(), "29".into()],
                    &expecting(opcode, 0, 40)
                ),
                Err(format!("{name} length (41) must be in range [0, 40]")),
                "{name} past the length at version {version}"
            );
        }
    }
}

//! The local store's token decode (`decode_token`) over the tokens at and
//! past each edge of its canonical envelope (#1328): a test child of
//! `local_lookup.rs`.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{decode_token, MAX_LOCAL_TOKEN_BYTES};
use crate::overlay::canonical_pushdrop::cases::{answer, envelope_cases};

/// Each envelope refusal of the local reader, a token at and past each bound
/// and a script no token, in its words and class: the answers the reader gave
/// before its envelope checks were shared (#1328), kept since.
#[test]
fn the_envelope_answers_are_kept_in_their_words_1328() {
    let answers: Vec<(&str, String)> =
        envelope_cases(&[2], MAX_LOCAL_TOKEN_BYTES, MAX_LOCAL_TOKEN_BYTES + 1024)
            .iter()
            .map(|(name, script)| (*name, answer(decode_token(script))))
            .collect();
    let expected: Vec<(&str, String)> = EXPECTED_1328
        .iter()
        .map(|(name, words)| (*name, (*words).to_string()))
        .collect();
    assert_eq!(answers, expected);
}

const EXPECTED_1328: &[(&str, &str)] = &[
    (
        "too_few_fields",
        r#"KvStoreLocalError("Unexpected PushDrop token field count")"#,
    ),
    (
        "too_many_fields",
        r#"KvStoreLocalError("Unexpected PushDrop token field count")"#,
    ),
    (
        "a_field_over_its_bound",
        r#"KvStoreLocalError("PushDrop token contains an oversized field")"#,
    ),
    ("a_field_at_its_bound", r"Ok"),
    (
        "the_payload_over_its_bound",
        r#"KvStoreLocalError("PushDrop token payload is too large")"#,
    ),
    ("the_payload_at_its_bound", r"Ok"),
    (
        "a_field_pushed_long",
        r#"KvStoreLocalError("PushDrop token must use the canonical PushDrop envelope")"#,
    ),
    (
        "no_checksig_second",
        r#"KvStoreLocalError("PushDrop token must use the canonical PushDrop envelope")"#,
    ),
    (
        "no_key_first",
        r#"KvStoreLocalError("script.chunks[0].data must have value")"#,
    ),
    (
        "a_hybrid_key",
        r#"KvStoreLocalError("invalid public key: Invalid public key encoding: elliptic curve point encoding error")"#,
    ),
    (
        "a_tag_05_key",
        r#"KvStoreLocalError("Unknown point format")"#,
    ),
    ("many_opcodes", r"ScriptResourceLimit"),
];

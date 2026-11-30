//! The tag rule's refusal words past the former 32-entry count (#1076), each
//! the reference head's (`ts-stack@57c5f13` `kvStoreTokenValidation.ts:57-72`).
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::interpreter::validate_tags;
use crate::Error;

#[test]
fn tag_refusals_past_32_keep_the_reference_words_1076() {
    let good: Vec<serde_json::Value> = (0..33)
        .map(|i| serde_json::json!(format!("post:{i}")))
        .collect();
    for (bad, words) in [
        (serde_json::json!("post:0"), "KVStore tags must be unique"),
        (serde_json::json!(""), "KVStore tag has an invalid length"),
        (
            serde_json::json!(format!("{}a", "\u{e9}".repeat(128))),
            "KVStore tag has an invalid length",
        ),
        (serde_json::json!(42), "KVStore tag has an invalid length"),
    ] {
        let mut tags = good.clone();
        tags.push(bad);
        assert_eq!(
            validate_tags(&serde_json::Value::Array(tags)),
            Err(Error::KvStoreError(words.into()))
        );
    }
    assert_eq!(
        validate_tags(&serde_json::Value::Array(good))
            .unwrap()
            .len(),
        33
    );
}

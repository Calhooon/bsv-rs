//! The key calls' answers read against the reference's recorded rows (#1859).
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use super::{
    JsonCreateHmacResponse, JsonCreateSignatureResponse, JsonDecryptResponse, JsonEncryptResponse,
};
use crate::util::json::from_str;

#[path = "../../../../tests/support/raw_bytes_1859.rs"]
mod raw_bytes_1859;
#[path = "../../../../tests/support/wallet_byte_object_1859.rs"]
mod recorded_1859;

/// The four answers' byte members read every recorded row as the reference
/// does (#1859), as `tests/wallet_json_byte_object_1859.rs` holds of the
/// ten members a caller can read.
#[test]
fn the_key_answers_read_each_recorded_row_as_the_reference_does_1859() {
    for row in recorded_1859::rows() {
        let body = |name: &str| format!(r#"{{"{name}":{}}}"#, row.text);
        let expected =
            (row.bytes.clone()).filter(|_| !recorded_1859::STATED.contains(&row.text.as_str()));
        let read = [
            from_str::<JsonEncryptResponse>(&body("ciphertext")).map(|read| read.ciphertext),
            from_str::<JsonDecryptResponse>(&body("plaintext")).map(|read| read.plaintext),
            from_str::<JsonCreateHmacResponse>(&body("hmac")).map(|read| read.hmac),
            from_str::<JsonCreateSignatureResponse>(&body("signature")).map(|read| read.signature),
        ];
        assert_eq!(
            read.map(Result::ok),
            [(); 4].map(|()| expected.clone()),
            "{}",
            row.name()
        );
    }
}

/// The four answers' byte members read raw bytes from a deserializer that is
/// no text (#1859), as `tests/wallet_json_byte_object_1859.rs` holds of the
/// ten members a caller can read.
#[test]
fn the_key_answers_read_raw_bytes_from_a_deserializer_that_is_no_text_1859() {
    use serde::Deserialize;
    for bytes in [&[1, 2, 255][..], &[]] {
        for owned in [false, true] {
            let body = |name: &str| serde_json::json!({ name: raw_bytes_1859::RAW });
            let bodies = ["ciphertext", "plaintext", "hmac", "signature"].map(body);
            let handed = |value| raw_bytes_1859::Handed {
                value,
                bytes,
                owned,
            };
            let [ciphertext, plaintext, hmac, signature] = bodies.each_ref().map(handed);
            let read = [
                JsonEncryptResponse::deserialize(ciphertext).map(|read| read.ciphertext),
                JsonDecryptResponse::deserialize(plaintext).map(|read| read.plaintext),
                JsonCreateHmacResponse::deserialize(hmac).map(|read| read.hmac),
                JsonCreateSignatureResponse::deserialize(signature).map(|read| read.signature),
            ];
            assert_eq!(
                read.map(Result::ok),
                [(); 4].map(|()| Some(bytes.to_vec())),
                "{bytes:?}, owned {owned}"
            );
        }
    }
}

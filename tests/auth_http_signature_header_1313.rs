//! The HTTP transport's message-header helpers carry the `x-bsv-auth-signature`
//! header as even-length hex, as the reference and the crate's live response path
//! do (`ts-stack@4d0ea63c8` `SimplifiedFetchTransport.ts:193`, `:325-338`;
//! go-sdk `2ca481c` `auth/transports/simplified_http_transport.go:171,215`). These
//! tests exercise only the public API; the helper's agreement with the live
//! `response_bounds` reader is pinned in `src/auth/transports/http/response_bounds_tests.rs`.

#![cfg(feature = "auth")]

use bsv_rs::auth::transports::{headers, SimplifiedFetchTransport};
use bsv_rs::auth::types::{AuthMessage, MessageType};
use bsv_rs::primitives::{from_hex, to_hex, PrivateKey};
use bsv_rs::Error;

fn transport() -> SimplifiedFetchTransport {
    SimplifiedFetchTransport::new("https://example.com")
}

fn signature_of(headers_list: &[(String, String)]) -> Option<Vec<u8>> {
    transport()
        .headers_to_message_fields(headers_list)
        .unwrap()
        .2
}

/// The whole message-to-headers mapping (version, identity key, message type,
/// nonce, your nonce, signature presence), as the helper writes it.
#[test]
fn message_to_headers_maps_every_field_1313() {
    let key = PrivateKey::random().public_key();
    let mut msg = AuthMessage::new(MessageType::General, key.clone());
    msg.nonce = Some("test-nonce".to_string());
    msg.your_nonce = Some("peer-nonce".to_string());
    msg.signature = Some(vec![0x30, 0x44]);

    let map: std::collections::HashMap<_, _> =
        transport().message_to_headers(&msg).into_iter().collect();

    assert_eq!(map.get(headers::VERSION), Some(&"0.1".to_string()));
    assert_eq!(map.get(headers::IDENTITY_KEY), Some(&key.to_hex()));
    assert_eq!(map.get(headers::MESSAGE_TYPE), Some(&"general".to_string()));
    assert_eq!(map.get(headers::NONCE), Some(&"test-nonce".to_string()));
    assert_eq!(
        map.get(headers::YOUR_NONCE),
        Some(&"peer-nonce".to_string())
    );
    assert!(map.contains_key(headers::SIGNATURE));
}

/// The read door maps nonce, your nonce and a hex signature to their fields.
#[test]
fn headers_to_message_fields_maps_every_field_1313() {
    let list = vec![
        (headers::NONCE.to_string(), "test-nonce".to_string()),
        (headers::YOUR_NONCE.to_string(), "peer-nonce".to_string()),
        (headers::SIGNATURE.to_string(), to_hex(&[0x30, 0x44])),
    ];
    let (nonce, your_nonce, signature) = transport().headers_to_message_fields(&list).unwrap();
    assert_eq!(nonce, Some("test-nonce".to_string()));
    assert_eq!(your_nonce, Some("peer-nonce".to_string()));
    assert_eq!(signature, Some(vec![0x30, 0x44]));
}

/// The write door emits the signature header as even-length hex.
#[test]
fn message_to_headers_writes_the_signature_header_as_even_length_hex_1313() {
    let key = PrivateKey::random().public_key();
    let sig = vec![0x30u8, 0x44, 0x02, 0x20, 0xde, 0xad, 0xbe, 0xef];
    let mut msg = AuthMessage::new(MessageType::General, key);
    msg.signature = Some(sig.clone());

    let map: std::collections::HashMap<_, _> =
        transport().message_to_headers(&msg).into_iter().collect();
    let value = map.get(headers::SIGNATURE).expect("signature header");
    assert_eq!(value, &to_hex(&sig));
    assert!(value.len().is_multiple_of(2));
    assert!(value.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

/// The read door recovers a reference-form hex signature to its exact bytes.
#[test]
fn headers_to_message_fields_reads_a_reference_form_hex_signature_1313() {
    let sig = vec![0x30u8, 0x44, 0x02, 0x20, 0xde, 0xad, 0xbe, 0xef];
    let list = vec![(headers::SIGNATURE.to_string(), to_hex(&sig))];
    assert_eq!(signature_of(&list), Some(sig));
}

/// A non-hex or odd-length signature value is refused, in the words of the
/// header's one form check.
#[test]
fn headers_to_message_fields_refuses_a_non_hex_or_odd_length_signature_1313() {
    for bad in ["zzzz", "++++", "a/a=", "aaa", "deadbee"] {
        let list = vec![(headers::SIGNATURE.to_string(), bad.to_string())];
        assert_eq!(
            transport().headers_to_message_fields(&list).unwrap_err(),
            refusal(),
            "a non-hex or odd-length signature header is refused: {bad}"
        );
    }
}

/// The form check's words for a malformed signature value.
fn refusal() -> Error {
    Error::AuthError("signature must be bounded even-length hexadecimal".into())
}

/// An odd number of hex digits is refused by the length check, in its words.
#[test]
fn an_odd_length_hex_signature_is_refused_in_the_form_words_1313() {
    for bad in ["a", "aaa", "deadbee", "0123456789abcdef0"] {
        let list = vec![(headers::SIGNATURE.to_string(), bad.to_string())];
        assert_eq!(
            transport().headers_to_message_fields(&list).unwrap_err(),
            refusal(),
            "an odd-length hex signature is refused: {bad}"
        );
    }
}

/// An even-length value holding a character that is not a hex digit is refused
/// by the character check, in its words.
#[test]
fn an_even_length_signature_with_a_non_hex_character_is_refused_in_the_form_words_1313() {
    for bad in ["zz", "0g", "ab cd", "++++", "a/a=", "deadbeeX"] {
        let list = vec![(headers::SIGNATURE.to_string(), bad.to_string())];
        assert_eq!(
            transport().headers_to_message_fields(&list).unwrap_err(),
            refusal(),
            "a non-hex signature character is refused: {bad}"
        );
    }
}

/// An empty value and one of more than 2048 characters are refused, in the
/// same words; 2048 characters are read.
#[test]
fn an_empty_or_over_long_signature_is_refused_in_the_form_words_1313() {
    for bad in [String::new(), "ab".repeat(1025)] {
        let list = vec![(headers::SIGNATURE.to_string(), bad.clone())];
        assert_eq!(
            transport().headers_to_message_fields(&list).unwrap_err(),
            refusal(),
            "an empty or over-long signature is refused: {} characters",
            bad.len()
        );
    }
    let list = vec![(headers::SIGNATURE.to_string(), "ab".repeat(1024))];
    assert_eq!(signature_of(&list), Some(vec![0xab; 1024]));
}

/// The write and read doors round-trip a signature.
#[test]
fn the_signature_header_helpers_round_trip_1313() {
    let key = PrivateKey::random().public_key();
    let sig = vec![0x30u8, 0x45, 0x02, 0x21, 0x00, 0xaa, 0xbb, 0xcc];
    let mut msg = AuthMessage::new(MessageType::General, key);
    msg.signature = Some(sig.clone());

    let list = transport().message_to_headers(&msg);
    assert_eq!(signature_of(&list), Some(sig));
}

/// A generated property test: the helper's write and read doors agree with a
/// plain oracle (`to_hex` / bounded even-length `from_hex`) over a small alphabet
/// of shapes built by the crate's own writer, so the helper cannot drift from the
/// encoding the live response path and the reference use.
#[test]
fn the_helper_doors_agree_with_the_oracle_over_generated_shapes_1313() {
    fn read_oracle(text: &str) -> Option<Vec<u8>> {
        (!text.is_empty()
            && text.len() <= 2048
            && text.len().is_multiple_of(2)
            && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| from_hex(text).unwrap())
    }

    // Write door: for any nonempty signature bytes, the emitted header is exactly
    // to_hex, and the read door recovers the bytes (write and read agree). An empty
    // signature writes an empty header, which the read door refuses as the reference
    // does (a length-0 signature is malformed), so it is not a round-trip case.
    for len in [1usize, 2, 3, 8, 32, 64, 71, 72, 73, 142, 1024] {
        let sig: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
            .collect();
        let mut msg = AuthMessage::new(MessageType::General, PrivateKey::random().public_key());
        msg.signature = Some(sig.clone());
        let map: std::collections::HashMap<_, _> =
            transport().message_to_headers(&msg).into_iter().collect();
        let written = map
            .get(headers::SIGNATURE)
            .expect("signature header")
            .clone();
        assert_eq!(written, to_hex(&sig), "write door vs oracle at {len}");
        let list = vec![(headers::SIGNATURE.to_string(), written)];
        assert_eq!(
            signature_of(&list),
            Some(sig),
            "read door round-trips at {len}"
        );
    }

    // Read door: for an alphabet of header-text shapes, the read verdict and bytes
    // match the oracle exactly.
    let mut shapes: Vec<String> = [0usize, 1, 32, 1024, 1025]
        .iter()
        .map(|len| to_hex(&vec![0xABu8; *len]))
        .collect();
    shapes.extend(
        [
            "z", "zz", "zzzz", "++++", "a/a=", "abc", "deadbee", "0g", "DEADBEEF",
        ]
        .map(String::from),
    );

    for text in shapes {
        let list = vec![(headers::SIGNATURE.to_string(), text.clone())];
        let helper = transport()
            .headers_to_message_fields(&list)
            .ok()
            .and_then(|(_, _, sig)| sig);
        assert_eq!(
            helper,
            read_oracle(&text),
            "read door vs oracle on {text:?}"
        );
    }
}

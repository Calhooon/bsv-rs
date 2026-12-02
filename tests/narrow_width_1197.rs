//! A count or length `Certificate::from_binary` takes from outside is judged
//! against its bound at full width before it is narrowed to the platform's
//! index, so the refusal is the same on a 32-bit target as on a 64-bit one
//! (#1197). The reference reads these as big integers and bounds them before
//! use (`ts-stack@edf6e03` `Certificate.ts:357-370`).
//!
//! Each witness is a refusal on every width; a 64-bit host reaches it because
//! the value fits its index, and these tests state that same answer: CI runs
//! them natively, and on a 32-bit target they run under the interpreter as a
//! local check. The count, the name length and
//! the value length are each written as a nine-byte varint so the one source
//! drives both widths.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(feature = "auth")]

use bsv_rs::auth::certificates::Certificate;
use bsv_rs::primitives::PrivateKey;
use bsv_rs::Error;

/// A nine-byte varint of 2^32: `0xFF` then the value little-endian, canonical
/// because the value is above `u32::MAX`.
const NINE_BYTE_TWO_POW_32: [u8; 9] = [0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];

/// An unsigned certificate with no fields, serialized by this crate's own
/// writer. Its final byte is the field count, a single `0x00`.
fn unsigned_prefix_without_field_count() -> Vec<u8> {
    let subject = PrivateKey::from_bytes(&[47u8; 32]).unwrap();
    let certifier = PrivateKey::from_bytes(&[43u8; 32]).unwrap();
    let cert = Certificate::new(
        [1u8; 32],
        [2u8; 32],
        subject.public_key(),
        certifier.public_key(),
    );
    let mut bytes = cert.to_binary(false).unwrap();
    assert_eq!(
        bytes.pop(),
        Some(0x00),
        "an empty certificate ends in a zero field count"
    );
    bytes
}

/// A field count of 2^32 is judged against the maximum of 100,000 at full
/// width, so the certificate is refused in the same words on every target.
#[test]
fn a_certificate_field_count_above_the_index_is_judged_at_full_width_1197() {
    let mut frame = unsigned_prefix_without_field_count();
    frame.extend_from_slice(&NINE_BYTE_TWO_POW_32);
    assert_eq!(
        Certificate::from_binary(&frame).err(),
        Some(Error::CertificateValidationError(
            "Certificate field count exceeds the maximum of 100000".to_string()
        ))
    );
}

/// A declared field name length of 2^32 is judged at full width, so the refusal
/// names that figure on every target.
#[test]
fn a_certificate_field_name_length_above_the_index_names_the_figure_1197() {
    let mut frame = unsigned_prefix_without_field_count();
    frame.push(0x01); // one field
    frame.extend_from_slice(&NINE_BYTE_TWO_POW_32); // its name length
    assert_eq!(
        Certificate::from_binary(&frame).err(),
        Some(Error::CertificateValidationError(
            "Invalid certificate field name length: received 4294967296".to_string()
        ))
    );
}

/// A declared field value length of 2^32 is judged against the field's own
/// value bound at full width, so the refusal names the field and its bound on
/// every target, never a platform-specific refusal.
#[test]
fn a_certificate_field_value_length_above_the_index_names_the_bound_1197() {
    let mut frame = unsigned_prefix_without_field_count();
    frame.push(0x01); // one field
    frame.push(0x01); // its name length, one byte
    frame.push(b'a'); // the name
    frame.extend_from_slice(&NINE_BYTE_TWO_POW_32); // its value length
    assert_eq!(
        Certificate::from_binary(&frame).err(),
        Some(Error::CertificateValidationError(
            "Certificate field a exceeds the maximum of 1048576 bytes".to_string()
        ))
    );
}

/// A field count of exactly 100,000, the maximum, is read: the bound refuses
/// only a count past it. The frame is this crate's writer's.
#[test]
fn a_certificate_of_exactly_100000_fields_is_read_1197() {
    let subject = PrivateKey::from_bytes(&[47u8; 32]).unwrap();
    let certifier = PrivateKey::from_bytes(&[43u8; 32]).unwrap();
    let mut written = Certificate::new(
        [1u8; 32],
        [2u8; 32],
        subject.public_key(),
        certifier.public_key(),
    );
    for i in 0..100_000u32 {
        written.fields.insert(format!("f{i:06}"), String::new());
    }
    let frame = written
        .to_binary(false)
        .expect("the writer writes the maximum count");
    assert_eq!(
        frame.len(),
        unsigned_prefix_without_field_count().len() + 5 + 100_000 * 9,
        "a five-byte count, then 100,000 names of seven bytes and empty values"
    );
    let cert = Certificate::from_binary(&frame).expect("the maximum count is read");
    assert_eq!(cert.fields.len(), 100_000);
}

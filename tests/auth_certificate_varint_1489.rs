//! `Certificate::from_binary` reads every length with the reference's
//! `readVarIntNumStrict(false)` (`ts-stack@edf6e03` `Certificate.ts:353,356,367,377`,
//! `readVarIntNumStrict.ts`): a non-canonical (over-long) encoding is refused
//! `non-canonical varInt`, and a value past `2^53 - 1` is refused `number too
//! large to retain precision - use readVarIntBn`. The reader shares the one
//! canonical decoder with the BRC-104 request and authenticated response
//! readers; the revocation outpoint index keeps its own `u32` bound for a
//! canonical-but-oversized value.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(feature = "auth")]

use bsv_rs::auth::certificates::Certificate;
use bsv_rs::primitives::{to_base64, PrivateKey};
use bsv_rs::Error;

fn key(n: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[n; 32]).unwrap()
}

/// A no-field, no-revocation certificate's bytes by this crate's writer:
/// `type(32) | serial(32) | subject(33) | certifier(33) | txid(32) | index | count`.
fn written_head() -> Vec<u8> {
    let bytes = Certificate::new(
        [3u8; 32],
        [4u8; 32],
        key(1).public_key(),
        key(2).public_key(),
    )
    .to_binary(false)
    .unwrap();
    assert_eq!(bytes.len(), 164, "32+32+33+33+32 + index(1) + count(1)");
    assert_eq!(bytes[162], 0, "the revocation index is a canonical 0");
    assert_eq!(bytes[163], 0, "the field count is a canonical 0");
    bytes
}

/// The bytes up to and including the revocation txid (no index yet).
fn through_txid() -> Vec<u8> {
    written_head()[..162].to_vec()
}

/// The bytes up to and including a canonical revocation index of 0.
fn through_index() -> Vec<u8> {
    written_head()[..163].to_vec()
}

/// A canonical length-prefixed name and value appended to `frame`.
fn push_field(frame: &mut Vec<u8>, name: &str, value: &str) {
    assert!(name.len() < 0xfd && value.len() < 0xfd);
    frame.push(name.len() as u8);
    frame.extend_from_slice(name.as_bytes());
    frame.push(value.len() as u8);
    frame.extend_from_slice(value.as_bytes());
}

/// The words a refusal carries, or a panic naming the unexpected result.
fn refusal(result: bsv_rs::Result<Certificate>) -> String {
    match result {
        Err(Error::CertificateValidationError(words)) => words,
        Err(Error::ReaderUnderflow { .. }) => "reader underflow".into(),
        Err(other) => panic!("another error: {other}"),
        Ok(_) => panic!("the certificate was read"),
    }
}

const NON_CANONICAL: &str = "non-canonical varInt";
const TOO_LARGE: &str = "number too large to retain precision - use readVarIntBn";

// ===================== directed parity pins =====================

#[test]
fn a_canonical_one_field_certificate_reads_back_1489() {
    // The baseline the mutated frames below start from: a canonical frame with
    // one field parses, so a refusal downstream is the mutated length's alone.
    let mut frame = through_index();
    frame.push(1); // field count 1
    push_field(&mut frame, "a", "QQ==");
    let cert = Certificate::from_binary(&frame).expect("a canonical frame reads");
    assert_eq!(cert.fields.get("a").map(String::as_str), Some("QQ=="));
}

#[test]
fn a_non_canonical_field_count_is_refused_1489() {
    let mut frame = through_index();
    frame.extend_from_slice(&[0xfd, 0x01, 0x00]); // field count 1, over-long
    push_field(&mut frame, "a", "QQ==");
    assert_eq!(refusal(Certificate::from_binary(&frame)), NON_CANONICAL);
}

#[test]
fn a_field_count_past_the_safe_integer_is_refused_1489() {
    for value in [1u64 << 53, u64::MAX] {
        let mut frame = through_index();
        frame.push(0xff);
        frame.extend_from_slice(&value.to_le_bytes());
        assert_eq!(
            refusal(Certificate::from_binary(&frame)),
            TOO_LARGE,
            "{value}"
        );
    }
}

#[test]
fn a_non_canonical_field_name_length_is_refused_1489() {
    let mut frame = through_index();
    frame.push(1); // field count 1
    frame.extend_from_slice(&[0xfd, 0x01, 0x00]); // name length 1, over-long
    frame.extend_from_slice(b"a");
    frame.push(4);
    frame.extend_from_slice(b"QQ==");
    assert_eq!(refusal(Certificate::from_binary(&frame)), NON_CANONICAL);
}

#[test]
fn a_non_canonical_field_value_length_is_refused_1489() {
    let mut frame = through_index();
    frame.push(1); // field count 1
    frame.push(1); // name length 1
    frame.extend_from_slice(b"a");
    frame.extend_from_slice(&[0xfd, 0x04, 0x00]); // value length 4, over-long
    frame.extend_from_slice(b"QQ==");
    assert_eq!(refusal(Certificate::from_binary(&frame)), NON_CANONICAL);
}

#[test]
fn a_field_value_length_past_the_safe_integer_is_refused_1489() {
    let mut frame = through_index();
    frame.push(1); // field count 1
    frame.push(1); // name length 1
    frame.extend_from_slice(b"a");
    frame.push(0xff);
    frame.extend_from_slice(&(1u64 << 53).to_le_bytes()); // value length past 2^53 - 1
    assert_eq!(refusal(Certificate::from_binary(&frame)), TOO_LARGE);
}

#[test]
fn a_non_canonical_revocation_index_is_refused_1489() {
    let mut frame = through_txid();
    frame.extend_from_slice(&[0xfd, 0x01, 0x00]); // revocation index 1, over-long
    frame.push(0); // field count 0
    assert_eq!(refusal(Certificate::from_binary(&frame)), NON_CANONICAL);
}

#[test]
fn a_revocation_index_past_the_safe_integer_is_refused_1489() {
    let mut frame = through_txid();
    frame.push(0xff);
    frame.extend_from_slice(&(1u64 << 53).to_le_bytes()); // revocation index past 2^53 - 1
    frame.push(0); // field count 0
    assert_eq!(refusal(Certificate::from_binary(&frame)), TOO_LARGE);
}

#[test]
fn a_canonical_revocation_index_over_u32_keeps_its_bound_1489() {
    // The index's `u32` bound (this crate's, #258) still refuses a canonical
    // value above `u32::MAX`; only the varint read is brought to the reference.
    let mut frame = through_txid();
    let over = u64::from(u32::MAX) + 1;
    frame.push(0xff);
    frame.extend_from_slice(&over.to_le_bytes());
    frame.push(0); // field count 0
    assert_eq!(
        refusal(Certificate::from_binary(&frame)),
        format!("Invalid revocation outpoint index: expected an integer from 0 to 4294967295, received {over}")
    );
}

#[test]
fn a_signed_certificate_round_trips_and_verifies_1489() {
    // No valid input is newly refused: a canonically written, signed
    // certificate still reads and verifies.
    let certifier = key(7);
    let mut cert = Certificate::new(
        [3u8; 32],
        [4u8; 32],
        key(1).public_key(),
        certifier.public_key(),
    );
    cert.set_field("email", to_base64(b"alice@example.test"));
    cert.set_field("name", to_base64(b"Alice"));
    cert.sign(&certifier).unwrap();
    let bytes = cert.to_binary(true).unwrap();
    let read = Certificate::from_binary(&bytes).unwrap();
    assert_eq!(read.fields, cert.fields);
    assert_eq!(read.verify(), Ok(true));
}

// ===================== the differential against a plain oracle =====================

/// The certificate reader's verdict on a length encoding, as the four classes
/// the reference's `readVarIntNumStrict(false)` yields.
#[derive(Debug, PartialEq, Eq)]
enum Class {
    Accept,
    NonCanonical,
    TooLarge,
    Truncated,
}

/// The reference's `readVarIntNumStrict(false)` in the plainest form, sharing
/// no code with the reader under test (`readVarIntNumStrict.ts`): a value below
/// its form's minimum is non-canonical, a value past `2^53 - 1` is too large,
/// too few bytes are truncated; `signed` is false, so there is no `-1`
/// sentinel.
fn oracle(bytes: &[u8]) -> Class {
    let Some(&first) = bytes.first() else {
        return Class::Truncated;
    };
    if first < 0xfd {
        return Class::Accept;
    }
    let (width, minimum) = match first {
        0xfd => (3usize, 0xfd_u64),
        0xfe => (5, 0x1_0000),
        _ => (9, 0x1_0000_0000),
    };
    if bytes.len() < width {
        return Class::Truncated;
    }
    let value = match first {
        0xfd => u64::from(u16::from_le_bytes([bytes[1], bytes[2]])),
        0xfe => u64::from(u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]])),
        _ => u64::from_le_bytes([
            bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        ]),
    };
    if value < minimum {
        return Class::NonCanonical;
    }
    if value > (1u64 << 53) - 1 {
        return Class::TooLarge;
    }
    Class::Accept
}

/// The reader's class, read through `from_binary` with `encoding` standing as
/// the field count and no field bytes after it: an accepted non-zero count is
/// refused by the field-count bound (the varint was read), a zero count reads.
fn reader_class(encoding: &[u8]) -> Class {
    let mut frame = through_index();
    frame.extend_from_slice(encoding);
    match Certificate::from_binary(&frame) {
        Ok(_) => Class::Accept,
        Err(Error::ReaderUnderflow { .. }) => Class::Truncated,
        Err(Error::CertificateValidationError(words)) if words == NON_CANONICAL => {
            Class::NonCanonical
        }
        Err(Error::CertificateValidationError(words)) if words == TOO_LARGE => Class::TooLarge,
        Err(Error::CertificateValidationError(words)) if words.contains("field count") => {
            Class::Accept
        }
        Err(other) => panic!("another error for {encoding:?}: {other}"),
    }
}

/// A small alphabet of length encodings: each prefix form at its boundary
/// values, each over-long form, each kind of truncation, and the empty start.
fn encodings() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for b in [0u8, 1, 2, 0xfc] {
        out.push(vec![b]);
    }
    for v in [0u16, 0xfc, 0xfd, 0x100, 0xffff] {
        let mut e = vec![0xfd];
        e.extend_from_slice(&v.to_le_bytes());
        out.push(e);
    }
    for v in [0u32, 0xffff, 0x1_0000, 0xffff_ffff] {
        let mut e = vec![0xfe];
        e.extend_from_slice(&v.to_le_bytes());
        out.push(e);
    }
    for v in [
        0u64,
        0xffff_ffff,
        0x1_0000_0000,
        (1u64 << 53) - 1,
        1u64 << 53,
        u64::MAX,
    ] {
        let mut e = vec![0xff];
        e.extend_from_slice(&v.to_le_bytes());
        out.push(e);
    }
    out.push(vec![]);
    out.push(vec![0xfd]);
    out.push(vec![0xfd, 0x00]);
    out.push(vec![0xfe]);
    out.push(vec![0xfe, 0, 0]);
    out.push(vec![0xff]);
    out.push(vec![0xff, 0, 0, 0, 0, 0, 0, 0]);
    out
}

#[test]
fn the_certificate_reader_matches_a_plain_oracle_over_generated_lengths_1489() {
    let mut seen = [false; 4];
    for encoding in encodings() {
        let expected = oracle(&encoding);
        assert_eq!(reader_class(&encoding), expected, "encoding {encoding:?}");
        seen[match expected {
            Class::Accept => 0,
            Class::NonCanonical => 1,
            Class::TooLarge => 2,
            Class::Truncated => 3,
        }] = true;
    }
    assert!(
        seen.iter().all(|&s| s),
        "every class was exercised: {seen:?}"
    );
}

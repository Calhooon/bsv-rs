//! #1244: a certificate's JSON `type` and `serialNumber` are read as the
//! strict canonical base64 the reference reads them as.
//!
//! The reference head reads a certificate's type through
//! `existingCertificateTypeBytes` and its serial number through
//! `assertCanonicalBase64Length(.., 32)`, both over `base64ToBytes`, the
//! strict canonical decoder (`ts-stack@57c5f130`
//! `packages/sdk/src/wallet/CertificateType.ts:6-15`,
//! `auth/certificates/Certificate.ts:245,439`,
//! `wallet/WalletByteEncoding.ts:39-52`): the padding is required, the alphabet
//! is `+/` alone, whitespace is refused and the unused bits are zero. Its
//! `verify` reads the type through that same rule (`Certificate.ts:437-456`),
//! so a non-canonical spelling of a 32-byte type or serial number is not a
//! credential it accepts.
//!
//! This crate's JSON reader holds the type as a [`CertificateType`] and the
//! serial as `[u8; 32]`, both decoded at the reader's edge. A canonical
//! spelling reads and verifies as before; a non-canonical spelling of 32 bytes
//! (the URL alphabet, no padding, surrounding whitespace) is refused in the
//! reference's words, so the reader and [`CertificateType::from_base64`] agree
//! on the same text. Every certificate here is built by this crate's own
//! writer and signed through `sign`.

#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::auth::{AuthMessage, Certificate, CertificateType, MessageType, VerifiableCertificate};
use bsv_rs::primitives::{to_base64, PrivateKey};
use indexmap::IndexMap;
use serde_json::json;

fn certifier() -> PrivateKey {
    PrivateKey::from_bytes(&[0x11; 32]).unwrap()
}

/// A signed certificate made here, whose type and serial are bytes whose
/// canonical base64 carries a `+` or `/`, so the URL-alphabet spelling is a
/// real re-spelling of the same bytes.
fn signed_certificate() -> Certificate {
    let certifier = certifier();
    let subject = PrivateKey::from_bytes(&[0x21; 32]).unwrap().public_key();
    let mut certificate = Certificate::new(
        CertificateType::from([0xfb; 32]),
        [0xfb; 32],
        subject,
        certifier.public_key(),
    )
    .with_fields(IndexMap::from([("name".to_string(), "ZW5j".to_string())]));
    certificate.sign(&certifier).unwrap();
    certificate
}

/// The non-canonical spellings of a canonical base64 text that decode to the
/// same bytes: no padding, surrounding whitespace, and the URL alphabet when
/// the canonical text carries a `+` or `/`.
fn non_canonical(canonical: &str) -> Vec<String> {
    let mut spellings = vec![
        canonical.trim_end_matches('=').to_string(),
        format!(" {canonical}"),
        format!("{canonical} "),
    ];
    if canonical.contains('+') || canonical.contains('/') {
        spellings.push(canonical.replace('+', "-").replace('/', "_"));
    }
    spellings
}

#[test]
fn a_canonical_type_and_serial_read_and_verify_1244() {
    let certificate = signed_certificate();
    let object = serde_json::to_value(&certificate).unwrap();
    // The control: the canonical spellings this crate writes read back and
    // verify, unchanged.
    assert_eq!(object["type"], to_base64(&[0xfb; 32]));
    assert_eq!(object["serialNumber"], to_base64(&[0xfb; 32]));
    let back: Certificate = serde_json::from_value(object).unwrap();
    assert_eq!(back.cert_type, [0xfb; 32]);
    assert_eq!(back.serial_number, [0xfb; 32]);
    assert_eq!(back.verify(), Ok(true));
}

#[test]
fn a_non_canonical_32_byte_type_is_refused_in_the_reference_words_1244() {
    let object = serde_json::to_value(signed_certificate()).unwrap();
    let canonical = to_base64(&[0xfb; 32]);
    assert!(canonical.contains('+') || canonical.contains('/'));
    let spellings = non_canonical(&canonical);
    assert_eq!(spellings.len(), 4);
    for text in spellings {
        let mut object = object.clone();
        object["type"] = json!(text);
        let error = serde_json::from_value::<Certificate>(object)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Invalid canonical base64 string"),
            "{text:?}: {error}"
        );
    }
}

#[test]
fn a_non_canonical_32_byte_serial_is_refused_in_the_reference_words_1244() {
    let object = serde_json::to_value(signed_certificate()).unwrap();
    let canonical = to_base64(&[0xfb; 32]);
    for text in non_canonical(&canonical) {
        let mut object = object.clone();
        object["serialNumber"] = json!(text);
        let error = serde_json::from_value::<Certificate>(object)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Invalid certificate serial number: expected canonical base64"),
            "{text:?}: {error}"
        );
    }
    // A 32-byte serial whose final base64 character carries nonzero unused
    // (low-order) bits is refused in the same words: the strict canonical
    // decoder requires the unused bits to be zero, as `base64ToBytes` does.
    let canonical = to_base64(&[0xfb; 32]);
    assert!(canonical.ends_with("s="), "{canonical}");
    let nonzero_unused_bits = format!("{}t=", &canonical[..canonical.len() - 2]);
    assert_ne!(nonzero_unused_bits, canonical);
    let mut object_nub = object.clone();
    object_nub["serialNumber"] = json!(nonzero_unused_bits);
    let error = serde_json::from_value::<Certificate>(object_nub)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Invalid certificate serial number: expected canonical base64"),
        "{error}"
    );

    // An empty serial decodes to zero bytes and is refused for its length, in
    // the reference's words.
    let mut object_empty = object.clone();
    object_empty["serialNumber"] = json!("");
    let error = serde_json::from_value::<Certificate>(object_empty)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Invalid certificate serial number length: expected 32 bytes, received 0"),
        "{error}"
    );

    // A canonical base64 that decodes to another length keeps the length
    // refusal, in the reference's words.
    let mut object = object;
    object["serialNumber"] = json!(to_base64(&[0xfb; 31]));
    let error = serde_json::from_value::<Certificate>(object)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("Invalid certificate serial number length: expected 32 bytes, received 31"),
        "{error}"
    );
}

/// A peer reaches the reader through a `VerifiableCertificate` and an
/// `AuthMessage`: a non-canonical type or serial is refused where the peer's
/// message is read.
#[test]
fn a_peer_message_with_a_non_canonical_type_or_serial_is_refused_1244() {
    let certificate = signed_certificate();
    let verifiable = VerifiableCertificate::new(certificate.clone(), IndexMap::new());
    let verifiable_json = serde_json::to_value(&verifiable).unwrap();
    // The message as written reads back whole.
    assert!(serde_json::from_value::<VerifiableCertificate>(verifiable_json.clone()).is_ok());

    let mut message = AuthMessage::new(
        MessageType::CertificateResponse,
        certificate.subject.clone(),
    );
    message.nonce = Some(to_base64(&[1u8; 32]));
    message.initial_nonce = Some(to_base64(&[3u8; 48]));
    message.your_nonce = Some(to_base64(&[2u8; 48]));
    message.signature = Some(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    message.set_certificates(vec![verifiable]);
    let message_json = serde_json::to_value(&message).unwrap();
    assert!(serde_json::from_value::<AuthMessage>(message_json.clone()).is_ok());

    let canonical = to_base64(&[0xfb; 32]);
    let url = canonical.replace('+', "-").replace('/', "_");
    assert_ne!(url, canonical);
    for field in ["type", "serialNumber"] {
        let mut object = verifiable_json.clone();
        object[field] = json!(url.clone());
        assert!(
            serde_json::from_value::<VerifiableCertificate>(object).is_err(),
            "verifiable {field}"
        );

        let mut object = message_json.clone();
        object["certificates"][0][field] = json!(url.clone());
        assert!(
            serde_json::from_value::<AuthMessage>(object).is_err(),
            "message {field}"
        );
    }
}

//! #843: `auth::Certificate.cert_type` is a `CertificateType` of 1 to 128
//! bytes, the reference's shape at its head (`ts-stack@11faa7d1`, `@bsv/sdk`
//! 4.1.1: `packages/sdk/src/wallet/CertificateType.ts:3-15`,
//! `auth/certificates/Certificate.ts:153-155,230-242,437-456,464-473`).
//!
//! New signing and issuing take 32 bytes; verification reads what the
//! reference's `verify` reads. That reading is proven on the reference's own
//! vectors: `vectors/legacy_certificates_843.json` is its
//! `specs/wallet/fixtures/legacy-certificates.json` byte for byte (seven
//! certificates whose types are 1, 16, 31, 32, 33, 39 and 128 bytes, signed
//! by `@bsv/sdk` 2.7.1, each with its unsigned preimage), and every one
//! verifies here over the recorded preimage.
//!
//! The binary form carries a 32-byte type alone, at the head too
//! (`Certificate.ts:239-242`, `:341`): `to_binary`, `signing_hash` and `sign`
//! refuse another length in the reference's words. The JSON carries the
//! base64 of the type's bytes.
//!
//! Every certificate a test makes is made by this crate's own writer: at 32
//! bytes by `sign`; at 1 and at 128 bytes, which no door of the crate signs,
//! over the members `to_binary(false)` writes for the same certificate under
//! a 32-byte type, behind the type's own bytes.

#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::auth::utils::validate_certificate_encoding;
use bsv_rs::auth::{
    AuthMessage, Certificate, CertificateType, MasterCertificate, MessageType,
    VerifiableCertificate,
};
use bsv_rs::primitives::{from_hex, sha256, to_base64, to_hex, PrivateKey};
use bsv_rs::wallet::{Counterparty, KeyDeriver, Protocol, SecurityLevel};
use bsv_rs::Error;
use indexmap::IndexMap;
use serde_json::{json, Value};

const VECTOR: &str = include_str!("vectors/legacy_certificates_843.json");

/// The reference's file, byte for byte: its SHA-256 at `ts-stack@11faa7d1`
/// (the same at its `main` on 2026-12-01, `17269a94`).
const VECTOR_SHA256: &str = "be7ee47ca83894c43c553bafb34daeefb9480ed35a6a5ee68e402a5d8336bad8";

fn vectors() -> Vec<Value> {
    assert_eq!(to_hex(&sha256(VECTOR.as_bytes())), VECTOR_SHA256);
    let file: Value = serde_json::from_str(VECTOR).unwrap();
    assert_eq!(file["reference"], "@bsv/sdk@2.7.1");
    file["vectors"].as_array().unwrap().clone()
}

fn certificate_of(vector: &Value) -> Certificate {
    serde_json::from_value(vector["certificate"].clone()).unwrap()
}

fn refused(words: &str) -> Error {
    Error::CertificateValidationError(words.to_string())
}

fn not_32(length: usize) -> Error {
    refused(&format!(
        "Invalid certificate type length: expected 32 bytes, received {length}"
    ))
}

/// The same certificate under a 32-byte type: what this crate's writer
/// writes for every member behind the type.
fn twin(certificate: &Certificate) -> Certificate {
    Certificate::new(
        [0u8; 32],
        certificate.serial_number,
        certificate.subject.clone(),
        certificate.certifier.clone(),
    )
    .with_revocation_outpoint(certificate.revocation_outpoint.clone())
    .with_fields(certificate.fields.clone())
}

/// What `verify` checks an existing certificate's signature over: the type's
/// own bytes, then the members this crate's writer writes behind a type.
fn existing_preimage(certificate: &Certificate) -> Vec<u8> {
    let written = twin(certificate).to_binary(false).unwrap();
    let mut preimage = certificate.cert_type.as_bytes().to_vec();
    preimage.extend_from_slice(&written[32..]);
    preimage
}

/// Signs over [`existing_preimage`] with the certifier's BRC-52 child key,
/// as the issuer of an existing certificate once did: no door of the crate
/// signs a type that is not 32 bytes.
fn sign_as_issued(certificate: &mut Certificate, certifier: &PrivateKey) {
    let child = KeyDeriver::new(Some(certifier.clone()))
        .derive_private_key(
            &Protocol::new(SecurityLevel::Counterparty, "certificate signature"),
            &certificate.signature_key_id(),
            &Counterparty::Anyone,
        )
        .unwrap();
    let signature = child
        .sign(&sha256(&existing_preimage(certificate)))
        .unwrap();
    certificate.set_signature(Some(signature.to_der()));
}

fn made_here(cert_type: CertificateType, certifier: &PrivateKey) -> Certificate {
    let subject = PrivateKey::from_bytes(&[0x21; 32]).unwrap().public_key();
    Certificate::new(cert_type, [2u8; 32], subject, certifier.public_key()).with_fields(
        IndexMap::from([
            ("name".to_string(), "ZW5j".to_string()),
            ("email".to_string(), "bWFpbA==".to_string()),
        ]),
    )
}

fn certifier() -> PrivateKey {
    PrivateKey::from_bytes(&[0x11; 32]).unwrap()
}

#[test]
fn the_reference_vectors_of_existing_certificates_verify_byte_for_byte_843() {
    let vectors = vectors();
    let lengths: Vec<u64> = vectors
        .iter()
        .map(|v| v["length"].as_u64().unwrap())
        .collect();
    assert_eq!(lengths, [1, 16, 31, 32, 33, 39, 128]);

    for vector in &vectors {
        let length = vector["length"].as_u64().unwrap() as usize;
        let certificate = certificate_of(vector);
        assert_eq!(certificate.cert_type.as_bytes().len(), length);
        assert_eq!(certificate.cert_type.as_bytes(), vec![3u8; length]);
        assert_eq!(
            certificate.type_base64(),
            vector["certificate"]["type"].as_str().unwrap(),
            "{length}"
        );

        // The preimage the reference recorded is the one read here: the
        // type's bytes, then this crate's writer's bytes for the rest.
        let recorded = vector["preimageHex"].as_str().unwrap();
        assert_eq!(
            to_hex(&existing_preimage(&certificate)),
            recorded,
            "{length}"
        );
        if length == 32 {
            assert_eq!(
                to_hex(&certificate.to_binary(false).unwrap()),
                recorded,
                "{length}"
            );
        }

        // The signature `@bsv/sdk` 2.7.1 made over it verifies.
        assert_eq!(certificate.verify(), Ok(true), "{length}");

        // The JSON written back is the reference's object.
        assert_eq!(
            serde_json::to_value(&certificate).unwrap(),
            vector["certificate"],
            "{length}"
        );
    }
}

#[test]
fn a_changed_member_of_an_existing_certificate_does_not_verify_843() {
    let vectors = vectors();
    for (index, vector) in vectors.iter().enumerate() {
        let length = vector["length"].as_u64().unwrap();
        let certificate = certificate_of(vector);

        // A field's value changed.
        let mut changed = certificate.clone();
        changed.set_field("name", "ZW5k");
        assert_eq!(changed.verify(), Ok(false), "{length}: field");

        // One byte of the type changed, its length kept.
        let mut bytes = certificate.cert_type.as_bytes().to_vec();
        bytes[0] ^= 1;
        let mut changed = certificate.clone();
        changed.cert_type = CertificateType::from_bytes(&bytes).unwrap();
        assert_eq!(changed.verify(), Ok(false), "{length}: type byte");

        // Another vector's signature: each is over its own type's bytes and
        // under its own type's key.
        let other = certificate_of(&vectors[(index + 1) % vectors.len()]);
        let mut changed = certificate.clone();
        changed.set_signature(other.signature.clone());
        assert_eq!(changed.verify(), Ok(false), "{length}: signature");

        // The serial number changed.
        let mut changed = certificate.clone();
        changed.serial_number[31] ^= 1;
        assert_eq!(changed.verify(), Ok(false), "{length}: serial number");
    }
}

#[test]
fn a_certificate_made_here_at_32_bytes_signs_writes_and_verifies_as_before_843() {
    let certifier = certifier();
    let mut certificate = made_here(CertificateType::from([7u8; 32]), &certifier);
    certificate.sign(&certifier).unwrap();
    assert_eq!(certificate.verify(), Ok(true));

    // The binary form: the 32 type bytes lead it, and it reads back whole.
    let binary = certificate.to_binary(true).unwrap();
    assert_eq!(&binary[..32], &[7u8; 32]);
    let read = Certificate::from_binary(&binary).unwrap();
    assert_eq!(read.cert_type, [7u8; 32]);
    assert_eq!(read.cert_type.as_array(), Some(&[7u8; 32]));
    assert_eq!(read.verify(), Ok(true));
    assert_eq!(read.to_binary(true).unwrap(), binary);

    // The hash signed is the unsigned binary's.
    assert_eq!(
        certificate.signing_hash().unwrap(),
        sha256(&certificate.to_binary(false).unwrap())
    );

    // The JSON: `type` the base64 of the 32 bytes, read back to them.
    let text = serde_json::to_value(&certificate).unwrap();
    assert_eq!(text["type"], to_base64(&[7u8; 32]));
    let back: Certificate = serde_json::from_value(text).unwrap();
    assert_eq!(back.cert_type, [7u8; 32]);
    assert_eq!(back.verify(), Ok(true));

    // The reference's 32-byte vector is this crate's binary, signed and
    // unsigned, byte for byte.
    let vector = &vectors()[3];
    assert_eq!(vector["length"], 32);
    let reference = certificate_of(vector);
    assert_eq!(
        to_hex(&reference.to_binary(true).unwrap()),
        vector["wireCertificateHex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&reference.to_binary(false).unwrap()),
        vector["preimageHex"].as_str().unwrap()
    );
    let read = Certificate::from_binary(
        &from_hex(vector["wireCertificateHex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(read.verify(), Ok(true));
}

#[test]
fn a_certificate_made_here_at_1_byte_and_at_128_bytes_verifies_and_is_never_signed_or_written_843()
{
    let certifier = certifier();
    for length in [1usize, 128] {
        let cert_type = CertificateType::from_bytes(&vec![9u8; length]).unwrap();
        let mut certificate = made_here(cert_type.clone(), &certifier);

        // No door signs or writes it, each refusal the reference's words.
        assert_eq!(certificate.sign(&certifier), Err(not_32(length)));
        assert_eq!(certificate.signature, None);
        assert_eq!(certificate.to_binary(false), Err(not_32(length)));
        assert_eq!(certificate.to_binary(true), Err(not_32(length)));
        assert_eq!(certificate.signing_hash(), Err(not_32(length)));
        // Unsigned, it does not verify.
        assert_eq!(certificate.verify(), Ok(false));

        // Signed as its issuer once signed it, it verifies.
        sign_as_issued(&mut certificate, &certifier);
        assert_eq!(certificate.verify(), Ok(true), "{length}");
        assert_eq!(certificate.cert_type, cert_type);
        assert_eq!(certificate.cert_type.as_array(), None);

        // Still never written in binary, signed or not.
        assert_eq!(certificate.to_binary(true), Err(not_32(length)));

        // Its JSON carries the type's base64 and reads back to a
        // certificate that verifies.
        let text = serde_json::to_value(&certificate).unwrap();
        assert_eq!(text["type"], to_base64(&vec![9u8; length]));
        let back: Certificate = serde_json::from_value(text).unwrap();
        assert_eq!(back.cert_type, cert_type);
        assert_eq!(back.verify(), Ok(true), "{length}");

        // A member changed after the signature, and the signature of a
        // 32-byte twin, do not verify.
        let mut changed = certificate.clone();
        changed.set_field("name", "ZW5k");
        assert_eq!(changed.verify(), Ok(false), "{length}");
        let mut issued = twin(&certificate);
        issued.sign(&certifier).unwrap();
        let mut changed = certificate.clone();
        changed.set_signature(issued.signature.clone());
        assert_eq!(changed.verify(), Ok(false), "{length}");
    }
}

#[test]
fn a_type_of_no_byte_and_one_of_129_bytes_are_refused_843() {
    let words = "Existing certificate type must encode 1 to 128 bytes";
    assert_eq!(CertificateType::from_bytes(&[]), Err(refused(words)));
    assert_eq!(
        CertificateType::from_bytes(&[9u8; 129]),
        Err(refused(words))
    );
    assert_eq!(CertificateType::from_base64(""), Err(refused(words)));
    assert_eq!(
        CertificateType::from_base64(&to_base64(&[9u8; 129])),
        Err(refused(words))
    );
    // The bounds themselves are types.
    assert!(CertificateType::from_bytes(&[9u8; 1]).is_ok());
    assert!(CertificateType::from_bytes(&[9u8; 128]).is_ok());
    assert_eq!(CertificateType::MAX_EXISTING_LEN, 128);
    assert_eq!(CertificateType::LEN, 32);

    // So no certificate holds one: the JSON reader refuses both, in the
    // same words.
    let certifier = certifier();
    let mut certificate = made_here(CertificateType::from([7u8; 32]), &certifier);
    certificate.sign(&certifier).unwrap();
    let object = serde_json::to_value(&certificate).unwrap();
    for text in [String::new(), to_base64(&[9u8; 129])] {
        let mut object = object.clone();
        object["type"] = json!(text);
        let error = serde_json::from_value::<Certificate>(object).unwrap_err();
        assert!(error.to_string().contains(words), "{error}");
    }
    // The two certificates that carry one, through their own JSON.
    let verifiable = serde_json::to_value(VerifiableCertificate::new(
        certificate.clone(),
        IndexMap::new(),
    ))
    .unwrap();
    let mut master = serde_json::to_value(&certificate).unwrap();
    master["masterKeyring"] = json!({ "name": to_base64(&[5u8; 48]) });
    assert!(serde_json::from_value::<MasterCertificate>(master.clone()).is_ok());
    for text in [String::new(), to_base64(&[9u8; 129])] {
        let mut object = verifiable.clone();
        object["type"] = json!(text);
        let error = serde_json::from_value::<VerifiableCertificate>(object).unwrap_err();
        assert!(error.to_string().contains(words), "{error}");
        let mut object = master.clone();
        object["type"] = json!(text);
        let error = serde_json::from_value::<MasterCertificate>(object).unwrap_err();
        assert!(error.to_string().contains(words), "{error}");
    }
}

/// A peer's message carrying a certificate whose type is no byte or 129
/// bytes is refused where the message is read, in the reference's words.
#[test]
fn an_auth_message_whose_certificate_type_is_no_byte_or_129_bytes_is_refused_843() {
    let certifier = certifier();
    let mut certificate = made_here(CertificateType::from([7u8; 32]), &certifier);
    certificate.sign(&certifier).unwrap();
    let mut message = AuthMessage::new(
        MessageType::CertificateResponse,
        certificate.subject.clone(),
    );
    message.nonce = Some(to_base64(&[1u8; 32]));
    message.initial_nonce = Some(to_base64(&[3u8; 48]));
    message.your_nonce = Some(to_base64(&[2u8; 48]));
    message.signature = Some(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    message.set_certificates(vec![VerifiableCertificate::new(
        certificate.clone(),
        IndexMap::new(),
    )]);
    let written = serde_json::to_value(&message).unwrap();
    // The message as written reads back.
    assert!(serde_json::from_value::<AuthMessage>(written.clone()).is_ok());
    for text in [String::new(), to_base64(&[9u8; 129])] {
        let mut object = written.clone();
        object["certificates"][0]["type"] = json!(text);
        let error = serde_json::from_value::<AuthMessage>(object)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Existing certificate type must encode 1 to 128 bytes"),
            "{error}"
        );
    }
}

#[test]
fn the_json_reads_32_bytes_as_before_and_another_length_by_the_reference_rule_843() {
    let certifier = certifier();
    let mut certificate = made_here(CertificateType::from([0xfb; 32]), &certifier);
    certificate.sign(&certifier).unwrap();
    let object = serde_json::to_value(&certificate).unwrap();
    let read = |text: &str| {
        let mut object = object.clone();
        object["type"] = json!(text);
        serde_json::from_value::<Certificate>(object)
    };

    // 32 bytes read as before.
    let canonical = to_base64(&[0xfb; 32]);
    assert!(canonical.contains('+') && canonical.ends_with('='));
    let read_back = read(&canonical).unwrap();
    assert_eq!(read_back.cert_type, [0xfb; 32]);
    assert_eq!(read_back.verify(), Ok(true));

    // Another length: the canonical text alone, 1 to 128 bytes.
    for length in [1usize, 16, 31, 33, 128] {
        let read = read(&to_base64(&vec![0xfb; length])).unwrap();
        assert_eq!(read.cert_type.as_bytes(), vec![0xfb; length]);
    }
    for text in [
        to_base64(&[0xfb; 16]).trim_end_matches('=').to_string(),
        to_base64(&[0xfb; 16]).replace('+', "-"),
        format!(" {}", to_base64(&[0xfb; 16])),
    ] {
        let error = read(&text).unwrap_err().to_string();
        assert!(
            error.contains("Invalid canonical base64 string"),
            "{text}: {error}"
        );
    }
    // Past 172 characters the text is refused as unbounded.
    let error = read(&to_base64(&[0xfb; 130])).unwrap_err().to_string();
    assert!(
        error.contains("Certificate type must be bounded canonical base64"),
        "{error}"
    );
    // A text that is no base64 at all is refused in the reference's words
    // (`WalletByteEncoding.ts:39-52`; `CertificateType.ts:7-9` past 172
    // characters), not in the lenient decoder's.
    for (text, words) in [
        ("****".to_string(), "Invalid canonical base64 string"),
        ("Aw=".to_string(), "Invalid canonical base64 string"),
        (
            "*".repeat(200),
            "Certificate type must be bounded canonical base64",
        ),
    ] {
        let error = read(&text).unwrap_err().to_string();
        assert!(error.contains(words), "{text}: {error}");
    }
    // A type that is no string is refused by its JSON type.
    let mut object = object.clone();
    object["type"] = json!(7);
    assert!(serde_json::from_value::<Certificate>(object).is_err());
}

#[test]
fn the_binary_form_carries_a_32_byte_type_alone_843() {
    let certifier = certifier();
    for length in [1usize, 16, 31, 33, 39, 128] {
        let certificate = made_here(
            CertificateType::from_bytes(&vec![9u8; length]).unwrap(),
            &certifier,
        );
        assert_eq!(certificate.to_binary(false), Err(not_32(length)));
        assert_eq!(certificate.to_binary(true), Err(not_32(length)));
    }

    // The reader takes the leading 32 bytes as the type, whatever follows:
    // the frame of a 33-byte type's preimage is no certificate of that type.
    let vector = &vectors()[4];
    assert_eq!(vector["length"], 33);
    let preimage = from_hex(vector["preimageHex"].as_str().unwrap()).unwrap();
    // On this vector the 33rd byte moves the subject's 33 bytes by one, and
    // the reader refuses them: no certificate of the vector's type is read.
    assert_eq!(
        Certificate::from_binary(&preimage).map(|read| read.cert_type),
        Err(Error::InvalidPublicKey("Point not on curve".to_string()))
    );

    // A refused type is refused before a field that is refused too, as the
    // reference's `toBinary` reads the type before any other member.
    let mut certificate = made_here(CertificateType::from_bytes(&[9u8; 16]).unwrap(), &certifier);
    certificate.set_field("", "ZW5j");
    assert_eq!(certificate.to_binary(false), Err(not_32(16)));
}

#[test]
fn every_door_takes_the_type_or_converts_at_its_edge_843() {
    let certifier = certifier();
    let existing = CertificateType::from_bytes(&[9u8; 16]).unwrap();

    // The constructor takes 32 bytes or a type.
    let issued = made_here(CertificateType::from([7u8; 32]), &certifier);
    let from_array = Certificate::new(
        [7u8; 32],
        issued.serial_number,
        issued.subject.clone(),
        issued.certifier.clone(),
    );
    assert_eq!(from_array.cert_type, issued.cert_type);
    let mut certificate = made_here(existing.clone(), &certifier);
    sign_as_issued(&mut certificate, &certifier);

    // The verifiable certificate lends the type, and verifies through it.
    let verifiable = VerifiableCertificate::new(certificate.clone(), IndexMap::new());
    assert_eq!(verifiable.cert_type(), &existing);
    assert_eq!(verifiable.verify(), Ok(true));
    let verifiable_json = serde_json::to_value(&verifiable).unwrap();
    assert_eq!(verifiable_json["type"], existing.to_base64());
    let back: VerifiableCertificate = serde_json::from_value(verifiable_json).unwrap();
    assert_eq!(back.cert_type(), &existing);
    assert_eq!(back.verify(), Ok(true));

    // The wallet's record holds the type as its text, any length.
    assert_eq!(
        certificate.to_wallet_certificate().certificate_type,
        existing.to_base64()
    );
    assert_eq!(certificate.type_base64(), existing.to_base64());
    assert_eq!(
        certificate.signature_key_id(),
        format!("{} {}", existing.to_base64(), to_base64(&[2u8; 32]))
    );

    // The encoding check holds a certificate to the 32 bytes it always
    // stated.
    assert_eq!(
        validate_certificate_encoding(&certificate),
        Err(refused("Certificate type must be 32 bytes, got 16"))
    );
    let mut signed = issued;
    signed.sign(&certifier).unwrap();
    assert_eq!(validate_certificate_encoding(&signed), Ok(()));
}

#[test]
fn the_migration_lines_compile_and_answer_843() {
    let certifier = certifier();
    let mut certificate = made_here(CertificateType::from([7u8; 32]), &certifier);

    // `let bytes: [u8; 32] = cert.cert_type;`
    let bytes: Option<[u8; 32]> = certificate.cert_type.as_array().copied();
    assert_eq!(bytes, Some([7u8; 32]));
    // `&cert.cert_type` where a byte slice is asked.
    assert_eq!(
        to_base64(certificate.cert_type.as_bytes()),
        certificate.type_base64()
    );
    // `cert.cert_type = bytes;`
    certificate.cert_type = [8u8; 32].into();
    assert_eq!(certificate.cert_type, [8u8; 32]);
    // `cert.cert_type == bytes`, either way round, as before.
    assert!(certificate.cert_type == [8u8; 32]);
    assert!([8u8; 32] == certificate.cert_type);
    // `Certificate::new(other.cert_type, ..)`: the type is no longer `Copy`.
    let again = Certificate::new(
        certificate.cert_type.clone(),
        certificate.serial_number,
        certificate.subject.clone(),
        certificate.certifier.clone(),
    );
    assert_eq!(again.cert_type, certificate.cert_type);
    // `*verifiable.cert_type() == bytes`.
    let verifiable = VerifiableCertificate::new(certificate, IndexMap::new());
    assert!(*verifiable.cert_type() == [8u8; 32]);
    assert_eq!(verifiable.cert_type().as_array(), Some(&[8u8; 32]));
}

/// The binary form's revocation outpoint, read back as written at the index
/// where the varint's one-byte form ends (253) and at index 0 beside a txid
/// that is not null (the reader moved to `certificate_binary.rs`, #843).
#[test]
fn a_revocation_outpoint_reads_back_from_the_binary_form_at_its_edges_843() {
    use bsv_rs::wallet::{Outpoint, Txid};
    let subject = PrivateKey::from_bytes(&[0x21; 32]).unwrap().public_key();
    let certifier = PrivateKey::from_bytes(&[0x11; 32]).unwrap().public_key();
    for outpoint in [
        Outpoint::new(Txid::from_wire_bytes([0x44; 32]), 0),
        Outpoint::new(Txid::from_wire_bytes([0; 32]), 1),
        Outpoint::new(Txid::from_wire_bytes([0x44; 32]), 253),
    ] {
        let written = Certificate::new([1u8; 32], [2u8; 32], subject.clone(), certifier.clone())
            .with_revocation_outpoint(Some(outpoint.clone()));
        let read = Certificate::from_binary(&written.to_binary(false).unwrap()).unwrap();
        assert_eq!(read.revocation_outpoint, Some(outpoint));
    }
}

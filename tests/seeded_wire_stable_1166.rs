//! #1166: the serialized form of the collection types the per-process hasher
//! moved into stays byte-stable, in insertion order, before and after. The
//! hasher is an `IndexMap`'s lookup table alone; its iteration and its
//! serialized order are insertion order, so no wire byte moves. The shared
//! conformance vectors and the wire round-trip tests pin the exact bytes; this
//! file pins the order on this crate's own fixtures and that `SeededState`
//! shows no key.
#![cfg(all(feature = "auth", feature = "wallet"))]

use bsv_rs::auth::{Certificate, VerifiableCertificate};
use bsv_rs::primitives::{PrivateKey, SeededState};

/// The positions a JSON object writes its keys in, for the keys given.
fn key_order(json: &str, keys: &[&str]) -> Vec<String> {
    let mut found: Vec<(usize, String)> = keys
        .iter()
        .filter_map(|k| {
            let needle = format!("\"{k}\":");
            json.find(&needle).map(|at| (at, (*k).to_string()))
        })
        .collect();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, k)| k).collect()
}

// A deliberately not-byte-sorted insertion order, as the reference's Record
// order is (the #394 parity): a hasher that moved the order would re-sort it.
const NAMES: &[&str] = &["zeta", "alpha", "10", "2"];

#[test]
fn a_certificate_keeps_its_fields_in_insertion_order_through_its_json() {
    let certifier = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    let subject = PrivateKey::from_bytes(&[9u8; 32]).unwrap().public_key();
    let fields: Vec<(String, String)> = NAMES
        .iter()
        .map(|n| (n.to_string(), "QQ==".to_string()))
        .collect();
    let mut cert =
        Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key()).with_fields(fields);
    cert.sign(&certifier).unwrap();

    let a = serde_json::to_string(&cert).unwrap();
    let b = serde_json::to_string(&cert).unwrap();
    assert_eq!(a, b, "the same certificate serializes to the same bytes");
    assert_eq!(
        key_order(&a, NAMES),
        NAMES,
        "the fields are written in insertion order, not sorted"
    );
    // A re-read keeps the order, and verifies (the signer re-sorts to a fixed
    // order, so the signature holds whatever the map's lookup layout is).
    let read: Certificate = serde_json::from_str(&a).unwrap();
    assert_eq!(read.verify(), Ok(true));
    assert_eq!(serde_json::to_string(&read).unwrap(), a);
}

#[test]
fn a_verifiable_certificate_keeps_its_keyring_in_insertion_order() {
    let certifier = PrivateKey::from_bytes(&[11u8; 32]).unwrap();
    let subject = PrivateKey::from_bytes(&[13u8; 32]).unwrap().public_key();
    let mut cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier.public_key());
    cert.sign(&certifier).unwrap();
    let keyring: Vec<(String, String)> = NAMES
        .iter()
        .map(|n| (n.to_string(), "Qg==".to_string()))
        .collect();
    let verifiable = VerifiableCertificate::new(cert, keyring);
    let a = serde_json::to_string(&verifiable).unwrap();
    assert_eq!(serde_json::to_string(&verifiable).unwrap(), a);
    assert_eq!(
        key_order(&a, NAMES),
        NAMES,
        "the keyring is written in insertion order, not sorted"
    );
    let read: VerifiableCertificate = serde_json::from_str(&a).unwrap();
    assert_eq!(
        key_order(&serde_json::to_string(&read).unwrap(), NAMES),
        NAMES
    );
}

#[test]
fn the_seeded_state_shows_no_key() {
    let s = SeededState::default();
    assert_eq!(format!("{s:?}"), "SeededState { .. }");
    // Two states built in one process hash the same (the draw is once per
    // process), so a collection's lookup layout is stable within a run.
    assert_eq!(
        std::hash::BuildHasher::hash_one(&s, "x"),
        std::hash::BuildHasher::hash_one(&SeededState::default(), "x")
    );
}

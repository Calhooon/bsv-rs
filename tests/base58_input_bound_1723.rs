//! Each Base58 reader door bounds its input length by the decoded length its
//! own value has: a string longer than any value of that length can take is
//! refused as `Error::InvalidBase58`, so no over-long string is read into a
//! value the door would refuse anyway and no valid input's answer changes
//! (#1723).
//!
//! This is a hardening of the input handling at these reader doors. Every door's
//! own valid input still reads as before, built here by the crate's own writer
//! so a fixture cannot drift.
#![cfg(all(
    feature = "script",
    feature = "transaction",
    feature = "compat",
    feature = "storage"
))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::compat::bip32::{ExtendedKey, Network};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::Address;
use bsv_rs::storage::{get_hash_from_url, get_url_for_file, is_valid_url};
use bsv_rs::transaction::Transaction;
use bsv_rs::Error;

/// The refusal a door makes for a string too long to be a `d`-byte value.
fn too_long(d: usize) -> Error {
    Error::InvalidBase58(format!("string too long for a {d}-byte value"))
}

/// A string far longer than any door's bound.
fn over_long() -> String {
    "z".repeat(256)
}

/// Assert a door refused an over-long input with the too-long refusal for `d`
/// bytes, not some other error.
fn assert_too_long<T: std::fmt::Debug>(got: Result<T, Error>, d: usize) {
    match got {
        Err(e) => assert_eq!(e, too_long(d), "expected a too-long refusal for {d} bytes"),
        Ok(v) => panic!("expected a too-long refusal for {d} bytes, got Ok({v:?})"),
    }
}

#[test]
fn an_address_over_the_bound_is_refused_as_too_long_and_a_real_one_still_reads() {
    // A P2PKH address is 25 decoded bytes (1 version, 20 hash, 4 checksum).
    let address = Address::new_from_public_key_hash(&[0u8; 20], true)
        .unwrap()
        .to_string();
    assert_eq!(
        Address::new_from_string(&address).unwrap().to_string(),
        address,
        "a real address still reads as before"
    );
    assert_too_long(Address::new_from_string(&over_long()), 25);
}

#[test]
fn a_p2pkh_lock_from_an_over_long_address_is_refused_as_too_long() {
    let address = Address::new_from_public_key_hash(&[1u8; 20], true)
        .unwrap()
        .to_string();
    assert!(
        P2PKH::lock_from_address(&address).is_ok(),
        "a real address still locks as before"
    );
    assert_too_long(P2PKH::lock_from_address(&over_long()), 25);
}

#[test]
fn an_over_long_p2pkh_output_address_is_refused_as_too_long() {
    let address = Address::new_from_public_key_hash(&[2u8; 20], true)
        .unwrap()
        .to_string();
    let mut tx = Transaction::new();
    tx.add_p2pkh_output(&address, Some(1_000)).unwrap();
    assert_eq!(tx.outputs().len(), 1, "a real address still adds an output");

    let mut tx = Transaction::new();
    assert_too_long(tx.add_p2pkh_output(&over_long(), Some(1_000)), 25);
}

#[test]
fn an_over_long_wif_is_refused_as_too_long_and_a_real_one_still_reads() {
    // A WIF is at most 38 decoded bytes (version, 33-byte payload, checksum).
    let key = PrivateKey::random();
    let wif = key.to_wif();
    assert_eq!(
        PrivateKey::from_wif(&wif).unwrap().to_wif(),
        wif,
        "a real WIF still reads as before"
    );
    assert_too_long(PrivateKey::from_wif(&over_long()), 38);
}

#[test]
fn an_over_long_extended_key_is_refused_as_too_long_and_a_real_one_still_reads() {
    // An extended key is 82 decoded bytes (78 serialized plus a 4-byte checksum).
    let xprv = ExtendedKey::new_master(&[0u8; 32], Network::Mainnet)
        .unwrap()
        .to_string();
    assert!(
        ExtendedKey::from_string(&xprv).is_ok(),
        "a real extended key still reads as before"
    );
    assert_too_long(ExtendedKey::from_string(&over_long()), 82);
}

#[test]
fn an_over_long_uhrp_url_is_refused_as_too_long_and_a_real_one_still_reads() {
    // A UHRP URL's payload is 38 decoded bytes (prefix, 32-byte hash, checksum).
    let url = get_url_for_file(b"hello, bsv-rs").unwrap();
    assert!(get_hash_from_url(&url).is_ok(), "a real URL still reads");
    assert!(is_valid_url(&url), "a real URL is still valid");

    let over = format!("uhrp://{}", over_long());
    assert_too_long(get_hash_from_url(&over), 38);
    assert!(!is_valid_url(&over), "an over-long URL is not valid");
}

//! A wallet-wire reader that reserves room for a string collection sizes the
//! reservation by the entries it reads, not by the count the frame declares:
//! reading a frame whose declared count is far above the entries present asks
//! the allocator for no more than reading one whose declared count matches the
//! entries present. Counted by this binary's own allocator (`dhat`'s), as the
//! bytes asked, never a run that needs that memory (bsv-rs#1793).
//!
//! Two readers are exercised. The tag array of `read_basket_insertion`
//! (`read_insertion_tags` -> `read_bounded_strings`) grows a `Vec` from empty;
//! the public keyring map of `read_identity_certificate` (`read_wire_record`
//! -> `reserved_record_map`) reserves through `bounded_capacity`, which bounds
//! a declared count to what the bytes left can hold at three bytes an entry. In
//! each the compared frames carry the same entries and differ only in the
//! count each declares.
//!
//! Run with: `cargo test --features wallet --test wallet_wire_prealloc_alloc_1793`
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::primitives::to_base64;
use bsv_rs::wallet::wire::{WireReader, WireWriter};
use bsv_rs::wallet::WalletCertificate;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// One profiler a process: the tests of this file run one at a time.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The guard every test here holds for its whole body.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A `read_basket_insertion` frame: an empty basket, no custom instructions,
/// then a tag array that declares `declared` entries and carries `present` of
/// them, each a one-byte tag (two bytes on the wire).
fn tags_frame(declared: u64, present: usize) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_string("");
    w.write_optional_string(None);
    w.write_var_int(declared);
    for _ in 0..present {
        w.write_string("a");
    }
    w.into_bytes()
}

#[test]
fn a_tag_array_reserves_for_its_entries_not_its_declared_count_1793() {
    const D: usize = 20_000;
    let _serial = serial();
    let exact = tags_frame(D as u64, D);
    let over = tags_frame(2 * D as u64, D);

    // The matched frame reads to its end; the over-declared frame carries the
    // same entries and runs out, so it fails after reading them. Both read the
    // same entries, so only the reservation can differ.
    assert!(WireReader::new(&exact).read_basket_insertion().is_ok());
    assert!(WireReader::new(&over).read_basket_insertion().is_err());

    let (matched, _) = heap_count::least_heap(
        || exact.clone(),
        |frame| WireReader::new(&frame).read_basket_insertion().is_ok(),
    );
    let (declared, _) = heap_count::least_heap(
        || over.clone(),
        |frame| WireReader::new(&frame).read_basket_insertion().is_ok(),
    );

    // The entries read are the same, so the over-declared frame must ask for no
    // more than the matched one, within the slack of the collection's own
    // growth. A reservation sized by the declared count would ask for the extra
    // entries it will never read.
    assert!(
        declared.bytes <= matched.bytes + 64 * 1024,
        "the tag reader sized its reservation by the declared count: {} bytes asked for the \
         over-declared frame against {} for the matched one",
        declared.bytes,
        matched.bytes,
    );
}

const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TWO_G: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// A minimal valid `WalletCertificate`, the prefix every discovery entry reads
/// before its two maps (the same shape `wire_identity_certificate_roundtrip`
/// reads back).
fn certificate() -> WalletCertificate {
    WalletCertificate {
        certificate_type: to_base64(&[0x11; 32]),
        subject: G.to_string(),
        serial_number: to_base64(&[0x22; 32]),
        certifier: TWO_G.to_string(),
        revocation_outpoint: format!("{}.1", "33".repeat(32)),
        signature: "3006020101020101".to_string(),
        fields: [("role", "reader"), ("name", "Fixture")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

/// A discovery entry up to its public keyring, as `write_identity_certificate`
/// writes it: the certificate behind a varint length, then an empty name,
/// iconUrl and description and a trust of 5.
fn cert_prefix() -> Vec<u8> {
    let mut c = WireWriter::new();
    c.write_wallet_certificate(&certificate()).unwrap();
    let cert = c.into_bytes();
    let mut w = WireWriter::new();
    w.write_var_int(cert.len() as u64);
    w.write_bytes(&cert);
    w.write_bytes(&[0, 0, 0, 5]); // name "", iconUrl "", description "", trust 5
    w.into_bytes()
}

/// `keys` public-keyring entries, each a unique key behind its length and an
/// empty value behind its own: three wire bytes an entry at this key width.
fn keyring_entries(keys: usize) -> Vec<u8> {
    let mut w = WireWriter::new();
    for i in 0..keys {
        w.write_string(&format!("k{i:04}"));
        w.write_var_int(0);
    }
    w.into_bytes()
}

/// A discovery-entry frame whose public keyring declares `declared` entries and
/// carries `entries`, with empty decrypted fields after it.
fn keyring_frame(prefix: &[u8], entries: &[u8], declared: u64) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.write_bytes(prefix);
    w.write_var_int(declared); // the public keyring's declared entry count
    w.write_bytes(entries);
    w.write_var_int(0); // decrypted fields: empty
    w.into_bytes()
}

#[test]
fn a_keyring_map_reserves_for_its_entries_not_its_declared_count_1793() {
    const KEYS: usize = 1_000;
    let _serial = serial();
    let prefix = cert_prefix();
    let entries = keyring_entries(KEYS);
    let body = entries.len() as u64;

    // Both frames carry the same KEYS entries. `over` declares as many entries
    // as every remaining byte could begin (far above the KEYS present), and
    // `held` declares only what those bytes can hold at three bytes an entry:
    // `bounded_capacity` bounds the former down to the latter, so the two differ
    // only in the count each declares.
    let matched = keyring_frame(&prefix, &entries, KEYS as u64);
    let over = keyring_frame(&prefix, &entries, body);
    let held = keyring_frame(&prefix, &entries, body / 3);

    // A frame declaring exactly its entries reads to its end; an over-declared
    // one carries the same entries and runs out, so it fails after reading them.
    assert!(WireReader::new(&matched)
        .read_identity_certificate()
        .is_ok());
    assert!(WireReader::new(&over).read_identity_certificate().is_err());

    let (held_c, _) = heap_count::least_heap(
        || held.clone(),
        |frame| WireReader::new(&frame).read_identity_certificate().is_ok(),
    );
    let (over_c, _) = heap_count::least_heap(
        || over.clone(),
        |frame| WireReader::new(&frame).read_identity_certificate().is_ok(),
    );

    // The entries read are the same, and both counts clear what the bytes can
    // hold, so the over-declared frame must ask for no more than the held one.
    // A map reservation sized by the declared count would ask for the entries
    // the frame can never carry.
    assert!(
        over_c.bytes <= held_c.bytes + 64 * 1024,
        "the keyring reader sized its reservation by the declared count: {} bytes asked for the \
         over-declared frame against {} for one declaring what the bytes can hold",
        over_c.bytes,
        held_c.bytes,
    );
}

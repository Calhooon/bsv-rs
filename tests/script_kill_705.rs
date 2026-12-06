//! #705: the survivors the complete mutation run of 2026-12-02 (`nightly.yml`
//! run 46886154726 at `beta` `6d0e5577`) left in the script module's
//! templates and accessors, each killed through its public door:
//!
//! - `address.rs:189:9`, `Address::prefix` answering 0 or 1: a mainnet and a
//!   testnet address read back with their own version byte.
//! - `templates/p2pkh.rs:101:31` (`||` to `&&`) and `101:68` (`!=` to `==`):
//!   `P2PKH::lock_from_address` takes the version bytes 0x00 and 0x6f alone,
//!   a P2SH address (0x05) refused in its words.
//! - `templates/multisig.rs:112:19` (`||` to `&&`): a threshold of 0 refused
//!   in its words.
//! - `chunk.rs:45:23` (`<` to `<=`): a push of 65,536 bytes is an
//!   `OP_PUSHDATA4`, as the reference's `Script.writeBin` writes it
//!   (`Script.ts:340-352` at `ts-stack@edf6e03`: `OP_PUSHDATA2` below 65,536).
//! - `unlocking_script.rs:50:9`: `as_script` lends the script read.
//! - `evaluation_error.rs:58:9`: each `ScriptResource` prints its name.
//! - `script.rs:289:32` (`<` to `<=`): `Script::write_bin` of exactly 2^32
//!   bytes panics in its documented words, as no `OP_PUSHDATA4` length
//!   writes it (run by hand: a 4 GiB slice).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::script::op::{OP_PUSHDATA2, OP_PUSHDATA4};
use bsv_rs::script::templates::{Multisig, P2PKH};
use bsv_rs::script::{Address, Script, ScriptChunk, ScriptResource, UnlockingScript};
use bsv_rs::Error;

#[test]
fn an_address_answers_its_own_network_prefix_705() {
    let mainnet = Address::new_from_string("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2").unwrap();
    assert_eq!(mainnet.prefix(), 0x00);
    let testnet = Address::new_from_string("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn").unwrap();
    assert_eq!(testnet.prefix(), 0x6f);
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key();
    assert_eq!(
        Address::new_from_public_key(&key, true).unwrap().prefix(),
        0x00
    );
    assert_eq!(
        Address::new_from_public_key(&key, false).unwrap().prefix(),
        0x6f
    );
}

#[test]
fn a_p2pkh_lock_takes_a_mainnet_or_testnet_version_alone_705() {
    let hash = "76a914";
    let mainnet = P2PKH::lock_from_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2").unwrap();
    assert!(mainnet.to_hex().starts_with(hash));
    let testnet = P2PKH::lock_from_address("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn").unwrap();
    assert!(testnet.to_hex().starts_with(hash));
    // A P2SH address, version byte 0x05: no P2PKH lock.
    assert_eq!(
        P2PKH::lock_from_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").map(|_| ()),
        Err(Error::CryptoError(
            "Invalid P2PKH address version: expected 0x00 or 0x6f, got 0x05".into()
        ))
    );
}

#[test]
fn a_multisig_threshold_of_zero_is_refused_705() {
    let keys: Vec<_> = (1u8..=3)
        .map(|i| PrivateKey::from_bytes(&[i; 32]).unwrap().public_key())
        .collect();
    assert_eq!(
        Multisig::new(0).lock_from_keys(&keys).map(|_| ()),
        Err(Error::CryptoError("Threshold must be 1-16, got 0".into()))
    );
    assert_eq!(
        Multisig::new(17).lock_from_keys(&keys).map(|_| ()),
        Err(Error::CryptoError("Threshold must be 1-16, got 17".into()))
    );
    assert!(Multisig::new(2).lock_from_keys(&keys).is_ok());
}

#[test]
fn a_push_of_65536_bytes_is_an_op_pushdata4_705() {
    let below = ScriptChunk::new_push(vec![0u8; 65_535]);
    assert_eq!(below.op, OP_PUSHDATA2);
    let at = ScriptChunk::new_push(vec![0u8; 65_536]);
    assert_eq!(at.op, OP_PUSHDATA4);
    let bytes = Script::from_chunks(vec![at]).to_binary();
    assert_eq!(&bytes[..5], &[OP_PUSHDATA4, 0x00, 0x00, 0x01, 0x00]);
    assert_eq!(bytes.len(), 5 + 65_536);
}

#[test]
fn an_unlocking_script_lends_the_script_it_holds_705() {
    let unlocking = UnlockingScript::from_hex("0151ac").unwrap();
    assert_eq!(unlocking.as_script().to_hex(), "0151ac");
    assert_eq!(unlocking.as_script().chunks().len(), 2);
}

#[test]
fn a_script_resource_prints_its_name_705() {
    for (resource, name) in [
        (ScriptResource::Stack, "stack"),
        (ScriptResource::AltStack, "alt-stack"),
        (ScriptResource::ElementSize, "element-size"),
        (ScriptResource::Work, "work"),
    ] {
        assert_eq!(resource.to_string(), name);
    }
}

/// `Script::write_bin` of exactly 2^32 bytes, one past what an
/// `OP_PUSHDATA4` length writes, panics in its documented words
/// (`script.rs:289:32`, `<` to `<=`: the push taken). The slice is zeroed
/// pages the panic never reads; no 32-bit target holds such a slice.
#[cfg(target_pointer_width = "64")]
#[test]
#[ignore = "by hand: a 4 GiB slice; cargo test --features full --test script_kill_705 write_bin_of_two_to_the_32_bytes_panics_705 -- --ignored"]
#[should_panic(expected = "Data too large to push")]
fn write_bin_of_two_to_the_32_bytes_panics_705() {
    let bin = vec![0u8; 1 << 32];
    Script::new().write_bin(&bin);
}

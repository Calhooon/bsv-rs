//! #1244: the standalone nonce helpers read the canonical 48-byte form alone.
//!
//! `verify_nonce` and `validate_nonce_format` read the 48-byte form the
//! reference's `verifyNonce` reads (`ts-stack@57c5f13`
//! `packages/sdk/src/auth/utils/verifyNonce.ts:58`, `buffer.length !== 48`).
//! The 32-byte form bsv-rs emitted before 0.3.6 (16 random and the HMAC's
//! leading 16) is the door's `InvalidNonce` verdict. The two HMAC-input forms
//! `verify_nonce` accepts at 48 bytes stay: the reference's level-2 form and
//! the older level-1 form (#1098). The tag is compared in constant time.

#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::auth::utils::validate_nonce_format;
use bsv_rs::auth::{create_nonce, verify_nonce};
use bsv_rs::primitives::{from_base64, to_base64, PrivateKey};
use bsv_rs::wallet::*;
use bsv_rs::Error;

const PROTOCOL: &str = "server hmac";

fn wallet() -> ProtoWallet {
    ProtoWallet::new(Some(
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000003")
            .unwrap(),
    ))
}

/// The tag of `random` under the given HMAC inputs, asked of the wallet.
fn tag(wallet: &ProtoWallet, random: &[u8; 16], level: SecurityLevel, key_id: String) -> [u8; 32] {
    wallet
        .create_hmac(CreateHmacArgs {
            data: random.to_vec(),
            protocol_id: Protocol::new(level, PROTOCOL),
            key_id,
            counterparty: None,
            ..Default::default()
        })
        .unwrap()
        .hmac
}

/// The reference's 48-byte form (#1098): level 2, the key id the random bytes
/// read as text.
fn reference_nonce(wallet: &ProtoWallet, random: &[u8; 16]) -> String {
    let key_id = String::from_utf8_lossy(random).into_owned();
    let t = tag(wallet, random, SecurityLevel::Counterparty, key_id);
    to_base64(&[random.as_slice(), t.as_slice()].concat())
}

/// The older 48-byte form (#1098): level 1, the key id the bytes' base64.
fn older_nonce(wallet: &ProtoWallet, random: &[u8; 16]) -> String {
    let t = tag(wallet, random, SecurityLevel::App, to_base64(random));
    to_base64(&[random.as_slice(), t.as_slice()].concat())
}

#[tokio::test]
async fn the_canonical_form_verifies_1244() {
    let wallet = wallet();
    let nonce = create_nonce(&wallet, None, None).await.unwrap();
    assert_eq!(from_base64(&nonce).unwrap().len(), 48);
    assert!(verify_nonce(&nonce, &wallet, None, None).await.unwrap());
}

/// The two HMAC-input forms `verify_nonce` accepts at 48 bytes are unchanged
/// (an agreement pin that #1098's forms are not undone).
#[tokio::test]
async fn the_two_hmac_input_forms_still_verify_at_48_bytes_1244() {
    let wallet = wallet();
    let random = [5u8; 16];
    for nonce in [
        reference_nonce(&wallet, &random),
        older_nonce(&wallet, &random),
    ] {
        assert_eq!(from_base64(&nonce).unwrap().len(), 48);
        assert!(verify_nonce(&nonce, &wallet, None, None).await.unwrap());
    }
}

/// A 32-byte nonce (either 48-byte form truncated to 16 random and the tag's
/// leading 16) is the door's `InvalidNonce` verdict.
#[tokio::test]
async fn a_legacy_32_byte_nonce_is_refused_1244() {
    let wallet = wallet();
    let random = [5u8; 16];
    for full in [
        reference_nonce(&wallet, &random),
        older_nonce(&wallet, &random),
    ] {
        let bytes = from_base64(&full).unwrap();
        let legacy = to_base64(&bytes[..32]);
        assert_eq!(from_base64(&legacy).unwrap().len(), 32);
        assert!(matches!(
            verify_nonce(&legacy, &wallet, None, None).await,
            Err(Error::InvalidNonce(_))
        ));
    }
}

/// `validate_nonce_format` reads the canonical length alone: a 48-byte value is
/// accepted, a 32-byte value is the `InvalidNonce` verdict.
#[tokio::test]
async fn validate_nonce_format_reads_the_canonical_length_alone_1244() {
    assert!(validate_nonce_format(&to_base64(&[0u8; 48])).is_ok());
    assert!(matches!(
        validate_nonce_format(&to_base64(&[0u8; 32])),
        Err(Error::InvalidNonce(_))
    ));
}

/// A value one byte over the canonical length is the `verify_nonce` door's
/// `InvalidNonce` verdict: the door reads the canonical length alone, so a
/// 49-byte value takes the same refusal branch a 32-byte value takes.
#[tokio::test]
async fn a_one_over_length_is_refused_by_verify_nonce_1244() {
    let wallet = wallet();
    let over = to_base64(&[0u8; 49]);
    assert_eq!(from_base64(&over).unwrap().len(), 49);
    assert!(matches!(
        verify_nonce(&over, &wallet, None, None).await,
        Err(Error::InvalidNonce(_))
    ));
}

/// `validate_nonce_format` reads a value larger than the canonical length (its
/// floor is the canonical length, so a longer value is allowed for any future
/// extension), where `verify_nonce` reads the canonical length alone: one
/// value, `Ok` at the format door and `InvalidNonce` at the verifying door.
#[tokio::test]
async fn validate_nonce_format_reads_a_larger_value_than_verify_nonce_1244() {
    let wallet = wallet();
    let over = to_base64(&[0u8; 49]);
    assert!(validate_nonce_format(&over).is_ok());
    assert!(matches!(
        verify_nonce(&over, &wallet, None, None).await,
        Err(Error::InvalidNonce(_))
    ));
}

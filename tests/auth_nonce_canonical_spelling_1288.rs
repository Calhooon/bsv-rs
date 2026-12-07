//! #1288: the standalone nonce helpers read the canonical base64 spelling alone.
//!
//! `verify_nonce`, `validate_nonce_format` and `get_nonce_random` decode a
//! nonce and require that its decode re-encodes to the one canonical base64
//! spelling, the one `to_base64` writes, as the reference's `verifyNonce` reads
//! it (`ts-stack@57c5f13` `packages/sdk/src/auth/utils/verifyNonce.ts:45-58`:
//! the character-set gate and `toBase64(buffer) !== nonce`; go-sdk
//! `auth/utils/verify_nonce.go:15,48`, the same regex and
//! `EncodeToString(bytes) != nonce`). `from_base64` is the crate's general
//! decoder and reads several spellings of one buffer by design; the nonce doors
//! place the canonical reading of their own, as the reference scopes it to
//! `verifyNonce`. #1244 read `verifyNonce.ts:58`'s length check
//! (`buffer.length !== 48`); this reads its round-trip check.

#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::auth::utils::{get_nonce_random, validate_nonce_format};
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

/// The reference's 48-byte form (#1098): level 2, the key id the random bytes
/// read as text. `verify_nonce` verifies this nonce in its canonical spelling.
fn reference_nonce(wallet: &ProtoWallet, random: &[u8; 16]) -> String {
    let key_id = String::from_utf8_lossy(random).into_owned();
    let tag = wallet
        .create_hmac(CreateHmacArgs {
            data: random.to_vec(),
            protocol_id: Protocol::new(SecurityLevel::Counterparty, PROTOCOL),
            key_id,
            counterparty: None,
            ..Default::default()
        })
        .unwrap()
        .hmac;
    to_base64(&[random.as_slice(), tag.as_slice()].concat())
}

/// A canonical nonce with an injected space: `from_base64` strips the space, so
/// it decodes to the same bytes, but it is not the canonical spelling.
fn with_whitespace(canonical: &str) -> String {
    let mut s = canonical.to_string();
    s.insert(10, ' ');
    s
}

/// A canonical nonce in the URL-safe alphabet: `from_base64` maps `-`/`_` back
/// to `+`/`/`, so it decodes to the same bytes, but it is not the canonical
/// spelling. A `random` of `[0xFF; 16]` puts `/` into the canonical form.
fn url_safe(canonical: &str) -> String {
    canonical.replace('+', "-").replace('/', "_")
}

/// The one canonical spelling verifies, at every door (the control).
#[tokio::test]
async fn a_canonical_nonce_still_verifies_1288() {
    let wallet = wallet();
    let nonce = create_nonce(&wallet, None, None).await.unwrap();
    assert!(verify_nonce(&nonce, &wallet, None, None).await.unwrap());
    assert!(validate_nonce_format(&nonce).is_ok());
    assert_eq!(get_nonce_random(&nonce).unwrap().len(), 16);
    // A deterministic reference-form nonce also verifies in its canonical form.
    let fixed = reference_nonce(&wallet, &[5u8; 16]);
    assert!(verify_nonce(&fixed, &wallet, None, None).await.unwrap());
}

#[tokio::test]
async fn a_whitespace_respelling_is_refused_by_verify_nonce_1457() {
    let wallet = wallet();
    let canonical = reference_nonce(&wallet, &[5u8; 16]);
    assert!(verify_nonce(&canonical, &wallet, None, None).await.unwrap());
    let respelled = with_whitespace(&canonical);
    assert_eq!(
        from_base64(&respelled).unwrap(),
        from_base64(&canonical).unwrap(),
        "the respelling decodes to the same bytes"
    );
    assert!(matches!(
        verify_nonce(&respelled, &wallet, None, None).await,
        Err(Error::InvalidNonce(_))
    ));
}

#[tokio::test]
async fn a_url_safe_respelling_is_refused_by_verify_nonce_1457() {
    let wallet = wallet();
    let canonical = reference_nonce(&wallet, &[0xFFu8; 16]);
    assert!(
        canonical.contains('/'),
        "the forced random puts `/` into the canonical form"
    );
    assert!(verify_nonce(&canonical, &wallet, None, None).await.unwrap());
    let respelled = url_safe(&canonical);
    assert_ne!(
        respelled, canonical,
        "the respelling differs from canonical"
    );
    assert_eq!(
        from_base64(&respelled).unwrap(),
        from_base64(&canonical).unwrap(),
        "the respelling decodes to the same bytes"
    );
    assert!(matches!(
        verify_nonce(&respelled, &wallet, None, None).await,
        Err(Error::InvalidNonce(_))
    ));
}

/// A whitespace spelling and a URL-safe spelling of one 48-byte value, each
/// decoding to the same bytes, are the `InvalidNonce` verdict at
/// `validate_nonce_format`.
#[test]
fn the_respellings_are_refused_by_validate_nonce_format_1288() {
    let wallet = wallet();
    let ws = with_whitespace(&reference_nonce(&wallet, &[5u8; 16]));
    let us = url_safe(&reference_nonce(&wallet, &[0xFFu8; 16]));
    // Only the spelling differs: each respelling decodes to the bytes of the
    // canonical nonce it is a spelling of.
    assert_eq!(
        from_base64(&ws).unwrap(),
        from_base64(&reference_nonce(&wallet, &[5u8; 16])).unwrap(),
    );
    assert_eq!(
        from_base64(&us).unwrap(),
        from_base64(&reference_nonce(&wallet, &[0xFFu8; 16])).unwrap(),
    );
    assert!(matches!(
        validate_nonce_format(&ws),
        Err(Error::InvalidNonce(_))
    ));
    assert!(matches!(
        validate_nonce_format(&us),
        Err(Error::InvalidNonce(_))
    ));
}

/// The same respellings are the `InvalidNonce` verdict at `get_nonce_random`.
#[test]
fn the_respellings_are_refused_by_get_nonce_random_1288() {
    let wallet = wallet();
    let ws = with_whitespace(&reference_nonce(&wallet, &[5u8; 16]));
    let us = url_safe(&reference_nonce(&wallet, &[0xFFu8; 16]));
    assert!(matches!(get_nonce_random(&ws), Err(Error::InvalidNonce(_))));
    assert!(matches!(get_nonce_random(&us), Err(Error::InvalidNonce(_))));
}

/// The format doors admit a value of 48 bytes or more, so the canonicity window
/// past 48 bytes is pinned: a canonical value of 51 bytes with an injected
/// space decodes to the same 51 bytes but is not the canonical spelling.
#[test]
fn a_longer_respelling_is_refused_by_the_format_doors_1288() {
    let canonical = to_base64(&[0x11u8; 51]);
    let respelled = with_whitespace(&canonical);
    assert_eq!(
        from_base64(&respelled).unwrap(),
        from_base64(&canonical).unwrap(),
        "the respelling decodes to the same bytes",
    );
    assert_eq!(from_base64(&respelled).unwrap().len(), 51);
    assert!(matches!(
        validate_nonce_format(&respelled),
        Err(Error::InvalidNonce(_))
    ));
    assert!(matches!(
        get_nonce_random(&respelled),
        Err(Error::InvalidNonce(_))
    ));
}

/// The `+` alphabet position, read independently of `/`: a random of `[0xF8; 16]`
/// puts `+` into the canonical form, and respelling only `+`->`-` is not the
/// canonical spelling though it decodes to the same bytes.
#[test]
fn a_plus_alphabet_respelling_is_refused_by_the_format_doors_1288() {
    let wallet = wallet();
    let canonical = reference_nonce(&wallet, &[0xF8u8; 16]);
    assert!(
        canonical.contains('+'),
        "the forced random puts `+` into the canonical form",
    );
    let respelled = canonical.replace('+', "-");
    assert_ne!(
        respelled, canonical,
        "the respelling differs from canonical"
    );
    assert_eq!(
        from_base64(&respelled).unwrap(),
        from_base64(&canonical).unwrap(),
        "the respelling decodes to the same bytes",
    );
    assert!(matches!(
        validate_nonce_format(&respelled),
        Err(Error::InvalidNonce(_))
    ));
    assert!(matches!(
        get_nonce_random(&respelled),
        Err(Error::InvalidNonce(_))
    ));
}

/// The respellings are the `InvalidNonce` verdict at `verify_nonce`, the third
/// door, as they are at the two format doors above.
#[tokio::test]
async fn the_respellings_are_refused_by_verify_nonce_1288() {
    let wallet = wallet();
    let ws = with_whitespace(&reference_nonce(&wallet, &[5u8; 16]));
    let us = url_safe(&reference_nonce(&wallet, &[0xFFu8; 16]));
    assert!(matches!(
        verify_nonce(&ws, &wallet, None, None).await,
        Err(Error::InvalidNonce(_))
    ));
    assert!(matches!(
        verify_nonce(&us, &wallet, None, None).await,
        Err(Error::InvalidNonce(_))
    ));
}

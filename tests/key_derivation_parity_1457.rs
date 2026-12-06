//! The production BRC-42 derivation doors answer as the pre-move `BigNumber`
//! reduction did.
//!
//! An end-to-end differential of `PrivateKey::derive_child` and
//! `PublicKey::derive_child` against the oracle `(self + hmac) mod n`, computed
//! for the same ECDH-and-HMAC inputs through the crate's own public doors
//! (`derive_shared_secret`, `SharedSecret::to_compressed`, `sha256_hmac`). The
//! scalar arithmetic of these doors moved from `BigNumber` onto the curve
//! library's scalar field; this pins that the whole door, not only the
//! arithmetic slice, keeps every answer. Hermetic: keys seeded from `sha256`,
//! no network, no default port.
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::{sha256, sha256_hmac, BigNumber};

/// A valid private key seeded by `tag` and `i`.
fn seeded_key(tag: &[u8], i: u32) -> PrivateKey {
    (0u32..)
        .find_map(|j| {
            let bytes = sha256(&[tag, &i.to_be_bytes(), &j.to_be_bytes()].concat());
            PrivateKey::from_bytes(&bytes).ok()
        })
        .expect("a valid key exists for some counter")
}

/// The pre-move computation: `(self + hmac) mod n`, `None` when it is zero
/// (the "Derived key would be zero" refusal).
fn oracle_child_bytes(self_key: &PrivateKey, hmac: &[u8; 32]) -> Option<[u8; 32]> {
    let n = BigNumber::secp256k1_order();
    let reduced = BigNumber::from_bytes_be(&self_key.to_bytes())
        .add(&BigNumber::from_bytes_be(hmac))
        .modulo(&n);
    if reduced.is_zero() {
        None
    } else {
        Some(reduced.to_bytes_be(32).try_into().expect("32 bytes"))
    }
}

#[test]
fn derive_child_answers_as_the_bignumber_reduction_did_1457() {
    for i in 0..200u32 {
        let me = seeded_key(b"pv-9999-me", i);
        let other = seeded_key(b"pv-9999-other", i);
        let invoice = format!("invoice-{i}");

        // The HMAC exactly as `derive_child` computes it internally.
        let shared = me
            .derive_shared_secret(&other.public_key())
            .expect("shared secret");
        let hmac = sha256_hmac(&shared.to_compressed(), invoice.as_bytes());
        let oracle = oracle_child_bytes(&me, &hmac);

        let got = me.derive_child(&other.public_key(), &invoice);
        match oracle {
            Some(bytes) => {
                let child = got.expect("derive_child answers a key");
                assert_eq!(child.to_bytes(), bytes, "private child bytes, case {i}");

                // The public door derives the same child's public key
                // (BRC-42's symmetry): child_pub == me_pub.derive_child(other).
                let child_pub = me
                    .public_key()
                    .derive_child(&other, &invoice)
                    .expect("public derive_child answers a key");
                assert_eq!(
                    child.public_key().to_compressed(),
                    child_pub.to_compressed(),
                    "public child, case {i}"
                );
            }
            None => assert!(got.is_err(), "a zero child is refused, case {i}"),
        }
    }
}

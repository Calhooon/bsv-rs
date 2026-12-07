//! Low-S normalization folds only a canonical high-S; a non-canonical S is
//! written as the reference's `toDER` writes it.
//!
//! `Signature::to_low_s` (and `to_der`, which calls it, and
//! `TransactionSignature`, which delegates to it) computes the BIP-62 low-S
//! form on the curve library's scalar field. An S that is a canonical high-S
//! (`floor(n/2) < S < n`) folds to `n - S`; every other S (a low-S, zero, or an
//! S at or past the order `n`) is written as given, as the reference's `toDER`
//! does (`ts-stack@edf6e03` `packages/sdk/src/primitives/Signature.ts:201-250`,
//! which writes `this.s.toArray()` with minimal DER padding and no low-S fold).
//!
//! The oracle here is the plainest definition of that rule, computed on the
//! crate's general `BigNumber` so it shares no code with the scalar-field path
//! under test. The P-256 signature type wraps the curve library's own signature
//! type, which admits only a canonical S, so it never meets a non-canonical one.
//!
//! Hermetic: shapes are fixed or seeded from `sha256`; no network, no port.
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::primitives::bsv::TransactionSignature;
use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::p256::P256Signature;
use bsv_rs::primitives::{sha256, BigNumber, Signature};

/// `floor(n/2)` for the secp256k1 order `n`, the low-S boundary. Written here as
/// a literal so the oracle shares no code with the path under test.
const HALF_ORDER_BE: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

fn order() -> BigNumber {
    BigNumber::secp256k1_order()
}

fn half() -> BigNumber {
    BigNumber::from_bytes_be(&HALF_ORDER_BE)
}

fn to_32(value: &BigNumber) -> [u8; 32] {
    value.to_bytes_be(32).try_into().expect("32 bytes")
}

/// The definition of low-S: `S <= floor(n/2)`.
fn oracle_is_low(s: &[u8; 32]) -> bool {
    BigNumber::from_bytes_be(s) <= half()
}

/// The definition of the low-S form: a canonical high-S (`floor(n/2) < S < n`)
/// folds to `n - S`; every other S (a low-S, zero, or an S at or past the order)
/// is written as given.
fn oracle_low_s(s: &[u8; 32]) -> [u8; 32] {
    let value = BigNumber::from_bytes_be(s);
    if value > half() && value < order() {
        to_32(&order().sub(&value))
    } else {
        *s
    }
}

/// Every S shape: the boundaries of the ranges and a seeded spread.
fn s_shapes() -> Vec<[u8; 32]> {
    let n = order();
    let mut shapes = vec![
        [0u8; 32],                              // 0
        to_32(&BigNumber::one()),               // 1
        HALF_ORDER_BE,                          // floor(n/2) (low boundary)
        to_32(&half().add(&BigNumber::one())),  // floor(n/2) + 1 (canonical high)
        to_32(&n.sub(&BigNumber::one())),       // n - 1 (canonical high)
        to_32(&n),                              // n (at the order)
        to_32(&n.add(&BigNumber::one())),       // n + 1 (past the order)
        to_32(&n.add(&BigNumber::from_u64(5))), // n + 5 (past the order)
        [0xffu8; 32],                           // 2^256 - 1 (past the order)
    ];
    for i in 0..48u32 {
        shapes.push(sha256(&[b"sig-9999-s".as_ref(), &i.to_be_bytes()].concat()));
    }
    shapes
}

/// The S values at or past the order `n` (non-canonical, never produced by
/// signing).
fn s_at_or_past_order() -> Vec<[u8; 32]> {
    let n = order();
    vec![
        to_32(&n),
        to_32(&n.add(&BigNumber::one())),
        to_32(&n.add(&BigNumber::from_u64(5))),
        [0xffu8; 32],
    ]
}

#[test]
fn to_der_preserves_an_s_at_or_past_the_order_1457() {
    // The reference's toDER writes S as-is; an S at or past the order is a
    // non-canonical S. to_low_s is a no-op for it, and a DER round trip returns
    // the same S (it is not folded to n - S on re-serialization).
    let r = [0x02u8; 32];
    for (i, s) in s_at_or_past_order().into_iter().enumerate() {
        let sig = Signature::new(r, s);
        assert_eq!(
            sig.to_low_s().s(),
            &s,
            "to_low_s changed an S at or past the order (case {i})"
        );
        let round = Signature::from_der(&sig.to_der()).unwrap();
        assert_eq!(
            round.s(),
            &s,
            "to_der changed an S at or past the order on re-serialization (case {i})"
        );
        assert_eq!(round.r(), &r, "to_der changed r (case {i})");
    }
}

#[test]
fn the_low_s_path_matches_the_bignumber_oracle_1457() {
    // Every S shape: is_low_s and to_low_s answer the plainest BigNumber
    // definition, which shares no code with the scalar-field path.
    let r = [0x07u8; 32];
    for (i, s) in s_shapes().into_iter().enumerate() {
        let sig = Signature::new(r, s);
        assert_eq!(
            sig.is_low_s(),
            oracle_is_low(&s),
            "is_low_s disagrees with the oracle (case {i})"
        );
        assert_eq!(
            sig.to_low_s().s(),
            &oracle_low_s(&s),
            "to_low_s disagrees with the oracle (case {i})"
        );
        assert_eq!(sig.to_low_s().r(), &r, "to_low_s changed r (case {i})");
    }
}

#[test]
fn a_canonical_high_s_still_folds_to_the_low_s_form_1457() {
    // The BIP-62 fold is kept for a canonical high-S: n - 1 folds to 1.
    let r = [0x05u8; 32];
    let s_high = to_32(&order().sub(&BigNumber::one())); // n - 1
    let sig = Signature::new(r, s_high);
    assert!(!sig.is_low_s());
    let low = sig.to_low_s();
    assert!(low.is_low_s());
    assert_eq!(low.s(), &to_32(&BigNumber::one()), "n - 1 should fold to 1");
}

#[test]
fn a_signed_message_round_trips_through_der_1457() {
    // A signature the crate produces is canonical and low-S; to_der round-trips
    // it unchanged and it verifies.
    let key = PrivateKey::random();
    let msg = sha256(b"sig-9999-message");
    let sig = key.sign(&msg).unwrap();
    assert!(sig.is_low_s());
    let round = Signature::from_der(&sig.to_der()).unwrap();
    assert_eq!(round.r(), sig.r());
    assert_eq!(round.s(), sig.s());
    assert!(key.public_key().verify(&msg, &sig));
}

#[test]
fn the_transaction_signature_door_preserves_an_s_at_or_past_the_order_1457() {
    // TransactionSignature delegates its low-S to Signature, so it preserves a
    // non-canonical S through its checksig round trip too.
    let r = [0x03u8; 32];
    let s = to_32(&order().add(&BigNumber::from_u64(5))); // n + 5
    let scope = 0x41u32;
    let tx_sig = TransactionSignature::new(Signature::new(r, s), scope);
    let encoded = tx_sig.to_checksig_format();
    let decoded = TransactionSignature::from_checksig_format(&encoded).unwrap();
    assert_eq!(
        decoded.s(),
        &s,
        "to_checksig_format changed an S at or past the order"
    );
    assert_eq!(decoded.scope(), scope);
}

#[test]
fn the_p256_signature_type_admits_only_a_canonical_s_1457() {
    // The P-256 signature wraps the curve library's own signature type, which
    // admits only a canonical S in [1, n); an S past the order is refused at
    // every constructor, so its low-S normalization never meets one.
    let r = [0x01u8; 32];
    let s_past_order = [0xffu8; 32]; // greater than the P-256 order
    assert!(P256Signature::new(r, s_past_order).is_err());
    let mut compact = [0u8; 64];
    compact[..32].copy_from_slice(&r);
    compact[32..].copy_from_slice(&s_past_order);
    assert!(P256Signature::from_compact(&compact).is_err());
}

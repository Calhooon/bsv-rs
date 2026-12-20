//! Integration pins for Schnorr zero-knowledge proof non-transferability: a
//! valid proof for `(A, B, S)` is bound to both public keys `A` and `B` and the
//! shared secret `S`, and fails verification under any substitution or role
//! swap (`src/primitives/bsv/schnorr.rs`).
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bsv_rs::primitives::bsv::schnorr::Schnorr;
use bsv_rs::primitives::ec::PrivateKey;

fn key(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32]).expect("nonzero scalar")
}

#[test]
fn schnorr_proof_is_bound_to_prover_and_counterparty_public_keys() {
    let alice = key(0x11);
    let bob = key(0x22);
    let carol = key(0x33);

    let big_a = alice.public_key();
    let big_b = bob.public_key();
    let big_c = carol.public_key();
    let shared = alice.derive_shared_secret(&big_b).unwrap().to_point();
    let other_shared = alice.derive_shared_secret(&big_c).unwrap().to_point();

    let proof = Schnorr::generate_proof(&alice, &big_a, &big_b, &shared).unwrap();

    // Exact tuple verifies.
    assert!(Schnorr::verify_proof(&big_a, &big_b, &shared, &proof));

    // Substituting prover key A fails.
    assert!(!Schnorr::verify_proof(&big_c, &big_b, &shared, &proof));

    // Substituting counterparty key B fails.
    assert!(!Schnorr::verify_proof(&big_a, &big_c, &shared, &proof));

    // Swapping (A, B) -> (B, A) fails even though S = a*B = b*A is identical.
    assert!(!Schnorr::verify_proof(&big_b, &big_a, &shared, &proof));

    // Substituting shared secret S fails.
    assert!(!Schnorr::verify_proof(
        &big_a,
        &big_b,
        &other_shared,
        &proof
    ));
}

#[test]
fn schnorr_proof_generated_with_mismatched_declared_public_key_fails() {
    let alice = key(0x41);
    let bob = key(0x42);
    let carol = key(0x43);

    let big_a = alice.public_key();
    let big_b = bob.public_key();
    let big_c = carol.public_key();
    let shared = alice.derive_shared_secret(&big_b).unwrap().to_point();

    // A proof generated with Alice's secret but Carol's public key in the
    // challenge cannot verify for Carol or for Alice.
    let bad_proof = Schnorr::generate_proof(&alice, &big_c, &big_b, &shared).unwrap();
    assert!(!Schnorr::verify_proof(&big_c, &big_b, &shared, &bad_proof));
    assert!(!Schnorr::verify_proof(&big_a, &big_b, &shared, &bad_proof));
}

//! #1605: a template's value push frames a value of any length, and a door
//! that takes a caller's scalar refuses a value it cannot frame in 32 bytes.
//!
//! Mechanism 1 (the push). `RPuzzle::lock` pushes its value through the one
//! push-opcode selector `ScriptChunk::new_push`, which reaches `OP_PUSHDATA4`,
//! where the step it replaced stopped at `OP_PUSHDATA2` and wrote a value of
//! 65536 bytes or more under a length that a 16-bit field truncated to zero.
//! The round-trip holds for every push writer (`ScriptChunk::new_push`,
//! `Script::write_bin`, `Script::from_asm`) and for the template.
//!
//! Mechanism 2 (the bytes). The three doors that take a caller's scalar,
//! `RPuzzle::compute_r_from_k`, the puzzle unlock's signature (`sign_with_k`),
//! and `Schnorr::verify_proof`'s `z`, refuse a value past 32 bytes through
//! `BigNumber::to_bytes_be_checked`, where the convert-out `to_bytes_be` would
//! panic on a magnitude past the requested length (#134).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::bsv::schnorr::{Schnorr, SchnorrProof};
use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::BigNumber;
use bsv_rs::script::templates::{RPuzzle, RPuzzleType};
use bsv_rs::script::{LockingScript, Script, ScriptChunk, ScriptTemplate, SignOutputs};
use bsv_rs::transaction::{Transaction, TransactionOutput};

/// A value whose byte `i` is `(7i + 1) mod 256`, the #603 recorder's rule, at
/// any length.
fn value(length: usize) -> Vec<u8> {
    (0..length).map(|i| ((7 * i + 1) % 256) as u8).collect()
}

/// A scalar of 33 bytes (all `0xff`): its magnitude is `2^264 - 1`, so it needs
/// more than 32 bytes and is above the curve order.
fn scalar_past_32_bytes() -> BigNumber {
    BigNumber::from_bytes_be(&[0xffu8; 33])
}

/// The data pushes of a serialized then parsed script, in order.
fn pushes_of(bytes: &[u8]) -> Vec<Vec<u8>> {
    Script::from_binary(bytes)
        .unwrap()
        .chunks()
        .iter()
        .filter_map(|c| c.data.clone())
        .collect()
}

/// The lengths that frame a push: either side of each `OP_PUSHDATA` bound, and
/// past the `OP_PUSHDATA2` bound where the old template step truncated.
const LENGTHS: [usize; 8] = [1, 75, 76, 255, 256, 65535, 65536, 70000];

/// Every push writer frames a value of any length so that it parses back to the
/// same bytes with no truncated push. The template step that stopped at
/// `OP_PUSHDATA2` made this RED at 65536 and beyond; the shared selector and
/// the three writers that already carried `OP_PUSHDATA4` keep it green.
#[test]
fn every_push_writer_frames_a_value_without_truncation_1605() {
    for len in LENGTHS {
        let data = value(len);

        // `ScriptChunk::new_push`, the one selector the template now uses.
        let chunk_bytes =
            Script::from_chunks(vec![ScriptChunk::new_push(data.clone())]).to_binary();
        assert_eq!(
            pushes_of(&chunk_bytes),
            vec![data.clone()],
            "new_push {len}"
        );
        assert_eq!(
            Script::from_binary(&chunk_bytes).unwrap().truncated_push(),
            None,
            "new_push {len}"
        );

        // `Script::write_bin`.
        let mut w = Script::new();
        w.write_bin(&data);
        let write_bytes = w.to_binary();
        assert_eq!(
            pushes_of(&write_bytes),
            vec![data.clone()],
            "write_bin {len}"
        );

        // `Script::from_asm`, one hex token read as a push of those bytes.
        let asm_bytes = Script::from_asm(&hex::encode(&data)).unwrap().to_binary();
        assert_eq!(pushes_of(&asm_bytes), vec![data.clone()], "from_asm {len}");

        // The R-Puzzle template, raw: the value is one push among the frame.
        let lock_bytes =
            hex::decode(RPuzzle::new(RPuzzleType::Raw).lock(&data).unwrap().to_hex()).unwrap();
        assert!(
            pushes_of(&lock_bytes).contains(&data),
            "lock value survives as one push {len}"
        );
        assert_eq!(
            Script::from_binary(&lock_bytes).unwrap().truncated_push(),
            None,
            "lock {len}"
        );
    }
}

/// The puzzle lock frames a value of 65536 bytes or more as one push, the
/// nine-opcode prefix, the value, `OP_EQUALVERIFY`, `OP_CHECKSIG`. RED before
/// the fix, whose step truncated the `OP_PUSHDATA2` length to zero.
#[test]
fn the_puzzle_lock_frames_a_value_of_65536_bytes_or_more_1605() {
    let data = value(65536);
    let lock_bytes =
        hex::decode(RPuzzle::new(RPuzzleType::Raw).lock(&data).unwrap().to_hex()).unwrap();
    let parsed = Script::from_binary(&lock_bytes).unwrap();
    assert_eq!(parsed.truncated_push(), None);
    assert_eq!(parsed.chunks().len(), 12);
    assert!(parsed
        .chunks()
        .iter()
        .any(|c| c.data.as_deref() == Some(data.as_slice())));
}

/// `compute_r_from_k` refuses a K value past 32 bytes, in the words it already
/// gives a K of zero or at the curve order, where the convert-out would panic.
#[test]
fn compute_r_from_k_refuses_a_k_past_32_bytes_1605() {
    let err = RPuzzle::compute_r_from_k(&scalar_past_32_bytes()).unwrap_err();
    assert_eq!(
        err,
        bsv_rs::Error::CryptoError("Invalid K value (zero or >= order)".to_string())
    );
}

/// The puzzle unlock's signature refuses a K value past 32 bytes: signing the
/// spend is an error, not a panic. Locks with a valid R and unlocks with the
/// oversized K so the lock itself is well formed.
#[tokio::test]
async fn the_puzzle_unlock_refuses_a_k_past_32_bytes_1605() {
    let good_k = BigNumber::from_hex(&format!("{:064x}", 2)).unwrap();
    let r_value = RPuzzle::compute_r_from_k(&good_k).unwrap();
    let locking = RPuzzle::new(RPuzzleType::Raw).lock(&r_value).unwrap();

    let mut source = Transaction::new();
    source
        .add_output(TransactionOutput::new(100_000, locking))
        .unwrap();

    let mut spend = Transaction::new();
    let key = PrivateKey::from_hex(&format!("{:064x}", 0x42)).unwrap();
    let unlock = RPuzzle::unlock(&scalar_past_32_bytes(), &key, SignOutputs::All, false);
    spend.add_input_from_tx(source, 0, unlock).unwrap();
    spend
        .add_output(TransactionOutput::new(99_000, LockingScript::new()))
        .unwrap();

    let err = spend.sign().await.unwrap_err();
    assert_eq!(
        err,
        bsv_rs::Error::CryptoError("Invalid K value".to_string())
    );
}

/// `Schnorr::verify_proof` answers false for a proof whose caller-set `z` is
/// past 32 bytes, where the convert-out would panic.
#[test]
fn verify_proof_refuses_a_z_past_32_bytes_1605() {
    let key = PrivateKey::from_hex(&format!("{:064x}", 1))
        .unwrap()
        .public_key();
    let proof = SchnorrProof {
        r: key.clone(),
        s_prime: key.clone(),
        z: scalar_past_32_bytes(),
    };
    assert!(!Schnorr::verify_proof(&key, &key, &key, &proof));
}

/// A negative K or z keeps the answer the crate gives: the convert-out frames
/// the magnitude, as `to_bytes_be` does, so `compute_r_from_k` and the puzzle
/// unlock read `-k` as `k`, and `verify_proof` reads `-z` as `z`. The size
/// refusal is the only answer the checked convert-out moves.
#[tokio::test]
async fn a_negative_k_and_z_keep_their_answers_1605() {
    // `compute_r_from_k` reads the magnitude: R(-2) == R(2).
    let two = BigNumber::from_i64(2);
    let neg_two = BigNumber::from_i64(-2);
    assert_eq!(
        RPuzzle::compute_r_from_k(&neg_two).unwrap(),
        RPuzzle::compute_r_from_k(&two).unwrap()
    );

    // The puzzle unlock signs with K = -2, over a lock whose R is R(-2).
    let r_value = RPuzzle::compute_r_from_k(&neg_two).unwrap();
    let locking = RPuzzle::new(RPuzzleType::Raw).lock(&r_value).unwrap();
    let mut source = Transaction::new();
    source
        .add_output(TransactionOutput::new(100_000, locking))
        .unwrap();
    let mut spend = Transaction::new();
    let key = PrivateKey::from_hex(&format!("{:064x}", 0x42)).unwrap();
    let unlock = RPuzzle::unlock(&neg_two, &key, SignOutputs::All, false);
    spend.add_input_from_tx(source, 0, unlock).unwrap();
    spend
        .add_output(TransactionOutput::new(99_000, LockingScript::new()))
        .unwrap();
    assert!(spend.sign().await.is_ok(), "the unlock signs with K = -2");

    // `verify_proof` reads the magnitude of z, so a negated z keeps the verdict.
    let a = PrivateKey::from_hex(&format!("{:064x}", 0x1234)).unwrap();
    let b = PrivateKey::from_hex(&format!("{:064x}", 0x5678)).unwrap();
    let big_b = b.public_key();
    let big_s = big_b.mul_scalar(&a.to_bytes()).unwrap();
    let proof = Schnorr::generate_proof(&a, &a.public_key(), &big_b, &big_s).unwrap();
    assert!(Schnorr::verify_proof(
        &a.public_key(),
        &big_b,
        &big_s,
        &proof
    ));
    let negated = SchnorrProof {
        r: proof.r.clone(),
        s_prime: proof.s_prime.clone(),
        z: proof.z.neg(),
    };
    assert!(Schnorr::verify_proof(
        &a.public_key(),
        &big_b,
        &big_s,
        &negated
    ));
}

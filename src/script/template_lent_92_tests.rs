#![cfg(test)]
//! The lend of a signing's midstates (#92), held where the script module's
//! own tests run: while bytes are lent, a context over any other bytes (of
//! the same length, or a copy of the lent ones at another address) answers
//! for its own bytes; and once the lend ends, bytes rewritten in place at
//! the lent address answer for what they now hold.

use super::{any_lent, compute_sighash_scope, with_lent_sighash, SignOutputs, SigningContext};
use crate::primitives::bsv::sighash::{parse_transaction, TxSighashCache, SIGHASH_FORKID};
use crate::script::Script;
use std::sync::Arc;

/// A transaction of one input and one output, written byte by byte, whose
/// lock time is `lock_time`: two such differ in their last four bytes alone.
fn raw_transaction(lock_time: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&[0x5a; 32]);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&0xffff_fffeu32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&900u64.to_le_bytes());
    raw.extend_from_slice(&[1, 0x51]);
    raw.extend_from_slice(&lock_time.to_le_bytes());
    raw
}

fn cache_of(raw: &[u8]) -> Arc<TxSighashCache> {
    let tx = parse_transaction(raw).unwrap();
    Arc::new(TxSighashCache::new(
        tx.version,
        tx.inputs,
        tx.outputs,
        tx.locktime,
    ))
}

/// The two scopes the test reads: BIP143's and the original digest's.
fn scopes() -> [u32; 2] {
    let forkid = compute_sighash_scope(SignOutputs::All, false);
    [forkid, forkid & !SIGHASH_FORKID]
}

fn digests(raw: &[u8], lock: &Script) -> Vec<[u8; 32]> {
    let context = SigningContext::new(raw, 0, 1_000, lock);
    scopes()
        .iter()
        .map(|&scope| context.compute_sighash(scope).unwrap())
        .collect()
}

#[test]
fn a_context_over_other_bytes_answers_for_them_while_bytes_are_lent_92() {
    let lock = Script::from_binary(&[0x51]).unwrap();
    let raw = raw_transaction(0);
    let other = raw_transaction(1);
    let copy = raw.clone();
    assert_eq!(raw.len(), other.len());
    let raw_answer = digests(&raw, &lock);
    let other_answer = digests(&other, &lock);
    assert_ne!(raw_answer, other_answer, "the two transactions sign apart");
    with_lent_sighash(&raw, cache_of(&raw), || {
        assert_eq!(digests(&other, &lock), other_answer, "other bytes");
        assert_eq!(
            digests(&copy, &lock),
            raw_answer,
            "a copy of the lent bytes"
        );
        assert_eq!(digests(&raw, &lock), raw_answer, "the lent bytes");
    });
}

#[test]
fn bytes_rewritten_at_the_lent_address_answer_for_their_content_after_the_lend_92() {
    let lock = Script::from_binary(&[0x51]).unwrap();
    let other_answer = digests(&raw_transaction(1), &lock);
    let mut bytes = raw_transaction(0);
    let raw_answer = digests(&bytes, &lock);
    assert!(!any_lent(), "nothing is lent before the lend");
    with_lent_sighash(&bytes, cache_of(&bytes), || {
        assert!(any_lent(), "lent while the closure runs");
        assert_eq!(digests(&bytes, &lock), raw_answer);
    });
    // The same address and length, now holding the other transaction.
    let address = bytes.as_ptr();
    bytes.copy_from_slice(&raw_transaction(1));
    assert_eq!(bytes.as_ptr(), address);
    assert_eq!(
        digests(&bytes, &lock),
        other_answer,
        "the bytes answer for what they hold once the lend has ended"
    );
    assert!(!any_lent(), "the lend has ended");
}

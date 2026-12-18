//! Shamir's arithmetic on this crate's number engine allocates no more than
//! it did on `num-bigint`, the first engine (#514): one split, one recovery
//! at two sizes and one modular inverse, each counted by `dhat` on fixed
//! inputs and held at or below the blocks and the bytes the same call
//! counted on the commit before the engine became the default (`e059c7af4`,
//! on aarch64).
//!
//! | call | before the switch | after it, on `614c68741` |
//! |---|---|---|
//! | `split_private_key_with`, 3 of 5 | 109 blocks, 5,498 bytes | 137, 6,130 |
//! | `recover_private_key`, 3 of 5 | 1,003 blocks, 27,620 bytes | 845, 24,612 |
//! | `recover_private_key`, 10 of 20 | 1,614 blocks, 60,592 bytes | 1,639, 61,664 |
//! | `mod_inverse` of a 256-bit value by the field prime | 70 blocks, 2,224 bytes | 101, 2,872 |
//!
//! What the engine reserved there and no longer does: a copy of the divisor
//! for every remainder and quotient (the prime is read where it lies, its
//! top bit being set), a copy of a dividend already below its divisor beside
//! the remainder's, a buffer for a small operand beside a large one (`1`
//! times a coordinate, zero plus a coefficient), and in the inverse a copy
//! of each of Euclid's two pairs a step. The figures are of 64-bit limbs,
//! so the test is ignored on other pointer widths.
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::primitives::bsv::shamir::{split_private_key_with, KeyShares};
use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::BigNumber;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The blocks and bytes `f` allocates, the least of several counts
/// (`support/heap_count.rs`), and its answer.
fn heap<T>(mut f: impl FnMut() -> T) -> ((u64, u64), T) {
    let (counted, value) = heap_count::least_heap(|| (), |()| f());
    ((counted.blocks, counted.bytes), value)
}

/// `counted` at most `before`, blocks and bytes each.
fn at_most(what: &str, counted: (u64, u64), before: (u64, u64)) {
    eprintln!(
        "{what}: {} blocks and {} bytes; before the switch {} and {}",
        counted.0, counted.1, before.0, before.1
    );
    assert!(
        counted.0 <= before.0 && counted.1 <= before.1,
        "{what}: {counted:?} blocks and bytes, against {before:?} before the switch"
    );
}

/// One split of the fixed key with fixed coefficients, seed and draws (the
/// bench's `fixed_shares`), counted.
fn split(key: &PrivateKey, threshold: usize, total: usize) -> ((u64, u64), KeyShares) {
    let coefficients: Vec<[u8; 32]> = (1..threshold)
        .map(|i| [u8::try_from(i).unwrap(); 32])
        .collect();
    let draws: Vec<[u8; 32]> = (0..5 * total)
        .map(|i| {
            let mut draw = [0u8; 32];
            draw[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            draw
        })
        .collect();
    heap(|| {
        split_private_key_with(key, threshold, total, &coefficients, &[0x4c; 64], &draws).unwrap()
    })
}

/// One recovery from the leading `threshold` shares, counted; it answers
/// the key.
fn recover(key: &PrivateKey, shares: &KeyShares, threshold: usize) -> (u64, u64) {
    let subset = KeyShares::new(
        shares.points[..threshold].to_vec(),
        threshold,
        shares.integrity.clone(),
    );
    let (counted, recovered) = heap(|| subset.recover_private_key().unwrap());
    assert_eq!(recovered.to_bytes(), key.to_bytes());
    counted
}

/// One test, so no neighbour allocates while it counts (the profiler counts
/// the whole process; `tests/arch_heap_measuring_tests_take_the_guard.rs`).
#[test]
#[cfg_attr(
    not(target_pointer_width = "64"),
    ignore = "the figures are of 64-bit limbs"
)]
fn shamirs_arithmetic_allocates_no_more_than_before_the_engines_switch_514() {
    let key = PrivateKey::from_bytes(&[0x5a; 32]).unwrap();

    let (counted, shares) = split(&key, 3, 5);
    at_most("split 3 of 5", counted, (109, 5_498));
    at_most("recover 3 of 5", recover(&key, &shares, 3), (1_003, 27_620));

    let (_, shares) = split(&key, 10, 20);
    at_most(
        "recover 10 of 20",
        recover(&key, &shares, 10),
        (1_614, 60_592),
    );

    let value = BigNumber::from_bytes_be(&[0x5a; 32]);
    let prime = BigNumber::secp256k1_prime();
    let (counted, inverse) = heap(|| value.mod_inverse(&prime).unwrap());
    assert_eq!(inverse.mul(&value).modulo(&prime), BigNumber::one());
    at_most("mod_inverse", counted, (70, 2_224));
}

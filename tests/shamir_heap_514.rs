//! Shamir's arithmetic on this crate's number engine allocates no more than
//! it did on `num-bigint`, the first engine (#514): one split, one recovery
//! at two sizes, one recovery of a legacy backup and one modular inverse, each counted by `dhat` on fixed
//! inputs and held to this change's own figure (aarch64), below the blocks
//! and the bytes the same call counted on the commit before the engine
//! became the default (`e059c7af4`).
//!
//! | call | before the switch | after it, on `614c68741` | held to |
//! |---|---|---|---|
//! | `split_private_key_with`, 3 of 5 | 109 blocks, 5,498 bytes | 137, 6,130 | 95, 4,810 |
//! | `recover_private_key`, 3 of 5 | 1,003 blocks, 27,620 bytes | 845, 24,612 | 489, 16,404 |
//! | `recover_private_key`, 10 of 20 | 1,614 blocks, 60,592 bytes | 1,639, 61,664 | 1,063, 46,496 |
//! | `recover_private_key_from_legacy_backup`, 3 of 5 | 166 blocks, 6,179 bytes | not counted | 138, 5,240 |
//! | `mod_inverse` of a 256-bit value by the field prime | 70 blocks, 2,224 bytes | 101, 2,872 | 41, 1,440 |
//!
//! What the engine reserved there and no longer does: a copy of the divisor
//! for every remainder and quotient (the prime is read where it lies, its
//! top bit being set), a copy of a dividend already below its divisor beside
//! the remainder's, a buffer for a small operand beside a large one (`1`
//! times a coordinate, zero plus a coefficient, a small value added to or
//! taken from a large one it owns or borrows, a share's small x written as
//! bytes), a copy of the divisor's magnitude in `modulo`'s correction of a
//! negative remainder, and in the inverse a copy of each of Euclid's two
//! pairs a step and of the first pair, which it only reads. Each call's
//! blocks are held exactly at this change's count, so undoing any one of
//! those mends fails it; its bytes at most that count's and a small
//! allowance, as a hash table's bytes differ by host. The figures are of
//! 64-bit limbs, so the test is ignored on other pointer widths.
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::primitives::bsv::polynomial::PointInFiniteField;
use bsv_rs::primitives::bsv::shamir::{
    recover_private_key_from_legacy_backup, split_private_key_with, KeyShares,
};
use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::encoding::to_base58;
use bsv_rs::primitives::hash::sha256;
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

/// The bytes a figure may read above this host's (aarch64): a hash table's
/// allocation differs by host in its control bytes and their padding (the
/// hosted counts of a recovery read 8 bytes above this host's, with the same
/// blocks), so the blocks are held exactly and the bytes by this allowance.
const HOST_BYTES: u64 = 64;

/// `counted` at `held`, this change's figure: its blocks exactly, its bytes
/// at most `held`'s and [`HOST_BYTES`]; `before` is the figure before the
/// engine's switch, which both stay below.
fn held_to(what: &str, counted: (u64, u64), held: (u64, u64), before: (u64, u64)) {
    eprintln!(
        "{what}: {} blocks and {} bytes; held to {} and {}; before the switch {} and {}",
        counted.0, counted.1, held.0, held.1, before.0, before.1
    );
    assert!(held.0 < before.0 && held.1 + HOST_BYTES < before.1);
    assert!(
        counted.0 == held.0 && counted.1 <= held.1 + HOST_BYTES,
        "{what}: {counted:?} blocks and bytes, against {held:?} held"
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

/// A backup the legacy reader reads (x = 1..total; the bench's
/// `legacy_backup`), each share's point text, threshold and tag.
fn legacy_backup(key: &PrivateKey, threshold: usize, total: u64) -> Vec<String> {
    let p = BigNumber::secp256k1_prime();
    let mut terms = vec![BigNumber::from_bytes_be(&key.to_bytes())];
    terms.extend(
        (1..threshold)
            .map(|i| BigNumber::from_bytes_be(&sha256(&[u8::try_from(i).unwrap(), 0x88]))),
    );
    let tag: String = to_base58(&sha256(&key.to_bytes()))
        .chars()
        .take(4)
        .collect();
    (1..=total)
        .map(|x| {
            let x = BigNumber::from_u64(x);
            let mut y = BigNumber::zero();
            for term in terms.iter().rev() {
                y = y.mul(&x).add(term).modulo(&p);
            }
            let point = PointInFiniteField::new(x, y);
            format!("{}.{threshold}.{tag}", point.to_point_string())
        })
        .collect()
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
    held_to("split 3 of 5", counted, (95, 4_810), (109, 5_498));
    held_to(
        "recover 3 of 5",
        recover(&key, &shares, 3),
        (489, 16_404),
        (1_003, 27_620),
    );

    let (_, shares) = split(&key, 10, 20);
    held_to(
        "recover 10 of 20",
        recover(&key, &shares, 10),
        (1_063, 46_496),
        (1_614, 60_592),
    );

    // a legacy backup's x is small: its bytes are written from the stack
    let backup = legacy_backup(&key, 3, 5);
    let (counted, recovered) =
        heap(|| recover_private_key_from_legacy_backup(&backup[..3]).unwrap());
    assert_eq!(recovered.to_bytes(), key.to_bytes());
    held_to(
        "recover a legacy backup, 3 of 5",
        counted,
        (138, 5_240),
        (166, 6_179),
    );

    let value = BigNumber::from_bytes_be(&[0x5a; 32]);
    let prime = BigNumber::secp256k1_prime();
    let (counted, inverse) = heap(|| value.mod_inverse(&prime).unwrap());
    assert_eq!(inverse.mul(&value).modulo(&prime), BigNumber::one());
    held_to("mod_inverse", counted, (41, 1_440), (70, 2_224));
}

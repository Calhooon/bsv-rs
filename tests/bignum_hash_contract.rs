//! `BigNumber`'s `Hash`: a value hashes the same whatever built it, and the
//! hash depends on the value.
//!
//! Two properties, read through the public type and a fixed `BuildHasher`,
//! never a hash's own value:
//!
//! - equal numbers hash equal, each built by several routes (a decimal or hex
//!   text, big-endian bytes, an integer constructor, a shift, a sum that comes
//!   back down from past the 128-bit range), so a number held in any internal
//!   form (under the unstable `a8-numbers`, a 128-bit inline form or the
//!   arbitrary-precision one) hashes as its equal does;
//! - a table of distinct numbers hashes to as many distinct hashes, where a
//!   `Hash` that fed the hasher nothing would give them all one.

#![cfg(feature = "primitives")]

use bsv_rs::primitives::BigNumber;
use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::hash::{BuildHasher, BuildHasherDefault};

fn hash_of(value: &BigNumber) -> u64 {
    BuildHasherDefault::<DefaultHasher>::default().hash_one(value)
}

fn dec(text: &str) -> BigNumber {
    BigNumber::from_dec_str(text).expect("a decimal text")
}

fn hex(text: &str) -> BigNumber {
    BigNumber::from_hex(text).expect("a hexadecimal text")
}

/// 2^n, built by a shift.
fn two_to_the(n: u64) -> BigNumber {
    BigNumber::one().shl_bits(n)
}

#[test]
fn equal_numbers_hash_equal_whatever_route_built_them() {
    let far = two_to_the(300);
    let groups: Vec<Vec<BigNumber>> = vec![
        vec![
            BigNumber::zero(),
            BigNumber::from_i64(0),
            dec("0"),
            hex("00"),
            BigNumber::from_bytes_be(&[]),
            far.sub(&far),
        ],
        vec![
            BigNumber::one(),
            BigNumber::from_u64(1),
            dec("1"),
            hex("1"),
            BigNumber::from_bytes_be(&[0, 0, 1]),
            far.add(&BigNumber::one()).sub(&far),
        ],
        vec![
            BigNumber::from_i64(-5),
            dec("-5"),
            BigNumber::from_i64(5).neg(),
            far.neg().sub(&BigNumber::from_i64(5)).add(&far),
        ],
        vec![
            BigNumber::from_u64(u64::MAX),
            dec("18446744073709551615"),
            hex("ffffffffffffffff"),
            BigNumber::from_bytes_be(&[0xff; 8]),
        ],
        // 2^127 - 1, the largest of the 128-bit inline range.
        vec![
            two_to_the(127).sub(&BigNumber::one()),
            dec("170141183460469231731687303715884105727"),
            hex("7fffffffffffffffffffffffffffffff"),
            far.add(&two_to_the(127)).sub(&BigNumber::one()).sub(&far),
        ],
        // 2^127, the least past it.
        vec![
            two_to_the(127),
            dec("170141183460469231731687303715884105728"),
            hex("80000000000000000000000000000000"),
            two_to_the(127)
                .sub(&BigNumber::one())
                .add(&BigNumber::one()),
        ],
        vec![
            two_to_the(127).neg(),
            dec("-170141183460469231731687303715884105728"),
        ],
        vec![
            far.clone(),
            hex(&format!("1{}", "0".repeat(75))),
            far.mul(&BigNumber::from_i64(3)).sub(&far).sub(&far),
        ],
    ];
    for group in &groups {
        let reference = &group[0];
        for (route, value) in group.iter().enumerate() {
            assert_eq!(value, reference, "route {route} builds another number");
            assert_eq!(
                hash_of(value),
                hash_of(reference),
                "route {route} of {reference} hashes otherwise than its equal"
            );
        }
        let set: HashSet<BigNumber> = group.iter().cloned().collect();
        assert_eq!(set.len(), 1, "{reference} held as more than one entry");
    }
}

#[test]
fn distinct_numbers_hash_to_distinct_hashes() {
    let table = vec![
        BigNumber::zero(),
        BigNumber::one(),
        BigNumber::from_i64(-1),
        BigNumber::from_i64(2),
        BigNumber::from_i64(255),
        BigNumber::from_i64(256),
        BigNumber::from_i64(-256),
        BigNumber::from_i64(i64::MAX),
        BigNumber::from_i64(i64::MIN),
        BigNumber::from_u64(u64::MAX),
        two_to_the(127).sub(&BigNumber::one()),
        two_to_the(127),
        two_to_the(127).neg(),
        two_to_the(200),
        two_to_the(200).neg(),
        two_to_the(200).add(&BigNumber::one()),
        BigNumber::secp256k1_order(),
        BigNumber::secp256k1_prime(),
    ];
    let values: HashSet<&BigNumber> = table.iter().collect();
    assert_eq!(values.len(), table.len(), "the table holds a number twice");
    let hashes: HashSet<u64> = table.iter().map(hash_of).collect();
    assert_eq!(
        hashes.len(),
        table.len(),
        "distinct numbers share a hash: the hash does not depend on the value"
    );
}

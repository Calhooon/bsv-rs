//! A script number's value read from its bytes as `num-bigint`'s `BigInt`,
//! and a `BigInt`'s minimal script encoding written from the `BigInt` alone
//! (#514): the first engine's side of the comparisons of the two number
//! engines. `BigNumber`'s value is held by the crate's own engine, so an
//! oracle that read this side through `BigNumber` (or through `ScriptNum`,
//! which answers a `BigNumber`) would pass through the engine it judges;
//! these two read and write the dependency's value with nothing of the crate
//! between. Read by `number_oracle_514.rs` (the fuzz targets' and the unit
//! tests' oracle of the differential doors) and by the library's unit tests
//! (`#[path]`); no build of the library names `num-bigint`.
#![allow(dead_code)]

use num_bigint::{BigInt, Sign};

/// A script number's value read from its bytes as a `BigInt` alone: the
/// little-endian magnitude with the top byte's sign bit cleared, negative
/// where that bit was set (the caller has run `ScriptNum`'s refusal).
pub(crate) fn big_of_script_bytes(bytes: &[u8]) -> BigInt {
    let mut magnitude = bytes.to_vec();
    let negative = magnitude.last_mut().is_some_and(|top| {
        let set = *top & 0x80 != 0;
        *top &= 0x7f;
        set
    });
    let sign = if negative { Sign::Minus } else { Sign::Plus };
    BigInt::from_bytes_le(sign, &magnitude)
}

/// A `BigInt`'s minimal script encoding, written from the `BigInt` alone:
/// the magnitude's little-endian bytes, then the sign in the top byte's high
/// bit, or in a byte of its own where that bit is taken.
pub(crate) fn script_bytes_of_big(v: &BigInt) -> Vec<u8> {
    if v.sign() == Sign::NoSign {
        return Vec::new();
    }
    let mut out = v.magnitude().to_bytes_le();
    let negative = v.sign() == Sign::Minus;
    match out.last_mut() {
        Some(top) if *top & 0x80 != 0 => out.push(if negative { 0x80 } else { 0x00 }),
        Some(top) if negative => *top |= 0x80,
        _ => {}
    }
    out
}

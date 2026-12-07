//! `Int`'s unit tests: the canonical rule at the small range's bounds, the
//! script encoding at every length to 33 bytes, and every operation against
//! `BigNumber` (today's engine) on generated values.

use super::Int;
use crate::primitives::BigNumber;
use crate::script::script_num::ScriptNum;

fn int(bytes: &[u8]) -> Int {
    Int::from_script_bytes(bytes)
}

fn big(bytes: &[u8]) -> BigNumber {
    ScriptNum::from_bytes(bytes, false).unwrap_or_else(|e| panic!("{e}"))
}

fn agree(x: &BigNumber, y: &Int) {
    assert_eq!(ScriptNum::to_bytes(x), y.to_script_bytes(), "{x:?} {y:?}");
    assert_eq!(y.try_to_script_bytes().ok(), Some(y.to_script_bytes()));
    assert_eq!(x.bit_length(), y.bit_length());
    assert_eq!(x.byte_length(), y.byte_length());
    assert_eq!(x.is_negative(), y.is_negative());
    assert_eq!(x.is_zero(), y.is_zero());
    assert_eq!(x.to_i64(), y.to_i64());
    assert_eq!(x.to_u64(), y.to_u64());
    assert_eq!(x.to_dec_string(), y.to_dec_string());
    assert_eq!(
        y.is_small(),
        x.bit_length() <= 127,
        "the canonical form of {x:?}"
    );
}

#[test]
fn the_type_is_the_size_of_todays_number_on_64_bit_targets_514() {
    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<Int>(), std::mem::size_of::<BigNumber>());
}

/// On 32-bit targets the small form's two words and a tag, padded to a `u64`'s
/// alignment (24 bytes on wasm32, 20 on i686): run by the 32-bit job (#514).
#[test]
#[cfg(target_pointer_width = "32")]
fn the_type_is_two_words_and_a_tag_on_32_bit_targets_514() {
    assert_eq!(std::mem::size_of::<Int>(), 16 + std::mem::align_of::<u64>());
}

#[test]
fn the_small_range_is_symmetric_and_its_bounds_promote_514() {
    let max = Int::small(i128::MAX);
    let min = Int::small(-i128::MAX);
    assert!(max.is_small() && min.is_small());
    let past = max.clone().add(Int::from_i64(1));
    let below = min.clone().sub(Int::from_i64(1));
    assert!(!past.is_small() && !below.is_small());
    assert_eq!(past.clone().sub(Int::from_i64(1)), max);
    assert!(past.clone().sub(Int::from_i64(1)).is_small());
    assert_eq!(below.neg(), past);
    assert_eq!(min.clone().neg(), max);
    assert_eq!(min.abs(), max);
    assert_eq!(max.clone().div(Int::from_i64(-1)), Int::small(-i128::MAX));
}

#[test]
fn every_length_to_33_bytes_reads_and_writes_as_today_514() {
    for len in 0..=33usize {
        for pattern in [0x00u8, 0x01, 0x5a, 0x7f, 0x80, 0xff] {
            for top in [0x00u8, 0x01, 0x7f, 0x80, 0x81, 0xff] {
                let mut bytes = vec![pattern; len];
                if let Some(last) = bytes.last_mut() {
                    *last = top;
                }
                agree(&big(&bytes), &int(&bytes));
            }
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self) -> Vec<u8> {
        let len = [0, 1, 2, 4, 7, 8, 9, 15, 16, 17, 24, 32, 33][(self.next() % 13) as usize];
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn every_operation_answers_as_todays_engine_on_generated_values_514() {
    let mut rng = Rng(0x5140_5140_5140_5140);
    for _ in 0..20_000 {
        let (a, b) = (rng.bytes(), rng.bytes());
        let (xa, xb, ya, yb) = (big(&a), big(&b), int(&a), int(&b));
        assert_eq!(xa.cmp(&xb), ya.cmp(&yb), "{a:02x?} {b:02x?}");
        assert_eq!(xa == xb, ya == yb);
        agree(&xa.add(&xb), &ya.clone().add(yb.clone()));
        agree(&xa.sub(&xb), &ya.clone().sub(yb.clone()));
        agree(&xa.mul(&xb), &ya.clone().mul(yb.clone()));
        if !xb.is_zero() {
            agree(&xa.div(&xb), &ya.clone().div(yb.clone()));
            agree(&xa.mod_floor(&xb), &ya.clone().rem(yb.clone()));
        }
        agree(&xa.neg(), &ya.clone().neg());
        agree(&xa.abs(), &ya.clone().abs());
        let n = rng.next() % 200;
        agree(&xa.shl_bits(n), &ya.shl_bits(n));
        agree(&xa.shr_bits_toward_zero(n), &ya.shr_bits_toward_zero(n));
    }
}

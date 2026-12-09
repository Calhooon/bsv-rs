#![no_main]
//! `BigNumber`'s readers from text and from bytes on the engine of the
//! unstable `a8-numbers` feature (#514), against `num-bigint`'s own readers
//! (the engine `BigNumber` holds without the flag) on the same input. Built
//! under the fuzz crate's `numbers` feature alone.
//!
//! The input, read as text where it is UTF-8, goes to `from_hex` and
//! `from_dec_str`; its bytes go to `from_bytes_be`, `from_bytes_le` and
//! `from_signed_bytes_be`. Where a reader takes the input, the value is the
//! first engine's: the decimal text, the magnitude's bytes, the sign, the bit
//! length, `to_i64` and `to_u64`; a reader refuses exactly where the first
//! engine's refuses; the value read back from its hex and its decimal text is
//! equal to it and hashes alike. Never panics, save on a difference.
use bsv_rs::primitives::BigNumber;
use libfuzzer_sys::fuzz_target;
use num_bigint::{BigInt, BigUint, Sign};
use std::hash::{BuildHasher, Hash, Hasher};

/// `BigNumber::from_hex`'s rule over `num-bigint`'s hex reader.
fn first_hex(text: &str) -> Option<BigInt> {
    let s = text.trim();
    let (negative, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let s = s.strip_prefix("0x").unwrap_or(s);
    let s = s.strip_prefix("0X").unwrap_or(s);
    if s.is_empty() {
        return Some(BigInt::default());
    }
    let magnitude = BigInt::from(BigUint::parse_bytes(s.as_bytes(), 16)?);
    Some(if negative { -magnitude } else { magnitude })
}

/// `BigNumber::from_dec_str`'s rule over `num-bigint`'s decimal reader.
fn first_dec(text: &str) -> Option<BigInt> {
    let s = text.trim();
    if s.is_empty() {
        return Some(BigInt::default());
    }
    s.parse::<BigInt>().ok()
}

/// Every reading of `n` is `first`'s, and `n` read back from its own texts is
/// `n`, hashing alike.
fn agree(door: &str, n: &BigNumber, first: &BigInt) {
    assert_eq!(n.to_dec_string(), first.to_string(), "{door}: decimal text");
    // `BigNumber`'s minimal bytes of zero are none, on either engine
    let magnitude = match first.sign() {
        Sign::NoSign => Vec::new(),
        _ => first.magnitude().to_bytes_be(),
    };
    assert_eq!(n.to_bytes_be_min(), magnitude, "{door}: magnitude bytes");
    assert_eq!(n.is_negative(), first.sign() == Sign::Minus, "{door}: sign");
    assert_eq!(n.is_zero(), first.sign() == Sign::NoSign, "{door}: zero");
    assert_eq!(n.bit_length() as u64, first.bits(), "{door}: bit length");
    assert_eq!(n.to_i64(), i64::try_from(first).ok(), "{door}: to_i64");
    assert_eq!(n.to_u64(), u64::try_from(first).ok(), "{door}: to_u64");
    let state = std::collections::hash_map::RandomState::new();
    let hashed = |v: &BigNumber| {
        let mut h = state.build_hasher();
        v.hash(&mut h);
        h.finish()
    };
    for again in [
        BigNumber::from_hex(&n.to_hex()),
        BigNumber::from_dec_str(&n.to_dec_string()),
    ] {
        let again = again.unwrap_or_else(|e| panic!("{door}: its own text refused: {e}"));
        assert_eq!(&again, n, "{door}: read back");
        assert_eq!(hashed(&again), hashed(n), "{door}: hash");
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        match (BigNumber::from_hex(text), first_hex(text)) {
            (Ok(n), Some(first)) => agree("from_hex", &n, &first),
            (Err(_), None) => {}
            (n, first) => panic!("from_hex({text:?}): {n:?}, the first engine {first:?}"),
        }
        match (BigNumber::from_dec_str(text), first_dec(text)) {
            (Ok(n), Some(first)) => agree("from_dec_str", &n, &first),
            (Err(_), None) => {}
            (n, first) => panic!("from_dec_str({text:?}): {n:?}, the first engine {first:?}"),
        }
    }
    agree(
        "from_bytes_be",
        &BigNumber::from_bytes_be(data),
        &BigInt::from_bytes_be(Sign::Plus, data),
    );
    agree(
        "from_bytes_le",
        &BigNumber::from_bytes_le(data),
        &BigInt::from_bytes_le(Sign::Plus, data),
    );
    agree(
        "from_signed_bytes_be",
        &BigNumber::from_signed_bytes_be(data),
        &BigInt::from_signed_bytes_be(data),
    );
});

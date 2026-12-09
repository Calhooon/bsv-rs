//! `fuzz_bignumber_readers`' seeds (#514): the boundary operands of
//! `BigNumber`'s differential tests (zero, one, the `i64`, `u64` and `i128`
//! bounds, the small form's edges at `2^127 - 1`, the widths where the small
//! form hands over to the large at 16 bytes, the curve's order and prime, a
//! 4096-bit number), each written by this crate's writers as hex text, as
//! decimal text, as its magnitude's bytes and as its two's complement bytes,
//! and the reader's own spellings (a sign, a `0x` prefix, white space).
use super::Corpus;
use bsv_rs::primitives::BigNumber;
use std::path::Path;

fn boundary() -> Vec<(String, BigNumber)> {
    let power = |bits: u32| BigNumber::one().shl_bits(u64::from(bits));
    let one = BigNumber::one();
    let mut out = vec![
        ("zero".to_string(), BigNumber::zero()),
        ("one".to_string(), one.clone()),
        ("i64-max".to_string(), BigNumber::from_i64(i64::MAX)),
        ("i64-min".to_string(), BigNumber::from_i64(i64::MIN)),
        ("u64-max".to_string(), BigNumber::from_u64(u64::MAX)),
        ("small-max".to_string(), power(127).sub(&one)),
        ("small-max-plus-one".to_string(), power(127)),
        ("small-max-plus-two".to_string(), power(127).add(&one)),
        ("order".to_string(), BigNumber::secp256k1_order()),
        ("prime".to_string(), BigNumber::secp256k1_prime()),
        ("bits-4096".to_string(), power(4095).add(&one)),
    ];
    for width in [15usize, 16, 17, 40] {
        let all = BigNumber::from_bytes_be(&vec![0xff; width]);
        out.push((format!("width-{width}"), all));
    }
    out
}

pub(crate) fn bignumber_readers_corpus(base: &Path) {
    let mut corpus = Corpus::new(base, "fuzz_bignumber_readers");
    // Every byte reader reads every seed, and a seed with the bytes of an
    // earlier one is not written again: the two's complement seeds go first,
    // so `2^127` and `2^127 + 1`'s magnitudes are written under the names of
    // the signed values those bytes also are.
    for (name, bytes) in signed() {
        corpus.add(name, &bytes);
    }
    for (name, value) in boundary() {
        for (sign, v) in [("pos", value.clone()), ("neg", value.neg())] {
            corpus.add(&format!("hex-{sign}-{name}"), v.to_hex().as_bytes());
            corpus.add(&format!("dec-{sign}-{name}"), v.to_dec_string().as_bytes());
        }
        corpus.add(&format!("bytes-{name}"), &value.to_bytes_be_min());
    }
    for (name, text) in [
        ("hex-prefixed", "0x7fffffffffffffffffffffffffffffff"),
        (
            "hex-negative-prefixed",
            "-0X80000000000000000000000000000000",
        ),
        ("hex-padded", " \t-ff\n"),
        ("hex-sign-alone", "-"),
        ("dec-plus", "+170141183460469231731687303715884105727"),
        ("dec-negative-zero", "-0"),
        ("not-a-number", "0x0x1"),
    ] {
        corpus.add(name, text.as_bytes());
    }
    corpus.report("fuzz_bignumber_readers");
}

/// The seeds of `from_signed_bytes_be`, each two's complement bytes named by
/// the value they hold.
fn signed() -> Vec<(&'static str, Vec<u8>)> {
    let mut small_min = vec![0u8; 16];
    small_min[0] = 0x80;
    small_min[15] = 0x01;
    let mut i128_min = vec![0u8; 16];
    i128_min[0] = 0x80;
    vec![
        ("signed-minus-one", vec![0xff]),
        ("signed-small-min", small_min),
        ("signed-i128-min", i128_min),
    ]
}

// #514: a seed whose name states a value holds that value. The value is read
// from the name alone (a base named in the table below, written out by hand,
// then `-plus-one` or `-plus-two`; `width-N` N bytes of `ff`; `bits-N` a
// number of N bits), never from the writer that made the seed.
#[cfg(test)]
mod names {
    use super::{boundary, signed};
    use bsv_rs::primitives::BigNumber;

    /// The bases a name may state, each its decimal text.
    const BASES: &[(&str, &str)] = &[
        ("zero", "0"),
        ("one", "1"),
        ("minus-one", "-1"),
        ("i64-max", "9223372036854775807"),
        ("i64-min", "-9223372036854775808"),
        ("u64-max", "18446744073709551615"),
        ("i128-max", "170141183460469231731687303715884105727"),
        ("i128-min", "-170141183460469231731687303715884105728"),
        // the small form: every `i128` but `i128::MIN`
        ("small-max", "170141183460469231731687303715884105727"),
        ("small-min", "-170141183460469231731687303715884105727"),
        (
            "order",
            "115792089237316195423570985008687907852837564279074904382605163141518161494337",
        ),
        (
            "prime",
            "115792089237316195423570985008687907853269984665640564039457584007908834671663",
        ),
    ];

    /// The value a name states, `None` where it states none.
    fn stated(name: &str) -> Option<BigNumber> {
        let (base, plus) = match name.strip_suffix("-plus-one") {
            Some(base) => (base, 1),
            None => match name.strip_suffix("-plus-two") {
                Some(base) => (base, 2),
                None => (name, 0),
            },
        };
        let text = BASES.iter().find(|(b, _)| *b == base)?.1;
        let value = BigNumber::from_dec_str(text).ok()?;
        Some(value.add(&BigNumber::from_i64(plus)))
    }

    /// Every boundary value is the value its name states.
    #[test]
    fn every_boundary_seed_holds_the_value_its_name_states_514() {
        for (name, value) in boundary() {
            if let Some(width) = name.strip_prefix("width-") {
                let width: usize = width.parse().unwrap();
                assert_eq!(value.to_bytes_be_min(), vec![0xff; width], "{name}");
            } else if let Some(bits) = name.strip_prefix("bits-") {
                let bits: usize = bits.parse().unwrap();
                assert_eq!(value.bit_length(), bits, "{name}");
            } else {
                let want = stated(&name).unwrap_or_else(|| panic!("{name} states no value"));
                assert_eq!(value, want, "{name}");
            }
        }
    }

    /// Every two's complement seed holds the value its name states, read here
    /// by hand from its bytes.
    #[test]
    fn every_signed_seed_holds_the_value_its_name_states_514() {
        for (name, bytes) in signed() {
            assert!(!bytes.is_empty() && bytes.len() <= 16, "{name}");
            let fill = if bytes[0] & 0x80 != 0 { 0xff } else { 0x00 };
            let mut wide = [fill; 16];
            wide[16 - bytes.len()..].copy_from_slice(&bytes);
            let value = i128::from_be_bytes(wide);
            let base = name.strip_prefix("signed-").unwrap();
            let want = stated(base).unwrap_or_else(|| panic!("{name} states no value"));
            assert_eq!(
                BigNumber::from_dec_str(&value.to_string()).unwrap(),
                want,
                "{name}"
            );
        }
    }
}

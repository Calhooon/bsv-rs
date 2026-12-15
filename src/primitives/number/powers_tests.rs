//! `Int`'s powers and greatest common divisor (`powers.rs`) against
//! `num-bigint`'s own `pow`, `modpow` and `gcd`, each value read from its
//! script bytes and each answer compared in its bytes, so no value crosses
//! between the engines on the side under test: at the small range's bounds,
//! one limb, the all-ones operands and at every threshold of the multiply's
//! and the divide's rungs, one limb either side, both signs; and every
//! refusal of the engine inside them an `Err`, never an answer.

use super::super::bigint_script::{big_of_script_bytes, script_bytes_of_big};
use super::super::large::{
    DIV_DC_THRESHOLD, DIV_NEWTON_THRESHOLD, LIMB_BYTES, MUL_KARATSUBA_THRESHOLD, MUL_NTT_THRESHOLD,
    SQR_KARATSUBA_THRESHOLD, SQR_NTT_THRESHOLD,
};
use super::super::{with_engine_ceiling, with_engine_grants, Int};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::Signed;

/// The value in the engine's form, read from its script bytes.
fn int(v: &BigInt) -> Int {
    Int::from_script_bytes(&script_bytes_of_big(v))
}

/// The engine's answer equals `num-bigint`'s, in the script bytes and in the
/// value read back.
fn same(what: &str, expected: &BigInt, got: &Int) {
    let bytes = got.to_script_bytes();
    assert!(
        bytes == script_bytes_of_big(expected) && big_of_script_bytes(&bytes) == *expected,
        "{what}: expected {} bytes, got {}",
        expected.bits().div_ceil(8),
        bytes.len()
    );
}

/// A seeded stream of bytes.
struct Seed(u64);

impl Seed {
    fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.to_le_bytes()[0]
    }
}

/// A magnitude of exactly `len` bytes: every bit set (`ones`), the top bit
/// alone (`top`) or seeded bytes under a nonzero top byte (`seeded`).
fn magnitude(len: usize, kind: &str, seed: &mut Seed) -> BigInt {
    let bytes: Vec<u8> = match kind {
        "ones" => vec![0xff; len],
        "top" => (0..len)
            .map(|i| if i + 1 == len { 0x80 } else { 0 })
            .collect(),
        _ => (0..len)
            .map(|i| {
                if i + 1 == len {
                    seed.byte() | 1
                } else {
                    seed.byte()
                }
            })
            .collect(),
    };
    BigInt::from_bytes_le(num_bigint::Sign::Plus, &bytes)
}

/// Lengths in bytes: the small range's edge, one limb, and each threshold in
/// `limbs`, one limb either side.
fn lengths(limbs: &[usize]) -> Vec<usize> {
    let mut out = vec![1, 15, 16, 17, LIMB_BYTES, 2 * LIMB_BYTES];
    for &t in limbs {
        out.extend([t - 1, t, t + 1].map(|l| l * LIMB_BYTES));
    }
    out
}

const KINDS: [&str; 3] = ["ones", "top", "seeded"];

/// Whether a length is at the top rung of the divide, where each case runs
/// many divides of tens of KiB (the unit tests' divide also holds each answer
/// to `num-bigint`'s): there the all-ones operand alone is read, the one that
/// carries every limb's largest digit through the transform.
fn at_the_top_rung(len: usize) -> bool {
    len >= (DIV_NEWTON_THRESHOLD - 1) * LIMB_BYTES
}

/// The operand kinds read at a length.
fn kinds(len: usize) -> &'static [&'static str] {
    if at_the_top_rung(len) {
        &KINDS[..1]
    } else {
        &KINDS
    }
}

#[test]
fn every_power_is_num_bigints_at_every_multiply_threshold_514() {
    let mut seed = Seed(0x5eed_0514_0007_0101);
    let mut cases = 0;
    for v in [-2i64, -1, 0, 1, 2, 3, 255, i64::MAX, i64::MIN] {
        for exp in 0..=20 {
            let v = BigInt::from(v);
            same(&format!("{v}^{exp}"), &v.pow(exp), &int(&v).pow(exp));
            cases += 1;
        }
    }
    // a square at each threshold of the square's rungs, a product of an
    // operand and its square at the multiply's, and a long chain of squares
    // from one limb
    let thresholds = [
        MUL_KARATSUBA_THRESHOLD,
        SQR_KARATSUBA_THRESHOLD,
        MUL_NTT_THRESHOLD,
        SQR_NTT_THRESHOLD,
    ];
    for len in lengths(&thresholds) {
        for kind in KINDS {
            for negative in [false, true] {
                let mut v = magnitude(len, kind, &mut seed);
                if negative {
                    v = -v;
                }
                for exp in [2, 3] {
                    same(
                        &format!("{len} bytes {kind}^{exp}"),
                        &v.pow(exp),
                        &int(&v).pow(exp),
                    );
                    cases += 1;
                }
            }
        }
    }
    for kind in KINDS {
        let v = -magnitude(LIMB_BYTES, kind, &mut seed);
        let exp = 2 * (MUL_NTT_THRESHOLD as u32) + 1;
        same(
            &format!("one limb {kind}^{exp}"),
            &v.pow(exp),
            &int(&v).pow(exp),
        );
        cases += 1;
    }
    assert!(cases >= 9 * 21 + 18 * 3 * 2 * 2 + 3, "{cases} cases");
}

#[test]
fn every_modular_power_is_num_bigints_at_every_divide_threshold_and_sign_514() {
    let mut seed = Seed(0x5eed_0514_0007_0202);
    let mut cases = 0;
    let signed = |v: &BigInt| [v.clone(), -v.clone()];
    // the small values, every sign of base and modulus, every exponent to 9
    for base in [0i64, 1, 2, 7, 255, i64::MAX] {
        for modulus in [1i64, 2, 3, 10, 97, 65_536, i64::MAX] {
            for exp in 0..=9i64 {
                for b in signed(&BigInt::from(base)) {
                    for m in signed(&BigInt::from(modulus)) {
                        let e = BigInt::from(exp);
                        same(
                            &format!("{b}^{exp} mod {m}"),
                            &b.modpow(&e, &m),
                            &int(&b).modpow(&int(&e), &int(&m)),
                        );
                        cases += 1;
                    }
                }
            }
        }
    }
    // a modulus at the recursive division's threshold and the transform's,
    // one limb either side (the top rung's is the long row below)
    cases += modular_powers_at(&[DIV_DC_THRESHOLD, MUL_NTT_THRESHOLD], &mut seed);
    // a long exponent, all ones and seeded, over a two-limb modulus
    for kind in ["ones", "seeded"] {
        let e = magnitude(64, kind, &mut seed);
        let m = magnitude(2 * LIMB_BYTES, "seeded", &mut seed);
        let b = magnitude(3 * LIMB_BYTES, "ones", &mut seed);
        same(
            "a 512-bit exponent",
            &b.modpow(&e, &m),
            &int(&b).modpow(&int(&e), &int(&m)),
        );
        cases += 1;
    }
    assert!(cases >= 6 * 7 * 10 * 4 + 6 * 3 * 4 + 2, "{cases} cases");
}

/// `modpow` against `num-bigint`'s with a modulus at each length of
/// [`lengths`] of `thresholds` beyond the small ones, the base a limb longer,
/// so each reduction of a square is a divide of twice the modulus's length
/// by it, both signs; answers the count of cases.
fn modular_powers_at(thresholds: &[usize], seed: &mut Seed) -> usize {
    let mut cases = 0;
    for len in lengths(thresholds).into_iter().skip(6) {
        for &kind in kinds(len) {
            let m = magnitude(len, kind, seed);
            let b = magnitude(len + LIMB_BYTES, "seeded", seed);
            let exps = if at_the_top_rung(len) {
                vec![BigInt::from(3)]
            } else {
                vec![BigInt::from(5), magnitude(LIMB_BYTES, "ones", seed)]
            };
            for e in exps {
                for (b, m) in [(b.clone(), m.clone()), (-b.clone(), -m.clone())] {
                    same(
                        &format!("{len} bytes {kind}"),
                        &b.modpow(&e, &m),
                        &int(&b).modpow(&int(&e), &int(&m)),
                    );
                    cases += 1;
                }
            }
        }
    }
    cases
}

#[test]
#[ignore = "long operands, run in a release build"]
fn every_modular_power_is_num_bigints_at_the_divides_top_rung_514() {
    let mut seed = Seed(0x5eed_0514_0007_0505);
    let cases = modular_powers_at(&[DIV_NEWTON_THRESHOLD], &mut seed);
    assert_eq!(cases, 3 * 2, "{cases} cases");
}

#[test]
fn every_greatest_common_divisor_is_num_bigints_at_every_length_class_514() {
    let mut seed = Seed(0x5eed_0514_0007_0303);
    let mut cases = 0;
    let small = [0i64, 1, 2, 6, 9, 12, 97, i64::MAX, i64::MIN];
    for a in small {
        for b in small {
            let (a, b) = (BigInt::from(a), BigInt::from(b));
            same(
                &format!("gcd({a}, {b})"),
                &a.gcd(&b),
                &int(&a).gcd(&int(&b)),
            );
            cases += 1;
        }
    }
    // a common factor at each threshold, times two one-limb cofactors, every
    // sign; and against zero, one and one limb
    let thresholds = [
        DIV_DC_THRESHOLD,
        MUL_KARATSUBA_THRESHOLD,
        MUL_NTT_THRESHOLD,
        DIV_NEWTON_THRESHOLD,
    ];
    for len in lengths(&thresholds) {
        for &kind in kinds(len) {
            let g = magnitude(len, kind, &mut seed);
            let x = magnitude(LIMB_BYTES, "seeded", &mut seed);
            let y = magnitude(LIMB_BYTES, "ones", &mut seed);
            let (a, b) = (&g * &x, &g * &y);
            let mut others = vec![b.clone(), BigInt::from(0), y];
            if !at_the_top_rung(len) {
                others.extend([-b, BigInt::from(1)]);
            }
            for other in others {
                for a in [a.clone(), -a.clone()] {
                    same(
                        &format!("{len} bytes {kind}"),
                        &a.gcd(&other),
                        &int(&a).gcd(&int(&other)),
                    );
                    same("reversed", &other.gcd(&a), &int(&other).gcd(&int(&a)));
                    cases += 2;
                }
            }
        }
    }
    // seeded pairs, Euclid's longest runs, to the multiply's first threshold
    for len in lengths(&[MUL_KARATSUBA_THRESHOLD]) {
        let a = magnitude(len, "seeded", &mut seed);
        let b = magnitude(len, "seeded", &mut seed);
        same(
            &format!("{len} bytes seeded"),
            &a.gcd(&b),
            &int(&a).gcd(&int(&b)),
        );
        cases += 1;
    }
    assert!(
        cases >= 81 + 15 * 3 * 5 * 2 * 2 + 3 * 3 * 2 * 2 + 9,
        "{cases} cases"
    );
}

/// Runs `op` with the engine's reservations granted 0, 1, 2, .. times until
/// it answers: every run short of that is an `Err`, never an answer, and the
/// answer is `expected`. Answers the count of refusals read.
fn refused_until_granted(
    what: &str,
    expected: &BigInt,
    op: impl Fn() -> Result<Int, std::collections::TryReserveError>,
) -> usize {
    for grants in 0..10_000 {
        match with_engine_grants(grants, &op) {
            Ok(got) => {
                same(what, expected, &got);
                assert!(grants > 0, "{what}: answered with no reservation");
                return grants;
            }
            Err(_) => continue,
        }
    }
    panic!("{what}: no answer in 10,000 grants");
}

#[test]
fn an_engine_refusal_inside_a_power_or_a_divisor_is_an_err_never_an_answer_514() {
    let mut seed = Seed(0x5eed_0514_0007_0404);
    let b = -magnitude(3 * LIMB_BYTES, "seeded", &mut seed);
    let m = magnitude(5 * LIMB_BYTES, "ones", &mut seed);
    // an even exponent, so the last turn of each power is a square and its
    // reduction: a refusal swallowed there meets no later reservation that
    // the spent grants would refuse
    let e = magnitude(LIMB_BYTES, "seeded", &mut seed) * 2;
    let g = magnitude(4 * LIMB_BYTES, "seeded", &mut seed);
    let (x, y) = (&g * BigInt::from(1_000_003), &g * BigInt::from(999_983));
    // the operands built before any reservation is refused
    let (bi, mi, neg_mi, ei) = (int(&b), int(&m), int(&-&m), int(&e));
    let (xi, yi) = (int(&x), int(&y));
    let read = [
        refused_until_granted("pow", &b.pow(6), || bi.try_pow(6)),
        refused_until_granted("modpow", &b.modpow(&e, &m), || bi.try_modpow(&ei, &mi)),
        refused_until_granted("modpow, a negative modulus", &b.modpow(&e, &-&m), || {
            bi.try_modpow(&ei, &neg_mi)
        }),
        refused_until_granted("gcd", &x.gcd(&y), || xi.try_gcd(&yi)),
    ];
    // each runs many reservations, every one of them refused in turn
    assert!(read.iter().all(|&n| n >= 3), "{read:?}");
    // under a ceiling below the operands, each is refused whole
    with_engine_ceiling(LIMB_BYTES, || {
        assert!(bi.try_pow(6).is_err());
        assert!(bi.try_modpow(&ei, &mi).is_err());
        assert!(xi.try_gcd(&yi).is_err());
    });
    assert!(b.is_negative());
}

#[test]
fn a_small_exponent_past_64_bits_reads_every_bit_and_none_past_the_top_514() {
    // exponents held in the small form whose bits 64 to 126 are set, each
    // modular power against `num-bigint`'s
    let exps: [i128; 7] = [
        1 << 64,
        (1 << 64) + 1,
        (1 << 100) | (1 << 65) | 3,
        1 << 126,
        (1 << 126) | (1 << 64),
        i128::MAX,
        i128::MAX - (1 << 70),
    ];
    let mut cases = 0;
    for e in exps {
        let ei = Int::small(e);
        assert!(ei.as_small().is_some(), "{e} is held in the small form");
        assert!((64..127).any(|at| ei.magnitude_bit(at)), "{e}");
        let e = BigInt::from(e);
        for (b, m) in [
            (3i64, 1_000_003i64),
            (-7, 97),
            (i64::MAX, 65_537),
            (2, -1_000_003),
        ] {
            let (b, m) = (BigInt::from(b), BigInt::from(m));
            same(
                &format!("{b}^{e} mod {m}"),
                &b.modpow(&e, &m),
                &int(&b).modpow(&int(&e), &int(&m)),
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 7 * 4);
    // a bit at or past 128 of a small value is clear, never a shift past the
    // word: the small range ends at bit 127
    for v in [i128::MAX, -i128::MAX, -1, 0] {
        let vi = Int::small(v);
        for at in [128, 129, 200, u64::MAX] {
            assert!(!vi.magnitude_bit(at), "bit {at} of {v}");
        }
        assert_eq!(vi.magnitude_bit(126), (v.unsigned_abs() >> 126) & 1 == 1);
    }
}

/// Script bytes of `v` padded by hand with `pad` zero bytes under a sign
/// byte of their own, so the value's top limbs are zero: no minimal encoding.
fn padded(v: &BigInt, pad: usize) -> Vec<u8> {
    let mut bytes = script_bytes_of_big(&v.abs());
    bytes.extend(std::iter::repeat_n(0, pad));
    bytes.push(if v.is_negative() { 0x80 } else { 0 });
    bytes
}

#[test]
fn zero_padded_operands_and_low_zero_limbs_answer_as_num_bigint_does_514() {
    let mut seed = Seed(0x5eed_0514_0007_0606);
    let mut cases = 0;
    // values whose low limbs are zero, and values whose top limbs are zero in
    // their bytes (one and three limbs of padding)
    let shifted = |v: BigInt, limbs: usize| v << (8 * LIMB_BYTES * limbs);
    let values = [
        shifted(magnitude(LIMB_BYTES, "seeded", &mut seed), 2),
        -shifted(magnitude(2 * LIMB_BYTES, "ones", &mut seed), 1),
        shifted(BigInt::from(1), 3),
        magnitude(3 * LIMB_BYTES, "seeded", &mut seed),
        BigInt::from(-5),
    ];
    for v in &values {
        for pad in [0, LIMB_BYTES, 3 * LIMB_BYTES] {
            let bytes = padded(v, pad);
            assert_eq!(big_of_script_bytes(&bytes), *v, "the hand-built bytes");
            let vi = Int::from_script_bytes(&bytes);
            same(&format!("{pad} padded ^3"), &v.pow(3), &vi.pow(3));
            for other in &values {
                same(
                    &format!("{pad} padded gcd"),
                    &v.gcd(other),
                    &vi.gcd(&int(other)),
                );
                same(
                    &format!("{pad} padded modulus"),
                    &other.modpow(&v.abs(), v),
                    &int(other).modpow(&int(&v.abs()), &vi),
                );
                let e = Int::from_script_bytes(&padded(&v.abs(), pad));
                same(
                    &format!("{pad} padded exponent"),
                    &other.modpow(&v.abs(), &BigInt::from(1_000_003)),
                    &int(other).modpow(&e, &int(&BigInt::from(1_000_003))),
                );
                cases += 3;
            }
            cases += 1;
        }
    }
    assert_eq!(cases, 5 * 3 * (5 * 3 + 1));
}

/// The text of the panic `f` raises, or `None` where it answers.
fn panic_text<T>(f: impl FnOnce() -> T) -> Option<String> {
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).err()?;
    let text = caught
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| caught.downcast_ref::<String>().cloned());
    Some(text.unwrap_or_default())
}

#[test]
fn a_zero_modulus_or_a_negative_exponent_panics_as_the_old_path_does_never_an_answer_514() {
    use crate::primitives::BigNumber;
    // the door's refusals, before any engine: the same two asserts the build
    // without the flag runs ahead of `num-bigint`'s `modpow`
    let cells: [(i64, i64, i64, &str); 6] = [
        (5, 3, 0, "Modulus cannot be zero"),
        (-5, 0, 0, "Modulus cannot be zero"),
        (0, 1, 0, "Modulus cannot be zero"),
        (5, -1, 7, "Exponent cannot be negative"),
        (-5, -3, -7, "Exponent cannot be negative"),
        (5, -1, 0, "Modulus cannot be zero"),
    ];
    for (b, e, m, text) in cells {
        let (bb, eb, mb) = (BigInt::from(b), BigInt::from(e), BigInt::from(m));
        // the old library refuses each: a panic, never an answer
        assert!(
            panic_text(|| bb.modpow(&eb, &mb)).is_some(),
            "{b}^{e} mod {m}"
        );
        let engine = panic_text(|| {
            BigNumber::from_i64(b).mod_pow(&BigNumber::from_i64(e), &BigNumber::from_i64(m))
        });
        assert_eq!(engine.as_deref(), Some(text), "{b}^{e} mod {m}");
    }
}

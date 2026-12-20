//! `Int`'s powers and greatest common divisor (`powers.rs`) against
//! `num-bigint`'s own `pow`, `modpow` and `gcd`, each value read from its
//! script bytes and each answer compared in its bytes, so no value crosses
//! between the engines on the side under test: at the small range's bounds,
//! one limb, the all-ones operands and at every threshold of the multiply's
//! and the divide's rungs, one limb either side, both signs; and every
//! refusal of the engine inside them an `Err`, never an answer.

use super::super::large::{refused_as, too_large, Refused};
use super::super::large::{
    DIV_DC_THRESHOLD, DIV_NEWTON_THRESHOLD, LIMB_BYTES, MUL_KARATSUBA_THRESHOLD, MUL_NTT_THRESHOLD,
    SQR_KARATSUBA_THRESHOLD, SQR_NTT_THRESHOLD,
};
use super::super::{with_engine_ceiling, with_engine_grants, Int};
use crate::primitives::bigint_script::{big_of_script_bytes, script_bytes_of_big};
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
        if let Ok(got) = with_engine_grants(grants, &op) {
            same(what, expected, &got);
            assert!(grants > 0, "{what}: answered with no reservation");
            return grants;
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
    // the door's refusals, before any engine: the same two asserts the first
    // engine runs ahead of `num-bigint`'s `modpow`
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

/// What a door's panic carried as its words, or `None` where it returned.
#[cfg(panic = "unwind")]
fn panic_words(door: impl FnOnce() + std::panic::UnwindSafe) -> Option<String> {
    let payload = std::panic::catch_unwind(door).err()?;
    payload
        .downcast_ref::<&str>()
        .map(|words| (*words).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
}

/// Every public door of `BigNumber` whose result's size an argument sets
/// (the shift count of `shl_bits`, the exponent of `pow`, the length of
/// `to_bytes_be` and `to_bytes_le`) asked for a size past what a vector can
/// hold panics `capacity overflow`, an unwind a caller's `catch_unwind`
/// holds, as the first engine's vectors did (#1520): never the abort of the
/// allocator's failure handler. A shift by `u64::MAX` passes `usize` on
/// 32-bit pointers alone; on 64-bit ones it asks the allocator for 2^61
/// bytes, whose refusal is an abort, as it was on the first engine. So past
/// what the target can name, `shl_bits` and `pow` are read under the unit
/// tests' engine ceiling, which answers every reservation past it as a size
/// past a vector's reach: this holds that each door's refusal is that
/// panic, and no more (that `pow` judges its result before it reserves
/// anything is held by
/// `a_power_past_a_vectors_reach_is_refused_before_anything_is_reserved_1520`,
/// and its bound's edges by `the_bound_of_a_powers_size_at_its_edges_1520`).
#[cfg(panic = "unwind")]
#[test]
fn a_size_past_a_vectors_reach_panics_capacity_overflow_1520() {
    let overflow = Some("capacity overflow".to_string());
    #[cfg(target_pointer_width = "32")]
    {
        assert_eq!(
            panic_words(|| drop(crate::primitives::BigNumber::one().shl_bits(u64::MAX))),
            overflow
        );
        let wide = crate::primitives::BigNumber::from_i64(-3).shl_bits(200);
        assert_eq!(panic_words(|| drop(wide.shl_bits(u64::MAX - 7))), overflow);
    }
    assert_eq!(
        panic_words(|| drop(crate::primitives::BigNumber::one().to_bytes_be(usize::MAX))),
        overflow
    );
    assert_eq!(
        panic_words(|| drop(crate::primitives::BigNumber::one().to_bytes_le(usize::MAX))),
        overflow
    );
    let shl = || drop(crate::primitives::BigNumber::from_i64(-3).shl_bits(1 << 20));
    assert_eq!(panic_words(|| with_engine_ceiling(1 << 10, shl)), overflow);
    let pow = || drop(crate::primitives::BigNumber::from_i64(3).pow(100_000));
    assert_eq!(panic_words(|| with_engine_ceiling(1 << 10, pow)), overflow);
    // a size the engine holds is no panic
    assert_eq!(
        panic_words(|| drop(crate::primitives::BigNumber::from_i64(3).pow(1_000))),
        None
    );
}

/// Which way an engine refusal ends where no `Err` can be returned
/// (`refused`): a size past one allocation's reach unwinds, as a standard
/// vector's `capacity overflow` does; an allocator's refusal does not, it goes
/// to the allocator's failure handler. The allocator's refusal here is a
/// reservation of `isize::MAX` bytes: a size one allocation may name, so the
/// request reaches the allocator, and one no 64-bit address space can hold, so
/// the allocator refuses it without touching memory. On 32-bit pointers that
/// size is 2 GiB, which an allocator may grant, so that case is read on 64-bit
/// pointers alone.
#[test]
fn a_refusal_unwinds_for_a_size_past_reach_and_not_for_an_allocators_1520() {
    assert!(matches!(refused_as(&too_large()), Refused::PastReach));
    #[cfg(target_pointer_width = "64")]
    {
        let refusal = Vec::<u8>::new()
            .try_reserve_exact(usize::try_from(isize::MAX).unwrap_or(usize::MAX))
            .expect_err("no allocator holds isize::MAX bytes");
        assert!(
            format!("{refusal:?}").contains("AllocError"),
            "an allocator's refusal: {refusal:?}"
        );
        assert!(
            matches!(refused_as(&refusal), Refused::Allocator),
            "{refusal:?} unwinds"
        );
    }
}

/// `pow`'s bound at its edges, through the functions `try_pow` judges by:
/// one allocation holds `isize::MAX` bytes (2^63 - 1 on 64-bit pointers,
/// 2^31 - 1 on 32-bit ones), in whole limbs; a magnitude of the most bits
/// those limbs hold is held, one bit more is not, one bit fewer is. The
/// fewest bits of a power: `e(b - 1) + 1` for a base of `b` bits. A reach
/// that is a whole number of limbs (the unit tests' ceiling of 1,024 bytes)
/// is held to its last byte. The read's figures on 32-bit pointers:
/// `32^(2^32 - 1)` has at least 21,474,836,476 bits (2,684,354,560 bytes),
/// `(2^65536)^(2^20)` at least 68,719,476,737: both past.
#[test]
fn the_bound_of_a_powers_size_at_its_edges_1520() {
    use super::{least_power_bits, past_reach};
    let reach_64 = (1u64 << 63) - 1;
    let reach_32 = (1u64 << 31) - 1;
    for (limb, reach) in [(8, reach_64), (4, reach_32), (8, 1_024), (4, 1_024)] {
        let most = u128::from(reach / limb) * u128::from(limb) * 8;
        // the largest base of bits a `u64` names: `u64::MAX` bits on 64-bit
        // pointers are held, `most` on 32-bit ones and under the ceiling
        let base = u64::try_from(most).unwrap_or(u64::MAX);
        let base = u128::from(base);
        if base == most {
            // a base of `most` bits to the power 1: exactly `most` bits
            let most = most as u64;
            assert_eq!(least_power_bits(most, 1), u128::from(most));
            assert!(!past_reach(least_power_bits(most - 1, 1), limb, reach));
            assert!(!past_reach(least_power_bits(most, 1), limb, reach));
            assert!(past_reach(least_power_bits(most + 1, 1), limb, reach));
        }
        // a square: 2(b - 1) + 1 bits, at the last base it holds and past it
        // (where a `u64` names that base)
        if let Ok(b) = u64::try_from((most - 1) / 2 + 1) {
            assert_eq!(least_power_bits(b, 2), most - 1);
            assert!(
                !past_reach(least_power_bits(b, 2), limb, reach),
                "{limb} {reach}"
            );
            assert!(
                past_reach(least_power_bits(b + 1, 2), limb, reach),
                "{limb} {reach}"
            );
        }
        // the bits themselves, a bit either side of the most held
        assert!(!past_reach(most - 1, limb, reach));
        assert!(!past_reach(most, limb, reach));
        assert!(past_reach(most + 1, limb, reach));
    }
    assert_eq!(least_power_bits(6, u32::MAX), 21_474_836_476);
    assert!(past_reach(21_474_836_476, 4, reach_32));
    assert_eq!(least_power_bits(65_537, 1 << 20), 68_719_476_737);
    assert!(past_reach(68_719_476_737, 4, reach_32));
    // a base of 2 GiB to the power `u32::MAX` on 64-bit pointers: a base of
    // 2^34 + 4 bits is held, of 2^34 + 5 past
    assert!(!past_reach(
        least_power_bits((1 << 34) + 4, u32::MAX),
        8,
        reach_64
    ));
    assert!(past_reach(
        least_power_bits((1 << 34) + 5, u32::MAX),
        8,
        reach_64
    ));
    // zero, one and the power 0: nothing past
    assert_eq!(least_power_bits(0, u32::MAX), 0);
    assert_eq!(least_power_bits(1, u32::MAX), 1);
    assert_eq!(least_power_bits(u64::MAX, 0), 1);
    // the widest count, never wrapped
    assert_eq!(
        least_power_bits(u64::MAX, u32::MAX),
        u128::from(u32::MAX) * u128::from(u64::MAX - 1) + 1
    );
}

/// A power past a vector's reach is refused before the engine is asked for
/// any room: `3^100000` has at least 100,001 bits, 12,504 bytes, past a
/// ceiling of 1,024; before the bound the powers up to the ceiling were
/// reserved, one after another, before the square past it was refused.
/// The refusal is the fallible door's `Err` and the infallible door's panic
/// `capacity overflow`.
#[test]
fn a_power_past_a_vectors_reach_is_refused_before_anything_is_reserved_1520() {
    use super::super::large::engine_grants_left;
    let base = Int::small(3);
    let (refusal, left) = with_engine_ceiling(1 << 10, || {
        with_engine_grants(1_000, || {
            (base.try_pow(100_000).err(), engine_grants_left())
        })
    });
    assert_eq!(refusal, Some(too_large()));
    assert_eq!(left, 1_000, "a reservation made before the refusal");
    #[cfg(panic = "unwind")]
    {
        let big = crate::primitives::BigNumber::from_i64(3);
        let (words, left) = with_engine_ceiling(1 << 10, || {
            with_engine_grants(1_000, || {
                (panic_words(|| drop(big.pow(100_000))), engine_grants_left())
            })
        });
        assert_eq!(words.as_deref(), Some("capacity overflow"));
        assert_eq!(left, 1_000, "a reservation made before the panic");
    }
}

/// `pow`'s bound reads the reach of one allocation on this pointer width,
/// `isize::MAX` bytes, where no test ceiling lowers it (#1520): a result
/// under it is not refused by the bound and the engine is asked for its
/// room, which the unit tests' allocator refuses after three grants; one
/// past it is refused as a size past a vector's reach with nothing asked.
/// On 32-bit pointers (limbs of 4 bytes, the most held 2^34 - 32 bits) a
/// base of 5 bits, 16, to the power 2^32 - 9 has at least 2^34 - 35 bits,
/// under the bound, and to the power 2^32 - 8 at least 2^34 - 31, past it;
/// on 64-bit ones no power of a base a test can hold reaches the bound (a
/// base of 2^34 + 5 bits to the power `u32::MAX` is the first past it), so
/// the edge is read by the bound's own functions with the reach `try_pow`
/// reads, on each width's figures.
#[test]
fn a_powers_bound_reads_one_allocations_reach_on_this_width_1520() {
    use super::super::large::{engine_grants_left, vector_reach};
    use super::{least_power_bits, past_reach};
    let reach = vector_reach();
    assert_eq!(Ok(reach), u64::try_from(isize::MAX));
    let limb = LIMB_BYTES as u64;
    let edge = |exp: u32| past_reach(least_power_bits(5, exp), 4, (1 << 31) - 1);
    assert!(!edge(u32::MAX - 8));
    assert!(edge(u32::MAX - 7));
    let edge_64 = |bits: u64| past_reach(least_power_bits(bits, u32::MAX), 8, (1 << 63) - 1);
    assert!(!edge_64((1 << 34) + 4));
    assert!(edge_64((1 << 34) + 5));
    // the same edges with the reach `try_pow` reads, on this width's limbs
    #[cfg(target_pointer_width = "64")]
    let (base_bits, exps) = ([(1 << 34) + 4, (1 << 34) + 5], [u32::MAX; 2]);
    #[cfg(target_pointer_width = "32")]
    let (base_bits, exps) = ([5; 2], [u32::MAX - 8, u32::MAX - 7]);
    let at = |bits: u64, exp: u32| past_reach(least_power_bits(bits, exp), limb, reach);
    assert!(!at(base_bits[0], exps[0]));
    assert!(at(base_bits[1], exps[1]));
    let asked = |base: i128, exp: u32| {
        with_engine_grants(3, || {
            let refusal = Int::small(base).try_pow(exp).err();
            (refusal, engine_grants_left())
        })
    };
    // under the bound: the engine is asked for room
    let under: &[(i128, u32)] = if cfg!(target_pointer_width = "64") {
        &[(3, 100_000), (16, u32::MAX - 8), (16, u32::MAX)]
    } else {
        &[(3, 100_000), (16, u32::MAX - 8)]
    };
    for &(base, exp) in under {
        let (refusal, left) = asked(base, exp);
        assert!(refusal.is_some(), "{base}^{exp} past three grants");
        assert_eq!(left, 0, "{base}^{exp} refused before the engine was asked");
    }
    // past it on 32-bit pointers: refused by the bound, nothing asked
    #[cfg(target_pointer_width = "32")]
    for exp in [u32::MAX - 7, u32::MAX] {
        let refusal = Some(too_large());
        assert_eq!(asked(16, exp), (refusal, 3), "16^{exp}");
    }
}

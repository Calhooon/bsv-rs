//! #514, the design's step L1: the engine's own representation, its linear
//! operations, its byte forms and its texts, held by a seeded property test
//! to three other paths on every case: `num-bigint` (today's engine, the
//! oracle the conformance corpus judges), an ORACLE written here in its
//! plainest form (sign and magnitude over little-endian byte vectors,
//! schoolbook addition and subtraction, shifts bit by bit, decimal by
//! division by ten; sharing no code with either engine), and `BigNumber`'s
//! public operations (on `Int`). The operands are generated
//! at every byte length to 40 and one byte either side of each limb boundary
//! to 4 KiB, of five kinds (random bytes, every bit set, every bit set but
//! the lowest byte's `0x01`, a lone top bit, a lone low bit), each length
//! class's reach counted with a floor. Every function that allocates is
//! also run under an allocator ceiling: its answer is an `Err`, never a
//! panic or an abort.
#![cfg(test)]

use super::*;
use crate::primitives::BigNumber;
use num_bigint::{BigInt, Sign};

// ---------------------------------------------------------------------------
// The plain oracle: a sign and a little-endian magnitude, no zero byte on top
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Plain {
    negative: bool,
    mag: Vec<u8>,
}

impl Plain {
    fn new(negative: bool, mut mag: Vec<u8>) -> Self {
        while mag.last() == Some(&0) {
            mag.pop();
        }
        let negative = negative && !mag.is_empty();
        Self { negative, mag }
    }
}

fn p_cmp_mag(a: &[u8], b: &[u8]) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

fn p_add_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut carry = 0u16;
    for i in 0..a.len().max(b.len()) {
        let s = u16::from(*a.get(i).unwrap_or(&0)) + u16::from(*b.get(i).unwrap_or(&0)) + carry;
        out.push((s & 0xff) as u8);
        carry = s >> 8;
    }
    out.push(carry as u8);
    out
}

/// `a - b`, `a >= b`.
fn p_sub_mag(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut borrow = 0i16;
    for (i, &x) in a.iter().enumerate() {
        let mut d = i16::from(x) - i16::from(*b.get(i).unwrap_or(&0)) - borrow;
        borrow = i16::from(d < 0);
        if d < 0 {
            d += 256;
        }
        out.push(d as u8);
    }
    out
}

fn p_add(a: &Plain, b: &Plain) -> Plain {
    if a.negative == b.negative {
        return Plain::new(a.negative, p_add_mag(&a.mag, &b.mag));
    }
    match p_cmp_mag(&a.mag, &b.mag) {
        Ordering::Less => Plain::new(b.negative, p_sub_mag(&b.mag, &a.mag)),
        _ => Plain::new(a.negative, p_sub_mag(&a.mag, &b.mag)),
    }
}

fn p_neg(a: &Plain) -> Plain {
    Plain::new(!a.negative, a.mag.clone())
}

fn p_cmp(a: &Plain, b: &Plain) -> Ordering {
    match (a.negative, b.negative) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => p_cmp_mag(&a.mag, &b.mag),
        (true, true) => p_cmp_mag(&b.mag, &a.mag),
    }
}

fn p_bit(a: &[u8], i: usize) -> bool {
    a.get(i / 8).is_some_and(|byte| byte >> (i % 8) & 1 == 1)
}

fn p_bits(a: &[u8]) -> usize {
    (0..a.len() * 8)
        .rev()
        .find(|&i| p_bit(a, i))
        .map_or(0, |i| i + 1)
}

fn p_shl(a: &Plain, bits: usize) -> Plain {
    let width = p_bits(&a.mag);
    let mut out = vec![0u8; (width + bits).div_ceil(8) + 1];
    for i in 0..width {
        if p_bit(&a.mag, i) {
            out[(i + bits) / 8] |= 1 << ((i + bits) % 8);
        }
    }
    Plain::new(a.negative, out)
}

fn p_shr(a: &Plain, bits: usize) -> Plain {
    let width = p_bits(&a.mag);
    let mut out = vec![0u8; a.mag.len()];
    for i in bits..width {
        if p_bit(&a.mag, i) {
            out[(i - bits) / 8] |= 1 << ((i - bits) % 8);
        }
    }
    Plain::new(a.negative, out)
}

/// The decimal text by repeated division of the bytes by ten.
fn p_dec(a: &Plain) -> String {
    let mut mag = a.mag.clone();
    let mut digits = Vec::new();
    while !mag.is_empty() {
        let mut rem = 0u16;
        for byte in mag.iter_mut().rev() {
            let cur = (rem << 8) | u16::from(*byte);
            *byte = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
        while mag.last() == Some(&0) {
            mag.pop();
        }
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    if a.negative {
        digits.push(b'-');
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}

fn p_hex(a: &Plain) -> String {
    let big_endian: Vec<u8> = a.mag.iter().rev().copied().collect();
    let text = crate::primitives::to_hex(&big_endian);
    let trimmed = text.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

// ---------------------------------------------------------------------------
// The three other paths, read as a `Plain`
// ---------------------------------------------------------------------------

fn engine(a: &Plain) -> Large {
    let value = from_le_magnitude(&a.mag).unwrap();
    if a.negative {
        neg(value)
    } else {
        value
    }
}

fn of_engine(v: &Large) -> Plain {
    let bytes = magnitude_bytes(Operand::Large(v), false).unwrap();
    Plain::new(is_negative(v), bytes)
}

fn big(a: &Plain) -> BigInt {
    let sign = if a.negative { Sign::Minus } else { Sign::Plus };
    BigInt::from_bytes_le(sign, &a.mag)
}

fn of_big(v: &BigInt) -> Plain {
    let (sign, mag) = v.to_bytes_le();
    Plain::new(sign == Sign::Minus, mag)
}

fn bn(a: &Plain) -> BigNumber {
    let v = BigNumber::from_bytes_le(&a.mag);
    if a.negative {
        v.neg()
    } else {
        v
    }
}

fn of_bn(v: &BigNumber) -> Plain {
    Plain::new(v.is_negative(), v.abs().to_bytes_le_min())
}

// ---------------------------------------------------------------------------
// The generator
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The five kinds of operand.
const KINDS: usize = 5;

/// A magnitude of exactly `len` bytes (zero for 0) of kind `kind`.
fn magnitude(rng: &mut Rng, len: usize, kind: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let mut mag: Vec<u8> = match kind {
        0 => (0..len).map(|_| rng.next() as u8).collect(),
        1 => vec![0xff; len],
        // the shape of #378's witness: every bit but the lowest
        2 => {
            let mut m = vec![0xff; len];
            m[0] = 0xfe;
            m
        }
        3 => {
            let mut m = vec![0; len];
            m[len - 1] = 0x80;
            m
        }
        _ => {
            let mut m = vec![0; len];
            m[0] = 1;
            m[len - 1] |= 1;
            m
        }
    };
    if mag[len - 1] == 0 {
        mag[len - 1] = 1;
    }
    mag
}

/// Every byte length to 40, and one byte either side of each limb boundary
/// a power of two from 64 to 4096 bytes.
fn lengths() -> Vec<usize> {
    let mut lens: Vec<usize> = (0..=40).collect();
    for p in [64usize, 128, 256, 512, 1024, 2048, 4096] {
        lens.extend([p - LIMB_BYTES - 1, p - 1, p, p + 1, p + LIMB_BYTES + 1]);
    }
    lens
}

/// The length class of a byte length: 0, one limb, two limbs, a few limbs,
/// and every limb count from there by powers of two.
fn class(len: usize) -> usize {
    match len.div_ceil(LIMB_BYTES) {
        0 => 0,
        1 => 1,
        2 => 2,
        n => 64 - (n as u64).leading_zeros() as usize,
    }
}

// ---------------------------------------------------------------------------
// The property
// ---------------------------------------------------------------------------

/// One case: two operands, every linear operation through the four paths.
fn case(a: &Plain, b: &Plain, shift: usize) {
    let (ea, eb) = (engine(a), engine(b));
    let (big_a, big_b) = (big(a), big(b));
    let (na, nb) = (bn(a), bn(b));
    let ctx = || format!("a {a:?} b {b:?} shift {shift}");

    // the representation's reading and the oracles' agree on the operands
    assert_eq!(of_engine(&ea), *a, "{}", ctx());
    assert_eq!(to_bigint(&ea).unwrap(), big_a, "{}", ctx());
    assert_eq!(of_engine(&from_bigint(&big_a).unwrap()), *a, "{}", ctx());
    assert_eq!(bits(&ea), p_bits(&a.mag) as u64, "{}", ctx());
    assert_eq!(is_even(&ea), !p_bit(&a.mag, 0), "{}", ctx());
    assert_eq!(is_negative(&ea), a.negative, "{}", ctx());
    assert_eq!(
        to_i128(&ea),
        num_traits::ToPrimitive::to_i128(&big_a),
        "{}",
        ctx()
    );

    // compare
    let want = p_cmp(a, b);
    assert_eq!(cmp(&ea, &eb), want, "cmp {}", ctx());
    assert_eq!(big_a.cmp(&big_b), want, "cmp {}", ctx());
    assert_eq!(na.compare(&nb), want, "cmp {}", ctx());
    assert_eq!(ea == eb, want == Ordering::Equal, "eq {}", ctx());

    // add and subtract, in place on the owned operand
    for subtract in [false, true] {
        let want = if subtract {
            p_add(a, &p_neg(b))
        } else {
            p_add(a, b)
        };
        let e = add(ea.try_clone().unwrap(), Operand::Large(&eb), subtract).unwrap();
        assert_eq!(of_engine(&e), want, "add {subtract} {}", ctx());
        let g = if subtract {
            &big_a - &big_b
        } else {
            &big_a + &big_b
        };
        assert_eq!(of_big(&g), want, "add {subtract} {}", ctx());
        let n = if subtract { na.sub(&nb) } else { na.add(&nb) };
        assert_eq!(of_bn(&n), want, "add {subtract} {}", ctx());
        // the canonical form: equal values are held alike
        assert_eq!(e, engine(&want), "canonical {}", ctx());
    }

    // negate and absolute value, no copy
    assert_eq!(
        of_engine(&neg(ea.try_clone().unwrap())),
        p_neg(a),
        "{}",
        ctx()
    );
    assert_eq!(
        of_engine(&abs(ea.try_clone().unwrap())),
        Plain::new(false, a.mag.clone()),
        "{}",
        ctx()
    );

    // shifts of the magnitude, the sign kept
    let want = p_shl(a, shift);
    assert_eq!(
        of_engine(&shl(&ea, shift as u64).unwrap()),
        want,
        "shl {}",
        ctx()
    );
    assert_eq!(of_bn(&na.shl_bits(shift as u64)), want, "shl {}", ctx());
    let want = p_shr(a, shift);
    let e = shr_toward_zero(&ea, shift as u64).unwrap();
    assert_eq!(of_engine(&e), want, "shr {}", ctx());
    assert_eq!(
        of_bn(&na.shr_bits_toward_zero(shift as u64)),
        want,
        "shr {}",
        ctx()
    );
    let g = BigInt::from_biguint(big_a.sign(), big_a.magnitude() >> shift);
    assert_eq!(of_big(&g), want, "shr {}", ctx());

    // the byte forms: little-endian, big-endian, two's complement, script
    let le = magnitude_bytes(Operand::Large(&ea), false).unwrap();
    let be = magnitude_bytes(Operand::Large(&ea), true).unwrap();
    assert_eq!(le, big_a.magnitude().to_bytes_le(), "le {}", ctx());
    assert_eq!(be, big_a.magnitude().to_bytes_be(), "be {}", ctx());
    assert_eq!(
        of_engine(&from_be_magnitude(&be).unwrap()),
        Plain::new(false, a.mag.clone())
    );
    let signed = big_a.to_signed_bytes_be();
    assert_eq!(
        from_signed_be(&signed).unwrap(),
        ea,
        "signed {signed:02x?} {}",
        ctx()
    );
    let mut script = le.clone();
    if a.mag.is_empty() {
        script.clear();
    } else {
        if script.last().is_some_and(|top| top & 0x80 != 0) {
            script.push(0);
        }
        if a.negative {
            *script.last_mut().unwrap() |= 0x80;
        }
    }
    assert_eq!(from_script_bytes(&script).unwrap(), ea, "script {}", ctx());
    let mut written = Vec::with_capacity(script.len());
    write_magnitude(&ea, script.len(), &mut written);
    assert_eq!(written.len(), script.len());
    assert_eq!(
        &written[..le.len().min(written.len())],
        &le[..le.len().min(written.len())]
    );

    // the texts
    if a.mag.len() <= 512 {
        let want = p_dec(a);
        assert_eq!(to_dec_string(&ea).unwrap(), want, "dec {}", ctx());
        assert_eq!(big_a.to_string(), want, "dec {}", ctx());
        assert_eq!(na.to_dec_string(), want, "dec {}", ctx());
    }
    let want = p_hex(a);
    assert_eq!(magnitude_hex(&ea).unwrap(), want, "hex {}", ctx());
    assert_eq!(format!("{:x}", big_a.magnitude()), want, "hex {}", ctx());
}

#[test]
fn the_engines_linear_operations_answer_as_three_other_paths_514() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let lens = lengths();
    let mut reach = std::collections::BTreeMap::<usize, usize>::new();
    let mut cases = 0usize;
    for &la in &lens {
        for kind in 0..KINDS {
            // the other operand: the same length, one limb either side, or a
            // length drawn from the table
            let others = [
                la,
                la.saturating_sub(LIMB_BYTES),
                la + LIMB_BYTES,
                lens[rng.below(lens.len() as u64) as usize],
            ];
            for &lb in &others {
                let kb = rng.below(KINDS as u64) as usize;
                let mut a = Plain::new(rng.next() & 1 == 1, magnitude(&mut rng, la, kind));
                let b = Plain::new(rng.next() & 1 == 1, magnitude(&mut rng, lb, kb));
                // equal magnitudes of both signs reach the zero results
                if rng.below(8) == 0 {
                    a = Plain::new(!b.negative, b.mag.clone());
                }
                let shift = match rng.below(4) {
                    0 => 0,
                    1 => rng.below(u64::from(LIMB_BITS)) as usize,
                    2 => LIMB_BITS as usize * rng.below(4) as usize,
                    _ => rng.below(8 * (la as u64 + 2)) as usize,
                };
                case(&a, &b, shift);
                *reach.entry(class(la)).or_default() += 1;
                cases += 1;
            }
        }
    }
    // every length class reached, each with a floor
    for c in 0..=class(4096 + LIMB_BYTES + 1) {
        assert!(
            reach.get(&c).copied().unwrap_or(0) >= 20,
            "length class {c} reached {:?} times",
            reach.get(&c)
        );
    }
    assert!(cases >= 1_400, "{cases} cases");
}

/// The values on the edges of `i128` and of the small range, every one read
/// back through `to_i128` as `num-bigint` reads it.
#[test]
fn the_engine_reads_the_edges_of_i128_as_num_bigint_514() {
    let edges = [
        0i128,
        1,
        -1,
        i128::from(i64::MAX),
        i128::from(i64::MIN),
        i128::from(u64::MAX),
        -i128::from(u64::MAX),
        i128::MAX,
        -i128::MAX,
        i128::MIN,
    ];
    for v in edges {
        let e = from_i128(v).unwrap();
        assert_eq!(to_bigint(&e).unwrap(), BigInt::from(v), "{v}");
        assert_eq!(to_i128(&e), Some(v), "{v}");
    }
    let past = from_bigint(&(BigInt::from(1) << 127u32)).unwrap();
    assert_eq!(to_i128(&past), None);
    assert_eq!(to_i128(&neg(past)), Some(i128::MIN));
    let wide = from_bigint(&(BigInt::from(1) << 128u32)).unwrap();
    assert_eq!(to_i128(&wide), None);
    assert_eq!(to_i128(&neg(wide)), None);
}

/// Two's complement big-endian bytes at the sign edges, as `num-bigint`
/// reads them.
#[test]
fn signed_bytes_read_as_num_bigint_at_the_sign_edges_514() {
    let cases: [&[u8]; 9] = [
        &[],
        &[0x80],
        &[0xff],
        &[0x80, 0x00],
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[0x80, 0, 0, 0, 0, 0, 0, 0],
        &[0x80, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        &[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ];
    for bytes in cases {
        let e = from_signed_be(bytes).unwrap();
        assert_eq!(
            to_bigint(&e).unwrap(),
            BigInt::from_signed_bytes_be(bytes),
            "{bytes:02x?}"
        );
    }
}

/// The multiply and the divide are `num-bigint`'s, both signs.
#[test]
fn the_multiply_and_the_divide_are_num_bigints_514() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for len in [17usize, 33, 64, 200] {
        for _ in 0..8 {
            let a = Plain::new(rng.next() & 1 == 1, magnitude(&mut rng, len, 0));
            let b = Plain::new(rng.next() & 1 == 1, magnitude(&mut rng, len / 2 + 1, 0));
            let (big_a, big_b) = (big(&a), big(&b));
            assert_eq!(
                to_bigint(&mul(&engine(&a), &engine(&b)).unwrap()).unwrap(),
                &big_a * &big_b
            );
            assert_eq!(
                to_bigint(&div(engine(&a), engine(&b), Rungs::Every).unwrap()).unwrap(),
                &big_a / &big_b
            );
            assert_eq!(
                to_bigint(&rem(engine(&a), engine(&b), Rungs::Every).unwrap()).unwrap(),
                &big_a % &big_b
            );
        }
    }
}

/// Under an allocator ceiling every engine function that allocates answers
/// an `Err`: never a panic, never an abort, never a partial value.
#[test]
fn every_engine_reservation_refused_is_an_err_514() {
    let a = engine(&Plain::new(false, vec![0xff; 64]));
    let b = engine(&Plain::new(true, vec![0x7f; 80]));
    let bytes = vec![0x5a; 64];
    let short = engine(&Plain::new(false, vec![0x01; 24]));
    with_engine_ceiling(0, || {
        assert!(from_i128(i128::MAX).is_err());
        assert!(a.try_clone().is_err());
        assert!(add(Large::default(), Operand::Large(&a), false).is_err());
        // a shorter minuend: the difference written back into its buffer, grown
        assert!(add(short, Operand::Large(&a), true).is_err());
        assert!(shl(&a, 1).is_err());
        assert!(shl(&a, u64::MAX).is_err());
        assert!(shr_toward_zero(&a, 1).is_err());
        assert!(from_le_magnitude(&bytes).is_err());
        assert!(from_be_magnitude(&bytes).is_err());
        assert!(from_signed_be(&bytes).is_err());
        assert!(from_script_bytes(&bytes).is_err());
        assert!(magnitude_bytes(Operand::Large(&a), false).is_err());
        assert!(to_dec_string(&a).is_err());
        assert!(magnitude_hex(&a).is_err());
        assert!(to_bigint(&a).is_err());
        assert!(from_bigint(&BigInt::from(u128::MAX)).is_err());
        assert!(mul(&a, &b).is_err());
        // the longer by the shorter: a dividend below the divisor asks nothing
        assert!(div(b.clone(), a.clone(), Rungs::Every).is_err());
        assert!(rem(b.clone(), a.clone(), Rungs::Every).is_err());
    });
    // a sum that grows its operand's buffer asks for the room; one that does
    // not grow it asks nothing
    let room = (a.mag.len() + 1) * LIMB_BYTES - 1;
    with_engine_ceiling(room, || {
        let grown = add(a.try_clone().unwrap(), Operand::Large(&a), false);
        assert!(grown.is_err(), "{grown:?}");
    });
    // a reservation of exactly the ceiling is granted: a sum grown by one
    // limb, and an `i128`'s two limbs of 64 bits (four of 32)
    with_engine_ceiling(room + 1, || {
        let grown = add(a.try_clone().unwrap(), Operand::Large(&a), false);
        assert!(grown.is_ok(), "{grown:?}");
    });
    with_engine_ceiling(16, || assert!(from_i128(i128::MAX).is_ok()));
    let smaller = engine(&Plain::new(false, vec![0x01; 8]));
    let held = a.clone();
    with_engine_ceiling(0, || {
        assert!(add(held, Operand::Large(&smaller), true).is_ok());
        assert_ne!(neg(a.clone()), a);
        assert_eq!(abs(neg(a.clone())), a);
    });
}

/// The crossing to `num-bigint` reserves the magnitude's own bytes and no
/// more: under a ceiling of exactly those bytes it answers the value, a byte
/// below them it refuses.
#[test]
fn to_bigint_reserves_the_magnitude_bytes_alone_514() {
    let a = engine(&Plain::new(false, vec![0xa5; 64]));
    let room = a.mag.len() * LIMB_BYTES;
    with_engine_ceiling(room, || {
        let crossed = to_bigint(&a);
        assert_eq!(crossed, Ok(BigInt::from_bytes_le(Sign::Plus, &[0xa5; 64])));
    });
    with_engine_ceiling(room - 1, || assert!(to_bigint(&a).is_err()));
}

/// The decimal text's chunk room holds every chunk, for both limb widths
/// (`10^19` over 64-bit limbs, `10^9` over 32-bit ones), at every magnitude
/// length from 1 to 33,000 bits: the largest magnitude of `bits` bits,
/// `2^bits - 1`, has as many decimal digits as any of its length, and its
/// chunks are its digits over the chunk's digits, rounded up. The figure is
/// one function over `u64`, so both widths are held on every host.
#[test]
fn the_decimal_chunk_room_holds_every_chunk_at_both_limb_widths_514() {
    use num_bigint::BigUint;
    // The engine's own chunk on this target: its bits and its decimal digits.
    #[cfg(target_pointer_width = "64")]
    const CHUNK: (u32, usize) = (63, 19);
    #[cfg(target_pointer_width = "32")]
    const CHUNK: (u32, usize) = (29, 9);
    #[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
    compile_error!("the decimal chunk's width is pinned for 64-bit and 32-bit limbs alone");
    let widths = [
        (10_000_000_000_000_000_000u64.ilog2(), 19u64),
        (1_000_000_000u32.ilog2(), 9),
    ];
    assert_eq!(widths.map(|(chunk_bits, _)| chunk_bits), [63, 29]);
    for (chunk_bits, chunk_digits) in widths {
        let mut digits = 0u64;
        let mut ten_to_digits = BigUint::from(1u8);
        let mut largest = BigUint::from(0u8);
        for bits in 1..=33_000u64 {
            largest = (largest << 1u8) + 1u8;
            while largest >= ten_to_digits {
                digits += 1;
                ten_to_digits *= 10u8;
            }
            let chunks = digits.div_ceil(chunk_digits);
            assert!(
                chunks <= dec_chunk_room(bits, chunk_bits),
                "{bits} bits, chunks of {chunk_digits} digits: {chunks} chunks, room {}",
                dec_chunk_room(bits, chunk_bits)
            );
        }
    }
    // the engine's own width, at every length class: the room the text
    // reserves is the figure above over the chunk's bits of this target
    // (63 over 64-bit limbs, 29 over 32-bit ones), it holds every chunk
    // written, and the text asks three reservations alone (the copy, the
    // chunks, the text), so a room short of the chunks, which would grow in
    // the loop and ask a fourth, is refused (`CHUNK` above)
    let lengths = (1u64..=256).chain([
        511,
        512,
        513,
        1023,
        1024,
        1025,
        4095,
        4096,
        4097,
        4096 * 8 - 1,
        4096 * 8,
        4096 * 8 + 1,
    ]);
    for bits in lengths {
        let value = engine(&Plain::new(false, {
            let mut mag = vec![0xff; usize::try_from(bits.div_ceil(8)).unwrap()];
            if bits % 8 != 0 {
                *mag.last_mut().unwrap() = (1u8 << (bits % 8)) - 1;
            }
            mag
        }));
        let parts = with_engine_grants(2, || dec_chunks(&value));
        let parts = parts.unwrap_or_else(|e| panic!("{bits} bits: {e:?}"));
        assert_eq!(
            parts.capacity() as u64,
            bits / u64::from(CHUNK.0) + 1,
            "{bits} bits: the room reserved"
        );
        let text = with_engine_grants(3, || to_dec_string(&value));
        let text = text.unwrap_or_else(|e| panic!("{bits} bits: {e:?}"));
        assert_eq!(
            parts.len(),
            text.len().div_ceil(CHUNK.1),
            "{bits} bits: the chunks written"
        );
    }
}

/// `got` is `want` in exactly its own limbs, reserved and no more.
fn held_exactly(got: &Large, want: &BigInt, what: &str) {
    assert_eq!(to_bigint(got).unwrap(), *want, "{what}");
    let limbs = want.bits().div_ceil(u64::from(LIMB_BITS));
    assert_eq!(got.mag.len() as u64, limbs, "{what}");
    assert_eq!(got.mag.capacity(), got.mag.len(), "{what}");
}

/// A magnitude of two words is its exact value in exactly its own limbs,
/// reserved and no more: the buffer's capacity is the limbs its bits need,
/// at every width from none to 256 bits (every bit set, and a lone top bit);
/// and so is a sum or a product of two values of the small range that leaves
/// it, from one bit past `i128` to the largest product.
#[test]
fn a_magnitude_of_two_words_holds_exactly_its_limbs_at_every_width_514() {
    let word = |v: &BigInt, at: u32| u128::try_from((v >> (128 * at)) & BigInt::from(u128::MAX));
    for bits in 0..=256u32 {
        let ones = (BigInt::from(1) << bits) - 1;
        let top = (BigInt::from(1) << bits) >> 1;
        for v in [ones, top] {
            let words = [word(&v, 0).unwrap(), word(&v, 1).unwrap()];
            let got = from_words(false, words).unwrap();
            held_exactly(&got, &v, &format!("{bits} bits"));
        }
    }
    let edges = [
        i128::MAX,
        i128::MAX - 1,
        -i128::MAX,
        1 << 126,
        -(1 << 126),
        (1 << 64) + 3,
        -(1 << 64) - 5,
        1 << 63,
        3,
        -3,
    ];
    for a in edges {
        for b in edges {
            let (x, y) = (BigInt::from(a), BigInt::from(b));
            let cases = [
                (a.checked_mul(b), "*", &x * &y),
                (a.checked_add(b), "+", &x + &y),
                (a.checked_sub(b), "-", &x - &y),
            ];
            for (fits, op, want) in cases {
                if fits.is_some() {
                    continue;
                }
                let got = match op {
                    "*" => small_product(a, b),
                    _ => small_sum(a, b, op == "-"),
                };
                held_exactly(&got.unwrap(), &want, &format!("{a} {op} {b}"));
            }
        }
    }
}

/// A small value's magnitude, below `2^127`, is lent in the limbs of 128
/// bits: two limbs of 64 bits, four of 32. The figure is the target's, and
/// every value of the small range is lent whole in it (#514).
#[test]
fn a_small_values_magnitude_is_lent_in_128_bits_of_limbs_514() {
    #[cfg(target_pointer_width = "64")]
    let limbs = 2;
    #[cfg(target_pointer_width = "32")]
    let limbs = 4;
    assert_eq!(SMALL_LIMBS, limbs);
    for value in [i128::MAX, -i128::MAX, 1 << 126, (1 << 64) + 3, 1, -1] {
        let mut stack = [0; SMALL_LIMBS];
        let lent = Operand::Small(value).lent(&mut stack);
        let held = Large::from_parts(lent.negative, lent.mag.to_vec());
        assert_eq!(to_i128(&held), Some(value), "{value}");
    }
}

/// A small operand of zero is lent as no limbs and never negative, the one
/// form of zero the engine holds; a value of either sign is lent with its
/// sign. No answer shows the sign of a lent zero, so it is held here, at
/// the lending: a sum with a zero returns the other operand unread
/// (`add`'s early return), sets the sign only beside a magnitude
/// (`sum_of`'s `!long.is_empty()`) or takes the larger's (a zero is never
/// the larger), a product with a zero returns zero before it reads a sign
/// (`mul_on`), every result passes `Large::from_parts`, which clears the
/// sign of an empty magnitude, and a division of a small zero is answered
/// in the small form, never reaching the engine (#514).
#[test]
fn a_small_zero_is_lent_as_no_limbs_and_never_negative_514() {
    for (value, negative, limbs) in [
        (0, false, 0),
        (1, false, 1),
        (-1, true, 1),
        (i128::MIN + 1, true, SMALL_LIMBS),
    ] {
        let mut stack = [0; SMALL_LIMBS];
        let lent = Operand::Small(value).lent(&mut stack);
        assert_eq!(
            (lent.negative, lent.mag.len()),
            (negative, limbs),
            "{value}"
        );
    }
}

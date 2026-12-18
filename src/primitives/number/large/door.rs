//! The engine's own differential door (#514, the design's section 3.1, the
//! second fuzz target `fuzz_number_engine`): one input names an operation
//! and two magnitudes, the engine answers, and the door hands the operands
//! and the answer back as bytes, so the caller holds them to `num-bigint`
//! (`tests/support/number_oracle_514.rs`): no build of the
//! library names it. It reaches the multiply's thresholds and the divide's
//! (step L5: the recursive one and Newton's, the top rung past it on either
//! pointer width) directly, without the interpreter's opcode costs. NO PART
//! OF THE API: built only with `internal-test-doors`, for this repository's
//! tests and fuzz crate alone.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::div::DIV_NEWTON_THRESHOLD;
use super::{abs, add, div, mul, rem, Large, Limb, Operand, Rungs};

/// The longest operand the door builds, in limbs: past the transform's
/// threshold and several of its lengths, short enough for the oracle's
/// answer to be quick.
const DOOR_MAX_LIMBS: usize = 4096;

/// The longest operand a divide of the door builds, in limbs: three times
/// Newton's threshold and two, so a dividend holds a quotient of twice the
/// threshold and one limb over a divisor at it, and one at it over a divisor
/// of twice the threshold and one: every rung of the divide is reached, the
/// top one at each of its block shapes, on either pointer width.
const DOOR_DIV_MAX_LIMBS: usize = 3 * DIV_NEWTON_THRESHOLD + 2;

// a length is read from two bytes
const _: () = assert!(DOOR_DIV_MAX_LIMBS < 1 << 16);
const _: () = assert!(DOOR_DIV_MAX_LIMBS >= DOOR_MAX_LIMBS);

/// A small deterministic generator (xorshift), seeded by the input.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// An operand of `len` limbs of `kind` (taken modulo 4): random limbs from
/// `seed`, every limb all ones, #378's witness (every bit but the lowest), or
/// `pattern` repeated.
fn operand(len: usize, kind: u8, seed: u64, pattern: &[u8]) -> Vec<Limb> {
    let mut rng = Rng(seed | 1);
    let bytes = size_of::<Limb>();
    let mut out = Vec::new();
    for i in 0..len {
        let limb = match kind % 4 {
            0 => {
                let drawn = rng.next().to_le_bytes();
                (0..bytes).fold(0, |acc: Limb, k| {
                    acc | (Limb::from(drawn.get(k).copied().unwrap_or(0)) << (8 * k))
                })
            }
            1 => Limb::MAX,
            2 => {
                if i == 0 {
                    Limb::MAX - 1
                } else {
                    Limb::MAX
                }
            }
            _ => (0..bytes).fold(0, |acc: Limb, k| {
                let at = (i * bytes + k) % pattern.len().max(1);
                acc | (Limb::from(pattern.get(at).copied().unwrap_or(0xa5)) << (8 * k))
            }),
        };
        out.push(limb);
    }
    out
}

/// The form a door input runs.
#[derive(Debug, PartialEq, Eq)]
enum Form {
    /// The engine's multiply, its whole ladder.
    Ladder,
    /// The target's transform alone, its longest length the given log.
    Transform(u32),
    /// The 32-bit transform alone, its longest length the given log.
    Transform32(u32),
    /// The engine's divide and remainder of the left operand by the right.
    Divide,
    /// The same of `x y + |y| - 1` (the sign the left operand's) by `y`:
    /// the remainder the largest, each quotient limb the left operand's.
    DivideFull,
    /// The same of `x y` alone by `y`: no remainder, the quotient the left
    /// operand, the case where the top rung's estimate is one short.
    DivideExact,
}

/// What a door input names: its operation byte, the operands' lengths in
/// limbs, the two operands and the form.
struct Case {
    op: u8,
    la: usize,
    lb: usize,
    x: Large,
    y: Large,
    form: Form,
}

/// The case `input` names, `None` for a short input.
///
/// The input: byte 0 the operation (its low two bits: 0 the engine's multiply
/// `mul`, its whole ladder; 1 a square through `mul` of a value and its copy;
/// 2 the transform alone at its longest length; 3 the transform with its
/// longest length held at `2^(4 + (byte 0 >> 4) % 8)`, so the split above it
/// is reached; bits 2 and 3 the operands' signs; bit 7, for 2 and 3, the
/// 32-bit transform in place of the target's, its operands the same
/// magnitudes in 32-bit words, so a 64-bit host reaches both forms; bit 7,
/// for 0, the engine's divide and remainder of the left operand by the
/// right, and for 1 the same of `x y + |y| - 1` by `y` or, with bit 6, of
/// `x y` alone), bytes 1
/// and 2 the left operand's limbs and bytes 3 and 4 the right one's
/// (little-endian, taken modulo `DOOR_MAX_LIMBS + 1`, a divide's modulo
/// `DOOR_DIV_MAX_LIMBS + 1`), byte 5 the two
/// operands' kinds (low and high nibble: random, all ones, #378's witness,
/// the pattern), byte 6 the seed, the rest the pattern.
fn decode(input: &[u8]) -> Option<Case> {
    let [op, a0, a1, b0, b1, kinds, seed, pattern @ ..] = input else {
        return None;
    };
    let op = *op;
    let longest = if op & 0x82 == 0x80 {
        DOOR_DIV_MAX_LIMBS
    } else {
        DOOR_MAX_LIMBS
    };
    let la = usize::from(u16::from_le_bytes([*a0, *a1])) % (longest + 1);
    let lb = usize::from(u16::from_le_bytes([*b0, *b1])) % (longest + 1);
    let a = operand(la, kinds & 0x0f, u64::from(*seed), pattern);
    let b = operand(lb, kinds >> 4, (u64::from(*seed) << 8) + 0x77, pattern);
    let (na, nb) = (op & 4 != 0, op & 8 != 0);
    let x = Large::from_parts(na, a);
    let y = if op & 0x83 == 1 {
        Large::from_parts(nb, x.mag.clone())
    } else {
        Large::from_parts(nb, b)
    };
    let short_log = 4 + u32::from(op >> 4) % 8;
    let form = match (op & 3, op & 0x80 != 0) {
        (0 | 1, false) => Form::Ladder,
        (0, true) => Form::Divide,
        (1, true) if op & 0x40 != 0 => Form::DivideExact,
        (1, true) => Form::DivideFull,
        (2, false) => Form::Transform(super::transform::NTT_MAX_LOG),
        (_, false) => Form::Transform(short_log),
        (2, true) => Form::Transform32(super::ntt32::NTT_MAX_LOG),
        (_, true) => Form::Transform32(short_log),
    };
    Some(Case {
        op,
        la,
        lb,
        x,
        y,
        form,
    })
}

/// Runs the operation `input` names ([`decode`]) through the engine and
/// answers its values, each as [`door_bytes`] writes it: none for no case (a
/// short input, a zero divisor); the two operands and the product for a
/// multiply; the two operands, the dividend, the quotient and the remainder
/// for a divide, the dividend the left operand, or `x y + |y| - 1` of `x`'s
/// sign (bit 6 clear) or `x y` alone (bit 6 set) for a divide of code 1, each
/// built by the engine. An `Err` is the engine's refusal, named.
#[doc(hidden)]
pub fn number_engine_mul_for_test(input: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let Some(Case {
        op,
        la,
        lb,
        x,
        y,
        form,
    }) = decode(input)
    else {
        return Ok(Vec::new());
    };
    let refused = |e| format!("op {op}: {la} x {lb} limbs refused: {e}");
    let got = match form {
        Form::Divide => return divide(&x, &y, &x).map_err(refused),
        Form::DivideFull => {
            let d = full_dividend(&x, &y, true).map_err(refused)?;
            return divide(&x, &y, &d).map_err(refused);
        }
        Form::DivideExact => {
            let d = full_dividend(&x, &y, false).map_err(refused)?;
            return divide(&x, &y, &d).map_err(refused);
        }
        Form::Ladder => mul(&x, &y),
        Form::Transform(max_log) => transform(&x, &y, max_log),
        Form::Transform32(max_log) => transform_32(&x, &y, max_log),
    }
    .map_err(refused)?;
    Ok(vec![door_bytes(&x), door_bytes(&y), door_bytes(&got)])
}

/// A value as the door hands it: byte 0 its sign (1 negative, 0 not), then
/// its magnitude's limbs, little-endian, the lowest first.
fn door_bytes(value: &Large) -> Vec<u8> {
    let mut out = vec![u8::from(value.negative)];
    out.extend(value.mag.iter().flat_map(|limb| limb.to_le_bytes()));
    out
}

/// `x y + |y| - 1`, of `x`'s sign: a dividend whose remainder by `y` is the
/// largest, `|y| - 1`, each quotient limb `x`'s (`x y` alone where `y` is
/// zero, and where `largest` is not asked: no remainder), by the engine.
fn full_dividend(
    x: &Large,
    y: &Large,
    largest: bool,
) -> Result<Large, std::collections::TryReserveError> {
    let product = mul(x, y)?;
    if !largest || y.mag.is_empty() {
        return Ok(product);
    }
    let mut rest = add(abs(y.try_clone()?), Operand::Small(1), true)?;
    rest.negative = x.negative && !rest.mag.is_empty();
    add(product, Operand::Large(&rest), false)
}

/// The engine's quotient and remainder of `dividend` by `y`, the door's five
/// values; none for a zero divisor.
fn divide(
    x: &Large,
    y: &Large,
    dividend: &Large,
) -> Result<Vec<Vec<u8>>, std::collections::TryReserveError> {
    if y.mag.is_empty() {
        return Ok(Vec::new());
    }
    let q = div(dividend.try_clone()?, y.try_clone()?, Rungs::Every)?;
    let r = rem(dividend.try_clone()?, y.try_clone()?, Rungs::Every)?;
    Ok(vec![
        door_bytes(x),
        door_bytes(y),
        door_bytes(dividend),
        door_bytes(&q),
        door_bytes(&r),
    ])
}

/// The product by the transform alone, its longest length `max_log`.
fn transform(
    x: &Large,
    y: &Large,
    max_log: u32,
) -> Result<Large, std::collections::TryReserveError> {
    let mag = super::transform::mag_mul_ntt(&x.mag, &y.mag, max_log)?;
    Ok(Large::from_parts(x.negative != y.negative, mag))
}

/// The product by the 32-bit transform, its longest length `max_log`: the
/// operands' magnitudes read as 32-bit words and the product read back as
/// limbs, so the form is reached whatever the target's limb.
fn transform_32(
    x: &Large,
    y: &Large,
    max_log: u32,
) -> Result<Large, std::collections::TryReserveError> {
    // a limb's bytes, four to a word, the lowest first
    let words = |mag: &[Limb]| -> Vec<u32> {
        let mut out = Vec::new();
        let mut word = 0u32;
        for (i, byte) in mag.iter().flat_map(|l| l.to_le_bytes()).enumerate() {
            word |= u32::from(byte) << (8 * (i % 4));
            if i % 4 == 3 {
                out.push(word);
                word = 0;
            }
        }
        out
    };
    let product = super::ntt32::mag_mul_ntt(&words(&x.mag), &words(&y.mag), max_log)?;
    let bytes: Vec<u8> = product.iter().flat_map(|w| w.to_le_bytes()).collect();
    let width = size_of::<Limb>();
    let mag = bytes
        .chunks(width)
        .map(|c| {
            c.iter()
                .rev()
                .fold(0, |acc: Limb, &b| (acc << 8) | Limb::from(b))
        })
        .collect();
    Ok(Large::from_parts(x.negative != y.negative, mag))
}

#[cfg(test)]
#[path = "door_tests.rs"]
mod tests;

//! The engine's texts (#514, step L1): the decimal text by the quadratic
//! basecase (repeated division by the largest power of ten a limb holds,
//! Knuth, TAOCP vol. 2, 4.4, Method 1a; no divide-and-conquer rung: the
//! interpreter writes at most `NUMBER_TEXT_BYTES` of magnitude in decimal),
//! and the magnitude in hexadecimal; and the readers of both texts (step L7):
//! the digits judged first with no allocation, by `num-bigint`'s rule word
//! for word (a `_` between or after digits skipped, one leading `+` taken,
//! its two refusals in its words), then a hexadecimal text packed into limbs
//! and a decimal one folded in a limb's largest power of ten at a time. Every
//! buffer reserved first, through the engine's one fallible helper.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::mul::{high, low};
use super::{bits, reserve, text_with_room, too_large, with_room, Large, Limb, LIMB_BITS};
use std::collections::TryReserveError;
use std::fmt::Write;

/// The largest power of ten a limb holds, and its digits.
#[cfg(target_pointer_width = "64")]
const DEC_CHUNK: (Limb, usize) = (10_000_000_000_000_000_000, 19);
/// The largest power of ten a limb holds, and its digits.
#[cfg(target_pointer_width = "32")]
const DEC_CHUNK: (Limb, usize) = (1_000_000_000, 9);

/// The double-width word of a limb's division.
#[cfg(target_pointer_width = "64")]
type Wide = u128;
/// The double-width word of a limb's division.
#[cfg(target_pointer_width = "32")]
type Wide = u64;

// The chunk is the largest power of ten below the limb's range.
const _: () = assert!((DEC_CHUNK.0 as Wide) * 10 > Limb::MAX as Wide);

/// `mag /= divisor` in place, the remainder answered (`divisor` above zero).
fn div_limb_in_place(mag: &mut Vec<Limb>, divisor: Limb) -> Limb {
    let mut rem: Wide = 0;
    let d = Wide::from(divisor);
    for limb in mag.iter_mut().rev() {
        let cur = (rem << LIMB_BITS) + Wide::from(*limb);
        // below 2^LIMB_BITS: rem < divisor
        *limb = Limb::try_from(cur / d).unwrap_or(Limb::MAX);
        rem = cur % d;
    }
    while mag.last() == Some(&0) {
        mag.pop();
    }
    Limb::try_from(rem).unwrap_or(0)
}

/// The chunks a magnitude of `bits` bits divides into by a chunk of
/// `chunk_bits = floor(log2(chunk))`, at most: each division takes at least
/// that many bits off the magnitude (63 for `10^19` over 64-bit limbs, 29
/// for `10^9` over 32-bit ones), so at most `bits / chunk_bits + 1` chunks
/// are written. The same function for both limb widths, so the unit tests
/// hold the figure of each on any host.
pub(in crate::primitives::number) fn dec_chunk_room(bits: u64, chunk_bits: u32) -> u64 {
    bits / u64::from(chunk_bits.max(1)) + 1
}

/// The decimal text's chunks of `value`, the lowest first: its magnitude
/// divided by the largest power of ten a limb holds until nothing is left,
/// into a vector whose room, reserved before the first division, is
/// `dec_chunk_room` over the magnitude's bits by the chunk's
/// `floor(log2)`.
pub(in crate::primitives::number) fn dec_chunks(
    value: &Large,
) -> Result<Vec<Limb>, TryReserveError> {
    let (chunk, _) = DEC_CHUNK;
    let chunks = usize::try_from(dec_chunk_room(
        bits(value),
        chunk.checked_ilog2().unwrap_or(0),
    ))
    .map_err(|_| too_large())?;
    let mut rest = value.try_clone()?.mag;
    let mut parts: Vec<Limb> = with_room(chunks)?;
    while !rest.is_empty() {
        // the room above holds every chunk (`dec_chunk_room`), so this asks
        // nothing; it keeps the push off the infallible growth all the same
        reserve(&mut parts, 1)?;
        parts.push(div_limb_in_place(&mut rest, chunk));
    }
    Ok(parts)
}

/// The decimal text, its sign included (`0` for zero).
pub(in crate::primitives::number) fn to_dec_string(
    value: &Large,
) -> Result<String, TryReserveError> {
    let (_, digits) = DEC_CHUNK;
    let parts = dec_chunks(value)?;
    let mut text = text_with_room(parts.len().saturating_mul(digits).saturating_add(2))?;
    if value.negative {
        text.push('-');
    }
    let mut from_top = parts.iter().rev();
    // `write!` into a `String` whose room is reserved cannot fail or grow
    match from_top.next() {
        None => text.push('0'),
        Some(top) => {
            let _ = write!(text, "{top}");
        }
    }
    for part in from_top {
        let _ = write!(text, "{part:0digits$}");
    }
    Ok(text)
}

/// The magnitude in lower-case hexadecimal, no leading zero (`0` for zero).
pub(in crate::primitives::number) fn magnitude_hex(
    value: &Large,
) -> Result<String, TryReserveError> {
    let digits = usize::try_from(bits(value).div_ceil(4)).map_err(|_| too_large())?;
    let mut text = text_with_room(digits.max(1))?;
    let mut from_top = value.mag.iter().rev();
    let width = LIMB_BITS as usize / 4;
    match from_top.next() {
        None => text.push('0'),
        Some(top) => {
            let _ = write!(text, "{top:x}");
        }
    }
    for limb in from_top {
        let _ = write!(text, "{limb:0width$x}");
    }
    Ok(text)
}

// ----------------------------------------------------------------------------
// The readers (step L7)
// ----------------------------------------------------------------------------

/// Why a text is no number: `num-bigint`'s two refusals, each with its
/// words ([`words`](Self::words)), which `BigNumber::from_dec_str` writes
/// into its error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TextRefusal {
    /// No digit: the text, or what follows its sign, is empty.
    Empty,
    /// A character that is no digit of the radix, or a `_` before the first
    /// digit.
    InvalidDigit,
}

impl TextRefusal {
    /// The refusal in `num-bigint`'s words.
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::Empty => "cannot parse integer from empty string",
            Self::InvalidDigit => "invalid digit found in string",
        }
    }
}

/// The radix of a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::primitives::number) enum Radix {
    /// Ten.
    Dec,
    /// Sixteen, either case.
    Hex,
}

impl Radix {
    /// The radix as a digit's bound.
    fn base(self) -> u8 {
        match self {
            Self::Dec => 10,
            Self::Hex => 16,
        }
    }
}

/// A text judged to be a number: made by [`unsigned_digits`] and
/// [`signed_digits`] alone, so [`from_digits`] reads no text that was not
/// judged.
#[derive(PartialEq, Eq)]
pub(in crate::primitives::number) struct Digits<'a> {
    /// The digits, a `_` among them or after them.
    body: &'a str,
    /// How many digits `body` holds, at least one.
    count: usize,
    /// Their radix.
    radix: Radix,
    /// Whether a `-` stood before them.
    negative: bool,
}

/// The digits print as their length: a number's text can be a secret
/// scalar's (#1671).
impl core::fmt::Debug for Digits<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Digits")
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("count", &self.count)
            .field("radix", &self.radix)
            .field("negative", &self.negative)
            .finish()
    }
}

/// The value of a digit character of `radix`, `None` for any other byte (a
/// `_` among them).
fn digit(byte: u8, radix: Radix) -> Option<u8> {
    let value = match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'z' => byte - b'a' + 10,
        b'A'..=b'Z' => byte - b'A' + 10,
        _ => return None,
    };
    (value < radix.base()).then_some(value)
}

/// An unsigned text judged as `BigUint::from_str_radix` judges it: one
/// leading `+` is taken, what is left must not be empty nor open with `_`, and every byte is a digit of the radix or a `_`,
/// which is skipped. No allocation.
pub(in crate::primitives::number) fn unsigned_digits(
    text: &str,
    radix: Radix,
) -> Result<Digits<'_>, TextRefusal> {
    // a second `+` is refused as a digit below, as the first reader refuses
    // it by leaving both in place
    let body = text.strip_prefix('+').unwrap_or(text);
    if body.is_empty() {
        return Err(TextRefusal::Empty);
    }
    if body.starts_with('_') {
        return Err(TextRefusal::InvalidDigit);
    }
    let mut count = 0usize;
    for byte in body.bytes().filter(|byte| *byte != b'_') {
        if digit(byte, radix).is_none() {
            return Err(TextRefusal::InvalidDigit);
        }
        count += 1;
    }
    Ok(Digits {
        body,
        count,
        radix,
        negative: false,
    })
}

/// A signed text judged as `BigInt::from_str_radix` judges it: a leading `-`
/// is the sign, and is taken off the text unless a `+` follows it (so `-+5`
/// is refused by its `-`); the rest is [`unsigned_digits`]'s.
pub(in crate::primitives::number) fn signed_digits(
    text: &str,
    radix: Radix,
) -> Result<Digits<'_>, TextRefusal> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(tail) if tail.starts_with('+') => (true, text),
        Some(tail) => (true, tail),
        None => (false, text),
    };
    Ok(Digits {
        negative,
        ..unsigned_digits(rest, radix)?
    })
}

/// The limbs that hold `count` digits of a radix whose limb takes
/// `per_limb` of them, at most.
fn limb_room(count: usize, per_limb: usize) -> usize {
    count.div_ceil(per_limb.max(1))
}

/// `mag = mag * factor + addend` in place, a carry out pushed on top.
fn mul_add_limb(mag: &mut Vec<Limb>, factor: Limb, addend: Limb) -> Result<(), TryReserveError> {
    let mut carry = addend;
    let wide = Wide::from(factor);
    for limb in mag.iter_mut() {
        // at most (B - 1)^2 + (B - 1) = B (B - 1)
        let t = Wide::from(*limb) * wide + Wide::from(carry);
        *limb = low(t);
        carry = high(t);
    }
    if carry != 0 {
        // the room the reader reserved holds every limb (`limb_room`), so
        // this asks nothing; it keeps the push off the infallible growth
        reserve(mag, 1)?;
        mag.push(carry);
    }
    Ok(())
}

/// The value of a judged text, its limbs reserved before the first digit is
/// read: a hexadecimal text's digits packed from the last one up, a decimal
/// text's folded from the first one down, a limb's largest power of ten at a
/// time (quadratic in the text's length, as [`dec_chunks`] is in the
/// magnitude's). A `-` before a zero is zero.
pub(in crate::primitives::number) fn from_digits(
    digits: &Digits<'_>,
) -> Result<Large, TryReserveError> {
    let read = digits
        .body
        .bytes()
        .filter_map(|byte| digit(byte, digits.radix));
    let mag = match digits.radix {
        Radix::Hex => {
            let mut mag = with_room(limb_room(digits.count, LIMB_BITS as usize / 4))?;
            let (mut limb, mut shift): (Limb, u32) = (0, 0);
            for value in read.rev() {
                limb |= Limb::from(value) << shift;
                shift += 4;
                if shift == LIMB_BITS {
                    mag.push(limb);
                    (limb, shift) = (0, 0);
                }
            }
            if limb != 0 {
                mag.push(limb);
            }
            mag
        }
        Radix::Dec => {
            let (chunk, per_limb) = DEC_CHUNK;
            let mut mag = with_room(limb_room(digits.count, per_limb))?;
            // the first chunk takes the digits past a whole number of chunks
            let mut left = match digits.count % per_limb {
                0 => per_limb,
                short => short,
            };
            let mut part: Limb = 0;
            for value in read {
                // below the chunk: at most `per_limb` digits
                part = part * 10 + Limb::from(value);
                left -= 1;
                if left == 0 {
                    mul_add_limb(&mut mag, chunk, part)?;
                    (part, left) = (0, per_limb);
                }
            }
            mag
        }
    };
    Ok(Large::from_parts(digits.negative, mag))
}

#[cfg(test)]
#[path = "text_tests.rs"]
mod tests;

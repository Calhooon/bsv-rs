//! The engine's texts (#514, step L1): the decimal text by the quadratic
//! basecase (repeated division by the largest power of ten a limb holds,
//! Knuth, TAOCP vol. 2, 4.4, Method 1a; no divide-and-conquer rung: the
//! interpreter writes at most `NUMBER_TEXT_BYTES` of magnitude in decimal),
//! and the magnitude in hexadecimal. Every buffer reserved first, through
//! the engine's one fallible helper.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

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
        let cur = (rem << LIMB_BITS) | Wide::from(*limb);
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

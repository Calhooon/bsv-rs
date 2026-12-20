//! The engine's byte forms (#514, step L1): little-endian chunks of a limb's
//! width read into limbs and written out of them, every buffer reserved
//! first. The forms the crate reads and writes: a script number (the sign in
//! the top bit of the last byte), an unsigned magnitude in either byte order,
//! and big-endian two's complement.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{mag_bits, trim, with_room, Large, Limb, Operand, LIMB_BITS, LIMB_BYTES, SMALL_LIMBS};
use std::collections::TryReserveError;

/// A limb from up to `LIMB_BYTES` little-endian bytes.
fn limb_le(chunk: &[u8]) -> Limb {
    let mut buf = [0u8; LIMB_BYTES];
    for (slot, &byte) in buf.iter_mut().zip(chunk) {
        *slot = byte;
    }
    Limb::from_le_bytes(buf)
}

/// A limb from up to `LIMB_BYTES` big-endian bytes.
fn limb_be(chunk: &[u8]) -> Limb {
    let mut buf = [0u8; LIMB_BYTES];
    for (slot, &byte) in buf.iter_mut().zip(chunk.iter().rev()) {
        *slot = byte;
    }
    Limb::from_le_bytes(buf)
}

/// The limbs of a magnitude in either byte order, not yet trimmed.
fn limbs(bytes: &[u8], big_endian: bool) -> Result<Vec<Limb>, TryReserveError> {
    let mut mag = with_room(bytes.len().div_ceil(LIMB_BYTES))?;
    if big_endian {
        mag.extend(bytes.rchunks(LIMB_BYTES).map(limb_be));
    } else {
        mag.extend(bytes.chunks(LIMB_BYTES).map(limb_le));
    }
    Ok(mag)
}

/// An unsigned little-endian magnitude.
pub(in crate::primitives::number) fn from_le_magnitude(
    bytes: &[u8],
) -> Result<Large, TryReserveError> {
    Ok(Large::from_parts(false, limbs(bytes, false)?))
}

/// An unsigned big-endian magnitude.
pub(in crate::primitives::number) fn from_be_magnitude(
    bytes: &[u8],
) -> Result<Large, TryReserveError> {
    Ok(Large::from_parts(false, limbs(bytes, true)?))
}

/// A script number's bytes: the little-endian magnitude with the last byte's
/// top bit cleared, negative where that bit was set (the caller has judged
/// the encoding).
pub(in crate::primitives::number) fn from_script_bytes(
    bytes: &[u8],
) -> Result<Large, TryReserveError> {
    let Some(&last) = bytes.last() else {
        return Ok(Large::default());
    };
    let mut mag = limbs(bytes, false)?;
    let top = bytes.len() - 1;
    if let Some(limb) = mag.get_mut(top / LIMB_BYTES) {
        *limb &= !(1 << ((top % LIMB_BYTES) * 8 + 7));
    }
    Ok(Large::from_parts(last & 0x80 != 0, mag))
}

/// Big-endian bytes in two's complement, `BigInt::from_signed_bytes_be`'s
/// reading: negative where the first byte's top bit is set, its magnitude
/// the bytes' complement plus one.
pub(in crate::primitives::number) fn from_signed_be(
    bytes: &[u8],
) -> Result<Large, TryReserveError> {
    if bytes.first().is_none_or(|first| first & 0x80 == 0) {
        return from_be_magnitude(bytes);
    }
    let mut mag = limbs(bytes, true)?;
    // the complement within the bytes' own width, then one added
    let width_bits = bytes.len() % LIMB_BYTES * 8;
    let len = mag.len();
    for (i, limb) in mag.iter_mut().enumerate() {
        *limb = !*limb;
        if i + 1 == len && width_bits != 0 {
            *limb &= (1 << width_bits) - 1;
        }
    }
    // the add of one never carries out of the top limb: the first byte's top
    // bit is set, so the top limb's complement within the bytes' width is
    // below that width's every bit set, and the carry stops there at the most
    for limb in &mut mag {
        let (sum, overflow) = limb.overflowing_add(1);
        *limb = sum;
        if !overflow {
            break;
        }
    }
    trim(&mut mag);
    Ok(Large::from_parts(true, mag))
}

/// The magnitude's `len` little-endian bytes written into `bytes`, whose
/// capacity is already `len` (no allocation here), as `ScriptNum::to_bytes`
/// writes them.
pub(in crate::primitives::number) fn write_magnitude(
    value: &Large,
    len: usize,
    bytes: &mut Vec<u8>,
) {
    write_limbs(&value.mag, len, bytes);
}

/// A magnitude's `len` little-endian bytes, from its limbs, written into
/// `bytes`, whose capacity is already `len`.
fn write_limbs(mag: &[Limb], len: usize, bytes: &mut Vec<u8>) {
    let start = bytes.len();
    bytes.resize(start + len, 0);
    if let Some(out) = bytes.get_mut(start..) {
        for (chunk, limb) in out.chunks_mut(LIMB_BYTES).zip(mag) {
            for (slot, byte) in chunk.iter_mut().zip(limb.to_le_bytes()) {
                *slot = byte;
            }
        }
    }
}

/// The magnitude's bytes, big-endian or little-endian, no zero byte on top
/// (`[0]` for zero, as `BigUint::to_bytes_le` writes it): the output's one
/// reservation, a small value's limbs read from the stack.
pub(in crate::primitives::number) fn magnitude_bytes(
    value: Operand<'_>,
    big_endian: bool,
) -> Result<Vec<u8>, TryReserveError> {
    let mut room = [0; SMALL_LIMBS];
    let mag = value.lent(&mut room).mag;
    let bits = mag_bits(mag);
    let len = usize::try_from(bits.div_ceil(8))
        .map_err(|_| super::too_large())?
        .max(1);
    let mut bytes = with_room(len)?;
    write_limbs(mag, len, &mut bytes);
    if big_endian {
        bytes.reverse();
    }
    Ok(bytes)
}

// The limb's width in bits and bytes agree.
const _: () = assert!(LIMB_BITS as usize == LIMB_BYTES * 8);

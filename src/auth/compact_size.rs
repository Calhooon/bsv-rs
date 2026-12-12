//! The reference's canonical CompactSize read (`readVarIntNumStrict`,
//! ts-stack `packages/sdk/src/primitives/readVarIntNumStrict.ts`), shared by the
//! BRC-104 request reader (`transports::http::payload`), the authenticated
//! response reader (`clients::response`) and the BRC-52 certificate reader
//! (`certificates::certificate_binary`): the minimal form for the value, the
//! legacy `-1` sentinel only when `signed`, and a value past `2^53 - 1` refused
//! in the reference's words.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::Error;

/// The largest integer a JavaScript number holds exactly (`Number.MAX_SAFE_INTEGER`).
pub(crate) const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

/// Why a canonical CompactSize read did not yield a value.
pub(crate) enum Stop {
    /// Fewer bytes remained than the chosen form needs; the caller names its field.
    Truncated,
    /// A refusal whose words are the reference's, the same at every reader.
    Fault(Error),
}

fn fault(words: &str) -> Stop {
    Stop::Fault(Error::AuthError(words.into()))
}

/// Reads one canonical CompactSize from the front of `bytes`, returning the
/// value and the count of bytes it spans. A longer-than-needed form is
/// `non-canonical varInt`; the `-1` sentinel (`0xff` then eight `0xff`) reads as
/// `-1` only when `signed`, the reference's legacy length; a value past
/// `2^53 - 1` that is not that sentinel is refused.
pub(crate) fn read(bytes: &[u8], signed: bool) -> Result<(i64, usize), Stop> {
    let Some((&first, body)) = bytes.split_first() else {
        return Err(Stop::Truncated);
    };
    let (value, width) = match first {
        0xfd => (
            body.first_chunk()
                .copied()
                .map(u16::from_le_bytes)
                .map(u64::from),
            3,
        ),
        0xfe => (
            body.first_chunk()
                .copied()
                .map(u32::from_le_bytes)
                .map(u64::from),
            5,
        ),
        0xff => (body.first_chunk().copied().map(u64::from_le_bytes), 9),
        _ => return Ok((i64::from(first), 1)),
    };
    let Some(value) = value else {
        return Err(Stop::Truncated);
    };
    let canonical = match first {
        0xfd => value >= 0xfd,
        0xfe => value > 0xffff,
        _ => value > 0xffff_ffff,
    };
    if !canonical {
        return Err(fault("non-canonical varInt"));
    }
    if signed && value == u64::MAX {
        return Ok((-1, width));
    }
    if value > MAX_SAFE_INTEGER {
        return Err(fault(
            "number too large to retain precision - use readVarIntBn",
        ));
    }
    // `value <= MAX_SAFE_INTEGER < i64::MAX`, so this conversion never fails.
    i64::try_from(value)
        .map(|value| (value, width))
        .map_err(|_| fault("number too large to retain precision - use readVarIntBn"))
}

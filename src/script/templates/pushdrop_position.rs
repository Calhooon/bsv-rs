//! PushDrop's decode at the reference's default lock position (#537), and
//! the reference's words where that read refuses a token.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::PushDrop;
use crate::primitives::PublicKey;
use crate::script::{op, LockingScript};
use crate::{Error, Result};

impl PushDrop {
    /// `PushDrop.decode(script)` at its default position, `'before'`
    /// (`ts-stack@edf6e03` `PushDrop.ts:63-78`), as every call site of the
    /// identity, contacts, registry, kvstore, overlay and storage clients'
    /// counterparts passes it: the key is the first chunk and the other
    /// position is never tried, so a lock-after token is refused at the key
    /// read. [`PushDrop::decode`] still reads both positions. A key alone and
    /// a key without `OP_CHECKSIG` second are refused here, the canonical
    /// path: every caller's counterpart refuses them after its read, where
    /// [`PushDrop::decode`] reads them as the reference does (#618). The
    /// contacts manager reads with the reference's decode instead, so its
    /// own checks refuse them in its counterpart's words (#718).
    pub(crate) fn decode_before(script: &LockingScript) -> Result<Self> {
        // Bounded: a many-opcode token declines before it allocates.
        let chunks = script.as_script().chunks_checked()?;
        let [first, _, ..] = chunks.as_slice() else {
            return Err(Error::ScriptParseError(
                "Script too short for PushDrop".into(),
            ));
        };
        if first.data.is_none() {
            return Err(Error::ScriptParseError(
                "script.chunks[0].data must have value".into(),
            ));
        }
        Self::decode_lock_before(&chunks)
    }
}

/// `PublicKey.fromString`'s words (`ts-stack@edf6e03` `PublicKey.ts:49-51`,
/// `hex.ts:28-30`, `Point.ts:303-325`) for key text the reference refuses;
/// `None` where it accepts the key, so the caller keeps its own parse's
/// verdict and words.
#[cfg(any(feature = "kvstore", feature = "registry"))]
pub(crate) fn key_text_refusal(key: &str) -> Option<&'static str> {
    if !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Some("Invalid hex string");
    }
    if !matches!(key.len().div_ceil(2), 33 | 65) {
        return Some("Unknown point format");
    }
    // Bound the diagnostic's allocation, then pad as hex.ts:28-30 does.
    let bytes = if key.len().is_multiple_of(2) {
        crate::primitives::from_hex(key)
    } else {
        crate::primitives::from_hex(&format!("0{key}"))
    };
    bytes.ok().as_deref().and_then(point_message)
}

/// `Point.fromDER`'s words (`ts-stack@edf6e03` `Point.ts:303-325`) for key
/// bytes it refuses; `None` where the reference accepts the point, so the
/// caller keeps its native words. The acceptance is
/// `PublicKey::from_reference_der`, `PublicKey::from_hex`'s reading (#498).
pub(crate) fn point_message(bytes: &[u8]) -> Option<&'static str> {
    match (bytes.len(), bytes.first().copied(), bytes.last().copied()) {
        (65, Some(prefix @ (6 | 7)), Some(last)) if (prefix & 1) != (last & 1) => {
            return Some("Point string value is wrong length");
        }
        (33, Some(2 | 3), _) | (65, Some(4 | 6 | 7), _) => {}
        _ => return Some("Unknown point format"),
    }
    PublicKey::from_reference_der(bytes)
        .is_err()
        .then_some("Invalid point")
}

/// The words `decodeCanonicalPushDrop` (`PushDropValidation.ts:54-79`) with
/// `counts` as its field counts and `field_bytes` and `payload_bytes` as its
/// `maximumFieldBytes` and `maximumPayloadBytes` throws for a script this
/// crate's lock-before read refuses: the first chunk's read, then the key's
/// parse (`PushDrop.ts:73-77`), then the count of the fields it reads (until
/// the *next* chunk is a DROP, `:96-115`), each field's bound and the running
/// payload's (`PushDropValidation.ts:63-73`, before the envelope, #616), and
/// the envelope. `None` where the reference accepts a key this crate refuses,
/// and `None` where the chunks' header memory passes the decoders' default
/// ceiling: the caller then keeps the decoder's resource decline.
pub(crate) fn canonical_refusal(
    script: &LockingScript,
    counts: &[usize],
    field_bytes: usize,
    payload_bytes: usize,
) -> Option<&'static str> {
    // Bounded as the decoders are: after a decline in the resource class
    // this read declines too, and the caller keeps the decoder's error.
    let Ok(chunks) = script.as_script().chunks_checked() else {
        return None;
    };
    let Some(first) = chunks.first() else {
        return Some("Cannot read properties of undefined (reading 'data')");
    };
    let Some(key) = &first.data else {
        return Some("script.chunks[0].data must have value");
    };
    if PublicKey::from_bytes(key).is_err() {
        return point_message(key);
    }
    let mut fields = Vec::new();
    for (index, chunk) in chunks.iter().enumerate().skip(2) {
        fields.push(reference_field_len(chunk));
        if chunks
            .get(index + 1)
            .is_some_and(|chunk| matches!(chunk.op, op::OP_DROP | op::OP_2DROP))
        {
            break;
        }
    }
    if !counts.contains(&fields.len()) {
        return Some("Unexpected PushDrop token field count");
    }
    let mut payload = 0;
    for field in fields {
        if field > field_bytes {
            return Some("PushDrop token contains an oversized field");
        }
        payload += field;
        if payload > payload_bytes {
            return Some("PushDrop token payload is too large");
        }
    }
    Some("PushDrop token must use the canonical PushDrop envelope")
}

/// The length of the field `PushDrop.decode` reads from a chunk
/// (`PushDrop.ts:98-109`): its data, else one byte for `OP_0`, `OP_1NEGATE`
/// and the opcodes 80 to 96, else none.
fn reference_field_len(chunk: &crate::script::ScriptChunk) -> usize {
    match chunk.data.as_deref() {
        Some(data) if !data.is_empty() => data.len(),
        _ => usize::from(matches!(chunk.op, 0 | 0x4f | 80..=96)),
    }
}

/// A locking script of 2,100,000 `OP_NOP`s, more one-byte opcodes than the
/// decoders' default chunk ceiling native and on wasm32, written by this
/// crate's writer and read back from its bytes, so it holds no chunks yet:
/// the answer-token doors' resource tests read it (the key-value store's
/// and the storage downloader's, so it is built where one of them is).
#[cfg(test)]
#[cfg(any(feature = "kvstore", feature = "storage"))]
pub(crate) fn many_opcode_script() -> LockingScript {
    let mut written = crate::script::Script::new();
    for _ in 0..2_100_000 {
        written.write_opcode(op::OP_NOP);
    }
    LockingScript::from_binary(&written.to_binary()).unwrap()
}

#[cfg(test)]
#[path = "pushdrop_position_603_tests.rs"]
mod mutants_603_tests;

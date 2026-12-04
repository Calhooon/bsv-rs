//! The chunk-materialisation memory budget: the walk that charges one
//! `ScriptChunk`'s header (several times an opcode's own byte) against a
//! budget and refuses BEFORE the push that would exceed it, so a many-opcode
//! script's chunk-header memory is bounded by the budget in force. The push
//! DATA copied into the chunks is `try_reserve`d but NOT charged (it is ≤ the
//! input's own bytes, which the caller bounds), so a token whose single field
//! is large by rule still parses. `Script`'s doors route through
//! [`parse_chunks_within`]: the lazy accessors and the mutating doors with no
//! ceiling (they read the whole script), the bounded doors
//! (`chunks_within`, `chunks_checked`, `Script::chunks_bounded`) with a
//! ceiling, declining past it and never answering a shorter list.

use super::chunk::ScriptChunk;
use super::evaluation_error::{ScriptResource, ScriptResourceLimit};
use super::op::{
    OP_ENDIF, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_RETURN, OP_VERIF,
    OP_VERNOTIF,
};
use super::push_bounds::push_end;

/// The default ceiling on the chunk-HEADER memory a `Script` materialisation
/// may hold: `size_of::<ScriptChunk>()` per chunk (a 32-byte header native per
/// one-byte opcode), the larger part of the parse. Applied at the template
/// and token decoders, which DECLINE past it (a resource class never read as
/// invalid), and as the floor of a `Spend`'s chunk budget when the caller sets
/// a `memory_limit`. The infallible accessors apply no ceiling. `Spend`
/// construction with no `memory_limit` is uncapped (as the default mode's
/// stack budget is uncapped). The charge counts chunks; the vector's capacity
/// grows by doubling, so the memory held may reach twice the charged figure.
/// 32 MB of headers
/// is ~1,000,000 chunks native / ~2,000,000 wasm, far above the largest canonical
/// policy script (500 KB, so ≤500,000 chunks) or token (≤6 fields).
pub(crate) const DEFAULT_CHUNK_HEADER_LIMIT: usize = 32_000_000;

/// Charges one chunk's header (`unit` bytes) against `budget` and reserves the
/// slot, refused BEFORE the push: `Some(limit)` when the charge would exceed
/// the budget or the reservation fails (rule 5: every refusal before the
/// allocation it would need).
fn reserve_chunk(
    chunks: &mut Vec<ScriptChunk>,
    header_mem: &mut usize,
    unit: usize,
    budget: usize,
) -> Option<ScriptResourceLimit> {
    *header_mem = header_mem.saturating_add(unit);
    if *header_mem > budget || chunks.try_reserve(1).is_err() {
        return Some(ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: budget as u64,
            attempted: *header_mem as u64,
            work_spent: None,
        });
    }
    None
}

/// Copies a push's data fallibly (`try_reserve_exact`): the data is ≤ the
/// input's own bytes and NOT charged against the chunk-header budget, but a
/// genuine allocator refusal is a stop, not a panic. On such a refusal,
/// `attempted` is the header memory charged plus the data's length, the bytes
/// the walk asked for.
fn copy_push_data(
    src: &[u8],
    budget: usize,
    header_mem: usize,
) -> Result<Vec<u8>, ScriptResourceLimit> {
    let mut data = Vec::new();
    data.try_reserve_exact(src.len())
        .map_err(|_| ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: budget as u64,
            attempted: (header_mem as u64).saturating_add(src.len() as u64),
            work_spent: None,
        })?;
    data.extend_from_slice(src);
    Ok(data)
}

/// The chunk walk ([`super::Script::parse_chunks`]'s core), charging
/// `size_of::<ScriptChunk>()` of header memory per chunk against `header_budget`
/// and refusing BEFORE the push that would exceed it. `fold` is the reference's
/// `#parseChunks` fold of a top-level `OP_RETURN` (`Script.ts:608-611`), off
/// for the node's `GetOp`. Returns the chunks parsed and `Some` when it stopped
/// early: the bounded doors (`chunks_within`) turn it into a decline and drop
/// the partial walk; with no ceiling (`usize::MAX`) only an allocator refusal
/// stops it, which the accessors treat as the allocation failure it is.
pub(crate) fn parse_chunks_within(
    bytes: &[u8],
    fold: bool,
    header_budget: usize,
) -> (Vec<ScriptChunk>, Option<ScriptResourceLimit>) {
    let unit = core::mem::size_of::<ScriptChunk>();
    let mut chunks: Vec<ScriptChunk> = Vec::new();
    let mut header_mem: usize = 0;
    let length = bytes.len();
    let mut pos = 0;
    let mut in_conditional_block = 0i32;

    while pos < length {
        let op = bytes[pos];
        pos += 1;

        // Handle OP_RETURN outside conditional blocks
        if fold && op == OP_RETURN && in_conditional_block == 0 {
            if let Some(limit) = reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget) {
                return (chunks, Some(limit));
            }
            let data = if pos < length {
                match copy_push_data(&bytes[pos..], header_budget, header_mem) {
                    Ok(data) => Some(data),
                    Err(limit) => return (chunks, Some(limit)),
                }
            } else {
                None
            };
            chunks.push(ScriptChunk::new(op, data));
            break;
        }

        // Track conditional blocks
        if op == OP_IF || op == OP_NOTIF || op == OP_VERIF || op == OP_VERNOTIF {
            in_conditional_block += 1;
        } else if op == OP_ENDIF {
            in_conditional_block -= 1;
        }

        // Handle push operations
        if op > 0 && op < OP_PUSHDATA1 {
            let len = op as usize;
            let end = push_end(length, pos, len);
            if let Some(limit) = reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget) {
                return (chunks, Some(limit));
            }
            let data = match copy_push_data(&bytes[pos..end], header_budget, header_mem) {
                Ok(data) => data,
                Err(limit) => return (chunks, Some(limit)),
            };
            chunks.push(ScriptChunk::new(op, Some(data)));
            pos = end;
        } else if op == OP_PUSHDATA1 {
            let len = if pos < length { bytes[pos] as usize } else { 0 };
            // .min(length): a bare trailing 0x4c (truncated PUSHDATA1)
            // previously advanced pos past the buffer and PANICKED on the
            // start>end slice below; truncated script bytes must never panic
            // (conformance regression script-012; PUSHDATA2/4 arms already
            // clamp).
            pos = (pos + 1).min(length);
            let end = push_end(length, pos, len);
            if let Some(limit) = reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget) {
                return (chunks, Some(limit));
            }
            let data = match copy_push_data(&bytes[pos..end], header_budget, header_mem) {
                Ok(data) => data,
                Err(limit) => return (chunks, Some(limit)),
            };
            chunks.push(ScriptChunk::new(op, Some(data)));
            pos = end;
        } else if op == OP_PUSHDATA2 {
            let b0 = if pos < length { bytes[pos] as usize } else { 0 };
            let b1 = if pos + 1 < length {
                bytes[pos + 1] as usize
            } else {
                0
            };
            let len = b0 | (b1 << 8);
            pos = (pos + 2).min(length);
            let end = push_end(length, pos, len);
            if let Some(limit) = reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget) {
                return (chunks, Some(limit));
            }
            let data = match copy_push_data(&bytes[pos..end], header_budget, header_mem) {
                Ok(data) => data,
                Err(limit) => return (chunks, Some(limit)),
            };
            chunks.push(ScriptChunk::new(op, Some(data)));
            pos = end;
        } else if op == OP_PUSHDATA4 {
            let b0 = if pos < length {
                u32::from(bytes[pos])
            } else {
                0
            };
            let b1 = if pos + 1 < length {
                u32::from(bytes[pos + 1])
            } else {
                0
            };
            let b2 = if pos + 2 < length {
                u32::from(bytes[pos + 2])
            } else {
                0
            };
            let b3 = if pos + 3 < length {
                u32::from(bytes[pos + 3])
            } else {
                0
            };
            let len = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) as usize;
            pos = (pos + 4).min(length);
            let end = push_end(length, pos, len);
            if let Some(limit) = reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget) {
                return (chunks, Some(limit));
            }
            let data = match copy_push_data(&bytes[pos..end], header_budget, header_mem) {
                Ok(data) => data,
                Err(limit) => return (chunks, Some(limit)),
            };
            chunks.push(ScriptChunk::new(op, Some(data)));
            pos = end;
        } else {
            if let Some(limit) = reserve_chunk(&mut chunks, &mut header_mem, unit, header_budget) {
                return (chunks, Some(limit));
            }
            chunks.push(ScriptChunk::new_opcode(op));
        }
    }

    (chunks, None)
}

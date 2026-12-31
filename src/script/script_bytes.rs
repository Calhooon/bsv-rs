//! The chunk writer and the truncated-push scan over a [`Script`]'s bytes, the two free functions moved from `script.rs` (#1187).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{Script, ScriptChunk};
use crate::script::cursor::next_op;
use crate::script::op::*;

/// Serializes chunks to raw bytes, as the reference's `#writeChunkData` writes them
/// (`Script.ts:539-562`).
#[allow(
    clippy::cast_possible_truncation,
    reason = "push length narrowed by prefix"
)]
pub(super) fn serialize_chunks(chunks: &[ScriptChunk]) -> Vec<u8> {
    let total_length = Script::compute_serialized_length(chunks);
    let mut bytes = Vec::with_capacity(total_length);

    for chunk in chunks {
        bytes.push(chunk.op);

        if let Some(ref data) = chunk.data {
            if chunk.op == OP_RETURN {
                bytes.extend_from_slice(data);
                break;
            }

            if chunk.op < OP_PUSHDATA1 {
                bytes.extend_from_slice(data);
            } else if chunk.op == OP_PUSHDATA1 {
                bytes.push(data.len() as u8);
                bytes.extend_from_slice(data);
            } else if chunk.op == OP_PUSHDATA2 {
                let len = data.len() as u16;
                bytes.push((len & 0xff) as u8);
                bytes.push(((len >> 8) & 0xff) as u8);
                bytes.extend_from_slice(data);
            } else if chunk.op == OP_PUSHDATA4 {
                let len = data.len() as u32;
                bytes.push((len & 0xff) as u8);
                bytes.push(((len >> 8) & 0xff) as u8);
                bytes.push(((len >> 16) & 0xff) as u8);
                bytes.push(((len >> 24) & 0xff) as u8);
                bytes.extend_from_slice(data);
            }
        }
    }

    bytes
}

/// The index of the earliest truncated push in `bytes`: the instruction the
/// cursor flags (`cursor::next_op`, the one walk `Script::parse_chunks` stands
/// on too, #601 step 6), so the index names the same chunk. A truncated push
/// ends the walk, and so does a top-level `OP_RETURN`, whose rest is data.
pub(super) fn truncated_push_index(bytes: &[u8]) -> Option<usize> {
    let mut pos = 0;
    let mut depth = 0i64;
    let mut index = 0usize;
    while let Some(op) = next_op(bytes, pos, &mut depth) {
        if op.truncated {
            return Some(index);
        }
        pos = op.next;
        index += 1;
    }
    None
}

/// What a scan of a script's held chunks found about its truncated push,
/// without building the chunks' serialization.
pub(super) enum HeldTruncation {
    /// The chunks hold no truncated push: each serializes to one aligned
    /// instruction, or the walk ends at a top-level or empty `OP_RETURN`
    /// before any chunk whose serialization the scan cannot place. The answer
    /// `truncated_push_index` of the serialization would give is `None`.
    Complete,
    /// A chunk whose serialization does not re-parse to its own instruction
    /// boundary (a direct push holding other than its opcode's byte count, an
    /// `OP_0` or an `OP_PUSHDATA1/2/4` the writer spills across, or a
    /// data-carrying `OP_RETURN` below the top level, whose write stops the
    /// list mid-way): the scan cannot place the serialization's instructions
    /// from the chunks, and the caller reads the bytes.
    NeedsBytes,
}

/// Whether [`truncated_push_index`] of [`serialize_chunks`] of `chunks` is
/// `None`, read from the chunks with no serialization for the lists whose
/// chunks each serialize to a single aligned instruction,
/// [`HeldTruncation::NeedsBytes`] for the rest. When
/// [`HeldTruncation::Complete`], `truncated_push_index(&serialize_chunks(chunks))`
/// is `None` for every list (`script_bytes_tests.rs`); the walk mirrors
/// `cursor::read_op` with its fold on (the lexical conditional depth, the
/// top-level `OP_RETURN` taking the rest), so a chunk-held script's bytes are
/// read without being built beside its chunks.
pub(super) fn truncated_push_in_held_chunks(chunks: &[ScriptChunk]) -> HeldTruncation {
    let mut depth = 0i64;
    for chunk in chunks {
        let op = chunk.op;
        let has_data = chunk.data.is_some();
        let data_len = chunk.data.as_ref().map_or(0, Vec::len);

        // The six conditional opcodes carry no push and move the lexical depth
        // (the four openers up, `OP_ELSE` nothing, `OP_ENDIF` down, no floor),
        // as `read_op`'s range test does.
        if (OP_IF..=OP_ENDIF).contains(&op) {
            if op <= OP_VERNOTIF {
                depth += 1;
            } else if op == OP_ENDIF {
                depth -= 1;
            }
            continue;
        }

        if op == OP_RETURN {
            // `serialize_chunks` writes an `OP_RETURN`'s data then stops the
            // whole list. At the top level (or with no data to write) the walk
            // ends here with no push after it; a data-carrying one below the
            // top level drops the rest, which the bytes must re-read.
            if has_data {
                if depth == 0 || data_len == 0 {
                    return HeldTruncation::Complete;
                }
                return HeldTruncation::NeedsBytes;
            }
            if depth == 0 {
                return HeldTruncation::Complete;
            }
            continue;
        }

        if op != 0 && op < OP_PUSHDATA1 {
            // A direct push serializes to one aligned instruction only when it
            // holds exactly its opcode's byte count; fewer or more bytes shift
            // the next chunk's boundary, so the bytes decide.
            if has_data && data_len == op as usize {
                continue;
            }
            return HeldTruncation::NeedsBytes;
        }

        if op == OP_PUSHDATA1 || op == OP_PUSHDATA2 || op == OP_PUSHDATA4 {
            let field_max: usize = match op {
                OP_PUSHDATA1 => 0xff,
                OP_PUSHDATA2 => 0xffff,
                _ => 0xffff_ffff,
            };
            // A whole `OP_PUSHDATA*` writes its width-sized length then its
            // data; no data, or more than the length field holds, re-parses
            // across the boundary.
            if has_data && data_len <= field_max {
                continue;
            }
            return HeldTruncation::NeedsBytes;
        }

        if op == 0 && data_len != 0 {
            // `OP_0` carrying bytes: `serialize_chunks` spills them after the
            // opcode (`op < OP_PUSHDATA1`), so the bytes re-parse them.
            return HeldTruncation::NeedsBytes;
        }
        // Every other opcode (`OP_0` with no data, `OP_1NEGATE`, `OP_1..=OP_16`
        // and the non-push opcodes, whose data `serialize_chunks` drops) writes
        // one aligned byte and carries no push.
    }
    HeldTruncation::Complete
}

#[cfg(test)]
#[path = "script_bytes_tests.rs"]
mod script_bytes_tests;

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

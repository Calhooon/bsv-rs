//! The chunk writer and the truncated-push scan over a [`Script`]'s bytes, the two free functions moved from `script.rs` (#1187).

use super::{push_end, push_overflows, Script, ScriptChunk};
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

    for chunk in chunks.iter() {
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

/// The index of the first truncated push in `bytes`, walking exactly as
/// `Script::parse_chunks` walks (the same top-level `OP_RETURN` rule, the same
/// conditional tracking), so the index names the same chunk.
pub(super) fn truncated_push_index(bytes: &[u8]) -> Option<usize> {
    let length = bytes.len();
    let mut pos = 0;
    let mut index = 0usize;
    let mut in_conditional_block = 0i32;
    while pos < length {
        let op = bytes[pos];
        pos += 1;
        if op == OP_RETURN && in_conditional_block == 0 {
            return None;
        }
        if op == OP_IF || op == OP_NOTIF || op == OP_VERIF || op == OP_VERNOTIF {
            in_conditional_block += 1;
        } else if op == OP_ENDIF {
            in_conditional_block -= 1;
        }
        let declared: Option<usize> = if op > 0 && op < OP_PUSHDATA1 {
            Some(op as usize)
        } else if op == OP_PUSHDATA1 {
            if push_overflows(length, pos, 1) {
                return Some(index);
            }
            let n = bytes[pos] as usize;
            pos += 1;
            Some(n)
        } else if op == OP_PUSHDATA2 {
            if push_overflows(length, pos, 2) {
                return Some(index);
            }
            let n = bytes[pos] as usize | ((bytes[pos + 1] as usize) << 8);
            pos += 2;
            Some(n)
        } else if op == OP_PUSHDATA4 {
            if push_overflows(length, pos, 4) {
                return Some(index);
            }
            let n = bytes[pos] as usize
                | ((bytes[pos + 1] as usize) << 8)
                | ((bytes[pos + 2] as usize) << 16)
                | ((bytes[pos + 3] as usize) << 24);
            pos += 4;
            Some(n)
        } else {
            None
        };
        if let Some(n) = declared {
            if push_overflows(length, pos, n) {
                return Some(index);
            }
            pos = push_end(length, pos, n);
        }
        index += 1;
    }
    None
}

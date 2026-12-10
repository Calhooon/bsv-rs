//! The chunk parse and the truncated-push index as they stood before #601
//! step 6, kept arm for arm as an oracle that shares no code with the crate:
//! `oracle_parse` is `parse_chunks_within` and `oracle_truncated` is
//! `truncated_push_index` at `5b3fddd41`, each its own walk over the bytes.
//! What is not kept: a chunk is a pair of its opcode and its bytes (not
//! `ScriptChunk`), the opcodes are plain constants, the push arithmetic is a
//! plain clamp, and the allocator's refusals (a reservation the old walk could
//! decline) are left out, so the oracle never answers that decline. Read by
//! `tests/script_parse_on_cursor_601.rs` and by the fuzz target
//! `fuzz_script_parse_before`, which hold the shipped parse (the cursor's
//! since step 6) to it.
#![allow(dead_code)]

pub(crate) const OP_PUSHDATA1: u8 = 0x4c;
pub(crate) const OP_PUSHDATA2: u8 = 0x4d;
pub(crate) const OP_PUSHDATA4: u8 = 0x4e;
pub(crate) const OP_IF: u8 = 0x63;
pub(crate) const OP_NOTIF: u8 = 0x64;
pub(crate) const OP_VERIF: u8 = 0x65;
pub(crate) const OP_VERNOTIF: u8 = 0x66;
pub(crate) const OP_ENDIF: u8 = 0x68;
pub(crate) const OP_RETURN: u8 = 0x6a;

/// One chunk as the parse yields it.
pub(crate) type OpData = (u8, Option<Vec<u8>>);

/// A decline's figures: the budget and the header memory asked for.
pub(crate) type Decline = (u64, u64);

/// The end of a push of `len` bytes at `pos`, clamped to the script.
pub(crate) fn clamp(length: usize, pos: usize, len: usize) -> usize {
    pos.saturating_add(len).min(length)
}

/// The chunk walk as it stood before #601 step 6 (`parse_chunks_within` in
/// `src/script/chunk_budget.rs` at `5b3fddd41`), arm for arm: the chunks
/// parsed, and the decline when a chunk's header would cross `budget`
/// (`unit` bytes a chunk, charged before the chunk is built).
pub(crate) fn oracle_parse(
    bytes: &[u8],
    fold: bool,
    budget: usize,
    unit: usize,
) -> (Vec<OpData>, Option<Decline>) {
    let mut chunks: Vec<OpData> = Vec::new();
    let mut header_mem: usize = 0;
    let length = bytes.len();
    let mut pos = 0;
    let mut in_conditional_block = 0i32;
    macro_rules! reserve {
        () => {
            header_mem = header_mem.saturating_add(unit);
            if header_mem > budget {
                return (chunks, Some((budget as u64, header_mem as u64)));
            }
        };
    }

    while pos < length {
        let op = bytes[pos];
        pos += 1;

        if fold && op == OP_RETURN && in_conditional_block == 0 {
            reserve!();
            let data = if pos < length {
                Some(bytes[pos..].to_vec())
            } else {
                None
            };
            chunks.push((op, data));
            break;
        }

        if op == OP_IF || op == OP_NOTIF || op == OP_VERIF || op == OP_VERNOTIF {
            in_conditional_block += 1;
        } else if op == OP_ENDIF {
            in_conditional_block -= 1;
        }

        if op > 0 && op < OP_PUSHDATA1 {
            let len = op as usize;
            let end = clamp(length, pos, len);
            reserve!();
            chunks.push((op, Some(bytes[pos..end].to_vec())));
            pos = end;
        } else if op == OP_PUSHDATA1 {
            let len = if pos < length { bytes[pos] as usize } else { 0 };
            pos = (pos + 1).min(length);
            let end = clamp(length, pos, len);
            reserve!();
            chunks.push((op, Some(bytes[pos..end].to_vec())));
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
            let end = clamp(length, pos, len);
            reserve!();
            chunks.push((op, Some(bytes[pos..end].to_vec())));
            pos = end;
        } else if op == OP_PUSHDATA4 {
            let byte = |i: usize| -> u32 {
                if pos + i < length {
                    u32::from(bytes[pos + i])
                } else {
                    0
                }
            };
            let len = (byte(0) | (byte(1) << 8) | (byte(2) << 16) | (byte(3) << 24)) as usize;
            pos = (pos + 4).min(length);
            let end = clamp(length, pos, len);
            reserve!();
            chunks.push((op, Some(bytes[pos..end].to_vec())));
            pos = end;
        } else {
            reserve!();
            chunks.push((op, None));
        }
    }

    (chunks, None)
}

/// `truncated_push_index` as it stood before #601 step 6 (`src/script/script.rs`
/// at `5b3fddd41`), arm for arm.
pub(crate) fn oracle_truncated(bytes: &[u8]) -> Option<usize> {
    let length = bytes.len();
    let overflows = |pos: usize, declared: usize| declared > length.saturating_sub(pos);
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
            if overflows(pos, 1) {
                return Some(index);
            }
            let n = bytes[pos] as usize;
            pos += 1;
            Some(n)
        } else if op == OP_PUSHDATA2 {
            if overflows(pos, 2) {
                return Some(index);
            }
            let n = bytes[pos] as usize | ((bytes[pos + 1] as usize) << 8);
            pos += 2;
            Some(n)
        } else if op == OP_PUSHDATA4 {
            if overflows(pos, 4) {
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
            if overflows(pos, n) {
                return Some(index);
            }
            pos = clamp(length, pos, n);
        }
        index += 1;
    }
    None
}

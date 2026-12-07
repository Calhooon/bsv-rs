//! A crate-private cursor that reads a script's instructions in place.
//!
//! Step 1 of #601 (`docs/a8/design-601-read-in-place.md`), behind the unstable
//! `a8-read-in-place` feature. This module is PURELY ADDITIVE: nothing on the
//! verify path reads it yet (the interpreter is wired onto it at step 3), so its
//! functions are exercised only by the equivalence property below until then.
//! With the feature off the module is not compiled: nothing it adds is in the
//! default build.
//!
//! `next_op` walks as the chunk parse walks (`chunk_budget::parse_chunks_within`
//! with its `OP_RETURN` fold on, the reference's `#parseChunks`): the node's
//! `GetOp` (bitcoin-sv v1.2.3 `6504a3aff`, `src/script/script.h:140-198`) for the
//! instruction boundaries, with this crate's two existing readings kept: the
//! lexical IF depth with no floor and the top-level `OP_RETURN` taking the rest
//! of the script as its data (#634), and a push cut short by the end of the
//! script read as a shorter push flagged `truncated` (the lenient parse the
//! TypeScript SDK keeps; the node's `GetOp` returns false and the interpreter
//! fails the script where its walk reaches such a push). It is not
//! `spend::script_code`'s `next_op`, the node's `GetOp2` unfolded, which refuses
//! a push cut short. Its arithmetic is
//! [`push_bounds`](super::push_bounds)' (`push_end`, `push_overflows`), so a
//! length near `u32::MAX` cannot wrap a 32-bit `usize` on the `wasm32` target.
//! [`count_from`] and [`push_only`] drive the one `next_op` walk with no body
//! read, so no second loop can drift from it; the equivalence property pins all
//! three against the chunk parse (`Script::chunks`, `truncated_push`,
//! `is_push_only`), the oracle the flag-off verify path keeps.

// Step 1 is purely additive: these are wired into the interpreter at step 3 of
// #601 and are exercised only by the equivalence property until then.
#![allow(dead_code)]

use core::ops::Range;

use super::op::{
    OP_16, OP_ENDIF, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_RETURN,
    OP_VERIF, OP_VERNOTIF,
};
use super::push_bounds::{push_end, push_overflows};

/// One instruction read in place from a script's bytes, the cursor's yield for
/// a single `GetOp`.
pub(crate) struct Op {
    /// The opcode byte.
    pub op: u8,
    /// The byte range of this instruction's push data within the script, or
    /// `None` for an opcode that carries none. A direct or `OP_PUSHDATA*` push
    /// always names a range (the bytes the script holds, clamped to its end when
    /// the push is cut short, and empty when no data byte remains); a
    /// top-level `OP_RETURN` names the rest of the script, or `None` when it is
    /// the script's last byte.
    pub data: Option<Range<usize>>,
    /// The byte position the next instruction begins at (the script's length
    /// after a top-level `OP_RETURN` or a truncated push, each of which ends the
    /// walk). Always greater than the position this instruction was read at.
    pub next: usize,
    /// Whether this push declares more bytes than the script holds (a direct
    /// push, or an `OP_PUSHDATA1/2/4` whose length bytes or data are cut short):
    /// the instruction `Script::truncated_push` names. Such a push always ends
    /// the walk, so at most one instruction carries it, and it is the last.
    pub truncated: bool,
}

/// Reads the instruction at `pos`, advancing `depth` by the lexical conditional
/// rule (up on `OP_IF`/`OP_NOTIF`/`OP_VERIF`/`OP_VERNOTIF`, down on `OP_ENDIF`,
/// no floor), as `Script::parse_chunks` tracks `in_conditional_block`. Returns
/// `None` at or past the end of the script.
pub(crate) fn next_op(bytes: &[u8], pos: usize, depth: &mut i32) -> Option<Op> {
    let length = bytes.len();
    if pos >= length {
        return None;
    }
    let op = bytes[pos];
    let body = pos + 1;

    // The top-level OP_RETURN fold (#634): at lexical depth 0 it takes the rest
    // of the script as its data and ends the walk, before the depth is touched
    // (OP_RETURN is not a conditional opcode).
    if op == OP_RETURN && *depth == 0 {
        let data = if body < length {
            Some(body..length)
        } else {
            None
        };
        return Some(Op {
            op,
            data,
            next: length,
            truncated: false,
        });
    }

    // The lexical IF depth, with no floor: a stray OP_ENDIF drives it negative,
    // so a later top-level OP_RETURN is not folded (`686a51` is three chunks).
    if op == OP_IF || op == OP_NOTIF || op == OP_VERIF || op == OP_VERNOTIF {
        *depth += 1;
    } else if op == OP_ENDIF {
        *depth -= 1;
    }

    if op > 0 && op < OP_PUSHDATA1 {
        // A direct push: the opcode value is the byte count.
        let declared = op as usize;
        let truncated = push_overflows(length, body, declared);
        let end = push_end(length, body, declared);
        Some(Op {
            op,
            data: Some(body..end),
            next: end,
            truncated,
        })
    } else if op == OP_PUSHDATA1 || op == OP_PUSHDATA2 || op == OP_PUSHDATA4 {
        // One, two or four little-endian length bytes, then the data. A length
        // byte past the end: the push is truncated and its data clamps to the
        // end whatever this value is (0 by convention; no test can see it).
        let header: usize = match op {
            OP_PUSHDATA1 => 1,
            OP_PUSHDATA2 => 2,
            _ => 4,
        };
        let mut le = [0u8; 4];
        for (i, byte) in le.iter_mut().take(header).enumerate() {
            *byte = bytes.get(body + i).copied().unwrap_or(0);
        }
        let declared = u32::from_le_bytes(le) as usize;
        let data_start = push_end(length, body, header);
        let truncated =
            push_overflows(length, body, header) || push_overflows(length, data_start, declared);
        let end = push_end(length, data_start, declared);
        Some(Op {
            op,
            data: Some(data_start..end),
            next: end,
            truncated,
        })
    } else {
        // An opcode that carries no data: OP_0, OP_1NEGATE, OP_1..=OP_16 and
        // every non-push opcode (an OP_RETURN below the top level among them).
        Some(Op {
            op,
            data: None,
            next: body,
            truncated: false,
        })
    }
}

/// The number of instructions from `pos` to the end of the script, starting at
/// lexical depth `depth`. `pos` must be an instruction boundary the walk
/// reached at lexical depth `depth`; a position inside a push reads a
/// different instruction. Drives the one [`next_op`] walk with no body read, so
/// it cannot drift from the fetch. Its only Bytes-path purpose (step 3) is
/// advancing the instruction counter past a top-level `OP_RETURN` so a later
/// error's `pc` is identical (design row 14).
pub(crate) fn count_from(bytes: &[u8], pos: usize, depth: i32) -> usize {
    let mut pos = pos;
    let mut depth = depth;
    let mut count = 0;
    while let Some(op) = next_op(bytes, pos, &mut depth) {
        count += 1;
        pos = op.next;
    }
    count
}

/// Whether every instruction in the script is a push (`op <= OP_16`), the
/// `Script::is_push_only` rule read in place: a push cut short by the end counts
/// as a push here, as it does there, where the node's `IsPushOnly` answers false
/// (its `GetOp` fails). Drives the one [`next_op`] walk.
pub(crate) fn push_only(bytes: &[u8]) -> bool {
    let mut pos = 0;
    let mut depth = 0i32;
    while let Some(op) = next_op(bytes, pos, &mut depth) {
        if op.op > OP_16 {
            return false;
        }
        pos = op.next;
    }
    true
}

/// One instruction of the cursor's walk, as `walk_for_test` reports it:
/// the opcode, the byte range of its push data, whether it is the truncated
/// push, and `count_from`'s answer from the boundary it was read at, at the
/// depth the walk carried there.
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
pub type StepForTest = (u8, Option<Range<usize>>, bool, usize);

/// The cursor's whole walk over `bytes`, for this repository's fuzz crate
/// alone (`fuzz_script_cursor`, through the `internal-test-doors` feature): no
/// part of the API, it may change or vanish in any release. Each instruction
/// `next_op` yields from position 0 at depth 0, in order, with
/// `count_from` asked from that instruction's position and depth.
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
#[must_use]
pub fn walk_for_test(bytes: &[u8]) -> Vec<StepForTest> {
    let mut steps = Vec::new();
    let mut pos = 0;
    let mut depth = 0i32;
    loop {
        let left = count_from(bytes, pos, depth);
        let Some(op) = next_op(bytes, pos, &mut depth) else {
            break;
        };
        steps.push((op.op, op.data, op.truncated, left));
        pos = op.next;
    }
    steps
}

/// `push_only` for this repository's fuzz crate alone (`fuzz_script_cursor`,
/// through the `internal-test-doors` feature): no part of the API.
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
#[must_use]
pub fn push_only_for_test(bytes: &[u8]) -> bool {
    push_only(bytes)
}

#[cfg(test)]
#[path = "cursor_tests.rs"]
mod tests;

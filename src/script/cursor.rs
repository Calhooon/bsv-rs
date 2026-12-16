//! A crate-private cursor that reads a script's instructions in place: the
//! crate's one walk over a script's bytes.
//!
//! #601 (`docs/a8/design-601-read-in-place.md`). Built at step 1 behind the
//! unstable `a8-read-in-place` feature and read by the interpreter's `Bytes`
//! program since step 3; since step 6 the chunk parse stands on it too
//! (`chunk_budget::parse_chunks_within`, and through it `Script::parse_chunks`,
//! and `Script::truncated_push`), so the module is compiled in every build and
//! no second loop decides where an instruction begins or ends. With the feature
//! off only the instruction read ([`next_op`], [`next_op_unfolded`]) is
//! compiled; `count_from` and `push_only` are the interpreter's `Bytes`
//! program's and are built with the feature (and for the unit tests and the
//! test doors).
//!
//! `next_op` is the node's `GetOp` (bitcoin-sv v1.2.3 `6504a3aff`,
//! `src/script/script.h:140-198`) for the instruction boundaries, with this
//! crate's two readings kept: the lexical IF depth with no floor and the
//! top-level `OP_RETURN` taking the rest of the script as its data (#634, the
//! reference's `#parseChunks`), and a push cut short by the end of the script
//! read as a shorter push flagged `truncated` (the lenient parse the
//! TypeScript SDK keeps; the node's `GetOp` returns false and the interpreter
//! fails the script where its walk reaches such a push).
//! `next_op_unfolded` is the same read with no `OP_RETURN` fold, for the one
//! caller that reads the rest after a fold (`script_asm.rs`). It is not
//! `spend::script_code`'s `next_op`, the node's `GetOp2` for `FindAndDelete`,
//! which refuses a push cut short and keeps the bytes after a failed read: a
//! walk of other rules, kept beside the bytes it deletes from. The original
//! digest's scriptCode walk (`primitives::bsv::sighash::dispatch`, `GetOp2`)
//! and the pay-to-script-hash step's push read (`p2sh_redeem::last_push`, a
//! cut push no push) keep theirs for the same reason. The cursor's arithmetic is
//! [`push_bounds`](super::push_bounds)' (`push_end`, `push_overflows`), so a
//! length near `u32::MAX` cannot wrap a 32-bit `usize` on the `wasm32` target.
//! A whole push alone forms its next position by additions, the direct push's
//! `body + declared` and an `OP_PUSHDATA1/2/4`'s `body + header + declared`,
//! after `push_overflows` has held the sum inside the script; the clamps are
//! the cut pushes', in cold arms (`cut_push_end`, `cut_pushdata`), so a walk
//! over pushes of any form waits on no clamp; the top-level `OP_RETURN` fold is
//! a cold arm too (`fold_return`), so the walk keeps it a branch. The check
//! itself pays no clamp: a push's body and an `OP_PUSHDATA1/2/4`'s data each
//! start inside the script, so `push_overflows` reads the bytes remaining by a
//! plain subtraction (on x86-64 a clamp to zero there cost each `OP_PUSHDATA1`
//! push of a walk one instruction more than the walk of before).
//! `count_from` and `push_only` drive the one `next_op` walk with no body
//! read. The equivalence property (`cursor_tests.rs`) pins the walk against
//! the chunk parse built on it, and `tests/script_parse_on_cursor_601.rs` and
//! the fuzz target `fuzz_script_parse_before` pin that parse against the walk
//! as it stood before step 6, kept as the oracle in
//! `fuzz/fuzz_targets/support/chunk_walk_before_601.rs`, which shares no code
//! with this module.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use core::ops::Range;

#[cfg(any(test, feature = "a8-read-in-place"))]
use super::op::OP_16;
use super::op::{
    OP_ENDIF, OP_IF, OP_NOTIF, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_RETURN, OP_VERIF,
    OP_VERNOTIF,
};
use super::push_bounds::{push_end, push_overflows};

// The conditional opcodes are six consecutive values, the four openers, then
// OP_ELSE, then OP_ENDIF: `read_op`'s one range test and the depth change it
// reads from the offset rest on that order.
const _: () = assert!(
    OP_NOTIF == OP_IF + 1
        && OP_VERIF == OP_IF + 2
        && OP_VERNOTIF == OP_IF + 3
        && OP_ENDIF == OP_IF + 5
);

#[cfg(test)]
thread_local! {
    /// The unit tests' cursor that does not advance (#601): a read at or past
    /// this byte ends where it began. `usize::MAX`, every read advances.
    pub(crate) static STALL_FROM: core::cell::Cell<usize> = const { core::cell::Cell::new(usize::MAX) };
}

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

impl Op {
    /// An instruction that carries no data: its opcode alone, the next one at
    /// `next`.
    #[inline]
    const fn plain(op: u8, next: usize) -> Self {
        Self {
            op,
            data: None,
            next,
            truncated: false,
        }
    }
}

/// Reads the instruction at `pos`, advancing `depth` by the lexical conditional
/// rule (up on `OP_IF`/`OP_NOTIF`/`OP_VERIF`/`OP_VERNOTIF`, down on `OP_ENDIF`,
/// no floor), as `Script::parse_chunks` tracks `in_conditional_block`. Returns
/// `None` at or past the end of the script.
#[inline]
pub(crate) fn next_op(bytes: &[u8], pos: usize, depth: &mut i64) -> Option<Op> {
    read_op(bytes, pos, depth, true)
}

/// [`next_op`] with no fold: an `OP_RETURN` is an opcode that carries no data
/// at every depth, as the node's `GetOp` reads it. For the rest of a script
/// after a folded `OP_RETURN` (`script_asm.rs`), where no second fold applies.
#[inline]
pub(crate) fn next_op_unfolded(bytes: &[u8], pos: usize, depth: &mut i64) -> Option<Op> {
    read_op(bytes, pos, depth, false)
}

/// The one instruction read both doors share. `fold` is the top-level
/// `OP_RETURN` rule, on for [`next_op`] and off for [`next_op_unfolded`].
///
/// The lexical IF depth, with no floor: a stray `OP_ENDIF` drives it negative,
/// so a later top-level `OP_RETURN` is not folded (`686a51` is three chunks).
/// The depth is an `i64`, as the reference's `#parseChunks` counts it with a
/// number (`Script.ts:599-631`): a script holds at most one conditional opcode
/// per byte, so a depth of any script a machine can hold stays well inside the
/// `i64` range and the count never wraps.
/// The six conditional opcodes (0x63 to 0x68: the four openers, `OP_ELSE`,
/// `OP_ENDIF`) carry no data and are read under one range test, taken on the
/// 32-bit value so a byte below `OP_IF` wraps past it; the depth's change is
/// read from the offset with no branch (up for the openers, none for
/// `OP_ELSE`, down for `OP_ENDIF`), so each reaches its chunk on one path.
/// Tested opener by opener and `OP_ENDIF` apart, an `OP_ENDIF` took three taken
/// branches back to back before its chunk, and the parse of alternating
/// conditionals read about 10 percent slower than the hand-written loop it
/// replaced; `OP_RETURN`, tested after this range, keeps the walks that cross
/// it at an `OP_RETURN` below the top level on the path they had. A direct
/// push is read by [`direct_push`] and an `OP_PUSHDATA1/2/4` by [`pushdata`],
/// each called from an arm of its own, and every opcode that carries no data
/// is answered here; a single call that read all three and was wrapped once
/// here cost the walk one instruction for each opcode on `x86_64` (the walk's
/// ceiling reloaded from the stack).
#[expect(
    clippy::inline_always,
    reason = "measured: the walk's one copy of the read, as the comment above gives (#601)"
)]
#[inline(always)]
fn read_op(bytes: &[u8], pos: usize, depth: &mut i64, fold: bool) -> Option<Op> {
    let length = bytes.len();
    let &op = bytes.get(pos)?;
    // The unit tests' planted defect (#601): from `STALL_FROM` on, a read
    // ends where it began, so a walk's own bound is what stops it.
    #[cfg(test)]
    if pos >= STALL_FROM.with(core::cell::Cell::get) {
        return Some(Op {
            op,
            data: None,
            next: pos,
            truncated: false,
        });
    }
    let body = pos + 1;

    // The conditionals' range test (the function's documentation says why).
    let k = u32::from(op).wrapping_sub(u32::from(OP_IF));
    if k <= u32::from(OP_ENDIF - OP_IF) {
        // Two signed bits an offset from the top, the lowest offset first:
        // 01, 01, 01, 01, 00, 11 (1, 1, 1, 1, 0, -1). The offset's field is
        // shifted to the top and read back by an arithmetic shift; the word
        // is one 16-bit immediate, so a walk's entry builds it in one move
        // (a 64-bit table of bytes took three at every call, which a walk of
        // a one-instruction script pays in full).
        const DELTA: u32 = 0x5530_0000;
        *depth += i64::from((DELTA << (2 * k)).cast_signed() >> 30);
        return Some(Op::plain(op, body));
    }

    // OP_RETURN carries no data. At lexical depth 0 it is the top-level fold
    // (#634): the rest of the script is its data and the walk ends, a cold arm
    // of its own (`fold_return`), so it stays a branch and every other
    // opcode's next position is formed without a select on the depth.
    if op == OP_RETURN {
        if fold && *depth == 0 {
            return Some(fold_return(length, body));
        }
        return Some(Op::plain(op, body));
    }

    if op > 0 && op < OP_PUSHDATA1 {
        return Some(direct_push(op, body, length));
    }
    if op == OP_PUSHDATA1 || op == OP_PUSHDATA2 || op == OP_PUSHDATA4 {
        return Some(pushdata(bytes, op, body, length));
    }
    // An opcode that carries no data: OP_0, OP_1NEGATE, OP_1..=OP_16 and
    // every non-push opcode but the conditionals and OP_RETURN, each
    // answered by its own arm above.
    Some(Op::plain(op, body))
}

/// The direct push at `body - 1`: the opcode value is the byte count, and the
/// data clamps to the script's end when the script cuts it short.
#[inline]
fn direct_push(op: u8, body: usize, length: usize) -> Op {
    // A direct push: the opcode value is the byte count.
    let declared = op as usize;
    if push_overflows(length, body, declared) {
        // Cut short by the end of the script: the data clamps to the end.
        let end = cut_push_end(length, body, declared);
        Op {
            op,
            data: Some(body..end),
            next: end,
            truncated: true,
        }
    } else {
        // A whole push: `declared` is at most the bytes left after `body`,
        // so the sum lies inside the script and cannot wrap. The next
        // position is formed from the opcode alone and does not wait on
        // the clamp, which the truncated arm keeps.
        let end = body + declared;
        Op {
            op,
            data: Some(body..end),
            next: end,
            truncated: false,
        }
    }
}

/// The `OP_PUSHDATA1/2/4` at `body - 1`: its length bytes, read by
/// [`pushdata_length`], then the data.
#[inline]
fn pushdata(bytes: &[u8], op: u8, body: usize, length: usize) -> Op {
    // One, two or four little-endian length bytes, then the data. One
    // branch on the two overflows: when the length bytes and the data are
    // both whole, the length is read at its own width and the data's start
    // and the next position are plain additions (each held inside the
    // script by the check before it, so neither can wrap); every push the
    // script's end cuts short takes the cold arm (`cut_pushdata`), so a
    // walk over whole pushes waits on no clamp.
    let whole = pushdata_length(bytes, op, body);
    match whole {
        Some((data_start, declared)) if !push_overflows(length, data_start, declared) => {
            let end = data_start + declared;
            Op {
                op,
                data: Some(data_start..end),
                next: end,
                truncated: false,
            }
        }
        _ => cut_pushdata(bytes, op, body),
    }
}

/// The data's start and declared length of the `OP_PUSHDATA1/2/4` at
/// `body - 1`, `None` when its length bytes are cut short by the script's end.
#[inline]
fn pushdata_length(bytes: &[u8], op: u8, body: usize) -> Option<(usize, usize)> {
    match op {
        // `body` is at most the script's length, so `body + 4` cannot wrap.
        OP_PUSHDATA1 => bytes.get(body).map(|&b| (body + 1, usize::from(b))),
        OP_PUSHDATA2 => match bytes.get(body..body + 2) {
            Some(&[b0, b1]) => Some((body + 2, usize::from(u16::from_le_bytes([b0, b1])))),
            _ => None,
        },
        _ => match bytes.get(body..body + 4) {
            Some(&[b0, b1, b2, b3]) => {
                Some((body + 4, u32::from_le_bytes([b0, b1, b2, b3]) as usize))
            }
            _ => None,
        },
    }
}

/// A top-level `OP_RETURN` (#634): the rest of the script is its data, `None`
/// when it is the script's last byte, and the walk ends. It is read once a
/// script at most, so it is cold: the arm of [`read_op`] that reaches it stays
/// a predicted branch on the depth, and the next position of every other
/// instruction (an `OP_RETURN` below the top level among them) is formed
/// without waiting on a select between the body and the script's length.
#[cold]
#[inline]
fn fold_return(length: usize, body: usize) -> Op {
    let data = if body < length {
        Some(body..length)
    } else {
        None
    };
    Op {
        op: OP_RETURN,
        data,
        next: length,
        truncated: false,
    }
}

/// The clamped end of a direct push the script's end cuts short. Cold, so the
/// whole push's arm of [`direct_push`] stays a branch of its own and its next
/// position is one addition after the opcode's load: folded into the arm as a
/// likely path, the clamp becomes a select that every push of a walk waits on.
/// Cold and not kept out of line: a call made once a script, at the walk's
/// end, cost a script of one cut push more than the clamp it moved.
#[cold]
#[inline]
fn cut_push_end(length: usize, body: usize, declared: usize) -> usize {
    push_end(length, body, declared)
}

/// An `OP_PUSHDATA1/2/4` push the script's end cuts short, its length bytes or
/// its data. Either way the push runs to the end of the script, so its data
/// is the bytes after the length bytes the script holds (none when the length
/// bytes are cut) and the walk ends there; the declared length is not read,
/// since no answer depends on it. Cold, so the whole push's arm of
/// [`pushdata`] stays a branch of its own and forms its next position by
/// additions alone, with no select every push of a walk would wait on.
#[cold]
#[inline]
fn cut_pushdata(bytes: &[u8], op: u8, body: usize) -> Op {
    let length = bytes.len();
    let header: usize = match op {
        OP_PUSHDATA1 => 1,
        OP_PUSHDATA2 => 2,
        _ => 4,
    };
    let data_start = push_end(length, body, header);
    Op {
        op,
        data: Some(data_start..length),
        next: length,
        truncated: true,
    }
}

/// The number of instructions from `pos` to the end of the script, starting at
/// lexical depth `depth`. `pos` must be an instruction boundary the walk
/// reached at lexical depth `depth`; a position inside a push reads a
/// different instruction. Drives the one [`next_op`] walk with no body read, so
/// it cannot drift from the fetch. Its only Bytes-path purpose (step 3) is
/// advancing the instruction counter past a top-level `OP_RETURN` so a later
/// error's `pc` is identical (design row 14).
#[cfg(any(test, feature = "a8-read-in-place"))]
pub(crate) fn count_from(bytes: &[u8], pos: usize, depth: i64) -> usize {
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
#[cfg(any(test, feature = "a8-read-in-place"))]
pub(crate) fn push_only(bytes: &[u8]) -> bool {
    let mut pos = 0;
    let mut depth = 0i64;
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
// Built beside `a8-read-in-place` alone, as `mod.rs` re-exports it: with the
// doors feature alone it would be a `pub` item no path reaches (`unreachable_pub`).
#[cfg(any(
    test,
    all(feature = "a8-read-in-place", feature = "internal-test-doors")
))]
// The unit tests build it without those features too, where no path reaches
// it, so the lint is allowed there on this item alone.
#[cfg_attr(test, allow(unreachable_pub))]
#[doc(hidden)]
pub type StepForTest = (u8, Option<Range<usize>>, bool, usize);

/// The cursor's whole walk over `bytes`, for this repository's fuzz crate
/// alone (`fuzz_script_cursor`, through the `internal-test-doors` feature): no
/// part of the API, it may change or vanish in any release. Each instruction
/// `next_op` yields from position 0 at depth 0, in order, with
/// `count_from` asked from that instruction's position and depth.
// Built beside `a8-read-in-place` alone, as `mod.rs` re-exports it: with the
// doors feature alone it would be a `pub` item no path reaches (`unreachable_pub`).
#[cfg(any(
    test,
    all(feature = "a8-read-in-place", feature = "internal-test-doors")
))]
// The unit tests build it without those features too, where no path reaches
// it, so the lint is allowed there on this item alone.
#[cfg_attr(test, allow(unreachable_pub))]
#[doc(hidden)]
#[must_use]
pub fn walk_for_test(bytes: &[u8]) -> Vec<StepForTest> {
    let mut steps = Vec::new();
    let mut pos = 0;
    let mut depth = 0i64;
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
// Built beside `a8-read-in-place` alone, as `mod.rs` re-exports it: with the
// doors feature alone it would be a `pub` item no path reaches (`unreachable_pub`).
#[cfg(any(
    test,
    all(feature = "a8-read-in-place", feature = "internal-test-doors")
))]
// The unit tests build it without those features too, where no path reaches
// it, so the lint is allowed there on this item alone.
#[cfg_attr(test, allow(unreachable_pub))]
#[doc(hidden)]
#[must_use]
pub fn push_only_for_test(bytes: &[u8]) -> bool {
    push_only(bytes)
}

#[cfg(test)]
#[path = "cursor_tests.rs"]
mod tests;

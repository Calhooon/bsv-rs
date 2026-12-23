#![cfg(test)]

//! The maintained false-count is held against a scan of the open conditionals
//! over a generated family of nested shapes: every mix of true and false
//! branches, an `OP_ELSE` in each position, and a deeply nested conditional.
//! The scan is the oracle the count this type keeps must equal at every
//! conditional opcode (bsv-rs#1244).

use super::{ConditionalStack, CONDITIONS_REFUSED};

/// The conditional opcodes that move the stack, as a sequence the interpreter
/// would feed in after its own guards (no second `OP_ELSE`, no unbalanced
/// `OP_ENDIF`): only valid sequences reach this type.
#[derive(Clone, Copy, Debug)]
enum Op {
    If(bool),
    Else,
    Endif,
}

/// Drive a fresh stack through the sequence, asserting after every opcode that
/// the maintained count equals the scan and that every reader agrees with it.
fn drive_and_check(ops: &[Op]) {
    let mut stack = ConditionalStack::new();
    check_invariant(&stack);
    for op in ops {
        match *op {
            Op::If(condition) => stack
                .op_if(condition)
                .expect("the allocator grants the flags"),
            Op::Else => stack.op_else(),
            Op::Endif => stack.op_endif(),
        }
        check_invariant(&stack);
    }
}

fn check_invariant(stack: &ConditionalStack) {
    let scanned = stack.false_count_scanned();
    assert_eq!(
        stack.false_count, scanned,
        "the maintained false_count must equal the scan",
    );
    assert_eq!(
        stack.is_active(),
        scanned == 0,
        "is_active must be false_count == 0",
    );
    assert_eq!(
        stack.is_empty(),
        stack.conditions.is_empty(),
        "is_empty must track the conditions",
    );
    assert_eq!(
        stack.has_else(),
        stack.elses.last().copied().unwrap_or(false),
        "has_else must read the innermost else flag",
    );
    assert_eq!(
        stack.condition_snapshot(),
        stack.conditions,
        "the snapshot must be the conditions, byte for byte",
    );
}

/// A linear nest of depth `d`: `OP_IF`(cond[i]) for each level, then, from the
/// innermost level outward, an optional `OP_ELSE` and the matching `OP_ENDIF`.
fn linear_nest(conditions: &[bool], elses: &[bool]) -> Vec<Op> {
    let mut ops = Vec::new();
    for &condition in conditions {
        ops.push(Op::If(condition));
    }
    for level in (0..conditions.len()).rev() {
        if elses[level] {
            ops.push(Op::Else);
        }
        ops.push(Op::Endif);
    }
    ops
}

#[test]
fn the_false_count_tracks_the_scan_over_every_linear_shape_1244() {
    // Every mix of true/false branch and else-present/absent at each level, for
    // nests one through four deep: 4^d shapes per depth.
    for depth in 1..=4usize {
        for condition_bits in 0u32..(1 << depth) {
            for else_bits in 0u32..(1 << depth) {
                let conditions: Vec<bool> =
                    (0..depth).map(|i| condition_bits & (1 << i) != 0).collect();
                let elses: Vec<bool> = (0..depth).map(|i| else_bits & (1 << i) != 0).collect();
                drive_and_check(&linear_nest(&conditions, &elses));
            }
        }
    }
}

#[test]
fn the_false_count_tracks_the_scan_over_branching_shapes_1244() {
    // An OP_ELSE in each position with conditionals nested inside both the
    // true branch and the else branch, so a toggle happens above an open
    // conditional of either truth.
    let shapes: &[&[Op]] = &[
        // OP_IF(true) OP_IF(false) OP_ENDIF OP_ELSE OP_IF(true) OP_ENDIF OP_ENDIF
        &[
            Op::If(true),
            Op::If(false),
            Op::Endif,
            Op::Else,
            Op::If(true),
            Op::Endif,
            Op::Endif,
        ],
        // OP_IF(false) OP_IF(true) OP_ENDIF OP_ELSE OP_IF(false) OP_ELSE OP_ENDIF OP_ENDIF
        &[
            Op::If(false),
            Op::If(true),
            Op::Endif,
            Op::Else,
            Op::If(false),
            Op::Else,
            Op::Endif,
            Op::Endif,
        ],
        // The trace from the node's header comment (conditional_tracker.cpp:12-26).
        &[
            Op::If(true),
            Op::If(true),
            Op::Else,
            Op::Endif,
            Op::If(false),
            Op::Else,
            Op::Endif,
            Op::Else,
            Op::Endif,
        ],
    ];
    for shape in shapes {
        drive_and_check(shape);
    }
}

#[test]
fn the_false_count_tracks_the_scan_at_a_deep_nest_1244() {
    // A deeply nested conditional, built here, so the count stays in step at
    // depth.
    const DEEP: usize = 4096;

    // All-true: the stack stays active the whole descent.
    let conditions = vec![true; DEEP];
    let elses = vec![false; DEEP];
    drive_and_check(&linear_nest(&conditions, &elses));

    // One false level at the bottom then an else that revives it, under a deep
    // true nest: the count rises by one and falls by one far from the top.
    let mut ops = vec![Op::If(true); DEEP];
    ops.push(Op::If(false));
    ops.push(Op::Else);
    ops.push(Op::Endif);
    for _ in 0..DEEP {
        ops.push(Op::Endif);
    }
    drive_and_check(&ops);

    // Alternating true/false the whole way down, every inner level toggled by
    // an else before it closes.
    let conditions: Vec<bool> = (0..DEEP).map(|i| i % 2 == 0).collect();
    let elses = vec![true; DEEP];
    drive_and_check(&linear_nest(&conditions, &elses));
}

#[test]
fn op_else_and_op_endif_on_a_fresh_stack_are_no_ops_1244() {
    // The interpreter's own guards never reach `op_else` or `op_endif` with no
    // open conditional (each returns the "requires a preceeding OP_IF" refusal
    // first), so the `if let Some(..)` arm in each is a defensive no-op. Pin it:
    // on a fresh stack both leave the count at zero, the conditions empty and
    // the stack active, so a count underflow cannot start here.
    let mut stack = ConditionalStack::new();

    stack.op_else();
    assert_eq!(
        stack.false_count, 0,
        "op_else on a fresh stack keeps the count"
    );
    assert!(stack.conditions.is_empty(), "op_else opens no conditional");
    assert!(stack.is_empty());
    assert!(stack.is_active());
    assert!(!stack.has_else());
    check_invariant(&stack);

    stack.op_endif();
    assert_eq!(
        stack.false_count, 0,
        "op_endif on a fresh stack keeps the count"
    );
    assert!(
        stack.conditions.is_empty(),
        "op_endif closes no conditional"
    );
    assert!(stack.is_empty());
    assert!(stack.is_active());
    check_invariant(&stack);
}

/// When the allocator refuses the branch flags, `op_if` declines and leaves the
/// stack untouched, where a plain push would abort an out-of-memory host (a
/// panic on `wasm32` is an abort nobody can catch). Both reservations precede
/// either push, so neither vector nor the count moves on the refusal.
#[test]
fn op_if_declines_when_the_allocator_refuses_the_branch_flags() {
    let mut stack = ConditionalStack::new();
    // Grant, as every honest run does.
    assert!(stack.op_if(false).is_ok());
    assert_eq!(stack.false_count, 1);
    let before = stack.conditions.clone();

    // Refuse: the allocator cannot grow the flags.
    CONDITIONS_REFUSED.with(|c| c.set(true));
    let refused = stack.op_if(true);
    CONDITIONS_REFUSED.with(|c| c.set(false));

    assert!(
        refused.is_err(),
        "a refused reservation is a decline, not a push"
    );
    assert_eq!(stack.conditions, before, "the refusal opens no conditional");
    assert_eq!(stack.false_count, 1, "the refusal leaves the count");
    check_invariant(&stack);

    // The refusal is not sticky: the next grant opens its conditional.
    assert!(stack.op_if(true).is_ok());
    assert_eq!(stack.conditions.len(), 2);
    check_invariant(&stack);
}

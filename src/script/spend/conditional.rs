//! The interpreter's nested conditional state: `OP_IF`, `OP_NOTIF`,
//! `OP_VERIF`, `OP_VERNOTIF`, `OP_ELSE`, `OP_ENDIF`.
//!
//! "Am I executing" is read from a count of the open conditionals whose active
//! branch is false, kept current at each conditional opcode. This is the node's
//! `conditional_tracker` (bitcoin-sv v1.2.3 `src/script/conditional_tracker.h`,
//! `conditional_tracker.cpp:32-76`): `false_count_` the count, `conditions_`
//! the active branch at each depth, `elses_` whether an `OP_ELSE` has been seen
//! there, and `is_active()` the test `false_count_ == 0`
//! (`conditional_tracker.cpp:46-49`), read at `interpreter.cpp:459`.
//!
//! The count is derived from `conditions`: this type owns both and lends them
//! only through methods that keep the count current, so a stale count cannot
//! compile (the crate's owning-type rule). In a debug build each mutator
//! re-derives the count from the conditions and asserts it
//! (`false_count_scanned`), so the test and fuzz suite hold the kept count
//! against the derivation.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

#[cfg(test)]
use std::cell::Cell;
use std::collections::TryReserveError;

#[cfg(test)]
thread_local! {
    /// The conditional tests' model of an allocator that refuses an `OP_IF`'s
    /// branch flags, so [`op_if`](ConditionalStack::op_if)'s decline-not-abort
    /// contract can be driven without a real out-of-memory host.
    static CONDITIONS_REFUSED: Cell<bool> = const { Cell::new(false) };
}

/// Room for one more entry of `vec`, asked of the allocator (`try_reserve`): its
/// refusal is an `OP_IF`'s decline, never an abort (a panic on `wasm32` is an
/// abort nobody can catch). Outside the unit tests its body is the reservation
/// alone; under `cfg(test)` a set `CONDITIONS_REFUSED` forces the refusal.
fn reserve_one<T>(vec: &mut Vec<T>) -> Result<(), TryReserveError> {
    #[cfg(test)]
    if CONDITIONS_REFUSED.with(Cell::get) {
        return vec.try_reserve(usize::MAX);
    }
    vec.try_reserve(1)
}

/// The open conditionals of one script evaluation and the "am I executing"
/// answer read from the false-branch count.
#[derive(Clone)]
pub(super) struct ConditionalStack {
    /// One entry per open conditional: whether its active branch runs. An
    /// `OP_ELSE` toggles the top. This is the node's `conditions_` and the
    /// snapshot the error carries (the old `if_stack`).
    conditions: Vec<bool>,
    /// Whether an `OP_ELSE` has been seen at each open depth: the node's
    /// `elses_`, the grammar guard refusing a second `OP_ELSE` for one
    /// `OP_IF` after Genesis (the old `else_stack`).
    elses: Vec<bool>,
    /// The number of `false` entries in `conditions`: the node's
    /// `false_count_`, kept current at each conditional opcode, so
    /// [`is_active`](Self::is_active) is the test `false_count == 0`.
    false_count: usize,
}

impl ConditionalStack {
    /// An empty stack: no open conditional.
    pub(super) fn new() -> Self {
        Self {
            conditions: Vec::new(),
            elses: Vec::new(),
            false_count: 0,
        }
    }

    /// No open conditional (`conditional_tracker::empty`): every `OP_IF` has a
    /// matching `OP_ENDIF`.
    pub(super) fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }

    /// `false_count == 0`: no open conditional sits on a dead branch, so the
    /// opcodes at this depth execute (`conditional_tracker::is_active`).
    pub(super) fn is_active(&self) -> bool {
        self.false_count == 0
    }

    /// Whether an `OP_ELSE` has already been seen for the innermost open
    /// conditional (`conditional_tracker::has_op_else`); `false` when none is
    /// open.
    pub(super) fn has_else(&self) -> bool {
        self.elses.last().copied().unwrap_or(false)
    }

    /// Opens a conditional whose active branch is `condition`
    /// (`conditional_tracker::op_if`). The two branch-flag vectors grow by one
    /// entry each; the room is asked of the allocator first
    /// ([`reserve_one`]), so a host too tight to grow them declines rather than
    /// aborts (rule 5; no step allocates without asking). Both reservations
    /// precede either push, so a refusal leaves the two vectors and the count in
    /// step. Bounded by the script's length (one entry per open `OP_IF`), so an
    /// honest script is untouched.
    pub(super) fn op_if(&mut self, condition: bool) -> Result<(), TryReserveError> {
        reserve_one(&mut self.conditions)?;
        reserve_one(&mut self.elses)?;
        self.conditions.push(condition);
        self.elses.push(false);
        if !condition {
            self.false_count += 1;
        }
        self.debug_check();
        Ok(())
    }

    /// Toggles the innermost open conditional's branch and records its
    /// `OP_ELSE` (`conditional_tracker::op_else`). The caller has checked that
    /// a conditional is open and that no `OP_ELSE` has been seen for it.
    pub(super) fn op_else(&mut self) {
        if let Some(last) = self.conditions.last_mut() {
            *last = !*last;
            if *last {
                self.false_count -= 1;
            } else {
                self.false_count += 1;
            }
        }
        if let Some(seen) = self.elses.last_mut() {
            *seen = true;
        }
        self.debug_check();
    }

    /// Closes the innermost open conditional (`conditional_tracker::op_endif`).
    /// The caller has checked that one is open.
    pub(super) fn op_endif(&mut self) {
        if let Some(condition) = self.conditions.pop() {
            if !condition {
                self.false_count -= 1;
            }
        }
        self.elses.pop();
        self.debug_check();
    }

    /// Discards every open conditional (the node builds a fresh tracker for
    /// each `EvalScript`). Called between the unlocking and locking scripts and
    /// on [`Spend::reset`](super::Spend::reset).
    pub(super) fn clear(&mut self) {
        self.conditions.clear();
        self.elses.clear();
        self.false_count = 0;
    }

    /// The active branch at each open depth, for the error's condition-stack
    /// snapshot (the `if_stack` field of `ScriptEvaluationError`).
    pub(super) fn condition_snapshot(&self) -> Vec<bool> {
        self.conditions.clone()
    }

    /// The false-branch count re-derived from the conditions: the oracle the
    /// kept count is held against in a debug or test build.
    #[cfg(any(test, debug_assertions))]
    fn false_count_scanned(&self) -> usize {
        self.conditions
            .iter()
            .filter(|&&condition| !condition)
            .count()
    }

    /// In a debug build, assert the kept count equals the derivation from the
    /// conditions.
    #[cfg(debug_assertions)]
    fn debug_check(&self) {
        debug_assert_eq!(
            self.false_count,
            self.false_count_scanned(),
            "false_count out of step with the conditions",
        );
    }

    /// Compiled out of a release build.
    #[cfg(not(debug_assertions))]
    #[inline(always)]
    fn debug_check(&self) {}
}

#[cfg(test)]
#[path = "conditional_tests.rs"]
mod conditional_tests;

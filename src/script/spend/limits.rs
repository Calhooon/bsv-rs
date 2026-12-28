//! The local budgets and their declines: the element and memory bounds, the
//! node's stack memory policy and consensus figure, the work budget, and the resource-limit errors
//! (`ScriptResourceLimit`) they raise.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource, ScriptResourceLimit};
use crate::script::flags::{ScriptFlags, STACK_ELEMENT_OVERHEAD};

#[cfg(doc)]
use super::Spend;
use super::SpendRun;
use crate::script::chunk_budget::{bound_at, WalkStop};
#[cfg(test)]
use std::cell::Cell;
use std::collections::TryReserveError;

/// The memory budget, in bytes, of a caller who sets none
/// ([`Spend::memory_limit`](crate::script::Spend::memory_limit)): 32,000,000
/// bytes over both stacks, the element arriving, the chunk headers and a
/// step's working memory together, in every mode (GHSA-752g-c73c-cpq3).
///
/// The name is from the 0.8 line, whose default was the same figure for each
/// stack apart; here it is one budget over them together, so a script the 0.8
/// line judged by default can be declined here. It is a figure by number for a
/// caller that passes a budget: `StreamVerifier::set_memory_limit`, the third
/// parameter of `Transaction::verify`, the one-input door's
/// `InputRules::with_memory_limit` or
/// [`SpendParams::memory_limit`](crate::script::SpendParams::memory_limit). A
/// script that passes it is declined as a resource, never judged invalid.
///
/// ```
/// # #[cfg(feature = "transaction")]
/// # {
/// use bsv_rs::script::LEGACY_DEFAULT_MEMORY_LIMIT;
/// use bsv_rs::transaction::{MockChainTracker, StreamVerifier};
///
/// let beef: &[u8] = &[];
/// let tracker = MockChainTracker::new(0);
/// let mut reader = StreamVerifier::new(beef, &tracker, None);
/// reader.set_memory_limit(Some(LEGACY_DEFAULT_MEMORY_LIMIT));
/// assert_eq!(LEGACY_DEFAULT_MEMORY_LIMIT, 32_000_000);
/// # }
/// ```
pub const LEGACY_DEFAULT_MEMORY_LIMIT: usize = 32_000_000;

/// Maximum size of a single script element (1GB for BSV unlimited)
pub(super) const MAX_SCRIPT_ELEMENT_SIZE: usize = 1024 * 1024 * 1024;

/// What an element of `len` bytes counts, on either stack and in every mode:
/// its bytes and [`STACK_ELEMENT_OVERHEAD`] for holding it, the node's figure
/// (`limitedstack.h:43`).
pub(super) const fn element_bytes(len: usize) -> u64 {
    (len as u64).saturating_add(STACK_ELEMENT_OVERHEAD as u64)
}

// `SpendRun::most_held` counts a slot at what an element's overhead counts.
const _: () = assert!(size_of::<Vec<u8>>() <= STACK_ELEMENT_OVERHEAD);

/// Whether `attempted` bytes pass `budget`, both counted in `u64`, at a width
/// whose `usize::MAX` is `none`: that budget is no budget ([`bound_at`]), so no
/// count passes it, on a 32-bit target as on a 64-bit one.
const fn passes(attempted: u64, budget: u64, none: u64) -> bool {
    attempted > bound_at(budget, none)
}

/// What `charged` bytes leave of `budget`, at a width whose `usize::MAX` is
/// `none`: no budget leaves no budget, whatever was charged.
const fn left_of(budget: u64, charged: u64, none: u64) -> u64 {
    if budget == none {
        none
    } else {
        budget.saturating_sub(charged)
    }
}

/// Maximum number of keys in a multisig (`i32::MAX` for BSV)
pub(super) const MAX_MULTISIG_KEY_COUNT: i64 = i32::MAX as i64;

impl SpendRun<'_> {
    /// [`Spend::memory_limit`].
    pub(crate) fn memory_limit(&self) -> usize {
        self.memory_limit.unwrap_or(LEGACY_DEFAULT_MEMORY_LIMIT)
    }

    /// The bytes this run holds against the memory budget: every element of
    /// both stacks ([`element_bytes`]), or the stacks' slots where they are more
    /// than their elements' overhead ([`slots`](Self::slots)), and the chunk
    /// headers charged at construction ([`materialise`](Self::materialise)).
    pub(super) fn held(&self) -> u64 {
        self.held_with(0, self.slots())
    }

    /// [`held`](Self::held) with `more` elements of no bytes on the stacks and
    /// `slots` bytes of slots.
    pub(super) fn held_with(&self, more: u64, slots: u64) -> u64 {
        let elements = (self.stack.len() as u64)
            .saturating_add(self.alt_stack.len() as u64)
            .saturating_add(more);
        let overhead = elements.saturating_mul(STACK_ELEMENT_OVERHEAD as u64);
        (self.stack_mem as u64)
            .saturating_add(self.alt_stack_mem as u64)
            .saturating_add(overhead.max(slots))
            .saturating_add(self.program_mem)
    }

    /// A figure [`held`](Self::held) never passes, read without its floor and
    /// its larger of two: 32 bytes for each slot both stacks have reserved. A
    /// stack has no more elements than slots, so that covers their overhead,
    /// and a slot is no more than 32 bytes, so it covers the slots. What the
    /// stacks hold is allocated, under 2^63 bytes together, so four thirds of
    /// it does not wrap.
    #[inline]
    fn most_held(&self) -> u64 {
        let slots = self.stack.capacity() as u64 + self.alt_stack.capacity() as u64;
        let stacks = self.stack_mem as u64 + self.alt_stack_mem as u64;
        (stacks + slots * STACK_ELEMENT_OVERHEAD as u64).saturating_add(self.program_mem)
    }

    /// Whether [`most_held`](Self::most_held) already leaves the budget room
    /// for `working` bytes: `true` is [`over_budget`](Self::over_budget)'s
    /// `None`, since the run holds no more than that; `false` says nothing, and
    /// the exact count decides.
    #[inline]
    pub(super) fn fits(&self, working: u64) -> bool {
        self.most_held().saturating_add(working)
            <= bound_at(self.memory_limit() as u64, usize::MAX as u64)
    }

    /// The memory budget's one judgement (GHSA-752g-c73c-cpq3): what the run
    /// holds and the `working` bytes a step holds or is about to allocate off
    /// the stacks, together, against [`memory_limit`](Self::memory_limit).
    /// `Some` is the decline, and every allocation of a stack element or of a
    /// number asks here first. A run nowhere near its budget is answered by
    /// [`fits`](Self::fits), with the same answer.
    #[inline]
    pub(super) fn over_budget(
        &self,
        resource: ScriptResource,
        working: u64,
    ) -> Option<ScriptResourceLimit> {
        if self.fits(working) {
            None
        } else {
            self.over_budget_exact(resource, working)
        }
    }

    /// [`over_budget`](Self::over_budget) by the exact count.
    #[cold]
    #[inline(never)]
    fn over_budget_exact(
        &self,
        resource: ScriptResource,
        working: u64,
    ) -> Option<ScriptResourceLimit> {
        let attempted = self.held().saturating_add(working);
        let limit = self.memory_limit() as u64;
        passes(attempted, limit, usize::MAX as u64)
            .then(|| ScriptResourceLimit::new(resource, limit, attempted))
    }

    /// Room in the memory budget for `working` bytes off the stacks, or its
    /// decline ([`over_budget`](Self::over_budget)): the reference's
    /// `ScriptResourceLimitError`, its message shape (`<label> has exceeded
    /// <limit> bytes`) and the `resource_limit` a caller branches on.
    #[inline]
    pub(super) fn memory_room(
        &self,
        resource: ScriptResource,
        working: u64,
    ) -> Result<(), ScriptEvaluationError> {
        if self.fits(working) {
            Ok(())
        } else {
            self.memory_room_exact(resource, working)
        }
    }

    /// [`memory_room`](Self::memory_room) by the exact count.
    #[cold]
    #[inline(never)]
    fn memory_room_exact(
        &self,
        resource: ScriptResource,
        working: u64,
    ) -> Result<(), ScriptEvaluationError> {
        match self.over_budget_exact(resource, working) {
            Some(limit) => Err(self.error(&limit.to_string()).with_resource_limit(limit)),
            None => Ok(()),
        }
    }

    /// Room for an element of `len` bytes that arrives while the step holds
    /// `in_hand` bytes off the stacks: under a word the node's verdict on its
    /// count first, then the memory budget.
    #[inline]
    pub(super) fn element_room(
        &self,
        in_hand: u64,
        len: usize,
    ) -> Result<(), ScriptEvaluationError> {
        let element = element_bytes(len);
        self.check_node_budget(element)?;
        self.memory_room(ScriptResource::Stack, in_hand.saturating_add(element))
    }

    /// What the memory budget leaves a step that holds `in_hand` bytes off the
    /// stacks: the figure that chooses the step's rungs (`step_charge`).
    pub(super) fn memory_left(&self, in_hand: u64) -> u64 {
        bound_at(self.memory_limit() as u64, usize::MAX as u64)
            .saturating_sub(self.held().saturating_add(in_hand))
    }

    /// What a copy of both stacks counts.
    pub(super) fn copy_of_the_stacks(&self) -> u64 {
        self.held().saturating_sub(self.program_mem)
    }

    /// Whether the memory budget holds a copy of both stacks beside them, for
    /// an error's state ([`with_the_stacks`](Self::with_the_stacks)).
    pub(super) fn holds_a_copy_of_the_stacks(&self) -> bool {
        self.over_budget(ScriptResource::Stack, self.copy_of_the_stacks())
            .is_none()
    }

    /// [`Spend::stack_memory_policy`].
    pub(crate) fn stack_memory_policy(&self) -> Option<usize> {
        self.flags
            .and_then(|word| word.max_stack_memory_usage(self.stack_memory_policy))
    }

    /// [`Spend::set_stack_memory_policy`].
    pub(crate) fn set_stack_memory_policy(&mut self, bytes: usize) {
        self.stack_memory_policy = bytes;
    }

    /// [`Spend::stack_memory_consensus`].
    pub(crate) fn stack_memory_consensus(&self) -> Option<usize> {
        match self.flags {
            Some(word)
                if word.contains(ScriptFlags::UTXO_AFTER_GENESIS)
                    && !word.is_mempool_word()
                    && self.stack_memory_consensus != 0 =>
            {
                Some(self.stack_memory_consensus)
            }
            _ => None,
        }
    }

    /// [`Spend::set_stack_memory_consensus`].
    pub(crate) fn set_stack_memory_consensus(&mut self, bytes: usize) {
        self.stack_memory_consensus = bytes;
    }

    /// Under a word, whether the node's count may grow by `arriving` bytes.
    /// Above the stack memory policy or consensus figure in force
    /// ([`stack_memory_policy`](Self::stack_memory_policy),
    /// [`stack_memory_consensus`](Self::stack_memory_consensus)) it is the
    /// reference's verdict: `LimitedStack::increaseCombinedStackSize`
    /// throws before the growth (`limitedstack.cpp:202-205`), caught as
    /// `SCRIPT_ERR_STACK_SIZE` (`interpreter.cpp:1815-1817`). Without a word
    /// neither figure is in force. The memory budget is asked beside it and
    /// after it ([`element_room`](Self::element_room)).
    #[inline]
    pub(super) fn check_node_budget(&self, arriving: u64) -> Result<(), ScriptEvaluationError> {
        if self.flags.is_none() {
            return Ok(());
        }
        self.check_the_words_budget(arriving)
    }

    /// [`check_node_budget`](Self::check_node_budget) under a word.
    fn check_the_words_budget(&self, arriving: u64) -> Result<(), ScriptEvaluationError> {
        let attempted = self.node_mem.saturating_add(arriving);
        if let Some(policy) = self.stack_memory_policy() {
            if attempted > policy as u64 {
                return Err(self.error(&format!(
                    "Stack size limit exceeded: {attempted} bytes, the stack memory policy is {policy} bytes."
                )));
            }
        }
        if let Some(consensus) = self.stack_memory_consensus() {
            if attempted > consensus as u64 {
                return Err(self.error(&format!(
                    "Stack size limit exceeded: {attempted} bytes, the stack memory consensus limit is {consensus} bytes."
                )));
            }
        }
        Ok(())
    }

    /// The decline carried from construction when a script's chunk-header
    /// memory exceeded the budget: the stored [`ScriptResourceLimit`] (whose
    /// `attempted` counts the headers alone), as a
    /// [`ScriptEvaluationError`] a caller branches on and never reads as
    /// invalid. Its message names the chunk headers charged when the budget
    /// was crossed and the budget.
    ///
    /// A walk that stalled at construction ([`WalkStop::Stalled`], which no
    /// script can cause) is reported in its own words with no resource limit,
    /// as [`SpendRun::count_step`]'s refusal is.
    #[cold]
    pub(super) fn construction_error(&self, stop: WalkStop) -> ScriptEvaluationError {
        let limit = match stop {
            WalkStop::Limit(limit) => limit,
            WalkStop::Stalled(length) => return self.error(&WalkStop::stalled_words(length)),
        };
        let message = format!(
            "Script chunk headers reach {} bytes, past the budget of {} bytes",
            limit.attempted, limit.limit
        );
        self.error(&message).with_resource_limit(limit)
    }

    /// Charge both programs' chunk-HEADER memory against the memory budget
    /// ([`memory_limit`](Self::memory_limit), the default where the caller sets
    /// none) and, for a `Chunks` program, materialise its chunks and
    /// truncated-push index (`program::charge_program`). What is charged stays
    /// charged for the run ([`held`](Self::held)), beside the stacks and the
    /// steps. A script whose headers would pass the budget is refused BEFORE
    /// the allocation and `construction_stop` carries the limit, so
    /// `validate`/`step` decline without judging it. The `Bytes` program
    /// charges the same `unit` per instruction by a cursor walk with no
    /// allocation, so one script has one answer whichever program runs it
    /// (design row 23, #1151 kept on the Bytes path).
    pub(super) fn materialise(&mut self) {
        use super::program::{charge_program, store_parsed};
        let budget = self.memory_limit();
        // ONE shared budget across BOTH scripts, not `budget` per script: the
        // headers both scripts materialise are charged once against `budget`
        // together, the second charged against what the first left, so a script
        // that fills the budget declines its partner before it allocates;
        // under `usize::MAX` both are uncapped. Neither program is
        // written until both are charged: a decline of the locking script holds
        // no chunk list of the unlocking script (the allocation path before
        // #601, pinned by `tests/script_chunk_materialisation_budget.rs`).
        let unit = size_of::<crate::script::chunk::ScriptChunk>();
        let (unlocking_mem, unlocking_parsed) =
            match charge_program(&self.unlocking_program, budget, unit) {
                Ok(charged) => charged,
                Err(stop) => {
                    self.construction_stop = Some(stop);
                    return;
                }
            };
        let remaining = left_of(budget as u64, unlocking_mem, usize::MAX as u64);
        let remaining = crate::primitives::saturating_usize(remaining);
        let locking_parsed = match charge_program(&self.locking_program, remaining, unit) {
            Ok((locking_mem, parsed)) => {
                self.program_mem = unlocking_mem.saturating_add(locking_mem);
                parsed
            }
            Err(WalkStop::Limit(mut limit)) => {
                // Reported against the one budget both scripts share: the
                // budget itself and the headers both had charged at the
                // crossing chunk.
                limit.limit = budget as u64;
                limit.attempted = limit.attempted.saturating_add(unlocking_mem);
                self.construction_stop = Some(WalkStop::Limit(limit));
                return;
            }
            Err(stop @ WalkStop::Stalled(_)) => {
                self.construction_stop = Some(stop);
                return;
            }
        };
        store_parsed(&mut self.unlocking_program, unlocking_parsed);
        store_parsed(&mut self.locking_program, locking_parsed);
    }

    /// The decline of an allocation the allocator refused (bsv-rs#331): with
    /// no local budget (`memory_limit: Some(usize::MAX)`), or on a host that
    /// holds less than the budget, the allocator's ceiling is the budget, and
    /// reaching it stops the evaluation as a budget does, never as an abort (on `wasm32` an abort
    /// is uncatchable). `limit` is the bytes both stacks held when it refused,
    /// `attempted` those and the `len` asked for. The reference's allocation
    /// failure (a `RangeError` from the JavaScript engine) propagates out of
    /// its `Transaction.verify` as neither verdict.
    pub(super) fn allocation_declined(&self, len: usize) -> ScriptEvaluationError {
        self.allocation_declined_holding(0, len)
    }

    /// [`allocation_declined`](Self::allocation_declined) of a step that holds
    /// `in_hand` bytes off the stacks (its popped operands, a number it is
    /// reading or encoding): `limit` counts them with both stacks, so a
    /// decline beside 600 MiB of operands does not say `exceeded 0 bytes`
    /// (the re-review of PR #370's third fold).
    pub(super) fn allocation_declined_holding(
        &self,
        in_hand: u64,
        len: usize,
    ) -> ScriptEvaluationError {
        let held = (self.stack_mem as u64)
            .saturating_add(self.alt_stack_mem as u64)
            .saturating_add(in_hand);
        let limit = ScriptResourceLimit {
            resource: ScriptResource::Stack,
            limit: held,
            attempted: held.saturating_add(len as u64),
            work_spent: None,
        };
        self.error(&limit.to_string()).with_resource_limit(limit)
    }

    /// Room for an element of `len` bytes, empty, allocated once the node's
    /// count and the memory budget hold it ([`element_room`](Self::element_room)),
    /// or the decline: the budget's, or the allocator's
    /// ([`allocation_declined`](Self::allocation_declined)).
    pub(super) fn element_with_capacity(
        &self,
        in_hand: u64,
        len: usize,
    ) -> Result<Vec<u8>, ScriptEvaluationError> {
        self.element_room(in_hand, len)?;
        let mut element = Vec::new();
        reserve_element(&mut element, len)
            .map_err(|_| self.allocation_declined_holding(in_hand, len))?;
        Ok(element)
    }

    /// A copy of `bytes` for the stack, or the allocator's decline; `bytes`
    /// still on a stack or in a script, the caller having asked the memory
    /// budget for the copy (`copy_room`).
    pub(super) fn copy_element(&self, bytes: &[u8]) -> Result<Vec<u8>, ScriptEvaluationError> {
        let mut element = Vec::new();
        reserve_element(&mut element, bytes.len())
            .map_err(|_| self.allocation_declined(bytes.len()))?;
        element.extend_from_slice(bytes);
        Ok(element)
    }

    /// A copy of `bytes`, popped and among the `in_hand` bytes the step holds
    /// off the stacks, its room asked first.
    pub(super) fn copy_element_holding(
        &self,
        in_hand: u64,
        bytes: &[u8],
    ) -> Result<Vec<u8>, ScriptEvaluationError> {
        let mut element = self.element_with_capacity(in_hand, bytes.len())?;
        element.extend_from_slice(bytes);
        Ok(element)
    }

    /// `len` zero bytes for the stack while the step holds `in_hand` bytes
    /// off the stacks, or the allocator's decline.
    pub(super) fn zeroed_element(
        &self,
        in_hand: u64,
        len: usize,
    ) -> Result<Vec<u8>, ScriptEvaluationError> {
        let mut element = self.element_with_capacity(in_hand, len)?;
        element.resize(len, 0);
        Ok(element)
    }

    /// [`Spend::work_spent`].
    pub(crate) fn work_spent(&self) -> u64 {
        self.work_spent
    }

    pub(super) fn charge_work(&mut self, cost: u64) -> Result<(), ScriptEvaluationError> {
        let Some(limit) = self.work_limit else {
            return Ok(());
        };
        match self.work_spent.checked_add(cost) {
            Some(next) if next <= limit => {
                self.work_spent = next;
                Ok(())
            }
            attempted => Err(self.work_error(attempted.unwrap_or(u64::MAX))),
        }
    }

    /// The work budget's decline: `Work budget exhausted: spent <n> units,
    /// budget <limit>` (the limit's `Display`).
    #[cold]
    #[inline(never)]
    fn work_error(&self, attempted: u64) -> ScriptEvaluationError {
        let limit = ScriptResourceLimit {
            resource: ScriptResource::Work,
            limit: self.work_limit.unwrap_or(u64::MAX),
            attempted,
            work_spent: Some(self.work_spent),
        };
        self.error(&limit.to_string()).with_resource_limit(limit)
    }
}

#[cfg(test)]
thread_local! {
    /// The unit tests' model of an allocator that refuses an element of more
    /// than this.
    static ELEMENT_CEILING: Cell<usize> = const { Cell::new(usize::MAX) };
    /// The unit tests' model of an allocator that refuses a stack its slots.
    static SLOTS_REFUSED: Cell<bool> = const { Cell::new(false) };
}

/// Room for `more` slots of `stack`, `exact` or grown by the vector's own rule,
/// asked of the allocator: its refusal is the caller's decline. Outside the unit
/// tests its body is the reservation alone.
pub(super) fn reserve_slots(
    stack: &mut Vec<Vec<u8>>,
    more: usize,
    exact: bool,
) -> Result<(), TryReserveError> {
    #[cfg(test)]
    let more = if SLOTS_REFUSED.with(Cell::get) {
        usize::MAX
    } else {
        more
    };
    if exact {
        stack.try_reserve_exact(more)
    } else {
        stack.try_reserve(more)
    }
}

/// Room for `len` more bytes of `element`, asked of the allocator: its
/// refusal is the caller's decline, never an abort. One function in every
/// build: outside the unit tests its body is `try_reserve_exact(len)` alone;
/// under `cfg(test)` the request is `modelled_request`'s.
pub(super) fn reserve_element(element: &mut Vec<u8>, len: usize) -> Result<(), TryReserveError> {
    #[cfg(test)]
    let len = modelled_request(element, len);
    element.try_reserve_exact(len)
}

/// The request the unit tests' allocator model makes: `usize::MAX`, a
/// refusal, for an element past `ELEMENT_CEILING`, else `len`.
#[cfg(test)]
fn modelled_request(element: &[u8], len: usize) -> usize {
    if element.len().saturating_add(len) > ELEMENT_CEILING.with(Cell::get) {
        usize::MAX
    } else {
        len
    }
}

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;

//! The local budgets and their declines: the element and memory bounds, the
//! node's stack memory policy and consensus figure, the work budget, and the resource-limit errors
//! (`ScriptResourceLimit`) they raise.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource, ScriptResourceLimit};
use crate::script::flags::DEFAULT_STACK_MEMORY_USAGE_POLICY;

use super::Spend;
use crate::script::chunk_budget::WalkStop;
#[cfg(test)]
use std::cell::Cell;
use std::collections::TryReserveError;

/// The per-stack memory budget, in bytes, that the 0.8 line applied in the
/// default evaluation mode when the caller set none: 32,000,000 bytes, each
/// stack apart (0.8.17's private `DEFAULT_MEMORY_LIMIT`).
///
/// It is NOT a default here: in the default mode `memory_limit: None` is
/// uncapped, as the reference's `Spend` is (bsv-rs#331, #1244). It is the
/// figure by number, for a caller that passes it as its budget:
/// `StreamVerifier::set_memory_limit`, the third parameter of
/// `Transaction::verify`, the one-input door's `InputRules::with_memory_limit`
/// or [`SpendParams::memory_limit`](crate::script::SpendParams::memory_limit).
///
/// Passed here it does not give the 0.8 line's answer on every script. It
/// bounds what the stacks hold, so a script whose stack passes it is declined
/// here as 0.8.17 declined it by default. It also bounds a single arithmetic
/// step's or number read's working memory (#1244), which 0.8.17 asked of the
/// allocator alone, never of this figure: an `OP_ADD` of two 9,000,000-byte
/// operands, judged by 0.8.17 under its default, is declined here under this
/// figure. A script that passes it is declined as a resource, never judged
/// invalid.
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

/// The local memory budget under a word when `memory_limit` is `None`: the
/// node's policy default ([`DEFAULT_STACK_MEMORY_USAGE_POLICY`],
/// `src/policy/policy.h:153`) on the block path as on the mempool path. The
/// block path has no protocol figure to take instead: a node's is its
/// operator's mandatory `-maxstackmemoryusageconsensus`
/// (`src/bitcoind.cpp:140-157`; 0 = `INT64_MAX`,
/// `src/configscriptpolicy.cpp:280-283`), and a library embedded in a wallet
/// cannot honor an unbounded budget by default.
const WORD_MEMORY_LIMIT: usize = DEFAULT_STACK_MEMORY_USAGE_POLICY;

/// Maximum number of keys in a multisig (`i32::MAX` for BSV)
pub(super) const MAX_MULTISIG_KEY_COUNT: i64 = i32::MAX as i64;

impl Spend {
    /// The LOCAL memory budget in force: `SpendParams::memory_limit` when it
    /// is `Some`, in every mode (in the TypeScript default mode each stack
    /// apart, counting the bytes alone, as that SDK counts). Otherwise, in
    /// the default mode, none: `usize::MAX`, uncapped, as the reference's
    /// `Spend` is without a `memoryLimit` (`Number.POSITIVE_INFINITY`,
    /// `ts-stack@edf6e03` `Spend.ts:295-296`; bsv-rs#331), an allocation the
    /// allocator refuses a decline, the 1 GiB element bound held at a push,
    /// `OP_CAT`, `OP_NUM2BIN` and `OP_LSHIFTNUM`, and at an arithmetic result
    /// a decline judged before `BigNumber` allocates it (bsv-rs#374,
    /// `arithmetic_room.rs`), and a memory budget bounds memory, never time
    /// (`work_limit` does); a caller that wants a figure passes it
    /// (`Some(32_000_000)` was `None`'s); under a word, 100,000,000 bytes on the node's count,
    /// one budget over both stacks with [`STACK_ELEMENT_OVERHEAD`](crate::script::flags::STACK_ELEMENT_OVERHEAD) bytes per
    /// element (the node's policy default, `src/policy/policy.h:153`, on the
    /// block path as on the mempool path: a node's block-path budget is its
    /// operator's mandatory `-maxstackmemoryusageconsensus`,
    /// `src/bitcoind.cpp:140-157`, 0 meaning `INT64_MAX`,
    /// `src/configscriptpolicy.cpp:280-283`, so there is no protocol figure to
    /// adopt; `Some(usize::MAX)` models a node run with 0, and `Some(X)` a node
    /// set to `X` only as a decline above `X`: that node's verdict is
    /// [`set_stack_memory_consensus`](Self::set_stack_memory_consensus)). Exhausting it stops
    /// the evaluation with a resource limit
    /// ([`ScriptEvaluationError::resource_limit`]): the evaluator declines to go
    /// on, it does not decide, and a caller that judges validity must not read
    /// that `Err` as invalid.
    pub fn memory_limit(&self) -> usize {
        self.memory_limit.unwrap_or_else(|| {
            if self.flags.is_some() {
                WORD_MEMORY_LIMIT
            } else {
                usize::MAX
            }
        })
    }

    /// The budget a single STEP's working memory (the transient it holds past
    /// its operands, `step_peak` in `arithmetic_room.rs`) is charged against
    /// before the step runs (bsv-rs#1244) — the ONE place every step guard
    /// ([`arithmetic_room`](Self::arithmetic_room),
    /// [`number_room`](Self::number_room)) takes it from, so a new door, which
    /// builds a [`Spend`] and runs a step through those guards, cannot forget
    /// it. It is the caller's
    /// [`SpendParams::memory_limit`](crate::script::SpendParams::memory_limit)
    /// when set (so a caller's budget caps its steps too, in the default mode)
    /// and [`u64::MAX`], unbounded, when `None`: a do-nothing caller's step
    /// follows the reference's `Spend`, uncapped (`ts-stack@edf6e03`
    /// `Spend.ts:295-296`; bsv-rs#331), as element STORAGE does, so no outside
    /// input is refused by default for its size. UNDER A WORD it is
    /// [`u64::MAX`] too: the word path models the node, which bounds the stack
    /// memory COUNT (the consensus or policy VERDICT,
    /// [`stack_memory_consensus`](Self::stack_memory_consensus),
    /// [`stack_memory_policy`](Self::stack_memory_policy), charged where the
    /// node charges it, at [`check_node_budget`](Self::check_node_budget)), not
    /// a single step's transient, which the node does not count; a consensus
    /// oracle selecting the word is bounded by those verdicts alone, its
    /// operands held to the node's count so a step's transient cannot outrun
    /// it. A step whose projected peak passes the budget is declined
    /// ([`ScriptResource::Stack`]) before any allocation, never read as a
    /// verdict ([`Error::ScriptEvaluationDeclined`](crate::Error)); a caller on
    /// a memory-tight host that takes input from outside passes its own
    /// `Some(n)`, which bounds its steps and its element storage alike.
    pub(super) fn step_memory_budget(&self) -> u64 {
        if self.flags.is_some() {
            return u64::MAX;
        }
        self.memory_limit.map_or(u64::MAX, |bytes| bytes as u64)
    }

    /// The mempool path's stack memory budget whose excess is a VERDICT, in
    /// force: `None` in the default mode and on the block path (whose verdict
    /// is [`stack_memory_consensus`](Self::stack_memory_consensus)); on the
    /// mempool path the policy of
    /// [`set_stack_memory_policy`](Self::set_stack_memory_policy)
    /// ([`ScriptFlags::max_stack_memory_usage`](crate::script::ScriptFlags::max_stack_memory_usage)). A growth that would take the
    /// node's count above it is refused before it happens, as the reference
    /// refuses it (`limitedstack.cpp:202-205`, `SCRIPT_ERR_STACK_SIZE`,
    /// `interpreter.cpp:1815-1817`): `Stack size limit exceeded: N bytes, the
    /// stack memory policy is M bytes.`
    pub fn stack_memory_policy(&self) -> Option<usize> {
        self.flags
            .and_then(|word| word.max_stack_memory_usage(self.stack_memory_policy))
    }

    /// The node's `-maxstackmemoryusagepolicy` for a word on the mempool path
    /// (`src/policy/policy.h:153`, 100,000,000 bytes by default; 0 selects no
    /// policy verdict, as the node sets a policy of 0 to `INT64_MAX`,
    /// `src/configscriptpolicy.cpp:289-292`). A block word and the default
    /// mode ignore it. The local budget is `SpendParams::memory_limit`, a
    /// separate knob: the policy's verdict fires at its figure whatever the
    /// local budget, and the local budget stops the evaluation below it.
    pub fn set_stack_memory_policy(&mut self, bytes: usize) {
        self.stack_memory_policy = bytes;
    }

    /// The block path's stack memory budget whose excess is a VERDICT, in
    /// force: the figure of
    /// [`set_stack_memory_consensus`](Self::set_stack_memory_consensus) under a
    /// word without the mempool bits, when it is not 0; `None` otherwise (the
    /// default mode, the mempool word, no figure given). The node picks it on
    /// that path (`GetMaxStackMemoryUsage`, `src/configscriptpolicy.cpp:139-154`
    /// at bitcoin-sv v1.2.3) and refuses a growth above it before it happens
    /// (`limitedstack.cpp:202-205`, `SCRIPT_ERR_STACK_SIZE`,
    /// `interpreter.cpp:1815-1817`): `Stack size limit exceeded: N bytes, the
    /// stack memory consensus limit is M bytes.` (bsv-rs#38).
    pub fn stack_memory_consensus(&self) -> Option<usize> {
        match self.flags {
            Some(word) if !word.is_mempool_word() && self.stack_memory_consensus != 0 => {
                Some(self.stack_memory_consensus)
            }
            _ => None,
        }
    }

    /// The node's `-maxstackmemoryusageconsensus` for a word on the block path,
    /// a setting the node does not start without (`src/bitcoind.cpp:140-157`);
    /// 0, the default here, selects no verdict, as the node sets 0 to
    /// `INT64_MAX` (`src/configscriptpolicy.cpp:280-287`,
    /// `src/consensus/consensus.h:82`). The mempool word and the default mode
    /// ignore it. The node refuses at start a policy above it (`:298-305`);
    /// this interpreter takes both figures as given and judges each path by its
    /// own. The local budget (`SpendParams::memory_limit`) is a separate knob:
    /// below this figure it stops the evaluation first, with a decline.
    pub fn set_stack_memory_consensus(&mut self, bytes: usize) {
        self.stack_memory_consensus = bytes;
    }

    /// Whether the node's count may reach `attempted` bytes. Above the stack
    /// memory policy or consensus figure in force
    /// ([`stack_memory_policy`](Self::stack_memory_policy),
    /// [`stack_memory_consensus`](Self::stack_memory_consensus)) it is the
    /// reference's verdict: `LimitedStack::increaseCombinedStackSize`
    /// throws before the growth (`limitedstack.cpp:202-205`), caught as
    /// `SCRIPT_ERR_STACK_SIZE` (`interpreter.cpp:1815-1817`). Above the local
    /// budget ([`memory_limit`](Self::memory_limit)) it is a resource limit.
    /// The verdicts are tested first: they need nothing allocated.
    pub(super) fn check_node_budget(&self, attempted: u64) -> Result<(), ScriptEvaluationError> {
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
        if attempted > self.memory_limit() as u64 {
            return Err(self.resource_error(
                ScriptResource::Stack,
                crate::primitives::saturating_usize(attempted),
            ));
        }
        Ok(())
    }

    /// A LOCAL resource-limit error (the reference's `ScriptResourceLimitError`):
    /// the same message shape (`<label> has exceeded <limit> bytes`, the
    /// limit's `Display`) plus the structured `resource_limit` a caller can
    /// branch on.
    pub(super) fn resource_error(
        &self,
        resource: ScriptResource,
        attempted: usize,
    ) -> ScriptEvaluationError {
        let limit = ScriptResourceLimit {
            resource,
            limit: self.memory_limit() as u64,
            attempted: attempted as u64,
            work_spent: None,
        };
        self.error(&limit.to_string()).with_resource_limit(limit)
    }

    /// The decline carried from construction when a script's chunk-header
    /// memory exceeded the budget: the stored [`ScriptResourceLimit`] (whose
    /// `limit` is the chunk budget, not `memory_limit()`), as a
    /// [`ScriptEvaluationError`] a caller branches on and never reads as
    /// invalid. Its message names the chunk headers charged when the budget
    /// was crossed and the budget.
    ///
    /// A walk that stalled at construction ([`WalkStop::Stalled`], which no
    /// script can cause) is reported in its own words with no resource limit,
    /// as [`Spend::count_step`]'s refusal is.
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

    /// Charge both programs' chunk-HEADER memory under the budget in force and,
    /// for a `Chunks` program, materialise its chunks and truncated-push index
    /// (`program::charge_program`). The budget is the caller's `memory_limit`
    /// where set (floored at the default ceiling, so a tight stack budget never
    /// lowers it below the default and a moderate script is not refused at
    /// construction), and UNCAPPED when `memory_limit` is `None`: a caller that
    /// sets nothing materialises every script the default mode's `Spend`
    /// materialises (as `memory_limit: None` is uncapped for the stack budget
    /// too). A script whose headers would exceed a set budget is refused BEFORE
    /// the allocation and `construction_stop` carries the limit, so
    /// `validate`/`step` decline without judging it. The `Bytes` program
    /// charges the same `unit` per instruction by a cursor walk with no
    /// allocation, so the decline is byte-identical to the chunk path's
    /// (design row 23, #1151 kept on the Bytes path).
    pub(super) fn materialise(&mut self, memory_limit: Option<usize>) {
        use super::program::{charge_program, store_parsed};
        let default = crate::script::script::DEFAULT_CHUNK_HEADER_LIMIT;
        let budget = memory_limit.map_or(usize::MAX, |limit| limit.max(default));
        // ONE shared budget across BOTH scripts, not `budget` per script: the
        // headers both scripts materialise are charged once against `budget`
        // together, the second charged against what the first left, so a script
        // that fills a set budget declines its partner before it allocates;
        // with no budget (`usize::MAX`) both are uncapped. Neither program is
        // written until both are charged: a decline of the locking script holds
        // no chunk list of the unlocking script (the allocation path before
        // #601, pinned by `tests/script_chunk_materialisation_budget.rs`).
        let unit = core::mem::size_of::<crate::script::chunk::ScriptChunk>();
        let (unlocking_mem, unlocking_parsed) =
            match charge_program(&self.unlocking_program, budget, unit) {
                Ok(charged) => charged,
                Err(stop) => {
                    self.construction_stop = Some(stop);
                    return;
                }
            };
        let remaining = budget.saturating_sub(unlocking_mem);
        let locking_parsed = match charge_program(&self.locking_program, remaining, unit) {
            Ok((_, parsed)) => parsed,
            Err(WalkStop::Limit(mut limit)) => {
                // Reported against the one budget both scripts share: the
                // budget itself and the headers both had charged at the
                // crossing chunk.
                limit.limit = budget as u64;
                limit.attempted = limit.attempted.saturating_add(unlocking_mem as u64);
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
    /// no local budget (the default mode's `memory_limit: None`, or
    /// `Some(usize::MAX)`) the allocator's ceiling is the budget, and reaching it stops the
    /// evaluation as a budget does, never as an abort (on `wasm32` an abort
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

    /// Room for an element of `len` bytes, empty, or the allocator's decline
    /// ([`allocation_declined`](Self::allocation_declined)).
    pub(super) fn element_with_capacity(
        &self,
        in_hand: u64,
        len: usize,
    ) -> Result<Vec<u8>, ScriptEvaluationError> {
        let mut element = Vec::new();
        reserve_element(&mut element, len)
            .map_err(|_| self.allocation_declined_holding(in_hand, len))?;
        Ok(element)
    }

    /// A copy of `bytes` for the stack, or the allocator's decline; `bytes`
    /// still on a stack.
    pub(super) fn copy_element(&self, bytes: &[u8]) -> Result<Vec<u8>, ScriptEvaluationError> {
        self.copy_element_holding(0, bytes)
    }

    /// [`copy_element`](Self::copy_element) while the step holds `in_hand`
    /// bytes off the stacks (`bytes` among them when popped).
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

    /// Work charged in this evaluation when a work budget is configured.
    /// Unbounded evaluations do not calculate hash costs.
    pub fn work_spent(&self) -> u64 {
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
            attempted => {
                let attempted = attempted.unwrap_or(u64::MAX);
                self.work_declined = Some(attempted);
                Err(self.work_error(attempted))
            }
        }
    }

    /// The work budget's decline: `Work budget exhausted: spent <n> units,
    /// budget <limit>` (the limit's `Display`).
    pub(super) fn work_error(&self, attempted: u64) -> ScriptEvaluationError {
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

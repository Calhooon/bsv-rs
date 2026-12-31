//! The public [`Spend`]: an evaluation that owns its two scripts, over the one
//! interpreter ([`SpendRun`]) the crate's input core runs on scripts lent to
//! it (#91). Its doors pass on, a setter's starting the run over; every rule is
//! the run's.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;
use std::sync::Arc;

use super::program::select_program;
use super::{
    ScriptEvaluationError, ScriptFlags, SighashSource, Spend, SpendParams, SpendRun, TxInput,
    TxSighashCache, TxSpendParams,
};

// Where the run stands and how deep its stacks are, never a stack's bytes or a script:
// a stack can hold up to the memory limit.
impl fmt::Debug for Spend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spend")
            .field("input_index", &self.run.input_index)
            .field("source_output_index", &self.run.source_output_index)
            .field("source_satoshis", &self.run.source_satoshis)
            .field("program_counter", &self.run.program_counter)
            .field("stack_depth", &self.run.stack.len())
            .field("alt_stack_depth", &self.run.alt_stack.len())
            .field("work_spent", &self.run.work_spent)
            .finish_non_exhaustive()
    }
}

impl Spend {
    /// Creates a new Spend validator from the given parameters. The input
    /// list is `other_inputs` with this input inserted at `input_index` (at
    /// the end when the index is past them), built once here.
    pub fn new(params: SpendParams) -> Self {
        let ours = TxInput {
            txid: params.source_txid,
            output_index: params.source_output_index,
            // The signed input's own script is never read by the sighash (the
            // scriptCode is the subscript the program builds, not this field),
            // so hold no copy of the unlocking script here beside the program
            // that owns it; the stream verifier builds its inputs the same way.
            script: Vec::new(),
            sequence: params.input_sequence,
        };
        let mut inputs = params.other_inputs;
        inputs.insert(params.input_index.min(inputs.len()), ours);
        let transaction = Arc::new(TxSighashCache::new(
            params.transaction_version,
            inputs,
            params.outputs,
            params.lock_time,
        ));
        let run = SpendRun::from_parts(
            SighashSource::Owned(transaction),
            params.input_index,
            (params.source_txid, params.source_output_index),
            params.source_satoshis,
            select_program(params.unlocking_script.into_script()),
            select_program(params.locking_script.into_script()),
            params.memory_limit,
            params.work_limit,
        );
        Self { run }
    }

    /// A spend of input `input_index` of a transaction shared among the
    /// spends of its inputs: nothing is copied per input, and the BIP-143
    /// midstates are computed at most once per transaction
    /// ([`TxSighashCache`]). The outpoint and sequence are the transaction's
    /// input's. The verdict is [`Spend::new`]'s for the same transaction.
    ///
    /// # Errors
    ///
    /// `input_index` names no input of the transaction.
    pub fn with_transaction(params: TxSpendParams) -> crate::Result<Self> {
        let input = input_of(&params.transaction, params.input_index)?;
        let outpoint = (input.txid, input.output_index);
        let run = SpendRun::from_parts(
            SighashSource::Owned(params.transaction),
            params.input_index,
            outpoint,
            params.source_satoshis,
            select_program(params.unlocking_script.into_script()),
            select_program(params.locking_script.into_script()),
            params.memory_limit,
            params.work_limit,
        );
        Ok(Self { run })
    }

    /// Makes a setting and starts the run over, so that one run is judged under
    /// one set of settings from its start to its end: every setter goes by here.
    fn make(&mut self, setting: impl FnOnce(&mut SpendRun<'static>)) {
        setting(&mut self.run);
        self.run.reset();
    }

    /// The LOCAL memory budget in force: `SpendParams::memory_limit` when it
    /// is `Some`, in every mode; otherwise 32,000,000 bytes, in every mode
    /// (GHSA-752g-c73c-cpq3), and `Some(usize::MAX)` opts out of it. It is one
    /// budget over what the run holds: the elements of both stacks, each at its
    /// size and [`STACK_ELEMENT_OVERHEAD`](crate::script::flags::STACK_ELEMENT_OVERHEAD)
    /// bytes, the chunk headers of both scripts, the element arriving, and a
    /// step's operands and working memory, together and judged before each is
    /// allocated; a stack's reserved slots count in place of its elements'
    /// overhead where they are more. Beside the budget: an allocation the
    /// allocator refuses is a decline, the 1 GiB element bound is held at a
    /// push, `OP_CAT`, `OP_NUM2BIN` and `OP_LSHIFTNUM`, and at an arithmetic
    /// result a decline judged before the number is allocated (bsv-rs#374,
    /// `arithmetic_room.rs`). A memory budget bounds memory, never time
    /// (`work_limit` does); on a host with less memory than the default allows
    /// a caller passes its own smaller figure. Under a word the node's count and
    /// its verdicts stand beside it, unchanged. A node's block-path budget is its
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
        self.run.memory_limit()
    }

    /// The mempool path's stack memory budget whose excess is a VERDICT, in
    /// force: `None` in the default mode and on the block path (whose verdict
    /// is [`stack_memory_consensus`](Self::stack_memory_consensus)), and for a
    /// coin from before Genesis; on the mempool path the policy of
    /// [`set_stack_memory_policy`](Self::set_stack_memory_policy)
    /// ([`ScriptFlags::max_stack_memory_usage`](crate::script::ScriptFlags::max_stack_memory_usage)). A growth that would take the
    /// node's count above it is refused before it happens, as the reference
    /// refuses it (`limitedstack.cpp:202-205`, `SCRIPT_ERR_STACK_SIZE`,
    /// `interpreter.cpp:1815-1817`): `Stack size limit exceeded: N bytes, the
    /// stack memory policy is M bytes.`
    pub fn stack_memory_policy(&self) -> Option<usize> {
        self.run.stack_memory_policy()
    }

    /// The node's `-maxstackmemoryusagepolicy` for a word on the mempool path
    /// (`src/policy/policy.h:153`, 100,000,000 bytes by default; 0 selects no
    /// policy verdict, as the node sets a policy of 0 to `INT64_MAX`,
    /// `src/configscriptpolicy.cpp:289-292`). A block word and the default
    /// mode ignore it. The local budget is `SpendParams::memory_limit`, a
    /// separate knob: the policy's verdict fires at its figure whatever the
    /// local budget, and the local budget stops the evaluation below it.
    pub fn set_stack_memory_policy(&mut self, bytes: usize) {
        self.make(|run| run.set_stack_memory_policy(bytes));
    }

    /// The block path's stack memory budget whose excess is a VERDICT, in
    /// force: the figure of
    /// [`set_stack_memory_consensus`](Self::set_stack_memory_consensus) under a
    /// word without the mempool bits, when it is not 0; `None` otherwise (the
    /// default mode, the mempool word, a coin from before Genesis, no figure
    /// given). The node picks it on
    /// that path (`GetMaxStackMemoryUsage`, `src/configscriptpolicy.cpp:139-154`
    /// at bitcoin-sv v1.2.3) and refuses a growth above it before it happens
    /// (`limitedstack.cpp:202-205`, `SCRIPT_ERR_STACK_SIZE`,
    /// `interpreter.cpp:1815-1817`): `Stack size limit exceeded: N bytes, the
    /// stack memory consensus limit is M bytes.` (bsv-rs#38).
    pub fn stack_memory_consensus(&self) -> Option<usize> {
        self.run.stack_memory_consensus()
    }

    /// The node's `-maxstackmemoryusageconsensus` for a word on the block path,
    /// a setting the node does not start without (`src/bitcoind.cpp:140-157`);
    /// 0, the default here, selects no verdict, as the node sets 0 to
    /// `INT64_MAX` (`src/configscriptpolicy.cpp:280-287`,
    /// `src/consensus/consensus.h:82`). The mempool word and the default mode
    /// ignore it. The node refuses at start a policy above it (`:298-305`);
    /// this interpreter takes both figures as given and judges each path by its
    /// own. The local budget (`SpendParams::memory_limit`) is a separate knob:
    /// below this figure it stops the evaluation before it, with a decline.
    pub fn set_stack_memory_consensus(&mut self, bytes: usize) {
        self.make(|run| run.set_stack_memory_consensus(bytes));
    }

    /// Work charged in this evaluation when a work budget is configured.
    /// Unbounded evaluations do not calculate hash costs.
    pub fn work_spent(&self) -> u64 {
        self.run.work_spent()
    }

    /// The script-number length limit in force: `None` in the TypeScript
    /// default mode (the SDK reads a number of any length); under a word the
    /// reference's limit ([`ScriptFlags::max_script_num_length`](crate::script::ScriptFlags::max_script_num_length)) for the
    /// coin's era (4 bytes for a coin from before Genesis), following
    /// [`set_utxo_after_chronicle`](Self::set_utxo_after_chronicle), and on
    /// the mempool path the policy of
    /// [`set_script_num_length_policy`](Self::set_script_num_length_policy).
    /// Applied before the decode at every read (`script_num.cpp:62-68`), on
    /// every arithmetic result before it is pushed (`164`, `194`, `214`,
    /// `301-315`), at `OP_BIN2NUM`'s result (`interpreter.cpp:1789-1790`), and
    /// as 4 bytes on `OP_CHECKMULTISIG`'s counts (`1519-1525`, `1550-1552`).
    pub fn max_script_num_length(&self) -> Option<usize> {
        self.run.max_script_num_length()
    }

    /// The node's `-maxscriptnumlengthpolicy` for a word on the mempool path
    /// (`src/policy/policy.h:156`, 10,000 bytes by default; 0 selects the
    /// consensus limit of the coin's era). A block word and the default mode
    /// ignore it.
    pub fn set_script_num_length_policy(&mut self, bytes: usize) {
        self.make(|run| run.set_script_num_length_policy(bytes));
    }

    /// Overrides MINIMALDATA enforcement (script-number and push minimality).
    ///
    /// Default follows ts-sdk: enforced for version <= 1 transactions, relaxed
    /// for version > 1 read unsigned, as `readUInt32LE` reads it (#418). Called after [`set_flags`](Self::set_flags),
    /// it overrides the rule the word derived.
    pub fn set_require_minimal(&mut self, require: bool) {
        self.make(|run| run.set_require_minimal(require));
    }

    /// Overrides the push-only unlocking-script check.
    ///
    /// Default follows ts-sdk: enforced for version <= 1 transactions, relaxed
    /// for version > 1, the version read unsigned (`#shouldEnforceSigPushOnly()`
    /// is `!#isRelaxed()`, `Spend.ts:319-321,365-369` at `ts-stack@edf6e03`;
    /// #816, decided on 2026-11-09: every version until then).
    /// `true` restores the older refusal at every version; `false` runs a
    /// non-push-only unlocking script at version 1 too. Called after
    /// [`set_flags`](Self::set_flags), it overrides the rule the word derived
    /// (the node requires push-only unlocking scripts post-Chronicle only for
    /// version <= 1).
    pub fn set_require_push_only(&mut self, require: bool) {
        self.make(|run| run.set_require_push_only(require));
    }

    /// Applies a verification flag word: every rule this interpreter enforces
    /// is re-derived from `flags` and the transaction version exactly as
    /// bitcoin-sv v1.2.2 derives it at the rule's site, including its version
    /// gate `EnforceNonMalleability` (`interpreter.cpp:40-44`; the table on
    /// [`ScriptFlags`]). The TypeScript default mode's switches are replaced,
    /// not merged; `set_require_minimal` and `set_require_push_only` override
    /// a derived rule when called afterwards.
    ///
    /// The memory budget follows the word too: the node's stack memory count
    /// and, on the mempool path, its policy verdict ([`memory_limit`](Self::memory_limit),
    /// [`stack_memory_policy`](Self::stack_memory_policy)); on the block path the
    /// consensus figure's verdict, when one is given
    /// ([`stack_memory_consensus`](Self::stack_memory_consensus)).
    ///
    /// A consensus oracle selects the block word:
    ///
    /// ```rust,ignore
    /// spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    /// ```
    ///
    /// A word this interpreter cannot honor ([`ScriptFlags::check`]) is
    /// accepted here and refused by [`validate`](Self::validate), as the
    /// reference refuses an invalid word at `VerifyScript`
    /// (`interpreter.cpp:2312-2313`).
    pub fn set_flags(&mut self, flags: ScriptFlags) {
        self.make(|run| run.set_flags(flags));
    }

    /// Overrides the UTXO's era for the re-enabled opcodes: `true` runs
    /// `OP_2MUL`, `OP_2DIV`, `OP_VER`, `OP_VERIF`, `OP_VERNOTIF` and the
    /// Chronicle meanings of `0xb3`-`0xb7` (a coin created after Chronicle),
    /// `false` keeps them disabled, `BAD_OPCODE` or NOPs as before it; under a
    /// word it also selects the number length, but for a coin from before
    /// Genesis, whose numbers stay at most 4 bytes. All ten opcodes run by default
    /// at every version (bsv-rs#397); under a word both switches derive from
    /// `UTXO_AFTER_CHRONICLE`. The hash-type gate is separate: version > 1
    /// in the default mode, the word's `CHRONICLE` bit under a word. Called
    /// after [`set_flags`](Self::set_flags), this overrides the UTXO bit.
    pub fn set_utxo_after_chronicle(&mut self, after: bool) {
        self.make(|run| run.set_utxo_after_chronicle(after));
    }

    /// The flag word applied by [`set_flags`](Self::set_flags), or `None` in
    /// the TypeScript default mode.
    pub fn flags(&self) -> Option<ScriptFlags> {
        self.run.flags()
    }

    /// Executes a single instruction (step).
    ///
    /// # Returns
    ///
    /// `Ok(true)` if execution should continue, `Ok(false)` if the script is complete.
    ///
    /// # Errors
    ///
    /// A [`ScriptEvaluationError`] at the instruction in hand. Its
    /// `resource_limit` is `Some` for a decline, the script not judged: the
    /// chunk headers past the memory budget at construction, the work budget
    /// spent, a stack past its memory budget, or an element or a stack slot
    /// the budget or the allocator refuses. It is `None` for a verdict on the
    /// script: an `OP_IF`, `OP_NOTIF` or `OP_ELSE` left open at the end of the
    /// unlocking script, a push that declares more bytes than the script
    /// holds, a push over `MAX_SCRIPT_ELEMENT_SIZE`, a disabled opcode, a push
    /// not minimally encoded where the rules ask it, a rule of a coin judged
    /// as one from before Genesis, under a flag word the node's stack memory
    /// policy or consensus limit passed, or the opcode's own failure. It is
    /// `None` too for a defect of the interpreter, failed closed: a script
    /// whose chunk walk stalled at construction, a script it cannot read in
    /// place, or a step past the most its scripts allow.
    ///
    /// The run's opening step refuses, ahead of any instruction, what
    /// [`validate`](Self::validate) refuses there: a flag word this interpreter
    /// cannot honor or one the reference refuses, and an unlocking script that
    /// is not push-only where the rules ask it. What the scripts leave on the
    /// stack and the pay-to-script-hash step of a coin from before Genesis are
    /// judged by [`validate`](Self::validate) alone.
    ///
    /// After any calls, a step answers, and leaves every accessor, as a new
    /// `Spend` with the settings in force does at the same point of its run;
    /// once the run has ended it executes nothing and repeats the end, which is
    /// the refusal that a step or [`validate`](Self::validate) gave, or
    /// `Ok(false)` where there is none.
    pub fn step(&mut self) -> Result<bool, ScriptEvaluationError> {
        self.run.step()
    }

    /// Resets the interpreter state for re-execution, with the whole of both budgets.
    ///
    /// After any calls, this leaves a new `Spend` with the settings in force: the
    /// run's steps, its work and its end are forgotten.
    ///
    /// Every setter of this type does the same, so a run is judged under one set
    /// of settings from its start to its end.
    ///
    /// The next run is charged the work the first was: a sighash midstate this
    /// spend paid for stays in the transaction's cache and is charged again.
    pub fn reset(&mut self) {
        self.run.reset();
    }

    /// Validates the spend by executing both scripts.
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the spend is valid, or an error describing why validation failed.
    ///
    /// # Errors
    ///
    /// A [`ScriptEvaluationError`]. Ahead of any step: a chunk decline at
    /// construction, as [`step`](Self::step) gives it; a flag word this
    /// interpreter cannot honor or one the reference refuses; an unlocking
    /// script that is not push-only where the rules ask it. Then every error
    /// of [`step`](Self::step), whose `resource_limit` says a decline from a
    /// verdict. After the last step, a verdict: an `OP_IF`, `OP_NOTIF` or
    /// `OP_ELSE` left open at the end, a stack other than one element under
    /// the clean stack rule, an empty stack, or a top element that is not
    /// truthy. Under a word for a coin from before Genesis (one without
    /// `UTXO_AFTER_GENESIS`) that is locked to a script hash, the redeem
    /// script then runs, on the stack the other pushes leave, and the clean
    /// stack is judged after it.
    ///
    /// After any calls, it answers, and leaves every accessor, as a new `Spend`
    /// with the settings in force does asked once; a run already judged, or
    /// ended by a refusal, executes nothing and gives its answer again.
    pub fn validate(&mut self) -> Result<bool, ScriptEvaluationError> {
        self.run.validate()
    }
}

/// The input of `transaction` a spend names, or the refusal of an index that
/// names none.
pub(super) fn input_of(transaction: &TxSighashCache, index: usize) -> crate::Result<&TxInput> {
    let inputs = transaction.inputs();
    inputs.get(index).ok_or_else(|| {
        crate::Error::ScriptExecutionError(format!(
            "input index {index} out of range (transaction has {} inputs)",
            inputs.len()
        ))
    })
}

/// The unit tests of the interpreter build the run itself, whose fields they
/// read and set, by the public constructor.
#[cfg(test)]
pub(super) type OwnedRun = SpendRun<'static>;

#[cfg(test)]
impl OwnedRun {
    pub(super) fn new(params: SpendParams) -> Self {
        Spend::new(params).run
    }
}

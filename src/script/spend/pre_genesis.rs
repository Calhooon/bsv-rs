//! The consensus rules of a coin created before Genesis: under a word that
//! says so (one without `UTXO_AFTER_GENESIS`, #1850), and for the default
//! mode's doors that prove the coin's height (GHSA-h4m7-c6p8-725m).
//!
//! A coin is judged by the era of the block that created it
//! (`IsUtxoAfterGenesis`, bitcoin-sv v1.2.3 `src/script/interpreter.cpp:411`).
//! For a coin from before Genesis the rule set is the post-Genesis one plus
//! these rules (every pre-Genesis site of that interpreter; the others
//! compute the same value):
//!
//! | rule | site |
//! |---|---|
//! | each script at most 10,000 bytes | `2290`, `consensus.h:58` |
//! | a push at most 520 bytes, executed or not | `455`, `script.h:29` |
//! | at most 500 opcodes above `OP_16` per script, executed or not, plus each `OP_CHECKMULTISIG`'s keys | `466-467`, `1534-1535`, `consensus.h:40` |
//! | `OP_2MUL`, `OP_2DIV` disabled, executed or not | `360-375`, `470` |
//! | `OP_VERIF`, `OP_VERNOTIF` a bad opcode, executed or not | `773-779` |
//! | `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY` enforced (5-byte operand) | `519-600`, `2165-2235` |
//! | an executed `OP_RETURN` fails the script | `856-871` |
//! | a number operand at most 4 bytes (results unbounded; `OP_BIN2NUM`'s result bounded) | `consensus.h:62`, `1789-1790` |
//! | `OP_CAT`'s result and `OP_NUM2BIN`'s size at most 520 bytes | `1699-1702`, `1752-1753` |
//! | at most 20 keys in `OP_CHECKMULTISIG` | `1531`, `consensus.h:50` |
//! | main and alt stack together at most 1,000 elements | `1800-1803`, `script.h:32` |
//! | the opcodes of a coin from before Chronicle | `411-427` |
//! | any number of `OP_ELSE` for one `OP_IF` | `829` |
//! | no stack memory figure of a node's | `configscriptpolicy.cpp:139-147` |
//! | the redeem step of a pay-to-script-hash coin, on the stack kept before the locking script ran, the clean stack judged after it | `2354`, `2380-2438` |
//!
//! Under a word these run in its one evaluation, each beside the word's own
//! rules; the two lock-time opcodes are enforced when the word carries their
//! flags, and the redeem step ([`SpendRun::redeem_step`]) when it carries
//! `P2SH`.
//!
//! In the default mode the door runs this as a SECOND evaluation of an input its first
//! evaluation found valid ([`Spend::pre_genesis_refusal`]). The first
//! evaluation is the default mode with the Genesis-gated conditional rule
//! judged by the coin's era (a second `OP_ELSE` for one `OP_IF` allowed, the
//! `829` row of this table); the second evaluation adds the other rules above.
//! The answer is valid only when both are, so an answer can only move from
//! valid to refused, and only where these rules refuse.
//! A refusal the first evaluation gives keeps its words. The second evaluation runs under the input
//! budget left after the first (#1899), so a configured work budget holds both
//! evaluations of an input, not the first alone; its own rules bound it besides
//! (each script at most 10,000 bytes, at most 500 opcodes, elements of at most
//! 520 bytes).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    flags::ScriptFlags,
    op::{OP_16, OP_2DIV, OP_2MUL, OP_NOP2, OP_NOP3, OP_VERIF, OP_VERNOTIF},
};

#[cfg(doc)]
use super::Spend;
use super::{limits::element_bytes, SpendRun, PUSH_ONLY};

/// `MAX_SCRIPT_ELEMENT_SIZE_BEFORE_GENESIS` (`src/script/script.h:29`).
const ELEMENT: usize = 520;
/// [`ELEMENT`] as a script number's value.
const ELEMENT_VALUE: i64 = 520;
/// `MAX_STACK_ELEMENTS_BEFORE_GENESIS` (`src/script/script.h:32`).
const STACK: usize = 1_000;
/// `MAX_OPS_PER_SCRIPT_BEFORE_GENESIS` (`src/consensus/consensus.h:40`).
const OPS: u64 = 500;
/// `MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS` (`src/consensus/consensus.h:50`).
const KEYS: i64 = 20;
/// `MAX_SCRIPT_SIZE_BEFORE_GENESIS` (`src/consensus/consensus.h:58`).
const SCRIPT: usize = 10_000;
/// `MAX_SCRIPT_NUM_LENGTH_BEFORE_GENESIS` (`src/consensus/consensus.h:62`).
pub(super) const NUMBER: usize = 4;
/// The lock-time operands' length (`interpreter.cpp:542`, `576`).
const LOCK_TIME_NUMBER: usize = 5;
/// `LOCKTIME_THRESHOLD` (`src/script/script.h:40`).
const LOCKTIME_THRESHOLD: i64 = 500_000_000;
/// `CTxIn::SEQUENCE_FINAL`, `SEQUENCE_LOCKTIME_DISABLE_FLAG`,
/// `SEQUENCE_LOCKTIME_TYPE_FLAG`, `SEQUENCE_LOCKTIME_MASK`
/// (`src/primitives/transaction.h`).
const SEQUENCE_FINAL: u32 = 0xffff_ffff;
const DISABLE_FLAG: i64 = 1 << 31;
const TYPE_FLAG: i64 = 1 << 22;
const MASK: i64 = 0xffff;

/// What the elements of `stack` count.
fn bytes_of(stack: &[Vec<u8>]) -> u64 {
    stack
        .iter()
        .map(|element| element_bytes(element.len()))
        .sum()
}

impl SpendRun<'_> {
    /// Judges the coin as one created before Genesis in the default mode (a
    /// word carries its own era): the rules above, and the opcodes of a coin
    /// from before Chronicle.
    #[cfg_attr(
        not(feature = "transaction"),
        allow(dead_code, reason = "used with `transaction` alone")
    )]
    pub(crate) fn set_pre_genesis(&mut self) {
        self.pre_genesis = Some(0);
        self.utxo_after_chronicle = false;
        self.utxo_after_genesis = false;
        self.chronicle_opcodes = false;
    }

    /// The coin is judged as one from before Genesis.
    pub(super) fn pre_genesis(&self) -> bool {
        self.pre_genesis.is_some()
    }

    fn pre_genesis_error(&self, rule: &str) -> ScriptEvaluationError {
        self.error(&format!("A coin created before Genesis: {rule}"))
    }

    /// The checks before an operation runs, executed or not: its push's
    /// size, the opcode count, the opcodes that are refused in every branch.
    /// One test, inlined into the step, so a step of a coin not judged by
    /// these rules pays the test and no call; the rules are a function of
    /// their own, never inlined, so this stays the test alone and the step's
    /// body does not carry them.
    #[inline]
    pub(super) fn pre_genesis_before(
        &mut self,
        opcode: u8,
        data: Option<&[u8]>,
    ) -> Result<(), ScriptEvaluationError> {
        if !self.pre_genesis() {
            return Ok(());
        }
        self.pre_genesis_rules_before(opcode, data)
    }

    /// [`SpendRun::pre_genesis_before`]'s rules, for a coin judged as one from
    /// before Genesis.
    #[inline(never)]
    fn pre_genesis_rules_before(
        &mut self,
        opcode: u8,
        data: Option<&[u8]>,
    ) -> Result<(), ScriptEvaluationError> {
        if self.program_counter == 0 {
            self.pre_genesis_next_script()?;
        }
        if let Some(len) = data.map(<[u8]>::len).filter(|len| *len > ELEMENT) {
            return Err(self.pre_genesis_error(&format!(
                "a push of {len} bytes exceeds {ELEMENT} bytes (SCRIPT_ERR_PUSH_SIZE)."
            )));
        }
        if opcode > OP_16 {
            self.count_operations(1)?;
        }
        if matches!(opcode, OP_VERIF | OP_VERNOTIF) {
            return Err(self.pre_genesis_error(
                "OP_VERIF and OP_VERNOTIF are bad opcodes in every branch (SCRIPT_ERR_BAD_OPCODE).",
            ));
        }
        if matches!(opcode, OP_2MUL | OP_2DIV) {
            return Err(self.pre_genesis_error(
                "OP_2MUL and OP_2DIV are disabled in every branch (SCRIPT_ERR_DISABLED_OPCODE).",
            ));
        }
        Ok(())
    }

    fn count_operations(&mut self, more: u64) -> Result<(), ScriptEvaluationError> {
        let Some(count) = self.pre_genesis.as_mut() else {
            return Ok(());
        };
        *count = count.saturating_add(more);
        if *count > OPS {
            return Err(self.pre_genesis_error(&format!(
                "more than {OPS} opcodes in one script (SCRIPT_ERR_OP_COUNT)."
            )));
        }
        Ok(())
    }

    /// At each script's opening instruction, before it runs: the script's size
    /// (`interpreter.cpp:429`). Asked here, so a `Spend` stepped by hand is held
    /// to it too.
    fn pre_genesis_next_script(&self) -> Result<(), ScriptEvaluationError> {
        if self.active_script_len() > SCRIPT {
            return Err(self.pre_genesis_error(&format!(
                "a script exceeds {SCRIPT} bytes (SCRIPT_ERR_SCRIPT_SIZE)."
            )));
        }
        Ok(())
    }

    /// Starts the count of opcodes again, at each script's start (`:432`).
    #[inline]
    pub(super) fn pre_genesis_count_again(&mut self) {
        if let Some(count) = self.pre_genesis.as_mut() {
            *count = 0;
        }
    }

    /// The check after an operation: both stacks together.
    pub(super) fn pre_genesis_after(&self) -> Result<(), ScriptEvaluationError> {
        let elements = self.stack.len() + self.alt_stack.len();
        if self.pre_genesis() && elements > STACK {
            return Err(self.pre_genesis_error(&format!(
                "{elements} stack elements exceed {STACK} (SCRIPT_ERR_STACK_SIZE)."
            )));
        }
        Ok(())
    }

    /// An element an opcode would build: `OP_CAT`'s result, `OP_NUM2BIN`'s size.
    pub(super) fn pre_genesis_element(&self, size: i64) -> Result<(), ScriptEvaluationError> {
        if self.pre_genesis() && !(0..=ELEMENT_VALUE).contains(&size) {
            return Err(self.pre_genesis_error(&format!(
                "an element of {size} bytes is outside 0 to {ELEMENT} bytes (SCRIPT_ERR_PUSH_SIZE)."
            )));
        }
        Ok(())
    }

    /// `OP_CHECKMULTISIG`'s key count: at most 20, counted as opcodes.
    pub(super) fn pre_genesis_keys(&mut self, keys: i64) -> Result<(), ScriptEvaluationError> {
        if !self.pre_genesis() {
            return Ok(());
        }
        if keys > KEYS {
            return Err(self.pre_genesis_error(&format!(
                "{keys} keys exceed {KEYS} (SCRIPT_ERR_PUBKEY_COUNT)."
            )));
        }
        self.count_operations(keys.unsigned_abs())
    }

    /// An executed `OP_CHECKLOCKTIMEVERIFY` (`OP_NOP2`) or
    /// `OP_CHECKSEQUENCEVERIFY` (`OP_NOP3`): BIP65 and BIP112 against this
    /// input (`CheckLockTime`, `CheckSequence`, `interpreter.cpp:2165-2235`).
    pub(super) fn pre_genesis_lock_time(&self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        let top = self.stack.last().ok_or_else(|| {
            self.pre_genesis_error("the lock-time opcodes need an item on the stack (SCRIPT_ERR_INVALID_STACK_OPERATION).")
        })?;
        let operand = self
            .read_number_within(top, 0, Some(LOCK_TIME_NUMBER))?
            .to_i64()
            .unwrap_or(-1);
        if operand < 0 {
            return Err(
                self.pre_genesis_error("a negative lock time (SCRIPT_ERR_NEGATIVE_LOCKTIME).")
            );
        }
        let sequence = self
            .transaction
            .read()
            .input(self.input_index)
            .map_or(SEQUENCE_FINAL, |input| input.sequence);
        let satisfied = if opcode == OP_NOP2 {
            let lock_time = i64::from(self.transaction.read().locktime());
            (lock_time < LOCKTIME_THRESHOLD) == (operand < LOCKTIME_THRESHOLD)
                && operand <= lock_time
                && sequence != SEQUENCE_FINAL
        } else if operand & DISABLE_FLAG != 0 {
            true
        } else {
            let sequence = i64::from(sequence);
            u32::from_ne_bytes(self.transaction.read().version().to_ne_bytes()) >= 2
                && sequence & DISABLE_FLAG == 0
                && (operand & TYPE_FLAG) == (sequence & TYPE_FLAG)
                && (operand & (TYPE_FLAG | MASK)) <= (sequence & (TYPE_FLAG | MASK))
        };
        if satisfied {
            Ok(())
        } else {
            Err(self.pre_genesis_error(
                "the lock time is not satisfied (SCRIPT_ERR_UNSATISFIED_LOCKTIME).",
            ))
        }
    }

    /// The two lock-time opcodes are enforced: in the default mode always, under
    /// a word when it carries the opcode's own flag (`interpreter.cpp:520`, `563`).
    pub(super) fn pre_genesis_locks(&self, opcode: u8) -> bool {
        let flag = if opcode == OP_NOP2 {
            ScriptFlags::CHECKLOCKTIMEVERIFY
        } else {
            ScriptFlags::CHECKSEQUENCEVERIFY
        };
        matches!(opcode, OP_NOP2 | OP_NOP3)
            && self.pre_genesis()
            && self.flags.is_none_or(|word| word.contains(flag))
    }

    /// Whether the word asks the redeem step of this coin (`interpreter.cpp:2382-2384`).
    /// The default mode's is `p2sh_redeem::judge`'s.
    pub(super) fn redeem_step_due(&self) -> bool {
        self.pre_genesis()
            && self
                .flags
                .is_some_and(|word| word.contains(ScriptFlags::P2SH))
            && self.locking_is_p2sh()
    }

    /// Keeps the stack as the unlocking script left it, at the locking script's
    /// start, for [`redeem_step`](Self::redeem_step): the node's copy
    /// (`interpreter.cpp:2354-2356`). The copy, for which the caller has asked
    /// the budget, is charged beside the stacks while it is held.
    pub(super) fn keep_the_unlocked_stack(&mut self) {
        self.unlocked.clone_from(&self.stack);
        self.program_mem = self.program_mem.saturating_add(bytes_of(&self.unlocked));
    }

    /// Takes what [`keep_the_unlocked_stack`](Self::keep_the_unlocked_stack)
    /// kept, and its charge with it.
    pub(super) fn take_the_unlocked_stack(&mut self) -> Vec<Vec<u8>> {
        let unlocked = std::mem::take(&mut self.unlocked);
        self.program_mem = self.program_mem.saturating_sub(bytes_of(&unlocked));
        unlocked
    }

    /// The redeem step under a word (`interpreter.cpp:2386-2420`), asked once
    /// both scripts have succeeded: the top of the kept stack run as the
    /// locking script on the rest of it. The unlocking script is push-only
    /// here at every version.
    ///
    /// The step is a run of its own under this run's rules and budgets, its
    /// work going on from where the two scripts left it and its memory beside
    /// what this run holds. This run stands at its end but for the work, and
    /// for the stacks of the step's refusal, which it takes over.
    pub(super) fn redeem_step(&mut self) -> Result<(), ScriptEvaluationError> {
        if !self.unlocking_is_push_only() {
            return Err(self.error(PUSH_ONLY));
        }
        let unlocked = self.take_the_unlocked_stack();
        let mut step = self.run_on(unlocked);
        let verdict = step.run_the_redeem_script();
        self.work_spent = step.work_spent;
        self.midstates_charged = step.midstates_charged;
        if verdict.is_err() {
            self.take_the_stacks_of(step);
        }
        verdict
    }

    /// Puts the stacks a refused redeem step left in this run's place, moved and
    /// not copied, for the refusal to be answered with them; none where the
    /// step's budget held no copy of them.
    fn take_the_stacks_of(&mut self, mut step: Self) {
        if !step.holds_a_copy_of_the_stacks() {
            step.stack = Vec::new();
            step.alt_stack = Vec::new();
        }
        self.stack = std::mem::take(&mut step.stack);
        self.alt_stack = std::mem::take(&mut step.alt_stack);
        self.stack_mem = step.stack_mem;
        self.alt_stack_mem = step.alt_stack_mem;
    }

    /// This run on another stack, what it holds of its own charged beside it.
    fn run_on(&mut self, stack: Vec<Vec<u8>>) -> Self {
        let held = self.held();
        let ended = std::mem::take(&mut self.stack);
        let mut run = self.clone();
        self.stack = ended;
        run.stack_mem = stack.iter().map(Vec::len).sum();
        run.stack = stack;
        run.program_mem = held;
        run
    }

    /// Runs the top of the stack as the locking script, to the end.
    fn run_the_redeem_script(&mut self) -> Result<(), ScriptEvaluationError> {
        let redeem = self.pop_stack()?;
        self.program_mem = self.program_mem.saturating_add(element_bytes(redeem.len()));
        self.run_as_the_locking_script(redeem);
        self.run_to_the_end(false)
    }

    /// An executed `OP_RETURN` fails the script.
    pub(super) fn pre_genesis_return(&self) -> Result<(), ScriptEvaluationError> {
        if self.pre_genesis() {
            return Err(self.pre_genesis_error(
                "an executed OP_RETURN fails the script (SCRIPT_ERR_OP_RETURN).",
            ));
        }
        Ok(())
    }
}

/// The second evaluation, at the doors that prove a coin's height.
#[cfg(feature = "transaction")]
mod driver {
    use std::sync::Arc;

    use crate::primitives::bsv::sighash::TxSighashCache;
    use crate::script::evaluation_error::{ExecutionContext, ScriptEvaluationError};
    use crate::script::p2sh_redeem::judge;

    use super::super::{LentInput, Spend};
    use super::SCRIPT;

    impl Spend {
        /// The second evaluation a door runs for an input whose coin it proves
        /// was created before the chain's Genesis height, after the default mode
        /// has judged the input valid: the same input in the default mode, judged
        /// as a coin of that era. The refusal (`None` when it holds) and the work
        /// it spent, which the caller adds to the input's. It runs under the
        /// remaining input budget `work_limit`, so it is held by the same
        /// configured budget as the first evaluation and does not run outside it
        /// (#1899); a budget it exhausts is a decline (its error's
        /// `resource_limit` is `Some`), never a verdict. `None` leaves it
        /// unbudgeted, as a run with no budget is.
        pub(crate) fn pre_genesis_refusal(
            transaction: &Arc<TxSighashCache>,
            input_index: usize,
            locking: &[u8],
            unlocking: &[u8],
            source_satoshis: u64,
            memory_limit: Option<usize>,
            work_limit: Option<u64>,
        ) -> (Option<ScriptEvaluationError>, u64) {
            // Asked of both scripts before either runs, where the run asks each at its
            // opening instruction: a spend whose unlocking script breaks another
            // rule too keeps this refusal's words.
            if locking.len() > SCRIPT || unlocking.len() > SCRIPT {
                return (
                    Some(refusal(&format!(
                        "A coin created before Genesis: a script exceeds {SCRIPT} bytes (SCRIPT_ERR_SCRIPT_SIZE)."
                    ))),
                    0,
                );
            }
            let input = LentInput {
                transaction: transaction.as_ref(),
                input_index,
                source_satoshis,
                locking,
                unlocking,
                memory_limit,
                work_limit,
            };
            let judged = judge(&input, true, |run| {
                run.set_pre_genesis();
            });
            match judged {
                Err(error) => (Some(refusal(&error.to_string())), 0),
                Ok((Ok(true), work)) => (None, work),
                Ok((Ok(false), work)) => (
                    Some(refusal(
                        "A coin created before Genesis: the script did not succeed.",
                    )),
                    work,
                ),
                Ok((Err(error), work)) => (Some(error), work),
            }
        }
    }

    fn refusal(message: &str) -> ScriptEvaluationError {
        let context = ExecutionContext::LockingScript;
        ScriptEvaluationError::new(message, "", 0, context, 0, vec![], vec![], vec![], 0, 0)
    }
}

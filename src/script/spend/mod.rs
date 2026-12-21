//! Bitcoin Script interpreter for spend validation.
//!
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![allow(
    clippy::result_large_err,
    reason = "`ScriptEvaluationError` carries execution state for diagnostics"
)]
//!
//! This module implements the full Bitcoin Script interpreter for BSV, enabling
//! validation of transaction spends by executing unlocking and locking scripts.
//!
//! # Two ways to run it
//!
//! Without a flag word, [`Spend`] runs the TypeScript SDK's default evaluation
//! mode: strict for a transaction of version 1 or lower (minimal pushes and
//! numbers, low-S, a clean stack, an empty CHECKMULTISIG dummy), relaxed for
//! version 2 and above, push-only unlocking scripts at version 1 or below
//! alone, as the reference's default (#816), no NULLFAIL, the Chronicle
//! opcodes at every version (#397); no word a node uses.
//!
//! With [`Spend::set_flags`], every rule is derived from a [`ScriptFlags`] word
//! and the transaction version exactly as bitcoin-sv v1.2.2 derives it at each
//! site: the block word ([`ScriptFlags::block`]) is what a mining node applies,
//! the standard word ([`ScriptFlags::standard`]) is what a relaying node with
//! default policy applies. A consensus oracle selects the block word. The
//! `flags` module documents every rule, its gate and its site.
//!
//! # The memory budget
//!
//! `SpendParams::memory_limit` is a LOCAL budget: exhausting it stops the
//! evaluation with a resource limit
//! ([`ScriptEvaluationError::resource_limit`]), never a verdict, and `Some(n)`
//! wins in every mode. With `None` the default mode's per-stack element
//! STORAGE is uncapped, as the reference's `Spend` is (bsv-rs#331; the bounds
//! that stay and the time an uncapped run costs are [`Spend::memory_limit`]'s).
//! A single STEP's working memory (the transient an arithmetic step or a
//! number read holds past its operands) is charged against
//! `Spend::step_memory_budget` before it allocates (bsv-rs#1244). An
//! arithmetic step is charged a multiple of its operands' bytes: twice them,
//! but 5 times for `OP_MUL` and, for `OP_DIV` and `OP_MOD`, 6 times on 64-bit
//! pointers and 12 on 32-bit ones. A product whose shorter operand can hold
//! the transform's threshold (8,192 bytes of magnitude on 64-bit pointers,
//! 2,048 on 32-bit ones), or a divide whose quotient and divisor can both
//! hold 32 KiB, takes this crate's transform only where the budget holds its
//! whole charge: 7 times the operands for a product (the divide's own
//! multiple for a divide) and the transform's tables beside them, 1,572,864
//! bytes on 64-bit pointers and 786,432 on 32-bit ones; otherwise it runs on
//! the rungs below the transform at the charge above, building no table, and
//! so it does where the allocator refuses the whole charge's room and grants
//! the rungs' smaller one. So
//! no step a budget admitted under the first engine (6 times a product's
//! operands, 12 a divide's, no tables) is declined (#1520). The budget is
//! the same one: the caller's `memory_limit` where set, and
//! uncapped by default, so a do-nothing caller's step follows the reference's
//! unbounded `Spend` and no outside input is refused by default for its size.
//! A caller on a memory-tight host that takes input from outside passes its
//! own `Some(n)`, which caps its steps and its element storage alike.
//! Under a word the count is the node's (one budget over the main and the alt
//! stack, 32 bytes of overhead per element, every growth charged before it
//! happens, `src/script/limitedstack.cpp`) and `None` selects 100,000,000
//! bytes, the node's policy default (`src/policy/policy.h:153`), on both
//! paths. On the mempool path the node's stack memory policy is a verdict
//! besides: a growth above it is `SCRIPT_ERR_STACK_SIZE` on the reference
//! ([`Spend::stack_memory_policy`], [`Spend::set_stack_memory_policy`]).
//!
//! On the block path a node's budget is its operator's mandatory
//! `-maxstackmemoryusageconsensus` (`src/bitcoind.cpp:140-157` at bitcoin-sv
//! v1.2.3; 0 means `INT64_MAX`, `src/configscriptpolicy.cpp:280-287`), and a
//! growth above it is that node's verdict, `SCRIPT_ERR_STACK_SIZE`. Without
//! [`Spend::set_stack_memory_consensus`] the evaluator knows no such figure:
//! above its local budget it declines, never decides, so `memory_limit:
//! Some(X)` models a node set to `X` only as a decline above `X`, never as its
//! verdict (bsv-rs#38). `memory_limit: Some(usize::MAX)` models a node run with
//! 0: the evaluation allocates what the script asks (`OP_NUM2BIN` alone asks
//! up to `INT32_MAX` bytes) and decides as that node does.
//!
//! A decline is an `Err` whose
//! [`resource_limit`](ScriptEvaluationError::resource_limit) is `Some`
//! ([`ScriptEvaluationError::is_resource_limit`]): the evaluator stopped and the
//! script was not judged. A caller that judges validity branches on it first
//! and never reads a decline as invalid.
//!
//! # The work budget
//!
//! `work_limit: Some(n)` bounds one input's evaluation: one unit per opcode
//! reached (including skipped branches), plus each byte fed to a hash. Double
//! SHA-256 and HASH160 include the 32-byte intermediate; sighashes include the
//! serialized preimage and uncached BIP-143 midstates. A signature check also
//! charges the bytes it reads to build the signature's scriptCode: the base
//! length once, plus one `FindAndDelete` scan per signature without
//! `SIGHASH_FORKID` (an empty signature among them). Every charge precedes its
//! work. Overflow declines, and charged work never exceeds the budget.
//! `None` preserves the unbounded evaluation. This is a local resource bound,
//! not a clock or a node rule: parsing, allocation, arithmetic and EC costs
//! are not byte-hash measurements. A declined spend must be reset to run again.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::script::{Spend, LockingScript, UnlockingScript};
//!
//! let spend = Spend::new(SpendParams {
//!     source_txid: [0u8; 32],
//!     source_output_index: 0,
//!     source_satoshis: 100_000,
//!     locking_script: LockingScript::from_asm("OP_DUP OP_HASH160 ... OP_CHECKSIG")?,
//!     transaction_version: 1,
//!     other_inputs: vec![],
//!     outputs: vec![],
//!     input_index: 0,
//!     unlocking_script: UnlockingScript::from_asm("<sig> <pubkey>")?,
//!     input_sequence: 0xffffffff,
//!     lock_time: 0,
//!     memory_limit: None,
//!     work_limit: None,
//! });
//!
//! let valid = spend.validate()?;
//! ```

use super::evaluation_error::{ExecutionContext, ScriptEvaluationError, ScriptResource};
use super::flags::{
    ScriptFlags, DEFAULT_SCRIPT_NUM_LENGTH_POLICY, DEFAULT_STACK_MEMORY_USAGE_POLICY,
};
use super::op::*;
use super::{script_num::ScriptNum, LockingScript, Script, UnlockingScript};
use crate::primitives::bsv::sighash::{TxInput, TxOutput, TxSighashCache};
use std::fmt;
use std::sync::Arc;

mod arithmetic;
mod arithmetic_room;
mod bitwise;
mod conditional;
mod crypto;
// The in-process differential of the Bytes and Chunks programs (#601 step 3),
// built only beside the unstable feature and the test doors.
mod differential;
// The opcode dispatch, split out to keep this file under the ratchet ceiling.
mod dispatch;
mod flow;
mod hash_type;
mod key_point;
mod limits;
pub use limits::LEGACY_DEFAULT_MEMORY_LIMIT;
mod num;
// The interpreter's number arm (#514).
mod num_int;
mod pre_genesis;
// The program a Spend runs: the parsed chunk list, or (behind the unstable
// `a8-read-in-place` feature) the script's bytes read in place (#601 step 3).
mod program;
mod push;
mod reference_read;
mod script_code;
mod signature_encoding;
mod signature_read;
mod splice;
mod stack;
mod stack_ops;
// The step, split out to keep this file under the ratchet ceiling.
mod step;
mod word;

/// The differential door of the interpreter's number engine (#514), its answers plain
/// readings, for this crate's tests and fuzz crate alone; no part of the API.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use num_int::{number_engine_run_for_test, NumberReadingsForTest, NumberRunForTest};
/// The build's multiple of a divide's operands that a step charges
/// (`arithmetic_room.rs`'s `STEP_PEAK_DIV`), read by the test that measures
/// it (`tests/number_div_peak_514.rs`) so the figure lowered below what a
/// divide holds fails there; for this crate's tests alone, no part of the API.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub const STEP_PEAK_DIV_FOR_TEST: u64 = arithmetic_room::STEP_PEAK_DIV;
/// The build's multiple of a multiply's operands that a step on the rungs
/// below the transform charges (`arithmetic_room.rs`'s `STEP_PEAK_MUL`),
/// read by the test that measures it (`tests/number_mul_peak_514.rs`);
/// for this crate's tests alone, no part of the API.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub const STEP_PEAK_MUL_FOR_TEST: u64 = arithmetic_room::STEP_PEAK_MUL;
/// The build's multiple of a multiply's operands that a step taking the
/// transform charges beside its tables (`arithmetic_room.rs`'s
/// `STEP_PEAK_MUL_TRANSFORM`), read by the test that measures it
/// (`tests/number_mul_peak_ntt_514.rs`); for this crate's tests alone, no
/// part of the API.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub const STEP_PEAK_MUL_TRANSFORM_FOR_TEST: u64 = arithmetic_room::STEP_PEAK_MUL_TRANSFORM;
/// The differential door of #601 step 3, re-exported to this repository's fuzz
/// crate alone; no part of the API.
#[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
#[doc(hidden)]
pub use program::{read_in_place_agree_for_test, read_in_place_run_for_test};

use conditional::ConditionalStack;
use flow::is_opcode_disabled;
use hash_type::relaxed_by_default;
use limits::MAX_SCRIPT_ELEMENT_SIZE;
use program::{select_program, ActiveHandle, Program};
use push::is_minimal_push;

// ============================================================================
// Configuration Constants
// ============================================================================

/// Require minimal push encoding
const REQUIRE_MINIMAL_PUSH: bool = true;

/// Require push-only unlocking scripts (version <= 1 without a word, #816)
const REQUIRE_PUSH_ONLY_UNLOCKING: bool = true;

/// Require low-S signatures
const REQUIRE_LOW_S_SIGNATURES: bool = true;

/// Require clean stack after execution
const REQUIRE_CLEAN_STACK: bool = true;

// ============================================================================
// Spend Parameters
// ============================================================================

/// Parameters for constructing a Spend validator.
pub struct SpendParams {
    /// The transaction ID of the source UTXO (32 bytes, internal byte order).
    pub source_txid: [u8; 32],
    /// The index of the output in the source transaction.
    pub source_output_index: u32,
    /// The satoshi value of the source UTXO.
    pub source_satoshis: u64,
    /// The locking script of the source UTXO.
    pub locking_script: LockingScript,
    /// The version of the spending transaction.
    pub transaction_version: i32,
    /// Other inputs in the spending transaction (excluding this one).
    pub other_inputs: Vec<TxInput>,
    /// Outputs of the spending transaction.
    pub outputs: Vec<TxOutput>,
    /// The index of this input in the spending transaction.
    pub input_index: usize,
    /// The unlocking script for this spend.
    pub unlocking_script: UnlockingScript,
    /// The sequence number of this input.
    pub input_sequence: u32,
    /// The lock time of the spending transaction.
    pub lock_time: u32,
    /// The LOCAL memory budget in bytes: exhausting it is a resource limit
    /// ([`ScriptEvaluationError::resource_limit`]), never a verdict, and
    /// `Some(n)` wins in every mode. `None` selects the mode's figure: none in
    /// the default mode (#331), 100,000,000 on the node's count under a word
    /// ([`Spend::memory_limit`]). Under the block word `Some(X)` models a node's
    /// `-maxstackmemoryusageconsensus=X` as a decline, not its verdict
    /// ([`Spend::set_stack_memory_consensus`] is the verdict); `Some(usize::MAX)`
    /// models a node run with 0.
    ///
    /// It also bounds the chunk headers both scripts materialise (one
    /// `ScriptChunk` per opcode): `Some(n)` charges them together against the
    /// larger of `n` and 32,000,000 bytes, declined before the allocation and
    /// reported by `validate` and `step` as a resource limit; `None` is uncapped.
    pub memory_limit: Option<usize>,
    /// LOCAL work budget: one unit per opcode, the bytes hashed (both rounds
    /// of double hashes and uncached sighash midstates), and the bytes a
    /// signature check reads to build its scriptCode (the base length once,
    /// plus one scan per signature without `SIGHASH_FORKID`). `None` is
    /// unbounded. Exhaustion is `ScriptResource::Work`, never a validity
    /// verdict.
    pub work_limit: Option<u64>,
}

/// Parameters for a spend of one input of a transaction whose input and
/// output lists, and sighash midstates, are shared by the spends of all its
/// inputs ([`Spend::with_transaction`]).
///
/// The outpoint and the sequence are
/// the transaction's input at `input_index`.
pub struct TxSpendParams {
    /// The spending transaction: its version, inputs, outputs and lock time,
    /// with the midstates every input's signature checks share.
    pub transaction: Arc<TxSighashCache>,
    /// The index of this input in the spending transaction.
    pub input_index: usize,
    /// The satoshi value of the source UTXO.
    pub source_satoshis: u64,
    /// The locking script of the source UTXO.
    pub locking_script: LockingScript,
    /// The unlocking script for this spend.
    pub unlocking_script: UnlockingScript,
    /// As [`SpendParams::memory_limit`], the chunk-header charge included.
    pub memory_limit: Option<usize>,
    /// As [`SpendParams::work_limit`].
    pub work_limit: Option<u64>,
}

// The outpoint, the indexes, the counts and the budgets, never a script's or an
// output's bytes: a script can run to megabytes. A script is printed by a length
// it already holds, `<N bytes>` when it holds its bytes and `<N chunks>` when it
// holds its chunks alone: a `{:?}` serializes, parses and fills nothing, so its
// work is the same for a script of any size and the script is left as it was.
// A script by the length it holds: `<N bytes>` or `<N chunks>`.
fn held(script: &Script) -> String {
    let (count, unit) = script.held_size();
    format!("<{count} {unit}>")
}

impl fmt::Debug for SpendParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendParams")
            .field("source_txid", &crate::primitives::to_hex(&self.source_txid))
            .field("source_output_index", &self.source_output_index)
            .field("source_satoshis", &self.source_satoshis)
            .field(
                "locking_script",
                &format_args!("{}", held(self.locking_script.as_script())),
            )
            .field("transaction_version", &self.transaction_version)
            .field(
                "other_inputs",
                &format_args!("<{} inputs>", self.other_inputs.len()),
            )
            .field("outputs", &format_args!("<{} outputs>", self.outputs.len()))
            .field("input_index", &self.input_index)
            .field(
                "unlocking_script",
                &format_args!("{}", held(self.unlocking_script.as_script())),
            )
            .field("input_sequence", &self.input_sequence)
            .field("lock_time", &self.lock_time)
            .field("memory_limit", &self.memory_limit)
            .field("work_limit", &self.work_limit)
            .finish_non_exhaustive()
    }
}

// As `SpendParams`: the transaction's shape, the index, the counts, each script's
// held length and the budgets.
impl fmt::Debug for TxSpendParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxSpendParams")
            .field(
                "transaction",
                &format_args!(
                    "TxSighashCache {{ version: {}, inputs: <{} inputs>, outputs: <{} outputs>, locktime: {}, .. }}",
                    self.transaction.version(),
                    self.transaction.inputs().len(),
                    self.transaction.outputs().len(),
                    self.transaction.locktime(),
                ),
            )
            .field("input_index", &self.input_index)
            .field("source_satoshis", &self.source_satoshis)
            .field(
                "locking_script",
                &format_args!("{}", held(self.locking_script.as_script())),
            )
            .field(
                "unlocking_script",
                &format_args!("{}", held(self.unlocking_script.as_script())),
            )
            .field("memory_limit", &self.memory_limit)
            .field("work_limit", &self.work_limit)
            .finish_non_exhaustive()
    }
}

// ============================================================================
// Spend Struct
// ============================================================================

/// The Spend struct represents a spend action and validates it by executing
/// the unlocking and locking scripts.
pub struct Spend {
    // Transaction context
    source_txid: [u8; 32],
    source_output_index: u32,
    source_satoshis: u64,
    transaction_version: i32,
    /// The spending transaction and its sighash midstates, shared by the
    /// spends of its inputs (one input list per transaction, not per input).
    transaction: Arc<TxSighashCache>,
    input_index: usize,

    // Execution state
    context: ExecutionContext,
    /// The instruction index into the script in force (both programs).
    program_counter: usize,
    /// The chunk index of the last executed `OP_CODESEPARATOR` (the `Chunks`
    /// program; the scriptCode offset is the serialized length of the chunks
    /// before it). On the `Bytes` program the offset is `codesep_byte`.
    last_code_separator: Option<usize>,
    stack: Vec<Vec<u8>>,
    alt_stack: Vec<Vec<u8>>,
    /// The open `OP_IF`/`OP_NOTIF` conditionals, whether each is executing and
    /// whether each has seen its `OP_ELSE`: the node's `conditional_tracker`
    /// (see the `conditional` module), the "am I executing" answer read from
    /// its false-branch count.
    conditionals: ConditionalStack,
    /// `SpendParams::memory_limit`; `None` the mode's ([`Spend::memory_limit`]).
    memory_limit: Option<usize>,
    work_limit: Option<u64>,
    work_spent: u64,
    work_declined: Option<u64>,
    pre_genesis: Option<u64>,
    stack_mem: usize,
    alt_stack_mem: usize,
    /// Under a word, the node's stack memory count: ONE budget over the main
    /// and the alt stack (the alt stack is a child of the main stack,
    /// `interpreter.cpp:1993`, whose growth the parent counts,
    /// `limitedstack.cpp:196-199`), every element at its size plus
    /// `STACK_ELEMENT_OVERHEAD` (`limitedstack.h:43`, charged at `163`,
    /// `171`), every growth charged before it happens (`194-209`). The node's
    /// alt stack is created per script and nothing releases its elements'
    /// charge when it is dropped (`LimitedStack` declares no destructor,
    /// `limitedstack.h:78-151`), so an alt stack the unlocking script leaves
    /// non-empty stays charged while the locking script runs.
    node_mem: u64,
    require_push_only: bool,
    require_minimal: bool,
    require_low_s: bool,
    require_clean_stack: bool,
    require_null_dummy: bool,
    require_null_fail: bool,
    require_minimal_if: bool,
    require_compressed_pubkey: bool,
    discourage_upgradable_nops: bool,
    /// The flag word the rules above were derived from, if `set_flags` was
    /// called; `None` in the TypeScript default mode.
    flags: Option<ScriptFlags>,
    /// The coin's era for a word's number length; its `UTXO_AFTER_CHRONICLE`
    /// bit, overridden by the setter. Version > 1 unsigned by default,
    /// where no number length limit applies (Spend.ts:393-401).
    utxo_after_chronicle: bool,
    /// All ten Chronicle opcodes: on at every version by default, as in
    /// Spend.ts:792-803, :827-858 (#397); under a word, `UTXO_AFTER_CHRONICLE`.
    /// With the gate off, 0xb3-0xb7 are NOPs and the other five are refused.
    chronicle_opcodes: bool,
    /// The node's `-maxscriptnumlengthpolicy`, the script-number length limit
    /// of the mempool path (`src/policy/policy.h:156`, default 10,000; 0
    /// selects the consensus limit); read under a word carrying the mempool
    /// word's bits, see [`Spend::max_script_num_length`].
    script_num_length_policy: usize,
    /// The node's `-maxstackmemoryusagepolicy`, the stack memory budget of the
    /// mempool path (`src/policy/policy.h:153`, default 100,000,000; 0 selects
    /// none); read under a word carrying the mempool word's bits, see
    /// [`Spend::stack_memory_policy`].
    stack_memory_policy: usize,
    /// The node's `-maxstackmemoryusageconsensus`, 0 none ([`Spend::stack_memory_consensus`]).
    stack_memory_consensus: usize,
    /// A non-top-level `OP_RETURN` executed after Genesis: execution stops,
    /// the walk continues for the conditional balance and the parse
    /// (`interpreter.cpp:856-871` with `482`).
    returning: bool,

    /// The program each script runs (`program.rs`, #601): the parsed chunk
    /// list materialised under the budget (`Chunks`, the only program a default
    /// build runs), or behind the unstable `a8-read-in-place` feature the
    /// script's bytes read in place by the cursor (`Bytes`). With the feature
    /// off both are `Chunks` and the step loop is byte-identical to before #601.
    unlocking_program: Program,
    locking_program: Program,
    /// The byte position into the script in force, beside `program_counter`
    /// (the `Bytes` program; design row 25, committed at the end of a
    /// successful step). Unused by the `Chunks` program.
    #[cfg(feature = "a8-read-in-place")]
    byte_pos: usize,
    /// The lexical conditional depth the cursor carries, beside the byte
    /// position (the `Bytes` program): up on `OP_IF`/`OP_NOTIF`/`OP_VERIF`/
    /// `OP_VERNOTIF`, down on `OP_ENDIF`, no floor.
    #[cfg(feature = "a8-read-in-place")]
    lex_depth: i64,
    /// The byte offset the scriptCode starts at, the byte after the last
    /// executed `OP_CODESEPARATOR` or 0 (the `Bytes` program; design row 16).
    #[cfg(feature = "a8-read-in-place")]
    codesep_byte: usize,
    /// Set by a top-level `OP_RETURN` so the end-of-step commit keeps the byte
    /// position it moved to the script's end (the `Bytes` program; design row
    /// 14). Reset each step.
    #[cfg(feature = "a8-read-in-place")]
    bytes_jumped: bool,
    /// The number of instructions reached, for the differential's count check
    /// (`program::read_in_place_agree_for_test`); no part of the evaluation.
    #[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
    step_marker: u64,
    // A chunk decline at construction (`materialise`), reported first; or a
    // walk of a script that stalled there, which no script can cause.
    construction_stop: Option<super::chunk_budget::WalkStop>,
    // The steps this run may still take (`Spend::count_step`).
    steps_left: usize,
}

// Where the run stands and how deep its stacks are, never a stack's bytes or a script:
// a stack can hold up to the memory limit.
impl fmt::Debug for Spend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spend")
            .field("input_index", &self.input_index)
            .field("source_output_index", &self.source_output_index)
            .field("source_satoshis", &self.source_satoshis)
            .field("program_counter", &self.program_counter)
            .field("stack_depth", &self.stack.len())
            .field("alt_stack_depth", &self.alt_stack.len())
            .field("work_spent", &self.work_spent)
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
            script: params.unlocking_script.to_binary(),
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
        Self::from_parts(
            transaction,
            params.input_index,
            (params.source_txid, params.source_output_index),
            params.source_satoshis,
            select_program(params.unlocking_script.into_script()),
            select_program(params.locking_script.into_script()),
            params.memory_limit,
            params.work_limit,
        )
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
        let input = params
            .transaction
            .inputs()
            .get(params.input_index)
            .ok_or_else(|| {
                crate::Error::ScriptExecutionError(format!(
                    "input index {} out of range (transaction has {} inputs)",
                    params.input_index,
                    params.transaction.inputs().len()
                ))
            })?;
        let outpoint = (input.txid, input.output_index);
        Ok(Self::from_parts(
            params.transaction,
            params.input_index,
            outpoint,
            params.source_satoshis,
            select_program(params.unlocking_script.into_script()),
            select_program(params.locking_script.into_script()),
            params.memory_limit,
            params.work_limit,
        ))
    }

    /// Builds the `Spend` of one input in the default mode, then charges each
    /// program's chunk headers under the budget in force (`materialise`,
    /// `limits.rs`: the `Chunks` program parses, the `Bytes` program walks) and
    /// sets the run's state (`reset`).
    ///
    /// The default mode's rules are the reference's, derived from the
    /// transaction's version:
    /// - ts-sdk `isRelaxed()`: a version above 1 (read as a `u32`; #418, #816)
    ///   relaxes push-only, minimal push, low S, clean stack and `NULLDUMMY`; a
    ///   word reads the version as the node's `i32` instead;
    /// - ts-sdk: `NULLFAIL`, `MINIMALIF` and `DISCOURAGE_UPGRADABLE_NOPS` only under
    ///   explicit `verifyFlags`; here they are derived from a word by
    ///   `set_flags`, and off in the default mode;
    /// - ts-sdk parity: `isAfterChronicle()` is `isRelaxed()` without explicit
    ///   flags (`utxo_after_chronicle`).
    #[allow(
        clippy::too_many_arguments,
        reason = "each part of the spend is its own argument"
    )]
    fn from_parts(
        transaction: Arc<TxSighashCache>,
        input_index: usize,
        (source_txid, source_output_index): ([u8; 32], u32),
        source_satoshis: u64,
        unlocking_program: Program,
        locking_program: Program,
        memory_limit: Option<usize>,
        work_limit: Option<u64>,
    ) -> Self {
        let transaction_version = transaction.version();
        let mut spend = Self {
            source_txid,
            source_output_index,
            source_satoshis,
            transaction_version,
            transaction,
            input_index,
            unlocking_program,
            locking_program,
            context: ExecutionContext::UnlockingScript,
            program_counter: 0,
            last_code_separator: None,
            stack: Vec::new(),
            alt_stack: Vec::new(),
            conditionals: ConditionalStack::new(),
            memory_limit,
            work_limit,
            work_spent: 0,
            work_declined: None,
            pre_genesis: None,
            stack_mem: 0,
            alt_stack_mem: 0,
            node_mem: 0,
            require_push_only: REQUIRE_PUSH_ONLY_UNLOCKING
                && !relaxed_by_default(transaction_version),
            require_minimal: REQUIRE_MINIMAL_PUSH && !relaxed_by_default(transaction_version),
            require_low_s: REQUIRE_LOW_S_SIGNATURES && !relaxed_by_default(transaction_version),
            require_clean_stack: REQUIRE_CLEAN_STACK && !relaxed_by_default(transaction_version),
            require_null_dummy: !relaxed_by_default(transaction_version),
            require_null_fail: false,
            require_minimal_if: false,
            require_compressed_pubkey: false,
            discourage_upgradable_nops: false,
            flags: None,
            utxo_after_chronicle: relaxed_by_default(transaction_version),
            chronicle_opcodes: true,
            script_num_length_policy: DEFAULT_SCRIPT_NUM_LENGTH_POLICY,
            stack_memory_policy: DEFAULT_STACK_MEMORY_USAGE_POLICY,
            stack_memory_consensus: 0,
            returning: false,
            #[cfg(feature = "a8-read-in-place")]
            byte_pos: 0,
            #[cfg(feature = "a8-read-in-place")]
            lex_depth: 0,
            #[cfg(feature = "a8-read-in-place")]
            codesep_byte: 0,
            #[cfg(feature = "a8-read-in-place")]
            bytes_jumped: false,
            #[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
            step_marker: 0,
            construction_stop: None,
            steps_left: 0,
        };
        spend.materialise(memory_limit);
        spend.reset();
        spend
    }

    /// Resets the interpreter state for re-execution.
    pub fn reset(&mut self) {
        self.context = ExecutionContext::UnlockingScript;
        self.program_counter = 0;
        self.last_code_separator = None;
        #[cfg(feature = "a8-read-in-place")]
        {
            self.byte_pos = 0;
            self.lex_depth = 0;
            self.codesep_byte = 0;
            self.bytes_jumped = false;
        }
        self.stack.clear();
        self.alt_stack.clear();
        self.conditionals.clear();
        self.returning = false;
        self.stack_mem = 0;
        self.alt_stack_mem = 0;
        self.node_mem = 0;
        self.work_spent = 0;
        self.work_declined = None;
        self.steps_left = self.step_bound();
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
    /// truthy.
    pub fn validate(&mut self) -> Result<bool, ScriptEvaluationError> {
        // A chunk decline at construction: a resource limit, never a verdict.
        if let Some(stop) = self.construction_stop {
            return Err(self.construction_error(stop));
        }
        // A word this interpreter cannot honor, or one the reference refuses
        // (`SCRIPT_ERR_INVALID_FLAGS`, interpreter.cpp:2312-2313, 2436-2437).
        if let Some(flags) = self.flags {
            if let Err(e) = flags.check() {
                return Err(self.error(&format!("Invalid verification flags: {e}.")));
            }
        }

        // Push-only, judged by the program in force (the chunks as held, or the
        // cursor's walk): the same answer as `Script::is_push_only`, no copy.
        if self.require_push_only && !self.unlocking_is_push_only() {
            return Err(self.error(
                "Unlocking scripts can only contain push operations, and no other opcodes.",
            ));
        }

        // Execute both scripts. The loop ends: `step` counts itself against
        // the most steps the two scripts allow (`Spend::count_step`).
        while self.step()? {
            // Continue until script ends
            if self.context == ExecutionContext::LockingScript && self.at_script_end() {
                break;
            }
        }

        // Verify every conditional is closed (all OP_IF matched by OP_ENDIF)
        if !self.conditionals.is_empty() {
            return Err(self.error(
                "Every OP_IF, OP_NOTIF, or OP_ELSE must be terminated with OP_ENDIF prior to the end of the script.",
            ));
        }

        // Clean stack rule
        if self.require_clean_stack && self.stack.len() != 1 {
            return Err(self.error(&format!(
                "The clean stack rule requires exactly one item to be on the stack after script execution, found {}.",
                self.stack.len()
            )));
        }

        // Top value must be truthy
        let Some(top) = self.stack.last() else {
            return Err(self.error(
                "The top stack element must be truthy after script evaluation (stack is empty).",
            ));
        };

        if !ScriptNum::cast_to_bool(top) {
            return Err(self.error("The top stack element must be truthy after script evaluation."));
        }

        Ok(true)
    }
}

#[cfg(test)]
mod tests;

/// The flag words on the interpreter: every gate `set_flags` derives, exercised
/// on the smallest script that reaches it, against the TypeScript default
/// mode. The reference sites are cited in `flags.rs`.
#[cfg(test)]
mod flag_tests;

/// The five consensus divergences left after 0.3.26 (Calhooon/bsv-rs#12), each
/// rule on the smallest script that reaches it: the post-Chronicle opcodes and
/// their gate, the single-ELSE rule, a RETURN inside a conditional, truncated
/// pushes, undefined opcodes, and the scriptCode cleanup. Sites in `flags.rs`
/// and at the arms.
#[cfg(test)]
mod chronicle_tests;

/// The low-S check at the order (#14): `r` or `s` at or above it is the all-zero
/// signature for the node's lax parse (`der_lax.rs`), low; n/2 < s < n is high.
#[cfg(test)]
mod low_s_order_tests;

#[cfg(test)]
mod fixed_width_operand_tests;
#[cfg(test)]
mod script_num_length_tests;
/// The sign and wrap conversions at the edges their old casts sat on (#1366).
#[cfg(test)]
mod sign_cast_edges_tests;

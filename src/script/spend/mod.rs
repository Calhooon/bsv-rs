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
//! A change of an opcode, a flag or a digest is asked of the node oracle's
//! corpora before it lands (`tests/sibling/CLAUDE.md`): a verdict that is wrong
//! in both this crate and its own tests is seen by no other check.
//!
//! # The memory budget
//!
//! `SpendParams::memory_limit` is a LOCAL budget: exhausting it stops the
//! evaluation with a resource limit
//! ([`ScriptEvaluationError::resource_limit`]), never a verdict, and `Some(n)`
//! is the figure in every mode. `None` is 32,000,000 bytes in every mode
//! (GHSA-752g-c73c-cpq3) and `Some(usize::MAX)` opts out
//! ([`Spend::memory_limit`]). It is ONE budget: what both stacks hold, 32 bytes
//! of overhead for each element, the chunk headers of both scripts, the element
//! arriving and a step's operands and working memory, together, judged in one
//! place (`SpendRun::over_budget`) before each is allocated. What a step pops
//! counts until it is released, and a stack's reserved slots count in place of
//! its elements' overhead where they are more (`SpendRun::slots`).
//! A single STEP's working memory (the transient an arithmetic step or a
//! number read holds past its operands) is charged beside those operands
//! before it allocates (bsv-rs#1244). An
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
//! the rungs' smaller one (#1520).
//! A caller on a memory-tight host that takes input from outside passes its
//! own smaller `Some(n)`.
//! Under a word the node's own count stands beside the budget (the main and
//! the alt stack, 32 bytes of overhead per element, every growth charged before
//! it happens, `src/script/limitedstack.cpp`) and gives the node's verdicts; the
//! budget only declines. On the mempool path the node's stack memory policy is
//! a verdict: a growth above it is `SCRIPT_ERR_STACK_SIZE` on the reference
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
//! `SIGHASH_FORKID` (an empty signature among them). It also charges the bytes
//! of each element written onto either stack: an arithmetic or shift result, a
//! concatenation or `OP_NUM2BIN` build, a bitwise result and every element
//! copy. So a configured budget bounds the running cost of the size-dependent
//! opcodes (the big-number arithmetic that is superlinear in operand size among
//! them), not the opcode count alone; the bounded operand size keeps a byte
//! count a true bound on that work. Every charge precedes its work. Overflow
//! declines, and charged work never exceeds the budget. `None` preserves the
//! unbounded evaluation. This is a local resource bound, not a clock or a node
//! rule: parsing and EC costs are not byte measurements, and a repositioning
//! stack op counts the bytes it writes back. A declined spend answers the same
//! decline until it is reset.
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

use super::evaluation_error::{ExecutionContext, ScriptEvaluationError};
use super::flags::{
    ScriptFlags, DEFAULT_SCRIPT_NUM_LENGTH_POLICY, DEFAULT_STACK_MEMORY_USAGE_POLICY,
};
use super::op::*;
use super::{script_num::ScriptNum, LockingScript, Script, UnlockingScript};
use crate::primitives::bsv::sighash::{SighashSource, TxInput, TxOutput, TxSighashCache};
// Named only by the transaction-gated `LentInput` below.
#[cfg(feature = "transaction")]
use crate::primitives::bsv::sighash::SighashView;
use std::fmt;
use std::sync::Arc;

mod arithmetic;
mod arithmetic_room;
mod bitwise;
mod conditional;
mod crypto;
// The in-process differential of the Bytes and Chunks programs (#601 step 3),
// built only with the `internal-test-doors` feature.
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
// The public `Spend`: an evaluation that owns its two scripts.
mod owner;
mod pre_genesis;
// The program a Spend runs: the script's bytes read in place (#601 step 3), or
// the parsed chunk list.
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
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use program::{read_in_place_agree_for_test, read_in_place_run_for_test};

use conditional::ConditionalStack;
use flow::is_opcode_disabled;
use hash_type::relaxed_by_default;
use limits::MAX_SCRIPT_ELEMENT_SIZE;
#[cfg(feature = "transaction")]
pub(crate) use program::is_p2sh_shape;
use program::{ActiveHandle, Program};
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

/// The push-only rule's refusal (`SCRIPT_ERR_SIG_PUSHONLY`), of both its sites.
const PUSH_ONLY: &str = "Unlocking scripts can only contain push operations, and no other opcodes.";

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
    /// `Some(n)` is the figure in every mode. `None` is 32,000,000 bytes in
    /// every mode; `Some(usize::MAX)` is no budget. One budget holds both
    /// stacks, the chunk headers both scripts materialise (one `ScriptChunk`
    /// per opcode), the element arriving and a step's working memory together
    /// ([`Spend::memory_limit`]). A caller that models a node names a budget
    /// past the node's own figure, so that the node's count decides. Under the block word `Some(X)` models a node's
    /// `-maxstackmemoryusageconsensus=X` as a decline, not its verdict
    /// ([`Spend::set_stack_memory_consensus`] is the verdict); `Some(usize::MAX)`
    /// models a node run with 0.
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

/// One input as the crate's input core judges it: its two scripts lent by
/// whoever holds them (the streaming reader's element in hand and its index,
/// or the bytes `Transaction::verify` wrote), each read in place where it lies.
#[cfg(feature = "transaction")]
#[derive(Clone, Copy)]
pub(crate) struct LentInput<'a> {
    pub(crate) transaction: &'a dyn SighashView,
    pub(crate) input_index: usize,
    pub(crate) source_satoshis: u64,
    pub(crate) locking: &'a [u8],
    pub(crate) unlocking: &'a [u8],
    pub(crate) memory_limit: Option<usize>,
    pub(crate) work_limit: Option<u64>,
}

/// The Spend struct represents a spend action and validates it by executing
/// the unlocking and locking scripts.
pub struct Spend {
    run: SpendRun<'static>,
}

// `UnwindSafe`/`RefUnwindSafe` were both derived in 0.12.2 and are restored
// here (safe marker traits, impl'd by hand). A public `Spend` only ever holds
// `SighashSource::Owned(Arc<TxSighashCache>)` (both constructors, `owner.rs`),
// whose only interior mutability is `OnceLock<[u8; 32]>` midstates, themselves
// `UnwindSafe + RefUnwindSafe`; the `Borrowed(&dyn SighashView)` arm that
// strips the auto traits is built only by the transient `SpendRun::lent` and is
// never wrapped in a `Spend`. Nothing here panics on input (crate rule 5) and a
// `Spend` answers a stored verdict after a refusal rather than resuming, so no
// broken state is observable across a `catch_unwind`.
impl std::panic::UnwindSafe for Spend {}
impl std::panic::RefUnwindSafe for Spend {}

/// The state of one evaluation: the interpreter itself. Its scripts are its
/// own (the public [`Spend`], for which `'a` is `'static`) or lent for the run
/// (`SpendRun::lent`, #91); every opcode is a method of it.
#[derive(Clone)]
pub(crate) struct SpendRun<'a> {
    // Transaction context
    source_txid: [u8; 32],
    source_output_index: u32,
    source_satoshis: u64,
    transaction_version: i32,
    /// The spending transaction and its sighash midstates, shared by the
    /// spends of its inputs (one input list per transaction, not per input):
    /// owned by a public [`Spend`] (an `Arc`), or borrowed for a run over a
    /// transaction read in place (the one-input core and the verify doors).
    transaction: SighashSource<'a>,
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
    /// `SpendParams::memory_limit`; `None` the default ([`Spend::memory_limit`]).
    memory_limit: Option<usize>,
    work_limit: Option<u64>,
    work_spent: u64,
    /// How the run ended, whatever ended it, until a [`reset`](Self::reset): the
    /// spend valid, or its refusal without the two stacks, which stand in the
    /// run. Every later [`validate`](Self::validate) and [`step`](Self::step)
    /// answers it and executes nothing.
    ended: Option<Result<(), Box<ScriptEvaluationError>>>,
    /// The transaction's shared midstates this spend's runs were charged for,
    /// in the bits of `TxSighashCache::hashing_work`. They outlive a reset in
    /// the cache, so [`reset`](Self::reset) makes the next run owe them.
    midstates_charged: u8,
    /// Those of them this run has yet to pay for, cached or not (#1826).
    midstates_owed: u8,
    /// The opcodes counted in the script in force, of a coin judged as one
    /// from before Genesis (`pre_genesis.rs`); `None` for any other coin.
    pre_genesis: Option<u64>,
    /// The stack as the unlocking script left it, kept for the redeem step of
    /// a coin that is due one (`SpendRun::keep_the_unlocked_stack`); else empty.
    unlocked: Vec<Vec<u8>>,
    stack_mem: usize,
    alt_stack_mem: usize,
    /// The chunk headers charged at construction (`materialise`), held for the
    /// run beside the stacks, and the stack kept in `unlocked` while it is.
    program_mem: u64,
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
    /// The spent coin was created after Genesis: the node's `utxo_after_genesis`
    /// (`IsUtxoAfterGenesis`, `interpreter.cpp:411`), the gate a second
    /// `OP_ELSE` for one `OP_IF` is refused under (`interpreter.cpp:827-830`).
    /// `true` by default (the TypeScript mode takes every coin as after
    /// Genesis); a word sets it from `UTXO_AFTER_GENESIS`, and a coin a door
    /// proves below the chain's Genesis height clears it.
    utxo_after_genesis: bool,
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

    /// The program each script runs (`program.rs`, #601): the script's bytes
    /// read in place by the cursor (`Bytes`, a script lent, or a never-parsed
    /// one built from bytes), or the parsed chunk list materialised under the budget
    /// (`Chunks`, every other script).
    unlocking_program: Program<'a>,
    locking_program: Program<'a>,
    /// The byte position into the script in force, beside `program_counter`
    /// (the `Bytes` program; design row 25, committed at the end of a
    /// successful step). Unused by the `Chunks` program.
    byte_pos: usize,
    /// The lexical conditional depth the cursor carries, beside the byte
    /// position (the `Bytes` program): up on `OP_IF`/`OP_NOTIF`/`OP_VERIF`/
    /// `OP_VERNOTIF`, down on `OP_ENDIF`, no floor.
    lex_depth: i64,
    /// The byte offset the scriptCode starts at, the byte after the last
    /// executed `OP_CODESEPARATOR` or 0 (the `Bytes` program; design row 16).
    codesep_byte: usize,
    /// Set by a top-level `OP_RETURN` so the end-of-step commit keeps the byte
    /// position it moved to the script's end (the `Bytes` program; design row
    /// 14). Reset each step.
    bytes_jumped: bool,
    /// The number of instructions reached, for the differential's count check
    /// (`program::read_in_place_agree_for_test`); no part of the evaluation.
    #[cfg(feature = "internal-test-doors")]
    step_marker: u64,
    // A chunk decline at construction (`materialise`), reported first; or a
    // walk of a script that stalled there, which no script can cause.
    construction_stop: Option<super::chunk_budget::WalkStop>,
    // The steps this run may still take (`Spend::count_step`).
    steps_left: usize,
}

impl<'a> SpendRun<'a> {
    /// The run of one input over scripts another holds (#91): nothing of
    /// either is copied, and the borrow ends with the run. `Err` when the
    /// index names no input of the transaction.
    #[cfg(feature = "transaction")]
    pub(crate) fn lent(input: &LentInput<'a>) -> crate::Result<Self> {
        let outpoint = input
            .transaction
            .input_outpoint(input.input_index)
            .ok_or_else(|| {
                crate::Error::ScriptExecutionError(format!(
                    "input index {} out of range (transaction has {} inputs)",
                    input.input_index,
                    input.transaction.input_count()
                ))
            })?;
        Ok(Self::from_parts(
            SighashSource::Borrowed(input.transaction),
            input.input_index,
            outpoint,
            input.source_satoshis,
            Program::lent(input.unlocking),
            Program::lent(input.locking),
            input.memory_limit,
            input.work_limit,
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
        transaction: SighashSource<'a>,
        input_index: usize,
        (source_txid, source_output_index): ([u8; 32], u32),
        source_satoshis: u64,
        unlocking_program: Program<'a>,
        locking_program: Program<'a>,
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
            ended: None,
            midstates_charged: 0,
            midstates_owed: 0,
            pre_genesis: None,
            unlocked: Vec::new(),
            stack_mem: 0,
            alt_stack_mem: 0,
            program_mem: 0,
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
            utxo_after_genesis: true,
            chronicle_opcodes: true,
            script_num_length_policy: DEFAULT_SCRIPT_NUM_LENGTH_POLICY,
            stack_memory_policy: DEFAULT_STACK_MEMORY_USAGE_POLICY,
            stack_memory_consensus: 0,
            returning: false,
            byte_pos: 0,
            lex_depth: 0,
            codesep_byte: 0,
            bytes_jumped: false,
            #[cfg(feature = "internal-test-doors")]
            step_marker: 0,
            construction_stop: None,
            steps_left: 0,
        };
        spend.materialise();
        spend.reset();
        spend
    }

    /// [`Spend::reset`].
    pub(crate) fn reset(&mut self) {
        self.context = ExecutionContext::UnlockingScript;
        self.program_counter = 0;
        self.last_code_separator = None;
        {
            self.byte_pos = 0;
            self.lex_depth = 0;
            self.codesep_byte = 0;
            self.bytes_jumped = false;
        }
        // Not `clear`, which keeps the slots, and the slots count (`SpendRun::slots`).
        self.stack = Vec::new();
        self.alt_stack = Vec::new();
        self.conditionals.clear();
        self.returning = false;
        self.stack_mem = 0;
        self.alt_stack_mem = 0;
        self.node_mem = 0;
        self.work_spent = 0;
        self.ended = None;
        self.midstates_owed = self.midstates_charged;
        self.steps_left = self.step_bound();
        #[cfg(feature = "internal-test-doors")]
        {
            self.step_marker = 0;
        }
        self.pre_genesis_count_again();
        self.take_the_unlocked_stack();
    }

    /// [`Spend::validate`].
    pub(crate) fn validate(&mut self) -> Result<bool, ScriptEvaluationError> {
        if self.ended.is_none() {
            self.ended = Some(self.judge().map_err(Box::new));
        }
        self.the_end().map(|()| true)
    }

    /// The end of a run that has ended: the refusal it keeps, its stacks copied
    /// from where it left them.
    pub(super) fn the_end(&self) -> Result<(), ScriptEvaluationError> {
        match &self.ended {
            Some(Err(refusal)) => Err(self.with_the_stacks(refusal.as_ref().clone())),
            _ => Ok(()),
        }
    }

    /// The run from where it stands to its end, the redeem step of a coin that
    /// is due one included.
    fn judge(&mut self) -> Result<(), ScriptEvaluationError> {
        self.check_the_start()?;
        let redeem = self.redeem_step_due();
        self.run_to_the_end(redeem)?;
        if redeem {
            self.redeem_step()?;
        }
        Ok(())
    }

    /// What is judged before a script runs, at the run's start and nowhere
    /// else, whoever drives the run. An instruction run moves the position or
    /// the context off the start.
    pub(super) fn check_the_start(&self) -> Result<(), ScriptEvaluationError> {
        if self.context != ExecutionContext::UnlockingScript || self.program_counter != 0 {
            return Ok(());
        }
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
            return Err(self.error(PUSH_ONLY));
        }
        Ok(())
    }

    /// Runs the two scripts and judges what they leave; `redeem`, the clean stack is left to
    /// the redeem step after them (`interpreter.cpp:2422-2426`).
    fn run_to_the_end(&mut self, redeem: bool) -> Result<(), ScriptEvaluationError> {
        // Execute both scripts, each held once a script (`run_scripts`). The run
        // ends: each step counts itself (`Spend::count_step`).
        self.run_scripts()?;

        // Verify every conditional is closed (all OP_IF matched by OP_ENDIF)
        if !self.conditionals.is_empty() {
            return Err(self.error(
                "Every OP_IF, OP_NOTIF, or OP_ELSE must be terminated with OP_ENDIF prior to the end of the script.",
            ));
        }

        // Clean stack rule
        if self.require_clean_stack && !redeem && self.stack.len() != 1 {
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

        Ok(())
    }
}

#[cfg(test)]
mod tests;

/// The step of #601's default: the arithmetic loop on both programs and the
/// form of the step, one read of the program's kind an instruction.
#[cfg(test)]
mod step_tests;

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

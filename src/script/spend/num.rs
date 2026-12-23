//! Script numbers under the length limit in force: the reads, the counts,
//! the pushed results and their overflow error. The encoding itself is
//! `Int`'s (`src/primitives/number/mod.rs`).
//!
//! The interpreter's number type (#514): [`Num`] is the crate-private `Int`
//! (a small inline form and this crate's own engine as its large form), the
//! value `BigNumber` holds too. [`Number`] is what the interpreter asks of a
//! number beyond its own methods: the script's wire form, and, in the unit
//! tests, the arithmetic opcodes' infallible operations. Its one arm is
//! `num_int.rs`'s; the unit tests hold it against the same opcodes written
//! over `num-bigint`'s `BigInt`, their oracle (`num_int_tests.rs`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::evaluation_error::ScriptEvaluationError;
use crate::script::script_num::ScriptNum;

#[cfg(doc)]
use super::Spend;
use super::{reference_read, SpendRun};
use std::collections::TryReserveError;

/// The interpreter's script number.
pub(crate) type Num = crate::primitives::number::Int;

/// What the interpreter asks of a script number beyond `Int`'s own methods.
pub(crate) trait Number: Sized {
    /// A stack element read as a number: a non-minimal encoding refused
    /// where `require_minimal`, in `ScriptNum::from_bytes`'s words.
    fn decode(bytes: &[u8], require_minimal: bool) -> crate::Result<Self>;
    /// The minimal encoding, its one allocation asked first.
    fn try_encode(&self) -> Result<Vec<u8>, TryReserveError>;
    /// The minimal encoding.
    fn encode(&self) -> Vec<u8>;
    /// The magnitude's bits (0 for zero).
    fn bits(&self) -> u64;
    /// A unary arithmetic opcode's result.
    /// The unit tests' form: the interpreter asks `Int`'s fallible one (#514).
    #[cfg(test)]
    fn unary(self, opcode: u8) -> Self;
    /// A binary arithmetic opcode's result, `self` the operand under the top
    /// one; a zero divisor of `OP_DIV` and `OP_MOD` is refused by the caller.
    /// The unit tests' form: the interpreter asks `Int`'s fallible one (#514).
    #[cfg(test)]
    fn binary(self, other: Self, opcode: u8) -> Self;
}

/// `OP_BIN2NUM`'s minimal form of `bytes`, as `ScriptNum::minimally_encode`
/// writes it.
pub(super) fn minimally_encode(bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    match Num::decode(bytes, false) {
        Ok(n) => n.encode(),
        Err(_) => bytes.to_vec(),
    }
}

impl SpendRun<'_> {
    /// [`Spend::max_script_num_length`].
    pub(crate) fn max_script_num_length(&self) -> Option<usize> {
        if self.pre_genesis() {
            return Some(super::pre_genesis::NUMBER);
        }
        self.flags.map(|word| {
            word.max_script_num_length(self.utxo_after_chronicle, self.script_num_length_policy)
        })
    }

    /// [`Spend::set_script_num_length_policy`].
    pub(crate) fn set_script_num_length_policy(&mut self, bytes: usize) {
        self.script_num_length_policy = bytes;
    }

    // ========================================================================
    // Script numbers under the length limit
    // ========================================================================

    /// Decodes a stack element as a script number under `limit`: the length
    /// test precedes the decode and the minimal-encoding check, as on the
    /// reference (`script_num.cpp:62-68`; `SCRIPT_ERR_SCRIPTNUM_OVERFLOW`,
    /// `interpreter.cpp:1807-1810`).
    /// `bytes` are popped and held off the stacks with `others` more bytes of
    /// the step's (its other operands), counted in an allocator's decline.
    pub(super) fn read_number_within(
        &self,
        bytes: &[u8],
        others: u64,
        limit: Option<usize>,
    ) -> Result<Num, ScriptEvaluationError> {
        if let Some(max) = limit {
            if bytes.len() > max {
                return Err(self.overflow_error(bytes.len() as u64, max));
            }
        }
        // a non-minimal operand is refused before any room is asked: the decode
        // refuses it from its last two bytes
        if self.require_minimal && !ScriptNum::is_minimally_encoded(bytes) {
            Num::decode(bytes, true).map_err(|e| self.non_minimal(&e))?;
        }
        self.check_reference_read(bytes)?;
        // the digits, at most 7 bytes past the operand's, and a non-minimal
        // operand's shrink half again, asked first (bsv-rs#374)
        let len = bytes.len() as u64;
        self.number_room(len + others, len + len / 2 + 8)?;
        // the engine's refusal a decline (#514, the design's section 2.2)
        let read = self.decode_number(bytes, len, others)?;
        read.map_err(|e| self.non_minimal(&e))
    }

    /// [`minimally_encode`] with the working memory it needs charged against
    /// the memory budget first, as [`read_number_within`](Self::read_number_within)
    /// charges a number read (bsv-rs#1541): the charge is tested against the
    /// budget and then probed on the allocator before the encode runs, so a
    /// refusal is a decline, never an abort. With no
    /// budget set by the caller it is the default one.
    pub(super) fn minimally_encode_within(
        &self,
        bytes: &[u8],
    ) -> Result<Vec<u8>, ScriptEvaluationError> {
        let len = bytes.len() as u64;
        self.number_room(len, 2 * len + 16)?;
        Ok(minimally_encode(bytes))
    }

    /// A non-minimal number's refusal (`ScriptNum::from_bytes`'s one error):
    /// in the default mode the reference's words at every number site
    /// (`BigNumber.ts:1684`, `Spend.ts:547`; bsv-rs#397), under a word this
    /// crate's reader's.
    pub(super) fn non_minimal(&self, e: &crate::Error) -> ScriptEvaluationError {
        match self.flags {
            None => self.error("non-minimally encoded script number"),
            Some(_) => self.error(&format!("Invalid script number: {e}")),
        }
    }

    /// [`read_number`](Self::read_number)'s verdicts without the decode, so a
    /// guard can judge the operands' bytes before anything is allocated
    /// (bsv-rs#374): a non-minimal encoding is the read's own refusal, which
    /// `ScriptNum::from_bytes` makes before it copies a byte.
    pub(super) fn check_number(&self, bytes: &[u8]) -> Result<(), ScriptEvaluationError> {
        if self.require_minimal && !ScriptNum::is_minimally_encoded(bytes) {
            return self.read_number(bytes).map(drop);
        }
        self.check_reference_read(bytes)?;
        match self.max_script_num_length() {
            Some(max) if bytes.len() > max => Err(self.overflow_error(bytes.len() as u64, max)),
            _ => Ok(()),
        }
    }

    /// In the default mode, the reference's read limit
    /// ([`reference_read`]): a number it cannot read
    /// is the verdict it gives, in its words, after the minimal-encoding
    /// check it makes first (`BigNumber.fromScriptNum`, `BigNumber.ts:1681-1688`).
    fn check_reference_read(&self, bytes: &[u8]) -> Result<(), ScriptEvaluationError> {
        if self.flags.is_some() || (self.require_minimal && !ScriptNum::is_minimally_encoded(bytes))
        {
            return Ok(());
        }
        match reference_read::refusal(bytes) {
            Some(words) => Err(self.error(words)),
            None => Ok(()),
        }
    }

    /// A script number read under the limit in force
    /// ([`max_script_num_length`](Self::max_script_num_length)).
    pub(super) fn read_number(&self, bytes: &[u8]) -> Result<Num, ScriptEvaluationError> {
        self.read_number_holding(bytes, 0)
    }

    /// [`read_number`](Self::read_number) while the step holds `others` bytes
    /// off the stacks beside `bytes` (a binary opcode's other operand).
    pub(super) fn read_number_holding(
        &self,
        bytes: &[u8],
        others: u64,
    ) -> Result<Num, ScriptEvaluationError> {
        self.read_number_within(bytes, others, self.max_script_num_length())
    }

    /// `OP_CHECKMULTISIG`'s two counts: 4-byte numbers in every era
    /// (`CScriptNum::MAXIMUM_ELEMENT_SIZE`, `interpreter.cpp:1519-1525`,
    /// `1550-1552`) under a word and for a coin from before Genesis; the
    /// default mode reads them as the TypeScript SDK does. The step holds
    /// `others` bytes off the stacks beside `bytes` (the keys, at the second).
    pub(super) fn read_count(
        &self,
        bytes: &[u8],
        others: u64,
    ) -> Result<Num, ScriptEvaluationError> {
        let four = self.flags.is_some() || self.pre_genesis();
        self.read_number_within(bytes, others, four.then_some(4))
    }

    /// Pushes a computed number, refusing one longer than the limit in force
    /// before it reaches the stack (the reference bounds the results of `+`,
    /// `-`, `*` and the numeric shifts: `script_num.cpp:164`, `194`, `214`,
    /// `301-315`). The number is freed once encoded, before its bytes join
    /// the stack (bsv-rs#348). A coin from before Genesis bounds its operands,
    /// not its results: the node computes them as `int64` and pushes them at
    /// any length (`interpreter.cpp:1300-1301`, `CScriptNum`'s `int64` arm).
    pub(super) fn push_number(&mut self, value: Num) -> Result<(), ScriptEvaluationError> {
        let len = value.byte_length() + 1;
        let bytes = value
            .try_encode()
            .map_err(|_| self.allocation_declined_holding(len as u64, len))?;
        drop(value);
        self.push_encoded_number(bytes)
    }

    /// [`push_number`](Self::push_number) of a number already encoded.
    pub(super) fn push_encoded_number(
        &mut self,
        bytes: Vec<u8>,
    ) -> Result<(), ScriptEvaluationError> {
        if let Some(max) = self.max_script_num_length().filter(|_| !self.pre_genesis()) {
            if bytes.len() > max {
                return Err(self.overflow_error(bytes.len() as u64, max));
            }
        }
        self.push_stack(bytes)
    }

    pub(super) fn overflow_error(&self, len: u64, max: usize) -> ScriptEvaluationError {
        self.error(&format!(
            "Script number overflow: {len} bytes, the limit is {max} bytes."
        ))
    }
}

/// A number named in an error's text: its decimal digits up to
/// [`NUMBER_TEXT_BYTES`] bytes of magnitude, its length beyond. A decimal
/// rendering costs about five times the number's bytes in scratch, and an
/// operand may be as long as the era's number length (32,000,000 bytes after
/// Chronicle): the refusal's text is not an allocation the budget pays for
/// (bsv-rs#349).
pub(super) fn number_text(value: &Num) -> String {
    let len = value.byte_length();
    if len <= NUMBER_TEXT_BYTES {
        value.to_dec_string()
    } else {
        format!("a {len}-byte number")
    }
}

/// The longest magnitude [`number_text`] writes in decimal (at most 155
/// digits).
const NUMBER_TEXT_BYTES: usize = 64;

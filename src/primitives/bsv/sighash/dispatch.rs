//! [`TxSighashCache`], the owned midstates the interpreter shares, and the digest the node dispatches to: the original (pre-fork) digest and its scriptCode walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::cache::bip143_preimage;
use super::sink::PreimageSink;
use super::{
    compute_hash_outputs, compute_hash_prevouts, compute_hash_sequence,
    compute_sighash_for_signing, output_len, sized_writer, SighashParams, TxInput, TxOutput,
    SIGHASH_ANYONECANPAY, SIGHASH_BASE_MASK, SIGHASH_CHRONICLE, SIGHASH_FORKID, SIGHASH_NONE,
    SIGHASH_SINGLE,
};
use crate::primitives::encoding::var_int_len;
use crate::primitives::hash::sha256d;
use std::sync::OnceLock;

#[cfg(any(feature = "script", test))]
fn varint_size(n: u64) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x10000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[cfg(any(feature = "script", test))]
pub(super) fn output_size(output: &TxOutput) -> u64 {
    8 + varint_size(output.script.len() as u64) + output.script.len() as u64
}

/// The midstates a [`TxSighashCache`] keeps, a bit each, as
/// [`TxSighashCache::hashing_work`] names the ones it counted.
#[cfg(any(feature = "script", test))]
const HASH_PREVOUTS: u8 = 1;
#[cfg(any(feature = "script", test))]
const HASH_SEQUENCE: u8 = 1 << 1;
#[cfg(any(feature = "script", test))]
const HASH_OUTPUTS_ALL: u8 = 1 << 2;

/// [`SighashCache`](super::SighashCache)'s midstates over a transaction it owns, for sharing
/// among the spends of every input of that transaction.
///
/// It is shared by reference or `Arc`
/// (`Spend::with_transaction` in the script module): `hashPrevouts`,
/// `hashSequence` and the ALL class's `hashOutputs` are each computed at
/// most once per transaction, on first use, in the scope classes
/// [`SighashCache`](super::SighashCache) caches them in. An in-range SINGLE's `hashOutputs` is the
/// one output's and is not kept. `Sync`: the midstates are `OnceLock`s.
///
/// The digest reads no input's script, so the inputs may carry empty ones.
#[derive(Debug, Clone)]
pub struct TxSighashCache {
    version: i32,
    inputs: Vec<TxInput>,
    outputs: Vec<TxOutput>,
    locktime: u32,
    hash_prevouts: OnceLock<[u8; 32]>,
    hash_sequence: OnceLock<[u8; 32]>,
    hash_outputs_all: OnceLock<[u8; 32]>,
    #[cfg(any(feature = "script", test))]
    output_bytes: u64,
}

impl TxSighashCache {
    /// The cache over a transaction's parts; no midstate is computed yet.
    #[must_use]
    pub fn new(version: i32, inputs: Vec<TxInput>, outputs: Vec<TxOutput>, locktime: u32) -> Self {
        #[cfg(any(feature = "script", test))]
        let output_bytes = outputs.iter().map(output_size).sum();
        Self {
            version,
            inputs,
            outputs,
            locktime,
            #[cfg(any(feature = "script", test))]
            output_bytes,
            hash_prevouts: OnceLock::new(),
            hash_sequence: OnceLock::new(),
            hash_outputs_all: OnceLock::new(),
        }
    }

    /// The transaction's version.
    pub fn version(&self) -> i32 {
        self.version
    }

    /// The transaction's inputs.
    pub fn inputs(&self) -> &[TxInput] {
        &self.inputs
    }

    /// The transaction's outputs.
    pub fn outputs(&self) -> &[TxOutput] {
        &self.outputs
    }

    /// The transaction's lock time.
    pub fn locktime(&self) -> u32 {
        self.locktime
    }

    /// `hashPrevouts` for `scope`, as [`SighashCache::hash_prevouts`](super::SighashCache::hash_prevouts).
    pub fn hash_prevouts(&self, scope: u32) -> [u8; 32] {
        if (scope & SIGHASH_ANYONECANPAY) != 0 {
            return [0u8; 32];
        }
        *self
            .hash_prevouts
            .get_or_init(|| compute_hash_prevouts(&self.inputs, scope))
    }

    /// `hashSequence` for `scope`, as [`SighashCache::hash_sequence`](super::SighashCache::hash_sequence).
    pub fn hash_sequence(&self, scope: u32) -> [u8; 32] {
        let base_type = scope & SIGHASH_BASE_MASK;
        if (scope & SIGHASH_ANYONECANPAY) != 0
            || base_type == SIGHASH_SINGLE
            || base_type == SIGHASH_NONE
        {
            return [0u8; 32];
        }
        *self
            .hash_sequence
            .get_or_init(|| compute_hash_sequence(&self.inputs, scope))
    }

    /// `hashOutputs` for `(input_index, scope)`, as
    /// [`SighashCache::hash_outputs`](super::SighashCache::hash_outputs).
    pub fn hash_outputs(&self, input_index: usize, scope: u32) -> [u8; 32] {
        let base_type = scope & SIGHASH_BASE_MASK;
        if base_type != SIGHASH_SINGLE && base_type != SIGHASH_NONE {
            *self
                .hash_outputs_all
                .get_or_init(|| compute_hash_outputs(&self.outputs, input_index, scope))
        } else {
            compute_hash_outputs(&self.outputs, input_index, scope)
        }
    }

    /// Bytes the dispatched digest will hash, counted BEFORE hashing. Each
    /// double hash includes its 32-byte second SHA-256 input. Shared BIP-143
    /// cache hits cost zero, save those `owed` names, which a spend run again
    /// after a reset pays for again; SINGLE outputs are not cached by this cache.
    /// A concurrent cache fill may make this reservation conservative. Beside
    /// the bytes, the shared midstates counted in them, in `owed`'s bits.
    #[cfg(any(feature = "script", test))]
    pub(crate) fn hashing_work(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        DigestWork {
            inputs: self.inputs.len(),
            outputs: self.outputs.len(),
            output_bytes: self.output_bytes,
            signed_output: self.outputs.get(input_index).map(output_size),
            held: midstates_held([
                &self.hash_prevouts,
                &self.hash_sequence,
                &self.hash_outputs_all,
            ]),
        }
        .count(input_index, subscript, scope, owed)
    }

    /// The digest a signature over input `input_index` must verify against,
    /// equal to [`compute_sighash_dispatched_for_signing`] over this
    /// transaction: the BIP-143 digest from the shared midstates for a FORKID
    /// scope without the CHRONICLE bit, the original digest otherwise (whose
    /// serialization covers every input, as the reference's does).
    ///
    /// An `input_index` at or past the number of inputs names no input: the
    /// digest is then the out-of-range sentinel `SIGHASH_ONE`, in both
    /// branches. The original branch already answers it
    /// ([`compute_sighash_original_for_signing`], the node's
    /// `SignatureHashOriginal`, `interpreter.cpp:2089-2092`); the BIP-143
    /// branch answers it alike here, where the node's `SignatureHashBIP143`
    /// has no range guard and is never reached with such an index. A `CHECKSIG`
    /// verifies the signature against `SIGHASH_ONE`: one signed over it verifies,
    /// one over any other digest fails, a verdict never an abort (the signing-side
    /// [`build_sighash_preimage`](super::build_sighash_preimage) keeps its own
    /// documented panic for callers that build their own transaction).
    pub fn sighash_dispatched_for_signing(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> [u8; 32] {
        if (scope & SIGHASH_FORKID) == 0 || (scope & SIGHASH_CHRONICLE) != 0 {
            return compute_sighash_original_for_signing(&SighashParams {
                version: self.version,
                inputs: &self.inputs,
                outputs: &self.outputs,
                locktime: self.locktime,
                input_index,
                subscript,
                satoshis,
                scope,
            });
        }
        let Some(input) = self.inputs.get(input_index) else {
            return SIGHASH_ONE;
        };
        let midstates = [
            self.hash_prevouts(scope),
            self.hash_sequence(scope),
            self.hash_outputs(input_index, scope),
        ];
        sha256d(&bip143_preimage(
            self.version,
            input,
            self.locktime,
            midstates,
            subscript,
            satoshis,
            scope,
        ))
    }
}

/// What the count of a digest's hashing reads of a transaction, whoever holds its bytes: the
/// one statement of the work charged for a signature's digest.
#[cfg(any(feature = "script", test))]
pub(super) struct DigestWork {
    pub(super) inputs: usize,
    pub(super) outputs: usize,
    /// The serialized bytes of every output.
    pub(super) output_bytes: u64,
    /// The serialized bytes of the output at the signed input's index, when there is one.
    pub(super) signed_output: Option<u64>,
    /// The midstates already computed ([`midstates_held`]).
    pub(super) held: u8,
}

/// The midstates that are computed, of `hashPrevouts`, `hashSequence` and `hashOutputs` over
/// every output, in that order.
#[cfg(any(feature = "script", test))]
pub(super) fn midstates_held(cells: [&OnceLock<[u8; 32]>; 3]) -> u8 {
    [HASH_PREVOUTS, HASH_SEQUENCE, HASH_OUTPUTS_ALL]
        .into_iter()
        .zip(cells)
        .filter(|(_, cell)| cell.get().is_some())
        .fold(0, |held, (midstate, _)| held | midstate)
}

#[cfg(any(feature = "script", test))]
impl DigestWork {
    /// [`TxSighashCache::hashing_work`] of the transaction these are read of.
    pub(super) fn count(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        let base = scope & SIGHASH_BASE_MASK;
        let anyone = scope & SIGHASH_ANYONECANPAY != 0;
        if scope & SIGHASH_FORKID == 0 || scope & SIGHASH_CHRONICLE != 0 {
            if input_index >= self.inputs || (base == SIGHASH_SINGLE && input_index >= self.outputs)
            {
                return (0, 0); // The constant one, no hash.
            }
            let n_inputs = if anyone { 1 } else { self.inputs as u64 };
            let n_outputs = match base {
                SIGHASH_NONE => 0,
                SIGHASH_SINGLE => input_index as u64 + 1,
                _ => self.outputs as u64,
            };
            // Exactly the bytes write_script_code_original writes, including
            // its declared length prefix on a truncated push.
            let (separators, pc) = original_script_code_walk(subscript);
            let script_bytes =
                varint_size((subscript.len() - separators) as u64) + (pc - separators) as u64;
            let outputs = match base {
                SIGHASH_NONE => 0,
                // In range: the refusal above answers an index past the outputs.
                SIGHASH_SINGLE => input_index as u64 * 9 + self.signed_output.unwrap_or(0),
                _ => self.output_bytes,
            };
            let bytes = 12 + varint_size(n_inputs) + n_inputs * 41 - 1
                + script_bytes
                + varint_size(n_outputs)
                + outputs
                + 32;
            return (bytes, 0);
        }
        let mut counted = 0;
        let hashed = |midstate: u8| (owed | !self.held) & midstate != 0;
        let mut bytes = 156 + varint_size(subscript.len() as u64) + subscript.len() as u64 + 32;
        if !anyone && hashed(HASH_PREVOUTS) {
            counted |= HASH_PREVOUTS;
            bytes += self.inputs as u64 * 36 + 32;
        }
        if !anyone && base != SIGHASH_SINGLE && base != SIGHASH_NONE && hashed(HASH_SEQUENCE) {
            counted |= HASH_SEQUENCE;
            bytes += self.inputs as u64 * 4 + 32;
        }
        if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
            if hashed(HASH_OUTPUTS_ALL) {
                counted |= HASH_OUTPUTS_ALL;
                bytes += self.output_bytes + 32;
            }
        } else if base == SIGHASH_SINGLE {
            if let Some(output) = self.signed_output {
                bytes += output + 32;
            }
        }
        (bytes, counted)
    }
}

/// The constant the original digest returns instead of a hash when the input
/// index is out of range or `SIGHASH_SINGLE` names an output the transaction
/// does not have (`SignatureHashOriginal`, `interpreter.cpp:2089-2102`:
/// `uint256S("0…01")`, the byte `0x01` first in the internal order a verifier
/// consumes). A signature over it verifies, as it does on the reference.
pub(super) const SIGHASH_ONE: [u8; 32] = {
    let mut one = [0u8; 32];
    one[0] = 1;
    one
};

/// The digest a signature over `params` must verify against, dispatched as
/// the reference's `SignatureHash` does with `SCRIPT_ENABLE_SIGHASH_FORKID`
/// set.
///
/// It is the BIP143 digest when the scope carries the FORKID bit and not the
/// CHRONICLE bit, the original digest otherwise (`interpreter.cpp:2118-2123`).
/// Internal byte order, as [`compute_sighash_for_signing`].
///
/// An `input_index` at or past the number of inputs is the out-of-range
/// sentinel `SIGHASH_ONE` in both branches, equal to
/// [`TxSighashCache::sighash_dispatched_for_signing`]: the original branch
/// already answers it (the node's `SignatureHashOriginal`), and the BIP143
/// branch answers it alike here. The
/// lower-level [`compute_sighash_for_signing`] keeps its own documented panic
/// for a caller that builds its own in-range transaction.
#[must_use]
pub fn compute_sighash_dispatched_for_signing(params: &SighashParams<'_>) -> [u8; 32] {
    if (params.scope & SIGHASH_FORKID) != 0 && (params.scope & SIGHASH_CHRONICLE) == 0 {
        if params.input_index >= params.inputs.len() {
            return SIGHASH_ONE;
        }
        compute_sighash_for_signing(params)
    } else {
        compute_sighash_original_for_signing(params)
    }
}

/// The original (pre-fork) digest, `SignatureHashOriginal`
/// (`interpreter.cpp:2086-2110`).
///
/// It is the constant `one` when the input index is out
/// of range or the base type is `SIGHASH_SINGLE` and no output has that
/// index, else the double SHA-256 of [`build_sighash_preimage_original()`].
/// Internal byte order.
#[must_use]
pub fn compute_sighash_original_for_signing(params: &SighashParams<'_>) -> [u8; 32] {
    let base = params.scope & SIGHASH_BASE_MASK;
    if params.input_index >= params.inputs.len() {
        return SIGHASH_ONE;
    }
    if base == SIGHASH_SINGLE && params.input_index >= params.outputs.len() {
        return SIGHASH_ONE;
    }
    sha256d(&build_sighash_preimage_original(params))
}

/// The original serializer, `CTransactionSignatureSerializer::Serialize`
/// (`interpreter.cpp:1841-1958`).
///
/// It writes the version; the inputs (only the signed one
/// under ANYONECANPAY, `1897-1900`; the others with an empty script and, under
/// SINGLE or NONE, a zero sequence, `1905-1915`; the signed one with the
/// scriptCode as `SerializeScriptCode` writes it); the outputs (none
/// under NONE; `input_index + 1` under SINGLE with the null output, value −1
/// and an empty script, at every index but the signed one, `1923-1932`; all
/// otherwise); the lock time; the 4-byte hash type. The caller handles the
/// two `one` cases ([`compute_sighash_original_for_signing`]); here either is
/// a bug.
///
/// # Panics
///
/// When `params.input_index` is at or past the number of inputs, and, under
/// `SIGHASH_SINGLE`, when it is at or past the number of outputs.
#[must_use]
pub fn build_sighash_preimage_original(params: &SighashParams<'_>) -> Vec<u8> {
    let scope = params.scope;
    let base = scope & SIGHASH_BASE_MASK;
    let anyone_can_pay = (scope & SIGHASH_ANYONECANPAY) != 0;
    let n_in = params.input_index;
    assert!(
        n_in < params.inputs.len(),
        "input index {n_in} out of range"
    );
    let n_inputs = if anyone_can_pay {
        1
    } else {
        params.inputs.len()
    };
    let n_outputs = match base {
        SIGHASH_NONE => 0,
        SIGHASH_SINGLE => n_in + 1,
        _ => params.outputs.len(),
    };
    // the slice, not `.take(n_outputs)`: a SINGLE index past the outputs panics, never a short list
    #[allow(clippy::indexing_slicing, reason = "the documented SINGLE-index panic")]
    let outputs = &params.outputs[..n_outputs];
    let walk = original_script_code_walk(params.subscript);
    let len = original_preimage_len(params.subscript, walk, n_inputs, outputs, base);
    let mut w = sized_writer(len);
    w.write_i32_le(params.version);
    w.write_var_int(n_inputs as u64);
    // Under ANYONECANPAY the signed input alone, which the assert above holds
    // in range; else every input.
    let first = if anyone_can_pay { n_in } else { 0 };
    for (idx, input) in params.inputs.iter().enumerate().skip(first).take(n_inputs) {
        w.write_bytes(&input.txid);
        w.write_u32_le(input.output_index);
        if idx == n_in {
            write_script_code_original(&mut w, params.subscript, walk);
        } else {
            w.write_var_int(0);
        }
        if idx != n_in && (base == SIGHASH_SINGLE || base == SIGHASH_NONE) {
            w.write_u32_le(0);
        } else {
            w.write_u32_le(input.sequence);
        }
    }
    w.write_var_int(n_outputs as u64);
    for (o, output) in outputs.iter().enumerate() {
        if base == SIGHASH_SINGLE && o != n_in {
            // `CTxOut()`: nValue −1, an empty script
            w.write_u64_le(u64::MAX);
            w.write_var_int(0);
        } else {
            w.write_u64_le(output.satoshis);
            w.write_var_int(output.script.len() as u64);
            w.write_bytes(&output.script);
        }
    }
    w.write_u32_le(params.locktime);
    w.write_u32_le(scope);
    w.into_bytes()
}

/// The length [`build_sighash_preimage_original`] writes under `base`, so
/// its writer reserves those bytes and no more, summed with checked
/// arithmetic ([`sized_writer`]): the version, the input count, an outpoint,
/// a sequence and an empty script's one-byte prefix an input written, the
/// signed one's scriptCode as [`write_script_code_original`] writes it in
/// their place (`walk` its separators and where its walk stops), the output
/// count, `outputs` as written (none under NONE; under SINGLE the null
/// output's nine bytes each but the last, which is the signed input's,
/// written whole; every one whole otherwise), the lock time and the hash
/// type. The interpreter charges these bytes and the second hash's 32
/// (`TxSighashCache::hashing_work`).
fn original_preimage_len(
    subscript: &[u8],
    (separators, pc): (usize, usize),
    n_inputs: usize,
    outputs: &[TxOutput],
    base: u32,
) -> Option<usize> {
    let script_code =
        (pc - separators).checked_add(var_int_len((subscript.len() - separators) as u64))?;
    let written_outputs = match (base, outputs.split_last()) {
        (SIGHASH_SINGLE, Some((signed, nulls))) => nulls
            .len()
            .checked_mul(9)?
            .checked_add(output_len(signed)?)?,
        _ => outputs
            .iter()
            .try_fold(0usize, |len, output| len.checked_add(output_len(output)?))?,
    };
    (4 + 4 + 4 + var_int_len(n_inputs as u64) + var_int_len(outputs.len() as u64))
        .checked_add(n_inputs.checked_mul(36 + 4 + 1)?.checked_sub(1)?)?
        .checked_add(script_code)?
        .checked_add(written_outputs)
}

/// `SerializeScriptCode` (`interpreter.cpp:1864-1892`): a length prefix of
/// the scriptCode's size minus the `OP_CODESEPARATOR`s the parser reads, then
/// the bytes of the opcodes the parser reads with the separators removed,
/// stopping where `GetOp` fails (`script.h:164-195`: a push whose length
/// bytes or payload are short leaves the iterator past the opcode and any
/// whole length prefix it read, and the bytes written stop there while the
/// prefix still counts the whole scriptCode).
pub(super) fn write_script_code_original(
    w: &mut impl PreimageSink,
    script_code: &[u8],
    (separators, _): (usize, usize),
) {
    const OP_CODESEPARATOR: u8 = 0xab;
    w.var_int((script_code.len() - separators) as u64);
    let mut begin = 0usize;
    let mut pc = 0usize;
    loop {
        let (op, next) = get_op(script_code, pc);
        match op {
            Some(OP_CODESEPARATOR) => {
                // `begin` is a position the walk handed back before this
                // separator's, so the range lies within the script.
                w.bytes(script_code.get(begin..next - 1).unwrap_or_default());
                begin = next;
                pc = next;
            }
            Some(_) => pc = next,
            None => {
                pc = next;
                break;
            }
        }
    }
    if begin != script_code.len() {
        w.bytes(script_code.get(begin..pc).unwrap_or_default());
    }
}

/// The bytes of `script` after its last `OP_CODESEPARATOR` as the reference's
/// parser reads it (`GetOp`, `script.h:164-195`: a `0xab` inside push data is
/// data), the whole script when it has none. The walk stops where a push is
/// truncated, as the interpreter's does (`interpreter.cpp:450-451`).
///
/// Its one caller is the script templates' signing path, so it compiles only
/// with `script`: a slice without it (`primitives`, `block`, `compat`, `totp`)
/// otherwise carries a dead function, and a consumer that denies warnings
/// cannot build it (#115).
#[cfg(feature = "script")]
pub(crate) fn after_last_code_separator(script: &[u8]) -> &[u8] {
    const OP_CODESEPARATOR: u8 = 0xab;
    let mut begin = 0usize;
    let mut pc = 0usize;
    while let (Some(op), next) = get_op(script, pc) {
        if op == OP_CODESEPARATOR {
            begin = next;
        }
        pc = next;
    }
    script.get(begin..).unwrap_or(&[])
}

/// The code separators in `subscript` and the position its opcode walk
/// stops at, from which the original digest's writer and
/// [`TxSighashCache::hashing_work`] count the scriptCode bytes it writes.
pub(super) fn original_script_code_walk(subscript: &[u8]) -> (usize, usize) {
    let mut separators = 0;
    let mut pc = 0;
    loop {
        let (op, next) = get_op(subscript, pc);
        pc = next;
        match op {
            Some(0xab) => separators += 1,
            Some(_) => {}
            None => break,
        }
    }
    (separators, pc)
}

/// `CScript::GetOp2` (`script.h:164-195`): the opcode at `pc` and the
/// position after it and its push data, or `None` with the position the
/// reference's iterator is left at when the read fails (past the opcode, and
/// past a length prefix that was whole).
fn get_op(bytes: &[u8], mut pc: usize) -> (Option<u8>, usize) {
    const OP_PUSHDATA1: u8 = 0x4c;
    const OP_PUSHDATA2: u8 = 0x4d;
    const OP_PUSHDATA4: u8 = 0x4e;
    let Some(&opcode) = bytes.get(pc) else {
        return (None, pc);
    };
    pc += 1;
    if opcode <= OP_PUSHDATA4 {
        let size: usize = if opcode < OP_PUSHDATA1 {
            opcode as usize
        } else if opcode == OP_PUSHDATA1 {
            let Some(&n) = bytes.get(pc) else {
                return (None, pc);
            };
            pc += 1;
            n as usize
        } else if opcode == OP_PUSHDATA2 {
            let Some(&n) = bytes.get(pc..).and_then(<[u8]>::first_chunk::<2>) else {
                return (None, pc);
            };
            pc += 2;
            u16::from_le_bytes(n) as usize
        } else {
            let Some(&n) = bytes.get(pc..).and_then(<[u8]>::first_chunk::<4>) else {
                return (None, pc);
            };
            pc += 4;
            u32::from_le_bytes(n) as usize
        };
        if bytes.len() - pc < size {
            return (None, pc);
        }
        pc += size;
    }
    (Some(opcode), pc)
}

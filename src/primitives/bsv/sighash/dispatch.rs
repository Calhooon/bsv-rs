//! [`TxSighashCache`], the owned midstates the interpreter shares, and the digest the node dispatches to: the original (pre-fork) digest and its scriptCode walk.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::cache::bip143_preimage;
use super::{
    compute_hash_outputs, compute_hash_prevouts, compute_hash_sequence,
    compute_sighash_for_signing, output_len, sized_writer, SighashParams, TxInput, TxOutput,
    SIGHASH_ANYONECANPAY, SIGHASH_BASE_MASK, SIGHASH_CHRONICLE, SIGHASH_FORKID, SIGHASH_NONE,
    SIGHASH_SINGLE,
};
use crate::primitives::encoding::{var_int_len, Writer};
use crate::primitives::hash::{sha256d, Sha256d};
#[cfg(feature = "script")]
use std::sync::Arc;
use std::sync::OnceLock;

/// A sink the original-digest serializer writes into: a [`Writer`] that
/// materialises the preimage (for the public [`build_sighash_preimage_original`])
/// or a [`Sha256d`] that hashes it as it is written, holding no contiguous copy
/// of the transaction beside the one the cache already owns. The same code
/// writes both, so the digest the streaming
/// sink produces equals `sha256d` of the writer's bytes, byte for byte.
///
/// A crate-private borrow over one of the two public types, never an impl on
/// either: the serializer writes through it with no item added to the surface.
enum PreimageSink<'a> {
    /// Materialise the preimage into a writer.
    Writer(&'a mut Writer),
    /// Hash the preimage as it is written, holding no contiguous copy.
    Hash(&'a mut Sha256d),
}

impl PreimageSink<'_> {
    fn put_i32_le(&mut self, v: i32) {
        match self {
            Self::Writer(w) => {
                w.write_i32_le(v);
            }
            Self::Hash(h) => {
                h.update(&v.to_le_bytes());
            }
        }
    }
    fn put_u32_le(&mut self, v: u32) {
        match self {
            Self::Writer(w) => {
                w.write_u32_le(v);
            }
            Self::Hash(h) => {
                h.update(&v.to_le_bytes());
            }
        }
    }
    fn put_u64_le(&mut self, v: u64) {
        match self {
            Self::Writer(w) => {
                w.write_u64_le(v);
            }
            Self::Hash(h) => {
                h.update(&v.to_le_bytes());
            }
        }
    }
    fn put_var_int(&mut self, v: u64) {
        match self {
            Self::Writer(w) => {
                w.write_var_int(v);
            }
            // Byte for byte as `Writer::write_var_int`.
            Self::Hash(h) => {
                if v < 0xFD {
                    h.update(&[u8::try_from(v).unwrap_or(u8::MAX)]);
                } else if v <= 0xFFFF {
                    h.update(&[0xFD]);
                    h.update(&u16::try_from(v).unwrap_or(u16::MAX).to_le_bytes());
                } else if v <= 0xFFFF_FFFF {
                    h.update(&[0xFE]);
                    h.update(&u32::try_from(v).unwrap_or(u32::MAX).to_le_bytes());
                } else {
                    h.update(&[0xFF]);
                    h.update(&v.to_le_bytes());
                }
            }
        }
    }
    fn put_bytes(&mut self, b: &[u8]) {
        match self {
            Self::Writer(w) => {
                w.write_bytes(b);
            }
            Self::Hash(h) => {
                h.update(b);
            }
        }
    }
}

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
        let base = scope & SIGHASH_BASE_MASK;
        let anyone = scope & SIGHASH_ANYONECANPAY != 0;
        if scope & SIGHASH_FORKID == 0 || scope & SIGHASH_CHRONICLE != 0 {
            if input_index >= self.inputs.len()
                || (base == SIGHASH_SINGLE && input_index >= self.outputs.len())
            {
                return (0, 0); // The constant one, no hash.
            }
            let n_inputs = if anyone { 1 } else { self.inputs.len() as u64 };
            let n_outputs = match base {
                SIGHASH_NONE => 0,
                SIGHASH_SINGLE => input_index as u64 + 1,
                _ => self.outputs.len() as u64,
            };
            // Exactly the bytes write_script_code_original writes, including
            // its declared length prefix on a truncated push.
            let (separators, pc) = original_script_code_walk(subscript);
            let script_bytes =
                varint_size((subscript.len() - separators) as u64) + (pc - separators) as u64;
            let outputs = match base {
                SIGHASH_NONE => 0,
                // In range: the refusal above answers an index past the outputs.
                SIGHASH_SINGLE => {
                    input_index as u64 * 9 + self.outputs.get(input_index).map_or(0, output_size)
                }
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
        let hashed = |midstate: u8, cache: &OnceLock<[u8; 32]>| {
            owed & midstate != 0 || cache.get().is_none()
        };
        let mut bytes = 156 + varint_size(subscript.len() as u64) + subscript.len() as u64 + 32;
        if !anyone && hashed(HASH_PREVOUTS, &self.hash_prevouts) {
            counted |= HASH_PREVOUTS;
            bytes += self.inputs.len() as u64 * 36 + 32;
        }
        if !anyone
            && base != SIGHASH_SINGLE
            && base != SIGHASH_NONE
            && hashed(HASH_SEQUENCE, &self.hash_sequence)
        {
            counted |= HASH_SEQUENCE;
            bytes += self.inputs.len() as u64 * 4 + 32;
        }
        if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
            if hashed(HASH_OUTPUTS_ALL, &self.hash_outputs_all) {
                counted |= HASH_OUTPUTS_ALL;
                bytes += self.output_bytes + 32;
            }
        } else if base == SIGHASH_SINGLE {
            if let Some(output) = self.outputs.get(input_index) {
                bytes += output_size(output) + 32;
            }
        }
        (bytes, counted)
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
    // Stream the double SHA-256 over the preimage rather than materialising it:
    // the digest equals `sha256d(&build_sighash_preimage_original(params))` byte
    // for byte (the same serializer writes both), with no contiguous copy of the
    // transaction's outputs and inputs held beside the one the cache already
    // owns.
    let mut hasher = Sha256d::new();
    serialize_sighash_original(&mut PreimageSink::Hash(&mut hasher), params);
    hasher.finalize()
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
    serialize_sighash_original(&mut PreimageSink::Writer(&mut w), params);
    w.into_bytes()
}

/// Writes the original (pre-fork) preimage into `w` exactly as the reference's
/// `CTransactionSignatureSerializer::Serialize` orders the bytes. Generic over
/// the sink so [`build_sighash_preimage_original`] materialises it (a [`Writer`])
/// while the signing path hashes it as it is written (a [`Sha256d`]), with no
/// contiguous whole-transaction copy held. The caller handles the two `one`
/// cases ([`compute_sighash_original_for_signing`]); here either panics.
///
/// # Panics
///
/// When `params.input_index` is at or past the number of inputs, and, under
/// `SIGHASH_SINGLE`, when it is at or past the number of outputs.
fn serialize_sighash_original(w: &mut PreimageSink<'_>, params: &SighashParams<'_>) {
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
    w.put_i32_le(params.version);
    w.put_var_int(n_inputs as u64);
    // Under ANYONECANPAY the signed input alone, which the assert above holds
    // in range; else every input.
    let first = if anyone_can_pay { n_in } else { 0 };
    for (idx, input) in params.inputs.iter().enumerate().skip(first).take(n_inputs) {
        w.put_bytes(&input.txid);
        w.put_u32_le(input.output_index);
        if idx == n_in {
            write_script_code_original(w, params.subscript, walk);
        } else {
            w.put_var_int(0);
        }
        if idx != n_in && (base == SIGHASH_SINGLE || base == SIGHASH_NONE) {
            w.put_u32_le(0);
        } else {
            w.put_u32_le(input.sequence);
        }
    }
    w.put_var_int(n_outputs as u64);
    for (o, output) in outputs.iter().enumerate() {
        if base == SIGHASH_SINGLE && o != n_in {
            // `CTxOut()`: nValue −1, an empty script
            w.put_u64_le(u64::MAX);
            w.put_var_int(0);
        } else {
            w.put_u64_le(output.satoshis);
            w.put_var_int(output.script.len() as u64);
            w.put_bytes(&output.script);
        }
    }
    w.put_u32_le(params.locktime);
    w.put_u32_le(scope);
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
fn write_script_code_original(
    w: &mut PreimageSink<'_>,
    script_code: &[u8],
    (separators, _): (usize, usize),
) {
    const OP_CODESEPARATOR: u8 = 0xab;
    w.put_var_int((script_code.len() - separators) as u64);
    let mut begin = 0usize;
    let mut pc = 0usize;
    loop {
        let (op, next) = get_op(script_code, pc);
        match op {
            Some(OP_CODESEPARATOR) => {
                // `begin` is a position the walk handed back before this
                // separator's, so the range lies within the script.
                w.put_bytes(script_code.get(begin..next - 1).unwrap_or_default());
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
        w.put_bytes(script_code.get(begin..pc).unwrap_or_default());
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
fn original_script_code_walk(subscript: &[u8]) -> (usize, usize) {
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

// ============================================================================
// The borrow boundary: a sighash cache over a transaction read in place. The
// owned [`TxSighashCache`] above holds every output (and input) in `Vec`s it
// owns; [`BorrowedSighashCache`] reads the fields of the source by reference
// through [`SighashTx`], so the output scripts the digest needs are held once,
// by the source. The digest it produces is byte for byte the owned cache's for
// the same fields: the same outpoint, sequence, output and scriptCode bytes feed
// the same hashes (pinned by the conformance corpus and the memory holdings).
// ============================================================================

/// The fields a dispatched sighash reads, by index, from a source held owned or
/// by borrow: version, lock time, each input's outpoint and sequence, and each
/// output's value and locking script (read by reference, never copied). The
/// digest reads no input script, so an implementor may hold none.
#[cfg(feature = "transaction")]
pub(crate) trait SighashTx: Send + Sync {
    fn version(&self) -> i32;
    fn locktime(&self) -> u32;
    fn input_count(&self) -> usize;
    fn input_txid(&self, i: usize) -> [u8; 32];
    fn input_output_index(&self, i: usize) -> u32;
    fn input_sequence(&self, i: usize) -> u32;
    /// The unlocking script (scriptSig) of input `i`. The digest never reads it;
    /// the one-input and judging doors read it to run the input's script.
    fn input_script(&self, i: usize) -> &[u8];
    fn output_count(&self) -> usize;
    fn output_satoshis(&self, i: usize) -> u64;
    fn output_script(&self, i: usize) -> &[u8];
    /// The total serialized length of every output (value, length prefix,
    /// script), as [`output_size`] sums it over the owned cache's outputs.
    /// Computed once by [`BorrowedSighashCache::new`].
    fn output_bytes(&self) -> u64 {
        (0..self.output_count())
            .map(|o| {
                let len = self.output_script(o).len() as u64;
                8 + varint_size(len) + len
            })
            .sum()
    }
}

/// `compute_hash_prevouts` over a borrowed source, byte for byte the owned
/// cache's (`sha256d` of each input's txid and output index, zeros under
/// ANYONECANPAY).
#[cfg(feature = "transaction")]
fn compute_hash_prevouts_tx<T: SighashTx>(tx: &T, scope: u32) -> [u8; 32] {
    if (scope & SIGHASH_ANYONECANPAY) != 0 {
        return [0u8; 32];
    }
    let mut hasher = Sha256d::new();
    for i in 0..tx.input_count() {
        hasher.update(&tx.input_txid(i));
        hasher.update(&tx.input_output_index(i).to_le_bytes());
    }
    hasher.finalize()
}

/// `compute_hash_sequence` over a borrowed source.
#[cfg(feature = "transaction")]
fn compute_hash_sequence_tx<T: SighashTx>(tx: &T, scope: u32) -> [u8; 32] {
    let base = scope & SIGHASH_BASE_MASK;
    if (scope & SIGHASH_ANYONECANPAY) != 0 || base == SIGHASH_SINGLE || base == SIGHASH_NONE {
        return [0u8; 32];
    }
    let mut hasher = Sha256d::new();
    for i in 0..tx.input_count() {
        hasher.update(&tx.input_sequence(i).to_le_bytes());
    }
    hasher.finalize()
}

/// Streams one output (value, length prefix, script) into `hasher` exactly as
/// the owned cache's `hash_output` writes it.
#[cfg(feature = "transaction")]
fn hash_output_tx(hasher: &mut Sha256d, satoshis: u64, script: &[u8]) {
    let mut sink = PreimageSink::Hash(hasher);
    sink.put_u64_le(satoshis);
    sink.put_var_int(script.len() as u64);
    sink.put_bytes(script);
}

/// `compute_hash_outputs` over a borrowed source.
#[cfg(feature = "transaction")]
fn compute_hash_outputs_tx<T: SighashTx>(tx: &T, input_index: usize, scope: u32) -> [u8; 32] {
    let base = scope & SIGHASH_BASE_MASK;
    if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        let mut hasher = Sha256d::new();
        for o in 0..tx.output_count() {
            hash_output_tx(&mut hasher, tx.output_satoshis(o), tx.output_script(o));
        }
        hasher.finalize()
    } else if base == SIGHASH_SINGLE && input_index < tx.output_count() {
        let mut hasher = Sha256d::new();
        hash_output_tx(
            &mut hasher,
            tx.output_satoshis(input_index),
            tx.output_script(input_index),
        );
        hasher.finalize()
    } else {
        [0u8; 32]
    }
}

/// The serialized length of output `o`, as [`output_size`] sums it: value,
/// length prefix, script.
#[cfg(feature = "transaction")]
fn output_size_tx<T: SighashTx>(tx: &T, o: usize) -> u64 {
    let len = tx.output_script(o).len() as u64;
    8 + varint_size(len) + len
}

/// [`TxSighashCache::hashing_work`] over a borrowed source: the same bytes and
/// midstate bits, reading the three `OnceLock`s of the cache that owns them.
#[cfg(feature = "transaction")]
#[allow(
    clippy::too_many_arguments,
    reason = "the owned method's arguments plus its three midstate cells"
)]
fn hashing_work_tx<T: SighashTx>(
    tx: &T,
    output_bytes: u64,
    hash_prevouts: &OnceLock<[u8; 32]>,
    hash_sequence: &OnceLock<[u8; 32]>,
    hash_outputs_all: &OnceLock<[u8; 32]>,
    input_index: usize,
    subscript: &[u8],
    scope: u32,
    owed: u8,
) -> (u64, u8) {
    let base = scope & SIGHASH_BASE_MASK;
    let anyone = scope & SIGHASH_ANYONECANPAY != 0;
    if scope & SIGHASH_FORKID == 0 || scope & SIGHASH_CHRONICLE != 0 {
        if input_index >= tx.input_count()
            || (base == SIGHASH_SINGLE && input_index >= tx.output_count())
        {
            return (0, 0);
        }
        let n_inputs = if anyone { 1 } else { tx.input_count() as u64 };
        let n_outputs = match base {
            SIGHASH_NONE => 0,
            SIGHASH_SINGLE => input_index as u64 + 1,
            _ => tx.output_count() as u64,
        };
        let (separators, pc) = original_script_code_walk(subscript);
        let script_bytes =
            varint_size((subscript.len() - separators) as u64) + (pc - separators) as u64;
        let outputs = match base {
            SIGHASH_NONE => 0,
            SIGHASH_SINGLE => {
                input_index as u64 * 9
                    + if input_index < tx.output_count() {
                        output_size_tx(tx, input_index)
                    } else {
                        0
                    }
            }
            _ => output_bytes,
        };
        let bytes = 12 + varint_size(n_inputs) + n_inputs * 41 - 1
            + script_bytes
            + varint_size(n_outputs)
            + outputs
            + 32;
        return (bytes, 0);
    }
    let mut counted = 0;
    let hashed =
        |midstate: u8, cache: &OnceLock<[u8; 32]>| owed & midstate != 0 || cache.get().is_none();
    let mut bytes = 156 + varint_size(subscript.len() as u64) + subscript.len() as u64 + 32;
    if !anyone && hashed(HASH_PREVOUTS, hash_prevouts) {
        counted |= HASH_PREVOUTS;
        bytes += tx.input_count() as u64 * 36 + 32;
    }
    if !anyone
        && base != SIGHASH_SINGLE
        && base != SIGHASH_NONE
        && hashed(HASH_SEQUENCE, hash_sequence)
    {
        counted |= HASH_SEQUENCE;
        bytes += tx.input_count() as u64 * 4 + 32;
    }
    if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        if hashed(HASH_OUTPUTS_ALL, hash_outputs_all) {
            counted |= HASH_OUTPUTS_ALL;
            bytes += output_bytes + 32;
        }
    } else if base == SIGHASH_SINGLE && input_index < tx.output_count() {
        bytes += output_size_tx(tx, input_index) + 32;
    }
    (bytes, counted)
}

/// The original (pre-fork) serializer over a borrowed source, byte for byte
/// [`serialize_sighash_original`]'s over the same fields. The caller handles the
/// two `one` cases; here an index past the inputs (or, under SINGLE, past the
/// outputs) is unreachable.
#[cfg(feature = "transaction")]
fn serialize_sighash_original_tx<T: SighashTx>(
    w: &mut PreimageSink<'_>,
    tx: &T,
    input_index: usize,
    subscript: &[u8],
    scope: u32,
) {
    let base = scope & SIGHASH_BASE_MASK;
    let anyone_can_pay = (scope & SIGHASH_ANYONECANPAY) != 0;
    let n_in = input_index;
    let n_inputs = if anyone_can_pay { 1 } else { tx.input_count() };
    let n_outputs = match base {
        SIGHASH_NONE => 0,
        SIGHASH_SINGLE => n_in + 1,
        _ => tx.output_count(),
    };
    let walk = original_script_code_walk(subscript);
    w.put_i32_le(tx.version());
    w.put_var_int(n_inputs as u64);
    let first = if anyone_can_pay { n_in } else { 0 };
    for idx in first..first.saturating_add(n_inputs) {
        w.put_bytes(&tx.input_txid(idx));
        w.put_u32_le(tx.input_output_index(idx));
        if idx == n_in {
            write_script_code_original(w, subscript, walk);
        } else {
            w.put_var_int(0);
        }
        if idx != n_in && (base == SIGHASH_SINGLE || base == SIGHASH_NONE) {
            w.put_u32_le(0);
        } else {
            w.put_u32_le(tx.input_sequence(idx));
        }
    }
    w.put_var_int(n_outputs as u64);
    for o in 0..n_outputs {
        if base == SIGHASH_SINGLE && o != n_in {
            w.put_u64_le(u64::MAX);
            w.put_var_int(0);
        } else {
            w.put_u64_le(tx.output_satoshis(o));
            w.put_var_int(tx.output_script(o).len() as u64);
            w.put_bytes(tx.output_script(o));
        }
    }
    w.put_u32_le(tx.locktime());
    w.put_u32_le(scope);
}

/// A sighash cache over a transaction read in place through [`SighashTx`]: the
/// three BIP-143 midstates, each computed at most once, and the digest the node
/// dispatches to. The owned-cache twin of [`TxSighashCache`], holding no copy of
/// the source's scripts. `Sync`: the midstates are
/// `OnceLock`s.
#[cfg(feature = "transaction")]
pub(crate) struct BorrowedSighashCache<T: SighashTx> {
    tx: T,
    output_bytes: u64,
    hash_prevouts: OnceLock<[u8; 32]>,
    hash_sequence: OnceLock<[u8; 32]>,
    hash_outputs_all: OnceLock<[u8; 32]>,
}

#[cfg(feature = "transaction")]
impl<T: SighashTx> BorrowedSighashCache<T> {
    /// The cache over a borrowed source; no midstate is computed yet. The
    /// output byte total is summed once here.
    pub(crate) fn new(tx: T) -> Self {
        let output_bytes = tx.output_bytes();
        Self {
            tx,
            output_bytes,
            hash_prevouts: OnceLock::new(),
            hash_sequence: OnceLock::new(),
            hash_outputs_all: OnceLock::new(),
        }
    }

    fn hash_prevouts(&self, scope: u32) -> [u8; 32] {
        if (scope & SIGHASH_ANYONECANPAY) != 0 {
            return [0u8; 32];
        }
        *self
            .hash_prevouts
            .get_or_init(|| compute_hash_prevouts_tx(&self.tx, scope))
    }

    fn hash_sequence(&self, scope: u32) -> [u8; 32] {
        let base = scope & SIGHASH_BASE_MASK;
        if (scope & SIGHASH_ANYONECANPAY) != 0 || base == SIGHASH_SINGLE || base == SIGHASH_NONE {
            return [0u8; 32];
        }
        *self
            .hash_sequence
            .get_or_init(|| compute_hash_sequence_tx(&self.tx, scope))
    }

    fn hash_outputs(&self, input_index: usize, scope: u32) -> [u8; 32] {
        let base = scope & SIGHASH_BASE_MASK;
        if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
            *self
                .hash_outputs_all
                .get_or_init(|| compute_hash_outputs_tx(&self.tx, input_index, scope))
        } else {
            compute_hash_outputs_tx(&self.tx, input_index, scope)
        }
    }
}

/// The surface the interpreter reads a spending transaction through, held owned
/// (the public [`TxSighashCache`], via [`OwnedTxRef`]) or by borrow
/// ([`BorrowedSighashCache`]). Object-safe, so the interpreter holds it as
/// `&dyn SighashView` without naming the implementor's type.
#[cfg(feature = "script")]
pub(crate) trait SighashView: Send + Sync {
    fn version(&self) -> i32;
    fn locktime(&self) -> u32;
    // Read by `SpendRun::lent` and the judging doors (`verify_one`,
    // `judge_coins`), so present only where those callers are; a `script`-only
    // build reaches the view through the `Borrowed` arm's other methods alone.
    #[cfg(feature = "transaction")]
    fn input_count(&self) -> usize;
    /// The outpoint (txid, output index) of input `i`, or `None` past the inputs.
    #[cfg(feature = "transaction")]
    fn input_outpoint(&self, i: usize) -> Option<([u8; 32], u32)>;
    /// The unlocking script of input `i`, or `None` past the inputs. Read by the
    /// judging doors (`verify_one`, `judge_coins`) to run the input's script; the
    /// digest reads no input script.
    #[cfg(feature = "transaction")]
    fn input_script(&self, i: usize) -> Option<&[u8]>;
    /// The number of outputs.
    #[cfg(feature = "transaction")]
    fn output_count(&self) -> usize;
    /// The satoshi value and locking script of output `i`, or `None` past the
    /// outputs. Read by `judge_coins` for the money range and the coin facts.
    #[cfg(feature = "transaction")]
    fn output(&self, i: usize) -> Option<(u64, &[u8])>;
    /// The sequence of input `i`, or `None` past the inputs.
    fn input_sequence(&self, i: usize) -> Option<u32>;
    fn hashing_work(&self, input_index: usize, subscript: &[u8], scope: u32, owed: u8)
        -> (u64, u8);
    fn sighash_dispatched_for_signing(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> [u8; 32];
}

#[cfg(feature = "transaction")]
impl<T: SighashTx> SighashView for BorrowedSighashCache<T> {
    fn version(&self) -> i32 {
        self.tx.version()
    }
    fn locktime(&self) -> u32 {
        self.tx.locktime()
    }
    fn input_count(&self) -> usize {
        self.tx.input_count()
    }
    fn input_outpoint(&self, i: usize) -> Option<([u8; 32], u32)> {
        (i < self.tx.input_count()).then(|| (self.tx.input_txid(i), self.tx.input_output_index(i)))
    }
    fn input_script(&self, i: usize) -> Option<&[u8]> {
        (i < self.tx.input_count()).then(|| self.tx.input_script(i))
    }
    fn output_count(&self) -> usize {
        self.tx.output_count()
    }
    fn output(&self, i: usize) -> Option<(u64, &[u8])> {
        (i < self.tx.output_count()).then(|| (self.tx.output_satoshis(i), self.tx.output_script(i)))
    }
    fn input_sequence(&self, i: usize) -> Option<u32> {
        (i < self.tx.input_count()).then(|| self.tx.input_sequence(i))
    }
    fn hashing_work(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        hashing_work_tx(
            &self.tx,
            self.output_bytes,
            &self.hash_prevouts,
            &self.hash_sequence,
            &self.hash_outputs_all,
            input_index,
            subscript,
            scope,
            owed,
        )
    }
    fn sighash_dispatched_for_signing(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> [u8; 32] {
        if (scope & SIGHASH_FORKID) == 0 || (scope & SIGHASH_CHRONICLE) != 0 {
            let base = scope & SIGHASH_BASE_MASK;
            if input_index >= self.tx.input_count() {
                return SIGHASH_ONE;
            }
            if base == SIGHASH_SINGLE && input_index >= self.tx.output_count() {
                return SIGHASH_ONE;
            }
            let mut hasher = Sha256d::new();
            serialize_sighash_original_tx(
                &mut PreimageSink::Hash(&mut hasher),
                &self.tx,
                input_index,
                subscript,
                scope,
            );
            return hasher.finalize();
        }
        if input_index >= self.tx.input_count() {
            return SIGHASH_ONE;
        }
        let input = TxInput {
            txid: self.tx.input_txid(input_index),
            output_index: self.tx.input_output_index(input_index),
            script: Vec::new(),
            sequence: self.tx.input_sequence(input_index),
        };
        let midstates = [
            self.hash_prevouts(scope),
            self.hash_sequence(scope),
            self.hash_outputs(input_index, scope),
        ];
        sha256d(&bip143_preimage(
            self.tx.version(),
            &input,
            self.tx.locktime(),
            midstates,
            subscript,
            satoshis,
            scope,
        ))
    }
}

/// A borrow of the owned [`TxSighashCache`] as a [`SighashView`], so a door that
/// holds the owned cache (the one-input door, the signing path) presents it to
/// the interpreter without an impl on the public type (the public surface
/// records none). Its answers delegate to the cache's own methods, sharing the
/// cache's midstates.
#[cfg(feature = "transaction")]
pub(crate) struct OwnedTxRef<'a>(pub(crate) &'a TxSighashCache);

#[cfg(feature = "transaction")]
impl SighashView for OwnedTxRef<'_> {
    fn version(&self) -> i32 {
        self.0.version()
    }
    fn locktime(&self) -> u32 {
        self.0.locktime()
    }
    fn input_count(&self) -> usize {
        self.0.inputs().len()
    }
    fn input_outpoint(&self, i: usize) -> Option<([u8; 32], u32)> {
        self.0.inputs().get(i).map(|x| (x.txid, x.output_index))
    }
    fn input_script(&self, i: usize) -> Option<&[u8]> {
        self.0.inputs().get(i).map(|x| x.script.as_slice())
    }
    fn output_count(&self) -> usize {
        self.0.outputs().len()
    }
    fn output(&self, i: usize) -> Option<(u64, &[u8])> {
        self.0
            .outputs()
            .get(i)
            .map(|o| (o.satoshis, o.script.as_slice()))
    }
    fn input_sequence(&self, i: usize) -> Option<u32> {
        self.0.inputs().get(i).map(|x| x.sequence)
    }
    fn hashing_work(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        self.0.hashing_work(input_index, subscript, scope, owed)
    }
    fn sighash_dispatched_for_signing(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> [u8; 32] {
        self.0
            .sighash_dispatched_for_signing(input_index, subscript, satoshis, scope)
    }
}

/// The transaction the interpreter holds: owned (the public [`TxSighashCache`],
/// shared by `Arc` so a public `Spend` outlives its caller's borrow) or borrowed
/// for the run (`&dyn SighashView`, the one-input core and the verify doors that
/// read the transaction in place). The arms answer the same `SighashView`
/// surface.
#[cfg(feature = "script")]
#[derive(Clone)]
pub(crate) enum SighashSource<'a> {
    Owned(Arc<TxSighashCache>),
    // Built only by the transaction doors (`SpendRun::lent`); a public `Spend`
    // is always `Owned`. The variant stays present even in a `script`-only
    // build so the enum's `'a` is used (removing it is E0392), and in exactly
    // that build nothing constructs it, so the dead-code lint is allowed there.
    #[cfg_attr(
        not(feature = "transaction"),
        allow(
            dead_code,
            reason = "only the transaction doors construct this arm; it stays present so the enum's 'a is used (E0392 otherwise)"
        )
    )]
    Borrowed(&'a dyn SighashView),
}

#[cfg(feature = "script")]
impl SighashSource<'_> {
    pub(crate) fn version(&self) -> i32 {
        match self {
            Self::Owned(c) => c.version(),
            Self::Borrowed(v) => v.version(),
        }
    }
    pub(crate) fn locktime(&self) -> u32 {
        match self {
            Self::Owned(c) => c.locktime(),
            Self::Borrowed(v) => v.locktime(),
        }
    }
    pub(crate) fn input_sequence(&self, i: usize) -> Option<u32> {
        match self {
            Self::Owned(c) => c.inputs().get(i).map(|x| x.sequence),
            Self::Borrowed(v) => v.input_sequence(i),
        }
    }
    pub(crate) fn hashing_work(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        match self {
            Self::Owned(c) => c.hashing_work(input_index, subscript, scope, owed),
            Self::Borrowed(v) => v.hashing_work(input_index, subscript, scope, owed),
        }
    }
    pub(crate) fn sighash_dispatched_for_signing(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> [u8; 32] {
        match self {
            Self::Owned(c) => {
                c.sighash_dispatched_for_signing(input_index, subscript, satoshis, scope)
            }
            Self::Borrowed(v) => {
                v.sighash_dispatched_for_signing(input_index, subscript, satoshis, scope)
            }
        }
    }
    /// The spending transaction's inputs. Test-only and owned-only: production
    /// reads inputs by index through the view (the borrow boundary), never as a
    /// slice, so this exists for the `params_of` test helpers alone, which only
    /// ever hold a public (owned) [`Spend`](crate::script::Spend).
    #[cfg(test)]
    pub(crate) fn inputs(&self) -> &[TxInput] {
        match self {
            Self::Owned(c) => c.inputs(),
            Self::Borrowed(_) => unreachable!("inputs() is owned-only (test helper)"),
        }
    }
    /// The spending transaction's outputs. Test-only and owned-only, as
    /// [`inputs`](Self::inputs).
    #[cfg(test)]
    pub(crate) fn outputs(&self) -> &[TxOutput] {
        match self {
            Self::Owned(c) => c.outputs(),
            Self::Borrowed(_) => unreachable!("outputs() is owned-only (test helper)"),
        }
    }
}

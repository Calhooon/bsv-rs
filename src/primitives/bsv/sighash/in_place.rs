//! [`TxInPlace`]: the sighash midstates and digests of a transaction read where its bytes lie
//! (#1851). It holds the caller's bytes by reference and a table of offsets, and copies no
//! script.
//!
//! Every length in the bytes is canonical (the reader that builds the table refuses any other),
//! so a field's bytes as they stand are the bytes a digest hashes: the outputs, all of them, are
//! one slice. Both digests are written straight into the hash. The original digest covers the
//! outputs again for each signature, so the bytes stay lent for as long as inputs are judged.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::ops::Range;
use std::sync::OnceLock;

use super::cache::write_bip143_preimage;
use super::dispatch::{
    midstates_held, original_script_code_walk, write_script_code_original, DigestWork, SIGHASH_ONE,
};
use super::sink::PreimageSink;
use super::spent::{SpentInput, SpentTransaction};
use super::{
    SIGHASH_ANYONECANPAY, SIGHASH_BASE_MASK, SIGHASH_CHRONICLE, SIGHASH_FORKID, SIGHASH_NONE,
    SIGHASH_SINGLE,
};
use crate::primitives::hash::Sha256d;

/// The bytes of an outpoint, which an input begins with: a txid and an index.
const OUTPOINT: usize = 36;
/// The node's `CTxOut()`, written for an output a SINGLE signature does not cover: the value −1
/// and an empty script (`interpreter.cpp:1923-1932`).
const NULL_OUTPUT: [u8; 9] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0];

/// Where an input or an output lies: its first byte, and its script. An input's sequence is the
/// four bytes after its script; an output ends with its script.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Placed {
    /// The offset of the first byte: an input's outpoint, an output's amount.
    pub(crate) start: usize,
    /// The offset of the script.
    pub(crate) script: usize,
    /// The offset after the script.
    pub(crate) end: usize,
}

/// A transaction read in place: the caller's bytes, where its inputs and outputs lie in them,
/// and the three BIP-143 midstates, each computed at most once.
pub(crate) struct TxInPlace<'t> {
    bytes: &'t [u8],
    version: i32,
    inputs: Vec<Placed>,
    outputs: Vec<Placed>,
    locktime: u32,
    hash_prevouts: OnceLock<[u8; 32]>,
    hash_sequence: OnceLock<[u8; 32]>,
    hash_outputs_all: OnceLock<[u8; 32]>,
}

impl<'t> TxInPlace<'t> {
    /// The transaction whose inputs and outputs lie in `bytes` where the tables say, in order
    /// and one after another; no midstate is computed yet.
    pub(crate) const fn new(
        bytes: &'t [u8],
        version: i32,
        inputs: Vec<Placed>,
        outputs: Vec<Placed>,
        locktime: u32,
    ) -> Self {
        Self {
            bytes,
            version,
            inputs,
            outputs,
            locktime,
            hash_prevouts: OnceLock::new(),
            hash_sequence: OnceLock::new(),
            hash_outputs_all: OnceLock::new(),
        }
    }

    /// The bytes at `at`: none past the end, where no table points.
    fn slice(&self, at: Range<usize>) -> &'t [u8] {
        self.bytes.get(at).unwrap_or_default()
    }

    fn outpoint(&self, input: &Placed) -> &'t [u8] {
        self.slice(input.start..input.start + OUTPOINT)
    }

    fn sequence(&self, input: &Placed) -> &'t [u8] {
        self.slice(input.end..input.end + 4)
    }

    /// Every output, one after another.
    fn all_outputs(&self) -> &'t [u8] {
        match (self.outputs.first(), self.outputs.last()) {
            (Some(first), Some(last)) => self.slice(first.start..last.end),
            _ => &[],
        }
    }

    /// The output at `index`, its amount, length and script.
    fn one_output(&self, index: usize) -> Option<&'t [u8]> {
        let output = self.outputs.get(index)?;
        Some(self.slice(output.start..output.end))
    }

    /// `hashPrevouts` for `scope`, as [`TxSighashCache::hash_prevouts`](super::TxSighashCache::hash_prevouts).
    fn hash_prevouts(&self, scope: u32) -> [u8; 32] {
        if scope & SIGHASH_ANYONECANPAY != 0 {
            return [0; 32];
        }
        *self
            .hash_prevouts
            .get_or_init(|| hash_of(self.inputs.iter().map(|input| self.outpoint(input))))
    }

    /// `hashSequence` for `scope`, as [`TxSighashCache::hash_sequence`](super::TxSighashCache::hash_sequence).
    fn hash_sequence(&self, scope: u32) -> [u8; 32] {
        let base = scope & SIGHASH_BASE_MASK;
        if scope & SIGHASH_ANYONECANPAY != 0 || base == SIGHASH_SINGLE || base == SIGHASH_NONE {
            return [0; 32];
        }
        *self
            .hash_sequence
            .get_or_init(|| hash_of(self.inputs.iter().map(|input| self.sequence(input))))
    }

    /// `hashOutputs` for `(input_index, scope)`, as
    /// [`TxSighashCache::hash_outputs`](super::TxSighashCache::hash_outputs).
    fn hash_outputs(&self, input_index: usize, scope: u32) -> [u8; 32] {
        match scope & SIGHASH_BASE_MASK {
            SIGHASH_NONE => [0; 32],
            SIGHASH_SINGLE => self
                .one_output(input_index)
                .map_or([0; 32], |output| hash_of([output])),
            _ => *self
                .hash_outputs_all
                .get_or_init(|| hash_of([self.all_outputs()])),
        }
    }

    /// The original (pre-fork) digest, as
    /// [`compute_sighash_original_for_signing`](super::compute_sighash_original_for_signing).
    fn original_digest(&self, input_index: usize, subscript: &[u8], scope: u32) -> [u8; 32] {
        let base = scope & SIGHASH_BASE_MASK;
        let signed_output = self.one_output(input_index);
        if input_index >= self.inputs.len() || (base == SIGHASH_SINGLE && signed_output.is_none()) {
            return SIGHASH_ONE;
        }
        let (first, n_inputs) = if scope & SIGHASH_ANYONECANPAY != 0 {
            (input_index, 1)
        } else {
            (0, self.inputs.len())
        };
        let zero_sequences = base == SIGHASH_SINGLE || base == SIGHASH_NONE;
        let mut hash = Sha256d::new();
        hash.bytes(&self.version.to_le_bytes());
        hash.var_int(n_inputs as u64);
        for (index, input) in self.inputs.iter().enumerate().skip(first).take(n_inputs) {
            hash.bytes(self.outpoint(input));
            if index == input_index {
                let walk = original_script_code_walk(subscript);
                write_script_code_original(&mut hash, subscript, walk);
                hash.bytes(self.sequence(input));
            } else {
                hash.bytes(&[0]);
                let sequence = self.sequence(input);
                hash.bytes(if zero_sequences { &[0; 4] } else { sequence });
            }
        }
        match (base, signed_output) {
            (SIGHASH_NONE, _) => hash.var_int(0),
            (SIGHASH_SINGLE, Some(signed)) => {
                hash.var_int(input_index as u64 + 1);
                for _ in 0..input_index {
                    hash.bytes(&NULL_OUTPUT);
                }
                hash.bytes(signed);
            }
            _ => {
                hash.var_int(self.outputs.len() as u64);
                hash.bytes(self.all_outputs());
            }
        }
        hash.bytes(&self.locktime.to_le_bytes());
        hash.bytes(&scope.to_le_bytes());
        hash.finalize()
    }
}

/// The double hash of `parts`, one after another.
fn hash_of<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hash = Sha256d::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

impl SpentTransaction for TxInPlace<'_> {
    fn version(&self) -> i32 {
        self.version
    }

    fn locktime(&self) -> u32 {
        self.locktime
    }

    fn input_count(&self) -> usize {
        self.inputs.len()
    }

    fn output_count(&self) -> usize {
        self.outputs.len()
    }

    fn input(&self, index: usize) -> Option<SpentInput<'_>> {
        let input = self.inputs.get(index)?;
        let (txid, rest) = self.outpoint(input).split_first_chunk::<32>()?;
        Some(SpentInput {
            txid,
            output_index: u32::from_le_bytes(*rest.first_chunk()?),
            script: self.bytes.get(input.script..input.end)?,
            sequence: u32::from_le_bytes(*self.sequence(input).first_chunk()?),
        })
    }

    fn output(&self, index: usize) -> Option<(u64, &[u8])> {
        let output = self.outputs.get(index)?;
        let amount = self.bytes.get(output.start..)?.first_chunk()?;
        let script = self.bytes.get(output.script..output.end)?;
        Some((u64::from_le_bytes(*amount), script))
    }

    fn hashing_work(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        DigestWork {
            inputs: self.inputs.len(),
            outputs: self.outputs.len(),
            output_bytes: self.all_outputs().len() as u64,
            signed_output: self
                .one_output(input_index)
                .map(|output| output.len() as u64),
            held: midstates_held([
                &self.hash_prevouts,
                &self.hash_sequence,
                &self.hash_outputs_all,
            ]),
        }
        .count(input_index, subscript, scope, owed)
    }

    fn digest(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> Option<[u8; 32]> {
        // The original and Chronicle digests are the reference's `one` for an
        // index past the inputs (`original_digest`'s guard), where the BIP-143
        // preimage below reads the input, so a FORKID scope's signature at an
        // index that names none verifies against nothing.
        if scope & SIGHASH_FORKID == 0 || scope & SIGHASH_CHRONICLE != 0 {
            return Some(self.original_digest(input_index, subscript, scope));
        }
        let input = self.input(input_index)?;
        let midstates = [
            self.hash_prevouts(scope),
            self.hash_sequence(scope),
            self.hash_outputs(input_index, scope),
        ];
        let mut hash = Sha256d::new();
        write_bip143_preimage(
            &mut hash,
            self.version,
            (input.txid, input.output_index, input.sequence),
            self.locktime,
            midstates,
            subscript,
            satoshis,
            scope,
        );
        Some(hash.finalize())
    }
}

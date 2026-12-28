//! [`SighashCache`]: the BIP-143 midstates over a borrowed transaction, and the one writer of the BIP-143 preimage.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::sink::PreimageSink;
use super::{
    compute_hash_outputs, compute_hash_prevouts, compute_hash_sequence, RawTransaction, TxInput,
    TxOutput, SIGHASH_ANYONECANPAY, SIGHASH_BASE_MASK, SIGHASH_NONE, SIGHASH_SINGLE,
};
use crate::error::{Error, Result};
use crate::primitives::encoding::Writer;
use crate::primitives::hash::sha256d;
use crate::primitives::SeededHashMap;

// ============================================================================
// SighashCache: midstate reuse across inputs
// ============================================================================

/// A cache of the BIP-143 midstate hashes (`hashPrevouts`, `hashSequence`,
/// `hashOutputs`) over one transaction, following rust-bitcoin's
/// `SighashCache` pattern.
///
/// The free functions ([`build_sighash_preimage`](super::build_sighash_preimage), [`compute_sighash`](super::compute_sighash),
/// [`compute_sighash_for_signing`](super::compute_sighash_for_signing)) recompute all three midstates on every
/// call, so per-input signing of an n-input transaction performs O(n²)
/// hashing. `SighashCache` computes each midstate lazily, at most once per
/// scope class, and reuses it across inputs.
///
/// One cache instance may serve **mixed sighash scopes**: every cached value
/// is stored only for the scope class it is valid in. `hashPrevouts` is
/// cached only for non-ANYONECANPAY scopes (ANYONECANPAY short-circuits to
/// zeros without touching the cache); `hashSequence` only for the ALL class;
/// `hashOutputs` once for the ALL class and per input index for in-range
/// SINGLE. Interleaving scopes on one cache is therefore byte-identical to
/// fresh per-call computation (asserted by unit tests).
///
/// The cache borrows the transaction, so the transaction cannot be mutated
/// while the cache is alive, a stale-midstate hazard by construction.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::primitives::bsv::sighash::{
///     parse_transaction, SighashCache, SIGHASH_ALL, SIGHASH_FORKID,
/// };
///
/// let tx = parse_transaction(&raw_tx).unwrap();
/// let mut cache = SighashCache::new(&tx);
/// for i in 0..tx.inputs.len() {
///     let digest = cache
///         .sighash_for_signing(i, &subscripts[i], satoshis[i], SIGHASH_ALL | SIGHASH_FORKID)
///         .unwrap();
///     // feed `digest` to PrivateKey::sign ...
/// }
/// ```
#[derive(Debug, Clone)]
pub struct SighashCache<'t> {
    version: i32,
    inputs: &'t [TxInput],
    outputs: &'t [TxOutput],
    locktime: u32,
    /// Cached hashPrevouts, valid for every non-ANYONECANPAY scope.
    hash_prevouts: Option<[u8; 32]>,
    /// Cached hashSequence, valid for every scope in the ALL class
    /// (!ANYONECANPAY && base not in {SINGLE, NONE}).
    hash_sequence: Option<[u8; 32]>,
    /// Cached hashOutputs for the ALL class (base not in {SINGLE, NONE}).
    hash_outputs_all: Option<[u8; 32]>,
    /// Cached hashOutputs per input index for in-range `SIGHASH_SINGLE`.
    hash_outputs_single: SeededHashMap<usize, [u8; 32]>,
}

impl<'t> SighashCache<'t> {
    /// Creates a cache over a parsed transaction.
    #[must_use]
    pub fn new(tx: &'t RawTransaction) -> Self {
        Self::from_parts(tx.version, &tx.inputs, &tx.outputs, tx.locktime)
    }

    /// Creates a cache from transaction parts, for callers that hold the
    /// inputs/outputs as slices rather than a [`RawTransaction`] (e.g. the
    /// script interpreter).
    #[must_use]
    pub fn from_parts(
        version: i32,
        inputs: &'t [TxInput],
        outputs: &'t [TxOutput],
        locktime: u32,
    ) -> Self {
        Self {
            version,
            inputs,
            outputs,
            locktime,
            hash_prevouts: None,
            hash_sequence: None,
            hash_outputs_all: None,
            hash_outputs_single: SeededHashMap::default(),
        }
    }

    /// `hashPrevouts` for `scope`: zeros under ANYONECANPAY, otherwise the
    /// (cached) SHA256d over all input outpoints.
    pub fn hash_prevouts(&mut self, scope: u32) -> [u8; 32] {
        if (scope & SIGHASH_ANYONECANPAY) != 0 {
            return [0u8; 32];
        }
        let inputs = self.inputs;
        *self
            .hash_prevouts
            .get_or_insert_with(|| compute_hash_prevouts(inputs, scope))
    }

    /// `hashSequence` for `scope`: zeros under ANYONECANPAY/SINGLE/NONE,
    /// otherwise the (cached) SHA256d over all input sequence numbers.
    pub fn hash_sequence(&mut self, scope: u32) -> [u8; 32] {
        let base_type = scope & SIGHASH_BASE_MASK;
        if (scope & SIGHASH_ANYONECANPAY) != 0
            || base_type == SIGHASH_SINGLE
            || base_type == SIGHASH_NONE
        {
            return [0u8; 32];
        }
        let inputs = self.inputs;
        *self
            .hash_sequence
            .get_or_insert_with(|| compute_hash_sequence(inputs, scope))
    }

    /// `hashOutputs` for `(input_index, scope)`: all outputs for the ALL
    /// class (cached once), the matching output for in-range SINGLE (cached
    /// per index), zeros for NONE and out-of-range SINGLE.
    pub fn hash_outputs(&mut self, input_index: usize, scope: u32) -> [u8; 32] {
        let base_type = scope & SIGHASH_BASE_MASK;
        let outputs = self.outputs;
        if base_type != SIGHASH_SINGLE && base_type != SIGHASH_NONE {
            *self
                .hash_outputs_all
                .get_or_insert_with(|| compute_hash_outputs(outputs, input_index, scope))
        } else if base_type == SIGHASH_SINGLE && input_index < outputs.len() {
            *self
                .hash_outputs_single
                .entry(input_index)
                .or_insert_with(|| compute_hash_outputs(outputs, input_index, scope))
        } else {
            [0u8; 32]
        }
    }

    /// Builds the BIP-143 preimage for one input, reusing cached midstates.
    ///
    /// Byte-identical to [`build_sighash_preimage`](super::build_sighash_preimage) for the same parameters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if `input_index` is out of range.
    pub fn preimage(
        &mut self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> Result<Vec<u8>> {
        let inputs = self.inputs;
        let input = inputs.get(input_index).ok_or_else(|| {
            Error::CryptoError(format!(
                "Input index {} out of range (transaction has {} inputs)",
                input_index,
                inputs.len()
            ))
        })?;

        let hash_prevouts = self.hash_prevouts(scope);
        let hash_sequence = self.hash_sequence(scope);
        let hash_outputs = self.hash_outputs(input_index, scope);
        Ok(bip143_preimage(
            self.version,
            input,
            self.locktime,
            [hash_prevouts, hash_sequence, hash_outputs],
            subscript,
            satoshis,
            scope,
        ))
    }

    /// Computes the sighash digest in display order (reversed, as typically
    /// shown). Equal to [`compute_sighash`](super::compute_sighash) for the same parameters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if `input_index` is out of range.
    pub fn sighash(
        &mut self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> Result<[u8; 32]> {
        let preimage = self.preimage(input_index, subscript, satoshis, scope)?;
        let mut hash = sha256d(&preimage);
        hash.reverse();
        Ok(hash)
    }

    /// Computes the sighash digest in internal (signing) order, ready for
    /// ECDSA. Equal to [`compute_sighash_for_signing`](super::compute_sighash_for_signing) for the same
    /// parameters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CryptoError`] if `input_index` is out of range.
    pub fn sighash_for_signing(
        &mut self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> Result<[u8; 32]> {
        let preimage = self.preimage(input_index, subscript, satoshis, scope)?;
        Ok(sha256d(&preimage))
    }
}

/// The BIP-143 preimage of one input from its three midstates
/// (`[hashPrevouts, hashSequence, hashOutputs]`): [`SighashCache::preimage`] and
/// [`TxSighashCache`](super::TxSighashCache) call it.
pub(super) fn bip143_preimage(
    version: i32,
    input: &TxInput,
    locktime: u32,
    midstates: [[u8; 32]; 3],
    subscript: &[u8],
    satoshis: u64,
    scope: u32,
) -> Vec<u8> {
    let mut writer = Writer::with_capacity(
        4 + // version
        32 + // hashPrevouts
        32 + // hashSequence
        32 + // txid
        4 + // output index
        9 + subscript.len() + // scriptCode (varint + data)
        8 + // value
        4 + // sequence
        32 + // hashOutputs
        4 + // locktime
        4, // sighash type
    );
    write_bip143_preimage(
        &mut writer,
        version,
        (&input.txid, input.output_index, input.sequence),
        locktime,
        midstates,
        subscript,
        satoshis,
        scope,
    );
    writer.into_bytes()
}

/// Writes the BIP-143 preimage of the input `(txid, output index, sequence)` into `sink`, the one
/// writer of it in the crate.
#[allow(
    clippy::too_many_arguments,
    reason = "each field of the preimage is its own argument"
)]
pub(super) fn write_bip143_preimage(
    sink: &mut impl PreimageSink,
    version: i32,
    (txid, output_index, sequence): (&[u8; 32], u32, u32),
    locktime: u32,
    [hash_prevouts, hash_sequence, hash_outputs]: [[u8; 32]; 3],
    subscript: &[u8],
    satoshis: u64,
    scope: u32,
) {
    // 1. nVersion (4 bytes, signed LE)
    sink.bytes(&version.to_le_bytes());

    // 2. hashPrevouts (32 bytes)
    sink.bytes(&hash_prevouts);

    // 3. hashSequence (32 bytes)
    sink.bytes(&hash_sequence);

    // 4. outpoint (32 bytes txid + 4 bytes index)
    // The txid is written in the same byte order as stored in the
    // transaction (internal order)
    sink.bytes(txid);
    sink.bytes(&output_index.to_le_bytes());

    // 5. scriptCode (varint length + bytes)
    sink.var_int(subscript.len() as u64);
    sink.bytes(subscript);

    // 6. value (8 bytes LE)
    sink.bytes(&satoshis.to_le_bytes());

    // 7. nSequence (4 bytes LE)
    sink.bytes(&sequence.to_le_bytes());

    // 8. hashOutputs (32 bytes)
    sink.bytes(&hash_outputs);

    // 9. nLocktime (4 bytes LE)
    sink.bytes(&locktime.to_le_bytes());

    // 10. sighash type (4 bytes LE, unsigned)
    sink.bytes(&scope.to_le_bytes());
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod cache_tests;

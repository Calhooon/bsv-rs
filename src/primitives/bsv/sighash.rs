//! Sighash computation for BSV transactions.
//!
//! This module implements the BIP-143 style signature hash computation used by BSV.
//! The sighash is the 32-byte message digest that gets signed when authorizing
//! a transaction input.
//!
//! # SIGHASH Types
//!
//! The sighash type determines which parts of the transaction are committed to in
//! the signature:
//!
//! - `ALL` (0x01): Signs all inputs and all outputs
//! - `NONE` (0x02): Signs all inputs, no outputs
//! - `SINGLE` (0x03): Signs all inputs, only the output at the same index
//! - `ANYONECANPAY` (0x80): Flag to sign only this input (can combine with others)
//! - `FORKID` (0x40): BSV-specific flag (required for BIP-143 style)
//! - `CHRONICLE` (0x20): sends the signature to the original (pre-fork) digest
//!   on the reference (`SignatureHash`, `interpreter.cpp:2112-2124`)
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::primitives::bsv::sighash::{compute_sighash, SighashParams, parse_transaction};
//!
//! // Parse a raw transaction
//! let raw_tx = hex::decode("0100000001...").unwrap();
//! let tx = parse_transaction(&raw_tx).unwrap();
//!
//! // Compute sighash for input 0
//! let subscript = hex::decode("76a914...88ac").unwrap();
//! let sighash = compute_sighash(&SighashParams {
//!     version: tx.version,
//!     inputs: &tx.inputs,
//!     outputs: &tx.outputs,
//!     locktime: tx.locktime,
//!     input_index: 0,
//!     subscript: &subscript,
//!     satoshis: 100000,
//!     scope: SIGHASH_ALL | SIGHASH_FORKID,
//! });
//! ```
//!
//! # Midstate reuse: [`SighashCache`]
//!
//! The free functions above recompute the three BIP-143 midstates
//! (`hashPrevouts`, `hashSequence`, `hashOutputs`) on every call, which makes
//! signing an n-input transaction O(n²) in hashing work. When computing
//! sighashes for more than one input of the same transaction, use
//! [`SighashCache`], which computes each midstate lazily at most once per
//! scope class and reuses it across inputs:
//!
//! ```rust,ignore
//! use bsv_rs::primitives::bsv::sighash::{SighashCache, SIGHASH_ALL, SIGHASH_FORKID};
//!
//! let mut cache = SighashCache::new(&tx);
//! for i in 0..tx.inputs.len() {
//!     let digest = cache
//!         .sighash_for_signing(i, &subscript, satoshis[i], SIGHASH_ALL | SIGHASH_FORKID)
//!         .unwrap();
//!     // feed `digest` to PrivateKey::sign ...
//! }
//! ```
//!
//! # ECDSA digest handling (RFC 6979, digest >= n)
//!
//! The 32-byte signing-order digests produced by this module feed
//! [`crate::primitives::ec::PrivateKey::sign`], which uses k256's RFC 6979
//! deterministic nonce generation. For the astronomically unlikely case of a
//! digest >= n (the secp256k1 group order; P ≈ 2⁻¹²⁸ for sha256d output),
//! k256 0.14 signs with the bytes the TypeScript `@bsv/sdk` and the Go SDK
//! produce (derived with both, #125), so every digest signs byte-identically
//! across the stacks; k256 0.13 did not in that regime. Pinned
//! by `rfc6979_in_range_digest_der_is_pinned` and
//! `rfc6979_digest_ge_n_der_is_pinned` in `tests/ec_tests.rs` so a future
//! k256 upgrade that changes it is noticed.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::error::{Error, Result};
use crate::primitives::encoding::{bounded_vec, var_int_len, Reader, Writer};
use crate::primitives::hash::{sha256d, Sha256d};

mod cache;
mod dispatch;

pub use cache::SighashCache;
#[cfg(feature = "script")]
pub(crate) use dispatch::after_last_code_separator;
#[cfg(feature = "script")]
pub(crate) use dispatch::SighashSource;
pub use dispatch::{
    build_sighash_preimage_original, compute_sighash_dispatched_for_signing,
    compute_sighash_original_for_signing, TxSighashCache,
};
#[cfg(feature = "transaction")]
pub(crate) use dispatch::{BorrowedSighashCache, OwnedTxRef, SighashTx};
// `SighashView` is read only through the transaction doors (and their tests);
// `script`-only names it solely inside `SighashSource::Borrowed`'s own module.
#[cfg(feature = "transaction")]
pub(crate) use dispatch::SighashView;

// ============================================================================
// SIGHASH Constants
// ============================================================================

/// Sign all inputs and all outputs.
pub const SIGHASH_ALL: u32 = 0x0000_0001;

/// Sign all inputs, but no outputs (allows anyone to modify outputs).
pub const SIGHASH_NONE: u32 = 0x0000_0002;

/// Sign all inputs and only the output at the same index as this input.
pub const SIGHASH_SINGLE: u32 = 0x0000_0003;

/// BSV-specific flag indicating BIP-143 style hashing.
pub const SIGHASH_FORKID: u32 = 0x0000_0040;

/// Only sign this one input (allows others to add inputs).
pub const SIGHASH_ANYONECANPAY: u32 = 0x0000_0080;

/// `SIGHASH_CHRONICLE` (0x20): the hash type bit that sends the signature to
/// the ORIGINAL (pre-fork) digest.
///
/// It does so on the reference (`src/script/sighashtype.h:14`;
/// `SignatureHash`, `src/script/interpreter.cpp:2112-2124`), legal under
/// STRICTENC only when the block is in the Chronicle era (`291-303`).
pub const SIGHASH_CHRONICLE: u32 = 0x0000_0020;

/// Mask for the base sighash type (ALL, NONE, SINGLE).
const SIGHASH_BASE_MASK: u32 = 0x1F;

// ============================================================================
// Transaction Structures
// ============================================================================

/// A transaction input as parsed from raw bytes.
#[derive(Debug, Clone)]
pub struct TxInput {
    /// Previous transaction ID (32 bytes, internal byte order).
    pub txid: [u8; 32],
    /// Index of the output in the previous transaction.
    pub output_index: u32,
    /// The input script (scriptSig).
    pub script: Vec<u8>,
    /// Sequence number.
    pub sequence: u32,
}

/// A transaction output as parsed from raw bytes.
#[derive(Debug, Clone)]
pub struct TxOutput {
    /// Value in satoshis.
    pub satoshis: u64,
    /// The output script (scriptPubKey).
    pub script: Vec<u8>,
}

/// A parsed raw transaction.
#[derive(Debug, Clone)]
pub struct RawTransaction {
    /// Transaction version (can be negative in theory, but usually 1 or 2).
    pub version: i32,
    /// Transaction inputs.
    pub inputs: Vec<TxInput>,
    /// Transaction outputs.
    pub outputs: Vec<TxOutput>,
    /// Lock time.
    pub locktime: u32,
}

// ============================================================================
// Transaction Parsing
// ============================================================================

#[cfg(test)]
thread_local! {
    /// How many times [`parse_transaction`] ran on this thread: every parse
    /// of a transaction's signing passes here, so a test of the signing
    /// counts them all (#92).
    pub(crate) static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Parses a raw transaction from bytes.
///
/// # Arguments
///
/// * `raw` - The serialized transaction bytes
///
/// # Returns
///
/// The parsed transaction, or an error if parsing fails. A buffer with bytes
/// after the transaction is refused (it is not exactly one transaction).
///
/// # Errors
///
/// `Error::ReaderUnderflow` when the bytes end inside the transaction;
/// `Error::NonCanonicalVarInt` for a count or script length written wider than
/// it needs; `Error::CompactSizeTooLarge` for one above `u32::MAX`;
/// `Error::CryptoError` for bytes after the transaction.
pub fn parse_transaction(raw: &[u8]) -> Result<RawTransaction> {
    #[cfg(test)]
    PARSES.with(|count| count.set(count.get() + 1));
    let mut reader = Reader::new(raw);

    // Version (4 bytes, signed LE)
    let version = reader.read_i32_le()?;

    let inputs = read_inputs(&mut reader)?;
    let outputs = read_outputs(&mut reader)?;

    // Locktime (4 bytes LE)
    let locktime = reader.read_u32_le()?;

    // Consume the whole buffer or refuse: a trailing byte means the input is
    // not exactly one transaction. The sibling transaction readers already
    // refuse trailing bytes; this door did not (bsv-rs #843).
    if !reader.is_empty() {
        return Err(Error::CryptoError(format!(
            "trailing bytes after transaction: {} byte(s) remain",
            reader.remaining()
        )));
    }

    Ok(RawTransaction {
        version,
        inputs,
        outputs,
        locktime,
    })
}

/// The inputs of a transaction, read from their count on, as
/// [`parse_transaction`] reads them.
fn read_inputs(reader: &mut Reader<'_>) -> Result<Vec<TxInput>> {
    // Input count (varint)
    let count = reader.read_count()?;
    // Each input is >= 41 bytes (txid 32 + vout 4 + script len 1 + sequence 4);
    // bound the pre-allocation so a bogus count varint cannot OOM-abort here.
    let mut inputs = bounded_vec(count, reader.remaining(), 41);

    for _ in 0..count {
        // Previous transaction ID (32 bytes)
        let txid_bytes = reader.read_bytes(32)?;
        let mut txid = [0u8; 32];
        txid.copy_from_slice(txid_bytes);

        // Output index (4 bytes LE)
        let output_index = reader.read_u32_le()?;

        // Script (varint length + bytes)
        let script = reader.read_counted_bytes()?.to_vec();

        // Sequence (4 bytes LE)
        let sequence = reader.read_u32_le()?;

        inputs.push(TxInput {
            txid,
            output_index,
            script,
            sequence,
        });
    }

    Ok(inputs)
}

/// The outputs of a transaction, read from their count on, as
/// [`parse_transaction`] reads them.
fn read_outputs(reader: &mut Reader<'_>) -> Result<Vec<TxOutput>> {
    // Output count (varint)
    let output_count = reader.read_count()?;
    // Each output is >= 9 bytes (satoshis 8 + script len 1); bound the
    // pre-allocation so a bogus count cannot OOM-abort before any read.
    let mut outputs = bounded_vec(output_count, reader.remaining(), 9);

    for _ in 0..output_count {
        // Value (8 bytes LE)
        let satoshis = reader.read_u64_le()?;

        // Script (varint length + bytes)
        let script = reader.read_counted_bytes()?.to_vec();

        outputs.push(TxOutput { satoshis, script });
    }

    Ok(outputs)
}

// ============================================================================
// Sighash Computation
// ============================================================================

/// Parameters for computing a sighash.
#[derive(Debug)]
pub struct SighashParams<'a> {
    /// Transaction version.
    pub version: i32,
    /// All transaction inputs.
    pub inputs: &'a [TxInput],
    /// All transaction outputs.
    pub outputs: &'a [TxOutput],
    /// Transaction locktime.
    pub locktime: u32,
    /// Index of the input being signed.
    pub input_index: usize,
    /// The subscript (scriptCode) to use for signing.
    pub subscript: &'a [u8],
    /// The satoshi value of the input being spent.
    pub satoshis: u64,
    /// The sighash type/scope.
    pub scope: u32,
}

/// A writer holding `len` bytes, the exact length of what its caller writes,
/// summed with checked arithmetic: `None` (a sum past `usize`) or a length
/// past `isize::MAX` (`Vec`'s limit) reserves nothing, so no reservation
/// can panic. Every length summed is of bytes the transaction holds (an
/// outpoint, a sequence, an output's value, prefix and script, the
/// scriptCode) plus a constant, so a length the held bytes cannot reach is
/// never asked for.
pub(super) fn sized_writer(len: Option<usize>) -> Writer {
    let len = len.filter(|&len| len <= isize::MAX.unsigned_abs());
    Writer::with_capacity(len.unwrap_or(0))
}

/// Computes the hash of all input outpoints (prevouts).
///
/// Returns 32 zero bytes if ANYONECANPAY is set.
fn compute_hash_prevouts(inputs: &[TxInput], scope: u32) -> [u8; 32] {
    // If ANYONECANPAY is set, return zeros
    if (scope & SIGHASH_ANYONECANPAY) != 0 {
        return [0u8; 32];
    }
    // Stream the double SHA-256 over the outpoints: the digest equals
    // `sha256d(prevouts_bytes(inputs).as_bytes())` byte for byte (SHA-256 of
    // the same bytes, fed whole or in pieces), with no contiguous copy of the
    // outpoints held beside the transaction the cache already owns.
    // `prevouts_bytes` stays for the midstate tests that pin its bytes.
    let mut hasher = Sha256d::new();
    for input in inputs {
        hasher.update(&input.txid);
        hasher.update(&input.output_index.to_le_bytes());
    }
    hasher.finalize()
}

/// Writes `val` into `hasher` exactly as [`Writer::write_var_int`] writes it,
/// so a streamed digest equals one taken over the writer's bytes.
fn hash_var_int(hasher: &mut Sha256d, val: u64) {
    if val < 0xFD {
        hasher.update(&[u8::try_from(val).unwrap_or(u8::MAX)]);
    } else if val <= 0xFFFF {
        hasher.update(&[0xFD]);
        hasher.update(&u16::try_from(val).unwrap_or(u16::MAX).to_le_bytes());
    } else if val <= 0xFFFF_FFFF {
        hasher.update(&[0xFE]);
        hasher.update(&u32::try_from(val).unwrap_or(u32::MAX).to_le_bytes());
    } else {
        hasher.update(&[0xFF]);
        hasher.update(&val.to_le_bytes());
    }
}

/// Streams one output into `hasher` as `outputs_bytes` writes it: value,
/// script length prefix, script.
fn hash_output(hasher: &mut Sha256d, output: &TxOutput) {
    hasher.update(&output.satoshis.to_le_bytes());
    hash_var_int(hasher, output.script.len() as u64);
    hasher.update(&output.script);
}

/// The outpoints `hashPrevouts` hashes, 36 bytes an input, reserved once. Kept
/// for the midstate tests that pin its bytes; the digest itself is streamed
/// (`compute_hash_prevouts`), so this materialises no copy in a release build.
#[cfg(test)]
fn prevouts_bytes(inputs: &[TxInput]) -> Writer {
    let mut writer = sized_writer(inputs.len().checked_mul(36));
    for input in inputs {
        // Write txid as-is (internal byte order, same as stored in transaction)
        // The BIP-143 preimage uses the same byte order as the serialized transaction
        writer.write_bytes(&input.txid);

        // Write output index (4 bytes LE)
        writer.write_u32_le(input.output_index);
    }
    writer
}

/// Computes the hash of all input sequence numbers.
///
/// Returns 32 zero bytes if ANYONECANPAY, SINGLE, or NONE is set.
fn compute_hash_sequence(inputs: &[TxInput], scope: u32) -> [u8; 32] {
    let base_type = scope & SIGHASH_BASE_MASK;

    // Return zeros if ANYONECANPAY is set, or if base type is SINGLE or NONE
    if (scope & SIGHASH_ANYONECANPAY) != 0
        || base_type == SIGHASH_SINGLE
        || base_type == SIGHASH_NONE
    {
        return [0u8; 32];
    }
    // Stream the double SHA-256 over the sequences (4 bytes an input), no
    // contiguous copy held (as `compute_hash_prevouts`). `sequence_bytes`
    // stays for the midstate tests that pin its bytes.
    let mut hasher = Sha256d::new();
    for input in inputs {
        hasher.update(&input.sequence.to_le_bytes());
    }
    hasher.finalize()
}

/// The sequences `hashSequence` hashes, 4 bytes an input, reserved once. Kept
/// for the midstate tests; the digest is streamed (`compute_hash_sequence`).
#[cfg(test)]
fn sequence_bytes(inputs: &[TxInput]) -> Writer {
    let mut writer = sized_writer(inputs.len().checked_mul(4));
    for input in inputs {
        writer.write_u32_le(input.sequence);
    }
    writer
}

/// An output's serialized length: its value's 8 bytes, its script's length
/// prefix and its script.
pub(super) fn output_len(output: &TxOutput) -> Option<usize> {
    let script = output.script.len();
    script.checked_add(8 + var_int_len(script as u64))
}

/// The outputs `hashOutputs` hashes (every output under ALL, the signed
/// input's alone under SINGLE), their bytes reserved once. Kept for the
/// midstate tests; the digest is streamed (`compute_hash_outputs`), so no
/// contiguous copy of the outputs is built in a release build.
#[cfg(test)]
fn outputs_bytes(outputs: &[TxOutput]) -> Writer {
    let len = outputs
        .iter()
        .try_fold(0usize, |len, output| len.checked_add(output_len(output)?));
    let mut writer = sized_writer(len);
    for output in outputs {
        writer.write_u64_le(output.satoshis);
        writer.write_var_int(output.script.len() as u64);
        writer.write_bytes(&output.script);
    }
    writer
}

/// Computes the hash of outputs.
///
/// - ALL: Hash all outputs
/// - SINGLE (in range): Hash only the output at the same index
/// - SINGLE (out of range) or NONE: Return 32 zero bytes
fn compute_hash_outputs(outputs: &[TxOutput], input_index: usize, scope: u32) -> [u8; 32] {
    let base_type = scope & SIGHASH_BASE_MASK;

    if base_type != SIGHASH_SINGLE && base_type != SIGHASH_NONE {
        // SIGHASH_ALL: hash all outputs. Stream the double SHA-256 over them so
        // no contiguous copy of every output is held beside the transaction the
        // cache already owns. The
        // digest equals `sha256d(outputs_bytes(outputs).as_bytes())`;
        // `outputs_bytes` stays for the midstate tests that pin its bytes.
        let mut hasher = Sha256d::new();
        for output in outputs {
            hash_output(&mut hasher, output);
        }
        hasher.finalize()
    } else if let (SIGHASH_SINGLE, Some(output)) = (base_type, outputs.get(input_index)) {
        // SIGHASH_SINGLE with valid index: hash only that output
        let mut hasher = Sha256d::new();
        hash_output(&mut hasher, output);
        hasher.finalize()
    } else {
        // SIGHASH_NONE or SIGHASH_SINGLE with out-of-range index
        [0u8; 32]
    }
}

/// Builds the sighash preimage.
///
/// This is the message that gets hashed to produce the sighash.
/// The preimage follows the BIP-143 format:
///
/// 1. nVersion (4 bytes LE)
/// 2. hashPrevouts (32 bytes)
/// 3. hashSequence (32 bytes)
/// 4. outpoint (36 bytes: 32 txid + 4 index)
/// 5. scriptCode (varint + bytes)
/// 6. value (8 bytes LE)
/// 7. nSequence (4 bytes LE)
/// 8. hashOutputs (32 bytes)
/// 9. nLocktime (4 bytes LE)
/// 10. sighash type (4 bytes LE)
///
/// This is a thin wrapper over a fresh single-use [`SighashCache`], so the
/// preimage logic exists exactly once in the crate. When computing preimages
/// for more than one input of the same transaction, use [`SighashCache`]
/// directly to reuse the midstate hashes.
///
/// # Panics
///
/// Panics if `params.input_index` is out of range (the historical contract of
/// this function; [`SighashCache::preimage`] returns an error instead).
#[allow(
    clippy::panic,
    reason = "#134: the documented `# Panics` contract; a Result here is a breaking change"
)]
#[must_use]
pub fn build_sighash_preimage(params: &SighashParams<'_>) -> Vec<u8> {
    let mut cache = SighashCache::from_parts(
        params.version,
        params.inputs,
        params.outputs,
        params.locktime,
    );
    let Ok(preimage) = cache.preimage(
        params.input_index,
        params.subscript,
        params.satoshis,
        params.scope,
    ) else {
        panic!(
            "input index {} out of range (transaction has {} inputs)",
            params.input_index,
            params.inputs.len()
        )
    };
    preimage
}

/// Computes the sighash for a transaction input.
///
/// This is the main entry point for sighash computation. It builds the
/// BIP-143 style preimage and returns SHA256d(preimage).
///
/// # Arguments
///
/// * `params` - Parameters specifying the transaction and input to sign
///
/// # Returns
///
/// The 32-byte sighash digest in display order (big-endian, as typically shown)
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::primitives::bsv::sighash::{compute_sighash, SighashParams, SIGHASH_ALL, SIGHASH_FORKID};
///
/// let sighash = compute_sighash(&SighashParams {
///     version: 1,
///     inputs: &tx.inputs,
///     outputs: &tx.outputs,
///     locktime: 0,
///     input_index: 0,
///     subscript: &script_code,
///     satoshis: 100000,
///     scope: SIGHASH_ALL | SIGHASH_FORKID,
/// });
/// ```
#[must_use]
pub fn compute_sighash(params: &SighashParams<'_>) -> [u8; 32] {
    let preimage = build_sighash_preimage(params);
    let mut hash = sha256d(&preimage);
    // Return in display order (reversed) to match TypeScript SDK behavior
    hash.reverse();
    hash
}

/// Computes the sighash for signing purposes.
///
/// This returns the hash in internal byte order (little-endian), which is
/// what ECDSA signing functions expect.
///
/// # Arguments
///
/// * `params` - Parameters specifying the transaction and input to sign
///
/// # Returns
///
/// The 32-byte sighash digest in internal order (for ECDSA signing)
#[must_use]
pub fn compute_sighash_for_signing(params: &SighashParams<'_>) -> [u8; 32] {
    let preimage = build_sighash_preimage(params);
    sha256d(&preimage)
}

// ============================================================================
// Convenience Functions
// ============================================================================

/// Computes the sighash directly from a raw transaction.
///
/// This is a convenience function that parses the transaction and computes
/// the sighash in one call.
///
/// # Arguments
///
/// * `raw_tx` - The raw transaction bytes
/// * `input_index` - The index of the input being signed
/// * `subscript` - The subscript (scriptCode) to use
/// * `satoshis` - The satoshi value of the input being spent
/// * `scope` - The sighash type/scope
///
/// # Returns
///
/// The 32-byte sighash digest, or an error if parsing fails
///
/// # Errors
///
/// The refusals of [`parse_transaction`]; `Error::CryptoError` when
/// `input_index` is not an input of the transaction.
pub fn compute_sighash_from_raw(
    raw_tx: &[u8],
    input_index: usize,
    subscript: &[u8],
    satoshis: u64,
    scope: u32,
) -> Result<[u8; 32]> {
    let tx = parse_transaction(raw_tx)?;

    if input_index >= tx.inputs.len() {
        return Err(Error::CryptoError(format!(
            "Input index {} out of range (transaction has {} inputs)",
            input_index,
            tx.inputs.len()
        )));
    }

    Ok(compute_sighash(&SighashParams {
        version: tx.version,
        inputs: &tx.inputs,
        outputs: &tx.outputs,
        locktime: tx.locktime,
        input_index,
        subscript,
        satoshis,
        scope,
    }))
}

#[cfg(test)]
mod midstate_tests;

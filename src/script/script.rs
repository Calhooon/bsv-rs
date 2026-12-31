//! Bitcoin Script class.
//!
//! The Script class represents a script in a Bitcoin SV transaction,
//! encapsulating the functionality to construct, parse, and serialize
//! scripts used in both locking (output) and unlocking (input) scripts.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::chunk::ScriptChunk;
use super::evaluation_error::{ScriptResource, ScriptResourceLimit};
use super::op::*;
use crate::primitives::from_hex;
use crate::Result;

#[path = "script_asm.rs"]
mod asm;
#[path = "script_bytes.rs"]
mod bytes;
#[path = "script_cache.rs"]
mod cache;

use bytes::{serialize_chunks, truncated_push_index};

pub(crate) use super::chunk_budget::DEFAULT_CHUNK_HEADER_LIMIT;

/// The Script class represents a script in a Bitcoin SV transaction.
///
/// Scripts can be constructed from ASM strings, hex strings, or binary data,
/// and can be serialized back to any of these formats.
///
/// Its chunks and the two serializations derived from them live in a cache
/// whose fields only its own module can name (`script_cache.rs`, #843d1): a
/// serialization is filled through `&self` and emptied by the one write door
/// every editing method goes through, so `Script` is `Send` and `Sync` and its
/// bytes are always those of its chunks, or the bytes given before any edit.
#[derive(Debug, Clone)]
pub struct Script {
    /// The chunks, the bytes and the hex.
    cache: cache::Cache,
}

const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<Script>();
    shareable::<ScriptChunk>();
};

impl Script {
    /// Creates a new empty script.
    #[must_use]
    pub fn new() -> Self {
        Self::from_chunks(Vec::new())
    }

    /// Creates a script from a vector of chunks.
    #[must_use]
    pub fn from_chunks(chunks: Vec<ScriptChunk>) -> Self {
        Self {
            cache: cache::Cache::from_chunks(chunks),
        }
    }

    /// Constructs a Script instance from a hexadecimal string.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for text of odd length or with a character that is
    /// not hexadecimal; the empty text is the empty script.
    ///
    /// # Example
    ///
    /// ```
    /// use bsv_rs::script::Script;
    ///
    /// let script = Script::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
    /// ```
    pub fn from_hex(hex: &str) -> Result<Self> {
        if hex.is_empty() {
            return Ok(Self::new());
        }

        let bin = from_hex(hex)?;
        let hex_lower = hex.to_lowercase();

        Ok(Self {
            cache: cache::Cache::from_bytes(bin, Some(hex_lower)),
        })
    }

    /// Constructs a Script instance from binary data.
    ///
    /// # Errors
    ///
    /// None: any bytes are taken as the script's source.
    ///
    /// # Example
    ///
    /// ```
    /// use bsv_rs::script::Script;
    ///
    /// let script = Script::from_binary(&[0x76, 0xa9]).unwrap();
    /// ```
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        Ok(Self {
            cache: cache::Cache::from_bytes(bin.to_vec(), None),
        })
    }

    /// The chunk index of the first push that declares more bytes than the
    /// script holds (a direct push, or a `OP_PUSHDATA1/2/4` whose length bytes
    /// or data are cut short), or `None` when every push is complete.
    ///
    /// The parser is lenient (a truncated push yields a shorter chunk, as the
    /// TypeScript SDK's does), but the reference refuses to READ such an
    /// opcode: `GetOp` returns false (`script.h:190-191`) and the interpreter
    /// fails the script with `SCRIPT_ERR_BAD_OPCODE` when its walk reaches it,
    /// executed or not (`interpreter.cpp:450-451`). `Spend` applies that at
    /// this index. Bytes after a top-level `OP_RETURN` are data on both sides
    /// and are not examined.
    pub fn truncated_push(&self) -> Option<usize> {
        truncated_push_index(self.cache.bytes())
    }

    /// [`truncated_push`](Self::truncated_push), read from the held chunks when
    /// the script keeps them and its bytes are not yet built, so a script held
    /// as chunks alone is not serialized to find its truncated push beside its
    /// chunks. Equal to [`truncated_push`](Self::truncated_push) for every
    /// script (`script_bytes_tests.rs`).
    pub(crate) fn truncated_push_held(&self) -> Option<usize> {
        self.cache.truncated_push_held()
    }

    /// The reference's `#parseChunks` (`ts-stack@edf6e03` `Script.ts:599-631`):
    /// the IF depth goes up on `OP_IF`/`OP_NOTIF`/`OP_VERIF`/`OP_VERNOTIF` and
    /// down on `OP_ENDIF` with no floor (`:613-617`), and an `OP_RETURN` at
    /// depth `=== 0` takes the rest as its data (`:608-611`). After a stray
    /// `OP_ENDIF` the depth is negative, so `686a51` is three chunks (#634).
    /// With `fold` false no `OP_RETURN` takes the rest (the node's `GetOp`).
    fn parse_chunks(bytes: &[u8], fold: bool) -> Vec<ScriptChunk> {
        // The infallible accessors and every mutating door read the WHOLE
        // script, as before this budget existed: no default ceiling applies
        // here, so `chunks()`, `len()`, `to_binary()` after an edit and
        // `is_push_only()` answer for every script exactly what they answered
        // before. A caller that wants a bound uses `chunks_bounded` (or a
        // decoder, or a `Spend` budget), which declines and never shortens.
        // With no budget the walk stops where the allocator refuses a reservation,
        // the abort an infallible `Vec::push` makes, or past a read a byte (#601).
        match super::chunk_budget::parse_chunks_within(bytes, fold, usize::MAX) {
            (chunks, None) => chunks,
            (_, Some(_)) => {
                std::alloc::handle_alloc_error(std::alloc::Layout::new::<ScriptChunk>())
            }
        }
    }

    /// The chunks of this script, refusing when their header memory would
    /// exceed `header_budget`, a resource decline ([`ScriptResource::ElementSize`])
    /// a caller never reads as invalid. The fallible door that `Spend`
    /// construction and the template and token decoders use.
    ///
    /// A script whose chunks are already held (built by hand, edited, or read
    /// once by an accessor) is answered from those chunks as held, never
    /// re-read from its bytes, so a hand-built script reads back exactly as
    /// built; the budget then judges their count. A script not yet read is
    /// walked from its bytes under the budget, declining BEFORE the push that
    /// would exceed it; on a decline nothing is cached (the partial walk is
    /// dropped), and on success the whole parse is cached, the same chunks an
    /// accessor would have read.
    pub(crate) fn chunks_within(
        &self,
        header_budget: usize,
    ) -> std::result::Result<Vec<ScriptChunk>, super::chunk_budget::WalkStop> {
        let unit = size_of::<ScriptChunk>();
        let limit = |attempted: usize| ScriptResourceLimit {
            resource: ScriptResource::ElementSize,
            limit: header_budget as u64,
            attempted: attempted as u64,
            work_spent: None,
        };
        let chunks = self.cache.chunks_within(header_budget)?;
        let header_mem = chunks.len().saturating_mul(unit);
        if header_mem > header_budget {
            return Err(super::chunk_budget::WalkStop::Limit(limit(header_mem)));
        }
        // The returned copy's allocations are fallible too: a chunk whose field
        // is large by rule is copied through `try_reserve_exact`, so an
        // allocator refusal on the copy is a decline in the resource class.
        let mut out: Vec<ScriptChunk> = Vec::new();
        out.try_reserve_exact(chunks.len())
            .map_err(|_| super::chunk_budget::WalkStop::Limit(limit(header_mem)))?;
        for chunk in chunks {
            let data = match &chunk.data {
                Some(src) => {
                    let mut copy = Vec::new();
                    copy.try_reserve_exact(src.len())
                        .map_err(|_| super::chunk_budget::WalkStop::Limit(limit(header_mem)))?;
                    copy.extend_from_slice(src);
                    Some(copy)
                }
                None => None,
            };
            out.push(ScriptChunk { op: chunk.op, data });
        }
        Ok(out)
    }

    /// [`chunks_within`](Self::chunks_within) at the default chunk ceiling, as
    /// a crate `Result`: the one-line fallible door the template/token decoders
    /// use so a many-opcode script declines before it allocates, a resource
    /// class a caller never reads as invalid.
    pub(crate) fn chunks_checked(&self) -> Result<Vec<ScriptChunk>> {
        self.chunks_within(DEFAULT_CHUNK_HEADER_LIMIT)
            .map_err(super::chunk_budget::WalkStop::into_error)
    }

    /// The script's own bytes when they are its source, moved out with no copy
    /// (step 2 of #601, the selector primitive for the in-place interpreter,
    /// `docs/a8/design-601-read-in-place.md`). A script built from bytes
    /// (`from_binary`, or `from_hex` of a non-empty text: `from_hex("")` is
    /// `Script::new()`, a from-chunks script) and never parsed is in exactly the state
    /// where its chunks, if asked, would be the parse of those bytes, so the
    /// bytes stand in for the chunks on the verify path: `Ok` with the owned
    /// bytes. Any other script (one built from chunks, or one whose chunks have
    /// been parsed or edited) keeps the chunk path, since a held chunk list
    /// need not be its bytes' parse (#661, the `00 07` case); it is handed back
    /// whole as `Err`, unchanged. The selector of step 3 routes the `Ok` arm to
    /// the Bytes program and the `Err` arm to the Chunks program.
    pub(crate) fn into_source_bytes(self) -> std::result::Result<Vec<u8>, Self> {
        self.cache
            .into_source_bytes()
            .map_err(|cache| Self { cache })
    }

    /// The number of chunks the script already holds, parsing and allocating
    /// nothing: `Some` when its chunk list is cached (built from chunks,
    /// edited, or read once by an accessor), `None` when it holds its bytes
    /// alone. The `Spend`'s materialisation reads it to move a held list rather
    /// than copy it.
    pub(crate) fn chunks_len_if_held(&self) -> Option<usize> {
        self.cache.chunks_len_if_held()
    }

    /// The script's chunks and bytes, moved out with no copy: the held chunk
    /// list and the held bytes (`None` when built from chunks and never
    /// serialized). Consumes the script; the caller has read
    /// [`chunks_len_if_held`](Self::chunks_len_if_held) and knows the chunks
    /// are held. Moves the script's held chunk list into `Spend`'s program
    /// without copying it.
    pub(crate) fn into_chunks_and_raw(self) -> (Option<Vec<ScriptChunk>>, Option<Vec<u8>>) {
        self.cache.into_chunks_and_raw()
    }

    /// Serializes the script to a hexadecimal string.
    pub fn to_hex(&self) -> String {
        self.cache.hex().to_owned()
    }

    /// Serializes the script to binary (byte array).
    pub fn to_binary(&self) -> Vec<u8> {
        self.cache.bytes().to_vec()
    }

    /// The script's bytes, moved out: the same bytes [`Script::to_binary`]
    /// returns, without the copy, by consuming the script. Crate-private, used
    /// where a caller owns a script and is about to drop it (the transaction
    /// intake moving each script into the sighash cache).
    #[cfg_attr(
        not(feature = "transaction"),
        allow(
            dead_code,
            reason = "used by the transaction intake's sighash move, with `transaction`"
        )
    )]
    pub(crate) fn into_binary(self) -> Vec<u8> {
        self.cache.into_bytes()
    }

    /// The serialization of `chunks`, exactly the bytes
    /// `Script::from_chunks(chunks.to_vec()).to_binary()` would return, with no
    /// `Script` built. The interpreter's `Chunks` program reads it for a
    /// from-chunks script whose chunks it moved out and whose bytes were never
    /// built; a script that kept its bytes reads them instead, so a truncated
    /// push's exact bytes survive (#1823).
    pub(crate) fn serialized_chunks(chunks: &[ScriptChunk]) -> Vec<u8> {
        serialize_chunks(chunks)
    }

    /// Computes the serialized length of the chunks.
    pub(crate) fn compute_serialized_length(chunks: &[ScriptChunk]) -> usize {
        let mut total = 0;
        for chunk in chunks {
            total += 1; // opcode byte
            if let Some(ref data) = chunk.data {
                let len = data.len();
                if chunk.op == OP_RETURN {
                    total += len;
                    break;
                }
                if chunk.op < OP_PUSHDATA1 {
                    total += len;
                } else if chunk.op == OP_PUSHDATA1 {
                    total += 1 + len;
                } else if chunk.op == OP_PUSHDATA2 {
                    total += 2 + len;
                } else if chunk.op == OP_PUSHDATA4 {
                    total += 4 + len;
                }
            }
        }
        total
    }

    /// The byte length of [`to_binary`](Self::to_binary) computed WITHOUT a new
    /// serialization: the held bytes' length when the script holds its bytes,
    /// else the chunks' serialized length. These two agree for every complete
    /// script, and differ only when the held bytes encode a truncated push,
    /// which [`compute_serialized_length`](Self::compute_serialized_length)
    /// counts as the full push header while the held bytes carry only what is
    /// present. A caller that needs the length of the scriptCode the bytes
    /// yield, before the memory budget is asked, reads it so the figure matches
    /// the bytes the copy slices, with no copy made first (#1823).
    #[cfg_attr(
        not(feature = "transaction"),
        allow(
            dead_code,
            reason = "read by the interpreter's scriptCode path, with `transaction`"
        )
    )]
    pub(crate) fn serialized_len_when_held(&self, chunks: &[ScriptChunk]) -> usize {
        self.cache
            .held_bytes_len()
            .unwrap_or_else(|| Self::compute_serialized_length(chunks))
    }

    /// Appends another script to this script.
    pub fn write_script(&mut self, script: &Self) -> &mut Self {
        // the write door parses BEFORE it drops the byte cache: on a `from_binary` script the
        // raw bytes are the only source of chunks, and the old order (invalidate, then parse)
        // parsed from nothing and returned an EMPTY script (a consumer's report;
        // `tests/script_mutators_keep_parsed_chunks.rs` pins it).
        let appended = script.chunks();
        self.cache
            .write(|chunks| chunks.extend(appended.iter().cloned()));
        self
    }

    /// Appends an opcode to the script.
    pub fn write_opcode(&mut self, op: u8) -> &mut Self {
        self.cache
            .write(|chunks| chunks.push(ScriptChunk::new_opcode(op)));
        self
    }

    /// Appends binary data to the script, determining the appropriate opcode based on length.
    ///
    /// # Panics
    ///
    /// Panics if `bin` is 4 GiB or longer: no push opcode carries it.
    #[allow(
        clippy::panic,
        reason = "#134: the documented `# Panics` contract; a Result here is a breaking change"
    )]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "push length chosen by size"
    )]
    pub fn write_bin(&mut self, bin: &[u8]) -> &mut Self {
        let len = bin.len();
        let chunk = if len == 0 {
            ScriptChunk::new(OP_0, None)
        } else if len < OP_PUSHDATA1 as usize {
            ScriptChunk::new(len as u8, Some(bin.to_vec()))
        } else if len < 256 {
            ScriptChunk::new(OP_PUSHDATA1, Some(bin.to_vec()))
        } else if len < 65536 {
            ScriptChunk::new(OP_PUSHDATA2, Some(bin.to_vec()))
        } else if (len as u64) < 0x1_0000_0000 {
            ScriptChunk::new(OP_PUSHDATA4, Some(bin.to_vec()))
        } else {
            panic!("Data too large to push");
        };

        self.cache.write(|chunks| chunks.push(chunk));
        self
    }

    /// Appends a number to the script.
    ///
    /// Numbers 0, -1, and 1-16 use special opcodes.
    /// Larger numbers are encoded in little-endian sign-magnitude format.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "a push length below OP_PUSHDATA1 fits u8"
    )]
    pub fn write_number(&mut self, num: i64) -> &mut Self {
        let chunk = if num == 0 {
            ScriptChunk::new_opcode(OP_0)
        } else if num == -1 {
            ScriptChunk::new_opcode(OP_1NEGATE)
        } else if let Ok(small @ 1..=16) = u8::try_from(num) {
            ScriptChunk::new_opcode(OP_1 + small - 1)
        } else {
            // Encode as little-endian sign-magnitude
            let data = Self::encode_script_number(num);
            let len = data.len();
            let op = if len < OP_PUSHDATA1 as usize {
                len as u8
            } else if len < 256 {
                OP_PUSHDATA1
            } else {
                OP_PUSHDATA2
            };
            ScriptChunk::new(op, Some(data))
        };

        self.cache.write(|chunks| chunks.push(chunk));
        self
    }

    /// Encodes a number in Bitcoin script number format (little-endian sign-magnitude).
    fn encode_script_number(num: i64) -> Vec<u8> {
        if num == 0 {
            return vec![];
        }

        let negative = num < 0;
        let mut abs_val = num.unsigned_abs();
        let mut result = Vec::new();

        while abs_val > 0 {
            result.push((abs_val & 0xff) as u8);
            abs_val >>= 8;
        }

        // If the most significant byte has its high bit set, we need an extra byte
        // to indicate the sign
        if result.last().is_some_and(|&b| b & 0x80 != 0) {
            result.push(if negative { 0x80 } else { 0x00 });
        } else if negative {
            // Set the sign bit on the most significant byte
            if let Some(last) = result.last_mut() {
                *last |= 0x80;
            }
        }

        result
    }

    /// The byte length of [`to_binary`](Self::to_binary)'s serialization,
    /// read from the cached bytes without copying them (built once from the
    /// chunks, as `to_binary` would, when the script is held as chunks):
    /// `self.to_binary().len()` without the copy, for a caller that needs the
    /// length alone (#1607).
    #[cfg_attr(
        not(feature = "transaction"),
        allow(dead_code, reason = "used with `transaction` alone")
    )]
    pub(crate) fn serialized_len(&self) -> usize {
        self.cache.bytes().len()
    }

    /// The bytes [`to_binary`](Self::to_binary) copies, lent (#1844).
    #[cfg(feature = "transaction")]
    pub(crate) fn serialized(&self) -> &[u8] {
        self.cache.bytes()
    }

    /// The script's size as it is held, for a spend's `Debug` (#1336): its
    /// bytes' length when it holds them, else its chunks' count. Constant
    /// work: it serializes, parses and fills nothing. The count and its unit,
    /// `"bytes"` or `"chunks"`.
    pub(crate) fn held_size(&self) -> (usize, &'static str) {
        self.cache.held_size()
    }

    /// Removes all `OP_CODESEPARATOR` opcodes from the script.
    pub fn remove_codeseparators(&mut self) -> &mut Self {
        self.cache
            .write(|chunks| chunks.retain(|chunk| chunk.op != OP_CODESEPARATOR));
        self
    }

    /// Deletes the given script wherever it appears in the current script.
    pub fn find_and_delete(&mut self, script: &Self) -> &mut Self {
        let target = script.cache.bytes();
        self.cache.write(|chunks| {
            chunks.retain(|chunk| serialize_chunks(std::slice::from_ref(chunk)) != target);
        });
        self
    }

    /// Checks if the script contains only push data operations.
    ///
    /// Computed over every chunk of the whole script, whatever its length.
    pub fn is_push_only(&self) -> bool {
        self.chunks().iter().all(|chunk| chunk.op <= OP_16)
    }

    /// Returns the chunks that make up this script, lent from the script as the reference's
    /// `chunks` getter lends its array (`Script.ts:195-198`); parsed from the bytes once. An
    /// edit goes through the write methods or [`Script::from_chunks`]; `.to_vec()` gives an
    /// owned list.
    pub fn chunks(&self) -> &[ScriptChunk] {
        self.cache.chunks()
    }

    /// The bounded sibling of [`chunks`](Self::chunks): the script's chunks,
    /// or a decline in the resource class
    /// ([`Error::ScriptResourceLimit`](crate::Error::ScriptResourceLimit)) when
    /// their header memory would exceed `limit`, before the allocation. `limit`
    /// is a ceiling on the chunk-HEADER memory (`size_of::<ScriptChunk>()` per
    /// chunk, the larger part of the parse; the push data, a copy no larger
    /// than the bytes the caller already holds, is not charged): `Some(n)`
    /// declines past `n` bytes; `None` reads the whole script with no ceiling,
    /// declining only where the allocator refuses. A decline is never a
    /// shorter list and leaves no partial chunk cache behind; within the limit
    /// the answer is exactly [`chunks`](Self::chunks)'s.
    ///
    /// # Errors
    ///
    /// [`Error::ScriptResourceLimit`](crate::Error::ScriptResourceLimit) when
    /// the chunk headers would exceed `limit`, or the allocator refuses them.
    pub fn chunks_bounded(&self, limit: Option<usize>) -> Result<Vec<ScriptChunk>> {
        self.chunks_within(limit.unwrap_or(usize::MAX))
            .map_err(super::chunk_budget::WalkStop::into_error)
    }

    /// Returns the number of chunks in this script.
    pub fn len(&self) -> usize {
        self.chunks().len()
    }

    /// Returns true if this script is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Sets a specific chunk's opcode at the given index; at the chunk count it appends one, as
    /// the reference's `setChunkOpCode` does (`Script.ts:297-301`); beyond it, nothing changes.
    pub fn set_chunk_opcode(&mut self, index: usize, op: u8) -> &mut Self {
        self.cache.write(|chunks| {
            if let Some(chunk) = chunks.get_mut(index) {
                *chunk = ScriptChunk::new_opcode(op);
            } else if index == chunks.len() {
                chunks.push(ScriptChunk::new_opcode(op));
            }
        });
        self
    }

    /// Returns true if this script is a locking script.
    /// Base Script always returns false; use `LockingScript` for true.
    pub fn is_locking_script(&self) -> bool {
        false
    }

    /// Returns true if this script is an unlocking script.
    /// Base Script always returns false; use `UnlockingScript` for true.
    pub fn is_unlocking_script(&self) -> bool {
        false
    }

    /// Check if this is a Pay-to-Public-Key-Hash script
    /// Pattern: `OP_DUP` `OP_HASH160` <0x14 + 20 bytes> `OP_EQUALVERIFY` `OP_CHECKSIG` (the 25 bytes)
    pub fn is_p2pkh(&self) -> bool {
        matches!(
            self.chunks(),
            [dup, hash, push, equal_verify, check_sig]
                if dup.op == OP_DUP
                    && hash.op == OP_HASH160
                    && super::template_push::template_push(push, &[20]).is_some()
                    && equal_verify.op == OP_EQUALVERIFY
                    && check_sig.op == OP_CHECKSIG
        )
    }

    /// Check if this is a Pay-to-Public-Key script
    /// Pattern: <0x21 + 33 or 0x41 + 65 bytes pubkey> `OP_CHECKSIG`
    pub fn is_p2pk(&self) -> bool {
        matches!(
            self.chunks(),
            [push, check_sig]
                if super::template_push::template_push(push, &[33, 65]).is_some()
                    && check_sig.op == OP_CHECKSIG
        )
    }

    /// Check if this is a Pay-to-Script-Hash script
    /// Pattern: `OP_HASH160` <0x14 + 20 bytes> `OP_EQUAL` (the 23 bytes)
    pub fn is_p2sh(&self) -> bool {
        matches!(
            self.chunks(),
            [hash, push, equal]
                if hash.op == OP_HASH160
                    && super::template_push::template_push(push, &[20]).is_some()
                    && equal.op == OP_EQUAL
        )
    }

    /// Check if this is a data-only script (`OP_RETURN` or `OP_FALSE` `OP_RETURN`)
    pub fn is_data(&self) -> bool {
        match self.chunks() {
            // OP_RETURN ...
            [first, ..] if first.op == OP_RETURN => true,
            // OP_FALSE OP_RETURN ... (safe data carrier)
            _ => self.is_safe_data_carrier(),
        }
    }

    /// Check if this is a safe data carrier script (`OP_FALSE` `OP_RETURN` pattern).
    ///
    /// A safe data carrier is provably unspendable and prunable. Unlike bare
    /// `OP_RETURN`, it won't be rejected by nodes even with large data payloads.
    pub fn is_safe_data_carrier(&self) -> bool {
        matches!(
            self.chunks(),
            [first, second, ..] if first.op == OP_FALSE && second.op == OP_RETURN
        )
    }

    /// Check if this is a multisig script, returns (M, N) if so
    /// Pattern: `OP_M <pubkey>... OP_N OP_CHECKMULTISIG`, each key pushed by `0x21` or `0x41`
    pub fn is_multisig(&self) -> Option<(u8, u8)> {
        let chunks = self.chunks();
        if chunks.len() < 4 {
            return None;
        }
        let [first, .., second_to_last, last] = chunks else {
            return None;
        };

        // Last opcode must be OP_CHECKMULTISIG
        if last.op != OP_CHECKMULTISIG {
            return None;
        }

        // Second to last must be N (OP_1 through OP_16)
        let n = Self::opcode_to_small_int(second_to_last.op)?;

        // First must be M (OP_1 through OP_16)
        let m = Self::opcode_to_small_int(first.op)?;

        // Verify we have exactly N pubkeys
        if chunks.len() != (n as usize) + 3 {
            return None;
        }

        // Verify all middle elements are pubkeys (33 or 65 bytes, pushed by their length)
        for chunk in chunks.iter().take((n as usize) + 1).skip(1) {
            super::template_push::template_push(chunk, &[33, 65])?;
        }

        Some((m, n))
    }

    /// Convert `OP_1` through `OP_16` to their numeric values
    #[must_use]
    pub fn opcode_to_small_int(op: u8) -> Option<u8> {
        if (OP_1..=OP_16).contains(&op) {
            Some(op - OP_1 + 1)
        } else {
            None
        }
    }

    /// Extract the public key hash from a P2PKH script
    pub fn extract_pubkey_hash(&self) -> Option<[u8; 20]> {
        if !self.is_p2pkh() {
            return None;
        }
        let data = self.chunks().get(2)?.data.as_deref()?;
        <[u8; 20]>::try_from(data).ok()
    }

    /// Extracts the public key from a P2PK script.
    ///
    /// Returns the raw public key bytes from the first chunk of a P2PK script
    /// (`<pubkey> OP_CHECKSIG`), or `None` if this is not a P2PK script.
    ///
    /// Matches the Go SDK's `Script.PubKey()` method.
    pub fn get_public_key(&self) -> Option<Vec<u8>> {
        if !self.is_p2pk() {
            return None;
        }
        self.chunks().first()?.data.clone()
    }

    /// Extracts the public key from a P2PK script as a hex string.
    ///
    /// Returns the hex-encoded public key from the first chunk of a P2PK script,
    /// or `None` if this is not a P2PK script.
    ///
    /// Matches the Go SDK's `Script.PubKeyHex()` method.
    pub fn get_public_key_hex(&self) -> Option<String> {
        self.get_public_key()
            .map(|bytes| crate::primitives::to_hex(&bytes))
    }
}

impl Default for Script {
    fn default() -> Self {
        Self::new()
    }
}

/// [`Script::into_source_bytes`] on a `from_binary` script of `bytes`, for this
/// repository's fuzz crate alone (`fuzz_script_into_source_bytes`, #601 step 2,
/// through `internal-test-doors`): no part of the API. `Some` with the bytes
/// moved out (always, for a never-parsed `from_binary` script), or `None` if
/// the selector ever routes such a script to the chunk path.
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
#[must_use]
pub fn source_bytes_of_binary_for_test(bytes: &[u8]) -> Option<Vec<u8>> {
    Script::from_binary(bytes).ok()?.into_source_bytes().ok()
}

impl PartialEq for Script {
    fn eq(&self, other: &Self) -> bool {
        self.cache.bytes() == other.cache.bytes()
    }
}

impl Eq for Script {}

// The selector primitive's agreement, no-copy and hand-back tests (step 2 of
// #601), test-only.
#[cfg(test)]
#[path = "into_source_bytes_tests.rs"]
mod into_source_bytes_tests;

#[cfg(test)]
#[path = "script_tests.rs"]
mod unit_tests;

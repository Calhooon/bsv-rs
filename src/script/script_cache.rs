//! The owner of a [`Script`]'s chunks and of the two
//! serializations derived from them (#843d1, the IDENTITY law of #843 for
//! scripts, `docs/design/843-identity-and-framing.md`, sections 2 and 8).
//!
//! [`Cache`]'s three fields are private to this module, so no other code can
//! name one: a cache is filled only through `&self` (`get_or_init`, here), and
//! the one way to a `&mut` of the chunks is [`Cache::write`], which parses,
//! then empties both serializations, then lends. The compiler holds that much
//! (E0616, E0451). That a cache is FILLED with the right value is the claim of
//! `tests/script_cache_agreement_843d1.rs` and of `fuzz_script_parser`'s
//! invariant, not the compiler's.
//!
//! The reference holds the same three things (`ts-stack@edf6e03`
//! `Script.ts:54-57`: `#_chunks`, `#rawBytesCache`, `#hexCache`), parses its
//! bytes once (`:206-215`) and drops its caches at every writer (`:492-496`).
//! Its getter lends a mutable array (`:195-198`) and finds an in-place edit at
//! its next serialization (`:507-536`); here the lent slice is shared and an
//! edit goes through `write`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::OnceLock;

use super::bytes::{truncated_push_in_held_chunks, truncated_push_index, HeldTruncation};
use super::{serialize_chunks, Script};
use crate::primitives::to_hex;
use crate::script::chunk_budget::{parse_chunks_within, WalkStop};
use crate::script::ScriptChunk;

/// The chunks and their two serializations. Built only from chunks or from
/// bytes, so one of `chunks` and `raw` is always set; no macro, no derive and
/// no attribute but doc comments inside, so nothing expands into it.
pub(super) struct Cache {
    chunks: OnceLock<Vec<ScriptChunk>>,
    raw: OnceLock<Vec<u8>>,
    hex: OnceLock<String>,
}

impl Cache {
    /// A script held as its chunks; its bytes and hex filled when asked.
    pub(super) fn from_chunks(chunks: Vec<ScriptChunk>) -> Self {
        Self {
            chunks: OnceLock::from(chunks),
            raw: OnceLock::new(),
            hex: OnceLock::new(),
        }
    }

    /// A script held as the bytes given (and their hex, when the caller read
    /// them from hex); its chunks parsed when asked. The bytes are answered as
    /// given until an edit, as the reference's `#getSerializedBytes` answers
    /// them while unparsed (`Script.ts:529`).
    pub(super) fn from_bytes(raw: Vec<u8>, hex: Option<String>) -> Self {
        let hex_cache = OnceLock::new();
        if let Some(text) = hex {
            drop(hex_cache.set(text));
        }
        Self {
            chunks: OnceLock::new(),
            raw: OnceLock::from(raw),
            hex: hex_cache,
        }
    }

    /// The chunks, parsed from the bytes once.
    pub(super) fn chunks(&self) -> &[ScriptChunk] {
        self.chunks.get_or_init(|| {
            Script::parse_chunks(self.raw.get().map_or(&[][..], Vec::as_slice), true)
        })
    }

    /// The chunks under a header budget (`chunk_budget.rs`): held chunks as
    /// held, whatever the budget (the caller judges their count); else the
    /// bytes walked under the budget, a decline before the push that would
    /// pass it filling nothing, a whole walk filling the cache with the
    /// chunks [`Cache::chunks`] would have parsed.
    pub(super) fn chunks_within(&self, header_budget: usize) -> Result<&[ScriptChunk], WalkStop> {
        if let Some(held) = self.chunks.get() {
            return Ok(held);
        }
        let bytes = self.raw.get().map_or(&[][..], Vec::as_slice);
        match parse_chunks_within(bytes, true, header_budget) {
            (walked, None) => Ok(self.chunks.get_or_init(|| walked)),
            (_partial, Some(stop)) => Err(stop),
        }
    }

    /// The bytes: as given, else the serialization of the chunks.
    pub(super) fn bytes(&self) -> &[u8] {
        self.raw.get_or_init(|| serialize_chunks(self.chunks()))
    }

    /// The bytes, moved out of the cache: the held bytes when set (one of
    /// `raw`/`chunks` always is), else the serialization of the held chunks.
    /// Consumes the cache so a caller that owns a script can read its bytes
    /// without the copy [`Cache::bytes`] + `.to_vec()` makes: the transaction
    /// intake moves each script's bytes into the sighash cache.
    #[cfg_attr(
        not(feature = "transaction"),
        allow(
            dead_code,
            reason = "reached through `Script::into_binary`, with `transaction`"
        )
    )]
    pub(super) fn into_bytes(self) -> Vec<u8> {
        if let Some(raw) = self.raw.into_inner() {
            return raw;
        }
        serialize_chunks(&self.chunks.into_inner().unwrap_or_default())
    }

    /// What the script holds, measured by a length it already has: its
    /// bytes' when it holds them, else its chunks' count. Reads two fields
    /// and fills neither, so it serializes and parses nothing.
    /// The answer is the count and its unit, `"bytes"` or `"chunks"`.
    pub(super) fn held_size(&self) -> (usize, &'static str) {
        match (self.raw.get(), self.chunks.get()) {
            (Some(raw), _) => (raw.len(), "bytes"),
            (None, chunks) => (chunks.map_or(0, Vec::len), "chunks"),
        }
    }

    /// The length of [`Cache::bytes`] when the script already holds its bytes,
    /// with no serialisation: `Some` of the held bytes' length (a script read
    /// from bytes keeps them until an edit, and they may encode a truncated
    /// push in fewer bytes than those bytes' parse re-serialises to), `None`
    /// when the script holds chunks alone and its bytes are not yet built.
    /// Reads one field and fills none, so it serializes and parses nothing.
    pub(super) fn held_bytes_len(&self) -> Option<usize> {
        self.raw.get().map(Vec::len)
    }

    /// The number of chunks already held, parsing and allocating nothing:
    /// `Some` when the chunk list is cached (built from chunks, edited, or read
    /// once by an accessor), `None` when the script holds its bytes alone and
    /// its chunks are not yet parsed. Reads one field and fills none.
    pub(super) fn chunks_len_if_held(&self) -> Option<usize> {
        self.chunks.get().map(Vec::len)
    }

    /// The index of the earliest truncated push, read from the held chunks
    /// when the script keeps them and its bytes are not yet built, so the
    /// bytes are not serialized beside the chunks to find it. Equal to
    /// `truncated_push_index(self.bytes())` for every script (the equivalence
    /// `script_bytes_tests.rs` pins): the bytes already built are read as
    /// before; a chunk-held script is scanned where its chunks name the index
    /// without serializing, and the bytes are built only for the lists whose
    /// serialization crosses a chunk boundary ([`HeldTruncation::NeedsBytes`]).
    pub(super) fn truncated_push_held(&self) -> Option<usize> {
        if self.raw.get().is_some() {
            return truncated_push_index(self.bytes());
        }
        match self.chunks.get() {
            Some(chunks) => match truncated_push_in_held_chunks(chunks) {
                HeldTruncation::Complete => None,
                HeldTruncation::NeedsBytes => truncated_push_index(self.bytes()),
            },
            None => truncated_push_index(self.bytes()),
        }
    }

    /// The chunks and the bytes, moved out of the cache with no copy: the held
    /// chunk list (`Some` whenever [`Cache::chunks_len_if_held`] was `Some`,
    /// which the caller has checked) and the held bytes when the script kept
    /// them (`from_bytes`/`from_hex`), `None` when it was built from chunks and
    /// its bytes were never serialized. Consumes the cache so a caller that
    /// owns the script moves its held chunk list directly into an `Arc`, with no
    /// copy of the chunk data that [`Cache::chunks_within`] makes.
    pub(super) fn into_chunks_and_raw(self) -> (Option<Vec<ScriptChunk>>, Option<Vec<u8>>) {
        (self.chunks.into_inner(), self.raw.into_inner())
    }

    /// The hex of [`Cache::bytes`].
    pub(super) fn hex(&self) -> &str {
        self.hex.get_or_init(|| to_hex(self.bytes()))
    }

    /// The one exclusive door: parses the chunks (so a script held as bytes
    /// keeps them: `write_opcode`'s regression test), then empties both
    /// serializations, then lends the chunks to `edit`. The chunks stay in
    /// place during the edit, so a panic in `edit` leaves a script whose
    /// serializations are recomputed from what it holds.
    pub(super) fn write<R>(&mut self, edit: impl FnOnce(&mut Vec<ScriptChunk>) -> R) -> R {
        let _ = self.chunks();
        self.raw.take();
        self.hex.take();
        match self.chunks.get_mut() {
            Some(chunks) => edit(chunks),
            // `chunks()` above set it and nothing took it since; a scratch
            // list keeps this arm total without a panic.
            None => edit(&mut Vec::new()),
        }
    }

    /// The source bytes of a script whose bytes are its source: a cache built
    /// from bytes (`from_bytes`) and never parsed, whose chunks, if asked,
    /// would be the parse of these very bytes (`chunks()` above parses them).
    /// Moves the bytes out with no copy (step 2 of #601, the selector
    /// primitive for the in-place interpreter): `Ok` with the owned `raw`
    /// `Vec`. A cache already parsed, or built from chunks, keeps the chunk
    /// path, since its chunks need not be its bytes' parse (#661); it is handed
    /// back whole as `Err`, no field touched. A cache is built from chunks or
    /// from bytes, so `raw` is set whenever `chunks` is not (`write` takes
    /// `raw` only after it parses); `unwrap_or_default` keeps the arm total.
    pub(super) fn into_source_bytes(self) -> Result<Vec<u8>, Self> {
        if self.chunks.get().is_some() {
            return Err(self);
        }
        Ok(self.raw.into_inner().unwrap_or_default())
    }
}

impl Clone for Cache {
    fn clone(&self) -> Self {
        Self {
            chunks: self.chunks.clone(),
            raw: self.raw.clone(),
            hex: self.hex.clone(),
        }
    }
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("chunks", &self.chunks.get())
            .field("bytes", &self.raw.get())
            .field("hex", &self.hex.get())
            .finish()
    }
}

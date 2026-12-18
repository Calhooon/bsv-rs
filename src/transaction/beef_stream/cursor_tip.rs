//! The typed accessors for a stream cursor's tip and subject: [`Cursor::tip`]
//! and [`Cursor::subject`], the [`CursorTip`] they answer and the three-state
//! [`TipProof`] by which a caller reads "proven" without reading the cursor's
//! own versioned bytes (those bytes are opaque). Out of line from
//! `beef_stream.rs` so the parent grows only at the fields, the fold note and
//! the serializer. A child module sees the parent's private state ([`Cursor`]'s
//! index, the index's last raw transaction, its subject entry and its proven
//! set), so the accessors compute here.
//!
//! The crate-internal [`RawProof`] and [`RawEntry`] the serializer stores
//! beside a raw transaction live here too: the verifier's fold decision (or the
//! absence of one in a cursor an earlier version wrote), and the txid, offset
//! and serialized length of the transaction it decided about.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{Reader, Writer};
use crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf;

use super::{Cursor, Hash32};

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::TipProof;
/// What the stream verifier decided about a raw transaction's merkle proof AT
/// THE FOLD.
///
/// It is read back here with no second derivation. Three states, and never
/// a silent none: a caller that reads this word to decide "proven" learns
/// exactly what the verifier judged, or that it cannot be told from the cursor
/// alone.
///
/// The one reading of the ambiguous-length rule the verifier uses at the fold
/// (`proof_ambiguity::classify_proof_claim`) produces this word; it is the
/// same word the in-memory [`BeefTx::bump_index`](crate::transaction::BeefTx::bump_index)
/// answers for the same transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TipProof {
    /// A BUMP of the bundle vouches for the transaction, at this place among
    /// the bundle's proofs AS WRITTEN (its position in the bundle's list of
    /// BUMPs): the index the entry claimed and the verifier read its proof
    /// through. A consumer reads that proof again by position. It is not always
    /// the earliest BUMP that carries the txid (a transaction may be carried by
    /// a BUMP it did not claim); the place returned is the one the entry
    /// claimed.
    Vouched {
        /// The place among the bundle's proofs as written: the claimed bump
        /// index.
        place: usize,
    },
    /// No proof vouches for the transaction, so it folded as an unproven one:
    /// it claimed no proof (even where a BUMP of the bundle carries its txid),
    /// or its claim was of the length that collides with a merkle inner node
    /// and was set aside (CVE-2017-12842). Certain.
    NoProofVouches,
    /// The transaction was folded by a version that did not record this word,
    /// and a BUMP of the bundle carries its txid, so a vouching proof cannot be
    /// told from a set-aside one (the entry's length class was never stored).
    /// Read the bundle again under this version (its in-memory readers answer
    /// correctly), or take the transaction as unproven. Never guessed.
    NotRecorded,
}
}

/// A raw transaction a stream cursor names: the last one read ([`Cursor::tip`])
/// or the atomic subject ([`Cursor::subject`]).
///
/// Its txid, the offset of its
/// leading byte on the wire, its serialized length and the proof word above.
/// Read it in place of the cursor's own versioned bytes, which are opaque.
///
/// AT A PAUSE [`Cursor::tip`] names the last raw transaction read up to that
/// point; a reading's verdict is the reader's alone and this type never says
/// "valid". A tip [`TipProof::Vouched`] at a pause can still belong to a
/// reading that ends `Invalid` (a later element, the atomic rule, a held
/// transaction never released): act on it only after a `Valid` verdict. AT THE
/// END of a valid reading the words are the transaction, its leading byte's
/// offset, its length and the place a proof vouches for it (or none).
///
/// Every field is private and read through a method ([`txid`](Self::txid),
/// [`offset`](Self::offset), [`length`](Self::length), [`proof`](Self::proof)),
/// so no struct expression builds one outside this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorTip {
    txid: Hash32,
    offset: u64,
    length: u64,
    proof: TipProof,
}

impl CursorTip {
    /// The txid of the raw transaction, in the order the wire carries it (its
    /// display form is the bytes reversed, in hex:
    /// [`display_hex`](super::display_hex)).
    #[must_use]
    pub fn txid(&self) -> Hash32 {
        self.txid
    }

    /// The stream offset of the transaction's leading byte: where it begins in
    /// the BEEF.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The serialized byte length of the raw transaction on the wire. A length
    /// of exactly 64 is the one that collides with a merkle inner node, so such
    /// a transaction's [`proof`](Self::proof) is never [`TipProof::Vouched`]
    /// (CVE-2017-12842). A cursor an earlier version wrote recorded no length:
    /// its tip answers 0 (no transaction is 0 bytes long), read it as not
    /// recorded; its proof word is then [`TipProof::NotRecorded`] or
    /// [`TipProof::NoProofVouches`].
    #[must_use]
    pub fn length(&self) -> u64 {
        self.length
    }

    /// The proof word: whether a BUMP of the bundle vouches for the
    /// transaction, and where, by this crate's own rule. See [`TipProof`].
    #[must_use]
    pub fn proof(&self) -> TipProof {
        self.proof
    }
}

/// The verifier's fold decision about a raw transaction's proof, stored beside
/// it, or the absence of one. Crate-internal; the public word a caller reads is
/// [`TipProof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RawProof {
    /// The verifier recorded its fold decision at the one reading of the rule:
    /// `Some(place)` a BUMP vouches at that place, `None` no proof vouches.
    Recorded(Option<u64>),
    /// A cursor an earlier version wrote carried no fold decision.
    NotRecorded,
}

/// A raw transaction the index names (the last folded, and the atomic subject),
/// with its offset, serialized length and the verifier's fold-time proof word.
/// Crate-internal; a caller reads the public [`CursorTip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RawEntry {
    pub(super) txid: Hash32,
    pub(super) offset: u64,
    pub(super) length: u64,
    pub(super) proof: RawProof,
}

impl RawEntry {
    /// A raw entry from the fold site's words (the parent keeps `note_raw` to a
    /// line).
    pub(super) fn new(txid: Hash32, offset: u64, length: u64, proof: RawProof) -> Self {
        Self {
            txid,
            offset,
            length,
            proof,
        }
    }
}

/// Writes a raw entry's presence byte and, when present, its txid, offset,
/// serialized length and fold-time proof word (BSC6). Never derived at write
/// time.
pub(super) fn write_entry(w: &mut Writer, entry: Option<&RawEntry>) {
    match entry {
        Some(e) => {
            w.write_u8(1);
            w.write_bytes(&e.txid);
            w.write_u64_le(e.offset);
            w.write_u64_le(e.length);
            write_proof(w, &e.proof);
        }
        None => {
            w.write_u8(0);
        }
    }
}

/// Reads a raw entry [`write_entry`] wrote (BSC6). A cursor an earlier version
/// wrote recorded no proof word, so its entry's proof is
/// [`RawProof::NotRecorded`]; such a magic also carried no length, so the
/// caller supplies `with_length` false and the length reads as 0 (the entry it
/// names is the tip alone, and the length rode no earlier magic).
pub(super) fn read_entry(
    r: &mut Reader<'_>,
    bsc6: bool,
    with_length: bool,
) -> crate::Result<Option<RawEntry>> {
    Ok(match r.read_u8()? {
        0 => None,
        1 => {
            let txid = {
                let mut h = [0u8; 32];
                h.copy_from_slice(r.read_bytes(32)?);
                h
            };
            let offset = r.read_u64_le()?;
            let length = if with_length { r.read_u64_le()? } else { 0 };
            let proof = read_proof(r, bsc6)?;
            Some(RawEntry {
                txid,
                offset,
                length,
                proof,
            })
        }
        _ => {
            return Err(crate::Error::BeefError(
                "not a cursor: a presence byte".into(),
            ))
        }
    })
}

/// Writes the fold-time proof word (BSC6): 0 no proof vouches, 1 vouched at the
/// `u64` place that follows, 2 a cursor an earlier version wrote carried none.
fn write_proof(w: &mut Writer, proof: &RawProof) {
    match proof {
        RawProof::Recorded(None) => {
            w.write_u8(0);
        }
        RawProof::Recorded(Some(place)) => {
            w.write_u8(1);
            w.write_u64_le(*place);
        }
        RawProof::NotRecorded => {
            w.write_u8(2);
        }
    }
}

/// Reads the proof word [`write_proof`] wrote. A cursor an earlier version
/// wrote (not BSC6) carried none, so its raw entry is
/// [`RawProof::NotRecorded`].
fn read_proof(r: &mut Reader<'_>, bsc6: bool) -> crate::Result<RawProof> {
    if !bsc6 {
        return Ok(RawProof::NotRecorded);
    }
    Ok(match r.read_u8()? {
        0 => RawProof::Recorded(None),
        1 => RawProof::Recorded(Some(r.read_u64_le()?)),
        2 => RawProof::NotRecorded,
        _ => return Err(crate::Error::BeefError("not a cursor: a proof word".into())),
    })
}

impl Cursor {
    /// The cursor's tip: the raw transaction at the largest offset read so far,
    /// folded or held for a parent not yet read (its proof word then
    /// [`TipProof::NoProofVouches`]), or `None` when no raw transaction has
    /// been read (a bundle of txid-only stubs and BUMPs, or a reading not yet
    /// past its first raw transaction). The one word a caller reads to learn
    /// the last raw transaction and whether a proof vouches for it, in place of
    /// the cursor's opaque bytes.
    ///
    /// The cursor is the verifier's own state: words read back from bytes kept
    /// where another party could change them are only as true as that store
    /// (see [`Cursor`]).
    ///
    /// AT A PAUSE the tip is the last raw transaction read up to that point;
    /// a reading's verdict is the reader's alone and the tip never says
    /// "valid". AT THE END of a valid reading the tip's
    /// [`txid`](CursorTip::txid), [`offset`](CursorTip::offset),
    /// [`length`](CursorTip::length) and [`proof`](CursorTip::proof) are the
    /// last raw transaction, its leading byte's offset, its serialized length
    /// and the place a proof vouches for it (or none).
    ///
    /// The proof word is the verifier's OWN decision at the fold, read back
    /// with no second derivation, and it equals the in-memory
    /// [`BeefTx::bump_index`](crate::transaction::BeefTx::bump_index) for the
    /// same transaction: the index the tip's entry claimed when a proof vouches
    /// (not necessarily the earliest carrying BUMP), else none. For a tip of
    /// the length that collides with a merkle inner node it is always
    /// [`TipProof::NoProofVouches`] (CVE-2017-12842). For a cursor an earlier
    /// version wrote whose tip a proof carries it is [`TipProof::NotRecorded`];
    /// see [`TipProof`].
    #[must_use]
    pub fn tip(&self) -> Option<CursorTip> {
        self.index.last_raw.map(|e| self.resolve(e))
    }

    /// The cursor's subject: the atomic subject transaction (the one an Atomic
    /// prefix names, or the one the caller named), once its raw transaction has
    /// been read (folded, or held for a parent: a held subject the reading never
    /// releases ends `Invalid`); `None` when the bundle names no subject or the
    /// subject's raw transaction has not been read yet. Recorded at the
    /// subject's fold, read back here with no second derivation, exactly as the
    /// tip is; a bundle that writes the subject's raw transaction twice
    /// answers its later raw copy, as the in-memory form's index keeps the
    /// later of two raw entries (a txid-only entry of the subject is no raw
    /// transaction and is never the copy answered, where the in-memory index
    /// keeps a later txid-only entry).
    ///
    /// The cursor is the verifier's own state: words read back from bytes kept
    /// where another party could change them are only as true as that store
    /// (see [`Cursor`]).
    ///
    /// When the subject IS the last raw transaction read, `subject()` equals
    /// [`tip`](Self::tip). The words are the subject's
    /// [`txid`](CursorTip::txid), [`offset`](CursorTip::offset),
    /// [`length`](CursorTip::length) and [`proof`](CursorTip::proof); the proof
    /// word follows [`tip`](Self::tip)'s rule, including
    /// [`TipProof::NoProofVouches`] always for a subject of the length that
    /// collides with a merkle inner node (CVE-2017-12842) and
    /// [`TipProof::NotRecorded`] for a cursor an earlier version wrote whose
    /// subject a proof carries.
    #[must_use]
    pub fn subject(&self) -> Option<CursorTip> {
        self.index.subject_entry.map(|e| self.resolve(e))
    }

    /// The public tip for a stored raw entry: its three facts, and the proof
    /// word resolved from the verifier's recorded fold decision or, for a
    /// cursor an earlier version wrote, from whether a BUMP of the bundle
    /// carries the txid (certain "no proof vouches" when none does, else "not
    /// recorded"; never guessed). The place fits a `usize`: the reader refused
    /// a place at or past the bundle's BUMPs.
    fn resolve(&self, entry: RawEntry) -> CursorTip {
        let proof = match entry.proof {
            RawProof::Recorded(Some(place)) => TipProof::Vouched {
                place: crate::primitives::saturating_usize(place),
            },
            RawProof::Recorded(None) => TipProof::NoProofVouches,
            RawProof::NotRecorded => {
                if self.index.proven.contains_key(&entry.txid) {
                    TipProof::NotRecorded
                } else {
                    TipProof::NoProofVouches
                }
            }
        };
        CursorTip {
            txid: entry.txid,
            offset: entry.offset,
            length: entry.length,
            proof,
        }
    }
}

impl super::BeefIndex {
    /// Holds the last raw entry and the subject's entry a cursor's bytes carry
    /// to what the rest of the cursor says, refusing a state this crate's
    /// writer never writes: an entry past the bytes read (`pos`, the frame's
    /// position), a recorded word beside a length of 0, a vouched place at or
    /// past the bundle's BUMPs or at a BUMP that does not carry the txid, a
    /// vouched word beside a length of 64 (never vouched, CVE-2017-12842), and
    /// a subject entry for a txid other than the cursor's subject.
    pub(super) fn check_raw_entries(&self, pos: u64) -> Result<(), &'static str> {
        for entry in [self.last_raw, self.subject_entry].into_iter().flatten() {
            if entry
                .offset
                .checked_add(entry.length)
                .is_none_or(|end| end > pos)
            {
                return Err("a raw entry past the bytes read");
            }
            let RawProof::Recorded(claim) = entry.proof else {
                continue;
            };
            if entry.length == 0 {
                return Err("a raw entry's length");
            }
            if let Some(place) = claim {
                if place >= self.bumps.len() as u64 || !self.bump_carries(place, &entry.txid) {
                    return Err("a proof word's place");
                }
                if crate::primitives::to_index(entry.length).is_ok_and(is_ambiguous_merkle_leaf) {
                    return Err("a vouched word at 64 bytes");
                }
            }
        }
        match self.subject_entry {
            Some(entry) if self.subject != Some(entry.txid) => Err("a subject entry"),
            _ => Ok(()),
        }
    }
}

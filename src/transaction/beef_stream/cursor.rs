//! The cursor magics and `impl Cursor`, the cursor's codec, moved unchanged from `beef_stream.rs` (#1187).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{Reader, Writer};

use super::door::{Boxed, Ledger, Over, Set};
use super::held::live_of;
use super::held_cursor::{read_held, write_held};
use super::{
    cursor_ranges, cursor_tip, BeefIndex, Cursor, Frame, Hash32, Matured, Pending, Phase, Retained,
    TxEntry,
};

const CURSOR_MAGIC: &[u8; 4] = b"BSC3";
/// BSC3 and, after the outputs named, the transactions held for a parent
/// (bsv-rs#240): written only when one is held, so a cursor of a BEEF in
/// BRC-62's order keeps BSC3's bytes.
const CURSOR_MAGIC_BSC4: &[u8; 4] = b"BSC4";
/// BSC3, a held-set presence byte and optional BSC4 entries, then the current
/// transaction's charged work before its optional pause.
const CURSOR_MAGIC_BSC5: &[u8; 4] = b"BSC5";
/// 0.5.0 to 0.8.0's layout: BSC3 without the input count and the edges,
/// and a transaction's flags byte carrying a spent bit (ignored).
const CURSOR_MAGIC_BSC2: &[u8; 4] = b"BSC2";
/// BSC3's body with the last raw transaction's length and fold-time proof word
/// after its offset ([`Cursor::tip`]), the subject's entry after it
/// ([`Cursor::subject`]), and the held set (bsv-rs#240) and metered work behind
/// two presence bytes. BSC2 to BSC5 are still read; they carried no length,
/// proof word or subject entry, so their last raw transaction answers
/// [`RawProof::NotRecorded`](super::cursor_tip::RawProof::NotRecorded) and they
/// name no subject. An earlier version refuses BSC6 at its leading word.
const CURSOR_MAGIC_BSC6: &[u8; 4] = b"BSC6";
/// BSC6's body with the set of coins the folded entries have spent
/// ([`BeefIndex::spent`](super::BeefIndex)) after the transactions, by outpoint
/// strictly ascending. This version writes it only when that set is not empty,
/// so a cursor whose set is empty keeps BSC6's bytes; a cursor written under
/// BSC2 to BSC6 reads here with an empty set. BSC7 is this version's leading
/// word for a non-empty set.
const CURSOR_MAGIC_BSC7: &[u8; 4] = b"BSC7";

impl Cursor {
    /// The elements read.
    pub fn elements_read(&self) -> u64 {
        self.frame.k
    }

    /// The stream offset the rest of the BEEF starts at: where the source
    /// handed to [`StreamVerifier::resume`](super::StreamVerifier::resume) must be positioned.
    pub fn offset(&self) -> u64 {
        self.frame.pos
    }

    /// The index.
    pub fn index(&self) -> &BeefIndex {
        &self.index
    }

    /// The input a reading paused inside a transaction reached: the
    /// transaction starts at [`offset`](Self::offset), the scripts of the
    /// inputs before this one have run, and a resume runs them from this one
    /// on. `None` between two elements.
    pub fn input_reached(&self) -> Option<u32> {
        self.pending.map(|p| p.input)
    }

    /// The cursor's bytes. These are this crate's own versioned format and are
    /// OPAQUE: read the cursor through its typed words ([`Cursor::tip`],
    /// [`offset`](Self::offset), [`input_reached`](Self::input_reached)), never
    /// by their layout; the layout is a version's own and a later version may
    /// change it. Equal states give equal bytes.
    ///
    /// This version writes BSC6: the verified coinbase heights, the
    /// inputs counted and the edges the atomic walk follows (each raw
    /// transaction's prevs, by txid strictly ascending), the last raw
    /// transaction's serialized length and fold-time proof word after its
    /// offset, the atomic subject's entry (the same fields, once it has been
    /// folded, read through [`Cursor::subject`]), then two explicit presence
    /// bytes, one for the transactions held for a parent (bsv-rs#240, by
    /// offset, each its index entry: `deferred.rs`, `write_held`, never its raw
    /// bytes) and one for the charged work: its bit 0 the current
    /// transaction's (its hash and `u64` total), its bit 1 the stream's `u64`
    /// total, written only when nonzero (#1724; a version before it refuses
    /// a cursor carrying it at that byte). It writes BSC7 instead, with the set
    /// of coins the folded entries have spent whose maker is not a raw entry of
    /// the bundle (by outpoint strictly ascending, ahead of the edges so the
    /// rest of the layout is BSC6's), only when that set is not empty. Work limits remain local
    /// configuration and are never serialized.
    /// [`from_binary`](Self::from_binary) reads a cursor an earlier version
    /// wrote (BSC2, BSC3, BSC4, BSC5, BSC6); a BSC2 cursor reads as BSC3 with no
    /// edge for a transaction read before it (the walk reaches less, so it only
    /// refuses more, never accepts wrongly), a cursor before BSC7 reads with an
    /// empty spent set, and BSC1 is refused (restart its reading). An
    /// earlier version refuses BSC7 at its leading word. A
    /// transaction's flags byte this writes is 0 or 2;
    /// [`from_binary`](Self::from_binary) refuses any other.
    /// A paused cursor appends the transaction and the input reached.
    pub fn to_binary(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let held = &self.index.deferred.held;
        let metered = self.index.script_work.txid.is_some();
        // The oldest magic that can carry the state: BSC7 only when the spent
        // set is not empty, so every other cursor keeps BSC6's bytes.
        let spent = !self.index.spent.is_empty();
        w.write_bytes(if spent {
            CURSOR_MAGIC_BSC7
        } else {
            CURSOR_MAGIC_BSC6
        });
        w.write_u8(u8::from(self.index.check_spends));
        put_hash(&mut w, self.subject.as_ref());
        w.write_u64_le(self.frame.pos);
        w.write_u64_le(self.frame.k);
        w.write_u8(match self.frame.phase {
            Phase::Head => 0,
            Phase::Bumps => 1,
            Phase::Txs => 2,
        });
        w.write_u32_le(self.frame.version);
        put_hash(&mut w, self.frame.subject.as_ref());
        w.write_u64_le(self.frame.bumps_left);
        w.write_u64_le(self.frame.txs_left);

        let index = &self.index;
        w.write_u64_le(index.steps);
        w.write_u64_le(index.work);
        // BSC6: the last raw transaction (txid, offset, length, proof word) and
        // the atomic subject's entry (the same, once folded), each behind a
        // presence byte.
        cursor_tip::write_entry(&mut w, index.last_raw.as_ref());
        cursor_tip::write_entry(&mut w, index.subject_entry.as_ref());
        Self::write_index_proofs(&mut w, index);
        Self::write_index_txs(&mut w, index);
        // BSC7 alone: the coins the folded entries have spent, ahead of the
        // edges so BSC6's trailing layout is unchanged.
        if spent {
            Self::write_spent(&mut w, index);
        }
        Self::write_index_edges(&mut w, index);
        // BSC6 carries the held set and the metered work by explicit presence
        // bytes (the magic no longer tells them apart): the held transactions
        // (bsv-rs#240) by offset, each its index entry, then the current
        // transaction's hash and `u64` charged total.
        w.write_u8(u8::from(!held.is_empty()));
        if !held.is_empty() {
            write_held(&mut w, &self.index.deferred);
        }
        // Bit 0: the current transaction's hash and total; bit 1 (#1724): the
        // stream's total, written only when work has been charged to it.
        let stream = self.index.script_work.stream;
        w.write_u8(u8::from(metered) | (u8::from(stream != 0) << 1));
        if let Some(txid) = self.index.script_work.txid {
            w.write_bytes(&txid);
            w.write_u64_le(self.index.script_work.total);
        }
        if stream != 0 {
            w.write_u64_le(stream);
        }
        if let Some(pending) = &self.pending {
            w.write_u8(1);
            w.write_u64_le(pending.offset);
            w.write_bytes(&pending.txid);
            w.write_u32_le(pending.input);
        }
        w.into_bytes()
    }

    /// A cursor from its bytes. These bytes are this crate's own versioned format and are OPAQUE: a
    /// caller reads the cursor through its typed words ([`Cursor::tip`] and the rest), never by
    /// their layout. A BSC7 (and the earlier BSC3, BSC4, BSC5, BSC6) transaction's flags byte is 0 or 2,
    /// the raw bit; any other value is refused. A cursor an earlier version wrote reads here and
    /// resumes; its last raw transaction answers [`TipProof::NotRecorded`](super::TipProof::NotRecorded) where a proof carries
    /// it, and a cursor before BSC7 reads with an empty spent set. A field whose use could index, cast, sum or vouch for a proof and that holds a value
    /// this crate's writer never writes is refused before any use, as `BeefError("not a cursor:
    /// ...")`; past the bytes left, a retained output's script length is [`crate::Error::ReaderUnderflow`]
    /// and a held transaction's is `BeefError("not a cursor: bytes cut short")`, on every target.
    ///
    /// # Errors
    ///
    /// `Error::BeefError` (`not a cursor: ...`) for bytes this crate's writer
    /// never writes, as above (an unknown magic, a field out of range, a held
    /// transaction cut short, bytes after the end); `Error::ReaderUnderflow`
    /// when the bytes end inside any other field.
    pub fn from_binary(bin: &[u8]) -> crate::Result<Self> {
        let mut r = Reader::new(bin);
        let (bsc3, bsc4, metered, bsc6, bsc7) = Self::read_magic(&mut r)?;
        let (check_spends, subject, frame_subject, frame) = Self::read_frame(&mut r)?;

        let mut index = BeefIndex::with_spend_checks(check_spends);
        index.steps = r.read_u64_le()?;
        index.work = r.read_u64_le()?;
        // BSC6 records the last raw transaction's length and proof word after
        // its offset, then the atomic subject's entry; an earlier magic
        // recorded neither.
        index.last_raw = cursor_tip::read_entry(&mut r, bsc6, bsc6)?;
        index.subject_entry = if bsc6 {
            cursor_tip::read_entry(&mut r, true, true)?
        } else {
            None
        };
        Self::read_index_proofs(&mut r, &mut index)?;
        Self::read_index_txs(&mut r, &mut index, bsc3, bsc6)?;
        // BSC7 alone carries the spent set here, ahead of the edges.
        if bsc7 {
            Self::read_spent(&mut r, &mut index)?;
        }
        Self::read_index_edges(&mut r, &mut index, bsc3)?;
        // The proven floors are derived, never written: found again in one pass.
        index.rebuild_floors();
        // The readers hold the index to a subject once one is known: the
        // caller's, or the prefix's once the header is read. The subject's txid
        // is seeded so a resume that folds more records its entry; the two raw
        // entries are held to what the rest of the cursor says.
        index.subject = subject.or(frame_subject);
        index.atomic = subject.is_some() || frame_subject.is_some();
        index.check_raw_entries(frame.pos).map_err(bad)?;
        index.check_recorded_proofs().map_err(bad)?;
        Self::read_wanted(&mut r, &mut index)?;
        Self::read_held_set(
            &mut r,
            &mut index,
            &frame,
            check_spends,
            bsc4,
            metered,
            bsc6,
        )?;
        Self::read_metered_work(&mut r, &mut index, metered, bsc6)?;
        let pending = Self::read_pending(&mut r, &index, &frame)?;
        if !r.is_empty() {
            return Err(bad("bytes after its end"));
        }
        Ok(Self {
            frame,
            index,
            subject,
            pending,
        })
    }

    /// The magic, as what it says of the layout: BSC3 or later, BSC4, BSC5
    /// (metered), BSC6, BSC7 (spent set, BSC6's layout otherwise).
    fn read_magic(r: &mut Reader<'_>) -> crate::Result<(bool, bool, bool, bool, bool)> {
        let (bsc3, bsc4, metered, bsc6, bsc7) = match r.read_bytes(4)? {
            magic if magic == CURSOR_MAGIC_BSC7 => (true, false, false, true, true),
            magic if magic == CURSOR_MAGIC_BSC6 => (true, false, false, true, false),
            magic if magic == CURSOR_MAGIC_BSC5 => (true, true, true, false, false),
            magic if magic == CURSOR_MAGIC_BSC4 => (true, true, false, false, false),
            magic if magic == CURSOR_MAGIC => (true, false, false, false, false),
            magic if magic == CURSOR_MAGIC_BSC2 => (false, false, false, false, false),
            _ => return Err(bad("the leading word")),
        };
        Ok((bsc3, bsc4, metered, bsc6, bsc7))
    }

    /// The mode byte, the caller's subject, the frame's subject and the decoder's frame.
    fn read_frame(
        r: &mut Reader<'_>,
    ) -> crate::Result<(bool, Option<Hash32>, Option<Hash32>, Frame)> {
        let check_spends = match r.read_u8()? {
            0 => false,
            1 => true,
            _ => return Err(bad("the mode byte")),
        };
        let subject = opt_hash(r)?;
        let pos = r.read_u64_le()?;
        let k = r.read_u64_le()?;
        let phase = match r.read_u8()? {
            0 => Phase::Head,
            1 => Phase::Bumps,
            2 => Phase::Txs,
            _ => return Err(bad("the phase byte")),
        };
        let version = r.read_u32_le()?;
        let frame_subject = opt_hash(r)?;
        let bumps_left = r.read_u64_le()?;
        let txs_left = r.read_u64_le()?;
        let frame = Frame {
            pos,
            k,
            phase,
            version,
            subject: frame_subject,
            bumps_left,
            txs_left,
        };
        Ok((check_spends, subject, frame_subject, frame))
    }

    /// The BUMP roots, the proven txids and the txids proven again.
    fn read_index_proofs(r: &mut Reader<'_>, index: &mut BeefIndex) -> crate::Result<()> {
        for _ in 0..r.read_var_int()? {
            let height = r.read_u64_le()?;
            let root = hash(r)?;
            let BeefIndex { ledger, bumps, .. } = &mut *index;
            bumps.put(ledger, (height, root)).map_err(unbounded)?;
        }
        for _ in 0..r.read_var_int()? {
            let txid = hash(r)?;
            let position = r.read_u64_le()?;
            let BeefIndex { ledger, proven, .. } = &mut *index;
            proven.put(ledger, txid, position).map_err(unbounded)?;
        }
        for _ in 0..r.read_var_int()? {
            let txid = hash(r)?;
            let position = r.read_u64_le()?;
            let BeefIndex {
                ledger,
                proven_again,
                ..
            } = &mut *index;
            proven_again
                .put(ledger, (txid, position))
                .map_err(unbounded)?;
            index
                .note_later_carrier(txid, position)
                .map_err(unbounded)?;
        }
        Ok(())
    }

    /// The transactions of the index. `bsc3` and `bsc6` say which flag bits the magic allows.
    fn read_index_txs(
        r: &mut Reader<'_>,
        index: &mut BeefIndex,
        bsc3: bool,
        bsc6: bool,
    ) -> crate::Result<()> {
        for _ in 0..r.read_var_int()? {
            let txid = hash(r)?;
            let at = r.read_u64_le()?;
            let flags = r.read_u8()?;
            let raw = flags & 2 == 2;
            // BSC6 carries the ambiguous-length set-aside mark on bit 0
            // (CVE-2017-12842), set only on a raw entry.
            let proof_set_aside = bsc6 && flags & 1 == 1;
            // BSC2's spent bit (bit 0) is read and dropped; BSC3-BSC5 write no
            // bit 0; a BSC6 set-aside bit without the raw bit the writer never
            // produces. Any value above the two bits is refused on every magic.
            if flags > 3 || (bsc3 && !bsc6 && flags & 1 == 1) || (proof_set_aside && !raw) {
                return Err(bad("a transaction's flags"));
            }
            let matured = match r.read_u8()? {
                0 => None,
                1 => Some(Matured::Coinbase(r.read_u64_le()?)),
                2 => Some(Matured::Confiscation(r.read_u64_le()?)),
                _ => return Err(bad("a maturity presence byte")),
            };
            let n = r.read_var_int()?;
            let outputs = Self::read_outputs(r, &mut index.ledger, n)?;
            index
                .put_new(
                    txid,
                    TxEntry {
                        at,
                        prevs: Boxed::empty(),
                        raw,
                        reached: false,
                        matured,
                        live: live_of(outputs.as_deref()),
                        outputs,
                        proof_set_aside,
                        floor: 0,
                    },
                )
                .map_err(unbounded)?;
        }
        Ok(())
    }

    /// A transaction's retained outputs, `n` of them: none retained when `n` is 0.
    fn read_outputs(
        r: &mut Reader<'_>,
        ledger: &mut Ledger,
        n: u64,
    ) -> crate::Result<Option<Boxed<Option<Retained>>>> {
        let outputs = if n == 0 {
            None
        } else {
            let mut outputs = Vec::new();
            for _ in 0..n {
                outputs.push(match r.read_u8()? {
                    0 => None,
                    1 => {
                        let satoshis = r.read_u64_le()?;
                        let script = cursor_ranges::var_bytes(r)?;
                        let script = Boxed::of(ledger, script).map_err(unbounded)?;
                        Some(Retained { satoshis, script })
                    }
                    _ => return Err(bad("a presence byte")),
                });
            }
            Some(Boxed::build(ledger, outputs.len(), outputs).map_err(unbounded)?)
        };
        Ok(outputs)
    }

    /// The inputs counted and the atomic walk's edges, which a BSC2 cursor does not carry.
    fn read_index_edges(
        r: &mut Reader<'_>,
        index: &mut BeefIndex,
        bsc3: bool,
    ) -> crate::Result<()> {
        // A BSC2 cursor carries no edges: the walk from it reaches less and
        // refuses more, never accepts wrongly.
        if bsc3 {
            index.inputs = r.read_u64_le()?;
            let mut previous: Option<Hash32> = None;
            for _ in 0..r.read_var_int()? {
                let txid = hash(r)?;
                if previous.is_some_and(|p| p >= txid) {
                    return Err(bad("edges out of order"));
                }
                previous = Some(txid);
                let n = r.read_var_int()?;
                let mut prevs = Vec::new();
                for _ in 0..n {
                    prevs.push(hash(r)?);
                }
                let BeefIndex {
                    ledger, txs, held, ..
                } = &mut *index;
                match txs.get_mut(&txid) {
                    Some(entry) if entry.raw && !prevs.is_empty() => {
                        held.remove(entry);
                        let prevs = Boxed::build(ledger, prevs.len(), prevs).map_err(unbounded)?;
                        ledger.release(std::mem::replace(&mut entry.prevs, prevs));
                        held.add(entry);
                    }
                    _ => return Err(bad("edges of no raw transaction")),
                }
            }
        }
        Ok(())
    }

    /// The outputs wanted, behind their presence byte.
    fn read_wanted(r: &mut Reader<'_>, index: &mut BeefIndex) -> crate::Result<()> {
        index.wanted = match r.read_u8()? {
            0 => None,
            1 => {
                let mut wanted = Set::default();
                for _ in 0..r.read_var_int()? {
                    let txid = hash(r)?;
                    let outpoint = (txid, r.read_u32_le()?);
                    wanted.put(&mut index.ledger, outpoint).map_err(unbounded)?;
                }
                Some(wanted)
            }
            _ => return Err(bad("a presence byte")),
        };
        Ok(())
    }

    /// The coins the folded entries have spent, where a BSC7 cursor carries
    /// them: by outpoint, each charged to the ledger as the live reader charged
    /// it. The writer carries this set only under spend checks, only when it is
    /// not empty (a `BSC6` cursor otherwise), and by outpoint strictly
    /// ascending; a shape it never writes is refused before any use. Two such
    /// shapes are named before the outpoint is held: a coinbase null outpoint
    /// (`[0; 32]:u32::MAX`), since a coinbase names no prior coin, and a coin a
    /// raw entry of the bundle still holds unspent, whose spent state travels
    /// through that output and never through this set. The set only ever adds
    /// refusals (a coin it holds is refused a second spend), so a cursor read
    /// with the set as written cannot accept a spend the live reader refuses.
    fn read_spent(r: &mut Reader<'_>, index: &mut BeefIndex) -> crate::Result<()> {
        if !index.check_spends {
            return Err(bad("a spent set under a structure-only cursor"));
        }
        let count = r.read_var_int()?;
        if count == 0 {
            return Err(bad("an empty spent set"));
        }
        let mut previous: Option<(Hash32, u32)> = None;
        for _ in 0..count {
            let txid = hash(r)?;
            let outpoint = (txid, r.read_u32_le()?);
            if previous.is_some_and(|p| p >= outpoint) {
                return Err(bad("spent coins out of order"));
            }
            if outpoint == ([0; 32], u32::MAX) {
                return Err(bad("a coinbase null outpoint in the spent set"));
            }
            if index.output_available(&outpoint.0, outpoint.1) {
                return Err(bad("a spent coin a raw entry of the bundle still holds"));
            }
            previous = Some(outpoint);
            let BeefIndex { ledger, spent, .. } = &mut *index;
            spent.put(ledger, outpoint).map_err(unbounded)?;
        }
        Ok(())
    }

    /// The transactions held for a parent (bsv-rs#240), where the cursor carries them.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "the cursor's facts its one caller read from the magic and the frame, passed as read"
    )]
    fn read_held_set(
        r: &mut Reader<'_>,
        index: &mut BeefIndex,
        frame: &Frame,
        check_spends: bool,
        bsc4: bool,
        metered: bool,
        bsc6: bool,
    ) -> crate::Result<()> {
        // BSC6 and BSC5 carry a held-set presence byte; BSC4 is held by its
        // magic; BSC2/BSC3 hold nothing.
        let has_held = if bsc6 || metered {
            match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(bad("a held transaction presence byte")),
            }
        } else {
            bsc4
        };
        if has_held {
            let BeefIndex {
                deferred,
                txs,
                ledger,
                ..
            } = index;
            read_held(r, ledger, deferred, check_spends, frame.pos, |txid| {
                txs.contains_key(txid)
            })
            .map_err(bad)?;
        }
        Ok(())
    }

    /// The current transaction's charged work, where the cursor carries it.
    fn read_metered_work(
        r: &mut Reader<'_>,
        index: &mut BeefIndex,
        metered: bool,
        bsc6: bool,
    ) -> crate::Result<()> {
        // BSC6 carries a metered-work presence byte after the held set; an
        // earlier magic's metered flag is its magic (BSC5).
        let (has_metered, has_stream) = if bsc6 {
            match r.read_u8()? {
                presence @ 0..=3 => (presence & 1 != 0, presence & 2 != 0),
                _ => return Err(bad("a metered work presence byte")),
            }
        } else {
            (metered, false)
        };
        if has_metered {
            index.script_work.txid = Some(hash(r)?);
            index.script_work.total = r.read_u64_le()?;
        }
        if has_stream {
            // The writer sets bit 1 only for a nonzero total (#1724).
            let stream = r.read_u64_le()?;
            if stream == 0 {
                return Err(bad("a stream work total"));
            }
            index.script_work.stream = stream;
        }
        Ok(())
    }

    /// The pause inside a transaction, when bytes are left: the transaction and the input reached.
    fn read_pending(
        r: &mut Reader<'_>,
        index: &BeefIndex,
        frame: &Frame,
    ) -> crate::Result<Option<Pending>> {
        let pending = if r.is_empty() {
            None
        } else {
            if r.read_u8()? != 1 {
                return Err(bad("a presence byte"));
            }
            let offset = r.read_u64_le()?;
            let txid = hash(r)?;
            let input = r.read_u32_le()?;
            cursor_ranges::check_pause(&index.deferred, frame.pos, offset, &txid, input)
                .map_err(bad)?;
            Some(Pending {
                offset,
                txid,
                input,
            })
        };
        Ok(pending)
    }

    /// The BUMP roots, the proven txids and the txids proven again, as
    /// [`Cursor::to_binary`] writes them.
    fn write_index_proofs(w: &mut Writer, index: &BeefIndex) {
        w.write_var_int(index.bumps.len() as u64);
        for (height, root) in index.bumps.iter() {
            w.write_u64_le(*height);
            w.write_bytes(root);
        }
        let mut proven: Vec<(&Hash32, &u64)> = index.proven.iter().collect();
        proven.sort_unstable();
        w.write_var_int(proven.len() as u64);
        for (txid, position) in proven {
            w.write_bytes(txid);
            w.write_u64_le(*position);
        }
        let mut again: Vec<&(Hash32, u64)> = index.proven_again.iter().collect();
        again.sort_unstable();
        w.write_var_int(again.len() as u64);
        for (txid, position) in again {
            w.write_bytes(txid);
            w.write_u64_le(*position);
        }
    }

    /// The transactions of the index, by txid ascending, as
    /// [`Cursor::to_binary`] writes them.
    fn write_index_txs(w: &mut Writer, index: &BeefIndex) {
        let mut txs: Vec<(&Hash32, &TxEntry)> = index.txs.iter().collect();
        txs.sort_unstable_by_key(|(txid, _)| *txid);
        w.write_var_int(txs.len() as u64);
        for (txid, entry) in txs {
            w.write_bytes(txid);
            w.write_u64_le(entry.at);
            // BSC6 flags byte: bit 1 the raw bit, bit 0 the ambiguous-length
            // set-aside mark (CVE-2017-12842), set only on a raw entry.
            w.write_u8((u8::from(entry.raw) << 1) | u8::from(entry.proof_set_aside));
            // The maturity presence byte: 0 none, 1 a proven coinbase's height,
            // 2 a proven confiscation transaction's (#1900). An older magic
            // never wrote a 2, so a downgrade reads only 0 or 1.
            match entry.matured {
                Some(Matured::Coinbase(height)) => {
                    w.write_u8(1);
                    w.write_u64_le(height);
                }
                Some(Matured::Confiscation(height)) => {
                    w.write_u8(2);
                    w.write_u64_le(height);
                }
                None => {
                    w.write_u8(0);
                }
            }
            match &entry.outputs {
                None => {
                    w.write_var_int(0);
                }
                Some(outputs) => {
                    w.write_var_int(outputs.len() as u64);
                    for slot in outputs.iter() {
                        match slot {
                            None => {
                                w.write_u8(0);
                            }
                            Some(out) => {
                                w.write_u8(1);
                                w.write_u64_le(out.satoshis);
                                w.write_var_bytes(&out.script);
                            }
                        }
                    }
                }
            }
        }
    }

    /// The inputs counted, the atomic walk's edges and the outputs wanted, as
    /// [`Cursor::to_binary`] writes them.
    fn write_index_edges(w: &mut Writer, index: &BeefIndex) {
        // The atomic walk's edges (0.8.1): the inputs counted, then each raw
        // transaction's prevs, by txid ascending.
        w.write_u64_le(index.inputs);
        let mut edges: Vec<(&Hash32, &TxEntry)> = index
            .txs
            .iter()
            .filter(|(_, e)| !e.prevs.is_empty())
            .collect();
        edges.sort_unstable_by_key(|(txid, _)| *txid);
        w.write_var_int(edges.len() as u64);
        for (txid, entry) in edges {
            w.write_bytes(txid);
            w.write_var_int(entry.prevs.len() as u64);
            for prev in entry.prevs.iter() {
                w.write_bytes(prev);
            }
        }
        match &index.wanted {
            None => {
                w.write_u8(0);
            }
            Some(wanted) => {
                w.write_u8(1);
                let mut wanted: Vec<&(Hash32, u32)> = wanted.iter().collect();
                wanted.sort_unstable();
                w.write_var_int(wanted.len() as u64);
                for (txid, vout) in wanted {
                    w.write_bytes(txid);
                    w.write_u32_le(*vout);
                }
            }
        }
    }

    /// The coins the folded entries have spent, by outpoint strictly
    /// ascending, as [`Cursor::to_binary`] writes them (BSC7 only, written only
    /// when the set is not empty).
    fn write_spent(w: &mut Writer, index: &BeefIndex) {
        let mut spent: Vec<&(Hash32, u32)> = index.spent.iter().collect();
        spent.sort_unstable();
        w.write_var_int(spent.len() as u64);
        for (txid, vout) in spent {
            w.write_bytes(txid);
            w.write_u32_le(*vout);
        }
    }
}

/// A hash present (`1` then its 32 bytes) or absent (`0`), as the cursor writes it.
fn put_hash(w: &mut Writer, h: Option<&Hash32>) {
    match h {
        Some(h) => {
            w.write_u8(1);
            w.write_bytes(h);
        }
        None => {
            w.write_u8(0);
        }
    }
}

/// A refusal of bytes that are no cursor, naming what is wrong.
fn bad(what: &str) -> crate::Error {
    crate::Error::BeefError(format!("not a cursor: {what}"))
}

/// A 32-byte hash.
fn hash(r: &mut Reader<'_>) -> crate::Result<Hash32> {
    let mut h = [0u8; 32];
    h.copy_from_slice(r.read_bytes(32)?);
    Ok(h)
}

/// A hash present (`1` then its 32 bytes) or absent (`0`), as the cursor reads it.
fn opt_hash(r: &mut Reader<'_>) -> crate::Result<Option<Hash32>> {
    match r.read_u8()? {
        0 => Ok(None),
        1 => Ok(Some(hash(r)?)),
        _ => Err(bad("a presence byte")),
    }
}

/// A cursor is read with no bound (one is set after `resume`), so no ask of
/// the index's door is refused; answered as bytes that are no cursor if one
/// were.
fn unbounded(_: Over) -> crate::Error {
    bad("an index past the reader's bound")
}

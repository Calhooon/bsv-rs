//! What the stream holds for a parent it has not read yet (bsv-rs#240): each
//! transaction held by its index entry ([`HeldTx`]), never its raw bytes,
//! the set of them under no bound ([`Deferred`]), and the entries written to
//! and read from a cursor ([`write_held`], [`read_held`]).
//!
//! A held entry is what the index keeps for a transaction plus what its
//! scripts will need once its parents are in: its txid and offset; per input
//! the outpoint, the sequence and the input's offset (48 bytes); with spends
//! checked, per input the unlocking script, and the version, the lock time
//! and the outputs as the index retains them (value, locking script, the
//! output's offset). The outputs are held whole because a signature whose
//! hash type carries the CHRONICLE bit dispatches to the original digest
//! (`TxSighashCache::sighash_dispatched_for_signing`), which hashes every
//! output after the scriptCode the parent supplies: no midstate taken before
//! the parent arrives stands in for them, and the default mode admits the bit
//! at every version. That template is one per transaction, not one per input:
//! the input's slot in it is the outpoint and sequence already held. The
//! outputs resolve no parent: they are held for the original digest alone.
//! Under a word that refuses the CHRONICLE bit (STRICTENC without CHRONICLE,
//! the previous era's) a 32-byte `hashOutputs` and one hash per input for
//! SINGLE could stand in for them, and still not for the unlocking scripts;
//! the stream runs the default mode, which admits the bit at every version,
//! and mainnet is past Chronicle, so the outputs stay. The FORKID midstates
//! are computed from the held fields when the scripts run, as for a
//! transaction read in order.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::collections::{BTreeMap, BTreeSet};

use crate::primitives::{bounded_capacity, Reader, Writer};
use crate::transaction::chain_tracker::ChainTracker;

use super::held::{grown, settle, settled_heap, tree_heap};
use super::memory_budget::{exact_sum, exact_total, slots, IndexBound};
use super::{
    AsyncStreamVerifier, AsyncVerifyError, BeefIndex, ChainTip, Evaluation, Folded, Hash32,
    InputRef, Judge, Pending, RawProof, Stop, TxBody, Verdict, MAX_MONEY,
};
use crate::primitives::{SeededHashMap, SeededHashSet};
/// An input of a held transaction: where it lies and the outpoint it spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HeldInput {
    /// The stream offset of its 32-byte previous txid.
    pub(super) at: u64,
    pub(super) prev: Hash32,
    pub(super) vout: u32,
    pub(super) sequence: u32,
}

/// An output of a held transaction, as the index retains one, and the
/// offset of its value field (the P2SH refusal names it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldOutput {
    pub(super) at: u64,
    pub(super) satoshis: u64,
    pub(super) script: Box<[u8]>,
}

/// What the scripts of a held transaction need: kept only by an index that
/// checks spends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldSpends {
    pub(super) version: u32,
    pub(super) lock_time: u32,
    /// Each input's unlocking script, in input order.
    pub(super) unlocking: Box<[Box<[u8]>]>,
    pub(super) outputs: Box<[HeldOutput]>,
}

/// An unproven transaction read ahead of a parent, by its index entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldTx {
    pub(super) offset: u64,
    pub(super) txid: Hash32,
    /// The bytes it took on the wire (the work it is charged when folded).
    pub(super) wire_len: u64,
    pub(super) inputs: Box<[HeldInput]>,
    pub(super) spends: Option<Box<HeldSpends>>,
}

impl HeldTx {
    /// The entry of `body`, its raw bytes dropped: the scripts and outputs
    /// copied out when `spends`.
    pub(super) fn of(offset: u64, txid: Hash32, body: &TxBody, spends: bool) -> Self {
        let inputs = body
            .inputs
            .iter()
            .map(|i| HeldInput {
                at: i.at,
                prev: i.prev,
                vout: i.vout,
                sequence: i.sequence,
            })
            .collect();
        let spends = spends.then(|| {
            Box::new(HeldSpends {
                version: body.version,
                lock_time: body.lock_time,
                unlocking: body
                    .inputs
                    .iter()
                    .map(|i: &InputRef| script_in(&body.raw, &i.script).into())
                    .collect(),
                outputs: body
                    .outputs
                    .iter()
                    .map(|o| HeldOutput {
                        at: o.at,
                        satoshis: o.satoshis,
                        script: script_in(&body.raw, &o.script).into(),
                    })
                    .collect(),
            })
        });
        Self {
            offset,
            txid,
            wire_len: body.raw.len() as u64,
            inputs,
            spends,
        }
    }

    /// The bytes it holds on the heap beside its place in the held set
    /// ([`heap_of`]).
    pub(super) fn held_bytes(&self) -> u64 {
        heap_of(self, self.spends.is_some())
    }
}

/// The heap the held entry of `body` owns (#91): its inputs, 48 bytes each
/// ([`HeldInput`]), and with `spends` its box of spends, a fat pointer and
/// the bytes of each unlocking script, and each output at its size
/// ([`HeldOutput`]) with its locking script. Read from the transaction's own
/// sizes, so the index bound is judged before the entry is built.
pub(super) fn heap_of<T: TxFields>(body: &T, spends: bool) -> u64 {
    let n_inputs = body.input_count();
    let inputs = slots::<HeldInput>(n_inputs);
    if !spends {
        return inputs;
    }
    let unlocking = (0..n_inputs).map(|i| body.unlocking(i).len() as u64);
    let locking = (0..body.output_count()).map(|i| body.output(i).2.len() as u64);
    exact_total(
        [
            inputs,
            slots::<HeldSpends>(1),
            slots::<Box<[u8]>>(n_inputs),
            slots::<HeldOutput>(body.output_count()),
        ]
        .into_iter()
        .chain(unlocking)
        .chain(locking),
    )
}

/// Whether every script range of `body` lies inside its raw bytes: the
/// decoder writes each so, and the public fold refuses an element whose
/// ranges are not the ones its bytes hold (`rederive.rs`), so `fold_one`
/// refuses a body that fails this as an element that disagrees with itself
/// ([`Reason::ElementDisagrees`](super::Reason::ElementDisagrees)) before any
/// script is read through [`script_in`].
pub(super) fn scripts_lie_inside(body: &TxBody) -> bool {
    let inside = |range: &std::ops::Range<usize>| body.raw.get(range.clone()).is_some();
    body.inputs.iter().all(|i| inside(&i.script)) && body.outputs.iter().all(|o| inside(&o.script))
}

/// The bytes of a script range of `raw`, which lies inside it once
/// `fold_one` has held its body to [`scripts_lie_inside`].
fn script_in<'a>(raw: &'a [u8], range: &std::ops::Range<usize>) -> &'a [u8] {
    let script = raw.get(range.clone());
    debug_assert!(
        script.is_some(),
        "a script range of a folded body lies inside its bytes"
    );
    script.unwrap_or_default()
}

/// The fields of an unproven transaction the fold reads after the inputs
/// resolve: a transaction read in order ([`TxBody`]) or one released from
/// the held set ([`HeldTx`]), so both run through one fold.
pub(super) trait TxFields {
    fn version(&self) -> u32;
    fn lock_time(&self) -> u32;
    fn wire_len(&self) -> u64;
    fn input_count(&self) -> usize;
    fn input(&self, i: usize) -> HeldInput;
    fn unlocking(&self, i: usize) -> &[u8];
    fn output_count(&self) -> usize;
    /// The output's offset, value and locking script.
    fn output(&self, i: usize) -> (u64, u64, &[u8]);
}

#[allow(
    clippy::indexing_slicing,
    reason = "the fold asks for positions below `input_count()` and `output_count()` alone"
)]
impl TxFields for TxBody {
    fn version(&self) -> u32 {
        self.version
    }
    fn lock_time(&self) -> u32 {
        self.lock_time
    }
    fn wire_len(&self) -> u64 {
        self.raw.len() as u64
    }
    fn input_count(&self) -> usize {
        self.inputs.len()
    }
    fn input(&self, i: usize) -> HeldInput {
        let input = &self.inputs[i];
        HeldInput {
            at: input.at,
            prev: input.prev,
            vout: input.vout,
            sequence: input.sequence,
        }
    }
    fn unlocking(&self, i: usize) -> &[u8] {
        self.inputs
            .get(i)
            .map_or(&[][..], |input| script_in(&self.raw, &input.script))
    }
    fn output_count(&self) -> usize {
        self.outputs.len()
    }
    fn output(&self, i: usize) -> (u64, u64, &[u8]) {
        let output = &self.outputs[i];
        let script = script_in(&self.raw, &output.script);
        (output.at, output.satoshis, script)
    }
}

/// A held entry without spends answers no script field: the index that
/// holds it never runs one.
impl TxFields for HeldTx {
    fn version(&self) -> u32 {
        self.spends.as_ref().map_or(0, |s| s.version)
    }
    fn lock_time(&self) -> u32 {
        self.spends.as_ref().map_or(0, |s| s.lock_time)
    }
    fn wire_len(&self) -> u64 {
        self.wire_len
    }
    fn input_count(&self) -> usize {
        self.inputs.len()
    }
    #[allow(
        clippy::indexing_slicing,
        reason = "the fold asks for a position below `input_count()` alone"
    )]
    fn input(&self, i: usize) -> HeldInput {
        self.inputs[i]
    }
    fn unlocking(&self, i: usize) -> &[u8] {
        self.spends
            .as_ref()
            .and_then(|s| s.unlocking.get(i))
            .map_or(&[], |s| s)
    }
    fn output_count(&self) -> usize {
        self.spends.as_ref().map_or(0, |s| s.outputs.len())
    }
    fn output(&self, i: usize) -> (u64, u64, &[u8]) {
        match self.spends.as_ref().and_then(|s| s.outputs.get(i)) {
            Some(output) => (output.at, output.satoshis, &output.script),
            None => (0, 0, &[]),
        }
    }
}

/// The unproven transactions read ahead of a parent (bsv-rs#240): each held
/// by its entry ([`HeldTx`]) until every txid its inputs name is in the
/// index, then ready, and folded in one per step, in wire order. A BEEF in
/// BRC-62's order (parents before children) holds none.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Deferred {
    /// The transactions held, by stream offset.
    pub(super) held: BTreeMap<u64, HeldTx>,
    /// For each one held and not ready, the distinct txids it still waits on.
    missing: SeededHashMap<u64, usize>,
    /// For each txid waited on, the offsets of the transactions waiting.
    waiting: SeededHashMap<Hash32, Vec<u64>>,
    /// The held transactions that wait on nothing, by offset.
    ready: BTreeSet<u64>,
    /// The bytes the transactions held own ([`HeldTx::held_bytes`]), one taken
    /// out to be folded no longer counted.
    pub(super) bytes: u64,
    /// The slots of the lists of `waiting`, each at the room its pushes grew
    /// ([`grown`]).
    waiting_slots: u64,
}

impl Deferred {
    /// Holds `tx` until each txid of `missing` is in the index (ready at
    /// once when there is none).
    pub(super) fn hold(&mut self, tx: HeldTx, missing: &SeededHashSet<Hash32>) {
        let at = tx.offset;
        if missing.is_empty() {
            self.ready.insert(at);
        } else {
            for txid in missing {
                let waiters = self.waiting.entry(*txid).or_default();
                waiters.push(at);
                self.waiting_slots += (grown(waiters.len()) - grown(waiters.len() - 1)) as u64;
            }
            self.missing.insert(at, missing.len());
        }
        self.bytes += tx.held_bytes();
        self.held.insert(at, tx);
    }

    /// `txid` is in the index: each transaction it was the last wait of is
    /// ready.
    pub(super) fn wake(&mut self, txid: &Hash32) {
        let before = (self.waiting.len(), self.missing.len());
        let Some(waiters) = self.waiting.remove(txid) else {
            return;
        };
        self.waiting_slots -= grown(waiters.len()) as u64;
        for at in waiters {
            if let Some(left) = self.missing.get_mut(&at) {
                *left -= 1;
                if *left == 0 {
                    self.missing.remove(&at);
                    self.ready.insert(at);
                }
            }
        }
        // A drain leaves no more buckets than the entries left need.
        settle(&mut self.waiting, before.0);
        settle(&mut self.missing, before.1);
    }

    /// [`heap`](Self::heap) by a walk of every table, for the tests.
    #[cfg(test)]
    pub(super) fn heap_walked(&self) -> u64 {
        let own: u64 = self.held.values().map(HeldTx::held_bytes).sum();
        let lists: usize = self.waiting.values().map(|list| grown(list.len())).sum();
        tree_heap::<u64, HeldTx>(self.held.len())
            + own
            + super::held::table_heap::<(u64, usize)>(self.missing.capacity())
            + super::held::table_heap::<(Hash32, Vec<u64>)>(self.waiting.capacity())
            + 8 * lists as u64
            + tree_heap::<u64, ()>(self.ready.len())
    }

    /// The heap the held set holds (#91): each transaction's own parts, the
    /// two hash tables at their buckets ([`settle`]), the lists of waiting offsets
    /// at the room their pushes grew, and the two ordered tables at the most their nodes
    /// may take ([`tree_heap`]).
    pub(super) fn heap(&self) -> u64 {
        exact_sum(&[
            tree_heap::<u64, HeldTx>(self.held.len()),
            self.bytes,
            settled_heap::<(u64, usize)>(self.missing.len()),
            settled_heap::<(Hash32, Vec<u64>)>(self.waiting.len()),
            self.waiting_slots.saturating_mul(8),
            tree_heap::<u64, ()>(self.ready.len()),
        ])
    }

    /// A held transaction waits on nothing.
    pub(super) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// The transaction at `at` is held, waits on nothing, and is `txid`.
    pub(super) fn is_ready(&self, at: u64, txid: &Hash32) -> bool {
        self.ready.contains(&at) && self.held.get(&at).is_some_and(|tx| tx.txid == *txid)
    }

    /// The earliest ready transaction on the wire: its offset and txid.
    pub(super) fn next_ready(&self) -> Option<(u64, Hash32)> {
        let at = *self.ready.first()?;
        self.held.get(&at).map(|tx| (at, tx.txid))
    }

    /// The ready transaction at `at`, taken out to be folded.
    pub(super) fn take_ready(&mut self, at: u64) -> Option<HeldTx> {
        if !self.ready.contains(&at) {
            return None;
        }
        let tx = self.held.remove(&at)?;
        self.bytes -= tx.held_bytes();
        Some(tx)
    }

    /// A transaction taken out and not folded (a pause, a refusal): held
    /// again, still ready.
    pub(super) fn put_back(&mut self, tx: HeldTx) {
        self.bytes += tx.held_bytes();
        self.held.insert(tx.offset, tx);
    }

    /// The earliest held transaction on the wire and its earliest input that
    /// names a txid `known` does not hold (its offset and that txid), or the
    /// transaction's offset and zeros: what the end refuses.
    pub(super) fn unresolved(&self, known: impl Fn(&Hash32) -> bool) -> Option<(u64, Hash32)> {
        let held = self.held.values().next()?;
        let input = held.inputs.iter().find(|input| !known(&input.prev));
        Some(input.map_or((held.offset, [0u8; 32]), |i| (i.at, i.prev)))
    }

    /// The transaction taken out at `at` was folded in.
    pub(super) fn folded(&mut self, at: u64) {
        self.ready.remove(&at);
    }

    /// The earliest held transaction in wire order whose inputs name `parent`
    /// (bsv-rs#1296): its txid, or `None` when nothing held spends `parent`.
    /// Read before a parent's arrival wakes its waiters, so a reader can tell
    /// whether the bundle's last-written transaction is spent without keeping
    /// one source id per input. A held transaction is unproven, so a proven
    /// entry never appears here.
    pub(super) fn earliest_spender_of(&self, parent: &Hash32) -> Option<Hash32> {
        let at = self.waiting.get(parent)?.iter().copied().min()?;
        self.held.get(&at).map(|tx| tx.txid)
    }
}

/// The index's side of the deferral: a transaction held for a parent, and
/// one released, folded in.
impl BeefIndex {
    /// Holds an unproven transaction an input of which names a txid the
    /// index does not hold yet, by its entry: true when it is held.
    pub(super) fn held_for_a_parent(
        &mut self,
        offset: u64,
        txid: &Hash32,
        body: &TxBody,
        bound: IndexBound,
    ) -> Result<bool, Stop> {
        if body
            .inputs
            .iter()
            .all(|input| self.txs.contains_key(&input.prev))
        {
            return Ok(false);
        }
        // Held: the caller's index bound, judged from the entry's own sizes
        // before anything of it is built (#91).
        self.admits_entry(bound, offset, 0, heap_of(body, self.check_spends))?;
        let missing: SeededHashSet<Hash32> = body
            .inputs
            .iter()
            .map(|input| input.prev)
            .filter(|prev| !self.txs.contains_key(prev))
            .collect();
        // A held transaction is unproven (it has no bump index and waits on a
        // parent), so the verifier's fold decision for it is "no proof
        // vouches".
        self.note_raw(
            txid,
            offset,
            body.raw.len() as u64,
            RawProof::Recorded(None),
        );
        let held = HeldTx::of(offset, *txid, body, self.check_spends);
        self.deferred.hold(held, &missing);
        Ok(true)
    }

    /// The earliest ready transaction of the held set folded in, its scripts
    /// run from input `from` with `spent` asked between inputs: `None` when
    /// none is ready. A pause or a refusal leaves it held and the index
    /// unchanged; folded in, its txid wakes what waits on it.
    pub(super) fn release_one(
        &mut self,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Option<Folded>, Stop> {
        let Some((at, _)) = self.deferred.next_ready() else {
            return Ok(None);
        };
        let Some(held) = self.deferred.take_ready(at) else {
            return Ok(None);
        };
        let folded = self.fold_tx(
            held.offset,
            &held.txid,
            None,
            false,
            &held,
            from,
            spent,
            evaluation,
            tip,
        );
        match folded {
            Ok(Folded::Paused(input)) => {
                self.deferred.put_back(held);
                Ok(Some(Folded::Paused(input)))
            }
            Ok(folded) => {
                self.deferred.folded(at);
                if let Folded::In { txid, new: true } = folded {
                    self.deferred.wake(&txid);
                }
                Ok(Some(folded))
            }
            Err(stop) => {
                self.deferred.put_back(held);
                Err(stop)
            }
        }
    }
}

/// The reader's side: one released transaction per step.
impl Judge {
    /// Folds in the earliest held transaction that waits on nothing
    /// (bsv-rs#240), its scripts run under `spent` from the input a paused
    /// reading reached in it, else from its input 0: `None` when none waits on
    /// nothing, `Some(Ok(true))` a pause, which `resume_at` then names. `read`
    /// is the position of the last element read, which an index decline names.
    pub(super) fn release_next(
        &mut self,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &mut Evaluation,
        tip: Option<ChainTip>,
        read: u64,
    ) -> Option<Result<bool, Stop>> {
        let (at, txid) = self.index.deferred.next_ready()?;
        evaluation.index.element = read;
        let from = match self.resume_at {
            Some(p) if p.offset == at && p.txid == txid => {
                self.resume_at = None;
                p.input
            }
            _ => 0,
        };
        Some(match self.index.release_one(from, spent, evaluation, tip) {
            Ok(Some(Folded::Paused(input))) => {
                self.resume_at = Some(Pending {
                    offset: at,
                    txid,
                    input,
                });
                Ok(true)
            }
            // Folded in: the caller's index bound, the released transaction
            // named at its own offset (#91).
            Ok(_) => self
                .index
                .within_index(evaluation.index, at)
                .map(|()| false),
            // Declined before its fold: it stays held, and a cursor resumes it
            // from the input a pause reached.
            Err(stop @ Stop::ReaderDeclined(_)) => {
                if from > 0 {
                    self.resume_at = Some(Pending {
                        offset: at,
                        txid,
                        input: from,
                    });
                }
                Err(stop)
            }
            Err(stop) => Err(stop),
        })
    }
}

/// The asynchronous reader's side: every released transaction at once.
impl AsyncStreamVerifier {
    /// Folds in every held transaction that waits on nothing (bsv-rs#240),
    /// in wire order, with the mining tip asked once: this reader has no
    /// step budget.
    pub(super) async fn release_all(
        &mut self,
        tracker: &dyn ChainTracker,
    ) -> Result<Option<Verdict>, AsyncVerifyError> {
        if !self.judge.index.deferred.has_ready() {
            return Ok(None);
        }
        let tip = if self.judge.index.check_spends {
            tracker
                .mining_tip()
                .await
                .map_err(AsyncVerifyError::Headers)?
        } else {
            None
        };
        let read = self.decoder.elements_read().saturating_sub(1);
        while let Some(released) =
            self.judge
                .release_next(&mut || false, &mut self.evaluation, tip, read)
        {
            if let Err(stop) = released {
                return Ok(Some(stop.into()));
            }
        }
        Ok(None)
    }
}

/// The held entries in a cursor (BSC4, after the outputs named): their
/// count, then by offset each one's offset, txid, wire length and inputs
/// (offset, outpoint, sequence), and a byte saying whether its spends
/// follow (version, lock time, each unlocking script, the outputs: offset,
/// value, locking script).
pub(super) fn write_held(w: &mut Writer, deferred: &Deferred) {
    w.write_var_int(deferred.held.len() as u64);
    for tx in deferred.held.values() {
        w.write_u64_le(tx.offset);
        w.write_bytes(&tx.txid);
        w.write_var_int(tx.wire_len);
        w.write_var_int(tx.inputs.len() as u64);
        for input in &tx.inputs {
            w.write_u64_le(input.at);
            w.write_bytes(&input.prev);
            w.write_u32_le(input.vout);
            w.write_u32_le(input.sequence);
        }
        match &tx.spends {
            None => {
                w.write_u8(0);
            }
            Some(spends) => {
                w.write_u8(1);
                w.write_u32_le(spends.version);
                w.write_u32_le(spends.lock_time);
                for script in &spends.unlocking {
                    w.write_var_bytes(script);
                }
                w.write_var_int(spends.outputs.len() as u64);
                for output in &spends.outputs {
                    w.write_u64_le(output.at);
                    w.write_u64_le(output.satoshis);
                    w.write_var_bytes(&output.script);
                }
            }
        }
    }
}

/// A count of at least one item of at least `min` bytes each, bounded by
/// the bytes left.
fn count(r: &mut Reader<'_>, min: usize) -> Result<usize, &'static str> {
    let n = r.read_var_int().map_err(|_| "bytes cut short")?;
    let n = crate::primitives::to_index(n).map_err(|_| "a count past the bytes")?;
    if n == 0 {
        return Err("an empty list");
    }
    if n > r.remaining() / min {
        return Err("a count past the bytes");
    }
    Ok(n)
}

/// A BSC4 cursor's held entries into `index`'s deferred set, each held on
/// the txids of `known` it does not hold (`pos` the frame's: every entry was
/// read before it). `Err` names what is not a cursor.
pub(super) fn read_held(
    r: &mut Reader<'_>,
    deferred: &mut Deferred,
    spends: bool,
    pos: u64,
    known: impl Fn(&Hash32) -> bool,
) -> Result<(), &'static str> {
    let n = count(r, 8 + 32 + 1 + 1 + 48 + 1)?;
    let mut previous: Option<u64> = None;
    for _ in 0..n {
        let offset = r.read_u64_le().map_err(underflow)?;
        if previous.is_some_and(|p| p >= offset) {
            return Err("held transactions out of order");
        }
        if offset >= pos {
            return Err("a held transaction after its frame");
        }
        previous = Some(offset);
        let txid = hash(r)?;
        let wire_len = r.read_var_int().map_err(underflow)?;
        if offset.checked_add(wire_len).is_none_or(|end| end > pos) {
            return Err("a held transaction past its frame");
        }
        let (n_inputs, inputs) = read_held_inputs(r)?;
        let held_spends = read_held_spends(r, spends, n_inputs)?;
        let missing: SeededHashSet<Hash32> = inputs
            .iter()
            .map(|input| input.prev)
            .filter(|prev| !known(prev))
            .collect();
        // One that waits on nothing was released by the step that took the
        // cursor and is folded in, one per step, before the next element.
        deferred.hold(
            HeldTx {
                offset,
                txid,
                wire_len,
                inputs: inputs.into(),
                spends: held_spends,
            },
            &missing,
        );
    }
    Ok(())
}

/// The refusal of a held set the bytes end inside.
fn underflow(_: crate::Error) -> &'static str {
    "bytes cut short"
}

/// A 32-byte hash of the held set.
fn hash(r: &mut Reader<'_>) -> Result<Hash32, &'static str> {
    let mut h = [0u8; 32];
    h.copy_from_slice(r.read_bytes(32).map_err(underflow)?);
    Ok(h)
}

/// A held transaction's inputs, with their count.
fn read_held_inputs(r: &mut Reader<'_>) -> Result<(usize, Vec<HeldInput>), &'static str> {
    let n_inputs = count(r, 48)?;
    let mut inputs = Vec::with_capacity(bounded_capacity(n_inputs, r.remaining(), 48));
    for _ in 0..n_inputs {
        inputs.push(HeldInput {
            at: r.read_u64_le().map_err(underflow)?,
            prev: hash(r)?,
            vout: r.read_u32_le().map_err(underflow)?,
            sequence: r.read_u32_le().map_err(underflow)?,
        });
    }
    Ok((n_inputs, inputs))
}

/// What a held transaction keeps for its spend checks, behind its presence byte: present
/// exactly when the index checks spends.
fn read_held_spends(
    r: &mut Reader<'_>,
    spends: bool,
    n_inputs: usize,
) -> Result<Option<Box<HeldSpends>>, &'static str> {
    let held_spends = match r.read_u8().map_err(underflow)? {
        0 if !spends => None,
        1 if spends => {
            let version = r.read_u32_le().map_err(underflow)?;
            let lock_time = r.read_u32_le().map_err(underflow)?;
            let mut unlocking = Vec::with_capacity(bounded_capacity(n_inputs, r.remaining(), 1));
            for _ in 0..n_inputs {
                unlocking.push(r.read_counted_bytes().map_err(underflow)?.into());
            }
            let n_outputs = count(r, 17)?;
            let mut outputs = Vec::with_capacity(bounded_capacity(n_outputs, r.remaining(), 17));
            let mut total = 0u64;
            for _ in 0..n_outputs {
                let at = r.read_u64_le().map_err(underflow)?;
                let satoshis = r.read_u64_le().map_err(underflow)?;
                // The fold's sums hold under MoneyRange, as the decoder
                // checked it of the bytes this entry was held from.
                if satoshis > MAX_MONEY || satoshis > MAX_MONEY - total {
                    return Err("an output value outside MoneyRange");
                }
                total += satoshis;
                let script = r.read_counted_bytes().map_err(underflow)?.into();
                outputs.push(HeldOutput {
                    at,
                    satoshis,
                    script,
                });
            }
            Some(Box::new(HeldSpends {
                version,
                lock_time,
                unlocking: unlocking.into(),
                outputs: outputs.into(),
            }))
        }
        _ => return Err("a held transaction's spends byte"),
    };
    Ok(held_spends)
}

#[cfg(test)]
#[path = "deferred_width_1650_tests.rs"]
mod width_1650_tests;

//! What the stream holds for a parent it has not read yet (bsv-rs#240): each
//! transaction held by its index entry ([`HeldTx`]), never its raw bytes,
//! the set of them under no bound ([`Deferred`]), and the entries written to
//! and read from a cursor
//! ([`write_held`](super::held_cursor::write_held),
//! [`read_held`](super::held_cursor::read_held)).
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

use crate::transaction::chain_tracker::ChainTracker;

use super::door::{Boxed, Ledger, One, Ordered, OrderedSet, Over, Owns, Set, Table};
use super::held::Waiters;
use super::index_bound::{declined, naming, IndexBound};
use super::{
    AsyncStreamVerifier, AsyncVerifyError, BeefIndex, ChainTip, Evaluation, Folded, Hash32, Judge,
    Pending, RawProof, Stop, TxBody, Verdict,
};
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
    pub(super) script: Boxed<u8>,
}

/// What the scripts of a held transaction need: kept only by an index that
/// checks spends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldSpends {
    pub(super) version: u32,
    pub(super) lock_time: u32,
    /// Each input's unlocking script, in input order.
    pub(super) unlocking: Boxed<Boxed<u8>>,
    pub(super) outputs: Boxed<HeldOutput>,
}

/// An unproven transaction read ahead of a parent, by its index entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeldTx {
    pub(super) offset: u64,
    pub(super) txid: Hash32,
    /// The bytes it took on the wire (the work it is charged when folded).
    pub(super) wire_len: u64,
    pub(super) inputs: Boxed<HeldInput>,
    pub(super) spends: Option<One<HeldSpends>>,
    /// The distinct txids its inputs name that the index does not hold yet:
    /// it is ready at none. Set when it is held.
    missing: usize,
}

impl HeldTx {
    /// The bytes it holds by its fields, the figure of
    /// [`BeefIndex::deferred`]: 56 for its offset, txid, wire length and the
    /// held set's key, 48 per input, and with spends 8 for the version and
    /// lock time, each unlocking script, 16 per output and each locking
    /// script.
    pub(super) fn held_bytes(&self) -> u64 {
        let mut bytes = 56 + 48 * self.inputs.len() as u64;
        if let Some(spends) = &self.spends {
            bytes += 8;
            bytes += spends.unlocking.iter().map(|s| s.len() as u64).sum::<u64>();
            bytes += spends
                .outputs
                .iter()
                .map(|o| 16 + o.script.len() as u64)
                .sum::<u64>();
        }
        bytes
    }

    /// The entry of `body`, its raw bytes dropped: the scripts and outputs
    /// copied out when `spends`, each part asked of the door (#91): past the
    /// limit, what was built is given back and nothing is held.
    pub(super) fn of(
        ledger: &mut Ledger,
        offset: u64,
        txid: Hash32,
        body: &TxBody,
        spends: bool,
    ) -> Result<Self, Over> {
        let inputs = Boxed::build(
            ledger,
            body.inputs.len(),
            body.inputs.iter().map(|i| HeldInput {
                at: i.at,
                prev: i.prev,
                vout: i.vout,
                sequence: i.sequence,
            }),
        )?;
        let spends = if spends {
            match held_spends(ledger, body) {
                Ok(spends) => Some(spends),
                Err(over) => {
                    ledger.release(inputs);
                    return Err(over);
                }
            }
        } else {
            None
        };
        Ok(Self::read_back(
            offset,
            txid,
            body.raw.len() as u64,
            inputs,
            spends,
        ))
    }

    /// An entry from its fields, as a cursor carries them: held on no txid yet.
    pub(super) fn read_back(
        offset: u64,
        txid: Hash32,
        wire_len: u64,
        inputs: Boxed<HeldInput>,
        spends: Option<One<HeldSpends>>,
    ) -> Self {
        Self {
            offset,
            txid,
            wire_len,
            inputs,
            spends,
            missing: 0,
        }
    }
}

/// What the scripts of `body` will need once its parents are in, built
/// through the door: past the limit, what was built is given back.
fn held_spends(ledger: &mut Ledger, body: &TxBody) -> Result<One<HeldSpends>, Over> {
    let unlocking = Boxed::try_build(ledger, body.inputs.len(), |ledger, i| {
        let script = body
            .inputs
            .get(i)
            .map_or(&[][..], |input| script_in(&body.raw, &input.script));
        Boxed::of(ledger, script)
    })?;
    let outputs = Boxed::try_build(ledger, body.outputs.len(), |ledger, i| {
        let output = body.outputs.get(i);
        let script = output.map_or(&[][..], |o| script_in(&body.raw, &o.script));
        Ok(HeldOutput {
            at: output.map_or(0, |o| o.at),
            satoshis: output.map_or(0, |o| o.satoshis),
            script: Boxed::of(ledger, script)?,
        })
    });
    let outputs = match outputs {
        Ok(outputs) => outputs,
        Err(over) => {
            ledger.release(unlocking);
            return Err(over);
        }
    };
    let spends = HeldSpends {
        version: body.version,
        lock_time: body.lock_time,
        unlocking,
        outputs,
    };
    One::build(ledger, spends)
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

/// The unproven transactions read ahead of a parent (bsv-rs#240): each
/// held by its entry ([`HeldTx`]) until every txid its inputs name is in the
/// index, then ready, and folded in one per step, in wire order. A BEEF in
/// BRC-62's order (parents before children) holds none; under an index bound
/// the table of waits gives its room back ([`give_room_back`](Self::give_room_back), #91).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Deferred {
    /// The transactions held, by stream offset, each with the count of the
    /// txids it still waits on.
    pub(super) held: Ordered<u64, HeldTx>,
    /// For each txid waited on, the offsets of the transactions waiting.
    waiting: Table<Hash32, Waiters>,
    /// The held transactions that wait on nothing, by offset.
    ready: OrderedSet<u64>,
    /// The bytes the held entries hold by their fields, one taken out to be
    /// folded no longer counted here ([`BeefIndex::deferred`]).
    pub(super) bytes: u64,
}

impl Deferred {
    /// Holds `tx` until each txid of `missing` is in the index (ready at
    /// once when there is none), each table asked of the door (#91): past
    /// the limit, every wait it put is taken out again and `tx` is handed
    /// back, so nothing is held.
    pub(super) fn hold(
        &mut self,
        ledger: &mut Ledger,
        mut tx: HeldTx,
        missing: &Set<Hash32>,
    ) -> Result<(), (Over, HeldTx)> {
        let at = tx.offset;
        let waits = self.wait_on(ledger, at, missing);
        let put = waits.and_then(|()| {
            if missing.is_empty() {
                self.ready.put(ledger, at).map(drop)
            } else {
                Ok(())
            }
        });
        if let Err(over) = put {
            self.unwait(ledger, at, missing);
            return Err((over, tx));
        }
        tx.missing = missing.len();
        let owned = tx.held_bytes();
        if let Err((over, tx)) = self.held.insert_or_back(ledger, at, tx) {
            self.unwait(ledger, at, missing);
            if missing.is_empty() {
                self.ready.remove(ledger, &at);
            }
            return Err((over, tx));
        }
        self.bytes += owned;
        Ok(())
    }

    /// `at` put on the list of waits of each txid of `missing`, the table's
    /// room for the txids new to it asked for first.
    fn wait_on(&mut self, ledger: &mut Ledger, at: u64, missing: &Set<Hash32>) -> Result<(), Over> {
        let new = missing
            .iter()
            .filter(|t| !self.waiting.contains_key(*t))
            .count();
        self.waiting.reserve(ledger, new)?;
        for txid in missing {
            if let Some(list) = self.waiting.get_mut(txid) {
                list.put(ledger, at)?;
            } else {
                let mut list = Waiters::new();
                list.put(ledger, at)?;
                self.waiting.put(ledger, *txid, list)?;
            }
        }
        Ok(())
    }

    /// The waits [`wait_on`](Self::wait_on) put for `at` taken out: each list
    /// whose last offset is `at` gives it back, and a list left empty goes.
    fn unwait(&mut self, ledger: &mut Ledger, at: u64, missing: &Set<Hash32>) {
        for txid in missing {
            let Some(list) = self.waiting.get_mut(txid) else {
                continue;
            };
            if list.last() == Some(&at) {
                list.pop();
            }
            if list.is_empty() {
                ledger.release(self.waiting.remove(txid));
            }
        }
    }

    /// What the wake of the transactions held on `txid` may add: a place in
    /// the ready set for each, judged with the fold that wakes them.
    pub(super) fn wake_cost(&self, txid: &Hash32) -> u64 {
        let woken = self.waiting.get(txid).map_or(0, |list| list.len());
        self.ready.room_for(woken)
    }

    /// `txid` is in the index: each transaction it was the last wait of is
    /// ready, its place judged with the fold ([`wake_cost`](Self::wake_cost)).
    pub(super) fn wake(&mut self, ledger: &mut Ledger, txid: &Hash32) {
        let Some(waiters) = self.waiting.remove(txid) else {
            return;
        };
        for at in waiters.iter() {
            if let Some(tx) = self.held.get_mut(at) {
                tx.missing -= 1;
                if tx.missing == 0 {
                    self.ready.admit(ledger, *at);
                }
            }
        }
        ledger.release(waiters);
    }

    /// `txid` is in the index: its waiters woken, the room given back under
    /// `limit`.
    pub(super) fn woken(&mut self, ledger: &mut Ledger, txid: &Hash32, limit: Option<u64>) {
        self.wake(ledger, txid);
        if limit.is_some() {
            self.give_room_back(ledger);
        }
    }

    /// Under an index bound alone (#91), the table of waits keeps room for
    /// twice its length: it shrinks only when that fits in half its buckets
    /// (a length at most a quarter of its room), and to half, so holds and
    /// wakes in turn stay linear; a shrink whose old and new rooms together do
    /// not fit is not made. Reads the length alone; none at 0.
    pub(super) fn give_room_back(&mut self, ledger: &mut Ledger) {
        self.waiting
            .shrink_to(ledger, self.waiting.len().saturating_mul(2));
    }

    /// What the held entries hold by their fields, and the bytes of the three collections
    /// read afresh, for the tests.
    #[cfg(test)]
    pub(super) fn bytes_walked(&self) -> (u64, u64) {
        use super::door::door_tests::Walked;
        let owned = self.held.values().map(HeldTx::held_bytes).sum();
        let walked = self.held.walked() + self.waiting.walked() + self.ready.walked();
        (owned, walked)
    }

    /// The waits and the ready set against a walk of the held entries, for
    /// the tests: each entry waits on each txid of its inputs `known` does
    /// not hold, once, and is ready when it waits on none.
    #[cfg(test)]
    pub(super) fn waits_walked(&self, known: impl Fn(&Hash32) -> bool) -> bool {
        let mut waits = std::collections::BTreeSet::new();
        for (at, tx) in self.held.iter() {
            let own: std::collections::BTreeSet<Hash32> = tx
                .inputs
                .iter()
                .map(|input| input.prev)
                .filter(|prev| !known(prev))
                .collect();
            if own.len() != tx.missing || (own.is_empty() != self.ready.contains(at)) {
                return false;
            }
            waits.extend(own.into_iter().map(|prev| (prev, *at)));
        }
        let pairs = self
            .waiting
            .iter()
            .flat_map(|(t, ats)| ats.iter().map(|at| (*t, *at)));
        let table: Vec<(Hash32, u64)> = pairs.collect();
        table.len() == waits.len() && table.iter().all(|wait| waits.contains(wait))
    }

    /// The room of the table of waits and its length, for the tests.
    #[cfg(test)]
    pub(super) fn waits_room(&self) -> (usize, usize) {
        (self.waiting.capacity(), self.waiting.len())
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
    pub(super) fn take_ready(&mut self, ledger: &mut Ledger, at: u64) -> Option<HeldTx> {
        if !self.ready.contains(&at) {
            return None;
        }
        let tx = self.held.remove(ledger, &at)?;
        self.bytes -= tx.held_bytes();
        Some(tx)
    }

    /// A transaction taken out and not folded (a pause, a refusal): held
    /// again, still ready, in the place it left.
    pub(super) fn put_back(&mut self, ledger: &mut Ledger, tx: HeldTx) {
        self.bytes += tx.held_bytes();
        self.held.restore(ledger, tx.offset, tx);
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
    pub(super) fn folded(&mut self, ledger: &mut Ledger, at: u64) {
        self.ready.remove(ledger, &at);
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
        let _ = bound;
        if body.inputs.iter().all(|i| self.txs.contains_key(&i.prev)) {
            return Ok(false);
        }
        // The txids it waits on, in a work set of room for its inputs, then
        // its entry and its waits, each asked of the door (#91): a decline
        // holds nothing and gives back what was built.
        let missing = {
            let Self { ledger, txs, .. } = &mut *self;
            let mut missing =
                Set::with_room(ledger, body.inputs.len()).map_err(|o| declined(offset, o))?;
            for prev in body.inputs.iter().map(|input| input.prev) {
                if !txs.contains_key(&prev) {
                    // Within the room asked for: never past it.
                    if let Err(over) = missing.put(ledger, prev) {
                        ledger.release(missing);
                        return Err(declined(offset, over));
                    }
                }
            }
            missing
        };
        let spends = self.check_spends;
        let held = HeldTx::of(&mut self.ledger, offset, *txid, body, spends).and_then(|held| {
            self.deferred
                .hold(&mut self.ledger, held, &missing)
                .map_err(|(over, held)| {
                    self.ledger.release(held);
                    over
                })
        });
        self.ledger.release(missing);
        held.map_err(|over| declined(offset, over))?;
        // A held transaction is unproven (it has no bump index and waits on a
        // parent), so the verifier's fold decision for it is "no proof
        // vouches".
        self.note_raw(
            txid,
            offset,
            body.raw.len() as u64,
            RawProof::Recorded(None),
        );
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
        let Some(held) = self.deferred.take_ready(&mut self.ledger, at) else {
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
                self.deferred.put_back(&mut self.ledger, held);
                Ok(Some(Folded::Paused(input)))
            }
            Ok(folded) => {
                self.deferred.folded(&mut self.ledger, at);
                self.ledger.release(held);
                if let Folded::In { txid, new: true } = folded {
                    let limit = evaluation.index.limit;
                    self.deferred.woken(&mut self.ledger, &txid, limit);
                }
                Ok(Some(folded))
            }
            Err(stop) => {
                self.deferred.put_back(&mut self.ledger, held);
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
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
        read: u64,
    ) -> Option<Result<bool, Stop>> {
        let (at, txid) = self.index.deferred.next_ready()?;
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
            Ok(_) => Ok(false),
            // Declined before its fold (#91): it stays held, and a cursor
            // resumes it from the input a pause reached.
            Err(stop @ Stop::ReaderDeclined(_)) => {
                if from > 0 {
                    self.resume_at = Some(Pending {
                        offset: at,
                        txid,
                        input: from,
                    });
                }
                Err(naming(stop, read))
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
                .release_next(&mut || false, &self.evaluation, tip, read)
        {
            if let Err(stop) = released {
                return Ok(Some(stop.into()));
            }
        }
        Ok(None)
    }
}

// What a held entry's values own, each counted where it was built (#91).
impl Owns for HeldInput {}

impl Owns for HeldOutput {
    fn owned(&self) -> u64 {
        self.script.owned()
    }
}

impl Owns for HeldSpends {
    fn owned(&self) -> u64 {
        self.unlocking.owned().saturating_add(self.outputs.owned())
    }
}

impl Owns for HeldTx {
    fn owned(&self) -> u64 {
        self.inputs.owned().saturating_add(self.spends.owned())
    }
}

#[cfg(test)]
#[path = "deferred_width_1650_tests.rs"]
mod width_1650_tests;

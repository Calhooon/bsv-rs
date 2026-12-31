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

use super::door::{Boxed, Cost, Hashed, Ledger, One, Ordered, OrderedSet, Over, Taken};
use super::held::Waiters;
use super::index_bound::{declined, naming};
use super::{
    AsyncStreamVerifier, AsyncVerifyError, BeefIndex, ChainTip, Element, Evaluation, Folded,
    Hash32, Judge, Pending, RawProof, Stop, TxBody, Verdict,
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
    pub(super) missing: usize,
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

/// The txids of `missing`, sorted, each once: those of a transaction's inputs
/// (`inputs` of them) that the index does not hold. The work list has room for
/// every input, leased of the door (#91), and the caller gives it back
/// ([`Ledger::end_lease`]). A hold reads its waits in this order, so every
/// figure it counts is the same whatever the process's hash seed.
pub(super) fn missing_of(
    ledger: &mut Ledger,
    inputs: usize,
    missing: impl Iterator<Item = Hash32>,
) -> Result<Vec<Hash32>, Over> {
    let mut waits: Vec<Hash32> = ledger.lease(inputs)?;
    waits.extend(missing);
    waits.sort_unstable();
    waits.dedup();
    Ok(waits)
}

/// The fields of an unproven transaction the fold reads after the inputs
/// resolve: a transaction read in order ([`TxBody`]) or one released from
/// the held set ([`HeldTx`]), so both run through one fold.
pub(super) trait TxFields: Send + Sync {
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

// A `#[cfg(test)]` count of the held offsets the earliest-spender probe
// ([`Deferred::earliest_spender_of`]) consults. The read path pays nothing
// for it off `cfg(test)` (`note_spender_probe` is then a no-op). A test
// module reads it to pin that the probe consults a bounded number of offsets
// per call, so a stream's probe work stays linear in its elements.
#[cfg(test)]
thread_local! {
    static SPENDER_PROBE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Clears the earliest-spender probe count; a test calls it before a read.
#[cfg(test)]
pub(super) fn reset_spender_probe() {
    SPENDER_PROBE.with(|c| c.set(0));
}

/// The earliest-spender probe count since the last reset.
#[cfg(test)]
pub(super) fn spender_probe() -> u64 {
    SPENDER_PROBE.with(std::cell::Cell::get)
}

/// Adds `k` to the earliest-spender probe count ([`SPENDER_PROBE`]).
#[cfg(test)]
fn note_spender_probe(k: u64) {
    SPENDER_PROBE.with(|c| c.set(c.get().saturating_add(k)));
}

/// Off `cfg(test)` the count is not kept, so this is a no-op the reader drops.
#[cfg(not(test))]
fn note_spender_probe(_k: u64) {}

/// The unproven transactions read ahead of a parent (bsv-rs#240): each
/// held by its entry ([`HeldTx`]) until every txid its inputs name is in the
/// index, then ready, and folded in one per step, in wire order. A BEEF in
/// BRC-62's order (parents before children) holds none. Each of its three
/// collections (the table of waits hashed, the other two ordered) is counted
/// from its length alone (#91): a set read back from a cursor's bytes
/// counts what the set it was written from counted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Deferred {
    /// The transactions held, by stream offset, each with the count of the
    /// txids it still waits on.
    pub(super) held: Ordered<u64, HeldTx>,
    /// For each txid waited on, the transactions waiting and the least of
    /// their offsets ([`Waiters`]).
    waiting: Hashed<Hash32, Waiters>,
    /// The held transactions that wait on nothing, by offset.
    ready: OrderedSet<u64>,
    /// The bytes the held entries hold by their fields, one taken out to be
    /// folded no longer counted here ([`BeefIndex::deferred`]).
    pub(super) bytes: u64,
}

impl Deferred {
    /// Holds `tx` until each txid of `missing` ([`missing_of`]) is in the
    /// index, ready at once when there is none. What its waits, its place and
    /// its place in the ready set cost is judged as a whole before any is
    /// made (#91): past the limit nothing changes and `tx` is handed back.
    pub(super) fn hold(
        &mut self,
        ledger: &mut Ledger,
        mut tx: HeldTx,
        missing: &[Hash32],
    ) -> Result<(), (Over, HeldTx)> {
        let at = tx.offset;
        if ledger.limited() {
            // In the order they are made: each wait, then its place in the
            // ready set and its own place.
            let (mut new, mut cost) = (0, Cost::default());
            for txid in missing {
                let wait = if let Some(list) = self.waiting.get(txid) {
                    list.cost()
                } else {
                    new += 1;
                    let place = self.waiting.cost_after(new - 1, 1);
                    Waiters::new().cost().then(place)
                };
                cost = cost.then(wait);
            }
            if missing.is_empty() {
                cost = cost.then(self.ready.cost(1));
            }
            if let Err(over) = ledger.judge_cost(cost.then(self.held.cost(1))) {
                return Err((over, tx));
            }
        }
        // Judged above: nothing past it is asked.
        let made = self.wait_on(ledger, at, missing).and_then(|()| {
            if missing.is_empty() {
                self.ready.put(ledger, at).map(drop)
            } else {
                Ok(())
            }
        });
        if let Err(over) = made {
            return Err((over, tx));
        }
        tx.missing = missing.len();
        let owned = tx.held_bytes();
        let replaced = self.held.insert_or_back(ledger, at, tx)?;
        self.bytes += owned;
        if let Some(old) = replaced {
            self.bytes -= old.held_bytes();
            ledger.release(old);
        }
        Ok(())
    }

    /// `at` put on the list of waits of each txid of `missing`, one search of
    /// the table of waits a txid.
    fn wait_on(&mut self, ledger: &mut Ledger, at: u64, missing: &[Hash32]) -> Result<(), Over> {
        for txid in missing {
            let list = self.waiting.get_or_put(ledger, *txid, Waiters::new)?;
            if let Err(over) = list.put(ledger, at) {
                // A list made for this wait and left empty is let go.
                if list.offsets().is_empty() {
                    let empty = self.waiting.remove(ledger, txid);
                    ledger.release(empty);
                }
                return Err(over);
            }
        }
        Ok(())
    }

    /// What the wake of the transactions held on `txid` costs: a place in
    /// the ready set for each it is the last wait of, judged with the fold
    /// that wakes them before it changes anything. None where nothing is
    /// held.
    pub(super) fn wake_cost(&self, txid: &Hash32) -> Cost {
        if self.waiting.is_empty() {
            return Cost::default();
        }
        let Some(list) = self.waiting.get(txid) else {
            return Cost::default();
        };
        // An offset two were held at waits here once for each, side by side:
        // readied at the place that takes its last wait.
        let mut run = (0, 0);
        let readied = |at: &&u64| {
            run = (**at, if run.0 == **at { run.1 + 1 } else { 1 });
            self.held.get(at).is_some_and(|tx| tx.missing == run.1)
        };
        self.ready
            .cost(list.offsets().iter().filter(readied).count())
    }

    /// `txid` is in the index: each transaction it was the last wait of is
    /// ready, each place asked of the door, which the fold that wakes them
    /// judged with its own ([`wake_cost`](Self::wake_cost)). The waits are
    /// taken out by one search of the table, their place still counted, and
    /// let go once the places in the ready set are made: the order its cost
    /// was judged in.
    pub(super) fn wake(&mut self, ledger: &mut Ledger, txid: &Hash32) -> Result<(), Over> {
        if self.waiting.is_empty() {
            return Ok(());
        }
        let Some(waiters) = self.waiting.take(txid) else {
            return Ok(());
        };
        let mut woke = Ok(());
        for at in waiters.offsets() {
            if let Some(tx) = self.held.get_mut(at) {
                // `None`: ready already, a second held at one offset, which waits
                // here twice (offsets saturate; the public fold's are its caller's).
                let left = tx.missing.checked_sub(1);
                tx.missing = left.unwrap_or(0);
                if left == Some(0) && woke.is_ok() {
                    woke = self.ready.put(ledger, *at).map(drop);
                }
            }
        }
        self.waiting.let_go(ledger);
        ledger.release(waiters);
        woke
    }

    /// The held entries' own bytes, and the three collections' read afresh.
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
            .flat_map(|(t, ats)| ats.offsets().iter().map(|at| (*t, *at)));
        let table: Vec<(Hash32, u64)> = pairs.collect();
        table.len() == waits.len() && table.iter().all(|wait| waits.contains(wait))
    }

    /// The txids waited on, for the tests.
    #[cfg(test)]
    pub(super) fn waits_len(&self) -> usize {
        self.waiting.len()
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

    /// The earliest ready transaction on the wire, taken out to be folded,
    /// its place still counted and itself still ready.
    pub(super) fn take_ready(&mut self) -> Option<Taken<u64, HeldTx>> {
        let taken = self.held.take(self.ready.first()?)?;
        self.bytes -= taken.value.held_bytes();
        Some(taken)
    }

    /// A transaction taken out and not folded (a pause, a refusal, a
    /// decline): held again, still ready, in the place it left, which was
    /// counted all along.
    pub(super) fn put_back(&mut self, taken: Taken<u64, HeldTx>) {
        self.bytes += taken.value.held_bytes();
        self.held.put_back(taken);
    }

    /// The transaction taken out at `at` was folded in: its place and its
    /// place in the ready set given back.
    pub(super) fn folded(&mut self, ledger: &mut Ledger, taken: Taken<u64, HeldTx>) -> HeldTx {
        self.ready.remove(ledger, &taken.value.offset);
        self.held.settle(ledger, taken)
    }

    /// The earliest held transaction on the wire and its earliest input that
    /// names a txid `known` does not hold (its offset and that txid), or the
    /// transaction's offset and zeros; when nothing is held, a held
    /// transaction whose parent was never carried ([`parent_never_carried`](Self::parent_never_carried)):
    /// what the end refuses.
    pub(super) fn unresolved(&self, known: impl Fn(&Hash32) -> bool) -> Option<(u64, Hash32)> {
        let Some(held) = self.held.values().next() else {
            return self.parent_never_carried();
        };
        let input = held.inputs.iter().find(|input| !known(&input.prev));
        Some(input.map_or((held.offset, [0u8; 32]), |i| (i.at, i.prev)))
    }

    /// A parent still waited on, with the earliest offset of a transaction
    /// that named it, when nothing is held: [`unresolved`](Self::unresolved)
    /// returns it once its held scan comes up empty. `waiting` records every
    /// (parent, held) edge and is cleared only when the parent is folded in, so
    /// a surviving edge at end-of-stream named a transaction the stream never
    /// carried (#1807). The earliest by offset, the parent's txid next, so the
    /// answer is one whatever the map's order.
    pub(super) fn parent_never_carried(&self) -> Option<(u64, Hash32)> {
        self.waiting
            .iter()
            .map(|(txid, waiters)| (waiters.earliest(), *txid))
            .min()
    }

    /// The earliest held transaction in wire order whose inputs name `parent`
    /// (bsv-rs#1296): its txid, or `None` when nothing held spends `parent`.
    /// Read before a parent's arrival wakes its waiters, so a reader can tell
    /// whether the bundle's last-written transaction is spent without keeping
    /// one source id per input. A held transaction is unproven, so a proven
    /// entry never appears here.
    pub(super) fn earliest_spender_of(&self, parent: &Hash32) -> Option<Hash32> {
        // The least waiting offset is kept in step with the list ([`Waiters`]),
        // so this reads it rather than deriving the minimum from the list on
        // each call (bsv-rs#1793).
        let at = self.waiting.get(parent)?.earliest();
        note_spender_probe(1);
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
    ) -> Result<bool, Stop> {
        // Each input is looked up once: the ones ahead of the earliest
        // missing are in.
        let mut unread = (body.inputs.iter().map(|input| input.prev))
            .filter(|prev| !self.txs.contains_key(prev));
        let Some(earliest) = unread.next() else {
            return Ok(false);
        };
        // The txids it waits on ([`missing_of`]), then its entry and its
        // waits, each asked of the door (#91): a decline holds nothing and
        // gives back what was built.
        let unread = std::iter::once(earliest).chain(unread);
        let missing = missing_of(&mut self.ledger, body.inputs.len(), unread)
            .map_err(|o| declined(offset, o))?;
        let spends = self.check_spends;
        let held = HeldTx::of(&mut self.ledger, offset, *txid, body, spends).and_then(|held| {
            self.deferred
                .hold(&mut self.ledger, held, &missing)
                .map_err(|(over, held)| {
                    self.ledger.release(held);
                    over
                })
        });
        self.ledger.end_lease(missing);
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
    pub(super) fn release_one<const SPENDS: bool>(
        &mut self,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Option<Folded>, Stop> {
        let Some(taken) = self.deferred.take_ready() else {
            return Ok(None);
        };
        let held = &taken.value;
        let folded = self.fold_tx::<_, SPENDS>(
            held.offset,
            &held.txid,
            None,
            false,
            held,
            from,
            spent,
            evaluation,
            tip,
        );
        match folded {
            Ok(Folded::Paused(input)) => {
                self.deferred.put_back(taken);
                Ok(Some(Folded::Paused(input)))
            }
            Ok(folded) => {
                let held = self.deferred.folded(&mut self.ledger, taken);
                self.ledger.release(held);
                Ok(Some(folded))
            }
            Err(stop) => {
                self.deferred.put_back(taken);
                Err(stop)
            }
        }
    }

    /// A transaction or a txid-only entry, and every held one it releases, folded into a
    /// structure-only index with no spend check compiled in: what a program that only reads
    /// a BEEF links.
    pub(crate) fn fold_structure(&mut self, element: &Element) -> Result<(), Stop> {
        debug_assert!(!self.check_spends, "an index that checks spends");
        let evaluation = Evaluation::NONE;
        self.fold_one::<false>(element, 0, &mut || false, &evaluation, None)?;
        while self
            .release_one::<false>(0, &mut || false, &evaluation, None)?
            .is_some()
        {}
        Ok(())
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
        let named = self.resume_at.filter(|p| p.offset == at && p.txid == txid);
        if named.is_some() {
            self.resume_at = None;
        }
        let from = named.map_or(0, |p| p.input);
        let released = self.index.release_one::<true>(from, spent, evaluation, tip);
        Some(match released {
            Ok(Some(Folded::Paused(input))) => {
                self.resume_at = Some(Pending {
                    offset: at,
                    txid,
                    input,
                });
                Ok(true)
            }
            Ok(_) => Ok(false),
            // Declined before its fold (#91): it stays held, and the pending
            // that named it is given back, so a cursor stands as it stood.
            Err(stop @ Stop::ReaderDeclined(_)) => {
                self.resume_at = self.resume_at.or(named);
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

#[cfg(test)]
#[path = "deferred_width_1650_tests.rs"]
mod width_1650_tests;

#[cfg(test)]
#[path = "deferred_spender_probe_1793_tests.rs"]
mod spender_probe_1793_tests;

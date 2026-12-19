//! `impl BeefIndex`: the constructors, the sizes and the folds, moved unchanged from `beef_stream.rs` (#1187).

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::saturating_usize;
use crate::transaction::proof_ambiguity::{
    classify_proof_claim, is_ambiguous_merkle_leaf, ProofClaim,
};

use super::budget::WorkSpent;
use super::content::is_coinbase;
use super::cursor_tip::{RawEntry, RawProof};
use super::deferred::{scripts_lie_inside, Deferred, TxFields};
use super::door::{Boxed, Cost, Ledger, List, Over, Owns, Set, Table};
use super::evaluation::Evaluation;
use super::held::Held;
use super::index_bound::{declined, IndexBound};
use super::spends::{refuse_non_final, refuse_p2sh_output, sighash_bytes};
use super::{
    check_transaction, live_of, BeefIndex, ChainTip, Element, Folded, Hash32, Headers, Reason,
    Referenced, Refusal, Retained, Stop, TxEntry,
};

/// A transaction's unspent outputs by index, as its entry holds them.
type RetainedOutputs = Option<Boxed<Option<Retained>>>;

impl BeefIndex {
    /// An empty index that checks spends.
    #[must_use]
    pub fn new() -> Self {
        Self::with_spend_checks(true)
    }

    /// An empty index for the BEEF's structure alone: the Lean's validity.
    #[must_use]
    pub fn structure_only() -> Self {
        Self::with_spend_checks(false)
    }

    pub(super) fn with_spend_checks(check_spends: bool) -> Self {
        Self {
            bumps: List::new(),
            proven: Table::default(),
            proven_again: Set::default(),
            txs: Table::default(),
            last_raw: None,
            last_raw_repeat: None,
            subject_entry: None,
            subject: None,
            atomic: false,
            inputs: 0,
            steps: 0,
            work: 0,
            script_work: WorkSpent::default(),
            check_spends,
            wanted: None,
            deferred: Deferred::default(),
            held: Held::default(),
            ledger: Ledger::default(),
        }
    }

    /// An empty index that checks spends and keeps only the outputs
    /// `referenced` names. With the set a first pass over the same stream
    /// gave, the verdict is the verdict of [`BeefIndex::new`]; with any other
    /// set an output a spend needs may be missing, which refuses the spend
    /// and never accepts one.
    pub fn retaining(referenced: Referenced) -> Self {
        let mut index = Self::with_spend_checks(true);
        index.wanted = Some(Set::adopt(&mut index.ledger, referenced.0));
        index
    }

    /// The outpoints still waited for, when a first pass named them.
    pub fn wanted_outpoints(&self) -> Option<u64> {
        self.wanted.as_ref().map(|w| w.len() as u64)
    }

    /// The elements folded in.
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Keeps what the atomic rule needs: the txids each raw transaction's
    /// inputs name, the edges of the subject's graph (0.8.1). The readers
    /// call it when a subject is known (the caller's, or the prefix's once
    /// the header is read), before the first element; a transaction folded
    /// without it carries no edges, so [`finish`](Self::finish) under a
    /// subject reaches less and refuses more, never accepts wrongly. The
    /// readers set the `subject` field beside it so a fold can tell when it IS
    /// the subject ([`Cursor::subject`](super::Cursor::subject)).
    pub fn hold_to_subject(&mut self) {
        self.atomic = true;
    }

    /// The entries the index holds: one per BUMP, one per transaction, one
    /// per (level-0 txid, BUMP) pair, and, under a subject, one per input of
    /// a raw transaction (its edge, 41 bytes or more on the wire).
    pub fn entries(&self) -> u64 {
        let tables = self.bumps.len() + self.proven.len() + self.proven_again.len();
        ((tables + self.txs.len()) as u64).saturating_add(self.held.edges())
    }

    /// The Lean's `Index.size` for this state: its index keeps a BUMP's
    /// level-0 txids twice (the BUMP's own set and the proven set) and one
    /// edge per input of every raw transaction read, a repeat's again, with
    /// or without a subject (0.8.1). So this is the BUMPs, the transactions,
    /// the (level-0 txid, BUMP) pairs, the distinct proven txids once more,
    /// and the inputs counted. The bound `memory_bounded_per_element` is
    /// stated on this number; this index keeps the edges only under a
    /// subject, and a repeat's once. The sum saturates at `u64::MAX`.
    pub fn spec_size(&self) -> u64 {
        let tables = self.bumps.len() + 2 * self.proven.len() + self.proven_again.len();
        ((tables + self.txs.len()) as u64).saturating_add(self.inputs)
    }

    /// The Lean cost model's count for the elements folded in: one unit per
    /// byte, per table operation and per hash (`Parsed.cost`). A count, for
    /// comparison with the Lean's rows; not a measurement.
    pub fn model_work(&self) -> u64 {
        self.work
    }

    /// The outputs kept for later inputs, and their script bytes.
    pub fn retained_outputs(&self) -> (u64, u64) {
        self.held.retained()
    }

    /// The transactions held for a parent not read yet (bsv-rs#240), and
    /// the bytes their index entries hold: none for a BEEF in BRC-62's order
    /// (parents before children); for one written children first, at most
    /// every unproven transaction read, by its entry (56 bytes, 48 per
    /// input, and with spends checked 8, the unlocking scripts and 16 per
    /// output with its script), until its parents are in.
    pub fn deferred(&self) -> (u64, u64) {
        (self.deferred.held.len() as u64, self.deferred.bytes)
    }

    /// The roots checked, by BUMP position: height and root (wire order).
    pub fn roots(&self) -> &[(u64, Hash32)] {
        &self.bumps
    }

    /// The bytes the index's tables have asked for and hold (#91): read from
    /// each table's room by the size of what it stores, the outputs and
    /// scripts it keeps, the transactions it holds for a parent and the
    /// tables of their waits among them; what
    /// [`StreamMemoryBudget::index_bytes`](super::StreamMemoryBudget::index_bytes)
    /// is judged against. What a fold makes (its tables' growths with their
    /// old rooms beside the new, the wake of what waits on its entry, the copy
    /// its scripts are judged on, the roots a verdict answers) is judged as a
    /// whole before any of it is made, so under that bound this figure never
    /// passes it, at rest or inside a step, and a decline changes nothing.
    /// The heap the index holds is at most 1.25 times this figure and 24 KiB.
    /// Read from a count kept at each change, never walked; a clone counts
    /// what it clones. Under a bound each table ends a step at the least room
    /// that holds it, so a cursor read back from its bytes counts what the
    /// reader it was written from counted.
    pub fn held_bytes(&self) -> u64 {
        self.ledger.held()
    }

    /// The most [`held_bytes`](Self::held_bytes) stood at since the reader's
    /// last call began (its step, its `run`), a table's old and new rooms
    /// together at a growth among it.
    pub fn held_peak_bytes(&self) -> u64 {
        self.ledger.peak()
    }

    /// BUMP `index` carries `txid` at level 0.
    pub(super) fn bump_carries(&self, index: u64, txid: &Hash32) -> bool {
        self.proven.get(txid) == Some(&index) || self.proven_again.contains(&(*txid, index))
    }

    /// Whether the source `txid` is a raw transaction of the ambiguous 64-byte
    /// length whose path was set aside (CVE-2017-12842): its era read reads no
    /// height, so a spend that follows it is judged as an unproven source's.
    /// Its txid still sits in `proven` (a BUMP carries it), so a txid-only stub
    /// of it stays proven and only the era read consults this.
    pub(super) fn source_set_aside(&self, txid: &Hash32) -> bool {
        self.txs.get(txid).is_some_and(|e| e.proof_set_aside)
    }

    /// [`fold`](Self::fold) for an element this crate's decoder yielded (the Lean's `fold`): its
    /// root, its txid and its body trusted as computed while the bytes passed, where the public
    /// door works them out again (#1033, `rederive.rs`). On a refusal the index is unchanged.
    pub(crate) fn fold_decoded<H: Headers + ?Sized>(
        &mut self,
        element: &Element,
        headers: &H,
    ) -> Result<(), Stop> {
        match element {
            Element::Bump(bump) => {
                let carried = headers.carries(bump.block_height, &bump.root);
                self.fold_bump_decoded(bump, carried)
            }
            other => self.fold_checked(other, headers.mining_tip()),
        }
    }

    /// A transaction or a txid-only entry, and every held transaction it
    /// releases (bsv-rs#240), in wire order.
    fn fold_checked(&mut self, element: &Element, tip: Option<ChainTip>) -> Result<(), Stop> {
        let evaluation = Evaluation::NONE;
        self.fold_checked_from(element, 0, &mut || false, &evaluation, tip)
            .map(|paused| debug_assert!(paused.is_none(), "a budget never spent"))?;
        while self
            .release_one(0, &mut || false, &evaluation, tip)?
            .is_some()
        {}
        Ok(())
    }

    /// [`fold_checked`](Self::fold_checked) with the scripts run from input
    /// `from` and `spent` asked between inputs. `Ok(Some(i))` is a pause
    /// before input `i`: the index is unchanged.
    ///
    /// An unproven transaction an input of which names a txid the index does
    /// not hold yet is held ([`Deferred`], bsv-rs#240) and folded in when the
    /// last such txid is: a BEEF is valid whatever its order on the wire.
    /// The transactions an element releases are left ready, and the readers
    /// fold them in one per step ([`release_one`](Self::release_one)), in
    /// wire order, under the caller's budget, before the next element.
    pub(super) fn fold_checked_from(
        &mut self,
        element: &Element,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Option<u32>, Stop> {
        match self.fold_one(element, from, spent, evaluation, tip)? {
            Folded::Paused(input) => Ok(Some(input)),
            Folded::Held | Folded::In => Ok(None),
        }
    }

    /// One element folded in, or held ([`Folded`]).
    pub(super) fn fold_one(
        &mut self,
        element: &Element,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Folded, Stop> {
        match element {
            Element::Bump(_) => unreachable!("a BUMP is folded with its header answer"),
            Element::TxidOnly { offset, txid } => {
                self.fold_txid_only(*offset, txid, evaluation.index)
            }
            Element::Tx {
                offset,
                txid,
                bump_index,
                body,
            } => {
                // A script range outside the body's bytes: no bytes reach it
                // (the decoder writes each range, the public fold reads each
                // again), refused before a script is read through it.
                if !scripts_lie_inside(body) {
                    return Err(Refusal::new(*offset, Reason::ElementDisagrees).into());
                }
                let bump_index = self.proven_claim(*offset, txid, *bump_index, body)?;
                // Hand-built elements obey the decoder's mining byte checks
                // in the same order, even when the index has seen this txid.
                check_transaction(*offset, &body.inputs, &body.outputs, bump_index)?;
                // The Lean's `checkTx`: with a BUMP index, the BUMP carries
                // the txid (judged above) and its proof vouches for the inputs;
                // without one, each input names a transaction of this BEEF,
                // folded in ahead of it (bsv-rs#240: one read ahead of a parent
                // is held until the parent is in, and refused at the end if it
                // never is).
                match bump_index {
                    Some(_index) => {}
                    None if self.held_for_a_parent(*offset, txid, body, evaluation.index)? => {
                        return Ok(Folded::Held)
                    }
                    None => {}
                }
                let coinbase = is_coinbase(&body.inputs);
                self.fold_tx(
                    *offset, txid, bump_index, coinbase, body, from, spent, evaluation, tip,
                )
            }
        }
    }

    /// The BUMP index a raw transaction's proof claim stands on: `None` when it
    /// claims none or its path is set aside, and a refusal when the claim is
    /// false.
    fn proven_claim(
        &self,
        offset: u64,
        txid: &Hash32,
        bump_index: Option<u64>,
        body: &super::TxBody,
    ) -> Result<Option<u64>, Stop> {
        // CVE-2017-12842 (the fourth way): a transaction whose
        // serialized length equals a merkle inner node's (two
        // concatenated child hashes) has a txid that cannot be told
        // from one, so its BUMP is not used as proof. The claim's
        // consistency is judged through the one shared order
        // (`classify_proof_claim`): the as-written index, WHATEVER the
        // entry's length, so a 64-byte entry's false claim is refused
        // here as any entry's is (`BumpIndexNamesNoBump`,
        // `TxidNotInBump`), BEFORE the ambiguous-length rule sets a
        // consistent 64-byte entry aside. The entry set aside is judged
        // as an unproven transaction, exactly as if it carried no BUMP
        // index: its inputs must name transactions of this BEEF (held
        // until they are in, refused at the end if they never are) and
        // its spends are checked. The structure reader applies the same
        // rule, so both readers agree. The verify folds the as-written
        // index (`BeefDecoder::next_raw`); the index external element
        // readers see answers through the rule.
        let as_written = bump_index;
        // An index past `usize` names no BUMP, saturated so the range
        // check refuses it; the collecting reader refuses one above
        // `u32::MAX` at the read, in this refusal's words (`beef/collect.rs`).
        let bump_index: Option<u64> = match classify_proof_claim(
            as_written.map(saturating_usize),
            self.bumps.len(),
            body.raw.len(),
            |index| self.bump_carries(index as u64, txid),
        ) {
            ProofClaim::IndexOutOfRange => {
                return Err(Refusal::new(
                    offset,
                    Reason::BumpIndexNamesNoBump {
                        index: as_written.unwrap_or(0),
                    },
                )
                .into());
            }
            ProofClaim::NotCarried => {
                return Err(Refusal::new(
                    offset,
                    Reason::TxidNotInBump {
                        index: as_written.unwrap_or(0),
                        txid: *txid,
                    },
                )
                .into());
            }
            ProofClaim::SetAside => None,
            ProofClaim::Unclaimed => None,
            ProofClaim::Proven => as_written,
        };
        Ok(bump_index)
    }

    /// A txid-only entry: a BUMP of the BEEF proves it.
    fn fold_txid_only(
        &mut self,
        offset: u64,
        txid: &Hash32,
        bound: IndexBound,
    ) -> Result<Folded, Stop> {
        if !self.proven.contains_key(txid) {
            return Err(Refusal::new(offset, Reason::StubNotProven { txid: *txid }).into());
        }
        let _ = bound;
        let new = !self.txs.contains_key(txid);
        if new {
            // Its place and the wake of what waits on it, judged as one
            // before either is made (#91). Read under a limit alone.
            if self.ledger.limited() {
                let cost = self.txs.cost(1).then(self.deferred.wake_cost(txid));
                (self.ledger.judge_cost(cost)).map_err(|over| declined(offset, over))?;
            }
            let entry = TxEntry {
                at: offset,
                prevs: Boxed::empty(),
                raw: false,
                reached: false,
                coinbase_height: None,
                outputs: None,
                live: 0,
                proof_set_aside: false,
            };
            // Judged above: nothing past it is asked.
            self.put_new(*txid, entry)
                .map_err(|over| declined(offset, over))?;
            (self.deferred.wake(&mut self.ledger, txid)).map_err(|over| declined(offset, over))?;
        }
        self.count_fold(32 + 3);
        Ok(Folded::In)
    }

    /// An unproven transaction whose inputs resolve, or a proven one, folded
    /// in from its fields: read in order ([`TxBody`](super::TxBody)) or released from the
    /// held set ([`HeldTx`](super::deferred::HeldTx)), one fold for both.
    #[allow(
        clippy::too_many_arguments,
        reason = "the element's frame fields and its resumed spend"
    )]
    pub(super) fn fold_tx<T: TxFields>(
        &mut self,
        offset: u64,
        txid: &Hash32,
        bump_index: Option<u64>,
        coinbase: bool,
        body: &T,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Folded, Stop> {
        // A transaction read before was judged then; its bytes are the same
        // bytes.
        let entry = self.txs.get(txid);
        let (seen, new) = (entry.is_some_and(|e| e.raw), entry.is_none());
        let n_inputs = body.input_count();
        // What the entry holds, built first, each part asked of the door
        // (#91); then the rest of the step judged as one beside them, before
        // any table changes: a decline leaves the index as it was, and a
        // refusal or a pause gives the parts back.
        let built = self
            .build_entry(txid, body, seen)
            .map_err(|over| declined(offset, over))?;
        if self.ledger.limited() {
            let cost = self.rest_of_fold(txid, body, bump_index, seen, new);
            if let Err(over) = self.ledger.judge_cost(cost) {
                self.ledger.release(built);
                return Err(declined(offset, over));
            }
        }
        let (prevs, outputs) = match self.judge_spends(
            offset, txid, bump_index, body, from, spent, evaluation, tip, seen,
        ) {
            Ok(None) => built,
            other => {
                self.ledger.release(built);
                return other.map(|next| Folded::Paused(next.unwrap_or(0)));
            }
        };
        self.inputs = self.inputs.saturating_add(n_inputs as u64);
        let coinbase_height = self.coinbase_height(offset, bump_index, coinbase)?;
        let (set_aside, new) = self.marks_of(offset, txid, bump_index, body);
        // Judged above, in the order made here: nothing past it is asked.
        self.write_entry(offset, txid, prevs, coinbase_height, outputs, set_aside)
            .map_err(|over| declined(offset, over))?;
        if new {
            (self.deferred.wake(&mut self.ledger, txid)).map_err(|over| declined(offset, over))?;
        }
        if self.check_spends && !seen {
            // The outpoints it spends are no longer wanted; under a bound the
            // set keeps the least room that holds the rest, as a cursor read
            // back holds them. Then the outputs it spends are let go.
            if let Some(wanted) = self.wanted.as_mut() {
                for i in 0..n_inputs {
                    let input = body.input(i);
                    wanted.remove(&(input.prev, input.vout));
                }
                if self.ledger.limited() {
                    (wanted.settle(&mut self.ledger)).map_err(|over| declined(offset, over))?;
                }
            }
            for i in 0..n_inputs {
                let input = body.input(i);
                self.spend_output(&input.prev, input.vout);
            }
        }
        self.note_raw(
            txid,
            offset,
            body.wire_len(),
            RawProof::Recorded(bump_index),
        );
        self.count_fold(body.wire_len().saturating_add(5 + 2 * n_inputs as u64));
        Ok(Folded::In)
    }

    /// The spend checks of an unproven transaction not read before: its
    /// outputs' form, its finality and its scripts. `Ok(Some(i))` is a pause
    /// before input `i`.
    #[allow(
        clippy::too_many_arguments,
        reason = "the element's frame fields and its resumed spend"
    )]
    fn judge_spends<T: TxFields>(
        &mut self,
        offset: u64,
        txid: &Hash32,
        bump_index: Option<u64>,
        body: &T,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
        seen: bool,
    ) -> Result<Option<u32>, Stop> {
        if !self.check_spends || seen || bump_index.is_some() {
            return Ok(None);
        }
        refuse_p2sh_output(txid, body, evaluation, tip)?;
        refuse_non_final(offset, txid, body.input_count(), body, tip)?;
        self.check_spends_of(offset, txid, body, from, spent, evaluation, tip)
    }

    /// What the rest of a fold of `body` costs once its parts are built
    /// (#91): the place of a txid new to the table of transactions and the
    /// wake of what waits on it, the copy its scripts are judged on while they
    /// run, and the room the outputs still wanted settle at once its inputs
    /// spend them. Read under a limit alone.
    fn rest_of_fold<T: TxFields>(
        &self,
        txid: &Hash32,
        body: &T,
        bump_index: Option<u64>,
        seen: bool,
        new: bool,
    ) -> Cost {
        // In the order the fold makes them.
        let mut cost = Cost::default();
        let spends = self.check_spends && !seen;
        if spends && bump_index.is_none() {
            cost = cost.then(Cost::transient(sighash_bytes(body)));
        }
        if new {
            cost = cost
                .then(self.txs.cost(1))
                .then(self.deferred.wake_cost(txid));
        }
        if let (Some(wanted), true) = (&self.wanted, spends) {
            let spent = (0..body.input_count())
                .map(|i| body.input(i))
                .filter(|input| wanted.contains(&(input.prev, input.vout)))
                .count();
            cost = cost.then(wanted.settle_cost(spent));
        }
        cost
    }

    /// What the entry of `body` holds, built through the door (#91) before
    /// the index changes: the edges kept for the atomic rule, and the outputs
    /// kept for later spends when spends are checked, the transaction was not
    /// read before and an output is kept (no table is made for none).
    fn build_entry<T: TxFields>(
        &mut self,
        txid: &Hash32,
        body: &T,
        seen: bool,
    ) -> Result<(Boxed<Hash32>, RetainedOutputs), Over> {
        let prevs = if self.atomic && !seen {
            let n = body.input_count();
            Boxed::build(&mut self.ledger, n, (0..n).map(|i| body.input(i).prev))?
        } else {
            Boxed::empty()
        };
        let n_outputs = body.output_count();
        // Every output, unless a first pass named the outputs worth keeping.
        let wanted = &self.wanted;
        let keep = |vout: usize| match wanted {
            Some(wanted) => u32::try_from(vout).is_ok_and(|v| wanted.contains(&(*txid, v))),
            None => true,
        };
        if !self.check_spends || seen || !(0..n_outputs).any(keep) {
            return Ok((prevs, None));
        }
        let outputs = Boxed::try_build(&mut self.ledger, n_outputs, |ledger, vout| {
            if !keep(vout) {
                return Ok(None);
            }
            let (_, satoshis, script) = body.output(vout);
            let script = Boxed::of(ledger, script)?;
            Ok(Some(Retained { satoshis, script }))
        });
        match outputs {
            Ok(outputs) => Ok((prevs, Some(outputs))),
            Err(over) => {
                self.ledger.release(prevs);
                Err(over)
            }
        }
    }

    /// A proven coinbase's height. A proven entry's BUMP index was held below
    /// the BUMP count when its claim was read ([`proven_claim`](Self::proven_claim));
    /// one the table does not hold is refused as that read refuses it.
    fn coinbase_height(
        &self,
        offset: u64,
        bump_index: Option<u64>,
        coinbase: bool,
    ) -> Result<Option<u64>, Stop> {
        Ok(match bump_index {
            Some(index) if coinbase => match self.bumps.get(saturating_usize(index)) {
                Some(bump) => Some(bump.0),
                None => {
                    return Err(Refusal::new(offset, Reason::BumpIndexNamesNoBump { index }).into())
                }
            },
            _ => None,
        })
    }

    /// Whether the entry's proof is set aside and whether its txid is new to
    /// the index, with the repeat of the last raw transaction marked.
    fn marks_of<T: TxFields>(
        &mut self,
        offset: u64,
        txid: &Hash32,
        bump_index: Option<u64>,
        body: &T,
    ) -> (bool, bool) {
        // A set-aside 64-byte source (CVE-2017-12842): its path proves nothing,
        // so the era read reads no height from it, judging a spend of it as an
        // unproven source's. The entry reads no proof here (`bump_index` is
        // `None`), yet its txid sits in `proven` because a BUMP carries it, and
        // it is of the colliding length. Its txid stays in `proven`, so a stub
        // of it is still proven and `bump_carries` still reports the BUMP; only
        // the era read consults the mark. A held transaction released here is
        // unproven, so this names it the same way from its retained wire length.
        let set_aside = bump_index.is_none()
            && crate::primitives::to_index(body.wire_len()).is_ok_and(is_ambiguous_merkle_leaf)
            && self.proven.contains_key(txid);
        let new = !self.txs.contains_key(txid);
        // The last raw transaction's txid folded where an entry of it exists,
        // the fold or the entry written before the last copy: a copy held for
        // a parent and released late, or the last copy released over an
        // earlier one (a txid-only entry written after it is no repeat). The
        // last-entry answer reads it as a repeat (bsv-rs#1296).
        if let (Some(last), Some(entry)) = (self.last_raw, self.txs.get(txid)) {
            if last.txid == *txid && offset.min(entry.at) < last.offset {
                self.last_raw_repeat = Some(*txid);
            }
        }
        (set_aside, new)
    }

    /// The raw transaction's entry written: over a txid-only entry of it, or
    /// new; an entry already raw stays as it was read.
    fn write_entry(
        &mut self,
        offset: u64,
        txid: &Hash32,
        prevs: Boxed<Hash32>,
        coinbase_height: Option<u64>,
        outputs: RetainedOutputs,
        set_aside: bool,
    ) -> Result<(), Over> {
        if let Some(entry) = self.txs.get_mut(txid) {
            if entry.raw {
                // Read before: what was built for it is given back.
                self.ledger.release((prevs, outputs));
            } else {
                self.held.remove(entry);
                entry.raw = true;
                self.ledger
                    .release(std::mem::replace(&mut entry.prevs, prevs));
                entry.coinbase_height = coinbase_height;
                entry.live = live_of(outputs.as_deref());
                self.ledger
                    .release(std::mem::replace(&mut entry.outputs, outputs));
                entry.proof_set_aside = set_aside;
                self.held.add(entry);
            }
            Ok(())
        } else {
            let entry = TxEntry {
                at: offset,
                prevs,
                raw: true,
                reached: false,
                coinbase_height,
                live: live_of(outputs.as_deref()),
                outputs,
                proof_set_aside: set_aside,
            };
            self.put_new(*txid, entry)
        }
    }

    /// The last raw transaction on the wire, a held one included, with its
    /// length and the verifier's fold-time proof decision (never derived
    /// again); the subject's entry its latest copy, as the in-memory index.
    pub(super) fn note_raw(&mut self, txid: &Hash32, offset: u64, length: u64, proof: RawProof) {
        let entry = RawEntry::new(*txid, offset, length, proof);
        let later = |held: Option<RawEntry>| held.is_none_or(|e| e.offset <= offset);
        if later(self.last_raw) {
            self.last_raw = Some(entry);
        }
        if self.subject == Some(*txid) && later(self.subject_entry) {
            self.subject_entry = Some(entry);
        }
    }

    /// The txid of the last raw transaction folded in (the bundle's
    /// last-written transaction), when one has been.
    pub(super) fn last_raw_txid(&self) -> Option<Hash32> {
        self.last_raw.map(|e| e.txid)
    }

    /// Whether `txid` is already an entry of the index, raw or txid-only
    /// (bsv-rs#1296): read when a raw transaction is peeked, so the last-entry
    /// answer can tell that the last-written txid was written before (a
    /// spender may have folded against the earlier entry without being held).
    pub(super) fn is_entered(&self, txid: &Hash32) -> bool {
        self.txs.contains_key(txid)
    }

    /// Whether the last raw transaction's txid was folded again from a copy
    /// written before it (bsv-rs#1296): a copy held for a parent when the last
    /// one was read, which the peek's [`is_entered`](Self::is_entered) cannot
    /// see, released and folded after the txid was entered.
    pub(super) fn last_raw_entered_earlier(&self) -> bool {
        self.last_raw
            .is_some_and(|last| self.last_raw_repeat == Some(last.txid))
    }

    /// The index as a [`Cursor`](super::Cursor) carries it (bsv-rs#1296): the
    /// repeat mark is not written to a cursor's bytes, so it is cleared here
    /// and a cursor equals its own round trip. A resumed reader does not read
    /// it: past the last raw transaction it answers
    /// [`Resumed`](super::LastEntryUndetermined::Resumed), and a later raw
    /// transaction folds its own mark.
    pub(super) fn for_cursor(&self) -> Self {
        // The clone is the caller's value (#91): the room of every table as
        // it stands, counted by its own ledger, which keeps no limit.
        let mut index = self.clone();
        index.last_raw_repeat = None;
        index.ledger.for_clone();
        index
    }

    /// A reader's call begins under `limit` (#91): recorded for the door.
    pub(super) fn begin(&mut self, limit: Option<u64>) {
        self.ledger.begin(limit);
    }

    /// The [`LastEntrySpend`](super::LastEntrySpend) answer from this index
    /// and a reader's last candidate ([`last_entry_spend_of`](super::last_entry_spend_of)).
    pub(super) fn last_entry_spend(
        &self,
        candidate: Option<(Hash32, Option<Hash32>, bool)>,
    ) -> super::LastEntrySpend {
        super::last_entry_spend_of(
            self.last_raw_txid(),
            self.last_raw_entered_earlier(),
            candidate,
        )
    }

    /// The earliest transaction in wire order held to spend `parent`
    /// ([`Deferred::earliest_spender_of`](super::deferred::Deferred::earliest_spender_of)),
    /// read before `parent`'s fold wakes its waiters (bsv-rs#1296).
    pub(super) fn earliest_spender_of(&self, parent: &Hash32) -> Option<Hash32> {
        self.deferred.earliest_spender_of(parent)
    }

    /// The last-entry spend candidate at `element`, read BEFORE it folds and
    /// wakes its waiters (bsv-rs#1296): for a raw transaction, its txid, its
    /// earliest held spender and whether its txid was already an entry; `None` for
    /// any other element, so a caller leaves its current candidate. Both the
    /// synchronous and asynchronous readers record through this one peek.
    pub(super) fn candidate_for(
        &self,
        element: &Element,
    ) -> Option<(Hash32, Option<Hash32>, bool)> {
        match element {
            Element::Tx { txid, .. } => {
                Some((*txid, self.earliest_spender_of(txid), self.is_entered(txid)))
            }
            _ => None,
        }
    }

    /// The output an input names is spent: dropped, and its table with it
    /// when it was the last.
    fn spend_output(&mut self, prev: &Hash32, vout: u32) {
        let Some(parent) = self.txs.get_mut(prev) else {
            return;
        };
        let Some(outputs) = parent.outputs.as_mut() else {
            return;
        };
        if let Some(out) = outputs.get_mut(vout as usize).and_then(Option::take) {
            self.held.spent(&out);
            self.ledger.release(out);
            parent.live -= 1;
        }
        if parent.live == 0 {
            self.held.table_dropped(outputs.len());
            self.ledger.release(parent.outputs.take());
        }
    }
}

// What an entry's values own, each counted where it was built (#91).
impl Owns for Retained {
    fn owned(&self) -> u64 {
        self.script.owned()
    }
}

impl Owns for TxEntry {
    fn owned(&self) -> u64 {
        self.prevs.owned().saturating_add(self.outputs.owned())
    }
}

impl Default for BeefIndex {
    fn default() -> Self {
        Self::new()
    }
}

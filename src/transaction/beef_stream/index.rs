//! `impl BeefIndex`: the constructors, the sizes and the folds, moved unchanged from `beef_stream.rs` (#1187).

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::saturating_usize;
use crate::transaction::proof_ambiguity::{
    classify_proof_claim, is_ambiguous_merkle_leaf, ProofClaim,
};

use super::budget::WorkSpent;
use super::content::is_coinbase;
use super::cursor_tip::RawProof;
use super::deferred::{scripts_lie_inside, Deferred, TxFields};
use super::door::{slots, Boxed, Cost, Ledger, List, Over, Owns, Set, Table};
use super::evaluation::Evaluation;
use super::held::{live_of, Held};
use super::index_bound::declined;
use super::memory_budget::exact_sum;
use super::spends::{refuse_confiscation, refuse_non_final, refuse_p2sh_output};
use super::{
    check_transaction, BeefIndex, ChainTip, Element, Folded, Hash32, Headers, Matured, Reason,
    Referenced, Refusal, Retained, SpendRefusal, Stop, TxEntry,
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
            proven_last: Table::default(),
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
            floors_kept: check_spends,
            wanted: None,
            deferred: Deferred::default(),
            spent: Set::default(),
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

    /// The bytes the index's own collections have asked for and hold (#91):
    /// read from each one's room by the size of what it stores, the outputs
    /// and scripts it keeps, the transactions it holds for a parent and the
    /// tables of their waits among them; what
    /// [`StreamMemoryBudget::index_bytes`](super::StreamMemoryBudget::index_bytes)
    /// is judged against, before every growth. Between two public calls the
    /// heap those collections hold is at most 1.25 times this figure and 24
    /// KiB; a spend check's own memory is no part of it
    /// ([`StreamMemoryBudget`](super::StreamMemoryBudget)). Read from a count
    /// kept at each change, never walked; a clone counts what it clones and
    /// keeps no bound of the reader it was taken from.
    pub fn held_bytes(&self) -> u64 {
        self.ledger.held()
    }

    /// The most [`held_bytes`](Self::held_bytes) stood at since the reader's
    /// last call began (its step, its `run`), a table's old and new rooms
    /// together at a growth among it: the index's own collections, never a
    /// spend check's memory.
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
            .release_one::<true>(0, &mut || false, &evaluation, tip)?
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
        match self.fold_one::<true>(element, from, spent, evaluation, tip)? {
            Folded::Paused(input) => Ok(Some(input)),
            Folded::Held | Folded::In => Ok(None),
        }
    }

    /// One element folded in, or held ([`Folded`]); `SPENDS` as [`fold_tx`](Self::fold_tx)'s.
    pub(super) fn fold_one<const SPENDS: bool>(
        &mut self,
        element: &Element,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Folded, Stop> {
        match element {
            #[allow(
                clippy::unreachable,
                reason = "#1320: the verifier folds a BUMP with its header answer, never here"
            )]
            Element::Bump(_) => unreachable!("a BUMP is folded with its header answer"),
            Element::TxidOnly { offset, txid } => self.fold_txid_only(*offset, txid),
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
                    None if self.held_for_a_parent(*offset, txid, body)? => {
                        return Ok(Folded::Held)
                    }
                    None => {}
                }
                let coinbase = is_coinbase(&body.inputs);
                self.fold_tx::<_, SPENDS>(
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
    fn fold_txid_only(&mut self, offset: u64, txid: &Hash32) -> Result<Folded, Stop> {
        if !self.proven.contains_key(txid) {
            return Err(Refusal::new(offset, Reason::StubNotProven { txid: *txid }).into());
        }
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
                matured: None,
                outputs: None,
                live: 0,
                proof_set_aside: false,
                floor: 0,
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
    /// held set ([`HeldTx`](super::deferred::HeldTx)), one fold for both. Without `SPENDS` no
    /// spend is checked, whatever the index says, and the interpreter is not linked.
    #[allow(
        clippy::too_many_arguments,
        reason = "the element's frame fields and its resumed spend"
    )]
    pub(super) fn fold_tx<T: TxFields, const SPENDS: bool>(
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
        // Refused, if it is, before anything is charged.
        let matured = self.matured(offset, bump_index, coinbase, body)?;
        // What the fold makes, its entry's parts ahead, judged as one before
        // any of it is made (#91): a decline leaves the index as it was.
        if self.ledger.limited() {
            let cost = (self.entry_cost(txid, body, seen))
                .then(self.rest_of_fold(txid, coinbase, body, seen, new));
            (self.ledger.judge_cost(cost)).map_err(|over| declined(offset, over))?;
        }
        if SPENDS {
            let spends = self.judge_spends(
                offset, txid, bump_index, coinbase, body, from, spent, evaluation, tip, seen,
            );
            if let Some(next) = spends? {
                return Ok(Folded::Paused(next));
            }
        }
        // Built once its scripts are judged, as the reader always built it:
        // judged above, in the order made here, nothing past it is asked.
        let (prevs, outputs) =
            (self.build_entry(txid, body, seen)).map_err(|over| declined(offset, over))?;
        self.inputs = self.inputs.saturating_add(n_inputs as u64);
        let (set_aside, new) = self.marks_of(offset, txid, bump_index, body);
        // Judged above, in the order made here: nothing past it is asked.
        self.write_entry(offset, txid, prevs, matured, outputs, set_aside)
            .map_err(|over| declined(offset, over))?;
        if new {
            (self.deferred.wake(&mut self.ledger, txid)).map_err(|over| declined(offset, over))?;
        }
        if SPENDS && self.check_spends && !seen {
            self.spend_inputs(txid, coinbase, body)
                .map_err(|over| declined(offset, over))?;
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

    /// A coin `body` spends is spent at most once across the bundle, in the
    /// order that holds the reader's bytes to a cursor's at this step's end
    /// (#91). The set the double-spend check reads is updated FIRST, then the
    /// outpoints no longer wanted, then the outputs a raw maker holds are let
    /// go LAST (a release never precedes an allocation here):
    ///
    /// 1. In one pass this entry's own coins the set holds leave it (its
    ///    outputs carry the spent state onward); then each non-coinbase spend
    ///    of a coin whose maker is not a raw entry (in one pass) or any coin
    ///    (in two passes) is recorded; then the set settles to its least room,
    ///    as a set read back from a cursor's bytes holds it.
    /// 2. The outpoints a two-pass reader still waited for are no longer
    ///    wanted; that set settles likewise.
    /// 3. The outputs a raw entry of the maker holds are let go.
    #[allow(clippy::cast_possible_truncation, reason = "output index fits u32")]
    fn spend_inputs<T: TxFields>(
        &mut self,
        txid: &Hash32,
        coinbase: bool,
        body: &T,
    ) -> Result<(), Over> {
        let n_inputs = body.input_count();
        if self.wanted.is_none() && !self.spent.is_empty() {
            for vout in 0..body.output_count() {
                self.spent.remove(&(*txid, vout as u32));
            }
        }
        if !coinbase {
            for i in 0..n_inputs {
                let (prev, vout) = {
                    let input = body.input(i);
                    (input.prev, input.vout)
                };
                if self.wanted.is_some() || !self.is_raw(&prev) {
                    let BeefIndex { ledger, spent, .. } = &mut *self;
                    spent.put(ledger, (prev, vout))?;
                }
            }
        }
        self.spent.settle(&mut self.ledger)?;
        if let Some(wanted) = self.wanted.as_mut() {
            for i in 0..n_inputs {
                let input = body.input(i);
                wanted.remove(&(input.prev, input.vout));
            }
            wanted.settle(&mut self.ledger)?;
        }
        for i in 0..n_inputs {
            let (prev, vout) = {
                let input = body.input(i);
                (input.prev, input.vout)
            };
            self.spend_output(&prev, vout);
        }
        Ok(())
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
        coinbase: bool,
        body: &T,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
        seen: bool,
    ) -> Result<Option<u32>, Stop> {
        if !self.check_spends || seen {
            return Ok(None);
        }
        if bump_index.is_some() {
            // Every non-coinbase coin is spent at most once across the bundle,
            // whatever an entry's proof: a coin an earlier input of the bundle
            // already spent is refused here, before the entry is built. A
            // coinbase names no prior coin.
            if !coinbase {
                self.check_proven_spends(txid, body)?;
            }
            return Ok(None);
        }
        // the confiscation form first, so a confiscation transaction declines
        // (never an invalid verdict from the rules below: a node that holds the
        // whitelist may take it)
        refuse_confiscation(txid, body)?;
        refuse_p2sh_output(txid, body, evaluation, tip)?;
        refuse_non_final(offset, txid, body.input_count(), body, tip)?;
        self.check_spends_of(offset, txid, body, from, spent, evaluation, tip)
    }

    /// Every non-coinbase coin a proven entry names is spent at most once
    /// across the bundle, whatever the maker's own proof and whatever the maker
    /// is (a raw entry of the bundle, a txid-only entry, or external): a coin an
    /// earlier input already spent is refused (`SpendRefusal::OutputNotAvailable`),
    /// before the entry is built. In one pass a coin a raw entry of the bundle
    /// makes is gone when that entry no longer holds the output; every other
    /// coin, and in two passes every coin, is gone when the spent set holds it.
    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn check_proven_spends<T: TxFields>(&self, txid: &Hash32, body: &T) -> Result<(), Stop> {
        for i in 0..body.input_count() {
            let input = body.input(i);
            let gone = if self.wanted.is_none() && self.is_raw(&input.prev) {
                !self.output_available(&input.prev, input.vout)
            } else {
                self.spent.contains(&(input.prev, input.vout))
            };
            if gone {
                return Err(Stop::Spend {
                    offset: input.at,
                    txid: *txid,
                    input: Some(i as u32),
                    why: SpendRefusal::OutputNotAvailable { vout: input.vout },
                });
            }
        }
        Ok(())
    }

    /// Output `vout` of `prev` is an output a raw entry of `prev` holds and no
    /// entry has spent.
    pub(super) fn output_available(&self, prev: &Hash32, vout: u32) -> bool {
        self.txs
            .get(prev)
            .and_then(|parent| parent.outputs.as_ref())
            .and_then(|outputs| outputs.get(vout as usize))
            .and_then(Option::as_ref)
            .is_some()
    }

    /// What the entry of `body` holds ([`build_entry`](Self::build_entry)),
    /// read before it is built (#91): its edges, its table of kept outputs and
    /// their scripts, as each is asked of the door.
    fn entry_cost<T: TxFields>(&self, txid: &Hash32, body: &T, seen: bool) -> Cost {
        let n = body.input_count();
        let prevs = if self.atomic && !seen {
            slots::<Hash32>(n)
        } else {
            0
        };
        let wanted = self.wanted.as_ref();
        let mut outputs = (0..body.output_count())
            .filter(|&vout| kept(wanted, &self.spent, txid, vout))
            .peekable();
        if !self.check_spends || seen || outputs.peek().is_none() {
            return Cost::bytes(prevs);
        }
        let table = slots::<Option<Retained>>(body.output_count());
        let script = |vout: usize| body.output(vout).2.len() as u64;
        let scripts = outputs.try_fold(0u64, |sum, vout| sum.checked_add(script(vout)));
        Cost::bytes(exact_sum(&[prevs, table, scripts.unwrap_or(u64::MAX)]))
    }

    /// What the rest of a fold of `body` costs once its parts are built
    /// (#91): the place of a txid new to the table of transactions and the
    /// wake of what waits on it, and the room the outputs still wanted settle
    /// at once its inputs spend them. The memory of its spend check is the
    /// interpreter's, not the index's, and is not counted here. Read under a
    /// limit alone.
    fn rest_of_fold<T: TxFields>(
        &self,
        txid: &Hash32,
        coinbase: bool,
        body: &T,
        seen: bool,
        new: bool,
    ) -> Cost {
        // In the order the fold makes them ([`spend_inputs`](Self::spend_inputs)):
        // the table of transactions, then the spent set, then the wanted set.
        let mut cost = Cost::default();
        let spends = self.check_spends && !seen;
        if new {
            cost = cost
                .then(self.txs.cost(1))
                .then(self.deferred.wake_cost(txid));
        }
        if spends {
            // The set lets go this entry's own coins it holds (one pass),
            // records each spend it keeps that is new to it (a non-coinbase
            // input whose maker is not this entry and not a raw entry in one
            // pass, any such input in two passes), and settles to its least
            // room.
            let removed = if self.wanted.is_none() {
                (0..body.output_count())
                    .filter(|&vout| {
                        u32::try_from(vout).is_ok_and(|v| self.spent.contains(&(*txid, v)))
                    })
                    .count()
            } else {
                0
            };
            let inserted = if coinbase {
                0
            } else {
                (0..body.input_count())
                    .map(|i| body.input(i))
                    .filter(|input| {
                        (self.wanted.is_some()
                            || (input.prev != *txid && !self.is_raw(&input.prev)))
                            && !self.spent.contains(&(input.prev, input.vout))
                    })
                    .count()
            };
            cost = cost.then(self.spent.cost_after(removed, inserted));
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

    /// What the entry of `body` holds, built through the door (#91) once its
    /// fold was judged ([`entry_cost`](Self::entry_cost)): the edges kept for
    /// the atomic rule, and the outputs kept for later spends when spends are
    /// checked, the transaction was not read before and an output is kept (no
    /// table is made for none).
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
        let wanted = self.wanted.as_ref();
        let spent = &self.spent;
        let keep = |vout: usize| kept(wanted, spent, txid, vout);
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

    /// The maturity a proven output-making transaction's outputs carry (#1900):
    /// a proven coinbase's at its BUMP height under the 100-block gate, a proven
    /// confiscation transaction's (its first output the `OP_FALSE OP_RETURN
    /// "cftx"` marker) at its BUMP height under the 1000-block gate, a
    /// transaction that is both under the longer gate. A proven entry's BUMP
    /// index was held below the BUMP count when its claim was read
    /// ([`proven_claim`](Self::proven_claim)); one the table does not hold is
    /// refused as that read refuses it. No unproven transaction is matured
    /// here: an unproven confiscation transaction is declined at its fold
    /// ([`refuse_confiscation`]) before it
    /// is stored, and no other unproven source carries a maturity.
    fn matured<T: TxFields>(
        &self,
        offset: u64,
        bump_index: Option<u64>,
        coinbase: bool,
        body: &T,
    ) -> Result<Option<Matured>, Stop> {
        let confiscation = body.output_count() >= 1 && {
            let (_, _, script) = body.output(0);
            crate::transaction::checks::is_confiscation_script(script)
        };
        if !coinbase && !confiscation {
            return Ok(None);
        }
        let Some(index) = bump_index else {
            return Ok(None);
        };
        let height = match self.bumps.get(saturating_usize(index)) {
            Some(bump) => bump.0,
            None => return Err(Refusal::new(offset, Reason::BumpIndexNamesNoBump { index }).into()),
        };
        Ok(Some(if confiscation {
            Matured::Confiscation(height)
        } else {
            Matured::Coinbase(height)
        }))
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
        matured: Option<Matured>,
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
                entry.matured = matured;
                entry.live = live_of(outputs.as_deref());
                self.ledger
                    .release(std::mem::replace(&mut entry.outputs, outputs));
                entry.proof_set_aside = set_aside;
                self.held.add(entry);
                self.keep_floor(txid);
            }
        } else {
            let entry = TxEntry {
                at: offset,
                prevs,
                raw: true,
                reached: false,
                matured,
                live: live_of(outputs.as_deref()),
                outputs,
                proof_set_aside: set_aside,
                floor: 0,
            };
            self.put_new(*txid, entry)?;
            self.keep_floor(txid);
        }
        Ok(())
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
        index
    }

    /// A reader's call begins under `limit` (#91): recorded for the door.
    pub(super) fn begin(&mut self, limit: Option<u64>) {
        self.ledger.begin(limit);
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

/// Whether output `vout` of `txid` is kept for a later spend: every output,
/// unless an earlier pass named the outputs worth keeping (`wanted`); an output
/// an earlier entry already spent (`spent`) is never kept.
fn kept(
    wanted: Option<&Set<(Hash32, u32)>>,
    spent: &Set<(Hash32, u32)>,
    txid: &Hash32,
    vout: usize,
) -> bool {
    if u32::try_from(vout).is_ok_and(|v| spent.contains(&(*txid, v))) {
        return false;
    }
    match wanted {
        Some(wanted) => u32::try_from(vout).is_ok_and(|v| wanted.contains(&(*txid, v))),
        None => true,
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

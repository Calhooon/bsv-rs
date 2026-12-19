//! The index's side of the memory budget (#91): the caller's figure, and the
//! judge of each fold by [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes)
//! as it will stand after the fold, computed from lookups before anything
//! sized by the input is built.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::deferred::TxFields;
use super::held::{at, rate};
use super::memory_budget::{exact_sum, exact_total, ReaderDecline, StreamMemoryBound};
use super::{live_of, BeefDecoder, BeefIndex, Bump, Hash32, Stop};
use crate::primitives::SeededHashSet;

/// The index's side of the bound: the caller's figure and the position of the
/// last element read, which a decline names. Local policy, kept with the
/// reader's [`Evaluation`](super::evaluation::Evaluation): absent from a
/// cursor and from the index's value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct IndexBound {
    pub(super) limit: Option<u64>,
    pub(super) element: u64,
}

impl IndexBound {
    pub(super) const NONE: Self = Self {
        limit: None,
        element: 0,
    };

    /// The bound naming the last element `decoder` read: kept under a bound
    /// alone, which a decline needs.
    pub(super) fn reading(&mut self, decoder: &BeefDecoder) {
        self.naming(decoder.elements_read().saturating_sub(1));
    }

    /// The bound naming element `element`, under a bound alone.
    pub(super) fn naming(&mut self, element: u64) {
        if self.limit.is_some() {
            self.element = element;
        }
    }
}

impl BeefIndex {
    /// The index bound, judged by what the index holds now, the entry at
    /// `offset` named.
    pub(super) fn within_index(&self, bound: IndexBound, offset: u64) -> Result<(), Stop> {
        let Some(limit) = bound.limit else {
            return Ok(());
        };
        Self::judge_index(bound.element, offset, limit, self.held_bytes())
    }

    /// The index bound judged before the fold of the entry at `offset`
    /// changes anything, by the figure as it will stand after it: the figure
    /// now, less `freed`, what the fold frees, plus `own`, what the entry
    /// adds. Each exact, so the bound declines what the fold would take past
    /// it and nothing else.
    pub(super) fn admits_entry(
        &self,
        bound: IndexBound,
        offset: u64,
        freed: u64,
        own: u64,
    ) -> Result<(), Stop> {
        let Some(limit) = bound.limit else {
            return Ok(());
        };
        let after = exact_sum(&[self.held_bytes().saturating_sub(freed), own]);
        Self::judge_index(bound.element, offset, limit, after)
    }

    /// The index bound judged before a BUMP folds (#91): the BUMP's own rate
    /// and one [`rate::PROVEN`] for each distinct txid it carries at level 0,
    /// each new to one table or the other. A BUMP may name a txid at two
    /// offsets, so where the leaves at one rate each pass the bound the
    /// distinct ones are counted, by a set of references that stops one past
    /// the room the bound leaves: its heap is bounded by that room, and a
    /// decline then names at least the figure the room cannot take.
    pub(super) fn admits_bump(&self, bound: IndexBound, bump: &Bump) -> Result<(), Stop> {
        let Some(limit) = bound.limit else {
            return Ok(());
        };
        let before = exact_sum(&[self.held_bytes(), rate::BUMP]);
        let after = |txids: u64| exact_sum(&[before, at(rate::PROVEN, txids)]);
        let leaves = bump.proven().count() as u64;
        if after(leaves) <= limit {
            return Ok(());
        }
        let room = limit.saturating_sub(before) / rate::PROVEN;
        let mut distinct: SeededHashSet<&Hash32> = SeededHashSet::default();
        for txid in bump.proven() {
            if distinct.insert(txid) && distinct.len() as u64 > room {
                break;
            }
        }
        Self::judge_index(
            bound.element,
            bump.offset,
            limit,
            after(distinct.len() as u64),
        )
    }

    /// The index bound judged before a txid-only entry folds (#91): one
    /// [`rate::TX`] when its txid is new to the index.
    pub(super) fn admits_txid(
        &self,
        bound: IndexBound,
        offset: u64,
        txid: &Hash32,
    ) -> Result<(), Stop> {
        if bound.limit.is_none() {
            return Ok(());
        }
        let own = if self.txs.contains_key(txid) {
            0
        } else {
            rate::TX
        };
        self.admits_entry(bound, offset, 0, own)
    }

    /// The index bound judged before the fold of `body` at `offset` builds
    /// anything (#91), by the figure after it ([`fold_figure`](Self::fold_figure)).
    pub(super) fn admits_fold<T: TxFields>(
        &mut self,
        bound: IndexBound,
        offset: u64,
        txid: &Hash32,
        body: &T,
        seen: bool,
    ) -> Result<(), Stop> {
        if bound.limit.is_none() {
            return Ok(());
        }
        let (freed, own) = self.fold_figure(txid, body, seen);
        self.admits_entry(bound, offset, freed, own)
    }

    /// What the fold of `body` frees from the figure and what it adds, as
    /// `fold_tx` changes the index: with spends checked and the transaction
    /// new, each output it spends frees its script's bytes, and a parent's
    /// table its slots when the last live output of it goes; the entry adds
    /// its rate when its txid is new, an edge an input under a subject, and,
    /// when it keeps an output, its table's slots and the kept scripts' bytes.
    fn fold_figure<T: TxFields>(&mut self, txid: &Hash32, body: &T, seen: bool) -> (u64, u64) {
        let spends = self.check_spends && !seen;
        let freed = if spends { self.spends_free(body) } else { 0 };
        let entry = if self.txs.contains_key(txid) {
            0
        } else {
            rate::TX
        };
        let edges = if self.atomic && !seen {
            at(rate::EDGE, body.input_count() as u64)
        } else {
            0
        };
        let n_outputs = body.output_count();
        let kept = (0..n_outputs).filter(|vout| spends && self.keeps(txid, *vout));
        let scripts = exact_total(kept.clone().map(|vout| body.output(vout).2.len() as u64));
        let table = if kept.count() > 0 {
            at(rate::SLOT, n_outputs as u64)
        } else {
            0
        };
        (freed, exact_sum(&[entry, edges, table, scripts]))
    }

    /// What the spends of `body` free from the figure, read without a change
    /// that outlives the read: each live output it names frees its script's
    /// bytes, and a parent whose live outputs it spends to the last frees its
    /// table's slots, told by counting each parent's live outputs down and
    /// then back up (the decoder refuses an outpoint named twice, so the two
    /// walks touch the same outputs). No allocation.
    fn spends_free<T: TxFields>(&mut self, body: &T) -> u64 {
        let mut freed = 0u64;
        let mut below_zero = false;
        for i in 0..body.input_count() {
            let input = body.input(i);
            let Some(parent) = self.txs.get_mut(&input.prev) else {
                continue;
            };
            let Some(outputs) = parent.outputs.as_deref() else {
                continue;
            };
            let Some(out) = outputs.get(input.vout as usize).and_then(Option::as_ref) else {
                continue;
            };
            freed = exact_sum(&[freed, out.script.len() as u64]);
            if parent.live == 0 {
                below_zero = true;
                continue;
            }
            parent.live -= 1;
            if parent.live == 0 {
                freed = exact_sum(&[freed, at(rate::SLOT, outputs.len() as u64)]);
            }
        }
        // Each live count back as it was.
        for input in (0..body.input_count()).map(|i| body.input(i)) {
            if let Some(parent) = self.txs.get_mut(&input.prev) {
                let outputs = parent.outputs.as_deref();
                if below_zero {
                    // An outpoint named twice (no decoded transaction does):
                    // the live count read again from the table.
                    parent.live = live_of(outputs);
                } else if outputs
                    .and_then(|o| o.get(input.vout as usize))
                    .is_some_and(Option::is_some)
                {
                    parent.live += 1;
                }
            }
        }
        freed
    }

    fn judge_index(element: u64, offset: u64, limit: u64, needed: u64) -> Result<(), Stop> {
        if needed <= limit {
            return Ok(());
        }
        Err(Stop::ReaderDeclined(ReaderDecline {
            offset,
            element,
            bound: StreamMemoryBound::Index,
            limit,
            needed,
        }))
    }
}

//! The index's two public fold doors (bsv-rs#1033).
//!
//! An [`Element`]'s fields are public, and three of them are derived from
//! the others: a BUMP's `root` from its `levels`, a transaction's `txid` from
//! its `body.raw`, and the `body`'s version, inputs, outputs and lock time
//! from the same bytes. The decoder computes each while the bytes pass and
//! has no other constructor, so no bytes yield an element that disagrees with
//! itself; a caller that changes a field of a decoded element, or builds one
//! by hand, can hold one. The public [`BeefIndex::fold`] and
//! [`BeefIndex::fold_bump`] therefore work each derived value out again and
//! refuse an element whose own is another ([`Reason::ElementDisagrees`]),
//! before the headers are asked and before the index reads a field. The
//! crate's readers fold what their decoder yielded through the crate-private
//! `fold_decoded` and `fold_bump_decoded`, so nothing is computed twice on
//! the decode path; the BUMP's fold itself stands here beside its door.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{sha256d, Reader};

use super::index_bound::declined;
use super::{bump_root, BeefIndex, Bump, Element, Hash32, Headers, Reason, Refusal, Stop, TxBody};

impl BeefIndex {
    /// Folds one element in (the Lean's `fold`): the checks against the
    /// index and the headers, then the index grown by what the element adds.
    /// On a refusal the index is unchanged.
    ///
    /// The element need not come from this crate's decoder, so what it
    /// derives is worked out again first (bsv-rs#1033): a BUMP's root from
    /// its levels (levels that climb to no root are refused as the decoder
    /// refuses them), a transaction's txid and body from its raw bytes. An
    /// element whose own value is another is refused at its offset,
    /// [`Reason::ElementDisagrees`], the headers not asked.
    ///
    /// The walk's refusals alone are applied to a BUMP: one built by hand
    /// that the decoder refuses while it reads (a tree height over 64, an
    /// offset outside its level, a second leaf at an offset) folds when its
    /// root is the root its levels climb to; the index keeps a BUMP's height,
    /// root and proven txids, each of which the walk holds. The walk and the
    /// read are not counted in [`model_work`](Self::model_work): a caller
    /// that bounds its work counts them itself.
    ///
    /// # Errors
    ///
    /// A [`Stop`], the index unchanged: `Stop::Invalid` for an element that
    /// disagrees with itself (`Reason::ElementDisagrees`) or that the checks
    /// against the index refuse; `Stop::Spend` for a spend refused;
    /// `Stop::Unverifiable` when a check's context is absent.
    pub fn fold<H: Headers + ?Sized>(
        &mut self,
        element: &Element,
        headers: &H,
    ) -> Result<(), Stop> {
        follows(element)?;
        self.fold_decoded(element, headers)
    }

    /// [`fold`](Self::fold) for a BUMP whose header answer the caller already
    /// has (an asynchronous header lookup). The root is worked out again from
    /// the levels as `fold` does it, so `carried` is read only for a BUMP
    /// whose root is its levels'. A BUMP's `wire_len` is not worked out
    /// again: the index counts it in its work alone
    /// ([`model_work`](Self::model_work), saturating), and no check or proof
    /// reads it.
    ///
    /// # Errors
    ///
    /// As [`fold`](Self::fold): a [`Stop`], the index unchanged.
    pub fn fold_bump(&mut self, bump: &Bump, carried: bool) -> Result<(), Stop> {
        bump_follows(bump)?;
        self.fold_bump_decoded(bump, carried)
    }

    /// [`fold_bump`](Self::fold_bump) for a decoder's BUMP, its root trusted.
    pub(crate) fn fold_bump_decoded(&mut self, bump: &Bump, carried: bool) -> Result<(), Stop> {
        self.fold_bump_bounded(bump, carried)
    }

    /// [`fold_bump_decoded`](Self::fold_bump_decoded) under the caller's index
    /// bound, its tables grown through the door after the BUMP's own checks
    /// (#91): what its root and its txids cost is judged as one before any
    /// table changes, so a decline leaves the index as it was.
    pub(super) fn fold_bump_bounded(&mut self, bump: &Bump, carried: bool) -> Result<(), Stop> {
        if !carried {
            return Err(Refusal::new(
                bump.offset,
                Reason::RootNotCarried {
                    height: bump.block_height,
                    root: bump.root,
                },
            )
            .into());
        }
        bump_root(bump.offset, &bump.levels, true)?; // a proven txid's own-path step (BRC-240 3.2)
        let position = self.bumps.len() as u64;
        if self.ledger.limited() {
            // Each txid the BUMP carries is new to the proven table or a
            // pair new to the table of repeats (a txid it carries twice is
            // counted twice: the cost is the most it can take).
            let (mut first, mut again) = (0, 0);
            for txid in bump.proven() {
                match self.proven.get(txid) {
                    None => first += 1,
                    Some(_) => again += 1,
                }
            }
            let mut txids = self
                .proven
                .cost(first)
                .beside(self.proven_again.cost(again));
            if self.check_spends {
                // A repeat also enters `proven_last` (the last-carrier read),
                // at most one new entry per `again`.
                txids = txids.beside(self.proven_last.cost(again));
            }
            let cost = self.bumps.cost(1).then(txids);
            (self.ledger.judge_cost(cost)).map_err(|over| declined(bump.offset, over))?;
        }
        if !self.txs.is_empty() {
            self.floors_off(); // a BUMP after an entry: no straight reading folds one (#1793)
        }
        self.bumps
            .put(&mut self.ledger, (bump.block_height, bump.root))
            .map_err(|over| declined(bump.offset, over))?;
        let mut hashed = 0u64;
        for txid in bump.proven() {
            hashed += 1;
            let put = match self.proven.get(txid) {
                None => self.proven.put(&mut self.ledger, *txid, position).map(drop),
                Some(earliest) if *earliest != position => self
                    .proven_again
                    .put(&mut self.ledger, (*txid, position))
                    .map(drop)
                    .and_then(|()| self.note_later_carrier(*txid, position)),
                Some(_) => Ok(()),
            };
            // Judged above as one: nothing past it is asked.
            put.map_err(|over| declined(bump.offset, over))?;
        }
        let leaves: u64 = bump.levels.iter().map(|l| l.len() as u64).sum();
        let walk = 2 * leaves + 6 * bump.levels.len() as u64 * hashed;
        self.count_fold(bump.wire_len.saturating_add(walk + 1 + 2 * hashed));
        Ok(())
    }
}

/// `element`'s derived values are its own fields'.
fn follows(element: &Element) -> Result<(), Refusal> {
    match element {
        Element::Bump(bump) => bump_follows(bump),
        Element::Tx {
            offset, txid, body, ..
        } => {
            counted();
            if sha256d(&body.raw) == *txid && body_follows(*offset, body) {
                Ok(())
            } else {
                Err(Refusal::new(*offset, Reason::ElementDisagrees))
            }
        }
        Element::TxidOnly { .. } => Ok(()),
    }
}

/// `bump.root` is the root its levels climb to; levels that climb to none
/// are the walk's own refusal.
fn bump_follows(bump: &Bump) -> Result<(), Refusal> {
    counted();
    // The #1033 identity check: does the hand-built root climb from the levels.
    // The own-path step-decode rule (BRC-240 section 3.2) is a proof fold's, run
    // at `merkle_path_root` and the stream's `fold_bump`, not here, so the step
    // check stays off.
    if bump_root(bump.offset, &bump.levels, false)? == bump.root {
        Ok(())
    } else {
        Err(Refusal::new(bump.offset, Reason::ElementDisagrees))
    }
}

/// `body`'s fields are the ones its raw bytes hold, read as the decoder
/// reads a transaction whose leading byte is at `offset`: the bytes exactly
/// one transaction, every varint canonical.
fn body_follows(offset: u64, body: &TxBody) -> bool {
    read_matches(offset, body).unwrap_or(false)
}

fn read_matches(offset: u64, body: &TxBody) -> Option<bool> {
    let mut reader = Reader::new(&body.raw);
    let at = |reader: &Reader<'_>| offset.checked_add(reader.position() as u64);
    let mut same = reader.read_u32_le().ok()? == body.version;
    same &= reader.read_var_int().ok()? == body.inputs.len() as u64;
    for input in &body.inputs {
        if !same {
            return Some(false);
        }
        let prev_at = at(&reader)?;
        let prev: Hash32 = reader.read_bytes(32).ok()?.try_into().ok()?;
        let vout = reader.read_u32_le().ok()?;
        let script = script_range(&mut reader)?;
        let sequence = reader.read_u32_le().ok()?;
        same = input.at == prev_at
            && input.prev == prev
            && input.vout == vout
            && input.script == script
            && input.sequence == sequence;
    }
    same &= reader.read_var_int().ok()? == body.outputs.len() as u64;
    for output in &body.outputs {
        if !same {
            return Some(false);
        }
        let value_at = at(&reader)?;
        let satoshis = reader.read_u64_le().ok()?;
        let script = script_range(&mut reader)?;
        same = output.at == value_at && output.satoshis == satoshis && output.script == script;
    }
    same &= reader.read_u32_le().ok()? == body.lock_time;
    Some(same && reader.is_empty())
}

/// A script's place in the raw bytes: after its length varint, that long.
fn script_range(reader: &mut Reader<'_>) -> Option<std::ops::Range<usize>> {
    let length = reader.read_count().ok()?;
    let start = reader.position();
    reader.read_bytes(length).ok()?;
    Some(start..reader.position())
}

#[cfg(test)]
thread_local! {
    /// The elements this thread worked out again: the public doors' cost,
    /// which the crate's own readers never pay (`rederive_tests.rs`).
    static REDERIVED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn counted() {
    REDERIVED.with(|count| count.set(count.get() + 1));
}

#[cfg(not(test))]
fn counted() {}

/// The elements this thread has worked out again.
#[cfg(test)]
pub(super) fn rederived() -> u64 {
    REDERIVED.with(std::cell::Cell::get)
}

#[cfg(test)]
#[path = "rederive_tests.rs"]
mod tests;

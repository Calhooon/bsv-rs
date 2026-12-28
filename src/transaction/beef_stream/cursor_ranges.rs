//! The cursor reader's range checks: every field [`Cursor::from_binary`]
//! reads whose use could index, cast, sum or vouch for a proof is held,
//! before any use, to the values this crate's writer can produce, on every
//! target; a field whose use is guarded where it is used (the version word,
//! the counts left, an output's amount, an offset named in a refusal) is read
//! as written. The writer is the specification: a value it never writes is
//! refused in the words the reader uses for a cursor it cannot read
//! (`not a cursor: ...`), and an output script's length is read to a `usize`
//! by one rule whose width is a parameter, so a 32-bit target refuses what a
//! 64-bit one refuses, in the same class.
//!
//! What the writer always holds, and these checks read:
//! - a proven position names a BUMP of the cursor (the index the BUMP was
//!   folded at), and a later carrier of the same txid names a later BUMP than
//!   the earliest, which the proven set holds;
//! - a txid-only entry is proven (the fold refuses one no BUMP proves) and
//!   carries no coinbase height;
//! - a coinbase height is the height of a BUMP that carries the entry's txid;
//! - a held transaction's bytes end at or before the frame's position;
//! - a pause inside a held transaction names one of its inputs.
//!
//! [`Cursor::from_binary`]: super::Cursor::from_binary
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::Reader;

use super::{deferred::Deferred, BeefIndex, Hash32};

/// `value` as a `usize` on a target whose `usize` holds `width_bits` bits, or
/// `None` when it does not fit. The reader calls it at the target's own width
/// ([`usize::BITS`]); a test calls it at 32 on any host.
pub(super) fn fit(value: u64, width_bits: u32) -> Option<usize> {
    if width_bits < u64::BITS && value >> width_bits != 0 {
        return None;
    }
    crate::primitives::to_index(value).ok()
}

/// A length-prefixed byte string of the cursor. A length past the bytes left is
/// [`crate::Error::ReaderUnderflow`] on every target: a length that does not
/// fit the target's `usize` cannot be held by the bytes either, so it is the
/// same refusal, its `needed` the widest the target can name.
pub(super) fn var_bytes<'a>(r: &mut Reader<'a>) -> crate::Result<&'a [u8]> {
    let len = r.read_var_int()?;
    let needed = crate::primitives::saturating_usize(len);
    if needed > r.remaining() {
        return Err(crate::Error::ReaderUnderflow {
            needed,
            available: r.remaining(),
        });
    }
    r.read_bytes(needed)
}

// A `#[cfg(test)]` count of the later-carrier entries the coinbase branch of
// `BeefIndex::check_recorded_proofs` reads: the set indexed once, then each
// coinbase entry's own carriers. The read path pays nothing for it off
// `cfg(test)` (`note_coinbase_reads` is then a no-op). The work pin in the
// test module reads it on two cursor sizes.
#[cfg(test)]
thread_local! {
    static COINBASE_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Clears the coinbase-read count; the test module calls it before a read.
#[cfg(test)]
pub(super) fn reset_coinbase_reads() {
    COINBASE_READS.with(|c| c.set(0));
}

/// The coinbase-read count since the last reset.
#[cfg(test)]
pub(super) fn coinbase_reads() -> u64 {
    COINBASE_READS.with(std::cell::Cell::get)
}

/// Adds `k` to the coinbase-read count ([`COINBASE_READS`]).
#[cfg(test)]
fn note_coinbase_reads(k: u64) {
    COINBASE_READS.with(|c| c.set(c.get().saturating_add(k)));
}

/// Off `cfg(test)` the count is not kept, so this is a no-op the reader drops.
#[cfg(not(test))]
fn note_coinbase_reads(_k: u64) {}

impl BeefIndex {
    /// Holds the proof markers a cursor's bytes carry to the BUMPs it records:
    /// each proven position, each later carrier, each txid-only entry and each
    /// coinbase height, refusing a state this crate's writer never writes.
    pub(super) fn check_recorded_proofs(&self) -> Result<(), &'static str> {
        let bumps = self.bumps.len() as u64;
        if self.proven.values().any(|&place| place >= bumps) {
            return Err("a proven position");
        }
        for (txid, place) in &self.proven_again {
            match self.proven.get(txid) {
                Some(&earliest) if earliest < *place && *place < bumps => {}
                _ => return Err("a later proven position"),
            }
        }
        // The later carriers grouped by txid: a list sorted by (txid, place),
        // built when a coinbase entry is reached, so each coinbase entry reads
        // its own carriers by a range of it. The index is an ordered list read
        // by `partition_point`, not a new keyed collection beside the set, and
        // a cursor with no coinbase entry builds nothing.
        let mut sorted_again: Option<Vec<&(Hash32, u64)>> = None;
        // In txid order, so a cursor with faults in two entries is named the
        // same on every run (the table is a hash map).
        let mut txids: Vec<&Hash32> = self.txs.keys().collect();
        txids.sort_unstable();
        for txid in txids {
            let Some(entry) = self.txs.get(txid) else {
                continue;
            };
            if !entry.raw && (!self.proven.contains_key(txid) || entry.matured.is_some()) {
                return Err("a txid-only entry");
            }
            if let Some(matured) = entry.matured {
                let height = matured.height();
                // The places are this txid's own (its proven position and its
                // later carriers), so each carries it: the height decides.
                let carried_at_height = |place: u64| {
                    fit(place, usize::BITS)
                        .and_then(|p| self.bumps.get(p))
                        .is_some_and(|bump| bump.0 == height)
                };
                let again = sorted_again.get_or_insert_with(|| {
                    let mut v: Vec<&(Hash32, u64)> = self.proven_again.iter().collect();
                    v.sort_unstable();
                    note_coinbase_reads(v.len() as u64);
                    v
                });
                let lo = again.partition_point(|&&(t, _)| t < *txid);
                let hi = again.partition_point(|&&(t, _)| t <= *txid);
                note_coinbase_reads((hi - lo) as u64);
                let proven = self.proven.get(txid).copied().into_iter();
                let carriers = again
                    .get(lo..hi)
                    .unwrap_or_default()
                    .iter()
                    .map(|&&(_, place)| place);
                if !proven.chain(carriers).any(carried_at_height) {
                    return Err("a maturity height");
                }
            }
        }
        Ok(())
    }
}

/// A pause names a transaction the reading can return to: one at or after the
/// frame, or one held for a parent and released, before it (bsv-rs#240); and a
/// pause inside a held transaction names one of its inputs (the writer pauses
/// before an input it has not run). A pause at the frame names a transaction
/// the cursor does not carry, so its input is not judged here.
pub(super) fn check_pause(
    deferred: &Deferred,
    pos: u64,
    offset: u64,
    txid: &Hash32,
    input: u32,
) -> Result<(), &'static str> {
    if offset < pos && !deferred.is_ready(offset, txid) {
        return Err("a pause before its frame");
    }
    match deferred.held.get(&offset) {
        Some(held) if (input as usize) >= held.inputs.len() => Err("a pause past its inputs"),
        _ => Ok(()),
    }
}

impl BeefIndex {
    /// One fold counted: a step and its work. The writer writes both counters
    /// with no bound, so a cursor may carry any value of them: the sums
    /// saturate, never wrap.
    pub(super) fn count_fold(&mut self, work: u64) {
        self.steps = self.steps.saturating_add(1);
        self.work = self.work.saturating_add(work);
    }

    /// The atomic end's work (the Lean's `finish`: one pass over the table and
    /// the walk's fuel three times), its sums saturating as [`count_fold`]'s.
    ///
    /// [`count_fold`]: Self::count_fold
    pub(super) fn count_end(&mut self, entries: u64) {
        let fuel = entries.saturating_add(self.inputs).saturating_add(2);
        let end = entries.saturating_add(fuel.saturating_mul(3));
        self.work = self.work.saturating_add(end);
    }
}

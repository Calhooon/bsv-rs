//! The signing door, [`Beef::find_transaction_for_signing`]: a copy of a held
//! transaction with each input that names a held parent linked to it, under
//! the default link bounds (bsv-rs #749, #101); an entry held as raw bytes is
//! parsed for the call (#817). A child module of `beef`, moved out of
//! `beef.rs` whole to keep that file under its ratchet ceiling.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::link_weight::{self, heap_limit_error, wire_limit_error};
use super::{Beef, BeefLinkLimits};
use crate::transaction::beef_tx::BeefTx;
use crate::transaction::transaction::{outpoint_txid_name, Transaction};
use crate::transaction::txid::Txid;
use crate::Result;

impl Beef {
    /// Finds a transaction and links each input that has no source
    /// transaction to the one this BEEF holds under its txid, as
    /// `Beef.findTransactionForSigning` does (`Beef.ts:615-631` at
    /// `ts-stack@edf6e03`); until #603 the inputs were left unlinked.
    ///
    /// The answer is a detached copy: the BEEF keeps its own entry, and nothing
    /// done to the copy reaches it. Unlocking script templates are set on the
    /// copy and the copy is signed; until the signed transaction is put back
    /// through [`Beef::edit_tx`] (`beef.edit_tx(txid, |tx| *tx = signed)?`),
    /// every writer of this BEEF writes the entry's old bytes under its old
    /// txid. A merge of the signed transaction ([`Beef::merge_transaction`])
    /// is no way back: it adds the signed transaction under its new txid, and
    /// the unsigned entry stays held beside it and is still written. Signing a
    /// held transaction is therefore three calls: this door, `sign` on the
    /// copy, then `edit_tx`.
    ///
    /// An entry held as raw bytes (a proven transaction merged by
    /// [`Beef::merge_raw_tx`] with a BUMP index) is parsed for the call, as is
    /// a source it links; the entry keeps no parse (#817; `None` for a proven
    /// entry held raw until then, where the reference answers a transaction).
    ///
    /// `Ok(None)` when this BEEF holds no transaction for `txid` (absent, or a txid-only entry);
    /// `Err(`[`BeefResourceLimit`](crate::Error::BeefResourceLimit)`)` when the parents'
    /// clones would pass the [default](BeefLinkLimits::default) link bounds (bsv-rs #749): every
    /// clone is charged, the one for the first input naming a parent included, so an input naming
    /// one parent past 16 MiB of wire is refused here where
    /// [`find_atomic_transaction`](Self::find_atomic_transaction), which charges only the repeats,
    /// links it; `Ok(Some(_))` with the linked copy otherwise. A refusal by the bound is never read
    /// as absence (#101).
    ///
    /// # Errors
    ///
    /// [`Error::BeefResourceLimit`](crate::Error::BeefResourceLimit) when the wire or heap the
    /// parents' clones hold would pass [`BeefLinkLimits::DEFAULT_MAX_LINK_BYTES`] or
    /// [`BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES`]; the check runs before the clone that would
    /// pass them. This door takes no limits; the error's words name the linking doors' builders,
    /// which do not reach it. A caller that trusts its BEEF links under its own limits with
    /// [`find_atomic_transaction_limited`](Self::find_atomic_transaction_limited) (under
    /// [`BeefLinkLimits::unbounded`], for instance), whose answer also carries the BEEF's merkle
    /// paths.
    pub fn find_transaction_for_signing(&self, txid: Txid) -> Result<Option<Transaction>> {
        let Some(mut tx) = self
            .find_txid(txid)
            .and_then(BeefTx::parsed)
            .map(std::borrow::Cow::into_owned)
        else {
            return Ok(None);
        };
        // Each input that names a held parent is handed a FULL clone of that parent; a parent of
        // many outputs spent by many inputs is cloned once per input, the #749 shared-parent
        // re-materialization reached through this door too: a caller signing against an untrusted
        // BEEF (bsv-rs #749). Meter the wire and heap each clone holds under the default link
        // bounds and answer `Err(BeefResourceLimit)` on a trip, as `find_atomic_transaction`
        // answers an overrun of its own meter, which charges the repeats alone (#101); so the
        // signing door holds its memory inside the same isolate. A caller linking a large ancestry
        // it trusts uses `find_atomic_transaction_limited`/`with_budget` with
        // `BeefLinkLimits::unbounded`, which this convenience does not take.
        let (mut wire_used, mut heap_used) = (0u64, 0u64);
        for i in 0..tx.inputs().len() {
            let unlinked = tx
                .inputs()
                .get(i)
                .filter(|input| input.source_transaction.is_none());
            if let Some(input) = unlinked {
                let held = outpoint_txid_name(input).and_then(|t| self.find_txid(t));
                // A held parse is weighed before it is cloned; a raw entry
                // is parsed before it is weighed, so one parent past the
                // bound at most is built and dropped (#817).
                if let Some(found) = held.and_then(BeefTx::parsed) {
                    let (wire, heap) = link_weight::clone_weight(&found);
                    wire_used = wire_used.saturating_add(wire);
                    heap_used = heap_used.saturating_add(heap);
                    if wire_used > BeefLinkLimits::DEFAULT_MAX_LINK_BYTES {
                        return Err(wire_limit_error(BeefLinkLimits::DEFAULT_MAX_LINK_BYTES));
                    }
                    if heap_used > BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES {
                        return Err(heap_limit_error(
                            BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES,
                        ));
                    }
                    tx.replace_source(i, Some(Box::new(found.into_owned())));
                }
            }
        }
        Ok(Some(tx))
    }
}

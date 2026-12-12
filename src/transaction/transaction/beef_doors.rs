//! `Transaction`'s BEEF doors: the BEEF readers, the BEEF writers and the ancestry walk under them.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::Transaction;
use crate::primitives::SeededHashSet;
use crate::transaction::beef::{Beef, BeefLinkLimits};
use crate::transaction::beef_tx::{BeefTx, BEEF_V1, BEEF_V2};
use crate::transaction::{MerklePath, Txid};
use crate::Result;

impl Transaction {
    // ===================
    // BEEF Format Methods
    // ===================

    /// Parses a transaction from BEEF format and links its input ancestry
    /// under a budget, the default link bound
    /// [`BeefLinkLimits::default`](crate::transaction::BeefLinkLimits::default)
    /// ([`DEFAULT_MAX_LINK_BYTES`](crate::transaction::BeefLinkLimits::DEFAULT_MAX_LINK_BYTES)
    /// and its heap twin); a BEEF whose linking passes it is refused with
    /// [`BeefResourceLimit`](crate::Error::BeefResourceLimit). A caller that
    /// reads the subject's own fields (its txid, its outputs) and no ancestry
    /// takes [`from_beef_subject`](Self::from_beef_subject), which links
    /// nothing and meets no budget (#101).
    ///
    /// With no txid the target is `atomic_txid ?? the last entry` (the
    /// TypeScript SDK's `fromAnyBeef` fallback). Because the reader accepts a
    /// non-Atomic BEEF whatever the order of its entries (bsv-rs#240), the LAST
    /// entry is NOT guaranteed to be the bundle's dependency sink: another
    /// entry of the same BEEF may spend one of its outputs. A caller that needs
    /// a specific transaction out of a non-Atomic BEEF should name its txid
    /// (`Some(txid)`) or use Atomic BEEF
    /// ([`from_atomic_beef`](Self::from_atomic_beef)), rather than relying on
    /// `None`. To learn whether the last entry is spent by another entry,
    /// without keeping one source id per input, read
    /// [`Beef::last_entry_spend`](crate::transaction::Beef::last_entry_spend)
    /// or the streaming reader's
    /// [`StreamVerifier::last_entry_spend`](crate::transaction::StreamVerifier::last_entry_spend).
    /// That answer concerns the last full transaction written, this door's
    /// target unless a txid-only entry is written after it (then this door
    /// targets the txid-only entry and refuses).
    ///
    /// # Arguments
    ///
    /// * `beef` - The BEEF binary data
    /// * `txid` - Optional txid to extract (a [`Txid`] since #843b:
    ///   `Some(text.parse()?)` from text). If None, returns the Atomic BEEF's
    ///   subject, else the last entry's transaction (refused when the last
    ///   entry is a txid alone; no sink guarantee, above).
    ///
    /// # Returns
    ///
    /// The parsed transaction.
    ///
    /// # Errors
    ///
    /// What [`Beef::from_binary`] refuses; `Error::BeefResourceLimit` when
    /// linking the target's ancestry passes the default bound;
    /// `Error::TransactionError` when the BEEF holds no entry or holds no
    /// transaction of the target's txid (a txid-only entry among them).
    pub fn from_beef(beef: &[u8], txid: Option<Txid>) -> Result<Self> {
        Self::from_beef_with_limits(beef, txid, &BeefLinkLimits::default())
    }

    /// As [`from_beef`](Self::from_beef), but with an explicit
    /// [`BeefLinkLimits`].
    ///
    /// The default `from_beef` refuses an answer whose input ancestry would
    /// re-materialize a shared parent far beyond the BEEF's own size (bsv-rs
    /// #749, a memory-exhaustion denial of service reached through the overlay
    /// lookup resolver and every other door that parses a stranger's BEEF). A
    /// caller linking a large BEEF whose source it TRUSTS passes
    /// [`BeefLinkLimits::unbounded`](crate::transaction::BeefLinkLimits::unbounded)
    /// to restore the old, unbounded linking. The txid is a [`Txid`] since
    /// #843b, as [`from_beef`](Self::from_beef)'s is; with no txid the last
    /// entry of a non-Atomic BEEF is not guaranteed to be the dependency sink
    /// (bsv-rs#240, see [`from_beef`](Self::from_beef)).
    ///
    /// # Errors
    ///
    /// As [`from_beef`](Self::from_beef), the bound being `limits`.
    pub fn from_beef_with_limits(
        beef: &[u8],
        txid: Option<Txid>,
        limits: &BeefLinkLimits,
    ) -> Result<Self> {
        let parsed = Beef::from_binary(beef)?;

        // Route through `find_atomic_transaction` so the returned transaction
        // carries its merkle path and linked input sources, matching the
        // TypeScript `Transaction.fromBEEF` (which resolves the target txid and
        // then calls `Beef.findAtomicTransaction` -> `addInputProof`). Cloning
        // the parsed transaction alone would drop the BUMP, because bumps live
        // in `Beef::bumps` and are referenced by `BeefTx::bump_index` rather
        // than being stored inside the transaction.
        // Target resolution order is the TS SDK's, verbatim
        // (`Transaction.fromAnyBeef`, ts-stack packages/sdk
        // src/transaction/Transaction.ts): `txid ?? beef.atomicTxid ??
        // lastTx.txid`. The middle preference matters: an Atomic BEEF names its
        // subject in the header, and wallet serializers do NOT all place the
        // subject last in wire order. Falling straight to `txs.last()` handed
        // back a PARENT for such beefs: the wrong pick behind the
        // zanaadu#284 stored-BEEF corruption and a wrong-subject hazard for any
        // caller validating "the" transaction of an atomic submit.
        let target = match txid {
            Some(id) => id,
            None => match parsed.atomic_txid {
                Some(atomic) => atomic,
                None => parsed.txs().last().map(BeefTx::txid).ok_or_else(|| {
                    crate::Error::TransactionError("No transactions in BEEF".to_string())
                })?,
            },
        };
        parsed
            .find_atomic_transaction_limited(target, limits)?
            .ok_or_else(|| {
                crate::Error::TransactionError(format!("Transaction {target} not found in BEEF"))
            })
    }

    /// Parses a transaction from Atomic BEEF format and links its input
    /// ancestry under a budget, the default link bound
    /// [`BeefLinkLimits::default`](crate::transaction::BeefLinkLimits::default),
    /// as [`from_beef`](Self::from_beef) does; a caller that reads the
    /// subject alone takes [`from_beef_subject`](Self::from_beef_subject)
    /// (#101).
    ///
    /// The atomic txid in the BEEF header identifies the transaction to return.
    ///
    /// It does not judge BRC-95's atomic rule on the subject's graph (an entry
    /// the subject does not reach is not refused here): that rule is the
    /// readers', [`Beef::verify_valid`] and the streaming reader's.
    ///
    /// # Errors
    ///
    /// What [`Beef::from_binary`] refuses; `Error::TransactionError` for a BEEF
    /// with no atomic prefix (`Not an Atomic BEEF format`) or whose subject is
    /// not held as a transaction (`Atomic transaction not found`);
    /// `Error::BeefResourceLimit` when linking the subject's ancestry passes
    /// the default bound.
    pub fn from_atomic_beef(beef: &[u8]) -> Result<Self> {
        Self::from_atomic_beef_with_limits(beef, &BeefLinkLimits::default())
    }

    /// As [`from_atomic_beef`](Self::from_atomic_beef), but with an explicit
    /// [`BeefLinkLimits`]; see
    /// [`from_beef_with_limits`](Self::from_beef_with_limits) for the #749 bound.
    ///
    /// # Errors
    ///
    /// As [`from_atomic_beef`](Self::from_atomic_beef), the bound being
    /// `limits`.
    pub fn from_atomic_beef_with_limits(beef: &[u8], limits: &BeefLinkLimits) -> Result<Self> {
        let parsed = Beef::from_binary(beef)?;

        let txid = parsed.atomic_txid.ok_or_else(|| {
            crate::Error::TransactionError("Not an Atomic BEEF format".to_string())
        })?;

        parsed
            .find_atomic_transaction_limited(txid, limits)?
            .ok_or_else(|| {
                crate::Error::TransactionError("Atomic transaction not found".to_string())
            })
    }

    /// Parses a BEEF and returns its SUBJECT alone — the target transaction
    /// with its own fields (txid, outputs), WITHOUT linking its input ancestry.
    ///
    /// Linking populates each input's `source_transaction`; it never changes
    /// the subject's own txid or outputs. A door that reads only the subject (a
    /// lookup resolver caching a txid, or reading an advertisement's output)
    /// therefore gets the same answer here, without paying — or being refused
    /// by — the #749 re-materialization bound that [`from_beef`](Self::from_beef)
    /// applies for the ancestry it does not use. Target resolution is
    /// `from_beef`'s: `txid ?? atomic_txid ?? the last entry`, with the same
    /// caveat: the last entry of a non-Atomic BEEF is not guaranteed to be the
    /// dependency sink (bsv-rs#240); name the txid or use Atomic BEEF, and see
    /// [`Beef::last_entry_spend`](crate::transaction::Beef::last_entry_spend).
    ///
    /// # Errors
    ///
    /// As [`from_beef`](Self::from_beef), but no bound: nothing is linked.
    pub fn from_beef_subject(beef: &[u8], txid: Option<Txid>) -> Result<Self> {
        let parsed = Beef::from_binary(beef)?;
        let target = match txid {
            Some(id) => id,
            None => match parsed.atomic_txid {
                Some(atomic) => atomic,
                None => parsed.txs().last().map(BeefTx::txid).ok_or_else(|| {
                    crate::Error::TransactionError("No transactions in BEEF".to_string())
                })?,
            },
        };
        parsed
            .find_txid(target)
            .and_then(|b| b.tx().cloned())
            .ok_or_else(|| {
                crate::Error::TransactionError(format!("Transaction {target} not found in BEEF"))
            })
    }

    /// Serializes this transaction to BEEF format.
    ///
    /// This method walks the `source_transaction` chain for each input,
    /// collecting all ancestor transactions and their merkle proofs until
    /// it reaches transactions whose `merkle_path` proves them (a 64-byte
    /// transaction's path is set aside and its inputs are walked,
    /// CVE-2017-12842).
    /// The entries are written in the order the walk collects them — each
    /// entry's sources above it, this transaction last (BRC-62's rule) —
    /// not the dependency order [`Beef::to_binary`](crate::transaction::Beef)
    /// sorts a BEEF a caller assembles by hand into. Since 0.8.8: until
    /// then the sort could place a proven ancestor after this transaction,
    /// so a reader taking the last entry ([`from_beef`](Self::from_beef)
    /// with no txid) read the ancestor, not this transaction.
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skips inputs with missing source transactions.
    ///   If false, returns an error if any source transaction is missing.
    ///
    /// # Returns
    ///
    /// The BEEF binary data containing this transaction and all required ancestors.
    ///
    /// # Errors
    ///
    /// Returns an error if `allow_partial` is false and any input is missing
    /// its source transaction.
    pub fn to_beef(&self, allow_partial: bool) -> Result<Vec<u8>> {
        let mut beef = self.ancestry_beef(BEEF_V2, allow_partial)?;
        beef.to_binary()
    }

    /// Serializes this transaction and its ancestors to BEEF V1 format.
    ///
    /// BEEF V1 (BRC-62) has no TXID-only entries, for a reader that takes no V2 (BRC-96).
    /// This method is identical to `to_beef()` but produces V1 format output: the
    /// entries in the order the walk collects them, this transaction last (BRC-62's
    /// rule; see [`to_beef`](Self::to_beef)).
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skips inputs with missing source transactions.
    ///   If false, returns an error if any source transaction is missing.
    ///
    /// # Returns
    ///
    /// The BEEF V1 binary data containing all ancestor transactions and merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns an error if `allow_partial` is false and any input is missing
    /// its source transaction.
    pub fn to_beef_v1(&self, allow_partial: bool) -> Result<Vec<u8>> {
        let mut beef = self.ancestry_beef(BEEF_V1, allow_partial)?;
        beef.to_binary()
    }

    /// Serializes this transaction to Atomic BEEF format.
    ///
    /// The Atomic BEEF format (BRC-95) includes a 4-byte prefix `0x01010101`,
    /// followed by this transaction's TXID, and then the BEEF data containing
    /// only this transaction and its dependencies, this transaction last on the
    /// wire (BRC-62's rule; see [`to_beef`](Self::to_beef)): the closure is
    /// sorted as [`Beef::to_binary_atomic`] sorts it and this transaction is
    /// then moved last (since 0.8.8; until then a graph holding a proven
    /// entry beside a missing source left it ahead of the proven ones), while
    /// `Beef::to_binary_atomic` on a BEEF a caller assembles by hand keeps
    /// its documented dependency sort.
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skips inputs with missing source transactions.
    ///   If false, returns an error if any source transaction is missing.
    ///
    /// # Returns
    ///
    /// The Atomic BEEF binary data.
    ///
    /// # Errors
    ///
    /// Returns an error if `allow_partial` is false and any input is missing
    /// its source transaction.
    pub fn to_atomic_beef(&self, allow_partial: bool) -> Result<Vec<u8>> {
        let mut beef = self.ancestry_beef(BEEF_V2, allow_partial)?;
        beef.to_binary_atomic_subject_last(self.txid())
    }

    /// The BEEF of this transaction and its ancestry under `version`'s word,
    /// the entries in the order [`collect_ancestors`](Self::collect_ancestors)
    /// builds — each entry's sources above it, this transaction last (BRC-62's
    /// rule) — held in that order for writing, without the Beef-level
    /// dependency sort: a BEEF these doors write ends with this transaction,
    /// as the reference's transaction door writes what it collects without a
    /// sort (`ts-stack@edf6e03` `Transaction.ts:1787-1839`), while its
    /// `Beef.toBinary` — and this crate's — still sorts a BEEF a caller
    /// assembles by hand. The atomic door sorts its closure as
    /// [`Beef::to_binary_atomic`] does and then moves this transaction last
    /// (0.8.8's fold), where `Beef::to_binary_atomic` on a BEEF a caller
    /// assembles by hand writes the sort alone. Until 0.8.8 the doors sorted, so a graph holding
    /// a proven entry beside a missing source wrote the subject before it.
    fn ancestry_beef(&self, version: u32, allow_partial: bool) -> Result<Beef> {
        let mut beef = Beef::with_version(version);

        // Collect all ancestors in dependency order
        let mut seen_txids: SeededHashSet<String> = SeededHashSet::default();
        let mut ancestors: Vec<Transaction> = Vec::new();
        // Every proof met, with the txid it proves, in the walk's order.
        let mut proofs: Vec<(Txid, MerklePath)> = Vec::new();

        self.collect_ancestors(allow_partial, &mut seen_txids, &mut ancestors, &mut proofs)?;

        // The proofs merged as BUMPs, a block's folded in one pass where that
        // is exact, and the ancestors in dependency order, each entry alone
        // (#764's fold), its index the last BUMP holding its txid (#1165).
        beef.merge_ancestry(&proofs, ancestors);

        beef.hold_order();
        Ok(beef)
    }

    /// Collects ancestor transactions and their merkle proofs.
    ///
    /// The ancestry walk:
    /// - If this transaction has a `merkle_path` it is proven and not descended;
    ///   a transaction of the length that collides with a merkle inner node
    ///   (CVE-2017-12842) is judged unproven, its path set aside, and the walk
    ///   descends its inputs and keeps its sources, like any unproven one
    /// - Otherwise, collect ancestors from each input's `source_transaction` first
    /// - Ancestors are returned in dependency order (oldest first)
    /// - Merkle proofs are deduplicated by block height and computed root
    ///
    /// The walk is depth first with an explicit stack, not recursive (0.3.35,
    /// bsv-stack-lean #57), in the recursive walk's order: inputs from the
    /// last to the first, a txid already collected skipped on entry, a
    /// transaction collected after its sources. Each collected transaction is
    /// a copy WITHOUT its ancestry (the BEEF needs its bytes, not its sources;
    /// an input with no `source_txid` gets its source's id), where the
    /// recursive walk cloned every ancestor's whole ancestry again, which made
    /// `to_beef` quadratic in a chain's depth. The reference walks with an
    /// explicit stack too (`@bsv/sdk` `Transaction.toBEEF`).
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skip inputs with missing source transactions
    /// * `seen_txids` - Set of already-processed txids (for cycle detection)
    /// * `ancestors` - Output vector of ancestor transactions in dependency order
    /// * `proofs` - Output: every merkle path met, with the txid it proves, in
    ///   the walk's order; the caller merges them into BUMPs
    fn collect_ancestors(
        &self,
        allow_partial: bool,
        seen_txids: &mut SeededHashSet<String>,
        ancestors: &mut Vec<Transaction>,
        proofs: &mut Vec<(Txid, MerklePath)>,
    ) -> Result<()> {
        let mut stack: Vec<Frame> = Vec::new();
        let mut entering: Option<&Transaction> = Some(self);
        loop {
            if let Some(tx) = entering.take() {
                enter_ancestor(tx, seen_txids, ancestors, proofs, &mut stack);
            }

            let Some(top) = stack.last_mut() else {
                return Ok(());
            };
            if top.inputs_left == 0 {
                // After processing all ancestors, add this transaction
                let Some(frame) = stack.pop() else {
                    return Ok(());
                };
                seen_txids.insert(frame.txid);
                ancestors.push(frame.tx.clone_for_beef());
                continue;
            }
            top.inputs_left -= 1;
            let i = top.inputs_left;
            let Some(input) = top.tx.inputs().get(i) else {
                continue;
            };
            if let Some(source_tx) = input.source_transaction.as_deref() {
                entering = Some(source_tx);
            } else if !allow_partial {
                // Missing source transaction and not allowing partial
                let source_txid = input
                    .source_txid
                    .map_or_else(|| "unknown".to_string(), |txid| txid.to_string());
                return Err(crate::Error::TransactionError(format!(
                    "Missing source transaction for input {i} (txid: {source_txid}). \
                     Set allow_partial=true to skip missing source transactions."
                )));
            }
            // If allow_partial and source_transaction is None, just skip this input
        }
    }
}

/// An unproven or set-aside (64-byte) transaction whose sources are being
/// collected by `Transaction::collect_ancestors`, and how many of its inputs
/// (counted from the last) are left to visit.
struct Frame<'a> {
    tx: &'a Transaction,
    txid: String,
    inputs_left: usize,
}

/// The step of `Transaction::collect_ancestors` that enters one transaction:
/// skipped when its txid is already collected; a claimed proof kept and the
/// transaction collected, or (a 64-byte transaction's path set aside) stacked
/// to have its sources collected; an unproven one stacked the same way.
fn enter_ancestor<'a>(
    tx: &'a Transaction,
    seen_txids: &mut SeededHashSet<String>,
    ancestors: &mut Vec<Transaction>,
    proofs: &mut Vec<(Txid, MerklePath)>,
    stack: &mut Vec<Frame<'a>>,
) {
    let txid = tx.id();
    if seen_txids.contains(&txid) {
        // Already collected: skip it.
    } else if let Some(ref merkle_path) = tx.merkle_path {
        // A proof is claimed: its path is merged as a BUMP
        // (`Beef::merge_ancestry`, by block height and computed
        // root); the entry later takes the index of the BUMP
        // holding its txid (none for a claim that does not hold
        // it). A 64-byte transaction's path is set aside
        // (CVE-2017-12842, `is_ambiguous_merkle_leaf`): the walk
        // descends its inputs and keeps its sources; any other
        // length is not descended.
        proofs.push((tx.txid(), merkle_path.clone()));

        if crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf(tx.to_binary().len()) {
            // Set aside: descend its inputs as an unproven
            // transaction's; the Frame adds it to `ancestors` once
            // its sources are collected, so it is added exactly once.
            stack.push(Frame {
                tx,
                txid,
                inputs_left: tx.inputs().len(),
            });
        } else {
            seen_txids.insert(txid);
            ancestors.push(tx.clone_for_beef());
        }
    } else {
        // Not proven: collect its sources first, last input first
        // (like the TypeScript SDK) for the dependency order.
        stack.push(Frame {
            tx,
            txid,
            inputs_left: tx.inputs().len(),
        });
    }
}

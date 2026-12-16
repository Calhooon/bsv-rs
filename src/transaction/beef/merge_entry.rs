//! The per-entry door of [`Beef::merge_beef`] (#621 and its fold): a source
//! entry merged by the reference's conditions, a raw one under the txid it
//! holds, hashed no second time.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::super::beef_tx::BeefTx;
use super::super::merkle_path::MerkleNode;
use super::super::txid::Txid;
use super::Beef;
use crate::primitives::{sha256d, SeededHashMap};

impl Beef {
    /// Merges one source entry of [`merge_beef`](Self::merge_beef) as the
    /// reference's `#mergeBeefTxEntry` does (`ts-stack@edf6e03`
    /// `Beef.ts:950-967`; go-sdk@2ca481c `MergeBeefTxWithTxid`,
    /// `transaction/beef.go:984-1000`): a txid-only entry is appended only
    /// where the target holds nothing under its txid; a raw or parsed one
    /// only where the target holds nothing or holds the txid alone (that
    /// entry replaced in its place, `#replaceOrAppendTx`, `:531-540`). An
    /// entry the target holds raw or parsed is left as it is, its BUMP index
    /// and the source links a [`merge_transaction`](Self::merge_transaction)
    /// gave it kept; until #621's fold it was replaced and its index
    /// rescanned (the last BUMP holding it).
    ///
    /// A raw entry is filed under the txid the source entry holds
    /// ([`BeefTx::held_txid`]: the decoder's hash of the same bytes, or
    /// `merge_raw_tx`'s), else under the hash of its bytes, never under
    /// `txid()`'s reading of its fields (only the test door
    /// `Transaction::with_cached_bytes_for_test` plants a cache that is not
    /// its fields' serialization). Until #621 every raw entry was hashed
    /// again (one `sha256d` and one clone of the body per entry); the
    /// reference hashes twice per entry (`:842-846`, `BeefTx.ts:105-115`),
    /// go-sdk keeps the map's txid (`beef.go:1010-1017`).
    pub(super) fn merge_beef_entry(&mut self, tx: &BeefTx) {
        if tx.is_txid_only() {
            // `merge_txid_only` keeps a held entry, as `:952-957` does.
            self.merge_txid_only(tx.txid());
            return;
        }
        // No source bump index: the BUMP is found by scanning
        // self.bumps, as `#mergeRawTxEntry(btx._rawTx)` passes none.
        // Framed: `merge_beef`'s verdict checked them as the writers' check
        // does (a raw entry held without its parse scanned, `one_transaction`;
        // every other a parse's bytes or its serialization; #817, #621).
        if let Some((raw, txid)) = self.unheld_entry(tx) {
            self.store_raw_entry(BeefTx::from_framed_raw_tx(raw, None), txid);
        }
    }

    /// A source entry with data as [`merge_beef_entry`](Self::merge_beef_entry)
    /// stores it: its written form (#621's second fold: its bytes, a parsed
    /// entry's serialization included, as the reference's snapshot holds every
    /// entry raw, `BeefTx.fromReader`, `BeefTx.ts:288-311`, so
    /// `#mergeBeefTxEntry`'s `_tx` branch is never reached from `mergeBeef`;
    /// no transaction object, link or path of its own) and the txid it is filed
    /// under ([`filed_txid`]); `None` where the entry has no bytes or the
    /// target holds the txid raw or parsed.
    fn unheld_entry(&self, tx: &BeefTx) -> Option<(Vec<u8>, Txid)> {
        let raw = tx.written_tx_bytes()?;
        let txid = filed_txid(tx, &raw);
        (!self.holds_a_transaction(&txid)).then(|| (raw.into_owned(), txid))
    }

    /// [`merge_beef_entry`](Self::merge_beef_entry) with the entry's BUMP index
    /// resolved from `bump_of` (a txid to the last BUMP whose level 0 holds
    /// it and the first leaf of that hash in it, built once over the merged
    /// bumps by [`resolved_bump_leaves`](Self::resolved_bump_leaves)) in place
    /// of [`try_to_validate_bump_index`](Self::try_to_validate_bump_index)
    /// scanning a bump's level 0 for the entry's txid. Used by
    /// [`merge_beefs`](Self::merge_beefs)' one-pass fold, so placing many
    /// entries against one compound BUMP is linear, not quadratic.
    ///
    /// The resolved index and the flagged leaf are those the scan finds and
    /// [`contains_and_mark`](super::super::merkle_path::MerklePath::contains_and_mark)
    /// marks: the index alone would early-return from `try_to_validate_bump_index`
    /// without flagging the leaf, so the leaf is flagged here
    /// ([`flag_resolved_leaf`](Self::flag_resolved_leaf)). An entry in no
    /// BUMP is stored without an index, as the scan that finds nothing leaves it.
    // Reached only through `merge_beefs`, the key-value store's token merge.
    #[cfg_attr(
        not(feature = "kvstore"),
        allow(dead_code, reason = "reached by `kvstore` alone")
    )]
    pub(super) fn merge_beef_entry_indexed(
        &mut self,
        tx: &BeefTx,
        bump_of: &SeededHashMap<Txid, (usize, usize)>,
    ) {
        if tx.is_txid_only() {
            self.merge_txid_only(tx.txid());
            return;
        }
        if let Some((raw, txid)) = self.unheld_entry(tx) {
            let placed = bump_of.get(&txid).copied();
            self.store_raw_entry(
                BeefTx::from_framed_raw_tx(raw, placed.map(|(i, _)| i)),
                txid,
            );
            if let Some(leaf) = placed {
                self.flag_resolved_leaf(leaf);
            }
        }
    }

    /// The txid-to-(BUMP, first level-0 leaf) map `try_to_validate_bump_index`
    /// would resolve per entry, built once over the merged bumps: a level-0
    /// hash to the last BUMP holding it (the scan's `rposition`) and the first
    /// leaf of that hash in that BUMP (the one
    /// [`contains_and_mark`](super::super::merkle_path::MerklePath::contains_and_mark)
    /// marks). Placing and flagging many entries is then O(1) each.
    pub(in crate::transaction) fn resolved_bump_leaves(
        &self,
    ) -> SeededHashMap<Txid, (usize, usize)> {
        let mut map: SeededHashMap<Txid, (usize, usize)> = SeededHashMap::default();
        for (i, bump) in self.bumps().iter().enumerate() {
            for (j, leaf) in bump.level0().iter().enumerate() {
                // A level-0 hash, flagged or not, keyed as the txid its bytes
                // name, as `contains_and_mark` reads a leaf (`holds`).
                if let Some(hash) = leaf.hash().map(crate::transaction::MerkleHash::as_txid) {
                    match map.get(&hash) {
                        // The same BUMP already holds the hash: keep its
                        // first leaf, as `contains_and_mark` marks the first.
                        Some(&(bi, _)) if bi == i => {}
                        // An earlier BUMP, or none: this later BUMP wins.
                        _ => {
                            map.insert(hash, (i, j));
                        }
                    }
                }
            }
        }
        map
    }

    /// Flags the level-0 leaf `(bump, leaf)` a scan's `contains_and_mark` would
    /// flag for an entry placed with a resolved BUMP index, restoring the leaf
    /// flag `try_to_validate_bump_index` sets when it scans: the resolved index
    /// alone early-returns from it without the flag.
    pub(in crate::transaction) fn flag_resolved_leaf(&mut self, (bump, leaf): (usize, usize)) {
        if let Some(l) = self
            .bump_mut(bump)
            .and_then(|b| b.path.first_mut())
            .and_then(|level0| level0.get_mut(leaf))
        {
            if let Some(hash) = l.node.hash() {
                l.node = MerkleNode::Txid(hash.as_txid());
            }
        }
    }

    /// The positions of the source's entries in the order the reference's
    /// `toBinary` would write them (`#getSerializedBytes`, `Beef.ts:360-373`),
    /// the source unchanged: held order for a BEEF read from bytes and not
    /// touched since (the reference returns the bytes it read, `:363-364`,
    /// `:1268-1270`; the rows' wire mark), else the sort when it needs one,
    /// else the held order (`:354-358`). #621's second fold; held order
    /// always until then. An edit is a reason to sort, as
    /// `synchronizeNestedTransactionMutations` makes it (`:342-352`): every
    /// door that changes an entry sets the sort mark (#843b; an entry
    /// mutated through `tx_mut` was read here with the inputs its refresh
    /// would give it until then).
    pub(super) fn written_order(&self) -> Vec<usize> {
        if self.wire_order() || !self.needs_sort() {
            return (0..self.txs().len()).collect();
        }
        let inputs: Vec<&[Txid]> = self.txs().iter().map(BeefTx::input_txids).collect();
        super::dependency_order(self.txs(), &inputs).0
    }

    /// True when the BEEF holds `txid` raw or parsed, not as a txid alone.
    fn holds_a_transaction(&self, txid: &Txid) -> bool {
        self.position(txid)
            .and_then(|i| self.txs().get(i))
            .is_some_and(|entry| !entry.is_txid_only())
    }

    /// Stores a raw entry built under `txid` (its bytes' double SHA-256,
    /// the caller's word, not checked here) with its index,
    /// else the last BUMP holding it, in the place of an entry of the txid
    /// ([`replace_or_append`](Self::replace_or_append), #764): the one body of
    /// both raw doors.
    pub(super) fn store_raw_entry(&mut self, new_tx: BeefTx, txid: Txid) -> usize {
        let idx = self.replace_or_append(new_tx.with_txid(txid));
        self.try_to_validate_bump_index(idx);
        self.mark_mutated();
        idx
    }
}

/// The txid a source entry with data is filed under: the txid the entry holds
/// ([`BeefTx::held_txid`]: the decoder's hash of the same bytes, or
/// `merge_raw_tx`'s), else the hash of its written bytes, never `txid()`'s
/// reading of its fields (#621).
pub(super) fn filed_txid(tx: &BeefTx, raw: &[u8]) -> Txid {
    // The double SHA-256 of the bytes is the txid in wire order.
    tx.held_txid()
        .unwrap_or_else(|| Txid::from_wire_bytes(sha256d(raw)))
}

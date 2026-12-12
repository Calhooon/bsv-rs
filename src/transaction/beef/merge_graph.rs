//! `merge_transaction`: a transaction and the graph it carries, merged as
//! the reference's `mergeTransaction` merges it (#764).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::super::beef_tx::BeefTx;
use super::super::transaction::Transaction;
use super::Beef;
use crate::primitives::SeededHashSet;

impl Beef {
    /// Merges a transaction, its merkle path and the source transactions its
    /// inputs carry into this BEEF, as the reference's `mergeTransaction`
    /// does (`ts-stack@edf6e03` `Beef.ts:875-901`; go-sdk@2ca481c
    /// `transaction/beef.go:875-912`).
    ///
    /// The walk is a stack, the transaction first and then each input's
    /// `source_transaction` from the first input on (`#queueSourceTransactions`,
    /// `:858-863`), each txid merged once per call. A transaction carrying a
    /// `merkle_path` has it merged through [`merge_bump`](Self::merge_bump)
    /// and takes the index that returns (`#mergeTransactionEntry`,
    /// `:849-856`): a path whose BUMP this BEEF holds (the same height and
    /// root) is combined into it, no second BUMP. One without a path takes
    /// the last BUMP holding its txid as any level-0 leaf (flagged on the way, #765), as [`merge_raw_tx`](Self::merge_raw_tx)
    /// does. An entry whose proof does not vouch
    /// ([`BeefTx::proof_vouches`]: no index, or a 64-byte entry the
    /// ambiguous-length rule sets aside, CVE-2017-12842) has its sources
    /// merged and walked in turn; one whose proof vouches stops the walk.
    /// An entry of the same txid already held is replaced in its
    /// place, as `merge_raw_tx` replaces it (`#replaceOrAppendTx`,
    /// `:531-540`), so an ancestor merged by hand before is one entry still
    /// and a graph merged again moves no entry.
    ///
    /// The transaction's merkle path is merged through
    /// [`merge_bump`](Self::merge_bump), which judges nothing; a caller that
    /// takes the path from outside checks it before the merge, as that
    /// door's documentation says.
    ///
    /// The transaction given is stored as given (its source links and each
    /// input's held spent output kept); each ancestor is stored as a copy
    /// without its own source links or held spent outputs (they are entries
    /// of this BEEF, and no BEEF's bytes carry a held output, #1180),
    /// so the walk is linear in the graph's size, where the reference holds
    /// the caller's objects (the #764 parity note). Until #764 the
    /// transaction alone was stored, its path never written as a BUMP and no
    /// ancestor merged: a caller that re-merges an in-memory entry meant to
    /// stand alone (a root to prune or split from its ancestry) keeps that
    /// one-entry merge with `merge_raw_tx(tx.to_binary(), None)`.
    #[allow(
        clippy::indexing_slicing,
        reason = "the walk stored the root, so a BEEF that holds it has a position for it"
    )]
    pub fn merge_transaction(&mut self, tx: Transaction) -> &BeefTx {
        let root = tx.txid();
        let mut visited = SeededHashSet::default();
        let mut stack = vec![&tx];
        while let Some(current) = stack.pop() {
            let txid = current.txid();
            if !visited.insert(txid) {
                continue;
            }
            let bump = current.merkle_path.clone().map(|p| self.merge_bump(p));
            let idx = self.push_transaction(txid, current.clone_for_beef(), bump);
            // An entry whose proof vouches stops the walk; one that does not
            // (no index, or a 64-byte entry the ambiguous-length rule sets
            // aside, CVE-2017-12842, `proof_vouches`) has its sources merged
            // and walked in turn, so a set-aside entry's source is kept.
            if !self.txs().get(idx).is_some_and(BeefTx::proof_vouches) {
                let sources = current.inputs().iter().rev();
                stack.extend(sources.filter_map(|i| i.source_transaction.as_deref()));
            }
        }
        let idx = self.position(&root).unwrap_or_else(|| self.txs().len() - 1);
        let bump = self.txs()[idx].bump_index_as_written();
        // The same txid in the same place: no key moves.
        self.replace_entry(idx, BeefTx::from_tx(tx, bump).with_txid(root));
        &self.txs()[idx]
    }
}

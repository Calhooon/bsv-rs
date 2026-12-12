//! Which BUMP proves a held transaction, and the door that attaches it
//! (#101): one rule for the index ([`Beef::find_bump_index`], which
//! [`Beef::find_bump`] answers through) and one for the attachment
//! ([`Beef::link_proof`] for one entry, [`Beef::link_proofs`] for every
//! entry), the rule the merge doors already apply to an entry they store
//! (`try_to_validate_bump_index`, the reference's `#tryToValidateBumpIndex`,
//! `Beef.ts:1329-1340` at `ts-stack@57c5f130`), so no caller reads
//! [`Beef::bumps`] to find an index and hands it to
//! [`Beef::set_bump_index`].
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{Beef, BeefTx, MerklePath, Txid};
use crate::{Error, Result};

impl Beef {
    /// The position in [`bumps`](Self::bumps) of the BUMP that proves
    /// `txid`: the LAST BUMP holding the txid at level 0, flagged as a txid
    /// or not, as the reference's `findBump` answers from its index
    /// (`Beef.ts:570-586` at `ts-stack@57c5f130`, a `Map.set` over the BUMPs
    /// in order). [`find_bump`](Self::find_bump) is this index's BUMP.
    ///
    /// `None` when no BUMP holds the txid, and for an entry the readers set
    /// aside (the BEEF contract of `docs/CONTRACTS.md`), which
    /// answers as one with no proof whatever its BUMP holds
    /// (`BeefTx::proof_vouches`). The answer does not read the entry's own
    /// index: an entry with no index, or one naming another BUMP, gets the
    /// BUMP that proves it here, and [`link_proof`](Self::link_proof) is the
    /// door that writes it into the entry.
    ///
    /// ```
    /// use bsv_rs::transaction::{Beef, MerklePath, Transaction};
    ///
    /// let tx = Transaction::new();
    /// let mut beef = Beef::new();
    /// beef.merge_bump(MerklePath::from_coinbase_txid(tx.txid(), 800_000));
    /// assert_eq!(beef.find_bump_index(tx.txid()), Some(0));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    pub fn find_bump_index(&self, txid: Txid) -> Option<usize> {
        // An entry the readers set aside (the BEEF contract of
        // `docs/CONTRACTS.md`) answers as one with no proof, so a caller reading this
        // word to decide "proven" is right with no change of its own.
        if self
            .find_txid(txid)
            .is_some_and(BeefTx::is_ambiguous_merkle_leaf_entry)
        {
            return None;
        }
        self.bumps().iter().rposition(|b| b.contains(txid))
    }

    /// The BUMP [`find_bump_index`](Self::find_bump_index) names.
    pub(super) fn bump_proving(&self, txid: Txid) -> Option<&MerklePath> {
        self.find_bump_index(txid).and_then(|i| self.bumps().get(i))
    }

    /// Attaches to the entry held under `txid` the BUMP that proves it, as
    /// the merge doors attach one to an entry they store (the reference's
    /// `#tryToValidateBumpIndex`, `Beef.ts:1329-1340` at `ts-stack@57c5f130`):
    /// an entry with no index takes the LAST BUMP holding its txid at level
    /// 0 (the rule of [`find_bump_index`](Self::find_bump_index)), whose leaf
    /// is then flagged as a txid; an entry that names an index already keeps
    /// it, as the reference keeps one. Answers the entry's
    /// [`BeefTx::bump_index`] after the call: `None` when no BUMP holds the
    /// txid, and for an entry the readers set aside (the BEEF contract of
    /// `docs/CONTRACTS.md`), which is given the index as a merge gives it one
    /// and answers as unproven to every public proof word.
    ///
    /// The answer is an index, never a verdict: an index the entry already
    /// named is answered as held, whether or not that BUMP holds the txid
    /// (an index past the BUMPs included), and a BUMP holding the txid is
    /// not a root checked against a chain. [`Beef::verify_valid`] and
    /// [`Transaction::verify`](crate::transaction::Transaction::verify)
    /// decide "proven".
    ///
    /// An entry given an index is no longer as read and the BEEF is marked
    /// for a sort, as after [`set_bump_index`](Self::set_bump_index); an entry
    /// left as it was moves no mark and lends no BUMP, so a BEEF read from
    /// bytes stays as read.
    ///
    /// ```
    /// use bsv_rs::transaction::{Beef, MerklePath, Transaction};
    ///
    /// let tx = Transaction::new();
    /// let mut beef = Beef::new();
    /// beef.merge_raw_tx(tx.to_binary(), None)?;
    /// assert_eq!(beef.link_proof(tx.txid())?, None); // no BUMP holds it
    /// beef.merge_bump(MerklePath::from_coinbase_txid(tx.txid(), 800_000));
    /// beef.set_bump_index(tx.txid(), None)?; // an entry left with no index
    /// assert_eq!(beef.link_proof(tx.txid())?, Some(0));
    /// assert_eq!(beef.find_txid(tx.txid()).unwrap().bump_index(), Some(0));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::BeefError`], the BEEF unchanged, when no entry holds `txid`
    /// (the words of [`set_bump_index`](Self::set_bump_index)'s refusal).
    pub fn link_proof(&mut self, txid: Txid) -> Result<Option<usize>> {
        let position = self
            .position(&txid)
            .ok_or_else(|| Error::BeefError(format!("{txid} does not exist in this Beef")))?;
        Ok(self.link_at(position).1)
    }

    /// [`link_proof`](Self::link_proof) for every entry, in the order held:
    /// each entry with no index takes the last BUMP holding its txid at
    /// level 0, its leaf flagged; an entry that names an index keeps it.
    /// Answers how many entries were given an index (an entry the readers
    /// set aside counted, as written, though its public word stays `None`).
    /// The BEEF is marked as [`link_proof`](Self::link_proof) marks it when
    /// one was.
    ///
    /// ```
    /// use bsv_rs::transaction::{Beef, MerklePath, Transaction};
    ///
    /// let tx = Transaction::new();
    /// let mut beef = Beef::new();
    /// beef.merge_raw_tx(tx.to_binary(), None)?;
    /// assert_eq!(beef.link_proofs(), 0); // no BUMP holds it
    /// beef.merge_bump(MerklePath::from_coinbase_txid(tx.txid(), 800_000));
    /// // `merge_bump` attaches the BUMP itself; nothing is left to link.
    /// assert_eq!(beef.link_proofs(), 0);
    /// assert_eq!(beef.find_txid(tx.txid()).unwrap().bump_index(), Some(0));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    pub fn link_proofs(&mut self) -> usize {
        (0..self.txs().len())
            .filter(|&position| self.link_at(position).0)
            .count()
    }

    /// The one body of both doors: the merge doors' rule at `position`, the
    /// marks an attached index owes, and the entry's public word after it.
    fn link_at(&mut self, position: usize) -> (bool, Option<usize>) {
        let linked = self.try_to_validate_bump_index(position);
        if linked {
            self.mark_mutated();
        }
        let bump = self.txs().get(position).and_then(BeefTx::bump_index);
        (linked, bump)
    }
}

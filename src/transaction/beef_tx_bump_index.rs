//! The two bump-index accessors of [`BeefTx`]: the rule-applied
//! [`BeefTx::bump_index`] (`None` for an entry the ambiguous-length rule sets
//! aside, CVE-2017-12842) and the as-written
//! [`BeefTx::bump_index_as_written`] (the index every writer writes). Out of
//! line from `beef_tx.rs`; each method is the one that stood there, unchanged.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::BeefTx;

impl BeefTx {
    /// The bump index this entry's proof is read through — `None` for an
    /// entry the ambiguous-length rule sets aside (CVE-2017-12842), which is
    /// judged as an unproven transaction, so a caller that reads this word to
    /// decide "proven" is right with no change of its own. The index exactly
    /// as the entry's bytes carry it is
    /// [`bump_index_as_written`](Self::bump_index_as_written); that one every
    /// writer writes, so a round trip of a bundle's bytes is identical.
    pub fn bump_index(&self) -> Option<usize> {
        if self.proof_vouches() {
            self.bump_index
        } else {
            None
        }
    }

    /// The bump index exactly as the entry's bytes carry it, whatever its
    /// length. The writers write this (a round trip of a bundle's bytes is
    /// identical); the proof doors read it to judge the claim's consistency
    /// before the ambiguous-length rule sets a 64-byte entry aside. Unlike
    /// [`bump_index`](Self::bump_index) it does not answer through the rule.
    pub fn bump_index_as_written(&self) -> Option<usize> {
        self.bump_index
    }
}

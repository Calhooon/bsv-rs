//! The two bump-index accessors of [`BeefTx`]: the rule-applied
//! [`BeefTx::bump_index`] (`None` for an entry the ambiguous-length rule sets
//! aside, CVE-2017-12842) and the as-written
//! [`BeefTx::bump_index_as_written`] (the index every writer writes). Out of
//! line from `beef_tx.rs`; each method is the one that stood there, unchanged.
//! Beside them, the read of an entry's BUMP index from its bytes.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::BeefTx;
use crate::primitives::Reader;
use crate::{Error, Result};

/// An entry's BUMP index, read at the varint's full width and kept by
/// [`kept_bump_index`].
pub(super) fn read_bump_index(reader: &mut Reader<'_>) -> Result<usize> {
    kept_bump_index(reader.read_var_int()?)
}

/// A BUMP index read at the varint's full width, as an entry keeps it. One
/// above `u32::MAX` is refused as `Error::BeefError` on every target: no BEEF
/// holds that many BUMPs, and a 32-bit index cannot hold it, so every target
/// answers it alike and an index kept is written back as read. The entry
/// reader and the whole-bundle reader both keep an index through here.
pub(crate) fn kept_bump_index(index: u64) -> Result<usize> {
    let past = || Error::BeefError(format!("BUMP index {index} is above u32::MAX"));
    if index > u64::from(u32::MAX) {
        return Err(past());
    }
    crate::primitives::to_index(index).map_err(|_| past())
}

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

//! [`SpentTransaction`], the one interface the interpreter reads a spending transaction
//! through, and its implementation by [`TxSighashCache`], which owns its lists. The
//! implementation that borrows the caller's bytes is `in_place.rs` (#1851).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::panic::{RefUnwindSafe, UnwindSafe};

use super::{TxInput, TxSighashCache, SIGHASH_CHRONICLE, SIGHASH_FORKID};

/// One input of a [`SpentTransaction`].
#[derive(Clone, Copy)]
pub(crate) struct SpentInput<'a> {
    /// The outpoint's txid, in wire order.
    pub(crate) txid: &'a [u8; 32],
    /// The outpoint's index.
    pub(crate) output_index: u32,
    /// The unlocking script.
    #[cfg(feature = "transaction")]
    pub(crate) script: &'a [u8],
    /// The sequence number.
    pub(crate) sequence: u32,
}

/// A spending transaction with the sighash midstates its inputs share, whoever holds its
/// bytes. `Sync`: the inputs of one transaction are judged on several threads. The auto traits
/// are named because the public `Spend` holds one behind a pointer and has them all.
pub(crate) trait SpentTransaction: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// The version.
    fn version(&self) -> i32;

    /// The lock time.
    fn locktime(&self) -> u32;

    /// The number of inputs.
    fn input_count(&self) -> usize;

    /// The number of outputs.
    #[cfg(feature = "transaction")]
    fn output_count(&self) -> usize;

    /// The input at `index`.
    fn input(&self, index: usize) -> Option<SpentInput<'_>>;

    /// The amount and the locking script of the output at `index`.
    #[cfg(feature = "transaction")]
    fn output(&self, index: usize) -> Option<(u64, &[u8])>;

    /// [`TxSighashCache::hashing_work`] of this transaction.
    fn hashing_work(&self, input_index: usize, subscript: &[u8], scope: u32, owed: u8)
        -> (u64, u8);

    /// [`TxSighashCache::sighash_dispatched_for_signing`] of this transaction; `None` for an
    /// index that names no input, whose signature then verifies against nothing.
    fn digest(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> Option<[u8; 32]>;
}

impl SpentTransaction for TxSighashCache {
    fn version(&self) -> i32 {
        Self::version(self)
    }

    fn locktime(&self) -> u32 {
        Self::locktime(self)
    }

    fn input_count(&self) -> usize {
        self.inputs().len()
    }

    #[cfg(feature = "transaction")]
    fn output_count(&self) -> usize {
        self.outputs().len()
    }

    fn input(&self, index: usize) -> Option<SpentInput<'_>> {
        let input: &TxInput = self.inputs().get(index)?;
        Some(SpentInput {
            txid: &input.txid,
            output_index: input.output_index,
            #[cfg(feature = "transaction")]
            script: &input.script,
            sequence: input.sequence,
        })
    }

    #[cfg(feature = "transaction")]
    fn output(&self, index: usize) -> Option<(u64, &[u8])> {
        let output = self.outputs().get(index)?;
        Some((output.satoshis, &output.script))
    }

    fn hashing_work(
        &self,
        input_index: usize,
        subscript: &[u8],
        scope: u32,
        owed: u8,
    ) -> (u64, u8) {
        Self::hashing_work(self, input_index, subscript, scope, owed)
    }

    fn digest(
        &self,
        input_index: usize,
        subscript: &[u8],
        satoshis: u64,
        scope: u32,
    ) -> Option<[u8; 32]> {
        // The original and Chronicle digests are the reference's `one` for an
        // index past the inputs (`SignatureHashOriginal`), which
        // `sighash_dispatched_for_signing` gives without reading past them; the
        // BIP-143 preimage reads the input, so a FORKID scope's signature at an
        // index that names none verifies against nothing.
        if scope & SIGHASH_FORKID == 0 || scope & SIGHASH_CHRONICLE != 0 {
            return Some(self.sighash_dispatched_for_signing(
                input_index,
                subscript,
                satoshis,
                scope,
            ));
        }
        self.inputs().get(input_index)?;
        Some(self.sighash_dispatched_for_signing(input_index, subscript, satoshis, scope))
    }
}

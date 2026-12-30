//! Where a sighash preimage is written: a buffer the caller hashes, or straight into the hash
//! (#1851).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::encoding::Writer;

/// What the writers of a preimage write into.
pub(super) trait PreimageSink {
    /// Writes `bytes`.
    fn bytes(&mut self, bytes: &[u8]);

    /// Writes `value` as a `CompactSize`.
    fn var_int(&mut self, value: u64);
}

impl PreimageSink for Writer {
    fn bytes(&mut self, bytes: &[u8]) {
        self.write_bytes(bytes);
    }

    fn var_int(&mut self, value: u64) {
        self.write_var_int(value);
    }
}

#[cfg(feature = "transaction")]
impl PreimageSink for crate::primitives::hash::Sha256d {
    fn bytes(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }

    fn var_int(&mut self, value: u64) {
        self.update(&crate::primitives::encoding::to_var_int(value));
    }
}

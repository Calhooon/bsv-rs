//! The `Debug` of a transaction's parts, owned and borrowed: the derive's
//! output, field for field, save the metadata, which prints its names, each
//! value `<redacted>` (a caller's content, #1671), as `Transaction`'s own
//! `Debug` prints it (`fields.rs`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt::{Debug, Formatter, Result};

use serde_json::Value;

use super::fields::{TransactionParts, TransactionPartsMut};
use crate::primitives::SeededHashMap;
use crate::transaction::{MerklePath, TransactionInput, TransactionOutput};
use crate::util::debug_redact::names;

/// The parts' fields, borrowed alike from the owned and the borrowed form.
struct Shown<'a> {
    version: u32,
    inputs: &'a [TransactionInput],
    outputs: &'a [TransactionOutput],
    lock_time: u32,
    metadata: &'a SeededHashMap<String, Value>,
    merkle_path: &'a Option<MerklePath>,
}

impl Shown<'_> {
    fn fmt(&self, f: &mut Formatter<'_>, name: &str) -> Result {
        f.debug_struct(name)
            .field("version", &self.version)
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .field("lock_time", &self.lock_time)
            .field("metadata", &names(self.metadata.keys()))
            .field("merkle_path", self.merkle_path)
            .finish()
    }
}

impl Debug for TransactionParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let shown = Shown {
            version: self.version,
            inputs: &self.inputs,
            outputs: &self.outputs,
            lock_time: self.lock_time,
            metadata: &self.metadata,
            merkle_path: &self.merkle_path,
        };
        shown.fmt(f, "TransactionParts")
    }
}

impl Debug for TransactionPartsMut<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        let shown = Shown {
            version: *self.version,
            inputs: self.inputs,
            outputs: self.outputs,
            lock_time: *self.lock_time,
            metadata: self.metadata,
            merkle_path: self.merkle_path,
        };
        shown.fmt(f, "TransactionPartsMut")
    }
}

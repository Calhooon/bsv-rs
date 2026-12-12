//! The node's content checks on a transaction's bytes, in the Lean's order,
//! shared by every door that judges a transaction (the stream's fold, the
//! whole-BEEF structure door and the reachability walks). Moved from
//! `beef_stream.rs` to keep that file under its line ceiling; the rules and
//! their citations are unchanged, and the names stay reachable as
//! `beef_stream::{check_transaction, no_transaction, MAX_MONEY}` through a
//! re-export.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{InputRef, OutputRef, Reason, Refusal};
use crate::primitives::{SeededHashSet, SeededState};

/// The two counts that make a transaction's bytes no transaction, in the
/// node's order: no input ([`Reason::NoInputs`]), then no output
/// ([`Reason::NoOutputs`]). The rule is the sibling's, cited not restated:
/// bsv-script-lean@87f0461 `lean/BsvScript/TxRules.lean:85-86`
/// (`checkTransactionCommon_vinEmpty`, `checkTransactionCommon_voutEmpty`).
/// Every path of this crate that judges a transaction asks this.
pub(crate) fn no_transaction(inputs: usize, outputs: usize) -> Option<Reason> {
    if inputs == 0 {
        Some(Reason::NoInputs)
    } else if outputs == 0 {
        Some(Reason::NoOutputs)
    } else {
        None
    }
}

// [SRC] sibling@87f0461 TxRules.lean:25.
pub(crate) const MAX_MONEY: u64 = 2_100_000_000_000_000;

// [SRC] sibling@87f0461 TxRules.lean:31-38,101-110; reading #68.
pub(super) fn is_coinbase(inputs: &[InputRef]) -> bool {
    matches!(inputs, [i] if i.prev == [0; 32] && i.vout == u32::MAX)
}

pub(crate) fn check_transaction(
    offset: u64,
    inputs: &[InputRef],
    outputs: &[OutputRef],
    bump_index: Option<u64>,
) -> Result<(), Refusal> {
    if bump_index.is_none() && is_coinbase(inputs) {
        return Err(Refusal::new(offset, Reason::UnprovenCoinbase));
    }
    if let Some(reason) = no_transaction(inputs.len(), outputs.len()) {
        return Err(Refusal::new(offset, reason));
    }
    // [SRC] sibling@87f0461 TxRules.lean:25,88-93. Output checks precede inputs.
    let mut total = 0;
    for output in outputs {
        if output.satoshis > MAX_MONEY || output.satoshis > MAX_MONEY - total {
            return Err(Refusal::new(output.at, Reason::ValueOutOfRange));
        }
        total += output.satoshis;
    }
    if !is_coinbase(inputs) {
        let mut seen =
            SeededHashSet::with_capacity_and_hasher(inputs.len(), SeededState::default());
        for input in inputs {
            if input.prev == [0; 32] && input.vout == u32::MAX {
                return Err(Refusal::new(input.at, Reason::NullOutpoint));
            }
            if !seen.insert((input.prev, input.vout)) {
                return Err(Refusal::new(input.at, Reason::DuplicateInput));
            }
        }
    }
    Ok(())
}

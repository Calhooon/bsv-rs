//! The index's side of the memory budget (#91): the caller's figure, the
//! index judged by what it holds now, and the decline a door's refusal
//! becomes, named by the reader at the moment it is made.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::door::Over;
use super::memory_budget::{ReaderDecline, StreamMemoryBound};
use super::{BeefIndex, Stop};

/// The index's side of the bound: the caller's figure, recorded by a setter
/// and handed to the index's [`Ledger`](super::door::Ledger) at each call.
/// Local policy, kept with the reader's
/// [`Evaluation`](super::evaluation::Evaluation): absent from a cursor and
/// from the index's value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct IndexBound {
    pub(super) limit: Option<u64>,
}

impl IndexBound {
    pub(super) const NONE: Self = Self { limit: None };
}

/// The decline of the entry at `offset` an ask of the door passed; the
/// element it names is the reader's to write ([`naming`]).
pub(super) fn declined(offset: u64, over: Over) -> Stop {
    Stop::ReaderDeclined(ReaderDecline {
        offset,
        element: 0,
        bound: StreamMemoryBound::Index,
        limit: over.limit,
        needed: over.needed,
    })
}

/// `stop`, an index decline among it naming element `element`: the reader
/// names it where it stands when the decline is made, never from an earlier
/// moment.
pub(super) fn naming(stop: Stop, element: u64) -> Stop {
    match stop {
        Stop::ReaderDeclined(mut decline) if decline.bound == StreamMemoryBound::Index => {
            decline.element = element;
            Stop::ReaderDeclined(decline)
        }
        other => other,
    }
}

impl BeefIndex {
    /// The index bound, judged by what the index holds now: the decline of
    /// element `element` at `offset` past it.
    pub(super) fn within_index(
        &self,
        bound: IndexBound,
        element: u64,
        offset: u64,
    ) -> Result<(), Stop> {
        if bound.limit.is_none() {
            return Ok(());
        }
        self.ledger
            .judge(0)
            .map_err(|over| naming(declined(offset, over), element))
    }
}

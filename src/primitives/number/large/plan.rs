//! How the transform computes a product (#514, the design's steps L3 and
//! L4): the one plan type of the two forms, `ntt` on 64-bit pointers and
//! `ntt32` on 32-bit ones, and the words of buffer a plan holds, which is
//! what each form's planner bounds. The choice among plans is each form's
//! own.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

/// How a product is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Plan {
    /// The whole product in one transform of `2^log` coefficients of `bits`
    /// bits, the lowest `peel` coefficients computed beside it.
    Whole { log: u32, bits: u32, peel: usize },
    /// The longer operand in blocks of `block` coefficients, each block's
    /// product one transform of `2^log`, the shorter's transforms reused.
    Blocks { log: u32, bits: u32, block: usize },
    /// No transform the form admits holds the product: the longer operand is
    /// halved.
    Split,
}

impl Plan {
    /// The transform words the plan holds at once.
    pub(super) fn buffer_words(self, square: bool) -> usize {
        match self {
            Self::Whole { log, peel, .. } => ((4 - usize::from(square)) << log) + 3 * peel,
            Self::Blocks { log, .. } => 6 << log,
            Self::Split => 0,
        }
    }
}

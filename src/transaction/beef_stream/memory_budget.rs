//! The memory budget a caller sets on the streaming readers (#91):
//! [`StreamMemoryBudget`], whose rustdoc states what it bounds, the decline
//! past a bound ([`ReaderDecline`]), and where the bound is judged: the
//! element's, at every length the decoder reads, before the bytes it promises
//! are kept, and again at every call by what the reader holds then. Off by
//! default: a valid BEEF is never refused for its size unless a caller sets a
//! bound.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use sha2::Digest;

use super::{
    AsyncStreamVerifier, BeefDecoder, BeefStream, BumpBuilder, BumpFixed, BumpVarint, Cursor,
    Element, Frame, InputRef, Judge, Leaf, OutputRef, Refusal, St, Step, StreamError,
    StreamVerifier, TxBuilder, TxField, TxFixed, TxRun, TxVarint, Verdict,
};

/// What a streaming reader may hold, in bytes by its own count.
///
/// Its bound defaults to `None`, which bounds nothing: every valid BEEF reads
/// as it does with no budget. Past a bound the reader stops with a
/// [`ReaderDecline`], which says nothing about the bytes: never an invalid
/// verdict and never a valid one. So a caller that sets a budget asks
/// [`Verdict::is_decline`] before [`Verdict::is_valid`]: `is_valid()` is
/// `false` for a decline, which is not "invalid". A script's resource limit is
/// a decline carried inside one input's refusal
/// ([`SpendRefusal::Resource`](super::SpendRefusal::Resource)); this one is the
/// reader's, with no spend to carry it, so it is [`Verdict::ReaderDeclined`],
/// an arm of its own.
///
/// What it bounds: [`element_bytes`](Self::element_bytes), the element the
/// reader holds while it reads it. It does not bound the index the verifiers
/// keep across elements, nor the memory of a spend check while it runs, which
/// the interpreter's own budgets bound
/// ([`StreamVerifier::set_memory_limit`](super::StreamVerifier::set_memory_limit)).
///
/// A budget set or tightened on a reader that holds something (inside an
/// element, an element read and not folded) is judged at the next call,
/// before it reads on, and a reader past it declines there. A decline is
/// kept: every later call answers it. A budget is local policy, absent from a
/// [`Cursor`]: set it again after a `resume`. The cursor taken after a decline
/// stands before the element declined, so a resume reads that element again:
/// with no budget it reads on, since its caller chose no bound; under the same
/// budget it declines again at the same element and offset, and under a
/// tighter one no later.
///
/// Construct one with [`Self::new`] and its setter; fields remain readable,
/// and destructuring outside this crate requires `..`. No struct expression
/// builds one there:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::beef_stream::StreamMemoryBudget) -> bsv_rs::transaction::beef_stream::StreamMemoryBudget {
///     bsv_rs::transaction::beef_stream::StreamMemoryBudget { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::beef_stream::StreamMemoryBudget) -> bsv_rs::transaction::beef_stream::StreamMemoryBudget {
///     value
/// }
/// ```
///
/// ```
/// use bsv_rs::transaction::beef_stream::StreamMemoryBudget;
///
/// let budget = StreamMemoryBudget::new().with_element_bytes(Some(64 * 1024));
/// assert_eq!(budget.element_bytes, Some(64 * 1024));
/// assert_eq!(StreamMemoryBudget::new(), StreamMemoryBudget::default());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamMemoryBudget {
    /// The most the one element in hand may hold, while the reader reads it;
    /// `None` bounds nothing.
    ///
    /// A transaction holds its raw bytes and one [`InputRef`] an input and one
    /// [`OutputRef`] an output, each at its size in this build; a BUMP holds
    /// its table of levels (one vector header a level of its tree height) and
    /// each leaf read, at the size of a [`Leaf`] and of its place in the set of
    /// offsets read. Judged at each field before its bytes are kept, at a
    /// script's length before any byte of the script is (with the input's
    /// sequence and reference it promises), at a BUMP's tree height before its
    /// table is made and at each leaf before it is kept. Left out: a growing
    /// vector's room past its length (as it doubles, never more than its
    /// length again), the spare buckets of the set of offsets, and the
    /// allocator's rounding.
    pub element_bytes: Option<u64>,
}

crate::util::non_exhaustive::assert_no_drop!(
    StreamMemoryBudget,
    bsv_rs::transaction::beef_stream::StreamMemoryBudget
);

impl StreamMemoryBudget {
    /// A budget that bounds nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            element_bytes: None,
        }
    }

    /// Sets the bound on the element in hand.
    #[must_use]
    pub const fn with_element_bytes(mut self, limit: Option<u64>) -> Self {
        self.element_bytes = limit;
        self
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::StreamMemoryBound;
/// The bound of a [`StreamMemoryBudget`] a reading passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamMemoryBound {
    /// [`StreamMemoryBudget::element_bytes`].
    Element,
}
}

/// A reader stopped at a bound its caller set ([`StreamMemoryBudget`]).
///
/// A decline is local policy: it says nothing about the bytes, so the BEEF is
/// neither invalid nor valid by it, and the same bytes may read to their end
/// under a larger budget. It is carried as [`Verdict::ReaderDeclined`] and
/// [`StreamError::ReaderDeclined`].
///
/// An answer this crate produces, so it is `#[non_exhaustive]`: read its
/// fields; no struct expression builds one outside the crate.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::transaction::beef_stream::ReaderDecline) -> bsv_rs::transaction::beef_stream::ReaderDecline {
///     bsv_rs::transaction::beef_stream::ReaderDecline { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::transaction::beef_stream::ReaderDecline) -> bsv_rs::transaction::beef_stream::ReaderDecline {
///     value
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReaderDecline {
    /// The stream offset of the leading byte of the element that passed the
    /// bound.
    pub offset: u64,
    /// The position on the wire, from 0, of the element that passed the
    /// bound.
    pub element: u64,
    /// The bound passed.
    pub bound: StreamMemoryBound,
    /// The bound's figure, as the caller set it.
    pub limit: u64,
    /// The bytes the bound would have had to admit where the reading stopped:
    /// more than `limit`, and the whole element may need more still.
    pub needed: u64,
}

crate::util::non_exhaustive::assert_no_drop!(
    ReaderDecline,
    bsv_rs::transaction::beef_stream::ReaderDecline
);

impl ReaderDecline {
    /// The decline at `offset` of element `element`, which needs `needed`
    /// bytes where `bound` admits `limit`.
    #[must_use]
    pub const fn new(
        offset: u64,
        element: u64,
        bound: StreamMemoryBound,
        limit: u64,
        needed: u64,
    ) -> Self {
        Self {
            offset,
            element,
            bound,
            limit,
            needed,
        }
    }
}

impl fmt::Display for ReaderDecline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bound = match self.bound {
            StreamMemoryBound::Element => "element",
        };
        write!(
            f,
            "the reader declined at its {bound} memory bound: element {} at offset {} needs {} bytes, the limit is {}",
            self.element, self.offset, self.needed, self.limit
        )
    }
}

/// What stops a bounded decode: invalid bytes, or the caller's bound.
pub(super) enum Halt {
    Refused(Refusal),
    Declined(ReaderDecline),
}

impl Halt {
    /// As a [`BeefStream`] answers it.
    pub(super) fn into_error(self) -> StreamError {
        match self {
            Self::Refused(refusal) => StreamError::Refused(refusal),
            Self::Declined(decline) => StreamError::ReaderDeclined(decline),
        }
    }

    /// As a verifier answers it.
    pub(super) fn into_verdict(self) -> Verdict {
        match self {
            Self::Refused(refusal) => refusal.into(),
            Self::Declined(decline) => Verdict::ReaderDeclined(decline),
        }
    }
}

/// The bytes a leaf of a BUMP holds: itself in its level, and its place in the
/// set of offsets read.
const LEAF_HELD: u64 = (size_of::<Leaf>() + size_of::<(u8, u64)>()) as u64;

/// The bytes a BUMP's table of levels holds a level.
const LEVEL_HELD: u64 = size_of::<Vec<Leaf>>() as u64;

/// The exact sum of `parts`, `u64::MAX` when it overflows: a figure past every
/// bound below `u64::MAX`, so no such bound is passed by a sum that wrapped or
/// saturated.
fn exact_sum(parts: &[u64]) -> u64 {
    parts
        .iter()
        .try_fold(0u64, |sum, part| sum.checked_add(*part))
        .unwrap_or(u64::MAX)
}

/// The bytes `n` values of `T` hold, `u64::MAX` when the product overflows.
fn slots<T>(n: usize) -> u64 {
    (n as u64).saturating_mul(size_of::<T>() as u64)
}

/// The decoder's side of the element bound: the caller's budget, of which it
/// reads the element's figure, and the decline once a length passed it. With
/// no figure set every door below answers before it counts anything.
pub(super) struct ElementBound {
    budget: StreamMemoryBudget,
    declined: Option<ReaderDecline>,
}

impl ElementBound {
    /// No bound, as every decoder starts.
    pub(super) const NONE: Self = Self {
        budget: StreamMemoryBudget::new(),
        declined: None,
    };

    /// Whether `needed`, what the element at `offset` (the `element`th on the
    /// wire) would hold, is within `limit`: the decline is kept when not.
    fn fits(&mut self, limit: u64, element: u64, offset: u64, needed: u64) -> bool {
        if needed <= limit {
            return true;
        }
        self.declined = Some(ReaderDecline::new(
            offset,
            element,
            StreamMemoryBound::Element,
            limit,
            needed,
        ));
        false
    }

    /// Passes `field` into the transaction in hand (its hash and its raw
    /// bytes) when the bound admits it and the `ahead` bytes it promises:
    /// `false`, and nothing kept, past the bound.
    pub(super) fn absorb(
        &mut self,
        element: u64,
        tx: &mut TxBuilder,
        field: &[u8],
        ahead: impl FnOnce() -> u64,
    ) -> bool {
        if let Some(limit) = self.budget.element_bytes {
            let needed = exact_sum(&[tx_held(tx), field.len() as u64, ahead()]);
            if !self.fits(limit, element, tx.offset, needed) {
                return false;
            }
        }
        tx.hasher.update(field);
        tx.raw.extend_from_slice(field);
        true
    }

    /// Whether the BUMP in hand may hold the table of levels a valid tree
    /// height (`kind` [`BumpFixed::TreeHeight`], `height` 1 to 64) promises,
    /// judged before the table is made; admitted under a bound, the table is
    /// made at that height, so it holds what was admitted.
    pub(super) fn admits_height(
        &mut self,
        element: u64,
        bump: &mut BumpBuilder,
        kind: BumpFixed,
        height: u8,
    ) -> bool {
        let Some(limit) = self.budget.element_bytes else {
            return true;
        };
        if kind != BumpFixed::TreeHeight || !(1..=64).contains(&height) {
            return true;
        }
        let admitted = self.fits(limit, element, bump.offset, u64::from(height) * LEVEL_HELD);
        if admitted {
            bump.levels.reserve_exact(usize::from(height));
        }
        admitted
    }

    /// Whether the BUMP in hand may hold one leaf more, at a leaf's offset
    /// (`kind` [`BumpVarint::LeafOffset`]).
    pub(super) fn admits_leaf(
        &mut self,
        element: u64,
        kind: BumpVarint,
        bump: &BumpBuilder,
    ) -> bool {
        let Some(limit) = self.budget.element_bytes else {
            return true;
        };
        if kind != BumpVarint::LeafOffset {
            return true;
        }
        let needed = exact_sum(&[bump_held(bump), LEAF_HELD]);
        self.fits(limit, element, bump.offset, needed)
    }

    /// The decline kept, else the bound judged against what is held now:
    /// `held` answers the element's place on the wire, its offset and what it
    /// holds, and is asked only when a bound is set.
    fn judge(&mut self, held: impl FnOnce() -> (u64, u64, u64)) -> Option<ReaderDecline> {
        if let Some(decline) = &self.declined {
            return Some(decline.clone());
        }
        let limit = self.budget.element_bytes?;
        let (element, offset, needed) = held();
        if self.fits(limit, element, offset, needed) {
            None
        } else {
            self.declined.clone()
        }
    }
}

/// What a transaction in hand holds: its raw bytes and a reference an input
/// and an output read.
fn tx_held(tx: &TxBuilder) -> u64 {
    exact_sum(&[
        tx.raw.len() as u64,
        slots::<InputRef>(tx.inputs.len()),
        slots::<OutputRef>(tx.outputs.len()),
    ])
}

/// What a BUMP in hand holds: its table of levels and each leaf read.
fn bump_held(bump: &BumpBuilder) -> u64 {
    exact_sum(&[
        u64::from(bump.tree_height) * LEVEL_HELD,
        (bump.offsets_seen.len() as u64).saturating_mul(LEAF_HELD),
    ])
}

/// What a whole element holds by the element bound's count: a transaction its
/// raw bytes and a reference an input and an output, a BUMP its table of
/// levels and each leaf, a txid-only entry nothing.
fn element_held(element: &Element) -> u64 {
    match element {
        Element::Bump(bump) => exact_sum(&[
            slots::<Vec<Leaf>>(bump.levels.len()),
            (bump.levels.iter().map(Vec::len).sum::<usize>() as u64).saturating_mul(LEAF_HELD),
        ]),
        Element::Tx { body, .. } => exact_sum(&[
            body.raw.len() as u64,
            slots::<InputRef>(body.inputs.len()),
            slots::<OutputRef>(body.outputs.len()),
        ]),
        Element::TxidOnly { .. } => 0,
    }
}

impl TxVarint {
    /// The bytes a varint's value promises the transaction will hold beyond
    /// the varint itself: for an input script's length, the script, the
    /// sequence after it and the reference the input is kept by; for an output
    /// script's, the script and the output's reference; for a count, nothing
    /// yet.
    pub(super) fn promises(self, value: u64) -> u64 {
        match self {
            Self::InScriptLen => exact_sum(&[value, 4, slots::<InputRef>(1)]),
            Self::OutScriptLen => exact_sum(&[value, slots::<OutputRef>(1)]),
            Self::NIn | Self::NOut | Self::V1Index => 0,
        }
    }
}

impl BeefDecoder {
    /// The decline this decoder answered, answered again: a stream that
    /// declined did not reach its end (#91).
    pub(super) fn still_declined(&self) -> Result<(), StreamError> {
        match self.declined() {
            Some(decline) => Err(StreamError::ReaderDeclined(decline.clone())),
            None => Ok(()),
        }
    }

    /// [`next_raw`](Self::next_raw) under the element bound: the element in
    /// hand is judged first by what it holds now, then each length as it is
    /// read; past the bound the decline is kept, and every later call answers
    /// it and reads no more.
    pub(super) fn next_bounded(&mut self, input: &mut &[u8]) -> Result<Step, Halt> {
        if let Some(decline) = self.judge_held(None) {
            return Err(Halt::Declined(decline));
        }
        let step = self.next_raw(input).map_err(Halt::Refused)?;
        match &self.bound.declined {
            Some(decline) => Err(Halt::Declined(decline.clone())),
            None => Ok(step),
        }
    }

    /// The element bound judged against what is held now, before a step reads
    /// or folds anything: the element in hand, what its lengths read so far
    /// promise included, or `kept`, an element the reader took and has not
    /// folded. Nothing is counted with no bound set.
    pub(super) fn judge_held(&mut self, kept: Option<&Element>) -> Option<ReaderDecline> {
        let (k, st, run_left) = (self.frame.k, &self.st, self.run_left);
        self.bound.judge(|| match (kept, st) {
            (Some(element), _) => (k.saturating_sub(1), element.offset(), element_held(element)),
            (None, St::Tx(field, tx)) => {
                let promised = match field {
                    TxField::Run(TxRun::InScript) => {
                        exact_sum(&[run_left, 4, slots::<InputRef>(1)])
                    }
                    TxField::Run(TxRun::OutScript) => exact_sum(&[run_left, slots::<OutputRef>(1)]),
                    TxField::Fixed(TxFixed::InSequence) => exact_sum(&[4, slots::<InputRef>(1)]),
                    _ => 0,
                };
                (k, tx.offset, exact_sum(&[tx_held(tx), promised]))
            }
            (None, St::Bump(_, bump)) => (k, bump.offset, bump_held(bump)),
            (None, _) => (k, 0, 0),
        })
    }

    /// The decline the element bound answered, if it did.
    pub(super) fn declined(&self) -> Option<&ReaderDecline> {
        self.bound.declined.as_ref()
    }

    /// Takes the caller's budget: the element bound is judged from here on,
    /// the element in hand at the next step.
    fn bound_by(&mut self, budget: StreamMemoryBudget) {
        self.bound.budget = budget;
    }
}

impl Judge {
    /// The cursor of a reader whose decoder is `decoder` and whose last folded
    /// element ended at `boundary`: between two elements the decoder's own
    /// frame; after a decline of the element bound, the frame before the
    /// element in hand, so a resume reads that element again (#91).
    pub(super) fn cursor_between(&self, decoder: &BeefDecoder, boundary: &Frame) -> Cursor {
        if decoder.declined().is_some() {
            self.paused_cursor(boundary, self.resume_at)
        } else {
            self.cursor(decoder)
        }
    }
}

impl<R> BeefStream<R> {
    /// Bounds the element in hand by `budget`'s
    /// [`element_bytes`](StreamMemoryBudget::element_bytes): past it the stream
    /// yields [`StreamError::ReaderDeclined`] and ends, as it ends on a refusal.
    /// A bound set or tightened between two calls is judged at the next call,
    /// by what the element in hand holds then.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.decoder.bound_by(budget);
        self
    }
}

impl<R, H> StreamVerifier<R, H> {
    /// Sets the caller's memory budget: past a bound the verdict is
    /// [`Verdict::ReaderDeclined`], never [`Verdict::Invalid`] and never
    /// [`Verdict::Valid`]. With no bound set, the default, every reading is
    /// what it is with no budget.
    ///
    /// Local configuration, absent from a [`Cursor`]: set it again after every
    /// `resume`, before the first step. What it bounds, and what a cursor
    /// taken after a decline does, is [`StreamMemoryBudget`]'s. Setting a
    /// budget allocates nothing: the next call judges it.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.source.decoder.bound_by(budget);
        self
    }

    /// The element bound judged before a step reads or folds anything: the
    /// element in hand, or `kept`, one a pause left (#91).
    pub(super) fn declined_before_step(&mut self) -> Option<Verdict> {
        let kept = self.held.as_ref().map(|(element, _)| element);
        self.source
            .decoder
            .judge_held(kept)
            .map(Verdict::ReaderDeclined)
    }
}

impl AsyncStreamVerifier {
    /// The verdict a drive answers before it reads anything: the one latched,
    /// else a decline of the element bound by what the reader holds now, the
    /// element it took and has not folded among it, so a budget set or
    /// tightened between two drives declines here (#91).
    pub(super) fn answered(&mut self) -> Option<Verdict> {
        if let Some(verdict) = &self.verdict {
            return Some(verdict.clone());
        }
        let kept = self.unfolded.as_ref().map(|(element, _)| element);
        let declined = self.decoder.judge_held(kept)?;
        Some(self.latch(Verdict::ReaderDeclined(declined)))
    }

    /// As [`StreamVerifier::with_stream_memory_budget`]: the same bound, the
    /// same decline at the same offset. Set it again after `resume`, before the
    /// first `run`.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.decoder.bound_by(budget);
        self
    }
}

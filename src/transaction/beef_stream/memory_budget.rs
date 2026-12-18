//! The memory budget a caller sets on the streaming readers (#91):
//! [`StreamMemoryBudget`], the decline past a bound ([`ReaderDecline`]), and
//! where each bound is judged: the element's at every length the decoder reads,
//! before the bytes it promises are kept; the index's after each entry folds, by
//! [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes). Off by default: a
//! valid BEEF is never refused for its size unless a caller sets a bound.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use super::{
    AsyncStreamVerifier, BeefDecoder, BeefStream, BumpBuilder, Cursor, Frame, InputRef, Judge,
    Leaf, OutputRef, Refusal, Step, Stop, StreamError, StreamVerifier, TxBuilder, TxVarint,
    Verdict,
};

/// What a streaming reader may hold, in bytes by its own count.
///
/// Both bounds default to `None`, which bounds nothing: every valid BEEF reads
/// as it does with no budget. Past a bound the reader stops with a
/// [`ReaderDecline`], which says nothing about the bytes: never an invalid
/// verdict and never a valid one. A budget is local policy, absent from a
/// [`Cursor`]: set it again after a `resume`.
///
/// The figures are a model, as
/// [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes) is: a table's spare
/// capacity and the allocator's rounding are not counted, so the heap is the
/// figure or more. Neither bound is a script's: the stacks of a script that
/// runs are bounded by
/// [`StreamVerifier::set_memory_limit`](super::StreamVerifier::set_memory_limit).
///
/// Construct one with [`Self::new`] and its setters; fields remain readable,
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
/// let budget = StreamMemoryBudget::new()
///     .with_element_bytes(Some(64 * 1024))
///     .with_index_bytes(Some(8 * 1024 * 1024));
/// assert_eq!(budget.element_bytes, Some(64 * 1024));
/// assert_eq!(StreamMemoryBudget::new(), StreamMemoryBudget::default());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamMemoryBudget {
    /// The most the one element in hand may hold; `None` bounds nothing.
    ///
    /// A transaction holds its raw bytes and one [`InputRef`] an input and one
    /// [`OutputRef`] an output, each at its size in this build; a BUMP holds
    /// each leaf read, at the size of a [`Leaf`] and of its place in the set of
    /// offsets read. Judged at each field before its bytes are kept, and at a
    /// script's length before any byte of the script is.
    pub element_bytes: Option<u64>,
    /// The most the index may hold, by
    /// [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes); `None` bounds
    /// nothing. Judged after each entry folds in, a transaction held for a
    /// parent and one released among them. A [`BeefStream`] keeps no index, so
    /// this bounds nothing there.
    pub index_bytes: Option<u64>,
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
            index_bytes: None,
        }
    }

    /// Sets the bound on the element in hand.
    #[must_use]
    pub const fn with_element_bytes(mut self, limit: Option<u64>) -> Self {
        self.element_bytes = limit;
        self
    }

    /// Sets the bound on the index.
    #[must_use]
    pub const fn with_index_bytes(mut self, limit: Option<u64>) -> Self {
        self.index_bytes = limit;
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
    /// [`StreamMemoryBudget::index_bytes`].
    Index,
}
}

/// A reader stopped at a bound its caller set ([`StreamMemoryBudget`]).
///
/// A decline is local policy: it says nothing about the bytes, so the BEEF is
/// neither invalid nor valid by it, and the same bytes may read to their end
/// under a larger budget. It is carried as [`Verdict::ReaderDeclined`],
/// [`Stop::ReaderDeclined`] and [`StreamError::ReaderDeclined`].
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
    /// The stream offset of the leading byte of the entry that passed the
    /// bound: the element in hand, or the entry whose fold did (a transaction
    /// held for a parent and released later is named at its own offset).
    pub offset: u64,
    /// The position on the wire, from 0, of the element the reader stood at:
    /// the element in hand for [`StreamMemoryBound::Element`], the last element
    /// read for [`StreamMemoryBound::Index`].
    pub element: u64,
    /// The bound passed.
    pub bound: StreamMemoryBound,
    /// The bound's figure, as the caller set it.
    pub limit: u64,
    /// The bytes the bound would have had to admit where the reading stopped:
    /// more than `limit`, and the whole reading may need more still.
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
            StreamMemoryBound::Index => "index",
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
            Halt::Refused(refusal) => StreamError::Refused(refusal),
            Halt::Declined(decline) => StreamError::ReaderDeclined(decline),
        }
    }

    /// As a verifier answers it.
    pub(super) fn into_verdict(self) -> Verdict {
        match self {
            Halt::Refused(refusal) => refusal.into(),
            Halt::Declined(decline) => Verdict::ReaderDeclined(decline),
        }
    }
}

/// The bytes a leaf of a BUMP holds: itself in its level, and its place in the
/// set of offsets read.
const LEAF_HELD: u64 = (size_of::<Leaf>() + size_of::<(u8, u64)>()) as u64;

/// The decoder's side of the element bound: the caller's budget, of which it
/// reads the element's figure, and the decline once a length passed it.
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

    /// Whether the element at `offset`, the `element`th on the wire, holding
    /// what `held` answers, may hold `more`: the decline is kept when not.
    fn admits(&mut self, element: u64, offset: u64, held: impl Fn() -> u64, more: u64) -> bool {
        let Some(limit) = self.budget.element_bytes else {
            return true;
        };
        let needed = held().saturating_add(more);
        if needed > limit {
            self.declined = Some(ReaderDecline {
                offset,
                element,
                bound: StreamMemoryBound::Element,
                limit,
                needed,
            });
        }
        needed <= limit
    }

    /// Whether the transaction in hand may take `n` bytes of a field into its
    /// raw bytes and hold `ahead` more that the field promises.
    pub(super) fn admits_field(
        &mut self,
        element: u64,
        tx: &TxBuilder,
        n: usize,
        ahead: u64,
    ) -> bool {
        let held = || {
            let refs = slots::<InputRef>(tx.inputs.len()) + slots::<OutputRef>(tx.outputs.len());
            (tx.raw.len() as u64).saturating_add(refs)
        };
        let more = (n as u64).saturating_add(ahead);
        self.admits(element, tx.offset, held, more)
    }

    /// Whether the BUMP in hand may hold one leaf more.
    pub(super) fn admits_leaf(&mut self, element: u64, bump: &BumpBuilder) -> bool {
        let held = || (bump.offsets_seen.len() as u64).saturating_mul(LEAF_HELD);
        self.admits(element, bump.offset, held, LEAF_HELD)
    }
}

/// The bytes `n` values of `T` hold.
fn slots<T>(n: usize) -> u64 {
    (n as u64).saturating_mul(size_of::<T>() as u64)
}

impl TxVarint {
    /// The bytes a varint's value promises the transaction will hold beyond
    /// the varint itself: for a script's length, the script and the reference
    /// its input or output is kept by; for a count, nothing yet.
    pub(super) fn promises(self, value: u64) -> u64 {
        match self {
            TxVarint::InScriptLen => value.saturating_add(slots::<InputRef>(1)),
            TxVarint::OutScriptLen => value.saturating_add(slots::<OutputRef>(1)),
            TxVarint::NIn | TxVarint::NOut | TxVarint::V1Index => 0,
        }
    }
}

impl BeefDecoder {
    /// [`next_raw`](Self::next_raw) under the element bound: a length past it
    /// is the decline, kept, and every later call answers it and reads no more.
    pub(super) fn next_bounded(&mut self, input: &mut &[u8]) -> Result<Step, Halt> {
        if let Some(decline) = &self.bound.declined {
            return Err(Halt::Declined(decline.clone()));
        }
        let step = self.next_raw(input).map_err(Halt::Refused)?;
        match &self.bound.declined {
            Some(decline) => Err(Halt::Declined(decline.clone())),
            None => Ok(step),
        }
    }

    /// Takes the caller's budget: the element bound is judged from here on.
    fn bound_by(&mut self, budget: StreamMemoryBudget) {
        self.bound.budget = budget;
    }
}

impl Judge {
    /// The index bound, judged after the entry at `offset` folded in, the
    /// reader standing at the `element`th element of the wire.
    pub(super) fn within_index(&self, offset: u64, element: u64) -> Result<(), Stop> {
        let Some(limit) = self.index_limit else {
            return Ok(());
        };
        let needed = self.index.held_bytes();
        if needed <= limit {
            return Ok(());
        }
        Err(Stop::ReaderDeclined(ReaderDecline {
            offset,
            element,
            bound: StreamMemoryBound::Index,
            limit,
            needed,
        }))
    }

    /// The cursor of a reader whose decoder is `decoder` and whose last folded
    /// element ended at `boundary`: between two elements the decoder's own
    /// frame; after an element decline the frame before the element declined,
    /// so a resume under a larger budget reads that element again.
    pub(super) fn cursor_between(&self, decoder: &BeefDecoder, boundary: &Frame) -> Cursor {
        if decoder.bound.declined.is_some() {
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
    /// The stream keeps no index, so
    /// [`index_bytes`](StreamMemoryBudget::index_bytes) bounds nothing here.
    /// Set it before the first element is read.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.decoder.bound_by(budget);
        self
    }
}

impl<R, H> StreamVerifier<R, H> {
    /// Bounds what the reader holds by `budget`: past a bound the verdict is
    /// [`Verdict::ReaderDeclined`], never [`Verdict::Invalid`] and never
    /// [`Verdict::Valid`]. With no bound set, the default, every reading is
    /// what it is with no budget.
    ///
    /// Local configuration, absent from a [`Cursor`]: set it again after every
    /// `resume`, before the first step. A [`cursor`](Self::cursor) taken after
    /// a decline stands where a reading under a larger budget continues: before
    /// the element an element bound declined, after the entry an index bound
    /// declined at.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.judge.index_limit = budget.index_bytes;
        self.source.decoder.bound_by(budget);
        self
    }
}

impl AsyncStreamVerifier {
    /// As [`StreamVerifier::with_stream_memory_budget`]: the same bounds, the
    /// same decline at the same offset. Set it again after `resume`, before the
    /// first `run`.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.judge.index_limit = budget.index_bytes;
        self.decoder.bound_by(budget);
        self
    }
}

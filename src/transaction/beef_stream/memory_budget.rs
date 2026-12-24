//! The memory budget a caller sets on the streaming readers (#91):
//! [`StreamMemoryBudget`], whose rustdoc states what it bounds, the decline
//! past a bound ([`ReaderDecline`]), and where each bound is judged: the
//! element's at every length the decoder reads, before the bytes it promises
//! are kept; the index's before each growth of its collections; both again at
//! every call, by what the reader holds then. Off by default: a valid BEEF is
//! never refused for its size unless a caller sets a bound.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use sha2::Digest;

use super::index_bound::IndexBound;
use super::{
    AsyncStreamVerifier, BeefDecoder, BeefStream, BumpBuilder, BumpFixed, BumpVarint, Came, Cursor,
    Element, Frame, InputRef, Judge, Leaf, OutputRef, Refusal, St, Step, StreamError,
    StreamVerifier, TxBuilder, TxField, TxFixed, TxRun, TxVarint, Verdict,
};

/// What a streaming reader may hold, in bytes by its own count.
///
/// Both bounds default to `None`, which bounds nothing: every valid BEEF reads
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
/// What it bounds, in three parts:
///
/// 1. [`element_bytes`](Self::element_bytes) bounds the element the reader
///    holds while it reads it.
/// 2. [`index_bytes`](Self::index_bytes) bounds the bytes the index's own
///    collections have asked for and still hold
///    ([`BeefIndex::held_bytes`](super::BeefIndex::held_bytes)), judged
///    before every growth; a refusal is a [`ReaderDecline`] that names the
///    element. Between two public calls those collections hold at most 1.25
///    times that figure and 24 KiB.
/// 3. The memory of a spend check while it runs is not the index's: the
///    scripts handed to a check are parsed and written by the interpreter
///    and the sighash writer, bounded by the interpreter's own budgets
///    ([`StreamVerifier::set_memory_limit`](super::StreamVerifier::set_memory_limit);
///    with no limit set, 32,000,000 bytes, the chunk headers among them), and
///    gone when the step returns. With them stand the two lists of the walk over an
///    unproven coin's ancestors, made under chain parameters where the index
///    keeps no floor (a cursor no straight reading writes): each at most one
///    place for each parent the index's entries name, and one more. The lists
///    that find the floors again belong to the reading of a cursor's bytes,
///    before any budget is set, and are gone when it returns.
///
/// A caller sizing a small heap adds the three: the index's bound alone does
/// not bound a spend check's peak.
///
/// A budget set or tightened on a reader that holds something (between two
/// steps, inside an element, after a `resume`, after a verdict) is judged at
/// the next call, before it reads on, and a reader past it declines there.
/// A declined call changes nothing: the cursor's bytes stand as they stood
/// before it, and the call repeated declines the same. A budget is local
/// policy, absent from a [`Cursor`]: set it again after a `resume`. A cursor
/// taken after a decline resumed with no budget reads on, since its caller
/// chose no bound; under the same budget it declines again at the same
/// offset with the same kind and figure, and under a tighter one it may
/// decline sooner. A cursor read back from its bytes, resumed under the same
/// budget, decides as the reader it was written from, whatever budgets that
/// reader was stepped under before. A verdict is kept: a budget tightened
/// after it below what the answer's copy of the roots needs beside the index
/// is answered by the decline, and nothing sized by the input is made.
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
    /// The most the index's own collections may ask for and hold, by
    /// [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes); `None`
    /// bounds nothing. Judged before every growth (a table's growth with its
    /// old room beside the new, an entry's parts, a transaction held for a
    /// parent and its waits, the walk at the end), so a decline folds nothing
    /// of the entry it names. Setting it allocates nothing. A [`BeefStream`]
    /// keeps no index, so this bounds nothing there.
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
/// [`Stop::ReaderDeclined`](super::Stop::ReaderDeclined) and [`StreamError::ReaderDeclined`].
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
    /// the element in hand for [`StreamMemoryBound::Element`]; for
    /// [`StreamMemoryBound::Index`], the last element read, or, when the reader
    /// holds an element it read and has not folded, the one before it, where
    /// its cursor stands. A transaction held for a parent and declined at its
    /// release is named by the element whose fold released it, the last one
    /// read, never by its own place on the wire, which `offset` gives.
    pub element: u64,
    /// The bound passed.
    pub bound: StreamMemoryBound,
    /// The bound's figure, as the caller set it.
    pub limit: u64,
    /// The bytes the bound would have had to admit where the reading stopped:
    /// more than `limit`, and the whole reading may need more still. For the
    /// index, the figure after the entry's fold; for a BUMP that names a txid
    /// at two offsets, at least the figure the room left could not take.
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
pub(super) fn exact_sum(parts: &[u64]) -> u64 {
    exact_total(parts.iter().copied())
}

/// [`exact_sum`] over the figures `parts` yields.
pub(super) fn exact_total(parts: impl IntoIterator<Item = u64>) -> u64 {
    parts
        .into_iter()
        .try_fold(0u64, u64::checked_add)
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
    /// The bounds judged against what the reader holds now, before a step
    /// reads or folds anything (#91): the element in hand or the one the
    /// reader took and has not folded (`kept`), then the index, named at
    /// `boundary`, the frame the reader's last fold left, where its cursor
    /// then stands.
    pub(super) fn judge_held(
        &mut self,
        decoder: &mut BeefDecoder,
        kept: Option<&Element>,
        bound: IndexBound,
        boundary: &Frame,
    ) -> Option<Verdict> {
        // The call begins: the limit recorded for the index's door, and
        // under a bound the room the waits no longer need given back, judged.
        self.index.begin(bound.limit);
        if let Some(decline) = decoder.judge_held(kept) {
            return Some(Verdict::ReaderDeclined(decline));
        }
        bound.limit?;
        // Named where the cursor then stands: with an element read and not
        // folded, before it, as its resumed twin names it.
        let element = match kept {
            Some(_) => boundary.k.saturating_sub(1),
            None => decoder.elements_read().saturating_sub(1),
        };
        self.index
            .within_index(bound, element, boundary.pos)
            .err()
            .map(Verdict::from)
    }

    /// The cursor of a reader whose decoder is `decoder` and whose last folded
    /// element ended at `boundary`, `latched` the verdict it answered if any:
    /// between two elements the decoder's own frame; after any decline
    /// ([`Verdict::is_decline`], a budget newly seen inside an element among
    /// them) the frame before the element in hand, so a resume reads that
    /// element again rather than past it.
    ///
    /// The rewind follows the one classifier a decline is named by
    /// ([`Verdict::is_decline`]): every verdict that invites the caller to
    /// supply what was missing and resume rewinds, so the invitation and the
    /// cursor cannot drift apart. A verdict on the bytes
    /// ([`Verdict::Valid`], [`Verdict::Invalid`], a spend refused on its
    /// merits) keeps the decoder's own frame.
    pub(super) fn cursor_between(
        &self,
        decoder: &BeefDecoder,
        boundary: &Frame,
        latched: Option<&Verdict>,
    ) -> Cursor {
        if decoder.declined().is_some() || latched.is_some_and(Verdict::is_decline) {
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
    /// by what the element in hand holds then. The stream keeps no index, so
    /// [`index_bytes`](StreamMemoryBudget::index_bytes) bounds nothing here.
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
        self.evaluation.index.limit = budget.index_bytes;
        self.source.decoder.bound_by(budget);
        self
    }
}

impl AsyncStreamVerifier {
    /// The verdict a drive answers before it reads anything: the one latched,
    /// else a decline of the caller's bounds by what the reader holds now, the
    /// element it took and has not folded among it, so a budget set or
    /// tightened between two drives declines here (#91).
    pub(super) fn answered(&mut self) -> Option<Verdict> {
        // A call begins: no element is this call's own yet.
        self.read_in_run = Came::InHand;
        if let Some(kept) = &self.verdict {
            return Some(
                self.judge
                    .answer(kept, self.evaluation.index, &self.decoder),
            );
        }
        let kept = self.unfolded.as_ref().map(|(element, _)| element);
        let declined = self.judge.judge_held(
            &mut self.decoder,
            kept,
            self.evaluation.index,
            &self.boundary,
        )?;
        Some(self.latch(declined))
    }

    /// As [`StreamVerifier::with_stream_memory_budget`]: the same bounds, the
    /// same decline at the same offset. Set it again after `resume`, before the
    /// first `run`.
    #[must_use]
    pub fn with_stream_memory_budget(mut self, budget: StreamMemoryBudget) -> Self {
        self.evaluation.index.limit = budget.index_bytes;
        self.decoder.bound_by(budget);
        self
    }
}

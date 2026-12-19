//! The memory budget a caller sets on the streaming readers (#91):
//! [`StreamMemoryBudget`], the decline past a bound ([`ReaderDecline`]), and
//! where each bound is judged: the element's at every length the decoder reads,
//! before the bytes it promises are kept; the index's before each entry folds,
//! by [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes) as it will stand
//! after the fold; both again at every step, by what the reader holds then, so
//! a budget set or tightened on a reader that holds something is judged before
//! it reads on. Off by default: a valid
//! BEEF is never refused for its size unless a caller sets a bound.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use sha2::Digest;

use super::index_bound::IndexBound;
use super::{
    AsyncStreamVerifier, BeefDecoder, BeefStream, BumpBuilder, BumpFixed, BumpVarint, Cursor,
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
/// The bound holds at every moment. A budget set or tightened on a reader that
/// holds something (between two steps, inside an element, after a `resume`) is
/// judged by what the reader holds at its next step, before it reads on, and a
/// reader past it declines there, naming the offset and the figure held. A
/// decline is answered again by every later call. A budget is local policy,
/// absent from a [`Cursor`]: set it again after a `resume`. A cursor taken
/// after a decline resumed with no budget reads on, since its caller chose no
/// bound; under the same budget it declines again at the same offset with the
/// same kind and figure, and under a tighter one it may decline sooner, with
/// the figure held at that moment. Under a bound every table of the index
/// ends a step at the least room that holds it, and a fold is judged as a
/// whole before any table changes, so a cursor read back from its bytes holds
/// the figure of the reader it was written from: resumed under the same
/// budget it decides exactly as that reader, and as a fresh one, decides.
///
/// The index's figure ([`BeefIndex::held_bytes`](super::BeefIndex::held_bytes))
/// is the bytes its collections have asked for and still hold, read from each
/// one's room by the size of what it stores in this build: every growth,
/// shrink, rebuild and copy is judged with its old and new room together
/// before it is made, each fold's growths judged as one before any is made
/// (a wake of what waits on an entry, the copy its scripts are judged on and
/// the roots a verdict answers among them), so with `index_bytes` at `L` the
/// index never asks past `L`, and the heap it holds, live and at its peak inside a step, is at most
/// 1.25 times `L` and 24 KiB. The element in hand, and the work its fold does
/// (a BUMP's root, a script's run), is the element's, which `element_bytes`
/// bounds: set the two together for a ceiling on what the reader holds. A
/// [`StreamVerifier::cursor`](super::StreamVerifier::cursor) is a copy of
/// the index the caller owns, outside the budget. Neither bound is a script's:
/// the stacks of a script that runs are bounded by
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
    /// its table of levels (one vector header a level of its tree height) and
    /// each leaf read, at the size of a [`Leaf`] and of its place in the set of
    /// offsets read. Judged at each field before its bytes are kept, at a
    /// script's length before any byte of the script is (with the input's
    /// sequence and reference it promises), and at a BUMP's tree height before
    /// its table is made. Left out: a growing vector's room past its length
    /// (as it doubles, never more than its length again), the spare buckets of
    /// the set of offsets, and the allocator's rounding.
    pub element_bytes: Option<u64>,
    /// The most the index may ask for and hold, by
    /// [`BeefIndex::held_bytes`](super::BeefIndex::held_bytes), at rest and
    /// at a step's peak; `None` bounds nothing. Judged at each ask before it
    /// is made (a table's growth with its old room beside the new, an entry's
    /// parts, a transaction held for a parent and its waits, the walk at the
    /// end), so a decline folds nothing of the entry it names and no reading
    /// that fits is declined. Set between two steps, it is judged at the
    /// next; setting it allocates nothing. A [`BeefStream`] keeps no index,
    /// so this bounds nothing there.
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
pub(super) fn slots<T>(n: usize) -> u64 {
    (n as u64).saturating_mul(size_of::<T>() as u64)
}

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

    /// A bound on the element is set.
    pub(super) fn is_set(&self) -> bool {
        self.budget.element_bytes.is_some()
    }

    /// Whether the element at `offset`, the `element`th on the wire, holding
    /// `held`, may hold `more`: the decline is kept when not.
    fn admits(&mut self, element: u64, offset: u64, held: u64, more: u64) -> bool {
        let Some(limit) = self.budget.element_bytes else {
            return true;
        };
        let needed = exact_sum(&[held, more]);
        if needed <= limit {
            return true;
        }
        self.declined = Some(ReaderDecline {
            offset,
            element,
            bound: StreamMemoryBound::Element,
            limit,
            needed,
        });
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
        if self.is_set() {
            let more = exact_sum(&[field.len() as u64, ahead()]);
            if !self.admits(element, tx.offset, tx_held(tx), more) {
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
        if !self.is_set() || kind != BumpFixed::TreeHeight || !(1..=64).contains(&height) {
            return true;
        }
        let admitted = self.admits(element, bump.offset, 0, u64::from(height) * LEVEL_HELD);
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
        if !self.is_set() || kind != BumpVarint::LeafOffset {
            return true;
        }
        self.admits(element, bump.offset, bump_held(bump), LEAF_HELD)
    }

    /// The bound judged against `held`, what the element at `offset` (the
    /// `element`th) holds now: the decline, kept, past it.
    fn judge(&mut self, element: u64, offset: u64, held: u64) -> Option<ReaderDecline> {
        if let Some(decline) = &self.declined {
            return Some(decline.clone());
        }
        if self.admits(element, offset, held, 0) {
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

impl TxFixed {
    /// The bytes a fixed field promises beyond its own: the sequence completes
    /// an input, whose reference is kept with it.
    pub(super) fn promises(self) -> u64 {
        if self == Self::InSequence {
            slots::<InputRef>(1)
        } else {
            0
        }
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
        if !self.bounded() {
            return self.next_raw(input).map_err(Halt::Refused);
        }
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
    /// folded. Nothing is judged with no bound set.
    pub(super) fn judge_held(&mut self, kept: Option<&Element>) -> Option<ReaderDecline> {
        if !self.bounded() {
            return None;
        }
        let k = self.frame.k;
        let (offset, held) = match (kept, &self.st) {
            (Some(element), _) => (element.offset(), element_held(element)),
            (None, St::Tx(field, tx)) => {
                let promised = match field {
                    TxField::Run(TxRun::InScript) => {
                        exact_sum(&[self.run_left, 4, slots::<InputRef>(1)])
                    }
                    TxField::Run(TxRun::OutScript) => {
                        exact_sum(&[self.run_left, slots::<OutputRef>(1)])
                    }
                    TxField::Fixed(TxFixed::InSequence) => exact_sum(&[4, slots::<InputRef>(1)]),
                    _ => 0,
                };
                (tx.offset, exact_sum(&[tx_held(tx), promised]))
            }
            (None, St::Bump(_, bump)) => (bump.offset, bump_held(bump)),
            (None, _) => (0, 0),
        };
        let element = match kept {
            Some(_) => k.saturating_sub(1),
            None => k,
        };
        self.bound.judge(element, offset, held)
    }

    /// An element bound is set, or a decline is kept: what a reader with no
    /// budget tests, and nothing more, before it reads on.
    fn bounded(&self) -> bool {
        self.bound.is_set() || self.bound.declined.is_some()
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
        // With no budget, this test alone.
        if bound.limit.is_none() && !decoder.bounded() {
            return None;
        }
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
    /// between two elements the decoder's own frame; after a decline (either
    /// bound, a budget first seen inside an element among them) the frame
    /// before the element in hand, so a resume reads that element again.
    pub(super) fn cursor_between(
        &self,
        decoder: &BeefDecoder,
        boundary: &Frame,
        latched: Option<&Verdict>,
    ) -> Cursor {
        if decoder.declined().is_some() || matches!(latched, Some(Verdict::ReaderDeclined(_))) {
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
    /// a decline stands before the element in hand: before the element an
    /// element bound declined; before the entry an index bound declined, which
    /// is judged before its fold, so the index stands as it was (a transaction
    /// held for a parent and declined at its release stays held); and before
    /// the element inside which a budget first seen there declined. Resumed
    /// under the same budget it declines again at the same offset with the
    /// same kind and figure (read back from its bytes too: its tables take
    /// the room the reader's took); under a tighter
    /// one it may decline sooner, with the figure held at that moment; under
    /// a larger one it reads to the answer a fresh reader gives. Setting a
    /// budget allocates nothing: the next step judges it.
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
        if let Some(kept) = &self.verdict {
            return Some(self.judge.answer(kept));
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

    /// The element read, taken in hand to fold from input `from`.
    pub(super) fn take_in_hand(&mut self, element: Element, from: u32) {
        self.unfolded = Some((element, from));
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

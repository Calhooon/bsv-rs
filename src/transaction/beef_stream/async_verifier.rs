//! [`AsyncByteSource`], [`AsyncVerifyError`], `impl AsyncStreamVerifier` and [`verify_stream_async`], moved unchanged from `beef_stream.rs` (#1187); `AsyncStreamVerifier`'s `Debug`, which prints no byte read (#1336).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;
use std::future::Future;

use crate::transaction::chain_tracker::{ChainTracker, ChainTrackerError};
use crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf;

use super::evaluation::Evaluation;
use super::memory_budget::StreamMemoryBound;
use super::{
    display_hex, AsyncStreamVerifier, BeefDecoder, BeefIndex, Came, Cursor, Element, Frame, Hash32,
    Judge, LastEntrySpend, Pending, Step, Verdict,
};

// ---------------------------------------------------------------------------
// The asynchronous source
// ---------------------------------------------------------------------------

/// A byte source that yields its chunks asynchronously: a request body, an
/// object store's body stream. The crate ships the reader over [`Read`](std::io::Read); a
/// Worker implements this over its body.
pub trait AsyncByteSource {
    /// The next chunk, or `None` at the stream's end.
    ///
    /// # Errors
    ///
    /// An [`std::io::Error`] when the source fails before its end; the reader
    /// stops there and answers it as `AsyncVerifyError::Source`.
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>>;
}

/// What stops an asynchronous reading short of a verdict. Neither says
/// anything about the bytes, and neither is an acceptance.
///
/// `#[non_exhaustive]` since 0.9.0 (bsv-rs#240), as [`Kind`](super::Kind) and [`Reason`](super::Reason)
/// are: a `match` outside the crate ends in a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum AsyncVerifyError {
    /// The source failed.
    Source(std::io::Error),
    /// The header lookup failed.
    Headers(ChainTrackerError),
}

impl fmt::Display for AsyncVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => write!(f, "the BEEF source failed: {e}"),
            Self::Headers(e) => write!(f, "the header lookup failed: {e}"),
        }
    }
}

impl std::error::Error for AsyncVerifyError {}

impl AsyncStreamVerifier {
    /// A reader of `decoder` and `judge` whose reading stands at `boundary`
    /// (the frame before the element the next `run` reads): the one field-init
    /// of the three constructors, as `StreamVerifier`'s `from_parts` is theirs.
    fn from_parts(decoder: BeefDecoder, judge: Judge, boundary: Frame) -> Self {
        Self {
            decoder,
            judge,
            evaluation: Evaluation::NONE,
            last_spend: None,
            verdict: None,
            unfolded: None,
            read_in_run: Came::InHand,
            chunk: None,
            chunk_at: 0,
            boundary,
        }
    }

    /// A reader at the start of a stream (see [`StreamVerifier::new`](super::StreamVerifier::new)).
    #[must_use]
    pub fn new(subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::new()),
            Frame::start(),
        )
    }

    /// The same for the BEEF's structure alone.
    #[must_use]
    pub fn structure_only(subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::structure_only()),
            Frame::start(),
        )
    }

    /// A reader resumed from a cursor; the source continues at
    /// [`Cursor::offset`].
    pub fn resume(cursor: Cursor) -> Self {
        let (frame, judge) = Judge::resumed(cursor);
        Self::from_parts(BeefDecoder::at(frame.clone()), judge, frame)
    }

    /// Whether an unproven entry of the bundle spends its last full
    /// transaction written ([`LastEntrySpend`], bsv-rs#1296); as
    /// [`StreamVerifier::last_entry_spend`](super::StreamVerifier::last_entry_spend),
    /// read once [`run`](Self::run) has returned a `Valid` verdict.
    #[must_use]
    pub fn last_entry_spend(&self) -> LastEntrySpend {
        self.judge.index.last_entry_spend(self.last_spend)
    }

    /// The index, as [`StreamVerifier::index`](super::StreamVerifier::index).
    #[must_use]
    pub fn index(&self) -> &BeefIndex {
        &self.judge.index
    }

    /// The state after the elements read so far, or, paused mid-element for a
    /// retryable error, the state before that element and the input it reached,
    /// as [`StreamVerifier::cursor`](super::StreamVerifier::cursor) is at a
    /// pause. A resume from it re-reads the held element rather than skipping
    /// it (#1512), so it is faithful whether `run` returned a verdict or a
    /// retryable error. Its index is a copy the caller owns, outside the
    /// reader's budget.
    pub fn cursor(&self) -> Cursor {
        match &self.unfolded {
            // A transaction a retryable error paused before its fold: the frame
            // and the index stand before it (`boundary`), and the pending names
            // it and the input its scripts resume from (its scripts have not
            // run; `from` is 0 unless this reading itself resumed into it).
            Some((Element::Tx { offset, txid, .. }, from)) => self.judge.paused_cursor(
                &self.boundary,
                Some(Pending {
                    offset: *offset,
                    txid: *txid,
                    input: *from,
                }),
            ),
            // A BUMP a retryable root lookup paused: it carries no input, so the
            // frame stands before it and a resume re-reads it whole. (Only a
            // BUMP or an unproven transaction reaches the tracker and so is ever
            // held here; any other element carries no input.)
            Some(_) => self.judge.paused_cursor(&self.boundary, None),
            // Short of a verdict with nothing held: between two elements the
            // boundary is the decoder's own frame, and a retryable source error
            // can leave the decoder partway through the next element (the chunk
            // drained mid-element, then the next chunk failed) while the
            // boundary stays at the last element folded. Either way the boundary
            // is the resume point, so a resume re-reads that element whole
            // rather than from the byte the source cut on (bsv-rs#1793).
            None if self.verdict.is_none() => self.judge.resumable_cursor(&self.boundary),
            // A terminal reading keeps the decoder's own frame, save a decline
            // of either bound, which `cursor_between` stands at the
            // boundary too so a resume re-reads the declined element (#91).
            None => self
                .judge
                .cursor_between(&self.decoder, &self.boundary, self.verdict.as_ref()),
        }
    }

    /// Reads the source to its end, asking `tracker` for each BUMP's root as
    /// it streams.
    ///
    /// Terminal once it reaches a verdict: a later `run` answers that same
    /// verdict and reads no more, as the synchronous reader latches its
    /// verdict (#1512). A retryable error (the source or the header lookup
    /// failed) is not a verdict: `run` may be driven again on the same
    /// verifier and source, and the reading resumes at the byte it paused on.
    /// A `run` future dropped mid-fold (a caller's timeout around a slow
    /// header host, say) resumes the same way when `run` is driven again on
    /// the same verifier: the element it was folding and the chunk's read
    /// offset are held before the fold is awaited, so a re-drive re-folds that
    /// element and reads on, never skipping it (bsv-rs#1547).
    ///
    /// # Errors
    ///
    /// `AsyncVerifyError::Source` when the source fails and
    /// `AsyncVerifyError::Headers` when the header lookup fails; both are
    /// retryable, as above. Invalid bytes are a [`Verdict`], not an `Err`.
    pub async fn run<S: AsyncByteSource>(
        &mut self,
        source: &mut S,
        tracker: &dyn ChainTracker,
    ) -> Result<Verdict, AsyncVerifyError> {
        // Terminal: a re-drive re-answers the verdict and reads nothing; past
        // the caller's bounds by what it holds now, it declines (#91).
        if let Some(verdict) = self.answered() {
            return Ok(verdict);
        }
        // A release a pause left (the inner release below, or a cursor taken
        // between a release and its fold). A held element a fold pause left is
        // folded in the loop, so this runs ahead of it, over the transactions
        // ready before it, as it did before the pause. Its one await precedes
        // every index change, so a drop here loses nothing.
        if let Some(verdict) = self.release_all(tracker).await? {
            return Ok(self.latch(verdict));
        }
        loop {
            // The chunk a pause left partly read (kept in `self` with the
            // offset it reached), else the next chunk.
            if self.chunk.is_none() {
                let Some(chunk) = source
                    .next_chunk()
                    .await
                    .map_err(AsyncVerifyError::Source)?
                else {
                    return Ok(self.conclude());
                };
                self.chunk = Some(chunk);
                self.chunk_at = 0;
            }
            loop {
                match self.next_to_fold() {
                    Next::Fold => {}
                    Next::Drained => break,
                    Next::Verdict(verdict) => return Ok(verdict),
                }
                // The element (`unfolded`) and chunk offset are held before
                // this await, so a dropped or returned-error drive resumes it
                // (`fold_into` borrows the index and evaluation, not `self`).
                let Some((element, from)) = self.unfolded.as_ref() else {
                    break;
                };
                let folded = Self::fold_into(
                    &mut self.judge.index,
                    &self.evaluation,
                    element,
                    *from,
                    tracker,
                )
                .await;
                if let Some(answer) = self.after_fold(folded) {
                    return answer;
                }
                // The held transactions this element woke; the chunk offset is
                // held, so a drop before the latch resumes the same chunk.
                let woken = self.release_all(tracker).await;
                if let Some(answer) = self.after_release(woken) {
                    return answer;
                }
            }
        }
    }

    /// The verdict at the source's end, latched.
    fn conclude(&mut self) -> Verdict {
        if let Err(r) = self.decoder.finish() {
            return self.latch(r.into());
        }
        let verdict = self.judge.conclude(&self.decoder);
        self.latch(verdict)
    }

    /// The element to fold, held in `unfolded`: one a pause left before its
    /// fold (re-asked of the tracker, never re-decoded), else the next element,
    /// decoded from the chunk at the offset reached and held before its fold is
    /// awaited so a drop mid-fold resumes it; [`Next::Drained`] when the chunk
    /// holds no whole element, and [`Next::Verdict`], latched, when the decoder
    /// or the named subject refuses.
    fn next_to_fold(&mut self) -> Next {
        if self.unfolded.is_some() {
            return Next::Fold;
        }
        // A chunk is in hand here (the outer loop set one); the fallback asks
        // for the next, which loses nothing.
        let Some(chunk) = self.chunk.as_ref() else {
            return Next::Drained;
        };
        let mut input: &[u8] = chunk.get(self.chunk_at..).unwrap_or_default();
        let before = input.len();
        let step = match self.decoder.next_bounded(&mut input) {
            Ok(step) => step,
            Err(halt) => return Next::Verdict(self.latch(halt.into_verdict())),
        };
        let read = before - input.len();
        self.chunk_at += read;
        let element = match step {
            // The chunk ended mid-element (buffered in the decoder) or the
            // frame is done: the next chunk, or the end. The named-subject
            // check runs once a complete element is in hand (below) or at the
            // conclusion (`conclude`, after `finish` has caught a truncation),
            // as the synchronous reader runs it (`verifier.rs`), never on the
            // `NeedMore` a chunk boundary after the header produces: so a
            // stream truncated before its first element completes names the
            // truncation, as the synchronous reader does, not a caller's
            // subject mismatch at offset 4 (bsv-rs#1547).
            Step::NeedMore | Step::Done => {
                self.chunk = None;
                return Next::Drained;
            }
            Step::Element(element) => {
                // The prefix's subject is known once the first element is
                // decoded (the header precedes it): a caller-named subject the
                // prefix does not match is refused here, before the element is
                // folded, as the synchronous reader refuses it. Latched after
                // the first element, so later elements do not re-check.
                if let Err(r) = self.judge.check_named_subject(&self.decoder) {
                    return Next::Verdict(self.latch(r.into()));
                }
                element
            }
        };
        self.take_in_hand(element);
        Next::Fold
    }

    /// The element read, taken in hand to fold. The spend candidate and the
    /// input a resumed reading reached are read once, before the fold's
    /// tracker call (which may pause): a re-drive folds the held element
    /// without re-reading them (bsv-rs#1296; see the sync reader). The dup
    /// flag marks a repeated last-written txid. The pending the call began
    /// with is kept, which a decline of this element gives back (#91).
    fn take_in_hand(&mut self, element: Element) {
        self.read_in_run = Came::Read(self.judge.resume_at);
        let from = match &element {
            Element::Bump(_) => 0,
            other => {
                if let Some(candidate) = self.judge.index.candidate_for(other) {
                    self.last_spend = Some(candidate);
                }
                self.judge.start_of(other)
            }
        };
        self.unfolded = Some((element, from));
    }

    /// What a fold's answer leaves `run` to do: `Some` is `run`'s own answer,
    /// `None` reads on. The element (`unfolded`) and the chunk offset are held
    /// in the verifier before the fold is awaited, so a retryable header-lookup
    /// error `run` returns and a dropped-then-redriven future both resume at
    /// the same element and byte; a fold refusal is a terminal verdict, latched.
    fn after_fold(
        &mut self,
        folded: Result<Option<Verdict>, AsyncVerifyError>,
    ) -> Option<Result<Verdict, AsyncVerifyError>> {
        let folded = match folded {
            Ok(folded) => folded,
            // The element and the chunk offset are already held in `self`.
            Err(e) => return Some(Err(e)),
        };
        if let Some(verdict) = folded {
            // Declined before the fold changed the index (#91), so a cursor
            // stands where it stood before the call: an element an earlier
            // call left in hand stays there; one this call read is let go,
            // the pending it began with given back. Else the fold completed:
            // drain the held element.
            if let Verdict::ReaderDeclined(mut decline) = verdict {
                // Named where the reader stands as the decline is made (#91).
                if decline.bound == StreamMemoryBound::Index {
                    decline.element = self.decoder.elements_read().saturating_sub(1);
                }
                if let Came::Read(pending) = self.read_in_run {
                    self.unfolded = None;
                    self.judge.resume_at = pending;
                }
                return Some(Ok(self.latch(Verdict::ReaderDeclined(decline))));
            }
            self.unfolded = None;
            return Some(Ok(self.latch(verdict)));
        }
        // The fold completed: drain the held element.
        self.unfolded = None;
        // The element folded: the decoder now stands at the boundary
        // after it, which a cursor taken at the next element's pause
        // stands at (the frame does not advance over a held element or a
        // release).
        self.boundary = self.decoder.frame.clone();
        None
    }

    /// What the release of the held transactions an element woke leaves `run`
    /// to do: `Some` is `run`'s own answer, `None` reads on. The chunk offset
    /// is held in the verifier, so a retryable error resumes the chunk after
    /// the next `run`'s top release re-folds the waiters.
    fn after_release(
        &mut self,
        woken: Result<Option<Verdict>, AsyncVerifyError>,
    ) -> Option<Result<Verdict, AsyncVerifyError>> {
        let woken = match woken {
            Ok(woken) => woken,
            // The chunk offset is already held in `self`.
            Err(e) => return Some(Err(e)),
        };
        if let Some(verdict) = woken {
            return Some(Ok(self.latch(verdict)));
        }
        None
    }

    /// Keeps `verdict` as the terminal state and answers it, so a later `run`
    /// never reads past a verdict.
    pub(super) fn latch(&mut self, verdict: Verdict) -> Verdict {
        self.verdict = Some(Judge::kept(&verdict));
        verdict
    }

    /// Asks the tracker for a decoded element's context and folds it into
    /// `index`: `Ok(None)` when it folds, `Ok(Some(verdict))` when the fold
    /// refuses (a terminal verdict), and a retryable `Err` when the header
    /// lookup fails, the element left for the caller to re-fold.
    ///
    /// Every tracker await precedes the one change this makes to `index`, and
    /// the element and `evaluation` are borrowed, so a future dropped at an
    /// await loses nothing: `index` is untouched and the caller still holds
    /// the element. Taking `index` and `evaluation` as borrows, rather than
    /// `&mut self`, lets `run` keep the element held in `self.unfolded` across
    /// the await beside them.
    async fn fold_into(
        index: &mut BeefIndex,
        evaluation: &Evaluation,
        element: &Element,
        from: u32,
        tracker: &dyn ChainTracker,
    ) -> Result<Option<Verdict>, AsyncVerifyError> {
        let folded = match element {
            Element::Bump(bump) => {
                let carried = match u32::try_from(bump.block_height) {
                    Ok(height) => tracker
                        .is_valid_root_for_height(&display_hex(&bump.root), height)
                        .await
                        .map_err(AsyncVerifyError::Headers)?,
                    Err(_) => false,
                };
                index.fold_bump_bounded(bump, carried)
            }
            other => {
                // The mining tip is read whenever the fold checks spends and
                // the entry is a transaction without a proof index or of a
                // length the ambiguous-merkle-leaf rule sets aside, as the
                // deferred-release path and the synchronous reader read it. A
                // fold that judges an entry unproven reads the tip its finality
                // check needs; a proven entry reads no tip.
                let needs_tip = index.check_spends
                    && match other {
                        Element::Tx {
                            bump_index, body, ..
                        } => bump_index.is_none() || is_ambiguous_merkle_leaf(body.raw.len()),
                        _ => false,
                    };
                let tip = if needs_tip {
                    tracker
                        .mining_tip()
                        .await
                        .map_err(AsyncVerifyError::Headers)?
                } else {
                    None
                };
                index
                    .fold_checked_from(other, from, &mut || false, evaluation, tip)
                    .map(|_| ())
            }
        };
        Ok(folded.err().map(Into::into))
    }
}

/// What [`AsyncStreamVerifier::run`] does after it asks for the element to fold.
enum Next {
    /// Fold the element now held in `unfolded`.
    Fold,
    /// The chunk holds no whole element: read the next chunk.
    Drained,
    /// A refusal, already latched: `run` answers it.
    Verdict(Verdict),
}

/// [`verify_stream`](super::verify_stream) over an asynchronous source and the crate's
/// [`ChainTracker`]. A tracker that answers `false` is a root not carried; a
/// tracker that fails is an `Err`, never an acceptance.
///
/// # Errors
///
/// As [`AsyncStreamVerifier::run`]: `AsyncVerifyError::Source` when the source
/// fails, `AsyncVerifyError::Headers` when the tracker fails.
pub async fn verify_stream_async<S: AsyncByteSource>(
    source: &mut S,
    tracker: &dyn ChainTracker,
    subject: Option<Hash32>,
) -> Result<Verdict, AsyncVerifyError> {
    AsyncStreamVerifier::new(subject).run(source, tracker).await
}

// The decoder and the verdict once reached, never a chunk's bytes.
impl fmt::Debug for AsyncStreamVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncStreamVerifier")
            .field("decoder", &self.decoder)
            .field("verdict", &self.verdict)
            .finish_non_exhaustive()
    }
}

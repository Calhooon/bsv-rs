//! [`AsyncByteSource`], [`AsyncVerifyError`], `impl AsyncStreamVerifier` and [`verify_stream_async`], moved unchanged from `beef_stream.rs` (#1187).

use std::fmt;
use std::future::Future;

use crate::transaction::chain_tracker::{ChainTracker, ChainTrackerError};
use crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf;

use super::evaluation::Evaluation;
use super::{
    display_hex, AsyncStreamVerifier, BeefDecoder, BeefIndex, Cursor, Element, Frame, Hash32,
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
            AsyncVerifyError::Source(e) => write!(f, "the BEEF source failed: {e}"),
            AsyncVerifyError::Headers(e) => write!(f, "the header lookup failed: {e}"),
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
            remainder: None,
            boundary,
        }
    }

    /// A reader at the start of a stream (see [`StreamVerifier::new`](super::StreamVerifier::new)).
    pub fn new(subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::new()),
            Frame::start(),
        )
    }

    /// The same for the BEEF's structure alone.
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

    /// The state after the elements read so far, or, paused mid-element for a
    /// retryable error, the state before that element and the input it reached,
    /// as [`StreamVerifier::cursor`](super::StreamVerifier::cursor) is at a
    /// pause. A resume from it re-reads the held element rather than skipping
    /// it (#1512), so it is faithful whether `run` returned a verdict or a
    /// retryable error.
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
            // Between two elements (a verdict reached, or a retryable error in a
            // release the index already holds): the decoder stands at a
            // boundary and the index carries the held set, so a resume re-drains
            // it. The reading before the first fold stands at the boundary too.
            None => self.judge.cursor(&self.decoder),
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
    pub async fn run<S: AsyncByteSource>(
        &mut self,
        source: &mut S,
        tracker: &dyn ChainTracker,
    ) -> Result<Verdict, AsyncVerifyError> {
        // Terminal: a re-drive re-answers the verdict and reads nothing.
        if let Some(verdict) = &self.verdict {
            return Ok(verdict.clone());
        }
        // A release a retryable error paused (the inner release below, or a
        // cursor taken between a release and its fold). A held element a fold
        // error paused is folded in the loop, so this runs ahead of it, over
        // the transactions ready before it, as it did before the pause.
        if let Some(verdict) = self.release_all(tracker).await? {
            return Ok(self.latch(verdict));
        }
        loop {
            // The chunk a retryable error paused in (its unread remainder),
            // else the next chunk.
            let chunk = if let Some(remainder) = self.remainder.take() {
                remainder
            } else {
                let Some(chunk) = source
                    .next_chunk()
                    .await
                    .map_err(AsyncVerifyError::Source)?
                else {
                    return Ok(self.conclude());
                };
                chunk
            };
            let mut input = chunk.as_slice();
            loop {
                let (element, from) = match self.next_to_fold(&mut input) {
                    Next::Fold(element, from) => (element, from),
                    Next::Drained => break,
                    Next::Verdict(verdict) => return Ok(verdict),
                };
                let folded = self.fold_element(&element, from, tracker).await;
                if let Some(answer) = self.after_fold(folded, element, from, input) {
                    return answer;
                }
                let woken = self.release_all(tracker).await;
                if let Some(answer) = self.after_release(woken, input) {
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

    /// The element to fold: a held one a retryable error paused before its
    /// fold (re-asked of the tracker, never re-decoded), else the next decoded
    /// element; [`Next::Drained`] when `input` holds no whole element, and
    /// [`Next::Verdict`], latched, when the decoder or the named subject refuses.
    fn next_to_fold(&mut self, input: &mut &[u8]) -> Next {
        if let Some((element, from)) = self.unfolded.take() {
            return Next::Fold(element, from);
        }
        let step = match self.decoder.next_raw(input) {
            Ok(step) => step,
            Err(r) => return Next::Verdict(self.latch(r.into())),
        };
        if let Err(r) = self.judge.check_named_subject(&self.decoder) {
            return Next::Verdict(self.latch(r.into()));
        }
        let element = match step {
            Step::NeedMore | Step::Done => return Next::Drained,
            Step::Element(element) => element,
        };
        // The spend candidate and the input a resumed reading
        // reached are read once, before the fold's tracker call
        // (which may pause): a re-drive folds the held element
        // without re-reading them (bsv-rs#1296; see the sync
        // reader). The dup flag marks a repeated last-written txid.
        let from = match &element {
            Element::Bump(_) => 0,
            other => {
                if let Some(candidate) = self.judge.index.candidate_for(other) {
                    self.last_spend = Some(candidate);
                }
                self.judge.start_of(other)
            }
        };
        Next::Fold(element, from)
    }

    /// What a fold's answer leaves `run` to do: `Some` is `run`'s own answer,
    /// `None` reads on. A retryable header-lookup error keeps the element and
    /// the chunk's unread remainder so the next `run` resumes at the right
    /// byte; a fold refusal is a terminal verdict, latched.
    fn after_fold(
        &mut self,
        folded: Result<Option<Verdict>, AsyncVerifyError>,
        element: Element,
        from: u32,
        input: &[u8],
    ) -> Option<Result<Verdict, AsyncVerifyError>> {
        let folded = match folded {
            Ok(folded) => folded,
            Err(e) => {
                self.unfolded = Some((element, from));
                self.remainder = Some(input.to_vec());
                return Some(Err(e));
            }
        };
        if let Some(verdict) = folded {
            return Some(Ok(self.latch(verdict)));
        }
        // The element folded: the decoder now stands at the boundary
        // after it, which a cursor taken at the next element's pause
        // stands at (the frame does not advance over a held element or a
        // release).
        self.boundary = self.decoder.frame.clone();
        None
    }

    /// What the release of the held transactions an element woke leaves `run`
    /// to do: `Some` is `run`'s own answer, `None` reads on. A retryable error
    /// keeps the remainder so the next `run` resumes the chunk after its top
    /// release re-folds the waiters.
    fn after_release(
        &mut self,
        woken: Result<Option<Verdict>, AsyncVerifyError>,
        input: &[u8],
    ) -> Option<Result<Verdict, AsyncVerifyError>> {
        let woken = match woken {
            Ok(woken) => woken,
            Err(e) => {
                self.remainder = Some(input.to_vec());
                return Some(Err(e));
            }
        };
        if let Some(verdict) = woken {
            return Some(Ok(self.latch(verdict)));
        }
        None
    }

    /// Keeps `verdict` as the terminal state and answers it, so a later `run`
    /// never reads past a verdict.
    fn latch(&mut self, verdict: Verdict) -> Verdict {
        self.verdict = Some(verdict.clone());
        verdict
    }

    /// Asks the tracker for a decoded element's context and folds it in:
    /// `Ok(None)` when it folds, `Ok(Some(verdict))` when the fold refuses (a
    /// terminal verdict), and a retryable `Err` when the header lookup fails,
    /// the element left for the caller to re-fold. The element is borrowed, so
    /// a retryable error loses nothing.
    async fn fold_element(
        &mut self,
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
                self.judge.index.fold_bump_decoded(bump, carried)
            }
            other => {
                // The mining tip is read whenever the fold checks spends and
                // the entry is a transaction without a proof index or of a
                // length the ambiguous-merkle-leaf rule sets aside, as the
                // deferred-release path and the synchronous reader read it. A
                // fold that judges an entry unproven reads the tip its finality
                // check needs; a proven entry reads no tip.
                let needs_tip = self.judge.index.check_spends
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
                self.judge
                    .index
                    .fold_checked_from(other, from, &mut || false, &self.evaluation, tip)
                    .map(|_| ())
            }
        };
        Ok(folded.err().map(Into::into))
    }
}

/// What [`AsyncStreamVerifier::run`] does after it asks for the element to fold.
enum Next {
    /// Fold this element, its scripts from this input.
    Fold(Element, u32),
    /// The chunk holds no whole element: read the next chunk.
    Drained,
    /// A refusal, already latched: `run` answers it.
    Verdict(Verdict),
}

/// [`verify_stream`](super::verify_stream) over an asynchronous source and the crate's
/// [`ChainTracker`]. A tracker that answers `false` is a root not carried; a
/// tracker that fails is an `Err`, never an acceptance.
pub async fn verify_stream_async<S: AsyncByteSource>(
    source: &mut S,
    tracker: &dyn ChainTracker,
    subject: Option<Hash32>,
) -> Result<Verdict, AsyncVerifyError> {
    AsyncStreamVerifier::new(subject).run(source, tracker).await
}

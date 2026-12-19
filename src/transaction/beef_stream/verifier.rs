//! `impl Judge`, [`Progress`], [`Timed`], `impl StreamVerifier` and [`verify_stream`] with its siblings, moved unchanged from `beef_stream.rs` (#1187); `StreamVerifier`'s `Debug`, which prints no byte read (#1336).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;
use std::io::{Read, Seek};

use crate::primitives::SeededHashSet;

use super::evaluation::{self, Evaluation};
use super::index_bound::{declined, naming};
use super::{
    BeefDecoder, BeefIndex, BeefStream, Cursor, Element, Frame, Hash32, Headers, Judge,
    LastEntrySpend, Pending, Reason, Referenced, Refusal, Stop, StreamError, StreamVerifier,
    Verdict,
};

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

impl Judge {
    pub(super) fn new(subject: Option<Hash32>, mut index: BeefIndex) -> Self {
        if subject.is_some() {
            index.hold_to_subject();
            index.subject = subject;
        }
        Self {
            index,
            subject,
            subject_checked: false,
            resume_at: None,
        }
    }

    pub(super) fn resumed(cursor: Cursor) -> (Frame, Self) {
        let mut judge = Self::new(cursor.subject, cursor.index);
        if cursor.frame.subject.is_some() {
            judge.index.hold_to_subject(); // `from_binary` seeded `index.subject`
        }
        judge.resume_at = cursor.pending;
        (cursor.frame, judge)
    }

    pub(super) fn cursor(&self, decoder: &BeefDecoder) -> Cursor {
        self.paused_cursor(&decoder.frame, self.resume_at)
    }

    /// The cursor of a reading standing at `frame`, `pending` naming the
    /// transaction it is inside and the input it reached (`None` between two
    /// elements): the index as a cursor keeps it, the subject the caller named.
    /// Every cursor either reader takes, at a pause or between elements, is this
    /// one shape (#1512).
    pub(super) fn paused_cursor(&self, frame: &Frame, pending: Option<Pending>) -> Cursor {
        Cursor {
            frame: frame.clone(),
            index: self.index.for_cursor(),
            subject: self.subject,
            pending,
        }
    }

    /// The input the scripts of `element` run from: the input a paused
    /// reading reached, when `element` is the transaction it paused in, else
    /// the first.
    pub(super) fn start_of(&mut self, element: &Element) -> u32 {
        match (self.resume_at.take(), element) {
            (Some(p), Element::Tx { offset, txid, .. })
                if p.offset == *offset && p.txid == *txid =>
            {
                p.input
            }
            _ => 0,
        }
    }

    /// A subject the caller named and a prefix that names another: the 32
    /// bytes at offset 4 are not the subject asked for.
    pub(super) fn check_named_subject(&mut self, decoder: &BeefDecoder) -> Result<(), Refusal> {
        if self.subject_checked || !decoder.header_read() {
            return Ok(());
        }
        self.subject_checked = true;
        // The header precedes the first element: a prefix's subject is known
        // before anything is folded.
        if decoder.subject().is_some() {
            self.index.hold_to_subject();
            // The caller's subject takes precedence; else the prefix's.
            self.index.subject = self.subject.or_else(|| decoder.subject());
        }
        match (self.subject, decoder.subject()) {
            (Some(named), Some(prefixed)) if named != prefixed => {
                Err(Refusal::new(4, Reason::SubjectMissing { subject: named }))
            }
            _ => Ok(()),
        }
    }

    /// The end of the stream: the atomic rule, then the verdict.
    pub(super) fn conclude(&mut self, decoder: &BeefDecoder) -> Verdict {
        if let Err(r) = self.check_named_subject(decoder) {
            return r.into();
        }
        let subject = self.subject.or_else(|| decoder.subject());
        // Where a missing subject is named (the prefix's 32 bytes, else the
        // last raw transaction, else the stream's end): the public line on
        // `Reason::SubjectMissing`.
        let subject_at = if decoder.subject().is_some() {
            4
        } else {
            self.index
                .last_raw
                .map_or_else(|| decoder.offset(), |e| e.offset)
        };
        // The walk's work list and the answer's copy of the roots are the
        // index's, each judged by its door before it is made (#91).
        let element = decoder.elements_read().saturating_sub(1);
        let over = |over| Verdict::from(naming(declined(decoder.offset(), over), element));
        let room = self.index.walk_room(subject.as_ref());
        let mut stack = match self.index.ledger.lease(room) {
            Ok(stack) => stack,
            Err(o) => return over(o),
        };
        let finished = self
            .index
            .finish_with(subject.as_ref(), subject_at, &mut stack);
        self.index.ledger.end_lease(stack);
        if let Err(r) = finished {
            return r.into();
        }
        match self.index.ledger.answer(&self.index.bumps) {
            Ok(roots) => Verdict::Valid { subject, roots },
            Err(o) => over(o),
        }
    }

    /// What a reader keeps of the verdict it reached (#91): a valid one
    /// keeps no copy of its roots, which the index's own list holds, so the
    /// copy the caller is handed is the only one ([`answer`](Self::answer)).
    pub(super) fn kept(verdict: &Verdict) -> Verdict {
        match verdict {
            Verdict::Valid { subject, .. } => Verdict::Valid {
                subject: *subject,
                roots: Vec::new(),
            },
            other => other.clone(),
        }
    }

    /// A kept verdict answered again: a valid one with a copy of the index's
    /// roots, judged before it is made. Nothing changes the index or its
    /// limit once a verdict is kept, so the copy fits as the first did; were
    /// it not to, the answer is the decline, never a verdict without its roots.
    pub(super) fn answer(&mut self, kept: &Verdict) -> Verdict {
        match kept {
            Verdict::Valid { subject, .. } => match self.index.ledger.answer(&self.index.bumps) {
                Ok(roots) => Verdict::Valid {
                    subject: *subject,
                    roots,
                },
                Err(over) => Verdict::from(declined(0, over)),
            },
            other => other.clone(),
        }
    }
}

/// What one call to [`StreamVerifier::step`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// One element was read and folded in, or one transaction held for a
    /// parent and released by an earlier step was (bsv-rs#240).
    Stepped,
    /// The reading is over.
    Verdict(Verdict),
}

/// What one call to [`StreamVerifier::step_until`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Timed {
    /// As [`StreamVerifier::step`].
    Progress(Progress),
    /// The budget was spent between two inputs of an unproven transaction:
    /// [`StreamVerifier::cursor`] stands before the transaction (after the
    /// last element read, for one held for a parent and released, bsv-rs#240)
    /// and names the input reached ([`Cursor::input_reached`]).
    Paused,
}

impl<R: Read, H: Headers> StreamVerifier<R, H> {
    /// A reader at the start of a stream. `subject` holds the reading to the
    /// atomic rule for that txid (wire order) whether or not the Atomic
    /// prefix leads; `None` holds it to the prefix's subject when there is
    /// one.
    pub fn new(source: R, headers: H, subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::new()),
            source,
            headers,
        )
    }

    /// The same reader for the BEEF's structure alone: no script is run and
    /// no output is kept. Exactly the Lean's validity.
    pub fn structure_only(source: R, headers: H, subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::structure_only()),
            source,
            headers,
        )
    }

    /// The reader of [`new`](Self::new) that keeps only the outputs
    /// `referenced` names: the second of two passes (see
    /// [`referenced_outpoints`]).
    pub fn retaining(
        source: R,
        headers: H,
        subject: Option<Hash32>,
        referenced: Referenced,
    ) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::retaining(referenced)),
            source,
            headers,
        )
    }

    /// A reader resumed from a cursor. `source` is positioned at
    /// [`Cursor::offset`]; the verdict is the verdict of the whole.
    ///
    /// A cursor paused inside a transaction is positioned at that
    /// transaction: it is read again and its scripts run from the input
    /// reached. Applying a work budget to an old or unmetered cursor replays
    /// its prefix to recover charges; metered cursors retain them. One paused inside a
    /// transaction held for a parent (bsv-rs#240) carries it: the source
    /// continues after the last element read.
    pub fn resume(cursor: Cursor, source: R, headers: H) -> Self {
        let (frame, judge) = Judge::resumed(cursor);
        Self::from_parts(BeefDecoder::at(frame), judge, source, headers)
    }

    fn from_parts(decoder: BeefDecoder, judge: Judge, source: R, headers: H) -> Self {
        Self {
            boundary: decoder.frame.clone(),
            source: BeefStream::with_decoder(source, decoder),
            judge,
            headers,
            verdict: None,
            held: None,
            evaluation: Evaluation::NONE,
            last_spend: None,
        }
    }

    /// The state after the elements read so far, or, paused inside a
    /// transaction, the state before it and the input reached. Its index is
    /// a copy the caller owns, at the rooms the reader's tables keep: made
    /// outside any step, it is not judged against the reader's budget.
    pub fn cursor(&self) -> Cursor {
        match &self.held {
            Some((Element::Tx { offset, txid, .. }, input)) => self.judge.paused_cursor(
                &self.boundary,
                Some(Pending {
                    offset: *offset,
                    txid: *txid,
                    input: *input,
                }),
            ),
            _ => self.judge.cursor_between(
                &self.source.decoder,
                &self.boundary,
                self.verdict.as_ref(),
            ),
        }
    }

    /// The index.
    pub fn index(&self) -> &BeefIndex {
        &self.judge.index
    }

    /// Whether an unproven entry of the bundle spends its last full
    /// transaction written ([`LastEntrySpend`], bsv-rs#1296), read once the
    /// reading has reached a [`Valid`](Verdict::Valid) verdict. Because the
    /// reader accepts a BEEF in any entry order (bsv-rs#240), the last entry is
    /// not guaranteed to be the dependency sink; this says whether it is, so a
    /// caller need not keep one source id per input. A txid-only entry written
    /// after the last full transaction does not change which transaction the
    /// answer concerns (see the type's documentation).
    ///
    /// Before the end, or after another verdict, it reflects the transactions
    /// folded so far. It adds no state that grows with the bundle: the answer
    /// is drawn from the held set the reader already keeps (bsv-rs#240), one
    /// `Option` in the reader and one in its index.
    #[must_use]
    pub fn last_entry_spend(&self) -> LastEntrySpend {
        self.judge.index.last_entry_spend(self.last_spend)
    }

    /// Reads and folds one element, or ends the reading.
    ///
    /// # Errors
    ///
    /// As [`step_until`](Self::step_until): the source's failure alone,
    /// which says nothing of the bytes and may be retried.
    pub fn step(&mut self) -> std::io::Result<Progress> {
        match self.step_until(&mut || false)? {
            Timed::Progress(progress) => Ok(progress),
            Timed::Paused => unreachable!("a budget never spent never pauses"),
        }
    }

    /// [`step`](Self::step) under a budget: `spent` is asked between two
    /// inputs of an unproven transaction, and when it answers `true` the
    /// reading pauses there ([`Timed::Paused`]) with at least one input of
    /// the step run. The next call continues the same transaction from the
    /// input reached; so does a reader resumed from [`cursor`](Self::cursor).
    /// Between two elements the caller asks its own clock.
    ///
    /// # Errors
    ///
    /// The source's failure alone: its own error (a read it answers
    /// `Interrupted` is read again), or an `InvalidData` error when it answers
    /// more bytes than the buffer it was handed. It says nothing of the bytes
    /// and latches no verdict, so the step may be called again. Invalid bytes,
    /// a refused spend and a decline (the caller's memory bound among them,
    /// [`Verdict::ReaderDeclined`]) are a [`Verdict`], not an `Err`.
    pub fn step_until(&mut self, spent: &mut dyn FnMut() -> bool) -> std::io::Result<Timed> {
        if let Some(kept) = &self.verdict {
            let verdict = self.judge.answer(kept);
            return Ok(Timed::Progress(Progress::Verdict(verdict)));
        }
        // The caller's bounds, judged by what the reader holds now, before
        // anything more is read or folded: a budget set or tightened between
        // two steps declines here (#91).
        let kept = self.held.as_ref().map(|(element, _)| element);
        if let Some(verdict) = self.judge.judge_held(
            &mut self.source.decoder,
            kept,
            self.evaluation.index,
            &self.boundary,
        ) {
            return Ok(self.latch(verdict));
        }
        // A held transaction an earlier step released (bsv-rs#240): one per
        // step, under the caller's budget, ahead of the next element.
        if self.held.is_none() && self.judge.index.deferred.has_ready() {
            let tip = self.headers.mining_tip();
            let read = self.source.decoder.elements_read().saturating_sub(1);
            return Ok(
                match self.judge.release_next(spent, &self.evaluation, tip, read) {
                    Some(Ok(true)) => Timed::Paused,
                    Some(Err(stop)) => self.latch(stop.into()),
                    Some(Ok(false)) | None => Timed::Progress(Progress::Stepped),
                },
            );
        }
        let (element, from) = if let Some(held) = self.held.take() {
            held
        } else {
            let element = match self.source.next_element_raw() {
                Err(StreamError::Io(e)) => return Err(e),
                Err(StreamError::Refused(r)) => return Ok(self.latch(r.into())),
                Err(StreamError::ReaderDeclined(d)) => {
                    return Ok(self.latch(Verdict::ReaderDeclined(d)))
                }
                Ok(element) => element,
            };
            if let Err(r) = self.judge.check_named_subject(&self.source.decoder) {
                return Ok(self.latch(r.into()));
            }
            let Some(element) = element else {
                let verdict = self.judge.conclude(&self.source.decoder);
                return Ok(self.latch(verdict));
            };
            let from = self.judge.start_of(&element);
            (element, from)
        };
        Ok(self.fold_element(element, from, spent))
    }

    /// The fold of the element [`step_until`](Self::step_until) took or
    /// read, from the input `from`, and the step's answer.
    fn fold_element(
        &mut self,
        element: Element,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
    ) -> Timed {
        // Peek the earliest held entry spending this transaction BEFORE the
        // fold wakes its waiters (bsv-rs#1296): the last raw transaction is
        // read last, so its spenders are complete here, and the candidate is
        // overwritten by each raw transaction so the last one survives. The
        // dup flag records whether this txid is already an entry, raw or
        // txid-only, so a repeated last entry (whose spender may have folded
        // against the earlier entry) is answered `NotDetermined`, not a
        // guessed `NoUnprovenSpender`.
        if let Some(candidate) = self.judge.index.candidate_for(&element) {
            self.last_spend = Some(candidate);
        }
        let folded = match &element {
            Element::Bump(bump) => {
                let carried = self.headers.carries(bump.block_height, &bump.root);
                self.judge
                    .index
                    .fold_bump_bounded(bump, carried)
                    .map(|()| None)
            }
            other => self.judge.index.fold_checked_from(
                other,
                from,
                spent,
                &self.evaluation,
                self.headers.mining_tip(),
            ),
        };
        match folded {
            Ok(None) => {
                self.boundary = self.source.decoder.frame.clone();
                Timed::Progress(Progress::Stepped)
            }
            Ok(Some(next)) => {
                self.held = Some((element, next));
                Timed::Paused
            }
            // Declined before the fold changed the index (#91): the element
            // stays in hand, so a cursor stands before it, at the input reached.
            Err(stop @ Stop::ReaderDeclined(_)) => {
                self.held = Some((element, from));
                let read = self.source.decoder.elements_read().saturating_sub(1);
                self.latch(naming(stop, read).into())
            }
            Err(stop) => self.latch(stop.into()),
        }
    }

    fn latch(&mut self, verdict: Verdict) -> Timed {
        self.verdict = Some(Judge::kept(&verdict));
        Timed::Progress(Progress::Verdict(verdict))
    }

    /// Reads to the end.
    ///
    /// # Errors
    ///
    /// As [`step_until`](Self::step_until): the source's failure, which says
    /// nothing of the bytes. Invalid bytes are a [`Verdict`], not an `Err`.
    pub fn run(mut self) -> std::io::Result<Verdict> {
        loop {
            if let Progress::Verdict(verdict) = self.step()? {
                return Ok(verdict);
            }
        }
    }
}

/// Verifies a BEEF from a byte source in one pass.
///
/// In that pass: each BUMP's root checked
/// against `headers` as it streams, each unproven transaction's inputs
/// resolved against the index and their scripts executed against the parent
/// output the index kept, the subject held to the atomic rule.
///
/// Memory is the one element in hand and the index, and the transactions
/// held for a parent not read yet (none for a BEEF in BRC-62's order);
/// nothing is refused for its size or its counts. `Err` is the source's
/// failure and says nothing about the bytes.
///
/// # Errors
///
/// As [`StreamVerifier::run`]: the source's failure alone. Invalid bytes, a
/// refused spend and a decline are a [`Verdict`], not an `Err`.
pub fn verify_stream<R: Read, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
) -> std::io::Result<Verdict> {
    StreamVerifier::new(source, headers, subject).run()
}

/// [`verify_stream`] for the BEEF's structure alone (no script is run).
///
/// # Errors
///
/// As [`verify_stream`]: the source's failure alone.
pub fn verify_stream_structure<R: Read, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
) -> std::io::Result<Verdict> {
    StreamVerifier::structure_only(source, headers, subject).run()
}

/// The first of two passes: the outpoints the unproven transactions of the
/// stream spend.
///
/// Nothing is verified; the stream is cut into its elements and
/// each input of a transaction without a BUMP index is noted (36 bytes an
/// input). A refusal here is the refusal the verifying pass would give for
/// the frame.
///
/// # Errors
///
/// `StreamError::Refused` with the frame's refusal at its offset when the
/// bytes are not a BEEF the decoder reads; `StreamError::Io` with the
/// source's failure (a read answered `Interrupted` is read again; a source
/// that answers more bytes than the buffer it was handed is an `InvalidData`
/// error).
pub fn referenced_outpoints<R: Read>(source: R) -> Result<Referenced, StreamError> {
    let mut referenced = SeededHashSet::default();
    for element in BeefStream::new(source) {
        if let Element::Tx {
            bump_index: None,
            body,
            ..
        } = element?
        {
            // One at a time: an extend reserves room for every input it is
            // handed, a repeat among them, so the set the reader adopts would
            // keep up to twice the room its outpoints take (#91).
            for input in &body.inputs {
                referenced.insert((input.prev, input.vout));
            }
        }
    }
    Ok(Referenced(referenced))
}

/// [`verify_stream`] in two passes over a source that can be read again (an
/// object at rest).
///
/// The first learns which outputs are spent, the second
/// verifies and keeps those outputs alone until they are spent. One pass
/// keeps every unspent output's script, which for transactions that carry
/// large outputs nothing spends is their bytes; two passes keep one entry per
/// element and one outpoint per input, never a script nothing spends.
///
/// # Errors
///
/// The source's failure alone: its error when it cannot tell its position
/// or seek back to it between the passes, or a read's failure in either pass
/// (as [`verify_stream`]). A frame the first pass refuses is the [`Verdict`]
/// of that refusal, not an `Err`.
pub fn verify_stream_two_pass<R: Read + Seek, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
) -> std::io::Result<Verdict> {
    evaluation::two_pass(source, headers, subject, None)
}

/// Resumes a reading from a cursor over the rest of the stream (`source`
/// positioned at [`Cursor::offset`]): the verdict of the whole.
///
/// # Errors
///
/// As [`verify_stream`]: the source's failure alone.
pub fn resume<R: Read, H: Headers>(
    cursor: Cursor,
    source: R,
    headers: H,
) -> std::io::Result<Verdict> {
    StreamVerifier::resume(cursor, source, headers).run()
}

// The stream and the verdict once reached; the headers and the index are not printed.
impl<R, H> fmt::Debug for StreamVerifier<R, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamVerifier")
            .field("source", &self.source)
            .field("verdict", &self.verdict)
            .finish_non_exhaustive()
    }
}

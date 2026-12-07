//! [`AsyncByteSource`], [`AsyncVerifyError`], `impl AsyncStreamVerifier` and [`verify_stream_async`], moved unchanged from `beef_stream.rs` (#1187).

use std::fmt;
use std::future::Future;

use crate::transaction::chain_tracker::{ChainTracker, ChainTrackerError};

use super::evaluation::Evaluation;
use super::{
    display_hex, AsyncStreamVerifier, BeefDecoder, BeefIndex, Cursor, Element, Hash32, Judge,
    LastEntrySpend, Step, Verdict,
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
    /// A reader at the start of a stream (see [`StreamVerifier::new`](super::StreamVerifier::new)).
    #[must_use]
    pub fn new(subject: Option<Hash32>) -> Self {
        Self {
            decoder: BeefDecoder::new(),
            judge: Judge::new(subject, BeefIndex::new()),
            evaluation: Evaluation::NONE,
            last_spend: None,
        }
    }

    /// The same for the BEEF's structure alone.
    #[must_use]
    pub fn structure_only(subject: Option<Hash32>) -> Self {
        Self {
            decoder: BeefDecoder::new(),
            judge: Judge::new(subject, BeefIndex::structure_only()),
            evaluation: Evaluation::NONE,
            last_spend: None,
        }
    }

    /// A reader resumed from a cursor; the source continues at
    /// [`Cursor::offset`].
    pub fn resume(cursor: Cursor) -> Self {
        let (frame, judge) = Judge::resumed(cursor);
        Self {
            decoder: BeefDecoder::at(frame),
            judge,
            evaluation: Evaluation::NONE,
            last_spend: None,
        }
    }

    /// Whether an unproven entry of the bundle spends its last full
    /// transaction written ([`LastEntrySpend`], bsv-rs#1296); as
    /// [`StreamVerifier::last_entry_spend`](super::StreamVerifier::last_entry_spend),
    /// read once [`run`](Self::run) has returned a `Valid` verdict.
    #[must_use]
    pub fn last_entry_spend(&self) -> LastEntrySpend {
        self.judge.index.last_entry_spend(self.last_spend)
    }

    /// The state after the elements read so far: meaningful between two
    /// elements, so take it only when [`run`](Self::run) has returned.
    pub fn cursor(&self) -> Cursor {
        self.judge.cursor(&self.decoder)
    }

    /// Reads the source to its end, asking `tracker` for each BUMP's root as
    /// it streams.
    pub async fn run<S: AsyncByteSource>(
        &mut self,
        source: &mut S,
        tracker: &dyn ChainTracker,
    ) -> Result<Verdict, AsyncVerifyError> {
        // A cursor taken between a release and its fold.
        if let Some(verdict) = self.release_all(tracker).await? {
            return Ok(verdict);
        }
        loop {
            let chunk = source
                .next_chunk()
                .await
                .map_err(AsyncVerifyError::Source)?;
            let Some(chunk) = chunk else {
                if let Err(r) = self.decoder.finish() {
                    return Ok(r.into());
                }
                return Ok(self.judge.conclude(&self.decoder));
            };
            let mut input = chunk.as_slice();
            loop {
                let step = match self.decoder.next_raw(&mut input) {
                    Ok(step) => step,
                    Err(r) => return Ok(r.into()),
                };
                if let Err(r) = self.judge.check_named_subject(&self.decoder) {
                    return Ok(r.into());
                }
                let folded = match step {
                    Step::NeedMore | Step::Done => break,
                    Step::Element(Element::Bump(bump)) => {
                        let carried = match u32::try_from(bump.block_height) {
                            Ok(height) => tracker
                                .is_valid_root_for_height(&display_hex(&bump.root), height)
                                .await
                                .map_err(AsyncVerifyError::Headers)?,
                            Err(_) => false,
                        };
                        self.judge.index.fold_bump_decoded(&bump, carried)
                    }
                    Step::Element(other) => {
                        // Peek the earliest held spender before the fold wakes
                        // its waiters (bsv-rs#1296); see the sync reader. The
                        // dup flag marks a repeated last-written txid.
                        if let Some(candidate) = self.judge.index.candidate_for(&other) {
                            self.last_spend = Some(candidate);
                        }
                        let from = self.judge.start_of(&other);
                        // An unproven transaction's spends read the mining
                        // tip.
                        let tip = if self.judge.index.check_spends
                            && matches!(
                                &other,
                                Element::Tx {
                                    bump_index: None,
                                    ..
                                }
                            ) {
                            tracker
                                .mining_tip()
                                .await
                                .map_err(AsyncVerifyError::Headers)?
                        } else {
                            None
                        };
                        self.judge
                            .index
                            .fold_checked_from(&other, from, &mut || false, &self.evaluation, tip)
                            .map(|_| ())
                    }
                };
                if let Err(stop) = folded {
                    return Ok(stop.into());
                }
                // The held transactions this element released.
                if let Some(verdict) = self.release_all(tracker).await? {
                    return Ok(verdict);
                }
            }
        }
    }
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

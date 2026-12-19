//! The CVE-2017-12842 ambiguous-length rule applied at the BEEF stream reader.
//! The element-level rule ([`element_through_rule`]) and the stream's element
//! readers that fold the rule or read the index as written
//! ([`BeefStream::next_element`], [`BeefStream::next_element_raw`]) live here,
//! out of line from `beef_stream.rs`. Each function is the one that stood in
//! `beef_stream.rs`, unchanged but for the module it sits in, the
//! `pub(super)` the parent's callers need, and the stream's end latched on a
//! refusal (`end_with`, #1483).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::io::Read;

use crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf;

use super::{BeefStream, Element, Step, StreamError};

/// The ambiguous-length rule (CVE-2017-12842) applied at a decoded element: a
/// [`Element::Tx`] whose transaction serializes to the length that collides
/// with a merkle inner node answers `bump_index: None`, as an entry with no
/// proof does, so a caller reading the element to decide "proven" is right.
/// The crate's verifiers read the as-written index through
/// [`BeefDecoder::next_raw`](super::BeefDecoder::next_raw) and apply the rule after judging the claim.
pub(super) fn element_through_rule(element: Element) -> Element {
    match element {
        Element::Tx {
            offset,
            txid,
            bump_index: Some(_),
            body,
        } if is_ambiguous_merkle_leaf(body.raw.len()) => Element::Tx {
            offset,
            txid,
            bump_index: None,
            body,
        },
        other => other,
    }
}

impl<R: Read> BeefStream<R> {
    /// The next element, `None` at the frame's end, or what stopped the
    /// stream.
    ///
    /// A [`Element::Tx`] of the ambiguous merkle-inner-node length
    /// (CVE-2017-12842) answers `bump_index: None`, as an entry with no proof
    /// does; the crate's verifiers fold the as-written index through
    /// `next_element_raw`.
    ///
    /// # Errors
    ///
    /// `StreamError::Io` when the source fails, or answers a count larger
    /// than the buffer it was handed (`InvalidData`); `StreamError::Refused`
    /// for invalid bytes; `StreamError::ReaderDeclined` past a bound the caller
    /// set ([`with_stream_memory_budget`](Self::with_stream_memory_budget)),
    /// answered again at every later call, never `Ok(None)`: a stream that
    /// declined did not reach its end. A refusal is answered once and the
    /// stream then reads as ended.
    pub fn next_element(&mut self) -> Result<Option<Element>, StreamError> {
        self.next_element_inner(true, false)
    }

    /// The next element with its bump index exactly as the bytes carry it,
    /// whatever the entry's length (for the crate's verifiers).
    pub(crate) fn next_element_raw(&mut self) -> Result<Option<Element>, StreamError> {
        self.next_element_inner(false, false)
    }

    /// The next element; `fused`, an ended stream answers `None` (the
    /// iterator), else a decline again (#91).
    pub(super) fn next_element_inner(
        &mut self,
        through_rule: bool,
        fused: bool,
    ) -> Result<Option<Element>, StreamError> {
        if self.ended {
            return self.after_end(fused);
        }
        loop {
            let mut input = self.buf.get(self.start..self.end).unwrap_or_default();
            let before = input.len();
            let step = self.decoder.next_bounded(&mut input);
            self.start += before - input.len();
            // Terminal once it refuses or declines: a stream that yields either latches
            // its end and reads no more, so a loop that does not break on
            // `Some(Err(Refused(..)))` cannot re-drive the decoder (the stream
            // is fused). A transport `Io` error does not latch the end, so the
            // read may be retried.
            let step = match step {
                Ok(step) => step,
                Err(halt) => return Err(self.end_with(halt.into_error())),
            };
            match step {
                Step::Element(element) => {
                    let element = if through_rule {
                        element_through_rule(element)
                    } else {
                        element
                    };
                    return Ok(Some(element));
                }
                Step::Done | Step::NeedMore => {}
            }
            // The chunk is used up: the next one, or the stream's end.
            let n = loop {
                match self.source.read(&mut self.buf) {
                    // `Read` promises a count no larger than the buffer, but
                    // a source written in safe code can break it: such a
                    // count is the source's failure, never bytes to judge.
                    Ok(n) if n > self.buf.len() => {
                        return Err(StreamError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "the source answered more bytes than the buffer it was handed",
                        )))
                    }
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(StreamError::Io(e)),
                }
            };
            self.start = 0;
            self.end = n;
            if n == 0 {
                if let Err(refusal) = self.decoder.finish() {
                    return Err(self.end_with(StreamError::Refused(refusal)));
                }
                self.ended = true;
                return Ok(None);
            }
        }
    }

    /// Marks the stream terminal and answers `error`.
    /// What an ended stream answers: `None` when `fused` (the iterator), else
    /// a decline again, at every later call (#91): a decline ends the stream.
    fn after_end(&self, fused: bool) -> Result<Option<Element>, StreamError> {
        if !fused {
            self.decoder.still_declined()?;
        }
        Ok(None)
    }

    fn end_with(&mut self, error: StreamError) -> StreamError {
        self.ended = true;
        error
    }
}

//! [`StreamError`], the chunk size and `impl BeefStream`, moved unchanged from `beef_stream.rs` (#1187); the `Debug` of `BeefDecoder` and `BeefStream`, which print no byte read (#1336).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;
use std::io::Read;

use super::{BeefDecoder, BeefStream, Element, Hash32, ReaderDecline, Refusal};

// ---------------------------------------------------------------------------
// The stream over a reader
// ---------------------------------------------------------------------------

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::StreamError;
/// What stops a [`BeefStream`]: the source failed, the bytes are invalid, or
/// the reader declined at its caller's memory bound.
#[derive(Debug)]
#[non_exhaustive]
pub enum StreamError {
    /// The source returned an error. Nothing is said about the bytes.
    Io(std::io::Error),
    /// The bytes are invalid.
    Refused(Refusal),
    /// The reader stopped at a bound its caller set
    /// ([`BeefStream::with_stream_memory_budget`]). Nothing is said about the
    /// bytes: they are neither invalid nor valid by it.
    ReaderDeclined(ReaderDecline),
}
}

/// The bytes a [`BeefStream`] reads from its source at a time.
const CHUNK: usize = 16 * 1024;

impl<R: Read> BeefStream<R> {
    /// A stream over a source positioned at the BEEF's leading byte.
    pub fn new(source: R) -> Self {
        Self::with_decoder(source, BeefDecoder::new())
    }

    pub(super) fn with_decoder(source: R, decoder: BeefDecoder) -> Self {
        Self {
            source,
            decoder,
            buf: vec![0u8; CHUNK].into_boxed_slice(),
            start: 0,
            end: 0,
            ended: false,
        }
    }

    /// The offset of the next byte the decoder will read: after an element,
    /// the offset a resumed source is positioned at.
    pub fn offset(&self) -> u64 {
        self.decoder.offset()
    }

    /// The elements yielded so far.
    pub fn elements_read(&self) -> u64 {
        self.decoder.elements_read()
    }

    /// The version word, once the header is read.
    pub fn version(&self) -> Option<u32> {
        self.decoder.version()
    }

    /// The atomic subject, when the prefix led, once the header is read.
    pub fn subject(&self) -> Option<Hash32> {
        self.decoder.subject()
    }
}

impl<R: Read> Iterator for BeefStream<R> {
    type Item = Result<Element, StreamError>;

    fn next(&mut self) -> Option<Self::Item> {
        // Fused: the refusal or the decline was yielded once; the iterator then
        // ends, where `next_element` keeps answering a decline (#91).
        if self.ended {
            return None;
        }
        self.next_element().transpose()
    }
}

/// Terminal once it refuses: as an iterator a [`BeefStream`] returns `None`
/// after it yields a refusal or a decline or reaches the source's end, and once
/// it has returned `None` it returns `None` to every later call, so a loop that
/// does not break on `Some(Err(..))` cannot re-drive the decoder. The decline
/// is yielded once here; [`BeefStream::next_element`] answers it at every
/// call. A transport [`Io`](StreamError::Io) error is not terminal; the read
/// may be retried.
impl<R: Read> std::iter::FusedIterator for BeefStream<R> {}

impl Default for BeefDecoder {
    fn default() -> Self {
        Self::new()
    }
}

// The offset reached and whether a refusal ended the read, never a byte read.
impl fmt::Debug for BeefDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeefDecoder")
            .field("field_at", &self.field_at)
            .field("refused", &self.poison.is_some())
            .finish_non_exhaustive()
    }
}

// The decoder and how many bytes of the chunk are held, never the bytes or the source.
impl<R> fmt::Debug for BeefStream<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeefStream")
            .field("decoder", &self.decoder)
            .field("buffered", &self.end.saturating_sub(self.start))
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

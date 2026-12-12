//! [`StreamError`], the chunk size and `impl BeefStream`, moved unchanged from `beef_stream.rs` (#1187).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::io::Read;

use super::{BeefDecoder, BeefStream, Element, Hash32, Refusal};

// ---------------------------------------------------------------------------
// The stream over a reader
// ---------------------------------------------------------------------------

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::StreamError;
/// What stops a [`BeefStream`]: the source failed, or the bytes are invalid.
#[derive(Debug)]
#[non_exhaustive]
pub enum StreamError {
    /// The source returned an error. Nothing is said about the bytes.
    Io(std::io::Error),
    /// The bytes are invalid.
    Refused(Refusal),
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
        self.next_element().transpose()
    }
}

/// Terminal once it refuses: a [`BeefStream`] returns `None` after it yields a
/// refusal or reaches the source's end, and once it has returned `None` it
/// returns `None` to every later call, so a loop that does not break on
/// `Some(Err(StreamError::Refused(..)))` cannot re-drive the decoder. A
/// transport [`Io`](StreamError::Io) error is not terminal; the read may be
/// retried.
impl<R: Read> std::iter::FusedIterator for BeefStream<R> {}

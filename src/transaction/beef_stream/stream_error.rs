//! [`StreamError`]'s trait impls: its sentence, its `Error`, and the two
//! conversions into it. A child of `beef_stream.rs` for that file's line
//! ceiling; nothing here is public beyond the impls themselves.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use super::{Refusal, StreamError};

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::Io(e) => write!(f, "the BEEF source failed: {e}"),
            StreamError::Refused(r) => r.fmt(f),
            StreamError::ReaderDeclined(d) => d.fmt(f),
        }
    }
}

impl std::error::Error for StreamError {}

impl From<std::io::Error> for StreamError {
    fn from(e: std::io::Error) -> Self {
        StreamError::Io(e)
    }
}

impl From<Refusal> for StreamError {
    fn from(r: Refusal) -> Self {
        StreamError::Refused(r)
    }
}

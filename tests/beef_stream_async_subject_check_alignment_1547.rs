//! The asynchronous streaming BEEF reader names the SAME refusal (kind and
//! offset) as the synchronous reader on a truncated Atomic BEEF read with a
//! caller-named subject the prefix does not match.
//!
//! An Atomic BEEF carries its subject txid in the header (the 32 bytes at
//! offset 4); read with a caller-named subject that differs, a complete stream
//! is refused `SubjectMissing` at offset 4 by both readers. When the stream is
//! truncated BEFORE its first element completes, the synchronous reader reaches
//! the truncation first and refuses `Truncated` (or `BadVarint`), never looking
//! at the subject. The asynchronous reader used to run its subject check after
//! every `next_raw`, including the `NeedMore` a chunk boundary after the header
//! produces, so a chunk boundary that fell after the header but before the
//! first element completed made it answer `SubjectMissing` at offset 4 where
//! the synchronous reader answered the truncation (bsv-rs#1547): both verdicts
//! Invalid, but a different kind and offset. The subject check now runs once a
//! complete element is in hand or at the conclusion, as the synchronous reader
//! runs it, so a chunk boundary mid-element moves no refusal.
//!
//! The synchronous reader is the reference: for every prefix length and every
//! chunk size the two readers must name the identical `Verdict::Invalid`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::future::Future;

use bsv_rs::transaction::beef_stream::{AsyncByteSource, Hash32, Kind};
use bsv_rs::transaction::{verify_stream, AsyncStreamVerifier, MockChainTracker, Verdict};

// ---------------------------------------------------------------------------
// Atomic BEEF bytes (ATOMIC prefix + subject + V1 + one well-formed BUMP +
// zero transactions); the BUMP need only parse as one complete element, since
// the subject mismatch refuses before any proof is folded.
// ---------------------------------------------------------------------------

const ATOMIC: u32 = 0x0101_0101;
const V1: u32 = 0xEFBE_0001;

fn varint(n: u64) -> Vec<u8> {
    if n < 0xFD {
        vec![n as u8]
    } else if n < 0x1_0000 {
        let mut v = vec![0xFD];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n < 0x1_0000_0000 {
        let mut v = vec![0xFE];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xFF];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

/// One level, two leaves: a hash at offset 0 and a duplicate at offset 1. A
/// well-formed BUMP of 43 bytes.
fn bump_bytes(block_height: u64, leaf_txid: &Hash32) -> Vec<u8> {
    let mut v = varint(block_height);
    v.push(1);
    v.extend(varint(2));
    v.extend(varint(0));
    v.push(2);
    v.extend_from_slice(leaf_txid);
    v.extend(varint(1));
    v.push(1);
    v
}

/// The whole Atomic BEEF: 85 bytes. Header [0..41) (ATOMIC 4, subject 32,
/// version 4, nBumps 1), BUMP [41..84), nTxs=0 [84..85). The subject in the
/// header is `prefix_subject`; the caller names `CALLER_SUBJECT`, which differs.
fn atomic_beef(prefix_subject: &Hash32) -> Vec<u8> {
    let mut v = ATOMIC.to_le_bytes().to_vec();
    v.extend_from_slice(prefix_subject);
    v.extend_from_slice(&V1.to_le_bytes());
    v.extend(varint(1)); // one BUMP
    v.extend(bump_bytes(800_000, &[0x33; 32]));
    v.extend(varint(0)); // zero transactions
    v
}

const PREFIX_SUBJECT: Hash32 = [0x11; 32];
const CALLER_SUBJECT: Hash32 = [0x22; 32];
const HEADER_LEN: usize = 41;
const FULL_LEN: usize = 85;

// ---------------------------------------------------------------------------
// A chunked source
// ---------------------------------------------------------------------------

struct Chunks {
    bytes: Vec<u8>,
    at: usize,
    size: usize,
}
impl Chunks {
    fn new(bytes: Vec<u8>, size: usize) -> Self {
        Self {
            bytes,
            at: 0,
            size: size.max(1),
        }
    }
}
impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        if self.at == self.bytes.len() {
            return std::future::ready(Ok(None));
        }
        let end = (self.at + self.size).min(self.bytes.len());
        let chunk = self.bytes[self.at..end].to_vec();
        self.at = end;
        std::future::ready(Ok(Some(chunk)))
    }
}

// ---------------------------------------------------------------------------
// Drivers and the refusal under test
// ---------------------------------------------------------------------------

fn tracker() -> MockChainTracker {
    // No root is ever asked: the subject mismatch and the truncation both
    // refuse before any BUMP is folded.
    MockChainTracker::new(900_000)
}

fn sync_refusal(bytes: &[u8]) -> (u64, Kind) {
    invalid(&verify_stream(bytes, tracker(), Some(CALLER_SUBJECT)).expect("a slice does not fail"))
}

async fn async_refusal(bytes: &[u8], size: usize) -> (u64, Kind) {
    let mut source = Chunks::new(bytes.to_vec(), size);
    let mut verifier = AsyncStreamVerifier::new(Some(CALLER_SUBJECT));
    invalid(
        &verifier
            .run(&mut source, &tracker())
            .await
            .expect("a slice does not fail"),
    )
}

fn invalid(verdict: &Verdict) -> (u64, Kind) {
    match verdict {
        Verdict::Invalid { offset, kind, .. } => (*offset, *kind),
        other => panic!("every prefix here is refused; got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The named witness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_truncation_before_the_first_element_is_not_read_as_a_subject_mismatch_1547() {
    // L = 60: the header is complete (so the reader knows the prefix subject
    // and that the caller named another) but the first element, the BUMP, is
    // truncated mid-hash. The synchronous reader reaches the truncation; the
    // asynchronous reader must reach the same one, not answer the subject
    // mismatch at offset 4 on the chunk boundary after the header.
    let bytes = atomic_beef(&PREFIX_SUBJECT);
    let cut = &bytes[..60];

    let sync = sync_refusal(cut);
    assert_eq!(
        sync.1,
        Kind::Truncated,
        "the synchronous reader reaches the truncation (mid-hash) first"
    );
    assert_ne!(sync, (4, Kind::SubjectMissing));

    for size in [1usize, 7, cut.len()] {
        let got = async_refusal(cut, size).await;
        assert_eq!(
            got, sync,
            "the asynchronous reader (chunks of {size}) must name the truncation the \
             synchronous reader names, not the subject mismatch at offset 4"
        );
    }
}

// ---------------------------------------------------------------------------
// The sweep: every prefix length, several chunk sizes, the two readers equal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_two_readers_name_the_identical_refusal_at_every_truncation_1547() {
    let bytes = atomic_beef(&PREFIX_SUBJECT);
    let mut truncation_in_body = 0usize;
    let mut subject_missing = 0usize;

    for len in 1..=FULL_LEN {
        let cut = &bytes[..len];
        let sync = sync_refusal(cut);
        if sync.1 == Kind::Truncated || sync.1 == Kind::BadVarint {
            if sync.0 as usize >= HEADER_LEN {
                truncation_in_body += 1;
            }
        } else if sync.1 == Kind::SubjectMissing {
            subject_missing += 1;
        }
        for size in [1usize, 7, len] {
            let got = async_refusal(cut, size).await;
            assert_eq!(
                got, sync,
                "prefix of {len} bytes, chunks of {size}: the asynchronous reader must name \
                 the refusal the synchronous reader names"
            );
        }
    }

    // The sweep must cross the boundary it is about: at least one prefix cut in
    // the body (past the header, before the first element completes), where the
    // asynchronous reader used to answer the subject mismatch, and at least one
    // where the whole first element is present and both answer SubjectMissing.
    assert!(
        truncation_in_body > 0,
        "no prefix was cut in the first element's body"
    );
    assert!(
        subject_missing > 0,
        "no prefix delivered the whole first element"
    );
}

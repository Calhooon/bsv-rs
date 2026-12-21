//! A streaming BEEF reader whose byte source fails partway through a
//! transaction (a transport that cuts mid-element): the cursor taken after the
//! failure, and the reading resumed from a fresh source positioned at that
//! cursor, reach the same verdict as a straight read of the whole.
//!
//! The reader holds the frame before the last element folded (its boundary)
//! and the index up to it; a source error can stop the decoder partway through
//! the next element, with its byte offset advanced into that element. The
//! cursor must stand at the boundary, so a resume re-reads that element whole
//! rather than from a mid-element byte, and reaches the verdict a straight read
//! of the whole reaches, whether that verdict is valid or a refusal. The
//! synchronous reader, the two-pass (retaining) reader and the asynchronous
//! reader share the contract.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::HashMap;
use std::future::Future;
use std::io::{self, Read};

use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::beef_stream::{display_hex, AsyncByteSource, Hash32, Progress};
use bsv_rs::transaction::{
    referenced_outpoints, verify_stream, AsyncStreamVerifier, Cursor, MockChainTracker,
    StreamVerifier,
};

const HEIGHT: u64 = 800_000;
const TIP: u32 = 900_000;
const OP_TRUE: u8 = 0x51;

fn varint(n: u64) -> Vec<u8> {
    if n < 0xFD {
        vec![n as u8]
    } else if n < 0x1_0000 {
        let mut v = vec![0xFD];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else {
        let mut v = vec![0xFE];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    }
}

fn raw_tx(inputs: &[(Hash32, u32)], outputs: &[(u64, u8)]) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend(varint(inputs.len() as u64));
    for (prev, vout) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    v.extend(varint(outputs.len() as u64));
    for (satoshis, op) in outputs {
        v.extend_from_slice(&satoshis.to_le_bytes());
        v.push(1);
        v.push(*op);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// A small V2 BEEF: a proven parent with three outputs and a subject spending
/// all three with empty unlocks, every lock `OP_TRUE`. Returns the BEEF bytes,
/// its merkle root, the subject txid and the offset of the subject's raw bytes
/// (one past the format byte that precedes it).
fn small_beef() -> (Vec<u8>, Hash32, Hash32, usize) {
    let parent = raw_tx(&[([0xAA; 32], 0)], &[(1_000, OP_TRUE); 3]);
    let prev = sha256d(&parent);
    let inputs: Vec<_> = (0..3u32).map(|vout| (prev, vout)).collect();
    let subject = raw_tx(&inputs, &[(1, OP_TRUE)]);
    let root = prev;
    let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend(varint(HEIGHT));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&root);
    v.push(2);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&parent);
    v.push(0);
    let at = v.len();
    v.extend_from_slice(&subject);
    (v, root, sha256d(&subject), at)
}

fn headers(root: Hash32) -> HashMap<u64, Hash32> {
    HashMap::from([(HEIGHT, root)])
}

/// A `Read` source that hands out the leading `break_at` bytes of a BEEF, then
/// fails: a transport that cuts partway through the stream.
struct CutAt {
    bytes: Vec<u8>,
    at: usize,
    break_at: usize,
}

impl Read for CutAt {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.break_at {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "transport cut",
            ));
        }
        let end = (self.at + buf.len()).min(self.break_at);
        let n = end - self.at;
        buf[..n].copy_from_slice(&self.bytes[self.at..end]);
        self.at = end;
        Ok(n)
    }
}

/// An async source that yields the leading `break_at` bytes as one chunk, then
/// fails on the next request.
struct CutChunk {
    bytes: Vec<u8>,
    break_at: usize,
    sent: bool,
}

impl AsyncByteSource for CutChunk {
    fn next_chunk(&mut self) -> impl Future<Output = io::Result<Option<Vec<u8>>>> {
        let answer = if self.sent {
            Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "transport cut",
            ))
        } else {
            self.sent = true;
            Ok(Some(self.bytes[..self.break_at].to_vec()))
        };
        std::future::ready(answer)
    }
}

/// An async source that yields a whole BEEF in 4 KiB chunks.
struct Chunks {
    bytes: Vec<u8>,
    at: usize,
}

impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = io::Result<Option<Vec<u8>>>> {
        let answer = if self.at == self.bytes.len() {
            Ok(None)
        } else {
            let end = (self.at + 4_096).min(self.bytes.len());
            let chunk = self.bytes[self.at..end].to_vec();
            self.at = end;
            Ok(Some(chunk))
        };
        std::future::ready(answer)
    }
}

/// The synchronous reader: a source that cuts five bytes into the subject
/// leaves the decoder partway through it; the cursor taken then stands at or
/// before the subject (not mid-element), reads back from its bytes, and a
/// resume from a fresh source reaches the whole reading's `Valid` verdict.
#[test]
fn a_cursor_after_a_mid_transaction_source_error_resumes_to_the_whole_verdict() {
    let (bytes, root, subject, at) = small_beef();
    let hdrs = headers(root);
    let whole = verify_stream(&bytes[..], &hdrs, Some(subject)).unwrap();
    assert!(whole.is_valid(), "the straight read is valid: {whole:?}");

    let break_at = at + 5;
    let mut reader = StreamVerifier::new(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at,
        },
        &hdrs,
        Some(subject),
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => {
                panic!("the cut should stop the reading, not conclude: {v:?}")
            }
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    // The cursor stands at the boundary before the subject, never at the
    // mid-element byte the source cut on.
    assert!(
        (cursor.offset() as usize) < at,
        "the cursor stands before the subject's raw bytes (at {at}), not at its cut byte: {}",
        cursor.offset()
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(restored, cursor);

    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &hdrs).run().unwrap();
    assert_eq!(resumed, whole, "the resumed verdict is the whole verdict");
}

/// The two-pass (retaining) reader shares the contract: a cursor taken after a
/// mid-transaction source error resumes to the straight retaining read's
/// verdict.
#[test]
fn the_retaining_reader_cursor_after_a_source_error_resumes_to_the_whole_verdict() {
    let (bytes, root, subject, at) = small_beef();
    let hdrs = headers(root);
    let whole = StreamVerifier::retaining(
        &bytes[..],
        &hdrs,
        Some(subject),
        referenced_outpoints(&bytes[..]).unwrap(),
    )
    .run()
    .unwrap();
    assert!(
        whole.is_valid(),
        "the straight retaining read is valid: {whole:?}"
    );

    let break_at = at + 5;
    let mut reader = StreamVerifier::retaining(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at,
        },
        &hdrs,
        Some(subject),
        referenced_outpoints(&bytes[..]).unwrap(),
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => panic!("the cut should stop the reading: {v:?}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    assert!(
        (cursor.offset() as usize) < at,
        "the cursor stands before the subject"
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(restored, cursor);
    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &hdrs).run().unwrap();
    assert_eq!(resumed, whole);
}

/// The asynchronous reader: a source whose next chunk fails after a mid-element
/// cut leaves the decoder partway through the subject; the cursor taken then
/// resumes in a fresh asynchronous reader to the whole reading's verdict (the
/// `cursor()` doc's faithfulness promise after a retryable source error).
#[tokio::test]
async fn an_async_cursor_after_a_mid_transaction_source_error_resumes_to_the_whole_verdict() {
    let (bytes, root, subject, at) = small_beef();
    let mut tracker = MockChainTracker::new(TIP);
    tracker.add_root(HEIGHT as u32, display_hex(&root));

    let whole = AsyncStreamVerifier::new(Some(subject))
        .run(
            &mut Chunks {
                bytes: bytes.clone(),
                at: 0,
            },
            &tracker,
        )
        .await
        .unwrap();
    assert!(
        whole.is_valid(),
        "the straight async read is valid: {whole:?}"
    );

    let break_at = at + 5;
    let mut reader = AsyncStreamVerifier::new(Some(subject));
    let err = reader
        .run(
            &mut CutChunk {
                bytes: bytes.clone(),
                break_at,
                sent: false,
            },
            &tracker,
        )
        .await;
    assert!(
        err.is_err(),
        "the cut stops the reading short of a verdict: {err:?}"
    );

    let cursor = reader.cursor();
    assert!(
        (cursor.offset() as usize) < at,
        "the async cursor stands before the subject (at {at}), not at its cut byte: {}",
        cursor.offset()
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the async cursor reads back");
    assert_eq!(restored, cursor);

    let mut rest = Chunks {
        bytes: bytes[restored.offset() as usize..].to_vec(),
        at: 0,
    };
    let resumed = AsyncStreamVerifier::resume(restored)
        .run(&mut rest, &tracker)
        .await
        .unwrap();
    assert_eq!(
        resumed, whole,
        "the resumed async verdict is the whole verdict"
    );
}

/// A V2 BEEF whose straight read is a refusal: the proven parent of
/// [`small_beef`] followed by a trailing unproven transaction that spends an
/// output the parent does not have (vout 99), which every reader refuses. The
/// tail of that transaction's one output script and its lock time are a
/// self-contained `[format byte][transaction]`, the transaction spending the
/// parent's real output 0 with an `OP_TRUE` lock and an empty unlock. The
/// returned offset is where that embedded sequence begins: a source that cuts
/// there leaves the decoder partway through the trailing transaction, and the
/// bytes from the cut to the end are exactly that embedded sequence, so a
/// resume from a mid-element byte would read it as a fresh element while a
/// resume from the boundary re-reads the trailing transaction whole. Returns
/// the BEEF bytes, its merkle root and the cut offset.
fn beef_refused_after_a_trailing_transaction() -> (Vec<u8>, Hash32, usize) {
    let parent = raw_tx(&[([0xAA; 32], 0)], &[(1_000, OP_TRUE)]);
    let prev = sha256d(&parent);
    let root = prev;
    let g = raw_tx(&[(prev, 0)], &[(1, OP_TRUE)]);
    let mut embedded = vec![0u8]; // format byte 0: an unproven transaction follows
    embedded.extend_from_slice(&g);
    let e = embedded.len();

    // The trailing transaction spends (parent, 99), an output the parent does
    // not have, so every reader refuses it. Its one output's script is `e`
    // bytes and its last `e` bytes (the script's tail and the four lock-time
    // bytes) are the embedded sequence.
    let mut x = 1u32.to_le_bytes().to_vec();
    x.extend(varint(1));
    x.extend_from_slice(&prev);
    x.extend_from_slice(&99u32.to_le_bytes());
    x.push(0);
    x.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    x.extend(varint(1));
    x.extend_from_slice(&0u64.to_le_bytes());
    x.extend(varint(e as u64));
    x.extend([0xABu8; 4]); // script lead: four bytes of filler
    x.extend_from_slice(&embedded[0..e - 4]); // script tail: the embedded sequence's front
    x.extend_from_slice(&embedded[e - 4..e]); // lock time: the embedded sequence's last four

    let mut v = 0xEFBE_0002u32.to_le_bytes().to_vec();
    v.push(1);
    v.extend(varint(HEIGHT));
    v.extend_from_slice(&[1, 1, 0, 2]);
    v.extend_from_slice(&root);
    v.push(2);
    v.extend_from_slice(&[1, 0]);
    v.extend_from_slice(&parent);
    v.push(0);
    let x_start = v.len();
    v.extend_from_slice(&x);
    let cut = x_start + (x.len() - e);
    assert_eq!(
        &v[cut..],
        &embedded[..],
        "the bytes from the cut to the end are the embedded sequence"
    );
    (v, root, cut)
}

/// The synchronous reader, no subject named (the whole-BEEF path): a source that
/// cuts inside a trailing transaction that makes the straight read refuse leaves
/// the decoder partway through it; the cursor taken then stands before that
/// transaction, and a resume re-reads it whole and reaches the straight read's
/// refusal, the same verdict a straight read of the whole reaches.
#[test]
fn a_cursor_after_a_cut_in_a_refused_beef_resumes_to_the_same_refusal() {
    let (bytes, root, cut) = beef_refused_after_a_trailing_transaction();
    let hdrs = headers(root);
    let whole = verify_stream(&bytes[..], &hdrs, None).unwrap();
    assert!(
        !whole.is_valid(),
        "the straight read is a refusal: {whole:?}"
    );

    let mut reader = StreamVerifier::new(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at: cut,
        },
        &hdrs,
        None,
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => panic!("the cut should stop the reading: {v:?}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    assert!(
        (cursor.offset() as usize) < cut,
        "the cursor stands before the cut byte (at {cut}), not at it: {}",
        cursor.offset()
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(restored, cursor);
    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &hdrs).run().unwrap();
    assert_eq!(
        resumed, whole,
        "the resumed verdict is the whole reading's refusal"
    );
}

/// The two-pass (retaining) reader shares the contract for a refused BEEF: a
/// cursor taken after a cut inside the trailing transaction resumes to the
/// straight retaining read's refusal.
#[test]
fn the_two_pass_reader_after_a_cut_in_a_refused_beef_resumes_to_the_same_refusal() {
    let (bytes, root, cut) = beef_refused_after_a_trailing_transaction();
    let hdrs = headers(root);
    let whole = StreamVerifier::retaining(
        &bytes[..],
        &hdrs,
        None,
        referenced_outpoints(&bytes[..]).unwrap(),
    )
    .run()
    .unwrap();
    assert!(
        !whole.is_valid(),
        "the straight retaining read is a refusal: {whole:?}"
    );

    let mut reader = StreamVerifier::retaining(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at: cut,
        },
        &hdrs,
        None,
        referenced_outpoints(&bytes[..]).unwrap(),
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => panic!("the cut should stop the reading: {v:?}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    assert!(
        (cursor.offset() as usize) < cut,
        "the cursor stands before the cut byte"
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(restored, cursor);
    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &hdrs).run().unwrap();
    assert_eq!(resumed, whole);
}

/// The asynchronous reader, no subject named: a source whose next chunk fails
/// after a cut inside the trailing transaction leaves the decoder partway
/// through it; the cursor taken then resumes in a fresh asynchronous reader to
/// the straight read's refusal.
#[tokio::test]
async fn an_async_cursor_after_a_cut_in_a_refused_beef_resumes_to_the_same_refusal() {
    let (bytes, root, cut) = beef_refused_after_a_trailing_transaction();
    let mut tracker = MockChainTracker::new(TIP);
    tracker.add_root(HEIGHT as u32, display_hex(&root));

    let whole = AsyncStreamVerifier::new(None)
        .run(
            &mut Chunks {
                bytes: bytes.clone(),
                at: 0,
            },
            &tracker,
        )
        .await
        .unwrap();
    assert!(
        !whole.is_valid(),
        "the straight async read is a refusal: {whole:?}"
    );

    let mut reader = AsyncStreamVerifier::new(None);
    let err = reader
        .run(
            &mut CutChunk {
                bytes: bytes.clone(),
                break_at: cut,
                sent: false,
            },
            &tracker,
        )
        .await;
    assert!(
        err.is_err(),
        "the cut stops the reading short of a verdict: {err:?}"
    );

    let cursor = reader.cursor();
    assert!(
        (cursor.offset() as usize) < cut,
        "the async cursor stands before the cut byte (at {cut}), not at it: {}",
        cursor.offset()
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the async cursor reads back");
    assert_eq!(restored, cursor);

    let mut rest = Chunks {
        bytes: bytes[restored.offset() as usize..].to_vec(),
        at: 0,
    };
    let resumed = AsyncStreamVerifier::resume(restored)
        .run(&mut rest, &tracker)
        .await
        .unwrap();
    assert_eq!(
        resumed, whole,
        "the resumed async verdict is the whole reading's refusal"
    );
}

/// The edge of the boundary rule, a source cut before the opening element folds:
/// nothing has been folded, so the boundary is the stream start (offset 0), and
/// a resume from there re-reads the whole BEEF and reaches its verdict. The
/// cursor stands at offset 0, never at the mid-element byte the source cut on
/// (bsv-rs#1793).
#[test]
fn a_cursor_after_a_cut_before_the_first_fold_stands_at_the_stream_start() {
    let (bytes, root, subject, _at) = small_beef();
    let hdrs = headers(root);
    let whole = verify_stream(&bytes[..], &hdrs, Some(subject)).unwrap();
    assert!(whole.is_valid(), "the straight read is valid: {whole:?}");

    // Cut inside the opening element (the BUMP) before it folds: the version, the
    // has-BUMP byte and the height are read, the BUMP's root is partway read,
    // and no element has folded.
    let break_at = 30;
    assert!(break_at < _at, "the cut is before the subject");
    let mut reader = StreamVerifier::new(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at,
        },
        &hdrs,
        Some(subject),
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => panic!("the cut should stop the reading: {v:?}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    assert_eq!(
        cursor.offset(),
        0,
        "the cursor stands at the stream start, the boundary a fresh reader holds, not the cut byte"
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(restored, cursor);
    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &hdrs).run().unwrap();
    assert_eq!(resumed, whole, "the resumed verdict is the whole verdict");
}

/// The other edge, a source cut at an exact element boundary (the start of the
/// subject element, before its format byte): the boundary is the decoder's own
/// frame there, so the cursor stands at that boundary and a resume re-reads the
/// subject whole and reaches the straight read's verdict. The no-op end of the
/// boundary rule, where the cursor is the one a reading between two elements
/// already took, pinned deterministically (bsv-rs#1793).
#[test]
fn a_cursor_after_a_cut_at_an_element_boundary_resumes_to_the_whole_verdict() {
    let (bytes, root, subject, at) = small_beef();
    let hdrs = headers(root);
    let whole = verify_stream(&bytes[..], &hdrs, Some(subject)).unwrap();
    assert!(whole.is_valid(), "the straight read is valid: {whole:?}");

    // Cut at the boundary before the subject element: everything through the
    // parent's raw bytes is read (the parent folds), and the subject's format
    // byte at `at - 1` is not, so the decoder stands at that element boundary.
    let break_at = at - 1;
    let mut reader = StreamVerifier::new(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at,
        },
        &hdrs,
        Some(subject),
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => panic!("the cut should stop the reading: {v:?}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    assert_eq!(
        cursor.offset() as usize,
        break_at,
        "the cursor stands at the element boundary, the subject's start"
    );
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(restored, cursor);
    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &hdrs).run().unwrap();
    assert_eq!(resumed, whole, "the resumed verdict is the whole verdict");
}

/// The terminal side of the rule, the synchronous reader: a reading that has
/// reached a verdict keeps the decoder's own frame. A straight read refused at
/// the fold of its trailing transaction has read that transaction whole, so its
/// cursor stands at the end of the bytes, never at the boundary before the
/// refused transaction a reading short of a verdict would stand at
/// (bsv-rs#1793).
#[test]
fn a_terminal_reading_cursor_keeps_the_decoder_frame_past_the_refused_transaction() {
    let (bytes, root, cut) = beef_refused_after_a_trailing_transaction();
    let hdrs = headers(root);
    let mut reader = StreamVerifier::new(&bytes[..], &hdrs, None);
    let verdict = loop {
        if let Progress::Verdict(v) = reader.step().unwrap() {
            break v;
        }
    };
    assert!(
        !verdict.is_valid(),
        "the straight read is a refusal: {verdict:?}"
    );
    assert_eq!(
        reader.cursor().offset() as usize,
        bytes.len(),
        "a terminal cursor stands at the decoder's frame, the end of the refused transaction (the cut inside it is at {cut})"
    );
}

/// The terminal side of the rule, the asynchronous reader: after a refusal at
/// the fold of the trailing transaction its cursor keeps the decoder's frame,
/// the end of the bytes (bsv-rs#1793).
#[tokio::test]
async fn an_async_terminal_reading_cursor_keeps_the_decoder_frame_past_the_refused_transaction() {
    let (bytes, root, cut) = beef_refused_after_a_trailing_transaction();
    let mut tracker = MockChainTracker::new(TIP);
    tracker.add_root(HEIGHT as u32, display_hex(&root));
    let mut reader = AsyncStreamVerifier::new(None);
    let verdict = reader
        .run(
            &mut Chunks {
                bytes: bytes.clone(),
                at: 0,
            },
            &tracker,
        )
        .await
        .unwrap();
    assert!(
        !verdict.is_valid(),
        "the straight async read is a refusal: {verdict:?}"
    );
    assert_eq!(
        reader.cursor().offset() as usize,
        bytes.len(),
        "a terminal async cursor stands at the decoder's frame, the end of the refused transaction (the cut inside it is at {cut})"
    );
}

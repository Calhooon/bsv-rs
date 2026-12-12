//! A BEEF reader is terminal once it refuses (#1483): the streaming
//! [`BeefDecoder`] and the [`BeefStream`] iterator on it answer no element
//! past a refusal and read no more, so a caller that drives one again after it
//! has refused gets a stable terminal result.
//!
//! The decoder keeps its refusal and answers it to every later `next`,
//! `next_raw` or `finish`; the stream is fused, returning `None` once it has
//! yielded a refusal or ended, while a transport error does not end it and the
//! read may be retried. The generated test drives BEEFs this crate's own
//! writers produce, truncated and corrupted into refusals, through both the
//! raw decoder and the stream, and checks that each path's elements before the
//! refusal match an independent plain walk of the bytes (sharing no code with
//! the reader), that the two paths report the same refusal, and that every
//! later drive is terminal.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::io::Cursor;

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::beef_stream::{Step, StreamError};
use bsv_rs::transaction::{
    verify_stream, Beef, BeefDecoder, BeefStream, MerkleHash, MerklePath, MerklePathLeaf, Refusal,
    Transaction, TransactionInput, TransactionOutput, Txid,
};

const V1: u32 = 4_022_206_465;
const ATOMIC: u32 = 0x0101_0101;

/// A V1 BEEF whose single BUMP names a level-0 hashed leaf with no sibling: the
/// decoder reads the whole BUMP and then its root does not compute, a
/// `MissingSibling` refusal. The bytes after the BUMP are padding, so a re-drive
/// has bytes in hand and the terminal guard is exercised rather than an empty
/// read. Built by hand because no writer produces an invalid BUMP.
fn missing_sibling_beef() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&V1.to_le_bytes()); // version
    bytes.push(0x01); // nBumps = 1
    bytes.push(0x64); // block height varint = 100
    bytes.push(0x02); // tree height = 2
                      // level 0: one hashed leaf at offset 0 (its sibling at offset 1 is absent).
    bytes.push(0x01); // nLeaves = 1
    bytes.push(0x00); // offset = 0
    bytes.push(0x00); // flag = 0 (a hash follows)
    bytes.extend_from_slice(&[0xAA; 32]);
    // level 1: one hashed leaf at offset 0.
    bytes.push(0x01); // nLeaves = 1
    bytes.push(0x00); // offset = 0
    bytes.push(0x00); // flag = 0
    bytes.extend_from_slice(&[0xBB; 32]);
    // Padding, so a re-drive has bytes in hand rather than an empty read.
    bytes.extend_from_slice(&[0x00; 64]);
    bytes
}

#[test]
fn a_decoder_answers_the_same_refusal_after_it_refuses_1483() {
    let bytes = missing_sibling_beef();
    let mut decoder = BeefDecoder::new();
    let mut input: &[u8] = &bytes;
    let first = decoder
        .next(&mut input)
        .expect_err("the BUMP root does not compute");
    // The refused BUMP leaves the padding unread; driving the decoder again
    // over it must answer the same refusal and read none of the padding.
    let again = decoder
        .next(&mut input)
        .expect_err("terminal after a refusal");
    assert_eq!(again, first, "a re-driven decoder answers the same refusal");
    // Fresh bytes do not restart it either.
    let mut more: &[u8] = &[0x11; 64];
    let third = decoder.next(&mut more).expect_err("still terminal");
    assert_eq!(third, first, "a decoder that refused is terminal");
    assert_eq!(
        more.len(),
        64,
        "a terminal decoder reads none of the bytes it is handed"
    );
    let ended = decoder
        .finish()
        .expect_err("finish answers the refusal too");
    assert_eq!(ended, first, "finish answers the kept refusal");
}

#[test]
fn a_beef_stream_is_fused_after_it_refuses_1483() {
    let bytes = missing_sibling_beef();
    let mut stream = BeefStream::new(Cursor::new(bytes));
    let first = stream.next();
    assert!(
        matches!(first, Some(Err(StreamError::Refused(_)))),
        "the stream refuses the invalid BUMP: {first:?}"
    );
    // A loop that does not break on the error must not drive the decoder
    // again, though the padding is still in the buffer.
    assert!(
        stream.next().is_none(),
        "the stream is terminal after it refuses"
    );
    assert!(stream.next().is_none(), "the stream stays terminal (fused)");
    // The fused contract holds for the standard-library combinators too.
    let mut fused = BeefStream::new(Cursor::new(missing_sibling_beef())).fuse();
    assert!(matches!(fused.next(), Some(Err(_))));
    assert!(fused.next().is_none());
}

/// A V1 BEEF whose single BUMP names two level-0 leaves at one offset: the
/// decoder reads the one level and refuses the second leaf (a structural
/// refusal of a reason other than a missing sibling), with padding after it so
/// a re-drive has bytes in hand. Built by hand because no writer produces a
/// duplicate offset.
fn duplicate_offset_beef() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&V1.to_le_bytes()); // version
    bytes.push(0x01); // nBumps = 1
    bytes.push(0x64); // block height varint = 100
    bytes.push(0x01); // tree height = 1
    bytes.push(0x02); // nLeaves = 2
    bytes.push(0x00); // leaf 1: offset = 0
    bytes.push(0x00); // flag = 0 (a hash follows)
    bytes.extend_from_slice(&[0xAA; 32]);
    bytes.push(0x00); // leaf 2: offset = 0 again
    bytes.push(0x00); // flag = 0
    bytes.extend_from_slice(&[0xBB; 32]);
    bytes.extend_from_slice(&[0x00; 48]); // padding
    bytes
}

#[test]
fn a_decoder_answers_the_same_refusal_after_a_duplicate_offset_refuses_1483() {
    let bytes = duplicate_offset_beef();
    let mut decoder = BeefDecoder::new();
    let mut input: &[u8] = &bytes;
    let first = decoder
        .next(&mut input)
        .expect_err("two leaves at one offset");
    // The one chokepoint is reason-agnostic: a duplicate-offset refusal is
    // terminal like any other, so a re-drive answers the same refusal and
    // reads none of the bytes still in hand.
    let again = decoder
        .next(&mut input)
        .expect_err("terminal after a refusal");
    assert_eq!(again, first, "a re-driven decoder answers the same refusal");
    let mut more: &[u8] = &[0x11; 48];
    let third = decoder.next(&mut more).expect_err("still terminal");
    assert_eq!(third, first, "a decoder that refused is terminal");
    assert_eq!(
        more.len(),
        48,
        "a terminal decoder reads none of the bytes it is handed"
    );
    let ended = decoder
        .finish()
        .expect_err("finish answers the refusal too");
    assert_eq!(ended, first, "finish answers the kept refusal");
}

/// A V1 BEEF of one unproven transaction, written by this crate's own writers,
/// a complete frame the stream reads to its end.
fn one_unproven_tx_beef() -> Vec<u8> {
    let mut beef = Beef::new();
    beef.version = V1;
    let mut tx = Transaction::new();
    tx.set_version(1);
    let mut input = TransactionInput::new(Txid::from_display_bytes([0x07; 32]), 0);
    input.set_unlocking_script(UnlockingScript::from_binary(&[0x51]).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        546,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    tx.set_lock_time(0);
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    beef.to_binary().unwrap()
}

/// A source that is not ready on its first read, then serves the bytes: a
/// blocking `Read` that answers one `WouldBlock` before the data.
struct Flaky {
    bytes: Vec<u8>,
    pos: usize,
    stalled: bool,
}

impl std::io::Read for Flaky {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.stalled {
            self.stalled = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "the source is not ready yet",
            ));
        }
        let n = (self.bytes.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn a_transport_error_does_not_end_the_stream_1483() {
    let bytes = one_unproven_tx_beef();
    // A clean read of the complete BEEF: its elements, then the end.
    let clean: Vec<_> = BeefStream::new(Cursor::new(bytes.clone()))
        .map(|r| r.expect("a complete BEEF reads"))
        .collect();
    assert!(!clean.is_empty(), "the BEEF has at least one element");
    // The same bytes behind a source that stalls once: the transport error is
    // yielded, and a later drive reads on rather than ending the stream.
    let mut stream = BeefStream::new(Flaky {
        bytes,
        pos: 0,
        stalled: false,
    });
    let stalled = stream.next();
    assert!(
        matches!(
            &stalled,
            Some(Err(StreamError::Io(e))) if e.kind() == std::io::ErrorKind::WouldBlock
        ),
        "a transport error is yielded, not swallowed into a verdict: {stalled:?}"
    );
    let recovered: Vec<_> = (&mut stream)
        .map(|r| r.expect("the stream reads on after the transport error"))
        .collect();
    assert_eq!(
        recovered, clean,
        "the stream reads the whole BEEF after the transport error"
    );
    assert!(
        stream.next().is_none(),
        "the stream ends once, and stays ended"
    );
}

/// A source that serves its bytes on the first read and then answers counts
/// larger than the buffer it is handed, writing nothing (a `Read` written in
/// safe code can break the trait's promise). Its reads are counted and end
/// at `0` after `OVERCLAIMS` such answers, so a reader that takes the counts
/// as bytes stops by the count of reads, never by time.
struct Overclaiming {
    bytes: Option<Vec<u8>>,
    reads: usize,
}

const OVERCLAIMS: usize = 4;

impl std::io::Read for Overclaiming {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        if let Some(bytes) = self.bytes.take() {
            buf[..bytes.len()].copy_from_slice(&bytes);
            return Ok(bytes.len());
        }
        if self.reads <= 1 + OVERCLAIMS {
            return Ok(buf.len() + 1);
        }
        Ok(0)
    }
}

fn is_overclaim(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::InvalidData
}

#[test]
fn a_source_that_answers_more_than_its_buffer_is_a_source_error_1335() {
    let bytes = one_unproven_tx_beef();
    let clean: Vec<_> = BeefStream::new(Cursor::new(bytes.clone()))
        .map(|r| r.expect("a complete BEEF reads"))
        .collect();
    let mut stream = BeefStream::new(Overclaiming {
        bytes: Some(bytes),
        reads: 0,
    });
    let mut elements = Vec::new();
    let mut failed = None;
    for _ in 0..clean.len() + 2 {
        match stream.next() {
            Some(Ok(element)) => elements.push(element),
            Some(Err(StreamError::Io(e))) => {
                failed = Some(e);
                break;
            }
            other => panic!("the count is the source's failure, not an end: {other:?}"),
        }
    }
    assert_eq!(elements, clean, "the bytes read are read as they were");
    let e = failed.expect("a count past the buffer is a source error");
    assert!(is_overclaim(&e), "{e}");
}

#[test]
fn verify_stream_answers_no_verdict_over_a_count_past_its_buffer_1335() {
    let headers = std::collections::HashMap::<u64, [u8; 32]>::new();
    let answer = verify_stream(
        Overclaiming {
            bytes: Some(one_unproven_tx_beef()),
            reads: 0,
        },
        &headers,
        None,
    );
    match answer {
        Err(e) => assert!(is_overclaim(&e), "{e}"),
        Ok(verdict) => panic!("a verdict over bytes never read: {verdict:?}"),
    }
}

// ---------------------------------------------------------------------------
// The generated property: writer-built BEEFs, refused, read by both paths
// ---------------------------------------------------------------------------

/// A small deterministic generator, the same sequence on every host (the
/// #1320 oracle's).
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn hash(&mut self) -> [u8; 32] {
        let mut h = [0u8; 32];
        for b in &mut h {
            *b = self.below(256) as u8;
        }
        h
    }
}

const SCRIPTS: &[&[u8]] = &[&[], &[0x51], &[0x51, 0x87], &[0x01, 0xab, 0x75]];

fn transaction(draw: &mut Draw) -> Transaction {
    let mut tx = Transaction::new();
    tx.set_version(1 + draw.below(2) as u32);
    for _ in 0..=draw.below(2) {
        let mut input =
            TransactionInput::new(Txid::from_display_bytes(draw.hash()), draw.below(3) as u32);
        let script = SCRIPTS[draw.below(4) as usize];
        input.set_unlocking_script(UnlockingScript::from_binary(script).unwrap());
        input.sequence = u32::MAX - draw.below(2) as u32;
        tx.add_input(input).unwrap();
    }
    for _ in 0..=draw.below(2) {
        let script = SCRIPTS[draw.below(4) as usize];
        let value = [0, 1, 546, 1_000_000_000_000_000][draw.below(4) as usize];
        tx.add_output(TransactionOutput::new(
            value,
            LockingScript::from_binary(script).unwrap(),
        ))
        .unwrap();
    }
    tx.set_lock_time(draw.below(2) as u32 * 500_000);
    tx
}

fn bump(draw: &mut Draw, txid: Txid) -> MerklePath {
    let height = 800_000 + draw.below(3) as u32;
    let sibling = MerkleHash::from_display_bytes(draw.hash());
    let path = match draw.below(4) {
        0 => vec![vec![MerklePathLeaf::new_txid(0, txid)]],
        1 => vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, sibling),
        ]],
        2 => vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new_duplicate(1),
        ]],
        _ => vec![
            vec![
                MerklePathLeaf::new(2, sibling),
                MerklePathLeaf::new_txid(3, txid),
            ],
            vec![MerklePathLeaf::new(
                0,
                MerkleHash::from_display_bytes(draw.hash()),
            )],
        ],
    };
    MerklePath::new(height, path).unwrap()
}

/// A BEEF of seed `seed`, written by `Beef`'s own writers.
fn generated(seed: u64) -> Vec<u8> {
    let mut draw = Draw(seed);
    let mut beef = Beef::new();
    let v1 = draw.below(2) == 0;
    if v1 {
        beef.version = V1;
    }
    let mut last = None;
    for _ in 0..draw.below(4) {
        let tx = transaction(&mut draw);
        let txid = Txid::from_hex(&tx.id()).unwrap();
        let proven = draw.below(3) == 0;
        let index = proven.then(|| beef.merge_bump(bump(&mut draw, txid)));
        beef.merge_raw_tx(tx.to_binary(), index).unwrap();
        last = Some(txid);
    }
    if !v1 {
        for _ in 0..draw.below(2) {
            beef.merge_txid_only(Txid::from_display_bytes(draw.hash()));
        }
    }
    match last {
        Some(txid) if draw.below(3) == 0 => beef.to_binary_atomic(txid).unwrap(),
        _ => beef.to_binary().unwrap(),
    }
}

/// The oracle: the stream offset at which each element ends, read by a plain
/// walk of the bytes that shares no code with the decoder (a trimmed form of
/// the #1320 oracle, keeping only the boundaries this test needs).
struct Walk<'a> {
    bytes: &'a [u8],
    pos: usize,
    ends: Vec<u64>,
}

impl Walk<'_> {
    fn take(&mut self, n: usize) {
        self.pos += n;
    }

    fn u32(&mut self) -> u32 {
        let b = &self.bytes[self.pos..self.pos + 4];
        self.take(4);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    fn varint(&mut self) -> u64 {
        let n = match self.bytes[self.pos] {
            0xFD => 3,
            0xFE => 5,
            0xFF => 9,
            _ => 1,
        };
        let start = self.pos;
        self.take(n);
        if n == 1 {
            return u64::from(self.bytes[start]);
        }
        let mut le = [0u8; 8];
        le[..n - 1].copy_from_slice(&self.bytes[start + 1..start + n]);
        u64::from_le_bytes(le)
    }

    fn script(&mut self) {
        let len = self.varint();
        self.take(len as usize);
    }

    fn bump(&mut self) {
        self.varint(); // height
        let tree = self.bytes[self.pos];
        self.take(1);
        for _ in 0..tree {
            for _ in 0..self.varint() {
                self.varint(); // offset
                let flag = self.bytes[self.pos];
                self.take(1);
                if flag != 1 {
                    self.take(32);
                }
            }
        }
        self.ends.push(self.pos as u64);
    }

    fn tx(&mut self, v1: bool) {
        self.u32(); // version
        for _ in 0..self.varint() {
            self.take(36); // prev + vout
            self.script();
            self.take(4); // sequence
        }
        for _ in 0..self.varint() {
            self.take(8); // value
            self.script();
        }
        self.take(4); // lock time
        if v1 && {
            let has = self.bytes[self.pos];
            self.take(1);
            has == 1
        } {
            self.varint(); // bump index
        }
        self.ends.push(self.pos as u64);
    }
}

/// The element end-offsets of `bytes`, a whole BEEF this crate wrote.
fn element_ends(bytes: &[u8]) -> Vec<u64> {
    let mut w = Walk {
        bytes,
        pos: 0,
        ends: Vec::new(),
    };
    let mut version = w.u32();
    if version == ATOMIC {
        w.take(32);
        version = w.u32();
    }
    let v1 = version == V1;
    for _ in 0..w.varint() {
        w.bump();
    }
    for _ in 0..w.varint() {
        if v1 {
            w.tx(true);
            continue;
        }
        match w.bytes[w.pos] {
            2 => {
                w.take(1);
                w.take(32);
                w.ends.push(w.pos as u64);
            }
            1 => {
                w.take(1);
                w.varint();
                w.tx(false);
            }
            _ => {
                w.take(1);
                w.tx(false);
            }
        }
    }
    assert_eq!(w.pos, bytes.len(), "the oracle reads the whole BEEF");
    w.ends
}

/// Drive the raw decoder over `bytes`: the element count before the first
/// refusal, the refusal, and whether re-driving (over the rest, over fresh
/// bytes, and through `finish`) answers that same refusal.
fn decoder_run(bytes: &[u8]) -> (usize, Refusal, bool) {
    let mut decoder = BeefDecoder::new();
    let mut input: &[u8] = bytes;
    let mut count = 0usize;
    let first = loop {
        match decoder.next(&mut input) {
            Ok(Step::Element(_)) => count += 1,
            Ok(Step::NeedMore | Step::Done) => match decoder.finish() {
                Ok(()) => panic!("a truncated or corrupt BEEF refuses, it does not finish cleanly"),
                Err(r) => break r,
            },
            Err(r) => break r,
        }
    };
    let rest_same = decoder.next(&mut input).err() == Some(first.clone());
    let mut fresh: &[u8] = &[0x22; 48];
    let fresh_same = decoder.next(&mut fresh).err() == Some(first.clone()) && fresh.len() == 48;
    let finish_same = decoder.finish().err() == Some(first.clone());
    (count, first, rest_same && fresh_same && finish_same)
}

/// Drive the stream over `bytes`: the element count before the first refusal,
/// the refusal, and whether the stream is fused (every later call `None`).
fn stream_run(bytes: &[u8]) -> (usize, Refusal, bool) {
    let mut stream = BeefStream::new(Cursor::new(bytes.to_vec()));
    let mut count = 0usize;
    let first = loop {
        match stream.next() {
            Some(Ok(_)) => count += 1,
            Some(Err(StreamError::Refused(r))) => break r,
            Some(Err(StreamError::Io(e))) => panic!("no io error over a slice: {e}"),
            Some(Err(other)) => panic!("unexpected stream error: {other:?}"),
            None => panic!("a truncated or corrupt BEEF refuses, it does not end cleanly"),
        }
    };
    let fused = stream.next().is_none() && stream.next().is_none();
    (count, first, fused)
}

#[test]
fn every_refusing_input_leaves_both_readers_terminal_1483() {
    let mut refusals = 0usize;
    for seed in 0..60 {
        let whole = generated(seed);
        let ends = element_ends(&whole);
        // Every truncation inside the frame is a refusal: the elements whose
        // bytes end at or before the cut are read, then the bytes run out.
        for cut in 1..whole.len() {
            let before = ends.iter().filter(|&&e| e <= cut as u64).count();
            let bytes = &whole[..cut];
            let (dc, dr, dterm) = decoder_run(bytes);
            let (sc, sr, sfused) = stream_run(bytes);
            assert_eq!(
                dc, before,
                "seed {seed}, cut {cut}: decoder elements before"
            );
            assert_eq!(sc, before, "seed {seed}, cut {cut}: stream elements before");
            assert_eq!(dr, sr, "seed {seed}, cut {cut}: the two paths' refusal");
            assert!(
                dterm,
                "seed {seed}, cut {cut}: decoder terminal after refusal"
            );
            assert!(sfused, "seed {seed}, cut {cut}: stream fused after refusal");
            refusals += 1;
        }
        // A corrupt version word is refused on the first field, before any
        // element: a refusal from `next` itself, so re-driving must answer the
        // same refusal and not read the bytes that follow.
        let mut bad = whole;
        bad[0] ^= 0xFF;
        let (dc, dr, dterm) = decoder_run(&bad);
        let (sc, sr, sfused) = stream_run(&bad);
        assert_eq!(dc, 0, "seed {seed}: no element before a bad version");
        assert_eq!(
            sc, 0,
            "seed {seed}: no element before a bad version (stream)"
        );
        assert_eq!(dr, sr, "seed {seed}: the two paths' version refusal");
        assert!(
            dterm,
            "seed {seed}: decoder terminal after a version refusal"
        );
        assert!(sfused, "seed {seed}: stream fused after a version refusal");
        refusals += 1;
    }
    assert!(
        refusals > 1_000,
        "the generator reaches many refusals: {refusals}"
    );
}

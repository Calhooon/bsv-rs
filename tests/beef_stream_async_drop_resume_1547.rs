//! A `run` future of the asynchronous BEEF reader dropped while it awaits the
//! tracker (a caller's timeout around a slow header host, say), then driven
//! again on the SAME verifier, resumes at the element and byte it was folding
//! rather than skipping it: the re-driven verdict is the verdict a straight
//! run and the synchronous reader reach, never an acceptance of a bundle whose
//! last element was never judged.
//!
//! A regression witness (a proven parent and an unproven non-final child: a
//! straight run refuses it, so a drop that skipped the child would wrongly
//! conclude valid) and a generated property test over a small alphabet of
//! shapes, each driven three ways (the synchronous reader, the asynchronous
//! reader straight, and the asynchronous reader dropped at each tracker await
//! in turn and re-driven) and compared with one another and with a plain
//! oracle written from the finality rule itself (sharing no code with the
//! readers).
//!
//! A further test returns an empty chunk between two elements and checks the
//! reader consumes it and reads on, read straight and dropped-then-redriven.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::beef_stream::{
    display_hex, AsyncByteSource, BeefStream, ChainTip, Element, Hash32, SpendRefusal, StreamError,
};
use bsv_rs::transaction::{
    verify_stream, AsyncStreamVerifier, ChainTracker, ChainTrackerError, MockChainTracker, Verdict,
};

// ---------------------------------------------------------------------------
// Encoders (this crate's own byte layout, hand-written here because the tip
// turns on the lock time and the input sequence; each BEEF is read back
// through the crate's reader by the synchronous verdict)
// ---------------------------------------------------------------------------

const V1: u32 = 0xEFBE_0001;
const OP_TRUE: u8 = 0x51;
const SEQ_FINAL: u32 = 0xFFFF_FFFF;
const TIP_HEIGHT: u32 = 900_000;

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

fn tx(inputs: &[(Hash32, u32, u32)], outputs: &[(u64, Vec<u8>)], lock_time: u32) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend(varint(inputs.len() as u64));
    for (prev, vout, seq) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.push(0);
        v.extend_from_slice(&seq.to_le_bytes());
    }
    v.extend(varint(outputs.len() as u64));
    for (value, script) in outputs {
        v.extend_from_slice(&value.to_le_bytes());
        v.extend(varint(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&lock_time.to_le_bytes());
    v
}

fn txid(raw: &[u8]) -> Hash32 {
    sha256d(raw)
}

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

#[derive(Clone)]
struct Entry {
    raw: Vec<u8>,
    index: Option<u64>,
}

fn wire(bumps: &[Vec<u8>], entries: &[Entry]) -> Vec<u8> {
    let mut v = V1.to_le_bytes().to_vec();
    v.extend(varint(bumps.len() as u64));
    for bump in bumps {
        v.extend_from_slice(bump);
    }
    v.extend(varint(entries.len() as u64));
    for entry in entries {
        v.extend_from_slice(&entry.raw);
        match entry.index {
            Some(j) => {
                v.push(1);
                v.extend(varint(j));
            }
            None => v.push(0),
        }
    }
    v
}

fn root_of(bump: &[u8]) -> Hash32 {
    let bytes = wire(std::slice::from_ref(&bump.to_vec()), &[]);
    let mut out = Vec::new();
    for element in BeefStream::new(bytes.as_slice()) {
        match element {
            Ok(e) => out.push(e),
            Err(StreamError::Refused(r)) => {
                panic!("the BUMP reads: {:?} at {}", r.reason, r.offset)
            }
            Err(e) => panic!("a slice does not fail: {e}"),
        }
    }
    match out.as_slice() {
        [Element::Bump(b)] => b.root,
        other => panic!("one BUMP expected, got {other:?}"),
    }
}

fn anchor() -> Vec<u8> {
    tx(&[([0x2A; 32], 0, SEQ_FINAL)], &[(1_000, vec![OP_TRUE])], 0)
}
fn anchor_bump() -> Vec<u8> {
    bump_bytes(800_000, &txid(&anchor()))
}
fn child(lock_time: u32, seq: u32, pad: usize) -> Vec<u8> {
    tx(
        &[(txid(&anchor()), 0, seq)],
        &[(1, vec![OP_TRUE; pad])],
        lock_time,
    )
}

// ---------------------------------------------------------------------------
// Trackers
// ---------------------------------------------------------------------------

fn tracker(roots: &[(u32, Hash32)]) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(TIP_HEIGHT);
    for (height, root) in roots {
        tracker.add_root(*height, display_hex(root));
    }
    tracker
}

/// A tracker that never completes the `pend_at`-th header lookup
/// (`is_valid_root_for_height` or `mining_tip`): a slow header host the caller
/// gives up on. `pend_at` of 0 never pends. Every other call is served from
/// the inner tracker.
struct PendAt {
    inner: MockChainTracker,
    pend_at: usize,
    calls: AtomicUsize,
}

impl PendAt {
    fn new(inner: MockChainTracker, pend_at: usize) -> Self {
        Self {
            inner,
            pend_at,
            calls: AtomicUsize::new(0),
        }
    }
    fn pend_this_call(&self) -> bool {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.pend_at != 0 && n == self.pend_at
    }
}

#[async_trait::async_trait]
impl ChainTracker for PendAt {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        if self.pend_this_call() {
            std::future::pending::<()>().await;
        }
        self.inner.is_valid_root_for_height(root, height).await
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.inner.current_height().await
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        if self.pend_this_call() {
            std::future::pending::<()>().await;
        }
        self.inner.mining_tip().await
    }
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

struct Chunks {
    bytes: Vec<u8>,
    at: usize,
    size: usize,
    // A single empty chunk yielded once, the moment the read offset reaches this
    // byte, so an `Ok(Some(Vec::new()))` falls at a chosen element boundary.
    empty_at: Option<usize>,
}
impl Chunks {
    fn new(bytes: Vec<u8>, size: usize) -> Self {
        Self {
            bytes,
            at: 0,
            size: size.max(1),
            empty_at: None,
        }
    }
    // The same source with one empty chunk returned the moment the read offset
    // reaches `empty_at`, then the rest.
    fn with_empty_at(bytes: Vec<u8>, size: usize, empty_at: usize) -> Self {
        Self {
            bytes,
            at: 0,
            size: size.max(1),
            empty_at: Some(empty_at),
        }
    }
}
impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        // The empty chunk, once, exactly at its offset (between two elements).
        if self.empty_at == Some(self.at) {
            self.empty_at = None;
            return std::future::ready(Ok(Some(Vec::new())));
        }
        if self.at == self.bytes.len() {
            return std::future::ready(Ok(None));
        }
        let hard_end = (self.at + self.size).min(self.bytes.len());
        // Stop a chunk at the split so the next call yields the empty there.
        let end = match self.empty_at {
            Some(split) if self.at < split && split < hard_end => split,
            _ => hard_end,
        };
        let chunk = self.bytes[self.at..end].to_vec();
        self.at = end;
        std::future::ready(Ok(Some(chunk)))
    }
}

// ---------------------------------------------------------------------------
// Drivers
// ---------------------------------------------------------------------------

fn sync_verdict(bytes: &[u8], tracker: &MockChainTracker) -> Verdict {
    verify_stream(bytes, tracker, None).expect("a slice does not fail")
}

async fn async_straight(bytes: &[u8], tracker: &MockChainTracker, size: usize) -> Verdict {
    let mut source = Chunks::new(bytes.to_vec(), size);
    let mut v = AsyncStreamVerifier::new(None);
    v.run(&mut source, tracker)
        .await
        .expect("a slice does not fail")
}

/// Drives `run` once over a tracker that pends its `pend_at`-th header lookup;
/// if that drive parks (the future pended), the future is dropped and `run` is
/// driven again on the SAME verifier over a tracker that answers. Returns the
/// verdict and whether a drop actually happened.
async fn async_drop_redriven(
    bytes: &[u8],
    roots: &[(u32, Hash32)],
    size: usize,
    pend_at: usize,
) -> (Verdict, bool) {
    let mut verifier = AsyncStreamVerifier::new(None);
    let mut source = Chunks::new(bytes.to_vec(), size);
    let pend = PendAt::new(tracker(roots), pend_at);
    let parked = {
        let fut = verifier.run(&mut source, &pend);
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        // One poll drives the future to its first not-ready await (only the
        // pending tracker call is not-ready here) or straight to its verdict.
        match fut.as_mut().poll(&mut cx) {
            // Parked at the pending tracker await: drop the future (below).
            Poll::Pending => true,
            // Ran to a verdict with no await to park at.
            Poll::Ready(r) => return (r.expect("a slice does not fail"), false),
        }
        // `fut` is dropped at the end of this block.
    };
    assert!(parked, "the first drive parked");
    let answering = tracker(roots);
    let verdict = verifier
        .run(&mut source, &answering)
        .await
        .expect("a slice does not fail");
    (verdict, true)
}

/// [`async_straight`] over a source that returns one empty chunk at `split`,
/// then the rest. Returns the verdict and whether the empty chunk was served.
async fn async_straight_empty(
    bytes: &[u8],
    tracker: &MockChainTracker,
    size: usize,
    split: usize,
) -> (Verdict, bool) {
    let mut source = Chunks::with_empty_at(bytes.to_vec(), size, split);
    let mut verifier = AsyncStreamVerifier::new(None);
    let verdict = verifier
        .run(&mut source, tracker)
        .await
        .expect("a slice does not fail");
    (verdict, source.empty_at.is_none())
}

/// [`async_drop_redriven`] over a source that returns one empty chunk at
/// `split`. Returns the verdict, whether a drop happened, and whether the empty
/// chunk was served.
async fn async_drop_redriven_empty(
    bytes: &[u8],
    roots: &[(u32, Hash32)],
    size: usize,
    pend_at: usize,
    split: usize,
) -> (Verdict, bool, bool) {
    let mut verifier = AsyncStreamVerifier::new(None);
    let mut source = Chunks::with_empty_at(bytes.to_vec(), size, split);
    let pend = PendAt::new(tracker(roots), pend_at);
    let ready = {
        let fut = verifier.run(&mut source, &pend);
        let mut fut = std::pin::pin!(fut);
        let waker = std::task::Waker::noop().clone();
        let mut cx = Context::from_waker(&waker);
        // One poll drives the future to its first not-ready await or straight to
        // a verdict; the future is dropped at the end of this block.
        match fut.as_mut().poll(&mut cx) {
            Poll::Pending => None,
            Poll::Ready(r) => Some(r.expect("a slice does not fail")),
        }
    };
    if let Some(verdict) = ready {
        return (verdict, false, source.empty_at.is_none());
    }
    let answering = tracker(roots);
    let verdict = verifier
        .run(&mut source, &answering)
        .await
        .expect("a slice does not fail");
    (verdict, true, source.empty_at.is_none())
}

// ---------------------------------------------------------------------------
// Category and oracle
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Clone)]
enum Outcome {
    Valid,
    NonFinal,
    Other(String),
}

fn category(verdict: &Verdict) -> Outcome {
    match verdict {
        Verdict::Valid { .. } => Outcome::Valid,
        Verdict::SpendRefused {
            why: SpendRefusal::NonFinal { .. },
            ..
        } => Outcome::NonFinal,
        other => Outcome::Other(format!("{other:?}")),
    }
}

/// The outcome the finality rule alone gives, written from its definition and
/// sharing no code with the readers (the same rule as the tip-read witness).
fn oracle(len64: bool, has_index: bool, lock_time: u32, seq_non_final: bool) -> Outcome {
    let proven = has_index && !len64;
    if proven {
        return Outcome::Valid;
    }
    if lock_time != 0 && seq_non_final {
        let limit = u64::from(TIP_HEIGHT) + 1;
        if u64::from(lock_time) >= limit {
            return Outcome::NonFinal;
        }
    }
    Outcome::Valid
}

// ---------------------------------------------------------------------------
// A shape and its bytes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Shape {
    len64: bool,
    has_index: bool,
    lock_time: u32,
    seq_non_final: bool,
    parent_first: bool,
}

impl Shape {
    fn seq(self) -> u32 {
        if self.seq_non_final {
            0
        } else {
            SEQ_FINAL
        }
    }
    fn pad(self) -> usize {
        if self.len64 {
            4
        } else {
            1
        }
    }
    fn build(self) -> (Vec<u8>, Vec<(u32, Hash32)>) {
        let child_raw = child(self.lock_time, self.seq(), self.pad());
        let anchor_entry = Entry {
            raw: anchor(),
            index: Some(0),
        };
        let (bumps, child_index, mut roots) = if self.has_index {
            let child_bump = bump_bytes(800_001, &txid(&child_raw));
            (
                vec![anchor_bump(), child_bump.clone()],
                Some(1),
                vec![
                    (800_000u32, root_of(&anchor_bump())),
                    (800_001u32, root_of(&child_bump)),
                ],
            )
        } else {
            (
                vec![anchor_bump()],
                None,
                vec![(800_000u32, root_of(&anchor_bump()))],
            )
        };
        roots.sort_by_key(|(h, _)| *h);
        let child_entry = Entry {
            raw: child_raw,
            index: child_index,
        };
        let entries = if self.parent_first {
            vec![anchor_entry, child_entry]
        } else {
            vec![child_entry, anchor_entry]
        };
        (wire(&bumps, &entries), roots)
    }
    fn label(self) -> String {
        format!(
            "len64={} index={} lock={} non_final_seq={} parent_first={}",
            self.len64, self.has_index, self.lock_time, self.seq_non_final, self.parent_first
        )
    }
    /// The byte offset of the first entry (after the version, the BUMP count,
    /// the BUMPs and the entry count): a boundary between the last BUMP element
    /// and the first transaction element, always reached before any verdict (a
    /// BUMP concludes nothing). Mirrors `build`'s layout.
    fn first_entry_offset(self) -> usize {
        let child_raw = child(self.lock_time, self.seq(), self.pad());
        let bumps: Vec<Vec<u8>> = if self.has_index {
            vec![anchor_bump(), bump_bytes(800_001, &txid(&child_raw))]
        } else {
            vec![anchor_bump()]
        };
        let mut off = 4 + varint(bumps.len() as u64).len();
        off += bumps.iter().map(Vec::len).sum::<usize>();
        off + varint(2).len()
    }
}

// ---------------------------------------------------------------------------
// The regression witness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_run_dropped_folding_the_last_unproven_tx_does_not_conclude_valid_on_redrive_1547() {
    // A proven anchor read first, then an unproven NON-FINAL child last: a
    // straight run refuses the child (its lock time is at or above the tip's
    // next height and its input is not final). A future dropped while awaiting
    // the tip for the child, then re-driven, must re-fold the child and refuse
    // it, not skip it and conclude valid.
    let shape = Shape {
        len64: false,
        has_index: false,
        lock_time: 1_000_000,
        seq_non_final: true,
        parent_first: true,
    };
    let (bytes, roots) = shape.build();
    let t = tracker(&roots);

    assert_eq!(category(&sync_verdict(&bytes, &t)), Outcome::NonFinal);
    assert_eq!(
        category(&async_straight(&bytes, &t, bytes.len()).await),
        Outcome::NonFinal
    );

    // The child's finality check is the second header lookup (the anchor's
    // BUMP root is the first). Drop there, then re-drive.
    let (redriven, dropped) = async_drop_redriven(&bytes, &roots, bytes.len(), 2).await;
    assert!(dropped, "the drive parked at the child's tip await");
    assert_eq!(
        category(&redriven),
        Outcome::NonFinal,
        "a dropped-then-redriven run must re-judge the child, not conclude valid: {redriven:?}"
    );
}

// ---------------------------------------------------------------------------
// The generated property test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_drop_at_every_tracker_await_resumes_to_the_straight_verdict_1547() {
    let mut checked = 0usize;
    let mut drops_seen = 0usize;
    for &len64 in &[true, false] {
        for &has_index in &[true, false] {
            for &(lock_time, seq_non_final) in &[(0u32, false), (1u32, true), (1_000_000u32, true)]
            {
                for &parent_first in &[true, false] {
                    let shape = Shape {
                        len64,
                        has_index,
                        lock_time,
                        seq_non_final,
                        parent_first,
                    };
                    let (bytes, roots) = shape.build();
                    let t = tracker(&roots);
                    let want = oracle(len64, has_index, lock_time, seq_non_final);

                    let sync = category(&sync_verdict(&bytes, &t));
                    assert_eq!(sync, want, "sync vs oracle: {}", shape.label());
                    let straight = category(&async_straight(&bytes, &t, 1).await);
                    assert_eq!(
                        straight,
                        want,
                        "async straight vs oracle: {}",
                        shape.label()
                    );

                    // Drop at each of the first several tracker awaits in turn,
                    // over a few chunk sizes; a re-drive must reach the straight
                    // verdict whichever await was abandoned.
                    for size in [1usize, 7, bytes.len()] {
                        for pend_at in 1..=4usize {
                            let (redriven, dropped) =
                                async_drop_redriven(&bytes, &roots, size, pend_at).await;
                            if dropped {
                                drops_seen += 1;
                            }
                            assert_eq!(
                                category(&redriven),
                                want,
                                "drop at await {pend_at}, chunks of {size}: {}",
                                shape.label()
                            );
                        }
                    }
                    checked += 1;
                }
            }
        }
    }
    // 2 lengths x 2 index states x 3 finality states x 2 orders.
    assert_eq!(checked, 24);
    // A run of zero drops would prove nothing: at least one shape must have
    // parked at a tracker await and been re-driven.
    assert!(drops_seen > 0, "no drop was exercised");
}

// ---------------------------------------------------------------------------
// An empty chunk between two elements
// ---------------------------------------------------------------------------

/// A source that returns an empty chunk (`Ok(Some(Vec::new()))`) between the
/// last BUMP and the first transaction reaches the same verdict as a source
/// that does not, read straight and read dropped-then-redriven: the empty
/// chunk is consumed (its `next_raw` is a `NeedMore`, the chunk cleared) and
/// the next chunk read, never lost and never taken for the stream's end.
#[tokio::test]
async fn an_empty_chunk_between_elements_reaches_the_same_verdict_1547() {
    let mut checked = 0usize;
    let mut empties_seen = 0usize;
    let mut drops_seen = 0usize;
    for &len64 in &[true, false] {
        for &has_index in &[true, false] {
            for &(lock_time, seq_non_final) in &[(0u32, false), (1u32, true), (1_000_000u32, true)]
            {
                for &parent_first in &[true, false] {
                    let shape = Shape {
                        len64,
                        has_index,
                        lock_time,
                        seq_non_final,
                        parent_first,
                    };
                    let (bytes, roots) = shape.build();
                    let split = shape.first_entry_offset();
                    let t = tracker(&roots);
                    let want = oracle(len64, has_index, lock_time, seq_non_final);

                    for size in [1usize, 7, bytes.len()] {
                        let (straight, served) =
                            async_straight_empty(&bytes, &t, size, split).await;
                        assert!(served, "the empty chunk was served: {}", shape.label());
                        empties_seen += 1;
                        assert_eq!(
                            category(&straight),
                            want,
                            "async straight with an empty chunk vs oracle, chunks of {size}: {}",
                            shape.label()
                        );
                    }

                    // Drop at a tracker await with the empty chunk present: a
                    // re-drive must reach the same verdict, the empty chunk read
                    // on either drive.
                    for pend_at in 1..=2usize {
                        let (redriven, dropped, served) =
                            async_drop_redriven_empty(&bytes, &roots, bytes.len(), pend_at, split)
                                .await;
                        assert!(
                            served,
                            "the empty chunk was served on a dropped drive: {}",
                            shape.label()
                        );
                        if dropped {
                            drops_seen += 1;
                        }
                        assert_eq!(
                            category(&redriven),
                            want,
                            "async dropped at await {pend_at} with an empty chunk vs oracle: {}",
                            shape.label()
                        );
                    }
                    checked += 1;
                }
            }
        }
    }
    // 2 lengths x 2 index states x 3 finality states x 2 orders.
    assert_eq!(checked, 24);
    assert!(empties_seen > 0, "no empty chunk was exercised");
    assert!(drops_seen > 0, "no drop was exercised");
}

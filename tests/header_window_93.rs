//! The header window a host feeds and the tracker that reads it before the
//! tracker it wraps (#93): a held header linked by `prev_hash`, with no height
//! missing, to the highest held header and deep enough below it confirms its
//! root with no request; every other question, a header below a gap and a
//! root that disagrees with a held header among them, goes to the wrapped
//! tracker, and nothing it answers is held;
//! `insert` refuses a header that does not link to a held neighbour and a
//! different header at a held height; `invalidate_from` drops a reorg's
//! heights; the window holds at most its capacity, the lowest leaving first.
//! Hermetic: every wrapped tracker is a local counting one.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use bsv_rs::block::BlockHeader;
use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::{
    ChainTracker, ChainTrackerError, HeaderRefusal, HeaderWindow, WindowedChainTracker,
};
use bsv_rs::Error;

/// What the wrapped tracker answers to a root question.
#[derive(Clone, Copy)]
enum Answer {
    Fails,
    Says(bool),
}

/// A wrapped tracker that counts its root questions.
struct Counting {
    answer: Answer,
    asked: AtomicUsize,
}

impl Counting {
    fn new(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: AtomicUsize::new(0),
        })
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ChainTracker for Counting {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match self.answer {
            Answer::Fails => Err(ChainTrackerError::NetworkError("no network here".into())),
            Answer::Says(answer) => Ok(answer),
        }
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(812_345)
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(Some(ChainTip::new(812_345, 1_700_000_123)))
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

/// A header whose merkle root is `seed` repeated and whose parent is `prev`.
fn header(prev: [u8; 32], seed: u8) -> BlockHeader {
    let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
    header.prev_hash = prev;
    header.merkle_root = [seed; 32];
    header
}

/// `n` linked headers, the first's parent all zeros, each root `0xa1` plus its
/// index repeated (hex letters, so a root's case can be changed).
fn chain(n: u8) -> Vec<BlockHeader> {
    let mut out: Vec<BlockHeader> = Vec::new();
    for i in 0..n {
        let prev = out.last().map_or([0; 32], BlockHeader::hash);
        out.push(header(prev, 0xa1 + i));
    }
    out
}

/// A window of `capacity` and `min_depth` fed `headers` from `base` up.
fn fed(capacity: usize, min_depth: u32, base: u32, headers: &[BlockHeader]) -> Arc<HeaderWindow> {
    let window = Arc::new(HeaderWindow::new(capacity, min_depth));
    for (h, header) in (base..).zip(headers) {
        window.insert(h, *header).unwrap();
    }
    window
}

fn ask(tracker: &dyn ChainTracker, root: &str, height: u32) -> Result<bool, ChainTrackerError> {
    block_on(tracker.is_valid_root_for_height(root, height))
}

const BASE: u32 = 800_000;

#[test]
fn a_held_height_asks_no_network_93() {
    let headers = chain(8);
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 6, BASE, &headers));
    // 800_001 is 6 below the highest held height, 800_007.
    assert_eq!(
        ask(&tracker, &headers[1].merkle_root_hex(), BASE + 1),
        Ok(true)
    );
    assert_eq!(ask(&tracker, &headers[0].merkle_root_hex(), BASE), Ok(true));
    assert_eq!(inner.asked(), 0);
}

#[test]
fn a_root_in_upper_case_is_confirmed_as_the_http_trackers_confirm_it_93() {
    let headers = chain(3);
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 0, BASE, &headers));
    let upper = headers[1].merkle_root_hex().to_uppercase();
    assert_ne!(upper, headers[1].merkle_root_hex());
    assert_eq!(ask(&tracker, &upper, BASE + 1), Ok(true));
    assert_eq!(inner.asked(), 0);
}

#[test]
fn a_held_height_with_another_root_asks_the_wrapped_tracker_93() {
    let headers = chain(3);
    let other = "ab".repeat(32);
    for answer in [true, false] {
        let inner = Counting::new(Answer::Says(answer));
        let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 0, BASE, &headers));
        assert_eq!(ask(&tracker, &other, BASE), Ok(answer));
        assert_eq!(inner.asked(), 1);
    }
    // The window never answers `false` itself: the wrapped tracker's error comes through.
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 0, BASE, &headers));
    assert!(ask(&tracker, &other, BASE).is_err());
    assert_eq!(inner.asked(), 1);
}

#[test]
fn a_height_shallower_than_min_depth_asks_the_wrapped_tracker_93() {
    let headers = chain(10);
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 6, BASE, &headers));
    let highest = BASE + 9;
    // 5 below the highest: the wrapped tracker's answer.
    assert_eq!(
        ask(&tracker, &headers[4].merkle_root_hex(), highest - 5),
        Ok(false)
    );
    assert_eq!(inner.asked(), 1);
    // 6 below: the window's.
    assert_eq!(
        ask(&tracker, &headers[3].merkle_root_hex(), highest - 6),
        Ok(true)
    );
    assert_eq!(inner.asked(), 1);
    // The highest itself, depth 0.
    assert_eq!(
        ask(&tracker, &headers[9].merkle_root_hex(), highest),
        Ok(false)
    );
    assert_eq!(inner.asked(), 2);
}

#[test]
fn a_miss_is_never_held_93() {
    let headers = chain(2);
    let inner = Counting::new(Answer::Says(true));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 0, BASE, &headers));
    let root = "cd".repeat(32);
    assert_eq!(ask(&tracker, &root, BASE + 100), Ok(true));
    assert_eq!(ask(&tracker, &root, BASE + 100), Ok(true));
    assert_eq!(inner.asked(), 2);
}

#[test]
fn a_header_that_does_not_link_is_refused_93() {
    let headers = chain(3);
    let window = Arc::new(HeaderWindow::new(16, 0));
    window.insert(BASE, headers[0]).unwrap();
    window.insert(BASE + 2, headers[2]).unwrap();

    // Its prev_hash misses the header held below it.
    let stray_below = header([9; 32], 2);
    assert_eq!(
        window.insert(BASE + 1, stray_below),
        Err(Error::HeaderRefused(HeaderRefusal::DoesNotLink {
            height: BASE + 1,
            neighbour: BASE,
        }))
    );
    // It links below, but the header held above does not name it.
    let stray_above = header(headers[0].hash(), 77);
    assert_eq!(
        window.insert(BASE + 1, stray_above),
        Err(Error::HeaderRefused(HeaderRefusal::DoesNotLink {
            height: BASE + 1,
            neighbour: BASE + 2,
        }))
    );
    assert_eq!(
        Error::HeaderRefused(HeaderRefusal::DoesNotLink {
            height: 5,
            neighbour: 4
        })
        .to_string(),
        "header refused: the header at height 5 does not link to the header held at height 4"
    );

    // The window is unchanged: BASE + 1 is still not held, and the right header links both ways.
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    assert_eq!(
        ask(&tracker, &stray_below.merkle_root_hex(), BASE + 1),
        Ok(false)
    );
    assert_eq!(
        ask(&tracker, &stray_above.merkle_root_hex(), BASE + 1),
        Ok(false)
    );
    assert_eq!(inner.asked(), 2);
    window.insert(BASE + 1, headers[1]).unwrap();
    assert_eq!(
        ask(&tracker, &headers[1].merkle_root_hex(), BASE + 1),
        Ok(true)
    );
    assert_eq!(inner.asked(), 2);
}

#[test]
fn a_different_header_at_a_held_height_is_refused_93() {
    let headers = chain(2);
    let window = fed(16, 0, BASE, &headers);
    let other = header(headers[0].hash(), 99);
    let refused = window.insert(BASE + 1, other).unwrap_err();
    assert_eq!(
        refused,
        Error::HeaderRefused(HeaderRefusal::HeightHeld { height: BASE + 1 })
    );
    assert!(!refused.is_decline());
    assert_eq!(
        refused.to_string(),
        format!(
            "header refused: a different header is already held at height {}",
            BASE + 1
        )
    );
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), window);
    assert_eq!(
        ask(&tracker, &headers[1].merkle_root_hex(), BASE + 1),
        Ok(true)
    );
    assert_eq!(inner.asked(), 0);
}

#[test]
fn the_same_header_fed_twice_is_ok_93() {
    let headers = chain(3);
    let window = fed(16, 0, BASE, &headers);
    let before = format!("{window:?}");
    assert_eq!(window.insert(BASE + 1, headers[1]), Ok(()));
    assert_eq!(format!("{window:?}"), before);
    assert_eq!(
        before,
        "HeaderWindow { capacity: 16, min_depth: 0, count: 3, lowest: Some(800000), highest: Some(800002), .. }"
    );
}

#[test]
fn a_header_with_no_held_neighbour_is_accepted_93() {
    let headers = chain(2);
    let window = fed(16, 0, BASE, &headers);
    // Far above, linking to nothing held: a gap.
    let lone = header([7; 32], 42);
    assert_eq!(window.insert(BASE + 50, lone), Ok(()));
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), window);
    assert_eq!(ask(&tracker, &lone.merkle_root_hex(), BASE + 50), Ok(true));
    assert_eq!(inner.asked(), 0);
    // Below the gap, nothing links the run to the highest header: the question is sent on.
    assert!(ask(&tracker, &headers[0].merkle_root_hex(), BASE).is_err());
    assert_eq!(inner.asked(), 1);
}

#[test]
fn a_reorg_invalidates_from_the_fork_height_93() {
    let headers = chain(5);
    let window = fed(16, 0, BASE, &headers);
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    let fork = BASE + 3;

    window.invalidate_from(fork);
    // `fork - 1` is kept.
    assert_eq!(
        ask(&tracker, &headers[2].merkle_root_hex(), fork - 1),
        Ok(true)
    );
    assert_eq!(inner.asked(), 0);
    // The old roots at `fork` and above go to the wrapped tracker.
    assert_eq!(
        ask(&tracker, &headers[3].merkle_root_hex(), fork),
        Ok(false)
    );
    assert_eq!(
        ask(&tracker, &headers[4].merkle_root_hex(), fork + 1),
        Ok(false)
    );
    assert_eq!(inner.asked(), 2);
    // The new chain's header at `fork` inserts and answers.
    let new_tip = header(headers[2].hash(), 200);
    assert_eq!(window.insert(fork, new_tip), Ok(()));
    assert_eq!(ask(&tracker, &new_tip.merkle_root_hex(), fork), Ok(true));
    assert_eq!(inner.asked(), 2);
}

#[test]
fn a_full_window_drops_its_lowest_height_93() {
    let headers = chain(5);
    let window = fed(3, 0, BASE, &headers[..3]);
    window.insert(BASE + 3, headers[3]).unwrap();
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    assert_eq!(
        ask(&tracker, &headers[0].merkle_root_hex(), BASE),
        Ok(false)
    );
    assert_eq!(inner.asked(), 1);
    for (h, header) in (BASE + 1..).zip(&headers[1..4]) {
        assert_eq!(ask(&tracker, &header.merkle_root_hex(), h), Ok(true));
    }
    assert_eq!(inner.asked(), 1);
    // Below a full window's lowest: Ok and not held.
    assert_eq!(window.insert(BASE, headers[0]), Ok(()));
    assert_eq!(
        ask(&tracker, &headers[0].merkle_root_hex(), BASE),
        Ok(false)
    );
    assert_eq!(inner.asked(), 2);
    assert_eq!(
        format!("{window:?}"),
        "HeaderWindow { capacity: 3, min_depth: 0, count: 3, lowest: Some(800001), highest: Some(800003), .. }"
    );
}

#[test]
fn a_window_of_capacity_zero_holds_nothing_and_refuses_nothing_93() {
    let headers = chain(3);
    let window = Arc::new(HeaderWindow::new(0, 0));
    for (h, header) in (BASE..).zip(&headers) {
        assert_eq!(window.insert(h, *header), Ok(()));
    }
    // Not linked, and at a height fed already: still nothing refused.
    assert_eq!(window.insert(BASE + 1, header([3; 32], 3)), Ok(()));
    let inner = Counting::new(Answer::Says(true));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    for (h, header) in (BASE..).zip(&headers) {
        assert_eq!(ask(&tracker, &header.merkle_root_hex(), h), Ok(true));
    }
    assert_eq!(inner.asked(), 3);
    assert_eq!(
        format!("{window:?}"),
        "HeaderWindow { capacity: 0, min_depth: 0, count: 0, lowest: None, highest: None, .. }"
    );
}

/// The window at the edges of a `u32` height: a header at 0 has no height
/// below it and one at `u32::MAX` none above, and the depth is a subtraction,
/// so a `min_depth` of `u32::MAX` asks the wrapped tracker with no overflow.
#[test]
fn a_window_at_the_edges_of_a_height_neither_overflows_nor_panics_93() {
    let headers = chain(2);
    let window = Arc::new(HeaderWindow::new(16, u32::MAX));
    window.insert(0, headers[0]).unwrap();
    window.insert(u32::MAX - 1, headers[0]).unwrap();
    window.insert(u32::MAX, headers[1]).unwrap();
    assert_eq!(
        window.insert(u32::MAX, header([5; 32], 5)),
        Err(Error::HeaderRefused(HeaderRefusal::HeightHeld {
            height: u32::MAX
        }))
    );
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    // Height 0 is `u32::MAX` below the highest by height, but no run links it to
    // the highest header; the run that does is two headers long: nothing confirms.
    assert_eq!(ask(&tracker, &headers[0].merkle_root_hex(), 0), Ok(false));
    assert_eq!(
        ask(&tracker, &headers[1].merkle_root_hex(), u32::MAX),
        Ok(false)
    );
    assert_eq!(
        ask(&tracker, &headers[0].merkle_root_hex(), u32::MAX - 1),
        Ok(false)
    );
    assert_eq!(inner.asked(), 3);
    // With `min_depth` 1, the header at `u32::MAX - 1` linked to the highest confirms.
    let window = Arc::new(HeaderWindow::new(16, 1));
    window.insert(u32::MAX - 1, headers[0]).unwrap();
    window.insert(u32::MAX, headers[1]).unwrap();
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), window);
    assert_eq!(
        ask(&tracker, &headers[0].merkle_root_hex(), u32::MAX - 1),
        Ok(true)
    );
    assert_eq!(inner.asked(), 3);
}

/// `chain(11)` fed at `BASE..BASE + 5` and, past a gap at `BASE + 5`, at
/// `BASE + 6..=BASE + 10`, in a window of `min_depth` 3.
fn two_runs(headers: &[BlockHeader]) -> Arc<HeaderWindow> {
    let window = Arc::new(HeaderWindow::new(16, 3));
    for (h, header) in (BASE..).zip(headers).filter(|(h, _)| *h != BASE + 5) {
        window.insert(h, *header).unwrap();
    }
    window
}

#[test]
fn a_root_below_a_gap_is_sent_on_though_deep_by_height_93() {
    let headers = chain(11);
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), two_runs(&headers));
    // 8 below the highest by height, but nothing held links it to the highest header.
    assert_eq!(
        ask(&tracker, &headers[2].merkle_root_hex(), BASE + 2),
        Ok(false)
    );
    assert_eq!(inner.asked(), 1);
    // The run linked to the highest confirms at its depth.
    assert_eq!(
        ask(&tracker, &headers[6].merkle_root_hex(), BASE + 6),
        Ok(true)
    );
    assert_eq!(inner.asked(), 1);

    // A reorg the host missed: a header of another chain, linking to nothing held,
    // fed above the gap; the old chain below it is no longer confirmed.
    let window = fed(16, 6, BASE, &headers);
    window.insert(BASE + 12, header([7; 32], 12)).unwrap();
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), window);
    assert_eq!(
        ask(&tracker, &headers[5].merkle_root_hex(), BASE + 5),
        Ok(false)
    );
    assert_eq!(inner.asked(), 1);
}

#[test]
fn a_gap_closed_by_a_header_that_links_confirms_the_lower_run_93() {
    let headers = chain(11);
    let window = two_runs(&headers);
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    assert_eq!(
        ask(&tracker, &headers[0].merkle_root_hex(), BASE),
        Ok(false)
    );
    assert_eq!(inner.asked(), 1);
    window.insert(BASE + 5, headers[5]).unwrap();
    for (h, header) in (BASE..).zip(&headers[..8]) {
        assert_eq!(ask(&tracker, &header.merkle_root_hex(), h), Ok(true));
    }
    assert_eq!(inner.asked(), 1);
}

#[test]
fn a_gap_closed_by_a_header_that_does_not_link_is_refused_and_the_lower_run_stays_unconfirmed_93() {
    let headers = chain(11);
    // The upper run is another chain's: its first header does not name `headers[5]`.
    let mut upper = vec![header([8; 32], 0x30)];
    for i in 1..5u8 {
        let prev = upper.last().map_or([0; 32], BlockHeader::hash);
        upper.push(header(prev, 0x30 + i));
    }
    let window = fed(16, 3, BASE, &headers[..5]);
    for (h, header) in (BASE + 6..).zip(&upper) {
        window.insert(h, *header).unwrap();
    }
    assert_eq!(
        window.insert(BASE + 5, headers[5]),
        Err(Error::HeaderRefused(HeaderRefusal::DoesNotLink {
            height: BASE + 5,
            neighbour: BASE + 6,
        }))
    );
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), window);
    for (h, header) in (BASE..).zip(&headers[..5]) {
        assert_eq!(ask(&tracker, &header.merkle_root_hex(), h), Ok(false));
    }
    assert_eq!(inner.asked(), 5);
    assert_eq!(
        ask(&tracker, &upper[0].merkle_root_hex(), BASE + 6),
        Ok(true)
    );
    assert_eq!(inner.asked(), 5);
}

#[test]
fn invalidate_from_inside_the_linked_run_93() {
    let headers = chain(11);
    let window = Arc::new(HeaderWindow::new(16, 2));
    for (h, header) in (BASE..).zip(&headers).filter(|(h, _)| *h != BASE + 5) {
        window.insert(h, *header).unwrap();
    }
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    // The linked run is now `BASE + 6..=BASE + 8`.
    window.invalidate_from(BASE + 9);
    assert_eq!(
        ask(&tracker, &headers[6].merkle_root_hex(), BASE + 6),
        Ok(true)
    );
    assert_eq!(inner.asked(), 0);
    assert_eq!(
        ask(&tracker, &headers[2].merkle_root_hex(), BASE + 2),
        Ok(false)
    );
    assert_eq!(inner.asked(), 1);
    // From the linked run's lowest height: the run below the gap is the highest now.
    window.invalidate_from(BASE + 6);
    assert_eq!(
        ask(&tracker, &headers[2].merkle_root_hex(), BASE + 2),
        Ok(true)
    );
    assert_eq!(
        ask(&tracker, &headers[3].merkle_root_hex(), BASE + 3),
        Ok(false)
    );
    assert_eq!(inner.asked(), 2);
    // Everything: nothing confirms, and a new feed starts a run of its own.
    window.invalidate_from(0);
    assert_eq!(
        ask(&tracker, &headers[0].merkle_root_hex(), BASE),
        Ok(false)
    );
    assert_eq!(inner.asked(), 3);
    window.insert(BASE + 1, headers[1]).unwrap();
    window.insert(BASE + 3, header([6; 32], 6)).unwrap();
    assert_eq!(
        ask(&tracker, &headers[1].merkle_root_hex(), BASE + 1),
        Ok(false)
    );
    assert_eq!(inner.asked(), 4);
}

#[test]
fn the_eviction_of_the_linked_runs_lowest_header_93() {
    let headers = chain(3);
    let window = fed(2, 0, BASE, &headers);
    // Full at 2: `BASE` left; the linked run is `BASE + 1..=BASE + 2`.
    window.invalidate_from(BASE + 2);
    // `BASE - 1` links to nothing held: a run of its own, below a gap at `BASE`.
    let stray = header([4; 32], 4);
    window.insert(BASE - 1, stray).unwrap();
    let inner = Counting::new(Answer::Says(false));
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
    assert_eq!(ask(&tracker, &stray.merkle_root_hex(), BASE - 1), Ok(false));
    assert_eq!(inner.asked(), 1);
    assert_eq!(
        ask(&tracker, &headers[1].merkle_root_hex(), BASE + 1),
        Ok(true)
    );
    assert_eq!(inner.asked(), 1);
}

#[test]
fn the_linked_run_alone_confirms_with_no_request_93() {
    let headers = chain(12);
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 4, BASE, &headers));
    for (h, header) in (BASE..).zip(&headers[..8]) {
        assert_eq!(ask(&tracker, &header.merkle_root_hex(), h), Ok(true));
    }
    assert_eq!(inner.asked(), 0);
}

#[test]
fn current_height_and_mining_tip_pass_through_93() {
    let inner = Counting::new(Answer::Fails);
    let tracker = WindowedChainTracker::new(Arc::clone(&inner), fed(16, 0, BASE, &chain(3)));
    assert_eq!(block_on(tracker.current_height()), Ok(812_345));
    assert_eq!(
        block_on(tracker.mining_tip()),
        Ok(Some(ChainTip::new(812_345, 1_700_000_123)))
    );
}

/// A plain model of the window: a map, the same rules written out.
#[derive(Default)]
struct Model {
    held: std::collections::BTreeMap<u32, BlockHeader>,
}

impl Model {
    fn insert(
        &mut self,
        capacity: usize,
        h: u32,
        header: BlockHeader,
    ) -> Result<(), HeaderRefusal> {
        if capacity == 0 {
            return Ok(());
        }
        if let Some(present) = self.held.get(&h) {
            return if *present == header {
                Ok(())
            } else {
                Err(HeaderRefusal::HeightHeld { height: h })
            };
        }
        if self.held.len() >= capacity && self.held.keys().next().is_some_and(|&low| h < low) {
            return Ok(());
        }
        if h > 0
            && self
                .held
                .get(&(h - 1))
                .is_some_and(|b| b.hash() != header.prev_hash)
        {
            return Err(HeaderRefusal::DoesNotLink {
                height: h,
                neighbour: h - 1,
            });
        }
        if self
            .held
            .get(&(h + 1))
            .is_some_and(|a| a.prev_hash != header.hash())
        {
            return Err(HeaderRefusal::DoesNotLink {
                height: h,
                neighbour: h + 1,
            });
        }
        self.held.insert(h, header);
        while self.held.len() > capacity {
            let low = *self.held.keys().next().unwrap();
            self.held.remove(&low);
        }
        Ok(())
    }

    /// Each height reached by a walk from the highest held header down by
    /// `prev_hash`, one held header to the next, with its depth below the highest.
    fn depths(&self) -> std::collections::BTreeMap<u32, u32> {
        let mut out = std::collections::BTreeMap::new();
        let Some((&top, mut header)) = self.held.iter().next_back() else {
            return out;
        };
        out.insert(top, 0);
        let mut h = top;
        while let Some(below) = h.checked_sub(1).and_then(|b| self.held.get(&b)) {
            if below.hash() != header.prev_hash {
                break;
            }
            h -= 1;
            header = below;
            out.insert(h, top - h);
        }
        out
    }
}

/// A seeded property: random feeds of inserts (linked, stray, repeated) and
/// invalidations; the window agrees with the model on every answer, never
/// holds more than its capacity, every held adjacent pair links, and every
/// held header that a walk from the highest down by `prev_hash` reaches at
/// least `min_depth` below it confirms with no request while every other asks.
#[test]
fn the_window_holds_only_linked_neighbours_within_capacity_93() {
    let mut seed: u64 = 0x93_93_93_93;
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for _round in 0..200 {
        let capacity = next(6) as usize;
        let min_depth = next(3) as u32;
        let window = Arc::new(HeaderWindow::new(capacity, min_depth));
        let mut model = Model::default();
        // Two candidate chains over twelve heights, sharing a prefix.
        let a = chain(12);
        let fork = next(12) as usize;
        let mut b = a[..fork].to_vec();
        for i in fork..12 {
            let prev = b.last().map_or([0; 32], BlockHeader::hash);
            b.push(header(prev, 100 + i as u8));
        }
        for _step in 0..40 {
            let h = next(12) as u32;
            if next(5) == 0 {
                window.invalidate_from(BASE + h);
                drop(model.held.split_off(&h));
                continue;
            }
            let header = match next(3) {
                0 => a[h as usize],
                1 => b[h as usize],
                _ => header([next(4) as u8; 32], 50),
            };
            let got = window.insert(BASE + h, header);
            let want = model.insert(capacity, h, header).map_err(|r| match r {
                HeaderRefusal::DoesNotLink { height, neighbour } => {
                    Error::HeaderRefused(HeaderRefusal::DoesNotLink {
                        height: height + BASE,
                        neighbour: neighbour + BASE,
                    })
                }
                HeaderRefusal::HeightHeld { height } => {
                    Error::HeaderRefused(HeaderRefusal::HeightHeld {
                        height: height + BASE,
                    })
                }
                other => panic!("no model for {other:?}"),
            });
            assert_eq!(got, want);
            assert!(model.held.len() <= capacity);
            for (low, high) in model.held.iter().zip(model.held.iter().skip(1)) {
                if *high.0 == low.0 + 1 {
                    assert_eq!(high.1.prev_hash, low.1.hash());
                }
            }
        }
        // Every held height answers from the window when deep enough, else asks.
        let inner = Counting::new(Answer::Says(false));
        let tracker = WindowedChainTracker::new(Arc::clone(&inner), Arc::clone(&window));
        let depths = model.depths();
        let mut asked = 0;
        for h in 0..12u32 {
            for header in [a[h as usize], b[h as usize]] {
                let held = model.held.get(&h) == Some(&header);
                let deep = depths.get(&h).is_some_and(|&d| d >= min_depth);
                let answer = ask(&tracker, &header.merkle_root_hex(), BASE + h);
                if held && deep {
                    assert_eq!(answer, Ok(true));
                } else {
                    asked += 1;
                    assert_eq!(answer, Ok(false));
                }
                assert_eq!(inner.asked(), asked);
            }
        }
    }
}

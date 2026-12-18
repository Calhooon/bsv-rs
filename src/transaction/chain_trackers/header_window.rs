//! A window of block headers a host feeds, and a chain tracker that reads it
//! before the tracker it wraps (#93).
//!
//! Nothing is wrapped by default: a caller who builds no
//! [`WindowedChainTracker`] sees no verdict and no request count move. The
//! window may save a request; it never answers `false`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;

use crate::block::BlockHeader;
use crate::transaction::beef_stream::ChainTip;
use crate::transaction::{ChainTracker, ChainTrackerError};

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::HeaderRefusal;
/// Why [`HeaderWindow::insert`] refused a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderRefusal {
    /// The header does not link by `prev_hash` to the header held at `neighbour`
    /// (`height - 1` or `height + 1`).
    DoesNotLink {
        /// The height the header was fed at.
        height: u32,
        /// The held height it does not link to.
        neighbour: u32,
    },
    /// A different header is already held at `height`; `invalidate_from(height)` first.
    HeightHeld {
        /// The height the header was fed at.
        height: u32,
    },
}
}

impl fmt::Display for HeaderRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DoesNotLink { height, neighbour } => write!(
                f,
                "the header at height {height} does not link to the header held at height {neighbour}"
            ),
            Self::HeightHeld { height } => {
                write!(f, "a different header is already held at height {height}")
            }
        }
    }
}

/// Block headers by height that a host feeds and keeps current, at most `capacity` of them.
///
/// The lowest height leaves first, each linked by `prev_hash` to any held neighbour; the
/// window trusts its feeder, checks no proof of work, and confirms a root only for a header linked
/// by `prev_hash`, through held headers with no height missing, to its highest header, and
/// at least `min_depth` below it; it never answers `false`.
///
/// A host that cannot call `invalidate_from` on every reorg sets `min_depth` above the deepest
/// reorg it accepts: with `min_depth` 0 a missed reorg event confirms a root of a block that is
/// no longer in the chain.
///
/// Its edges:
///
/// - both arguments of [`new`](Self::new) are required: there is no `Default`
///   and no figure of this crate's;
/// - `capacity` 0 holds nothing and refuses nothing, and nothing is allocated
///   ahead by `capacity`;
/// - the run of held heights with none missing that ends at the highest is the
///   linked run; a held height `h` in it confirms when the highest held height
///   less `h` is at least `min_depth`, so `min_depth` 0 confirms the whole run;
/// - a header held below a missing height sends its question on, however deep
///   by height, until a header that links fills the gap;
/// - when full, a new height drops the lowest held height, and a header fed
///   below a full window's lowest height is not held (the answer is `Ok(())`);
/// - the header already held at a height, fed again, is `Ok(())`; a header
///   with no held neighbour is accepted;
/// - linkage is checked against each held neighbour: the header's `prev_hash`
///   is the hash of the header held at `height - 1`, and the `prev_hash` of
///   the header held at `height + 1` is this header's hash.
///
/// It is shared by [`Arc`]: one host feeds it while any number of
/// [`WindowedChainTracker`]s read it. It is not `Clone`, since a copy would
/// stop receiving the feed's reorg events.
///
/// ```
/// use bsv_rs::block::BlockHeader;
/// use bsv_rs::transaction::{HeaderRefusal, HeaderWindow};
/// use bsv_rs::Error;
///
/// let window = HeaderWindow::new(2_016, 6);
/// let first = BlockHeader::from_binary(&[0; 80])?;
/// window.insert(100, first)?;
/// let mut stray = first;
/// stray.nonce = 1; // its prev_hash is not the hash of the header at 100
/// assert_eq!(
///     window.insert(101, stray),
///     Err(Error::HeaderRefused(HeaderRefusal::DoesNotLink { height: 101, neighbour: 100 }))
/// );
/// window.invalidate_from(100);
/// # Ok::<(), bsv_rs::Error>(())
/// ```
pub struct HeaderWindow {
    held: RwLock<Held>,
    capacity: usize,
    min_depth: u32,
}

/// The held headers and the lowest height of the run linked to the highest.
///
/// Two held headers at adjacent heights are linked by `prev_hash`, since
/// `insert` checks each neighbour; so the linked run is every height from
/// `linked_low` to the highest, none missing, and a question reads one number.
#[derive(Default)]
struct Held {
    by_height: BTreeMap<u32, BlockHeader>,
    /// The lowest height of the run linked to the highest held header; a held
    /// height whenever anything is held.
    linked_low: u32,
}

impl Held {
    /// The lowest height reached down from `top` (held) through held heights with
    /// none missing.
    fn run_low_from(&self, top: u32) -> u32 {
        let mut low = top;
        for (&h, _) in self.by_height.range(..top).rev() {
            if Some(h) != low.checked_sub(1) {
                break;
            }
            low = h;
        }
        low
    }

    /// Holds `header` at `height`, a height `insert` has judged, keeping `linked_low`
    /// true, then drops the lowest heights past `capacity`.
    fn hold(&mut self, height: u32, header: BlockHeader, capacity: usize) {
        let highest = self.by_height.last_key_value().map(|(&h, _)| h);
        self.by_height.insert(height, header);
        match highest {
            // Above the highest: it extends the linked run, or starts one past a gap.
            Some(top) if height > top => {
                if Some(height) != top.checked_add(1) {
                    self.linked_low = height;
                }
            }
            // Just below the linked run: it joins, and so may a run below it.
            Some(_) if height.checked_add(1) == Some(self.linked_low) => {
                self.linked_low = self.run_low_from(height);
            }
            Some(_) => {}
            None => self.linked_low = height,
        }
        while self.by_height.len() > capacity {
            self.by_height.pop_first();
        }
        // The lowest heights leave first, so the run keeps every height from the lowest held.
        if let Some((&lowest, _)) = self.by_height.first_key_value() {
            self.linked_low = self.linked_low.max(lowest);
        }
    }
}

impl HeaderWindow {
    /// A window that holds at most `capacity` headers and confirms a root only for a header
    /// linked to the highest held header and at least `min_depth` below it.
    #[must_use]
    pub fn new(capacity: usize, min_depth: u32) -> Self {
        Self {
            held: RwLock::new(Held::default()),
            capacity,
            min_depth,
        }
    }

    /// Holds `header` at `height`, refusing it when it does not link to a held neighbour or
    /// when a different header is held at `height`.
    ///
    /// A refused header leaves the window as it was.
    ///
    /// # Errors
    ///
    /// [`Error::HeaderRefused`](crate::Error::HeaderRefused) with
    /// [`HeaderRefusal::HeightHeld`] when a different header is held at
    /// `height`, and with [`HeaderRefusal::DoesNotLink`] when the header does
    /// not link to the header held at `height - 1` or at `height + 1`.
    pub fn insert(&self, height: u32, header: BlockHeader) -> crate::Result<()> {
        let mut guard = self.held.write().unwrap_or_else(PoisonError::into_inner);
        let held = &mut *guard;
        if self.capacity == 0 {
            return Ok(());
        }
        if let Some(present) = held.by_height.get(&height) {
            return if *present == header {
                Ok(())
            } else {
                Err(crate::Error::HeaderRefused(HeaderRefusal::HeightHeld {
                    height,
                }))
            };
        }
        if held.by_height.len() >= self.capacity
            && held
                .by_height
                .first_key_value()
                .is_some_and(|(&low, _)| height < low)
        {
            return Ok(());
        }
        if let Some(below) = height.checked_sub(1) {
            if held
                .by_height
                .get(&below)
                .is_some_and(|b| header.prev_hash != b.hash())
            {
                return Err(crate::Error::HeaderRefused(HeaderRefusal::DoesNotLink {
                    height,
                    neighbour: below,
                }));
            }
        }
        if let Some(above) = height.checked_add(1) {
            if held
                .by_height
                .get(&above)
                .is_some_and(|a| a.prev_hash != header.hash())
            {
                return Err(crate::Error::HeaderRefused(HeaderRefusal::DoesNotLink {
                    height,
                    neighbour: above,
                }));
            }
        }
        held.hold(height, header, self.capacity);
        Ok(())
    }

    /// Drops the header at `height` and every header above it (a reorg's first new height).
    pub fn invalidate_from(&self, height: u32) {
        let mut guard = self.held.write().unwrap_or_else(PoisonError::into_inner);
        let held = &mut *guard;
        drop(held.by_height.split_off(&height));
        // A cut above the linked run's lowest height leaves the rest of it; a cut at or below
        // it leaves a new highest, whose run is found by a walk down from it.
        if height <= held.linked_low {
            if let Some((&top, _)) = held.by_height.last_key_value() {
                held.linked_low = held.run_low_from(top);
            }
        }
    }

    /// Whether a header held at `height`, in the run linked to the highest held
    /// header and at least `min_depth` below it, has the merkle root `root`
    /// (display hex, compared without case as the HTTP trackers compare).
    fn confirms(&self, root: &str, height: u32) -> bool {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        let Some((&highest, _)) = held.by_height.last_key_value() else {
            return false;
        };
        height >= held.linked_low
            && held.by_height.get(&height).is_some_and(|header| {
                highest - height >= self.min_depth
                    && header.merkle_root_hex().eq_ignore_ascii_case(root)
            })
    }
}

impl fmt::Debug for HeaderWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.held.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("HeaderWindow")
            .field("capacity", &self.capacity)
            .field("min_depth", &self.min_depth)
            .field("count", &held.by_height.len())
            .field("lowest", &held.by_height.first_key_value().map(|(&h, _)| h))
            .field("highest", &held.by_height.last_key_value().map(|(&h, _)| h))
            .finish_non_exhaustive()
    }
}

/// A chain tracker that confirms a merkle root from a header its window holds, with no
/// request, and asks the tracker it wraps every other question, including a root that
/// disagrees with a held header.
///
/// Nothing the wrapped tracker answers is held, a `true` or a `false` alike;
/// [`current_height`](ChainTracker::current_height) and
/// [`mining_tip`](ChainTracker::mining_tip) are the wrapped tracker's answers.
///
/// ```
/// use std::sync::Arc;
/// use bsv_rs::transaction::{ChainTracker, HeaderWindow, MockChainTracker, WindowedChainTracker};
///
/// let window = Arc::new(HeaderWindow::new(2_016, 6));
/// let tracker: Arc<dyn ChainTracker> =
///     Arc::new(WindowedChainTracker::new(MockChainTracker::new(800_000), Arc::clone(&window)));
/// # let _ = tracker;
/// ```
#[derive(Debug)]
pub struct WindowedChainTracker<T> {
    inner: T,
    window: Arc<HeaderWindow>,
}

impl<T> WindowedChainTracker<T> {
    /// Wraps `inner` so that roots the shared `window` holds are confirmed with no request.
    #[must_use]
    pub fn new(inner: T, window: Arc<HeaderWindow>) -> Self {
        Self { inner, window }
    }
}

#[async_trait]
impl<T: ChainTracker> ChainTracker for WindowedChainTracker<T> {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        if self.window.confirms(root, height) {
            return Ok(true);
        }
        self.inner.is_valid_root_for_height(root, height).await
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.inner.current_height().await
    }

    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        self.inner.mining_tip().await
    }
}

//! [`Headers`], its impls and [`HeadersFn`], moved unchanged from `beef_stream.rs` (#1187).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{ChainTip, Hash32};
use std::fmt;

// ---------------------------------------------------------------------------
// The headers
// ---------------------------------------------------------------------------

/// Active-chain roots and optional mining context. Missing roots fail closed;
/// missing tip context declines checks that need it.
pub trait Headers {
    /// The header at `height` carries `root` (wire order).
    fn carries(&self, height: u64, root: &Hash32) -> bool;
    /// The caller's active tip and network; none means no contextual evidence.
    fn mining_tip(&self) -> Option<ChainTip> {
        None
    }
}

impl<H: Headers + ?Sized> Headers for &H {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        (**self).carries(height, root)
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        (**self).mining_tip()
    }
}

/// Roots by height, in wire order, whatever the map's hasher.
#[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
impl<S: std::hash::BuildHasher> Headers for std::collections::HashMap<u64, Hash32, S> {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.get(&height) == Some(root)
    }
}

/// A function as the headers.
pub struct HeadersFn<F>(pub F);

// A closure has no `Debug`: the name alone.
impl<F> fmt::Debug for HeadersFn<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeadersFn").finish_non_exhaustive()
    }
}

impl<F: Fn(u64, &Hash32) -> bool> Headers for HeadersFn<F> {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        (self.0)(height, root)
    }
}

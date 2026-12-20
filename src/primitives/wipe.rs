//! The one wipe of the crate's held secrets (#92): the `zeroize` crate's
//! volatile writes, which the compiler does not remove, as `Zeroizing`
//! makes on its drop. A `Drop` that clears a secret it holds in place calls
//! [`wipe`]. A derivation's own temporaries (the shared secret, the HMAC
//! and its scalar, the new scalar and its bytes, the x bytes a symmetric key
//! is made from) are not wiped by it: each is held in `Zeroizing`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use k256::elliptic_curve::zeroize::Zeroize;

/// Writes zeros over `bytes` where they lie, by `zeroize`.
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.zeroize();
    #[cfg(all(test, feature = "wallet"))]
    record::add(bytes);
}

/// Where [`wipe`] wrote (the address of the wiped bytes) and what it left
/// there, read from the wiped place itself, for the tests that show a secret
/// cleared where it lay when it is dropped or evicted. Kept by the thread
/// that turned it on, from then until it reads it. That the writes are not
/// removed by the compiler rests on the `zeroize` crate: no test sees it.
/// The wallet's tests alone read it, so it is built where they are.
#[cfg(all(test, feature = "wallet"))]
pub(crate) mod record {
    use std::cell::RefCell;

    /// Each wipe's address and the bytes it left there.
    type Wiped = Vec<(usize, Vec<u8>)>;

    thread_local! {
        static WIPED: RefCell<Option<Wiped>> = const { RefCell::new(None) };
    }

    /// Keeps, from now on, the address and the bytes each
    /// [`wipe`](super::wipe) of this thread leaves.
    pub(crate) fn start() {
        WIPED.with(|wiped| *wiped.borrow_mut() = Some(Vec::new()));
    }

    pub(super) fn add(bytes: &[u8]) {
        WIPED.with(|wiped| {
            if let Some(kept) = wiped.borrow_mut().as_mut() {
                kept.push((bytes.as_ptr().addr(), bytes.to_vec()));
            }
        });
    }

    /// The address and the bytes of each wipe since [`start`] or the last
    /// `take`, in order.
    pub(crate) fn take() -> Wiped {
        WIPED.with(|wiped| {
            wiped
                .borrow_mut()
                .as_mut()
                .map(std::mem::take)
                .unwrap_or_default()
        })
    }
}

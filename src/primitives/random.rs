//! The library's one random source.
//!
//! Every draw the library makes (private keys, nonces, key IDs, IVs, seeds,
//! serial numbers, the random change digit, the hasher's process key) goes
//! through this module, which reads the operating system's source through
//! `getrandom` (0.4): `getentropy` on macOS, `getrandom(2)` on Linux,
//! `ProcessPrng` on Windows, and on `wasm32-unknown-unknown` the host's
//! `globalThis.crypto.getRandomValues` (the crate sets `getrandom`'s
//! `wasm_js` feature on every build, so a host without that object fails
//! every draw). No other file under `src/` names a random crate
//! (`tests/arch_one_random_source.rs`).
//!
//! A site whose function returns a `Result` answers a failed draw as
//! [`Error::CryptoError`](crate::Error::CryptoError) through [`try_fill`],
//! [`try_bytes32`] and [`try_key_by_rejection`] (in [`SOURCE_FAILED`]'s
//! words), or through [`try_fill_worded`] where the site answered a failed
//! draw in words of its own before #1338; a site whose public signature cannot
//! fail panics through [`fill_or_panic`] and [`key_by_rejection`], each in the
//! words it panicked in before. No draw falls back to a constant or to another
//! source.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

/// The words of a failed draw at a site that returns a `Result` and had no
/// words of its own for it before #1338.
pub(crate) const SOURCE_FAILED: &str = "the platform random source failed";

/// The panic of a private key's draw, in the words it panicked in before #1338
/// (`rand_core`'s `OsRng`, `Error: <reason>`).
const KEY_DRAW_PANIC: &str = "Error";

/// The one read of the platform's source, with the source's own reason.
fn draw(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    #[cfg(test)]
    if seam::refuses() {
        return Err(getrandom::Error::UNSUPPORTED);
    }
    getrandom::fill(dest)
}

/// A failed draw as the crate's error, with the source's own reason.
fn failed(error: getrandom::Error) -> crate::Error {
    crate::Error::CryptoError(format!("{SOURCE_FAILED}: {error}"))
}

/// Fills `dest` from the platform's random source, or answers why it could not.
pub(crate) fn try_fill(dest: &mut [u8]) -> crate::Result<()> {
    draw(dest).map_err(failed)
}

/// [`try_fill`] answering a failed draw in a site's own words
/// (`<words>: <reason>`), the words it answered in before #1338.
pub(crate) fn try_fill_worded(dest: &mut [u8], words: &str) -> crate::Result<()> {
    draw(dest).map_err(|error| crate::Error::CryptoError(format!("{words}: {error}")))
}

/// Thirty-two bytes from [`try_fill`] (the key IDs, the serial number).
#[cfg(feature = "messages")]
pub(crate) fn try_bytes32() -> crate::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    try_fill(&mut out)?;
    Ok(out)
}

/// Fills `dest` from the platform's random source, panicking where the source
/// refuses, as `Result::expect` panics (`<words>: <reason>`): for a site whose
/// public signature cannot return an error (`SymmetricKey::random`).
#[allow(
    clippy::panic,
    reason = "an infallible public signature over a source that refused; never a constant"
)]
pub(crate) fn fill_or_panic(dest: &mut [u8], words: &str) {
    if let Err(error) = draw(dest) {
        panic!("{words}: {error:?}");
    }
}

/// The rejection loop over a given draw: thirty-two bytes are taken when
/// `accept` takes them (a scalar above zero and below the curve's order) and
/// drawn again otherwise. The bytes of every turn are wiped when it ends.
fn rejection<T, E>(
    mut draw: impl FnMut(&mut [u8]) -> Result<(), E>,
    mut accept: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T, E> {
    loop {
        let mut bytes = k256::elliptic_curve::zeroize::Zeroizing::new([0u8; 32]);
        draw(&mut bytes[..])?;
        if let Some(key) = accept(&bytes[..]) {
            return Ok(key);
        }
    }
}

/// A private key drawn by rejection over [`try_fill`], for a site that returns
/// a `Result`: a failed draw is the crate's error, never a panic.
pub(crate) fn try_key_by_rejection<T>(accept: impl FnMut(&[u8]) -> Option<T>) -> crate::Result<T> {
    rejection(try_fill, accept)
}

/// The panicking form of [`try_key_by_rejection`], built on the same loop, for
/// a site whose public signature cannot fail (`PrivateKey::random`,
/// `P256PrivateKey::random`): a refused draw panics with `Error: <reason>`.
#[allow(
    clippy::panic,
    reason = "an infallible public signature over a source that refused; never a constant"
)]
pub(crate) fn key_by_rejection<T>(accept: impl FnMut(&[u8]) -> Option<T>) -> T {
    match rejection(draw, accept) {
        Ok(key) => key,
        Err(error) => panic!("{KEY_DRAW_PANIC}: {error}"),
    }
}

/// The byte bound below which a byte maps evenly onto nine digits: 252 = 9 * 28.
#[cfg(feature = "transaction")]
const DIGIT_BOUND: u8 = 252;

/// A digit from 1 to 9, uniform: a byte from [`try_fill`] at or above
/// [`DIGIT_BOUND`] is drawn again, so `byte % 9` carries no bias.
#[cfg(feature = "transaction")]
pub(crate) fn try_digit_1_to_9() -> crate::Result<u8> {
    digit_from(try_fill)
}

/// [`try_digit_1_to_9`] over a given byte source, so a test feeds it bytes.
#[cfg(feature = "transaction")]
fn digit_from<E>(mut draw: impl FnMut(&mut [u8]) -> Result<(), E>) -> Result<u8, E> {
    loop {
        let mut byte = [0u8; 1];
        draw(&mut byte)?;
        if byte[0] < DIGIT_BOUND {
            return Ok(byte[0] % 9 + 1);
        }
    }
}

/// The test seam: a thread's draws refused after a count of them succeed, so
/// a unit test reaches a site's answer to a failed draw.
#[cfg(test)]
pub(crate) mod seam {
    use std::cell::Cell;

    thread_local! {
        static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Whether this draw is refused (counting it down while some succeed).
    pub(super) fn refuses() -> bool {
        LEFT.with(|left| match left.get() {
            None => false,
            Some(0) => true,
            Some(n) => {
                left.set(Some(n - 1));
                false
            }
        })
    }

    /// While the guard lives, this thread's draws after `succeed` of them are
    /// refused. The process's hasher key is drawn before the count starts.
    pub(crate) fn refuse_after(succeed: usize) -> Guard {
        use std::hash::BuildHasher;
        let _ = crate::primitives::SeededState::default().hash_one(0u8);
        LEFT.with(|left| left.set(Some(succeed)));
        Guard
    }

    /// Ends the refusals when dropped.
    pub(crate) struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            LEFT.with(|left| left.set(None));
        }
    }
}

#[cfg(test)]
#[path = "random_tests.rs"]
mod tests;

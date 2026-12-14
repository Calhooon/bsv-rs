//! Narrowing a full-width value to the platform's index.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

/// Holds a full-width value within an index of `index_bits` bits, returning the
/// index's largest value when the value is past it instead of its low bits.
///
/// [`saturating_usize`] is this at the running platform's index width.
/// Splitting the width out lets a test state the saturation at a chosen width
/// on any target, so the contract is read on a 64-bit host and not only where
/// the platform's own index is narrow.
#[inline]
fn saturate_to_index_width(value: u64, index_bits: u32) -> u64 {
    let index_max = if index_bits >= u64::BITS {
        u64::MAX
    } else {
        (1u64 << index_bits) - 1
    };
    value.min(index_max)
}

/// Narrows a full-width value to the platform's index, saturating at
/// [`usize::MAX`] instead of truncating.
///
/// A count, length or index read from outside bytes is a `u64` whatever the
/// platform. It is judged against its bound and against the bytes remaining at
/// that full width *before* it reaches this helper; this is the narrowing step
/// alone. On a target whose index is 64 bits wide every value fits and the
/// result is the value unchanged. On a narrower one a value past the index
/// range becomes `usize::MAX`, so the bound or read that follows refuses it (it
/// is larger than any buffer the input could carry) rather than folding it to a
/// shorter value. This is the one form every reader uses, so no place narrows a
/// full-width value to the index by hand.
#[inline]
pub(crate) fn saturating_usize(value: u64) -> usize {
    // `saturate_to_index_width` already holds the result within the index, so
    // the conversion that follows never refuses it.
    to_index(saturate_to_index_width(value, index_bits())).unwrap_or(usize::MAX)
}

/// A value read from outside bytes that the target's index cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PastIndex;

/// The one conversion of an integer read from outside bytes to an index: the
/// value as a `usize`, or [`PastIndex`] when the target's index cannot hold it.
/// Every door that turns such a value into an index goes through here
/// ([`saturating_usize`] and `Reader::read_var_int_num` among them), so a unit
/// test that sets a 32-bit index (`at_index_width`) narrows every one of them
/// as a 32-bit target does.
#[inline]
pub(crate) fn to_index(value: u64) -> Result<usize, PastIndex> {
    if value > saturate_to_index_width(u64::MAX, index_bits()) {
        return Err(PastIndex);
    }
    usize::try_from(value).map_err(|_| PastIndex)
}

/// The index width [`to_index`] narrows to: the platform's own.
#[cfg(not(test))]
#[inline]
const fn index_bits() -> u32 {
    usize::BITS
}

/// The index width [`to_index`] narrows to in a unit test: the
/// platform's own, or the width [`at_index_width`] sets on this thread, so a
/// 64-bit host reads every reader as a 32-bit target narrows it.
#[cfg(test)]
fn index_bits() -> u32 {
    INDEX_BITS.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    static INDEX_BITS: std::cell::Cell<u32> = const { std::cell::Cell::new(usize::BITS) };
}

/// Runs `f` with [`to_index`] narrowing to an index of `bits` bits on
/// this thread, then puts the platform's width back. Built with the tests of
/// the readers that use it, the transaction module's.
#[cfg(all(test, feature = "transaction"))]
pub(crate) fn at_index_width<R>(bits: u32, f: impl FnOnce() -> R) -> R {
    INDEX_BITS.with(|width| width.set(bits));
    let answer = f();
    INDEX_BITS.with(|width| width.set(usize::BITS));
    answer
}

/// The answer of `read` at the platform's index width and at a 32-bit one:
/// how a 64-bit target and a 32-bit target read the same bytes.
#[cfg(all(test, feature = "transaction"))]
pub(crate) fn at_both_widths<R>(read: impl Fn() -> R) -> [R; 2] {
    [read(), at_index_width(32, &read)]
}

/// The bytes a magnitude of `bits` bits needs, dividing the full-width bit count
/// to bytes *before* it narrows to an index of `index_bits` bits.
///
/// [`saturating_byte_count`] is this at the running platform's index width.
/// Splitting the width out lets a test state the byte count at a chosen width on
/// any target, so the contract is read on a 64-bit host and not only where the
/// platform's own index is narrow.
#[inline]
fn byte_count_at_index_width(bits: u64, index_bits: u32) -> u64 {
    saturate_to_index_width(bits.div_ceil(8), index_bits)
}

/// The bytes a magnitude of `bits` bits needs at the platform's index, dividing
/// the bit count to bytes *before* it narrows, and saturating at [`usize::MAX`].
///
/// A bit count read from a number is a `u64` whatever the platform. Dividing it
/// to bytes at full width before the narrow means a magnitude past
/// `2 ^ usize::BITS` bits reads its true byte count on a narrow index; narrowing
/// the bit count first saturates it and reads one byte short, so a magnitude a
/// byte over the index's reach would look a byte under its true length. This is
/// the one form every byte-length reader uses, so no place narrows a bit count
/// to the index and then divides it by hand.
#[inline]
pub(crate) fn saturating_byte_count(bits: u64) -> usize {
    usize::try_from(byte_count_at_index_width(bits, usize::BITS)).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        byte_count_at_index_width, saturate_to_index_width, saturating_byte_count, saturating_usize,
    };

    // The byte count a magnitude of `bits` bits needs, driven at a 32-bit index
    // on this 64-bit host: the bit count is divided to bytes before it narrows,
    // so a magnitude of `2^32 + 1` bits reads its true `2^29 + 1` bytes, where
    // narrowing the bit count to the index first saturates it to `u32::MAX` and
    // reads `2^29` bytes, one short. The width is a parameter of the function
    // the checked byte door calls (through `saturating_byte_count`), so the
    // contract is read at the 32-bit bound on this 64-bit host. A revert of the
    // division-before-narrowing to a narrow-then-divide fails the first
    // assertion on every target, so the suite CI runs on a 64-bit host catches
    // it (#1197, #1605).
    #[test]
    fn the_byte_count_divides_before_it_narrows_1605() {
        // Divide, then narrow: the count is exact on a 32-bit index.
        assert_eq!(
            byte_count_at_index_width((1u64 << 32) + 1, 32),
            (1u64 << 29) + 1
        );
        // Narrow, then divide: the count is one short, which is what a revert of
        // the function's one line would read.
        assert_eq!(
            saturate_to_index_width((1u64 << 32) + 1, 32).div_ceil(8),
            1u64 << 29
        );
        // A byte count that fits the index is kept, and zero needs no bytes.
        assert_eq!(byte_count_at_index_width(80, 32), 10);
        assert_eq!(byte_count_at_index_width(0, 32), 0);
        // A 64-bit index holds every count.
        assert_eq!(
            byte_count_at_index_width(u64::MAX, 64),
            u64::MAX.div_ceil(8)
        );
        // On this 64-bit host the platform helper the door calls keeps the
        // exact count.
        assert_eq!(saturating_byte_count((1u64 << 32) + 1), (1usize << 29) + 1);
        assert_eq!(saturating_byte_count(0), 0);
    }

    // The saturation, driven at a chosen width so the contract is read on a
    // 64-bit host too: a value past an index of that width becomes the index's
    // largest value, never the value's low bits. A revert of the saturation to
    // a plain narrowing fails this on every target, so the suite CI runs on a
    // 64-bit host catches it.
    #[test]
    fn the_narrowing_saturates_at_a_chosen_index_width_1197() {
        // A 32-bit index: a value at the index is kept, a value past it holds.
        assert_eq!(
            saturate_to_index_width(u64::from(u32::MAX), 32),
            u64::from(u32::MAX)
        );
        assert_eq!(
            saturate_to_index_width(u64::from(u32::MAX) + 1, 32),
            u64::from(u32::MAX)
        );
        assert_eq!(saturate_to_index_width(1u64 << 40, 32), u64::from(u32::MAX));
        assert_eq!(saturate_to_index_width(u64::MAX, 32), u64::from(u32::MAX));

        // A 16-bit index.
        assert_eq!(
            saturate_to_index_width(u64::from(u16::MAX) + 1, 16),
            u64::from(u16::MAX)
        );

        // A 64-bit index holds every value unchanged.
        assert_eq!(saturate_to_index_width(u64::MAX, 64), u64::MAX);
        assert_eq!(saturate_to_index_width(12_345, 64), 12_345);
    }

    // `saturating_usize` narrows a count, length or index that was judged at
    // full width. A value within the platform's index is returned unchanged; a
    // value past it becomes `usize::MAX`, so the bound or read that follows
    // refuses it rather than folding it to a shorter value. The result is
    // asserted for the running target's width, so this pin states the same
    // contract natively (CI) and on a 32-bit target under the interpreter (a
    // local check CI does not run).
    #[test]
    fn saturating_usize_narrows_at_the_platform_index_1197() {
        // Inside the index on every target.
        assert_eq!(saturating_usize(0), 0);
        assert_eq!(saturating_usize(1), 1);
        assert_eq!(saturating_usize(100_000), 100_000);
        assert_eq!(saturating_usize(u64::from(u32::MAX)), u32::MAX as usize);

        // A value one past a 32-bit index.
        let past_32 = u64::from(u32::MAX) + 1;
        #[cfg(target_pointer_width = "64")]
        assert_eq!(saturating_usize(past_32), past_32 as usize);
        #[cfg(target_pointer_width = "32")]
        assert_eq!(saturating_usize(past_32), usize::MAX);

        // `u64::MAX` is past every supported index, so it saturates on both.
        assert_eq!(saturating_usize(u64::MAX), usize::MAX);
    }
}

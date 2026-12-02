//! Narrowing a full-width value to the platform's index.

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
    // `saturate_to_index_width` already holds the result within the platform's
    // index, so the conversion that follows never discards a bit.
    usize::try_from(saturate_to_index_width(value, usize::BITS)).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::{saturate_to_index_width, saturating_usize};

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

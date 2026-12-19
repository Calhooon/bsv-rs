//! `BigNumber`'s borrowed sum and difference on the number engine (#514):
//! one test of the operands' forms and a tail call into the small form's sum
//! or the large one's, each a function of its own. Two large values take the
//! path and the cost they had before a small operand was read from the stack.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{large, refused, Int, Repr};

impl Int {
    /// `self + other`, or `self - other` where `subtract`, both borrowed,
    /// infallible (`BigNumber`'s sum and difference): one test of the
    /// operands' forms, then a tail call into the small form's sum or the
    /// large one's. Each of the three is a function of its own, so that this
    /// one keeps no frame: the large sum's body saves the registers it
    /// needs, and two small operands do not pay for them (one function
    /// around both bodies saves them on every call, eight to eleven
    /// instructions on a small sum; inlined into its caller, the dispatch
    /// copies the result through the stack where a tail call writes it in
    /// place).
    #[inline(never)]
    pub(crate) fn sum_ref(&self, other: &Self, subtract: bool) -> Self {
        match self.both_small(other) {
            Some((a, b)) => Self::small_sum_ref(a, b, subtract),
            None => self.sum_ref_large(other, subtract),
        }
    }

    /// [`sum_ref`](Self::sum_ref) of two small values: the small form's sum
    /// where it stays in the small range, else the engine's form with one
    /// reservation.
    #[inline(never)]
    fn small_sum_ref(a: i128, b: i128, subtract: bool) -> Self {
        refused(Self::small_sum(a, b, subtract))
    }

    /// [`sum_ref`](Self::sum_ref) where one operand at least is large: one
    /// buffer written with the result, neither operand copied or widened
    /// first. Two large values are read where they lie (`large::sum_large`,
    /// no operand built and no stack room); a small one beside a large one
    /// is read from the stack (`large::sum_ref`).
    #[inline(never)]
    fn sum_ref_large(&self, other: &Self, subtract: bool) -> Self {
        if let (Repr::Large(a), Repr::Large(b)) = (&self.0, &other.0) {
            let sum = refused(large::sum_large(a, b, subtract));
            // of one sign, their sum is past the larger, so past the small
            // range too
            if large::is_negative(a) == (large::is_negative(b) != subtract) {
                return Self(Repr::Large(sum));
            }
            return Self::from_large(sum);
        }
        refused(large::sum_ref(self.operand(), other.operand(), subtract).map(Self::from_large))
    }
}

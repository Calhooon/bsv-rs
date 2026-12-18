//! One crate-private integer for the interpreter's script numbers and, through
//! `bignum_engine_int.rs`, `BigNumber`'s value (#514).
//!
//! [`Int`] has two forms. The small form holds an `i128` inline, as two words
//! so the type keeps an alignment of 8; it holds every value of
//! `-(2^127 - 1) ..= 2^127 - 1`, which is every script number of up to 16
//! bytes, and none other (the canonical rule: a value in that range is always
//! small, a value outside it always large). The large form is this crate's
//! own engine ([`large`]: a sign and a magnitude of limbs, its multiply its
//! own at every length, the rungs below the transform's threshold and the
//! transform above it, its divide its own at every length, and the powers
//! and the greatest common divisor over them), so nothing
//! outside this module names its implementation. The node's own `CScriptNum` has the same
//! two-form shape (a machine integer and a big integer).
//!
//! A number of 16 bytes or fewer is read, computed on and written with no
//! allocation of its own; the one allocation left is the pushed element. The
//! answers are `num-bigint`'s, bit for bit: every operation of the small
//! form promotes to the large one wherever its result leaves the small range,
//! and the differential tests hold the two engines equal on value, width, sign
//! and every refusal.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
// The script number's doors and the interpreter's charges are the
// interpreter's alone: a build without `script` leaves them unread.
#![cfg_attr(
    not(feature = "script"),
    allow(dead_code, reason = "the interpreter's alone")
)]

mod large;
mod powers;

pub(crate) use large::Rungs;
use large::{Large, Refused};
#[cfg(test)]
use num_bigint::BigInt;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::TryReserveError;

/// The largest magnitude the small form holds; its range is symmetric, so
/// negation, `abs` and division by -1 cannot leave it.
const SMALL_MAX: i128 = i128::MAX;

// How many values `Int::from_u64` made on this thread: a test's witness of
// which engine made a number the interpreter pushed (#514's `OP_DEPTH`).
#[cfg(test)]
thread_local! {
    pub(crate) static MADE_FROM_U64: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

// How many large-engine values this thread built from a value held in the
// small form: a test's witness that an operation on small operands is computed
// in the small form (#514's `BigNumber` engine).
#[cfg(test)]
thread_local! {
    pub(crate) static BIG_FROM_SMALL: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(crate) use large::TextRefusal;
#[cfg(test)]
pub(crate) use large::{engine_grants_left, with_engine_ceiling, with_engine_grants, CROSSINGS};
// Read by the script interpreter's tests alone: without the `script` feature nothing names it.
#[cfg(all(test, feature = "script"))]
pub(crate) use large::TRANSFORMS;
// The engine's differential door (#514): NO PART OF THE API, built only with
// `internal-test-doors`.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use large::number_engine_mul_for_test;
#[cfg(feature = "script")]
pub(crate) use large::{
    can_take_top_rung, DIV_NEWTON_THRESHOLD_BYTES, MUL_NTT_THRESHOLD_BYTES, NTT_TABLE_BYTES,
};

/// An engine refusal reaching an operation that cannot return one (the
/// infallible forms `BigNumber` and the interpreter's `Number` trait keep),
/// ended as the standard vectors end it, `num-bigint`'s among them: a size
/// past a vector's reach is asked of a standard vector, whose own refusal is
/// its panic `capacity overflow`; the allocator's failure handler ends the rest.
fn refused<T>(result: Result<T, TryReserveError>) -> T {
    let refusal = match result {
        Ok(value) => return value,
        Err(refusal) => large::refused_as(&refusal),
    };
    match refusal {
        Refused::PastReach => drop(Vec::<u16>::with_capacity(usize::MAX)),
        Refused::Allocator => {}
    }
    std::alloc::handle_alloc_error(std::alloc::Layout::new::<large::Limb>())
}

/// The interpreter's integer and `BigNumber`'s value: a small inline form and a
/// large form, held canonical (see the module's docs).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Int(Repr);

// `Hash` is the derived one: the form is canonical, so two equal values are
// held alike and hash alike.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Repr {
    /// An `i128` in two's complement, as its low and high words.
    Small { lo: u64, hi: i64 },
    /// A value outside the small range, in the engine's own form.
    Large(Large),
}

// The size of the type, chosen per target at compile time: on 64-bit targets
// the size of today's number (a `num-bigint` integer, a vector and a sign),
// the large form's sign carrying the tag; on 32-bit targets the small form's
// two words and a tag padded to a `u64`'s alignment (24 bytes on wasm32, 20 on
// i686), the large form's 16 bytes inside it.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Int>() == 32);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(size_of::<Int>() == 16 + align_of::<u64>());
#[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
compile_error!("the size of `Int` is pinned for 32- and 64-bit targets alone");

impl Int {
    /// Zero.
    pub(crate) fn zero() -> Self {
        Self::small(0)
    }

    /// The value of an `i64`.
    pub(crate) fn from_i64(value: i64) -> Self {
        Self::small(i128::from(value))
    }

    /// The value of a `u64`.
    pub(crate) fn from_u64(value: u64) -> Self {
        #[cfg(test)]
        MADE_FROM_U64.with(|made| made.set(made.get() + 1));
        Self::small(i128::from(value))
    }

    /// A value of the small range in the small form.
    fn small(value: i128) -> Self {
        debug_assert!(value != i128::MIN, "i128::MIN is outside the small range");
        let bytes = value.to_le_bytes();
        let (mut lo, mut hi) = ([0u8; 8], [0u8; 8]);
        lo.copy_from_slice(&bytes[..8]);
        hi.copy_from_slice(&bytes[8..]);
        Self(Repr::Small {
            lo: u64::from_le_bytes(lo),
            hi: i64::from_le_bytes(hi),
        })
    }

    /// A result the small form computed, or `None` where it left the small
    /// range (an overflow, or `i128::MIN`).
    fn checked(value: Option<i128>) -> Option<Self> {
        value.filter(|v| *v >= -SMALL_MAX).map(Self::small)
    }

    /// The small form's value, if this is one.
    fn as_small(&self) -> Option<i128> {
        match &self.0 {
            Repr::Small { lo, hi } => Some((i128::from(*hi) << 64) + i128::from(*lo)),
            Repr::Large(_) => None,
        }
    }

    /// The canonical form of a large-engine value: small where it fits the
    /// small range (the one place a value is demoted).
    fn from_large(value: Large) -> Self {
        match large::to_i128(&value) {
            Some(v) if v >= -SMALL_MAX => Self::small(v),
            _ => Self(Repr::Large(value)),
        }
    }

    /// The value in the large engine's form, its buffer reserved first.
    fn into_large(self) -> Result<Large, TryReserveError> {
        match self.0 {
            Repr::Large(value) => Ok(value),
            Repr::Small { .. } => {
                #[cfg(test)]
                BIG_FROM_SMALL.with(|made| made.set(made.get() + 1));
                large::from_i128(self.as_small().unwrap_or_default())
            }
        }
    }

    /// The value in the large engine's form, borrowed where it is held so.
    fn large_ref(&self) -> Result<Cow<'_, Large>, TryReserveError> {
        match &self.0 {
            Repr::Large(value) => Ok(Cow::Borrowed(value)),
            Repr::Small { .. } => {
                #[cfg(test)]
                BIG_FROM_SMALL.with(|made| made.set(made.get() + 1));
                large::from_i128(self.as_small().unwrap_or_default()).map(Cow::Owned)
            }
        }
    }

    /// A copy, a large value's buffer reserved first.
    pub(crate) fn try_clone(&self) -> Result<Self, TryReserveError> {
        match &self.0 {
            Repr::Large(value) => Ok(Self(Repr::Large(value.try_clone()?))),
            Repr::Small { .. } => Ok(self.clone()),
        }
    }

    /// Whether this value is held in the small form (for the tests of the
    /// canonical rule).
    #[cfg(any(all(test, feature = "script"), feature = "internal-test-doors"))]
    pub(crate) fn is_small(&self) -> bool {
        matches!(self.0, Repr::Small { .. })
    }

    // ------------------------------------------------------------------
    // The doors `BigNumber`'s engine on `Int` uses (`bignum_engine_int.rs`)
    // ------------------------------------------------------------------

    /// The value as `num-bigint`'s `BigInt`, converted for the call: the
    /// unit tests' reading of the oracle's value.
    #[cfg(test)]
    pub(crate) fn bigint(&self) -> Cow<'_, BigInt> {
        let value = match &self.0 {
            Repr::Large(value) => refused(large::to_bigint(value)),
            Repr::Small { .. } => {
                BIG_FROM_SMALL.with(|made| made.set(made.get() + 1));
                CROSSINGS.with(|crossed| crossed.set(crossed.get() + 1));
                BigInt::from(self.as_small().unwrap_or_default())
            }
        };
        Cow::Owned(value)
    }

    /// A `BigInt` in its canonical form.
    #[cfg(all(test, feature = "script"))]
    pub(crate) fn from_bigint(value: BigInt) -> Self {
        let held = refused(Self::try_from_bigint(&value));
        // today's value freed once the engine holds its copy
        drop(value);
        held
    }

    /// A `BigInt` in its canonical form, the engine's buffer reserved first.
    #[cfg(all(test, feature = "script"))]
    fn try_from_bigint(value: &BigInt) -> Result<Self, TryReserveError> {
        Ok(Self::from_large(large::from_bigint(value)?))
    }

    /// The value as a `BigInt`, moved out.
    #[cfg(all(test, feature = "script"))]
    pub(crate) fn into_bigint(self) -> BigInt {
        self.bigint().into_owned()
    }

    // ------------------------------------------------------------------
    // Arithmetic: every operation that reaches the large form is fallible
    // (`try_`), its infallible twin handing a refusal to the allocator's
    // failure handler
    // ------------------------------------------------------------------

    /// `self + other`, or `self - other` where `subtract`, the large form in
    /// `self`'s buffer; a small operand beside a large one is read from the
    /// stack, never widened into a buffer of its own (a small `self` beside a
    /// large `other` is the borrowed sum's, one buffer for the result).
    fn try_add_signed(self, other: &Self, subtract: bool) -> Result<Self, TryReserveError> {
        if let Some((a, b)) = self.both_small(other) {
            return Self::small_sum(a, b, subtract);
        }
        match self.0 {
            Repr::Large(value) => Ok(Self::from_large(large::add(
                value,
                other.operand(),
                subtract,
            )?)),
            Repr::Small { .. } => {
                large::sum_ref(self.operand(), other.operand(), subtract).map(Self::from_large)
            }
        }
    }

    /// `self + other`, or `self - other` where `subtract`, both owned: the
    /// result written into the longer operand's buffer, so the shorter one's
    /// is never grown to the longer's length.
    fn try_add_owned(self, other: Self, subtract: bool) -> Result<Self, TryReserveError> {
        if other.bits() <= self.bits() {
            return self.try_add_signed(&other, subtract);
        }
        // a - b = -(b - a)
        let sum = other.try_add_signed(&self, subtract)?;
        Ok(if subtract { sum.neg() } else { sum })
    }

    /// `self + other`.
    pub(crate) fn try_add(self, other: Self) -> Result<Self, TryReserveError> {
        self.try_add_owned(other, false)
    }

    /// `self - other`.
    pub(crate) fn try_sub(self, other: Self) -> Result<Self, TryReserveError> {
        self.try_add_owned(other, true)
    }

    /// `self + other`, `other` borrowed.
    pub(crate) fn try_add_ref(self, other: &Self) -> Result<Self, TryReserveError> {
        self.try_add_signed(other, false)
    }

    /// `self - other`, `other` borrowed.
    pub(crate) fn try_sub_ref(self, other: &Self) -> Result<Self, TryReserveError> {
        self.try_add_signed(other, true)
    }

    /// The operand the engine reads where it lies, in either form.
    fn operand(&self) -> large::Operand<'_> {
        match &self.0 {
            Repr::Large(value) => large::Operand::Large(value),
            Repr::Small { .. } => large::Operand::Small(self.as_small().unwrap_or_default()),
        }
    }

    /// Both values, where both are small.
    fn both_small(&self, other: &Self) -> Option<(i128, i128)> {
        Some((self.as_small()?, other.as_small()?))
    }

    /// `a + b` (or `a - b` where `subtract`) of two small values: the small
    /// form's where the result stays in the small range, else the engine's
    /// form with one reservation.
    fn small_sum(a: i128, b: i128, subtract: bool) -> Result<Self, TryReserveError> {
        let small = if subtract {
            a.checked_sub(b)
        } else {
            a.checked_add(b)
        };
        match Self::checked(small) {
            Some(result) => Ok(result),
            None => Ok(Self::from_large(large::small_sum(a, b, subtract)?)),
        }
    }

    /// `self + other`, or `self - other` where `subtract`, both borrowed,
    /// infallible (`BigNumber`'s sum and difference): the small form's where
    /// both operands are small and the result stays in the small range, else
    /// one buffer written with the result (`large::sum_ref`), neither operand
    /// copied or widened first.
    pub(crate) fn sum_ref(&self, other: &Self, subtract: bool) -> Self {
        refused(match self.both_small(other) {
            Some((a, b)) => Self::small_sum(a, b, subtract),
            None => large::sum_ref(self.operand(), other.operand(), subtract).map(Self::from_large),
        })
    }

    /// `self + other`, `other` borrowed, infallible.
    pub(crate) fn add_ref(self, other: &Self) -> Self {
        refused(self.try_add_ref(other))
    }

    /// `self - other`, `other` borrowed, infallible.
    pub(crate) fn sub_ref(self, other: &Self) -> Self {
        refused(self.try_sub_ref(other))
    }

    /// `self / other`, truncated toward zero, both borrowed, infallible
    /// (`BigNumber`'s; the caller has refused a zero divisor): the dividend
    /// copied once and the divisor read where it lies (`large::divide_ref`).
    pub(crate) fn div_ref(&self, other: &Self) -> Self {
        let small = self.both_small(other).and_then(|(a, b)| a.checked_div(b));
        self.divide_ref(other, small, large::Part::Quotient)
    }

    /// `self % other`, of the dividend's sign, as [`div_ref`](Self::div_ref).
    pub(crate) fn rem_ref(&self, other: &Self) -> Self {
        let small = match (self.as_small(), other.as_small()) {
            (Some(a), Some(b)) => a.checked_rem(b),
            // under a large divisor a small dividend is its own remainder
            (a, None) => a,
            (None, Some(_)) => None,
        };
        self.divide_ref(other, small, large::Part::Remainder)
    }

    /// The small form's answer where there is one, else the engine's `part`.
    fn divide_ref(&self, other: &Self, small: Option<i128>, part: large::Part) -> Self {
        Self::checked(small).unwrap_or_else(|| {
            let operands = (self.operand(), other.operand());
            Self::from_large(refused(large::divide_ref(operands, part, Rungs::Every)))
        })
    }

    /// `self * other`: the engine's multiply below the transform's
    /// threshold (step L2), and at and above it, on [`Rungs::Every`], the
    /// engine's transform (steps L3 and L4; on [`Rungs::TableFree`] the L2 rungs).
    /// Two small operands whose product leaves the small range take one
    /// reservation, the product's, and never a buffer each. Both operands
    /// borrowed: the engine reads their limbs where they lie, so neither is
    /// copied (a small operand beside a large one is read from the stack).
    pub(crate) fn try_mul(&self, other: &Self, rungs: Rungs) -> Result<Self, TryReserveError> {
        if let (Some(a), Some(b)) = (self.as_small(), other.as_small()) {
            return match Self::checked(a.checked_mul(b)) {
                Some(product) => Ok(product),
                None => Ok(Self::from_large(large::small_product(a, b)?)),
            };
        }
        let (a, b) = (self.operand(), other.operand());
        Ok(Self::from_large(large::mul_on(a, b, rungs)?))
    }

    /// `self / other`, truncated toward zero: the engine's divide at every
    /// length (step L5) on `rungs`. The caller has
    /// refused a zero divisor (`i128::MIN / -1` cannot arise: `i128::MIN` is not small).
    pub(crate) fn try_div(self, other: Self, rungs: Rungs) -> Result<Self, TryReserveError> {
        self.try_on_engine(other, i128::checked_div, |a, b| large::div(a, b, rungs))
    }

    /// `self % other`, of the dividend's sign, on `rungs`. The caller has
    /// refused a zero divisor.
    pub(crate) fn try_rem(self, other: Self, rungs: Rungs) -> Result<Self, TryReserveError> {
        self.try_on_engine(other, i128::checked_rem, |a, b| large::rem(a, b, rungs))
    }

    /// A binary operation of the large form's engine: the small form's
    /// where both operands are small and its result stays in the small
    /// range.
    fn try_on_engine(
        self,
        other: Self,
        small: impl FnOnce(i128, i128) -> Option<i128>,
        engine: impl FnOnce(Large, Large) -> Result<Large, TryReserveError>,
    ) -> Result<Self, TryReserveError> {
        if let (Some(a), Some(b)) = (self.as_small(), other.as_small()) {
            if let Some(result) = Self::checked(small(a, b)) {
                return Ok(result);
            }
        }
        Ok(Self::from_large(engine(
            self.into_large()?,
            other.into_large()?,
        )?))
    }

    // the tests' and the differential door's infallible forms
    #[cfg(any(all(test, feature = "script"), feature = "internal-test-doors"))]
    /// `self + other`.
    pub(crate) fn add(self, other: Self) -> Self {
        refused(self.try_add(other))
    }

    #[cfg(any(all(test, feature = "script"), feature = "internal-test-doors"))]
    /// `self - other`.
    pub(crate) fn sub(self, other: Self) -> Self {
        refused(self.try_sub(other))
    }

    /// `self * other`, both borrowed, infallible (`BigNumber`'s multiply).
    pub(crate) fn mul(&self, other: &Self) -> Self {
        refused(self.try_mul(other, Rungs::Every))
    }

    // the tests' and the differential door's owned forms, as `sub` above
    #[cfg(any(all(test, feature = "script"), feature = "internal-test-doors"))]
    /// `self / other`, truncated toward zero, infallible (the caller has
    /// refused a zero divisor).
    pub(crate) fn div(self, other: Self) -> Self {
        refused(self.try_div(other, Rungs::Every))
    }

    #[cfg(any(all(test, feature = "script"), feature = "internal-test-doors"))]
    /// `self % other`, of the dividend's sign, infallible (the caller has
    /// refused a zero divisor).
    pub(crate) fn rem(self, other: Self) -> Self {
        refused(self.try_rem(other, Rungs::Every))
    }

    /// `-self`: no allocation in either form.
    pub(crate) fn neg(self) -> Self {
        match self.0 {
            Repr::Large(value) => Self::from_large(large::neg(value)),
            Repr::Small { .. } => Self::small(-self.as_small().unwrap_or_default()),
        }
    }

    /// `|self|`: no allocation in either form.
    pub(crate) fn abs(self) -> Self {
        match self.0 {
            Repr::Large(value) => Self::from_large(large::abs(value)),
            Repr::Small { .. } => Self::small(self.as_small().unwrap_or_default().abs()),
        }
    }

    /// `self * 2^bits`: a left shift of the magnitude, the sign kept.
    pub(crate) fn try_shl_bits(&self, bits: u64) -> Result<Self, TryReserveError> {
        if let Some(a) = self.as_small() {
            let magnitude = a.unsigned_abs();
            let width = u64::from(128 - magnitude.leading_zeros());
            if magnitude == 0 {
                return Ok(Self::zero());
            }
            if width.saturating_add(bits) <= 127 {
                // below 2^127: the width test above
                let shifted = i128::try_from(magnitude << bits).unwrap_or(i128::MAX);
                return Ok(Self::small(if a.is_negative() {
                    -shifted
                } else {
                    shifted
                }));
            }
        }
        Ok(Self::from_large(large::shl(&*self.large_ref()?, bits)?))
    }

    /// [`try_shl_bits`](Self::try_shl_bits), infallible.
    pub(crate) fn shl_bits(&self, bits: u64) -> Self {
        refused(self.try_shl_bits(bits))
    }

    /// A right shift of the magnitude by `bits`, the sign kept: a shift toward
    /// zero (the node's `bint::operator>>=`), `-7 >> 1` is `-3`.
    pub(crate) fn try_shr_bits_toward_zero(&self, bits: u64) -> Result<Self, TryReserveError> {
        let a = match &self.0 {
            Repr::Large(value) => {
                return Ok(Self::from_large(large::shr_toward_zero(value, bits)?))
            }
            Repr::Small { .. } => self.as_small().unwrap_or_default(),
        };
        let magnitude = if bits >= 128 {
            0
        } else {
            a.unsigned_abs() >> bits
        };
        // no larger than the small range's magnitude
        let shifted = i128::try_from(magnitude).unwrap_or(i128::MAX);
        Ok(Self::small(if a < 0 { -shifted } else { shifted }))
    }

    /// [`try_shr_bits_toward_zero`](Self::try_shr_bits_toward_zero),
    /// infallible.
    pub(crate) fn shr_bits_toward_zero(&self, bits: u64) -> Self {
        refused(self.try_shr_bits_toward_zero(bits))
    }

    // ------------------------------------------------------------------
    // Reading the value
    // ------------------------------------------------------------------

    /// Whether the value is zero.
    pub(crate) fn is_zero(&self) -> bool {
        self.as_small() == Some(0)
    }

    /// Whether the value is below zero.
    pub(crate) fn is_negative(&self) -> bool {
        match &self.0 {
            Repr::Small { hi, .. } => *hi < 0,
            Repr::Large(value) => large::is_negative(value),
        }
    }

    /// Whether the value is even.
    pub(crate) fn is_even(&self) -> bool {
        match &self.0 {
            Repr::Small { lo, .. } => lo & 1 == 0,
            Repr::Large(value) => large::is_even(value),
        }
    }

    /// The value as an `i64`, if it fits.
    pub(crate) fn to_i64(&self) -> Option<i64> {
        self.as_small().and_then(|a| i64::try_from(a).ok())
    }

    /// The value as a `u64`, if it is not negative and fits.
    pub(crate) fn to_u64(&self) -> Option<u64> {
        self.as_small().and_then(|a| u64::try_from(a).ok())
    }

    /// The magnitude's bits (0 for zero).
    pub(crate) fn bits(&self) -> u64 {
        match &self.0 {
            Repr::Small { .. } => u64::from(
                128 - self
                    .as_small()
                    .unwrap_or_default()
                    .unsigned_abs()
                    .leading_zeros(),
            ),
            Repr::Large(value) => large::bits(value),
        }
    }

    /// The magnitude's bits (0 for zero), as `BigNumber::bit_length` answers.
    pub(crate) fn bit_length(&self) -> usize {
        crate::primitives::saturating_usize(self.bits())
    }

    /// The magnitude's bytes (0 for zero), as `BigNumber::byte_length` answers.
    pub(crate) fn byte_length(&self) -> usize {
        // Divide the bit count to bytes before it narrows, so a narrow index
        // never reads one byte short (#1605). On a 64-bit index the answer is
        // `bit_length().div_ceil(8)` unchanged.
        crate::primitives::saturating_byte_count(self.bits())
    }

    /// The decimal text, as `BigNumber::to_dec_string` writes it.
    pub(crate) fn try_to_dec_string(&self) -> Result<String, TryReserveError> {
        match &self.0 {
            Repr::Small { .. } => Ok(self.as_small().unwrap_or_default().to_string()),
            Repr::Large(value) => large::to_dec_string(value),
        }
    }

    /// [`try_to_dec_string`](Self::try_to_dec_string), infallible.
    pub(crate) fn to_dec_string(&self) -> String {
        refused(self.try_to_dec_string())
    }

    /// The magnitude in lower-case hexadecimal, no leading zero (`0` for
    /// zero).
    pub(crate) fn magnitude_hex(&self) -> String {
        match &self.0 {
            Repr::Small { .. } => {
                format!("{:x}", self.as_small().unwrap_or_default().unsigned_abs())
            }
            Repr::Large(value) => refused(large::magnitude_hex(value)),
        }
    }

    /// A hexadecimal text's unsigned value, read on the engine as
    /// `BigUint::from_str_radix` reads it: a `_` between or after digits
    /// skipped, one leading `+` taken.
    ///
    /// # Errors
    ///
    /// [`TextRefusal::Empty`] where no digit is left after the `+`;
    /// [`TextRefusal::InvalidDigit`] for a character that is no hexadecimal
    /// digit, a sign among them, and for a `_` before the first digit.
    pub(crate) fn from_hex_magnitude_text(text: &str) -> Result<Self, TextRefusal> {
        let digits = large::unsigned_digits(text, large::Radix::Hex)?;
        Ok(Self::from_large(refused(large::from_digits(&digits))))
    }

    /// A decimal text's value, its sign included, read on the engine as
    /// `BigInt`'s `FromStr` reads it: a leading `-` or one leading `+`, a `_`
    /// between or after digits skipped.
    ///
    /// # Errors
    ///
    /// [`TextRefusal::Empty`] where no digit is left after the sign;
    /// [`TextRefusal::InvalidDigit`] for a character that is no decimal
    /// digit, a second sign among them, and for a `_` before the first digit.
    pub(crate) fn from_dec_text(text: &str) -> Result<Self, TextRefusal> {
        let digits = large::signed_digits(text, large::Radix::Dec)?;
        Ok(Self::from_large(refused(large::from_digits(&digits))))
    }

    // ------------------------------------------------------------------
    // Unsigned and two's complement bytes (`BigNumber`'s byte forms)
    // ------------------------------------------------------------------

    /// Unsigned bytes, big-endian or little-endian.
    pub(crate) fn from_magnitude_bytes(bytes: &[u8], big_endian: bool) -> Self {
        let value = if big_endian {
            large::from_be_magnitude(bytes)
        } else {
            large::from_le_magnitude(bytes)
        };
        Self::from_large(refused(value))
    }

    /// Big-endian bytes in two's complement.
    pub(crate) fn from_signed_bytes_be(bytes: &[u8]) -> Self {
        Self::from_large(refused(large::from_signed_be(bytes)))
    }

    /// The magnitude's bytes, big-endian or little-endian (`[0]` for zero).
    pub(crate) fn magnitude_bytes(&self, big_endian: bool) -> Vec<u8> {
        refused(large::magnitude_bytes(self.operand(), big_endian))
    }

    /// The magnitude's big-endian bytes through a fallible reservation, or
    /// `None` where the allocator cannot hold them (#1605). The bytes are
    /// [`magnitude_bytes`](Self::magnitude_bytes)' big-endian form.
    pub(crate) fn try_magnitude_bytes_be(&self) -> Option<Vec<u8>> {
        large::magnitude_bytes(self.operand(), true).ok()
    }

    // ------------------------------------------------------------------
    // The script's wire form: little-endian sign and magnitude
    // ------------------------------------------------------------------

    /// The value of a script number's bytes, its sign the top bit of the last
    /// byte; the caller has judged the encoding. Sixteen bytes or fewer are
    /// read with no allocation; a longer number's limbs are reserved first.
    pub(crate) fn try_from_script_bytes(bytes: &[u8]) -> Result<Self, TryReserveError> {
        let Some(&last) = bytes.last() else {
            return Ok(Self::zero());
        };
        let negative = last & 0x80 != 0;
        let mut buf = [0u8; 16];
        if let Some(head) = buf.get_mut(..bytes.len()) {
            head.copy_from_slice(bytes);
            if let Some(top) = head.last_mut() {
                *top &= 0x7f;
            }
            // at most 127 bits: the small range
            let magnitude = i128::try_from(u128::from_le_bytes(buf)).unwrap_or(i128::MAX);
            return Ok(Self::small(if negative { -magnitude } else { magnitude }));
        }
        Ok(Self::from_large(large::from_script_bytes(bytes)?))
    }

    /// [`try_from_script_bytes`](Self::try_from_script_bytes), infallible.
    pub(crate) fn from_script_bytes(bytes: &[u8]) -> Self {
        refused(Self::try_from_script_bytes(bytes))
    }

    /// The minimal encoding's length: one byte for each 8 bits of the
    /// magnitude and the sign's room (0 for zero).
    pub(crate) fn script_len(&self) -> usize {
        match self.bits() {
            0 => 0,
            bits => crate::primitives::saturating_usize(bits / 8 + 1),
        }
    }

    /// The minimal encoding, its one allocation asked of the allocator first:
    /// a refusal is an `Err`, never an abort.
    pub(crate) fn try_to_script_bytes(&self) -> Result<Vec<u8>, TryReserveError> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(self.script_len())?;
        self.write_script(&mut bytes);
        Ok(bytes)
    }

    /// The minimal encoding.
    pub(crate) fn to_script_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.script_len());
        self.write_script(&mut bytes);
        bytes
    }

    /// Writes the minimal encoding into `bytes`, whose capacity is already
    /// [`script_len`](Self::script_len); `ScriptNum`'s writer.
    pub(crate) fn write_script(&self, bytes: &mut Vec<u8>) {
        let len = self.script_len();
        match &self.0 {
            // A small magnitude is below 2^127: its length is at most 16.
            Repr::Small { .. } => bytes.extend_from_slice(
                self.as_small()
                    .unwrap_or_default()
                    .unsigned_abs()
                    .to_le_bytes()
                    .get(..len)
                    .unwrap_or_default(),
            ),
            Repr::Large(value) => large::write_magnitude(value, len, bytes),
        }
        if self.is_negative() {
            if let Some(last) = bytes.last_mut() {
                *last |= 0x80;
            }
        }
    }
}

impl PartialOrd for Int {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Int {
    fn cmp(&self, other: &Self) -> Ordering {
        // Borrowed: a value outside the small range is larger in magnitude
        // than every small one (the canonical rule), so a mixed pair is
        // ordered by the large value's sign.
        match (&self.0, &other.0) {
            (Repr::Large(a), Repr::Large(b)) => large::cmp(a, b),
            (Repr::Large(a), Repr::Small { .. }) if large::is_negative(a) => Ordering::Less,
            (Repr::Large(_), Repr::Small { .. }) => Ordering::Greater,
            (Repr::Small { .. }, Repr::Large(b)) if large::is_negative(b) => Ordering::Greater,
            (Repr::Small { .. }, Repr::Large(_)) => Ordering::Less,
            _ => self.as_small().cmp(&other.as_small()),
        }
    }
}

impl std::fmt::Debug for Int {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Int({})", self.to_dec_string())
    }
}

// they read the script number (`ScriptNum`) beside `Int`
#[cfg(all(test, feature = "script"))]
#[path = "number_tests.rs"]
mod tests;

// The two engines against each other through the differential door and
// against a plain oracle; the door is built with `internal-test-doors`.
#[cfg(test)]
#[path = "differential_tests.rs"]
mod differential_tests;

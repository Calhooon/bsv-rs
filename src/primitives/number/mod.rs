//! One crate-private integer for the interpreter's script numbers and, through
//! `bignum_engine_int.rs`, `BigNumber`'s value (#514), behind the UNSTABLE
//! `a8-numbers` feature.
//!
//! [`Int`] has two forms. The small form holds an `i128` inline, as two words
//! so the type keeps an alignment of 8; it holds every value of
//! `-(2^127 - 1) ..= 2^127 - 1`, which is every script number of up to 16
//! bytes, and none other (the canonical rule: a value in that range is always
//! small, a value outside it always large). The large form is the current
//! engine, reached through one seam ([`large`]), so nothing outside this
//! module names its implementation. The node's own `CScriptNum` has the same
//! two-form shape (a machine integer and a big integer).
//!
//! A number of 16 bytes or fewer is read, computed on and written with no
//! allocation of its own; the one allocation left is the pushed element. The
//! answers are the current engine's, bit for bit: every operation of the small
//! form promotes to the large one wherever its result leaves the small range,
//! and the differential tests hold the two engines equal on value, width, sign
//! and every refusal.

mod large;

use large::Large;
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

/// The interpreter's integer under `a8-numbers`: a small inline form and a
/// large form, held canonical (see the module's docs).
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Int(Repr);

// `Hash` is the derived one: the form is canonical, so two equal values are
// held alike and hash alike.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Repr {
    /// An `i128` in two's complement, as its low and high words.
    Small { lo: u64, hi: i64 },
    /// A value outside the small range.
    Large(Large),
}

// The size of the type, chosen per target at compile time: on 64-bit targets
// the size of today's number (a `num-bigint` integer, a vector and a sign),
// the large form's sign carrying the tag; on 32-bit targets the small form's
// two words and a tag padded to a `u64`'s alignment (24 bytes on wasm32, 20 on
// i686), the large form's 16 bytes inside it.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Int>() == 32);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<Int>() == 16 + std::mem::align_of::<u64>());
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
            Repr::Small { lo, hi } => Some((i128::from(*hi) << 64) | i128::from(*lo)),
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

    /// The value in the large engine's form.
    fn into_large(self) -> Large {
        match self.0 {
            Repr::Large(value) => value,
            Repr::Small { .. } => {
                #[cfg(test)]
                BIG_FROM_SMALL.with(|made| made.set(made.get() + 1));
                large::from_i128(self.as_small().unwrap_or_default())
            }
        }
    }

    /// Whether this value is held in the small form (for the tests of the
    /// canonical rule).
    #[cfg(any(test, feature = "internal-test-doors"))]
    pub(crate) fn is_small(&self) -> bool {
        matches!(self.0, Repr::Small { .. })
    }

    // ------------------------------------------------------------------
    // The doors `BigNumber`'s engine on `Int` uses (`bignum_engine_int.rs`)
    // ------------------------------------------------------------------

    /// The small form's value, if this is one.
    pub(crate) fn small_value(&self) -> Option<i128> {
        self.as_small()
    }

    /// A value of the small range in the small form, or `None` outside it
    /// (`i128::MIN`).
    pub(crate) fn from_small_value(value: i128) -> Option<Self> {
        Self::checked(Some(value))
    }

    /// The value in the large engine's form, borrowed where it is held so.
    pub(crate) fn bigint(&self) -> std::borrow::Cow<'_, Large> {
        match &self.0 {
            Repr::Large(value) => std::borrow::Cow::Borrowed(value),
            Repr::Small { .. } => {
                #[cfg(test)]
                BIG_FROM_SMALL.with(|made| made.set(made.get() + 1));
                std::borrow::Cow::Owned(large::from_i128(self.as_small().unwrap_or_default()))
            }
        }
    }

    /// A large-engine value in its canonical form.
    pub(crate) fn from_bigint(value: Large) -> Self {
        Self::from_large(value)
    }

    /// The value in the large engine's form, moved out.
    pub(crate) fn into_bigint(self) -> Large {
        self.into_large()
    }

    // ------------------------------------------------------------------
    // Arithmetic, owned: the large form reuses an operand's limbs
    // ------------------------------------------------------------------

    /// `self + other`.
    pub(crate) fn add(self, other: Self) -> Self {
        self.binary(other, i128::checked_add, |x, y| x + y)
    }

    /// `self - other`.
    pub(crate) fn sub(self, other: Self) -> Self {
        self.binary(other, i128::checked_sub, |x, y| x - y)
    }

    /// `self * other`.
    pub(crate) fn mul(self, other: Self) -> Self {
        self.binary(other, i128::checked_mul, |x, y| x * y)
    }

    /// `self / other`, truncated toward zero. The caller has refused a zero
    /// divisor (`i128::MIN / -1` cannot arise: `i128::MIN` is not small).
    pub(crate) fn div(self, other: Self) -> Self {
        self.binary(other, i128::checked_div, |x, y| x / y)
    }

    /// `self % other`, of the dividend's sign. The caller has refused a zero
    /// divisor.
    pub(crate) fn rem(self, other: Self) -> Self {
        self.binary(other, i128::checked_rem, |x, y| x % y)
    }

    /// A binary operation: the small form's where both operands are small and
    /// its result stays in the small range, the large engine's otherwise.
    fn binary(
        self,
        other: Self,
        small: impl FnOnce(i128, i128) -> Option<i128>,
        large: impl FnOnce(Large, Large) -> Large,
    ) -> Self {
        if let (Some(a), Some(b)) = (self.as_small(), other.as_small()) {
            if let Some(result) = Self::checked(small(a, b)) {
                return result;
            }
        }
        Self::from_large(large(self.into_large(), other.into_large()))
    }

    /// `-self`.
    pub(crate) fn neg(self) -> Self {
        match self.as_small() {
            Some(a) => Self::small(-a),
            None => Self::from_large(-self.into_large()),
        }
    }

    /// `|self|`.
    pub(crate) fn abs(self) -> Self {
        match self.as_small() {
            Some(a) => Self::small(a.abs()),
            None => Self::from_large(large::abs(self.into_large())),
        }
    }

    /// `self * 2^bits`: a left shift of the magnitude, the sign kept.
    pub(crate) fn shl_bits(&self, bits: u64) -> Self {
        if let Some(a) = self.as_small() {
            let magnitude = a.unsigned_abs();
            let width = u64::from(128 - magnitude.leading_zeros());
            if magnitude == 0 {
                return Self::zero();
            }
            if width.saturating_add(bits) <= 127 {
                // below 2^127: the width test above
                let shifted = i128::try_from(magnitude << bits).unwrap_or(i128::MAX);
                return Self::small(if a < 0 { -shifted } else { shifted });
            }
        }
        match &self.0 {
            Repr::Large(value) => Self::from_large(value << bits),
            // a small value whose shift leaves the small range (a copy of two words)
            Repr::Small { .. } => Self::from_large(self.clone().into_large() << bits),
        }
    }

    /// A right shift of the magnitude by `bits`, the sign kept: a shift toward
    /// zero (the node's `bint::operator>>=`), `-7 >> 1` is `-3`.
    pub(crate) fn shr_bits_toward_zero(&self, bits: u64) -> Self {
        let a = match &self.0 {
            Repr::Large(value) => return Self::from_large(large::shr_toward_zero(value, bits)),
            Repr::Small { .. } => self.as_small().unwrap_or_default(),
        };
        let magnitude = if bits >= 128 {
            0
        } else {
            a.unsigned_abs() >> bits
        };
        // no larger than the small range's magnitude
        let shifted = i128::try_from(magnitude).unwrap_or(i128::MAX);
        Self::small(if a < 0 { -shifted } else { shifted })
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
        self.bit_length().div_ceil(8)
    }

    /// The decimal text, as `BigNumber::to_dec_string` writes it.
    pub(crate) fn to_dec_string(&self) -> String {
        match &self.0 {
            Repr::Small { .. } => self.as_small().unwrap_or_default().to_string(),
            Repr::Large(value) => value.to_string(),
        }
    }

    // ------------------------------------------------------------------
    // The script's wire form: little-endian sign and magnitude
    // ------------------------------------------------------------------

    /// The value of a script number's bytes, its sign the top bit of the last
    /// byte; the caller has judged the encoding. Sixteen bytes or fewer are
    /// read with no allocation.
    pub(crate) fn from_script_bytes(bytes: &[u8]) -> Self {
        let Some(&last) = bytes.last() else {
            return Self::zero();
        };
        let negative = last & 0x80 != 0;
        if bytes.len() <= 16 {
            let mut buf = [0u8; 16];
            buf[..bytes.len()].copy_from_slice(bytes);
            buf[bytes.len() - 1] &= 0x7f;
            // at most 127 bits: the small range
            let magnitude = i128::try_from(u128::from_le_bytes(buf)).unwrap_or(i128::MAX);
            return Self::small(if negative { -magnitude } else { magnitude });
        }
        Self::from_large(large::from_script_bytes(bytes))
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
    /// [`script_len`](Self::script_len).
    fn write_script(&self, bytes: &mut Vec<u8>) {
        let len = self.script_len();
        match self.as_small() {
            Some(a) => bytes.extend_from_slice(&a.unsigned_abs().to_le_bytes()[..len]),
            None => {
                if let Repr::Large(value) = &self.0 {
                    large::write_magnitude(value, len, bytes);
                }
            }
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
            (Repr::Large(a), Repr::Large(b)) => a.cmp(b),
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

// Today's side of the engines' comparisons, read from `num-bigint` alone.
#[cfg(any(test, feature = "internal-test-doors"))]
pub(crate) mod bigint_script;

#[cfg(test)]
#[path = "number_tests.rs"]
mod tests;

// The two engines against each other through the differential door and
// against a plain oracle; the door is built with `internal-test-doors`.
#[cfg(test)]
#[path = "differential_tests.rs"]
mod differential_tests;

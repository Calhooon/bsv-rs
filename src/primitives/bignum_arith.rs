//! `BigNumber`'s arithmetic, comparisons, bits, modular arithmetic, constants and conversions.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{engine, BigNumber};
use std::borrow::Cow;
use std::cmp::Ordering;

impl BigNumber {
    // ========================================================================
    // Arithmetic Operations
    // ========================================================================

    /// Adds two `BigNumber`s and returns a new `BigNumber`.
    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        Self {
            inner: engine::add(&self.inner, &other.inner),
        }
    }

    /// Subtracts other from self and returns a new `BigNumber`.
    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        Self {
            inner: engine::sub(&self.inner, &other.inner),
        }
    }

    /// `self * 2^bits`: a left shift of the magnitude, the sign kept (the
    /// reference's `bint::operator<<=`, OpenSSL `BN_lshift`).
    #[must_use]
    pub fn shl_bits(&self, bits: u64) -> Self {
        Self {
            inner: engine::shl(&self.inner, bits),
        }
    }

    /// A right shift of the MAGNITUDE by `bits`, the sign kept: a shift toward
    /// zero (the reference's `bint::operator>>=`, OpenSSL `BN_rshift`), not the
    /// floor shift of a two's-complement integer: `-7 >> 1` is `-3` here.
    #[must_use]
    pub fn shr_bits_toward_zero(&self, bits: u64) -> Self {
        Self {
            inner: engine::shr_toward_zero(&self.inner, bits),
        }
    }

    /// Multiplies two `BigNumber`s and returns a new `BigNumber`.
    #[must_use]
    pub fn mul(&self, other: &Self) -> Self {
        Self {
            inner: engine::mul(&self.inner, &other.inner),
        }
    }

    /// Divides self by other and returns the quotient (truncated toward zero).
    ///
    /// # Panics
    ///
    /// Panics if `other` is zero.
    #[must_use]
    pub fn div(&self, other: &Self) -> Self {
        assert!(!other.is_zero(), "Division by zero");
        Self {
            inner: engine::div(&self.inner, &other.inner),
        }
    }

    /// Returns self modulo other.
    ///
    /// This always returns a non-negative result, suitable for cryptographic operations.
    /// For negative numbers, the result is adjusted to be in the range [0, |other|).
    ///
    /// # Panics
    ///
    /// Panics if `other` is zero.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let a = BigNumber::from_i64(-10);
    /// let b = BigNumber::from_i64(3);
    /// assert_eq!(a.modulo(&b), BigNumber::from_i64(2));
    /// ```
    #[must_use]
    pub fn modulo(&self, other: &Self) -> Self {
        assert!(!other.is_zero(), "Division by zero");

        let result = engine::rem(&self.inner, &other.inner);

        // Ensure positive result for negative dividends
        if engine::is_negative(&result) {
            Self {
                inner: engine::add_abs_owned(result, &other.inner),
            }
        } else {
            Self { inner: result }
        }
    }

    /// Returns self modulo other (can be negative).
    ///
    /// This preserves the sign of the dividend, matching JavaScript's % operator.
    ///
    /// # Panics
    ///
    /// Panics if `other` is zero.
    #[must_use]
    pub fn mod_floor(&self, other: &Self) -> Self {
        assert!(!other.is_zero(), "Division by zero");
        Self {
            inner: engine::rem(&self.inner, &other.inner),
        }
    }

    /// Returns the negation of this `BigNumber`.
    #[must_use]
    pub fn neg(&self) -> Self {
        Self {
            inner: engine::neg(&self.inner),
        }
    }

    /// Returns the absolute value of this `BigNumber`.
    #[must_use]
    pub fn abs(&self) -> Self {
        Self {
            inner: engine::abs(&self.inner),
        }
    }

    /// Raises self to the power of exp.
    ///
    /// # Panics
    ///
    /// Panics if exp is negative.
    #[must_use]
    pub fn pow(&self, exp: u32) -> Self {
        Self {
            inner: engine::pow(&self.inner, exp),
        }
    }

    // ========================================================================
    // Comparisons
    // ========================================================================

    /// Compares self with other.
    ///
    /// Returns `Ordering::Less`, `Ordering::Equal`, or `Ordering::Greater`.
    ///
    /// Note: This type also implements `Ord`, so you can use standard comparison
    /// operators (`<`, `>`, `<=`, `>=`, `==`).
    #[must_use]
    pub fn compare(&self, other: &Self) -> Ordering {
        engine::cmp(&self.inner, &other.inner)
    }

    /// Returns true if this `BigNumber` is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        engine::is_zero(&self.inner)
    }

    /// Returns true if this `BigNumber` is negative.
    #[must_use]
    pub fn is_negative(&self) -> bool {
        engine::is_negative(&self.inner)
    }

    /// Returns true if this `BigNumber` is positive (greater than zero).
    #[must_use]
    pub fn is_positive(&self) -> bool {
        engine::is_positive(&self.inner)
    }

    /// Returns true if this `BigNumber` is odd.
    #[must_use]
    pub fn is_odd(&self) -> bool {
        !engine::is_even(&self.inner)
    }

    /// Returns true if this `BigNumber` is even.
    #[must_use]
    pub fn is_even(&self) -> bool {
        engine::is_even(&self.inner)
    }

    // ========================================================================
    // Bit Operations
    // ========================================================================

    /// Returns the number of bits required to represent this number.
    ///
    /// Returns 0 for zero.
    #[must_use]
    pub fn bit_length(&self) -> usize {
        crate::primitives::saturating_usize(engine::bits(&self.inner))
    }

    /// Returns the number of bytes required to represent this number.
    ///
    /// Returns 0 for zero.
    #[must_use]
    pub fn byte_length(&self) -> usize {
        // Divide the bit count to bytes before it narrows to the platform's
        // index, so a magnitude past `2 ^ usize::BITS` bits never reads one byte
        // short on a narrow index (#1605). On a 64-bit index this is the former
        // `bit_length().div_ceil(8)` unchanged, and zero needs no bytes.
        crate::primitives::saturating_byte_count(engine::bits(&self.inner))
    }

    // ========================================================================
    // Modular Arithmetic
    // ========================================================================

    /// Computes the modular inverse: self^(-1) mod modulus.
    ///
    /// The answer is in `[0, modulus)`, for an operand of either sign (a
    /// negative operand is first reduced into that range). Returns `None` if
    /// the inverse does not exist (gcd(self, modulus) != 1), and `None` for a
    /// modulus that is zero or negative, which the reference's `invm` refuses
    /// ("Modulus for invm must be positive and non-zero"). Modulo one, every
    /// operand's inverse is `0`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let a = BigNumber::from_i64(3);
    /// let m = BigNumber::from_i64(7);
    /// let inv = a.mod_inverse(&m).unwrap();
    /// // 3 * 5 = 15 = 1 (mod 7)
    /// assert_eq!(inv, BigNumber::from_i64(5));
    /// // -1 = 6 (mod 7), and 6 * 6 = 36 = 1 (mod 7)
    /// assert_eq!(BigNumber::from_i64(-1).mod_inverse(&m), Some(BigNumber::from_i64(6)));
    /// assert_eq!(a.mod_inverse(&BigNumber::from_i64(-7)), None);
    /// ```
    #[must_use]
    pub fn mod_inverse(&self, modulus: &Self) -> Option<Self> {
        if !modulus.is_positive() {
            return None;
        }

        // Extended Euclidean algorithm over the operand reduced into
        // [0, modulus), so every remainder is non-negative and the last
        // non-zero one is the gcd itself, never its negation.
        // The first pair is only read, so it is lent: the operand where it
        // lies already in range, and the modulus.
        let mut old_r = match self.reduced_into(modulus) {
            Cow::Borrowed(value) => Cow::Borrowed(&value.inner),
            Cow::Owned(value) => Cow::Owned(value.inner),
        };
        let mut r = Cow::Borrowed(&modulus.inner);
        let mut old_s = engine::one();
        let mut s = engine::zero();

        while !engine::is_zero(&r) {
            // each pair steps with no copy: the old value is read for the
            // difference, then the current one takes its place
            let quotient = engine::div(&old_r, &r);
            let next_r = engine::sub_owned_rhs(&old_r, engine::mul(&quotient, &r));
            old_r = std::mem::replace(&mut r, Cow::Owned(next_r));

            let next_s = engine::sub_owned_rhs(&old_s, engine::mul(&quotient, &s));
            old_s = std::mem::replace(&mut s, next_s);
        }

        // gcd must be 1 for inverse to exist
        if *old_r != engine::one() {
            return None;
        }

        // The coefficient is in (-modulus, modulus) (0 modulo one): one
        // correction takes it into [0, modulus).
        let result = if engine::is_negative(&old_s) {
            engine::add_owned(old_s, &modulus.inner)
        } else {
            old_s
        };

        Some(Self { inner: result })
    }

    /// Computes modular exponentiation: self^exp mod |modulus|.
    ///
    /// The answer is the residue in `[0, |modulus|)` for a base and a modulus
    /// of either sign: the sign of the modulus is ignored, as Go's
    /// `big.Int.Exp` ignores it, so a modulus of one or minus one answers `0`,
    /// even for a zero exponent. (The TypeScript SDK's reduction context
    /// refuses a modulus below two and a negative base; this function answers
    /// those instead of refusing them.)
    ///
    /// # Panics
    ///
    /// Panics if modulus is zero or exp is negative.
    #[must_use]
    pub fn mod_pow(&self, exp: &Self, modulus: &Self) -> Self {
        assert!(!modulus.is_zero(), "Modulus cannot be zero");
        assert!(!exp.is_negative(), "Exponent cannot be negative");

        // Both operands non-negative, so every engine answers in [0, |m|).
        let modulus = if modulus.is_negative() {
            Cow::Owned(modulus.abs())
        } else {
            Cow::Borrowed(modulus)
        };
        if exp.is_zero() {
            return Self::one().modulo(&modulus);
        }
        let base = self.reduced_into(&modulus);
        Self {
            inner: engine::modpow(&base.inner, &exp.inner, &modulus.inner),
        }
    }

    /// `self` in `[0, modulus)` for a positive `modulus`: borrowed when it is
    /// there already (no allocation), else its residue.
    fn reduced_into(&self, modulus: &Self) -> Cow<'_, Self> {
        if self.is_negative() || self >= modulus {
            Cow::Owned(self.modulo(modulus))
        } else {
            Cow::Borrowed(self)
        }
    }

    /// Computes the GCD of self and other.
    #[must_use]
    pub fn gcd(&self, other: &Self) -> Self {
        Self {
            inner: engine::gcd(&self.inner, &other.inner),
        }
    }

    // ========================================================================
    // Curve Constants
    // ========================================================================

    /// Returns the secp256k1 curve order (n).
    ///
    /// This is the order of the generator point G on the secp256k1 curve.
    /// All private keys must be in the range [1, n-1].
    #[must_use]
    pub fn secp256k1_order() -> Self {
        // 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        Self::from_bytes_be(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ])
    }

    /// Returns the secp256k1 field prime (p).
    ///
    /// This is the prime that defines the finite field for secp256k1.
    #[must_use]
    pub fn secp256k1_prime() -> Self {
        // 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
        Self::from_bytes_be(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
            0xff, 0xff, 0xfc, 0x2f,
        ])
    }

    // ========================================================================
    // Conversion to primitive types
    // ========================================================================

    /// Converts to i64 if the value fits.
    ///
    /// Returns None if the value is too large or too small.
    #[must_use]
    pub fn to_i64(&self) -> Option<i64> {
        engine::to_i64(&self.inner)
    }

    /// Converts to u64 if the value fits and is non-negative.
    ///
    /// Returns None if the value is negative or too large.
    #[must_use]
    pub fn to_u64(&self) -> Option<u64> {
        engine::to_u64(&self.inner)
    }
}

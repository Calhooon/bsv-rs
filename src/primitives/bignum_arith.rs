//! `BigNumber`'s arithmetic, comparisons, bits, modular arithmetic, constants and conversions.

use super::BigNumber;
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};
use std::cmp::Ordering;

impl BigNumber {
    // ========================================================================
    // Arithmetic Operations
    // ========================================================================

    /// Adds two `BigNumber`s and returns a new `BigNumber`.
    #[must_use]
    pub fn add(&self, other: &BigNumber) -> BigNumber {
        Self {
            inner: &self.inner + &other.inner,
        }
    }

    /// Subtracts other from self and returns a new `BigNumber`.
    #[must_use]
    pub fn sub(&self, other: &BigNumber) -> BigNumber {
        Self {
            inner: &self.inner - &other.inner,
        }
    }

    /// `self * 2^bits`: a left shift of the magnitude, the sign kept (the
    /// reference's `bint::operator<<=`, OpenSSL `BN_lshift`).
    #[must_use]
    pub fn shl_bits(&self, bits: u64) -> BigNumber {
        Self {
            inner: &self.inner << bits,
        }
    }

    /// A right shift of the MAGNITUDE by `bits`, the sign kept: a shift toward
    /// zero (the reference's `bint::operator>>=`, OpenSSL `BN_rshift`), not the
    /// floor shift of a two's-complement integer: `-7 >> 1` is `-3` here.
    #[must_use]
    pub fn shr_bits_toward_zero(&self, bits: u64) -> BigNumber {
        let (sign, magnitude) = self.inner.clone().into_parts();
        Self {
            inner: BigInt::from_biguint(sign, magnitude >> bits),
        }
    }

    /// Multiplies two `BigNumber`s and returns a new `BigNumber`.
    #[must_use]
    pub fn mul(&self, other: &BigNumber) -> BigNumber {
        Self {
            inner: &self.inner * &other.inner,
        }
    }

    /// Divides self by other and returns the quotient (truncated toward zero).
    ///
    /// # Panics
    ///
    /// Panics if `other` is zero.
    #[must_use]
    pub fn div(&self, other: &BigNumber) -> BigNumber {
        assert!(!other.is_zero(), "Division by zero");
        Self {
            inner: &self.inner / &other.inner,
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
    pub fn modulo(&self, other: &BigNumber) -> BigNumber {
        assert!(!other.is_zero(), "Division by zero");

        let result = &self.inner % &other.inner;

        // Ensure positive result for negative dividends
        if result.is_negative() {
            Self {
                inner: result + BigInt::from(other.inner.magnitude().clone()),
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
    pub fn mod_floor(&self, other: &BigNumber) -> BigNumber {
        assert!(!other.is_zero(), "Division by zero");
        Self {
            inner: &self.inner % &other.inner,
        }
    }

    /// Returns the negation of this `BigNumber`.
    #[must_use]
    pub fn neg(&self) -> BigNumber {
        Self {
            inner: -&self.inner,
        }
    }

    /// Returns the absolute value of this `BigNumber`.
    #[must_use]
    pub fn abs(&self) -> BigNumber {
        Self {
            inner: self.inner.abs(),
        }
    }

    /// Raises self to the power of exp.
    ///
    /// # Panics
    ///
    /// Panics if exp is negative.
    #[must_use]
    pub fn pow(&self, exp: u32) -> BigNumber {
        Self {
            inner: self.inner.pow(exp),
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
    pub fn compare(&self, other: &BigNumber) -> Ordering {
        self.inner.cmp(&other.inner)
    }

    /// Returns true if this `BigNumber` is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.inner.is_zero()
    }

    /// Returns true if this `BigNumber` is negative.
    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.inner.is_negative()
    }

    /// Returns true if this `BigNumber` is positive (greater than zero).
    #[must_use]
    pub fn is_positive(&self) -> bool {
        self.inner.is_positive()
    }

    /// Returns true if this `BigNumber` is odd.
    #[must_use]
    pub fn is_odd(&self) -> bool {
        !self.inner.is_even()
    }

    /// Returns true if this `BigNumber` is even.
    #[must_use]
    pub fn is_even(&self) -> bool {
        self.inner.is_even()
    }

    // ========================================================================
    // Bit Operations
    // ========================================================================

    /// Returns the number of bits required to represent this number.
    ///
    /// Returns 0 for zero.
    #[must_use]
    pub fn bit_length(&self) -> usize {
        crate::primitives::saturating_usize(self.inner.bits())
    }

    /// Returns the number of bytes required to represent this number.
    ///
    /// Returns 0 for zero.
    #[must_use]
    pub fn byte_length(&self) -> usize {
        if self.is_zero() {
            return 0;
        }
        self.bit_length().div_ceil(8)
    }

    // ========================================================================
    // Modular Arithmetic
    // ========================================================================

    /// Computes the modular inverse: self^(-1) mod modulus.
    ///
    /// Returns None if the inverse does not exist (i.e., gcd(self, modulus) != 1).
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
    /// ```
    #[must_use]
    pub fn mod_inverse(&self, modulus: &BigNumber) -> Option<BigNumber> {
        if modulus.is_zero() {
            return None;
        }

        // Extended Euclidean algorithm
        let mut old_r = self.inner.clone();
        let mut r = modulus.inner.clone();
        let mut old_s = BigInt::one();
        let mut s = BigInt::zero();

        while !r.is_zero() {
            let quotient = &old_r / &r;
            let temp_r = r.clone();
            r = &old_r - &quotient * &r;
            old_r = temp_r;

            let temp_s = s.clone();
            s = &old_s - &quotient * &s;
            old_s = temp_s;
        }

        // gcd must be 1 for inverse to exist
        if old_r != BigInt::one() && old_r != -BigInt::one() {
            return None;
        }

        // Ensure positive result
        let result = if old_s.is_negative() {
            old_s + &modulus.inner
        } else {
            old_s
        };

        Some(Self { inner: result })
    }

    /// Computes modular exponentiation: self^exp mod modulus.
    ///
    /// Uses the square-and-multiply algorithm.
    ///
    /// # Panics
    ///
    /// Panics if modulus is zero or exp is negative.
    #[must_use]
    pub fn mod_pow(&self, exp: &BigNumber, modulus: &BigNumber) -> BigNumber {
        assert!(!modulus.is_zero(), "Modulus cannot be zero");
        assert!(!exp.is_negative(), "Exponent cannot be negative");

        if exp.is_zero() {
            return BigNumber::one();
        }

        let result = self.inner.modpow(&exp.inner, &modulus.inner);

        // Ensure non-negative result
        if result.is_negative() {
            Self {
                inner: result + &modulus.inner,
            }
        } else {
            Self { inner: result }
        }
    }

    /// Computes the GCD of self and other.
    #[must_use]
    pub fn gcd(&self, other: &BigNumber) -> BigNumber {
        use num_integer::Integer;
        Self {
            inner: self.inner.gcd(&other.inner),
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
    pub fn secp256k1_order() -> BigNumber {
        // 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        BigNumber::from_bytes_be(&[
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ])
    }

    /// Returns the secp256k1 field prime (p).
    ///
    /// This is the prime that defines the finite field for secp256k1.
    #[must_use]
    pub fn secp256k1_prime() -> BigNumber {
        // 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
        BigNumber::from_bytes_be(&[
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
        self.inner.to_i64()
    }

    /// Converts to u64 if the value fits and is non-negative.
    ///
    /// Returns None if the value is negative or too large.
    #[must_use]
    pub fn to_u64(&self) -> Option<u64> {
        self.inner.to_u64()
    }
}

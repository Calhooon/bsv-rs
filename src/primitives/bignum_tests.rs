//! The unit tests of `BigNumber`: each method and trait, one test or more apiece.
#![cfg(test)]

use super::*;

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ========================================================================
    // Construction Tests
    // ========================================================================

    #[test]
    fn test_zero_and_one() {
        assert_eq!(BigNumber::zero().to_hex(), "0");
        assert_eq!(BigNumber::one().to_hex(), "1");
        assert!(BigNumber::zero().is_zero());
        assert!(!BigNumber::one().is_zero());
    }

    #[test]
    fn test_from_i64() {
        assert_eq!(BigNumber::from_i64(0).to_hex(), "0");
        assert_eq!(BigNumber::from_i64(255).to_hex(), "ff");
        assert!(BigNumber::from_i64(-1).is_negative());
        assert!(!BigNumber::from_i64(1).is_negative());
    }

    #[test]
    fn test_from_u64() {
        assert_eq!(BigNumber::from_u64(0).to_hex(), "0");
        assert_eq!(BigNumber::from_u64(0xdead_beef).to_hex(), "deadbeef");
    }

    // ========================================================================
    // Hex Parsing Tests
    // ========================================================================

    #[test]
    fn test_from_hex_basic() {
        let n = BigNumber::from_hex("deadbeef").unwrap();
        assert_eq!(n.to_hex(), "deadbeef");

        let n = BigNumber::from_hex("0xDEADBEEF").unwrap();
        assert_eq!(n.to_hex(), "deadbeef");

        let n = BigNumber::from_hex("0").unwrap();
        assert!(n.is_zero());
    }

    #[test]
    fn test_from_hex_with_prefix() {
        let n1 = BigNumber::from_hex("0xff").unwrap();
        let n2 = BigNumber::from_hex("0XFF").unwrap();
        let n3 = BigNumber::from_hex("ff").unwrap();
        assert_eq!(n1, n2);
        assert_eq!(n2, n3);
    }

    #[test]
    fn test_from_hex_negative() {
        let n = BigNumber::from_hex("-ff").unwrap();
        assert!(n.is_negative());
        assert_eq!(n.abs().to_hex(), "ff");
    }

    #[test]
    fn test_from_hex_empty() {
        let n = BigNumber::from_hex("").unwrap();
        assert!(n.is_zero());
    }

    #[test]
    fn test_from_hex_invalid() {
        assert!(BigNumber::from_hex("gg").is_err());
        assert!(BigNumber::from_hex("xyz").is_err());
    }

    // ========================================================================
    // Decimal String Tests
    // ========================================================================

    #[test]
    fn test_from_dec_str() {
        let n = BigNumber::from_dec_str("12345").unwrap();
        assert_eq!(n.to_dec_string(), "12345");

        let n = BigNumber::from_dec_str("-12345").unwrap();
        assert_eq!(n.to_dec_string(), "-12345");
    }

    // ========================================================================
    // Byte Serialization Tests
    // ========================================================================

    #[test]
    fn test_from_bytes_be() {
        let n = BigNumber::from_bytes_be(&[0x12, 0x34]);
        assert_eq!(n.to_hex(), "1234");

        let n = BigNumber::from_bytes_be(&[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(n, BigNumber::one());

        let z = BigNumber::from_bytes_be(&[]);
        assert!(z.is_zero());
    }

    #[test]
    fn test_from_bytes_le() {
        let n = BigNumber::from_bytes_le(&[0x34, 0x12]);
        assert_eq!(n.to_hex(), "1234");
    }

    #[test]
    fn test_to_bytes_be() {
        let n = BigNumber::from_hex("1234").unwrap();
        assert_eq!(n.to_bytes_be(4), vec![0x00, 0x00, 0x12, 0x34]);

        let n = BigNumber::from_hex("0").unwrap();
        assert_eq!(n.to_bytes_be(4), vec![0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn test_to_bytes_le() {
        let n = BigNumber::from_hex("1234").unwrap();
        assert_eq!(n.to_bytes_le(4), vec![0x34, 0x12, 0x00, 0x00]);
    }

    #[test]
    fn test_to_bytes_be_min() {
        let n = BigNumber::from_hex("1234").unwrap();
        assert_eq!(n.to_bytes_be_min(), vec![0x12, 0x34]);

        let z = BigNumber::zero();
        assert_eq!(z.to_bytes_be_min(), Vec::<u8>::new());
    }

    #[test]
    #[should_panic(expected = "BigNumber requires")]
    fn test_to_bytes_be_overflow() {
        let n = BigNumber::from_hex("123456").unwrap();
        let _ = n.to_bytes_be(2); // Should panic
    }

    /// `to_bytes_be_checked` pads the minimal magnitude to `len`, or answers
    /// `None` when the magnitude does not fit, where `to_bytes_be` would panic
    /// (#1605, #134). A negative value frames to its magnitude, as `to_bytes_be`
    /// does. The oracle strips leading zeros and left-pads, sharing no code with
    /// the method.
    #[test]
    fn to_bytes_be_checked_matches_a_byte_oracle_at_the_bounds_1605() {
        let samples: [&[u8]; 8] = [
            &[0x12, 0x34],
            &[0xff; 32],
            &[0xff; 33],
            &[0x00; 8],
            &[0x01, 0x00, 0x00],
            // Distinct bytes crossing the `u64` digit boundary, so the frame's
            // byte order is read at nine and seventeen bytes (#1605).
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09],
            &[
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
                0xff, 0x01, 0x02,
            ],
            &[0x01],
        ];
        for raw in samples {
            let n = BigNumber::from_bytes_be(raw);
            let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
            let minimal = &raw[first..];
            for len in [0usize, 1, 2, 9, 17, 31, 32, 33] {
                let expected = if minimal.len() > len {
                    None
                } else {
                    let mut v = vec![0u8; len];
                    v[len - minimal.len()..].copy_from_slice(minimal);
                    Some(v)
                };
                assert_eq!(n.to_bytes_be_checked(len), expected, "{raw:?} len {len}");
            }
        }
        let neg = BigNumber::from_i64(-1);
        assert_eq!(neg.to_bytes_be_checked(32), Some(neg.to_bytes_be(32)));
        assert_eq!(neg.to_bytes_be_checked(1), Some(vec![1]));
    }

    /// The fallible magnitude door answers zero as no bytes under either
    /// number engine, as `to_bytes_be_min` does, so `to_bytes_be_checked` is
    /// one function under both builds with no comparison of its own at zero
    /// (#1605). A non-zero magnitude is its minimal big-endian bytes.
    #[test]
    fn the_magnitude_door_answers_zero_as_no_bytes_under_either_engine_1605() {
        let zero = BigNumber::zero();
        assert_eq!(
            engine::try_magnitude_bytes_be(&zero.inner),
            Some(Vec::new())
        );
        assert_eq!(zero.to_bytes_be_checked(0), Some(Vec::new()));
        assert_eq!(zero.to_bytes_be_checked(3), Some(vec![0, 0, 0]));
        let n = BigNumber::from_hex("1234").unwrap();
        assert_eq!(
            engine::try_magnitude_bytes_be(&n.inner),
            Some(vec![0x12, 0x34])
        );
        // The infallible writer keeps its own answer at zero under each engine.
        assert_eq!(zero.to_bytes_be(2), vec![0, 0]);
    }

    /// `to_bytes_be_checked` answers `None` for a `len` the allocator cannot
    /// hold, where `to_bytes_be`'s `vec![0u8; len]` makes the capacity-overflow
    /// panic: the converter's whole promise is a refusal, never a panic and
    /// never an abort, for every `len`. The code before this change panics on
    /// these lengths (#1605, #134).
    #[test]
    fn to_bytes_be_checked_refuses_a_length_past_the_allocator_1605() {
        let five = BigNumber::from_i64(5);
        assert_eq!(five.to_bytes_be_checked(usize::MAX), None);
        // One length just past what a `Vec`'s capacity arithmetic holds
        // (`isize::MAX` bytes): `vec![0u8; len]` overflows there.
        assert_eq!(five.to_bytes_be_checked((isize::MAX as usize) + 1), None);
        // Zero takes the same refusal: a frame it cannot allocate is `None`,
        // not an all-zero abort.
        assert_eq!(BigNumber::zero().to_bytes_be_checked(usize::MAX), None);
    }

    /// `to_bytes_be_checked` takes every allocation on its path through a
    /// fallible reservation: the frame with `try_reserve_exact`, the magnitude
    /// through `engine::try_magnitude_bytes_be`, which reserves its own buffer
    /// fallibly too, so a length the allocator cannot hold is a refusal and no
    /// allocation on this path can abort (#1605, #134). The two reservations are
    /// read apart, the frame in `bignum.rs` and the magnitude's buffer in the
    /// number engine, and neither names the infallible base writer `to_bytes_be`
    /// or a `vec!`. The code before this change framed the magnitude through
    /// `to_bytes_be`, whose `vec![0u8; len]` and magnitude buffer allocate
    /// infallibly, so this read of the two doors goes red on it. A length the
    /// allocator cannot give is observed as `None` by
    /// `to_bytes_be_checked_refuses_a_length_past_the_allocator_1605`; a frame
    /// the allocator grants but a magnitude buffer it then refuses is not a
    /// state a value of a constructible magnitude can reach on this host, so the
    /// magnitude buffer's fallibility is read at its source here.
    #[test]
    fn to_bytes_be_checked_takes_every_allocation_fallibly_1605() {
        // The frame door, in `bignum.rs`.
        let bignum = include_str!("bignum.rs");
        let start = bignum
            .find("pub(crate) fn to_bytes_be_checked")
            .expect("the checked convert-out door");
        let rest = &bignum[start..];
        let frame: String = rest[..rest.find("\n    }\n").expect("the frame door's end")]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            frame.contains("try_reserve_exact"),
            "the frame is reserved fallibly"
        );
        assert!(
            frame.contains("engine::try_magnitude_bytes_be"),
            "the magnitude is read through the fallible engine door"
        );
        for infallible in [
            "to_bytes_be(",
            "vec!",
            "engine::magnitude_bytes(",
            "to_vec(",
        ] {
            assert!(
                !frame.contains(infallible),
                "the frame door takes the infallible allocation `{infallible}`"
            );
        }

        // The magnitude's buffer, in the number engine.
        let engine = include_str!("bignum_engine.rs");
        let estart = engine
            .find("pub(crate) fn try_magnitude_bytes_be")
            .expect("the magnitude door");
        let erest = &engine[estart..];
        let buffer: String = erest[..erest.find("\n}\n").expect("the magnitude door's end")]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            buffer.contains("try_reserve_exact"),
            "the magnitude's buffer is reserved fallibly"
        );
        assert!(
            !buffer.contains("vec!"),
            "the magnitude's buffer takes an infallible allocation"
        );
    }

    /// The three readers that turn a magnitude's bit count into a byte count
    /// route through the one `saturating_byte_count` helper
    /// (`src/primitives/narrow.rs`), which divides to bytes before it narrows to
    /// the platform's index, so a magnitude past a narrow index's reach never
    /// reads one byte short (#1605, #1197). `to_bytes_be_checked`'s guard,
    /// `BigNumber::byte_length` and the interpreter number's `byte_length` read
    /// that helper; none narrows the bit count to the index and then divides it
    /// by hand. The two `byte_length` methods read `bit_length().div_ceil(8)`
    /// before this change, narrowing first; reverting any of the three off the
    /// helper goes red here. The helper's own width-seam is read at a 32-bit
    /// index by `the_byte_count_divides_before_it_narrows_1605`.
    #[test]
    fn the_byte_length_doors_divide_before_they_narrow_1605() {
        let doors = [
            (
                "src/primitives/bignum.rs",
                include_str!("bignum.rs"),
                "saturating_byte_count(engine::bits",
            ),
            (
                "src/primitives/bignum_arith.rs",
                include_str!("bignum_arith.rs"),
                "saturating_byte_count(engine::bits",
            ),
            (
                "src/primitives/number/mod.rs",
                include_str!("number/mod.rs"),
                "saturating_byte_count(self.bits())",
            ),
        ];
        for (name, src, routes_through) in doors {
            let code: String = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                !code.contains("bit_length().div_ceil(8)"),
                "{name} narrows the bit count to the index and then divides it by hand"
            );
            assert!(
                src.contains(routes_through),
                "{name} no longer reads the width-seam helper"
            );
        }
    }

    // ========================================================================
    // Arithmetic Tests
    // ========================================================================

    #[test]
    fn test_add() {
        let a = BigNumber::from_i64(10);
        let b = BigNumber::from_i64(20);
        assert_eq!(a.add(&b), BigNumber::from_i64(30));

        let a = BigNumber::from_i64(-10);
        let b = BigNumber::from_i64(20);
        assert_eq!(a.add(&b), BigNumber::from_i64(10));
    }

    #[test]
    fn test_sub() {
        let a = BigNumber::from_i64(30);
        let b = BigNumber::from_i64(10);
        assert_eq!(a.sub(&b), BigNumber::from_i64(20));

        let a = BigNumber::from_i64(10);
        let b = BigNumber::from_i64(30);
        assert_eq!(a.sub(&b), BigNumber::from_i64(-20));
    }

    #[test]
    fn test_mul() {
        let a = BigNumber::from_i64(6);
        let b = BigNumber::from_i64(7);
        assert_eq!(a.mul(&b), BigNumber::from_i64(42));

        let a = BigNumber::from_i64(-6);
        let b = BigNumber::from_i64(7);
        assert_eq!(a.mul(&b), BigNumber::from_i64(-42));
    }

    #[test]
    fn test_div() {
        let a = BigNumber::from_i64(42);
        let b = BigNumber::from_i64(7);
        assert_eq!(a.div(&b), BigNumber::from_i64(6));

        let a = BigNumber::from_i64(43);
        let b = BigNumber::from_i64(7);
        assert_eq!(a.div(&b), BigNumber::from_i64(6)); // Truncated
    }

    #[test]
    fn test_modulo_positive() {
        let a = BigNumber::from_i64(10);
        let b = BigNumber::from_i64(3);
        assert_eq!(a.modulo(&b), BigNumber::from_i64(1));
    }

    #[test]
    fn test_modulo_negative() {
        // Negative number modulo should give positive result
        let neg = BigNumber::from_i64(-10);
        let b = BigNumber::from_i64(3);
        // -10 mod 3 = 2 (not -1!)
        assert_eq!(neg.modulo(&b), BigNumber::from_i64(2));
    }

    #[test]
    fn test_mod_floor() {
        // mod_floor preserves sign like JavaScript %
        let neg = BigNumber::from_i64(-10);
        let b = BigNumber::from_i64(3);
        assert_eq!(neg.mod_floor(&b), BigNumber::from_i64(-1));
    }

    // ========================================================================
    // Comparison Tests
    // ========================================================================

    #[test]
    fn test_cmp() {
        let a = BigNumber::from_i64(10);
        let b = BigNumber::from_i64(20);
        let c = BigNumber::from_i64(10);

        assert_eq!(a.compare(&b), Ordering::Less);
        assert_eq!(b.compare(&a), Ordering::Greater);
        assert_eq!(a.compare(&c), Ordering::Equal);
    }

    #[test]
    fn test_is_zero() {
        assert!(BigNumber::zero().is_zero());
        assert!(BigNumber::from_hex("0").unwrap().is_zero());
        assert!(!BigNumber::one().is_zero());
    }

    #[test]
    fn test_is_negative_positive() {
        assert!(BigNumber::from_i64(-1).is_negative());
        assert!(!BigNumber::from_i64(0).is_negative());
        assert!(!BigNumber::from_i64(1).is_negative());

        assert!(!BigNumber::from_i64(-1).is_positive());
        assert!(!BigNumber::from_i64(0).is_positive());
        assert!(BigNumber::from_i64(1).is_positive());
    }

    #[test]
    fn test_is_odd_even() {
        assert!(BigNumber::from_i64(0).is_even());
        assert!(!BigNumber::from_i64(0).is_odd());
        assert!(BigNumber::from_i64(1).is_odd());
        assert!(!BigNumber::from_i64(1).is_even());
        assert!(BigNumber::from_i64(2).is_even());
        assert!(BigNumber::from_i64(-1).is_odd());
        assert!(BigNumber::from_i64(-2).is_even());
    }

    // ========================================================================
    // Bit Operations Tests
    // ========================================================================

    #[test]
    fn test_bit_length() {
        assert_eq!(BigNumber::from_i64(0).bit_length(), 0);
        assert_eq!(BigNumber::from_i64(1).bit_length(), 1);
        assert_eq!(BigNumber::from_i64(2).bit_length(), 2);
        assert_eq!(BigNumber::from_i64(3).bit_length(), 2);
        assert_eq!(BigNumber::from_i64(4).bit_length(), 3);
        assert_eq!(BigNumber::from_i64(255).bit_length(), 8);
        assert_eq!(BigNumber::from_i64(256).bit_length(), 9);
    }

    #[test]
    fn test_byte_length() {
        assert_eq!(BigNumber::from_i64(0).byte_length(), 0);
        assert_eq!(BigNumber::from_i64(1).byte_length(), 1);
        assert_eq!(BigNumber::from_i64(255).byte_length(), 1);
        assert_eq!(BigNumber::from_i64(256).byte_length(), 2);
        assert_eq!(BigNumber::from_i64(0x0012_3456).byte_length(), 3);
    }

    // ========================================================================
    // Modular Arithmetic Tests
    // ========================================================================

    #[test]
    fn test_mod_inverse() {
        let a = BigNumber::from_i64(3);
        let m = BigNumber::from_i64(7);
        let inv = a.mod_inverse(&m).unwrap();
        // 3 * 5 = 15 = 1 (mod 7)
        assert_eq!(inv, BigNumber::from_i64(5));

        // Verify: a * inv mod m = 1
        let product = a.mul(&inv).modulo(&m);
        assert_eq!(product, BigNumber::one());
    }

    #[test]
    fn test_mod_inverse_none() {
        let a = BigNumber::from_i64(4);
        let m = BigNumber::from_i64(8);
        // gcd(4, 8) = 4 != 1, so no inverse exists
        assert!(a.mod_inverse(&m).is_none());
    }

    #[test]
    fn test_mod_pow() {
        let base = BigNumber::from_i64(2);
        let exp = BigNumber::from_i64(10);
        let modulus = BigNumber::from_i64(1000);
        let result = base.mod_pow(&exp, &modulus);
        // 2^10 = 1024 mod 1000 = 24
        assert_eq!(result, BigNumber::from_i64(24));
    }

    #[test]
    fn test_gcd() {
        assert_eq!(
            BigNumber::from_i64(18).gcd(&BigNumber::from_i64(12)),
            BigNumber::from_i64(6)
        );
        assert_eq!(
            BigNumber::from_i64(17).gcd(&BigNumber::from_i64(13)),
            BigNumber::from_i64(1)
        );
    }

    // ========================================================================
    // Key Derivation Simulation Tests
    // ========================================================================

    #[test]
    fn test_key_derivation_pattern() {
        // Simulate the key derivation math
        let priv_key =
            BigNumber::from_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .unwrap();
        let hmac_value =
            BigNumber::from_hex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
                .unwrap();
        let order = BigNumber::secp256k1_order();

        let new_key = priv_key.add(&hmac_value).modulo(&order);

        // Result should be 32 bytes when serialized
        let bytes = new_key.to_bytes_be(32);
        assert_eq!(bytes.len(), 32);

        // The result should be less than the order
        assert_eq!(new_key.compare(&order), Ordering::Less);
    }

    #[test]
    fn test_256_bit_numbers() {
        // Large number (256-bit)
        let large =
            BigNumber::from_hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                .unwrap();
        assert_eq!(large.byte_length(), 32);
        assert_eq!(large.bit_length(), 256);
    }

    // ========================================================================
    // Curve Constants Tests
    // ========================================================================

    #[test]
    fn test_secp256k1_order() {
        let n = BigNumber::secp256k1_order();
        assert_eq!(n.byte_length(), 32);
        assert_eq!(
            n.to_hex(),
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        );
    }

    #[test]
    fn test_secp256k1_prime() {
        let p = BigNumber::secp256k1_prime();
        assert_eq!(p.byte_length(), 32);
        assert_eq!(
            p.to_hex(),
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"
        );
    }

    // ========================================================================
    // Edge Cases Tests
    // ========================================================================

    #[test]
    fn test_leading_zeros_in_input() {
        let n = BigNumber::from_bytes_be(&[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(n, BigNumber::one());
    }

    #[test]
    fn test_zero_from_empty_bytes() {
        let z = BigNumber::from_bytes_be(&[]);
        assert!(z.is_zero());
    }

    #[test]
    fn test_conversion_to_i64() {
        let n = BigNumber::from_i64(12345);
        assert_eq!(n.to_i64(), Some(12345));

        let large = BigNumber::from_hex("ffffffffffffffffffffffffffffffff").unwrap();
        assert_eq!(large.to_i64(), None);
    }

    #[test]
    fn test_display_debug() {
        let n = BigNumber::from_hex("deadbeef").unwrap();
        assert_eq!(format!("{n}"), "3735928559");
        assert_eq!(format!("{n:?}"), "BigNumber(deadbeef)");
    }

    #[test]
    fn test_from_traits() {
        let a: BigNumber = 42i64.into();
        let b: BigNumber = 42u64.into();
        let c: BigNumber = 42i32.into();
        let d: BigNumber = 42u32.into();
        assert_eq!(a, b);
        assert_eq!(b, c);
        assert_eq!(c, d);
    }

    #[test]
    fn test_ord_trait() {
        let a = BigNumber::from_i64(10);
        let b = BigNumber::from_i64(20);
        assert!(a < b);
        assert!(b > a);
        assert!(a <= a);
        assert!(a >= a);
    }

    /// The value moved out as a `BigInt` is the value held, for numbers on
    /// both sides of the 128-bit range (under the unstable `a8-numbers` the
    /// two internal forms), negative ones included.
    #[test]
    #[cfg(feature = "script")]
    fn the_value_moved_out_as_a_bigint_is_the_value_held() {
        use num_bigint::BigInt;
        use std::str::FromStr;
        for text in [
            "0",
            "1",
            "-1",
            "255",
            "-9223372036854775808",
            "18446744073709551615",
            "170141183460469231731687303715884105727",
            "-170141183460469231731687303715884105727",
            "170141183460469231731687303715884105728",
            "-170141183460469231731687303715884105728",
            "1606938044258990275541962092341162602522202993782792835301376",
        ] {
            let expected = BigInt::from_str(text).unwrap();
            let from_text = BigNumber::from_dec_str(text).unwrap();
            assert_eq!(
                from_text.into_bigint(),
                expected,
                "{text} read from its text"
            );
            let from_big = BigNumber::from_bigint(expected.clone());
            assert_eq!(
                from_big.into_bigint(),
                expected,
                "{text} built from a BigInt"
            );
        }
    }
}

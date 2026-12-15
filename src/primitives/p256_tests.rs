//! The unit tests of `p256.rs`: the P-256 keys, signing and verification, the DER and compact signature forms, low-S and the convenience functions.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    /// The P-256 curve order, for the low-S oracle below.
    /// n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    fn curve_order() -> [u8; 32] {
        [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ]
    }

    /// Subtract two 256-bit numbers: a - b (assuming a >= b), the arithmetic
    /// `to_low_s` computed by hand before it read the signature type's own
    /// normalization; kept here as the oracle the property test compares with.
    fn subtract_mod_n(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut result = [0u8; 32];
        let mut borrow: i16 = 0;

        for i in (0..32).rev() {
            let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
            if diff < 0 {
                result[i] = u8::try_from(diff + 256).unwrap_or(u8::MAX);
                borrow = 1;
            } else {
                result[i] = u8::try_from(diff).unwrap_or(u8::MAX);
                borrow = 0;
            }
        }

        result
    }

    /// The low-S form of `sig` written out by hand: the signature as it is when
    /// S <= n/2, else the same R with S' = n - S.
    fn low_s_by_hand(sig: &P256Signature) -> P256Signature {
        if sig.is_low_s() {
            return sig.clone();
        }
        let new_s = subtract_mod_n(&curve_order(), &sig.s());
        P256Signature::new(sig.r(), new_s).unwrap()
    }

    // Known P-256 test vectors from the TypeScript tests
    // 2G uncompressed
    const TWO_G: &str = "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1";
    // 3G uncompressed
    const THREE_G: &str = "045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032";

    #[test]
    fn test_private_key_random() {
        let key1 = P256PrivateKey::random();
        let key2 = P256PrivateKey::random();
        assert_ne!(key1.to_bytes(), key2.to_bytes());
    }

    #[test]
    fn test_private_key_from_bytes_roundtrip() {
        let key = P256PrivateKey::random();
        let bytes = key.to_bytes();
        let key2 = P256PrivateKey::from_bytes(&bytes).unwrap();
        assert_eq!(key.to_bytes(), key2.to_bytes());
    }

    #[test]
    fn test_private_key_from_hex_roundtrip() {
        let key = P256PrivateKey::random();
        let hex = key.to_hex();
        let key2 = P256PrivateKey::from_hex(&hex).unwrap();
        assert_eq!(key.to_bytes(), key2.to_bytes());
    }

    #[test]
    fn test_private_key_from_bytes_invalid_length() {
        assert!(P256PrivateKey::from_bytes(&[0u8; 31]).is_err());
        assert!(P256PrivateKey::from_bytes(&[0u8; 33]).is_err());
    }

    #[test]
    fn test_public_key_generation_on_curve() {
        let key = P256PrivateKey::random();
        let pubkey = key.public_key();

        // Verify round-trip
        let compressed = pubkey.to_compressed();
        let recovered = P256PublicKey::from_bytes(&compressed).unwrap();
        assert_eq!(pubkey.to_hex(), recovered.to_hex());

        let uncompressed = pubkey.to_uncompressed();
        let recovered2 = P256PublicKey::from_bytes(&uncompressed).unwrap();
        assert_eq!(pubkey.to_hex(), recovered2.to_hex());
    }

    #[test]
    fn test_public_key_known_points() {
        // Test that scalar multiplication by 2 and 3 gives known points
        // We need to derive these by signing and checking coordinates
        // For now, just verify that the constant test vectors parse correctly
        let two_g = P256PublicKey::from_hex(TWO_G).unwrap();
        let three_g = P256PublicKey::from_hex(THREE_G).unwrap();

        assert_eq!(two_g.to_hex_uncompressed().to_lowercase(), TWO_G);
        assert_eq!(three_g.to_hex_uncompressed().to_lowercase(), THREE_G);
    }

    #[test]
    fn test_public_key_invalid_encoding() {
        // Bad prefix
        assert!(P256PublicKey::from_hex("05abcdef").is_err());
        // Too short
        assert!(P256PublicKey::from_hex("02").is_err());
        // Empty
        assert!(P256PublicKey::from_hex("").is_err());
    }

    #[test]
    fn test_sign_and_verify_roundtrip() {
        let priv_key = P256PrivateKey::from_hex(&"1".repeat(64)).unwrap();
        let pub_key = priv_key.public_key();
        let message = b"p256 check";

        let signature = priv_key.sign(message);

        // Low-S enforced
        assert!(signature.is_low_s());

        // Verify succeeds
        assert!(pub_key.verify(message, &signature));

        // Wrong message fails
        assert!(!pub_key.verify(b"different", &signature));
    }

    #[test]
    fn test_sign_deterministic() {
        let priv_key = P256PrivateKey::from_hex(&"2".repeat(64)).unwrap();
        let pub_key = priv_key.public_key();
        let message = b"deterministic nonce";

        let sig1 = priv_key.sign(message);
        let sig2 = priv_key.sign(message);

        // RFC 6979 ensures deterministic signatures
        assert_eq!(sig1.r(), sig2.r());
        assert_eq!(sig1.s(), sig2.s());

        // Different message gives different signature
        let sig3 = priv_key.sign(b"different message");
        assert_ne!(sig1.r(), sig3.r());

        // All verify
        assert!(pub_key.verify(message, &sig1));
        assert!(pub_key.verify(message, &sig2));
    }

    #[test]
    fn test_prehashed_signing() {
        let priv_key = P256PrivateKey::from_hex(&"4".repeat(64)).unwrap();
        let pub_key = priv_key.public_key();
        let message = b"prehashed path";

        let digest = sha256(message);
        let sig1 = priv_key.sign(message);
        let sig2 = priv_key.sign_hash(&digest);

        // Both should produce the same signature
        assert_eq!(sig1.r(), sig2.r());
        assert_eq!(sig1.s(), sig2.s());

        // Both verify
        assert!(pub_key.verify(message, &sig1));
        assert!(pub_key.verify_hash(&digest, &sig2));
    }

    #[test]
    fn test_signature_der_roundtrip() {
        let key = P256PrivateKey::random();
        let sig = key.sign(b"test message");

        let der = sig.to_der();
        let recovered = P256Signature::from_der(&der).unwrap();

        assert_eq!(sig.r(), recovered.r());
        // S might differ if original wasn't low-S (to_der normalizes)
        assert!(recovered.is_low_s());
    }

    #[test]
    fn test_signature_compact_roundtrip() {
        let key = P256PrivateKey::random();
        let sig = key.sign(b"test message");

        let compact = sig.to_compact();
        let recovered = P256Signature::from_compact(&compact).unwrap();

        assert_eq!(sig.r(), recovered.r());
        assert_eq!(sig.s(), recovered.s());
    }

    #[test]
    fn test_signature_new() {
        let r = [0x42u8; 32];
        let s = [0x43u8; 32];
        let sig = P256Signature::new(r, s).unwrap();
        assert_eq!(sig.r(), r);
        assert_eq!(sig.s(), s);
    }

    #[test]
    fn test_low_s_enforcement() {
        // Create a signature and check low-S
        let key = P256PrivateKey::random();
        let sig = key.sign(b"test");

        // Our sign() always returns low-S
        assert!(sig.is_low_s());

        // The half_order value should be correct
        let half = half_order();
        // n/2 for P-256 starts with 0x7f...
        assert_eq!(half[0], 0x7f);
    }

    #[test]
    fn test_verify_rejects_invalid_signatures() {
        let key = P256PrivateKey::random();
        let pubkey = key.public_key();
        let message = b"test message";
        let sig = key.sign(message);

        // Tampered R
        let mut tampered_r = sig.r();
        tampered_r[0] ^= 0xff;
        if let Ok(tampered_sig) = P256Signature::new(tampered_r, sig.s()) {
            assert!(!pubkey.verify(message, &tampered_sig));
        }

        // Tampered S
        let mut tampered_s = sig.s();
        tampered_s[0] ^= 0xff;
        if let Ok(tampered_sig) = P256Signature::new(sig.r(), tampered_s) {
            assert!(!pubkey.verify(message, &tampered_sig));
        }
    }

    #[test]
    fn test_convenience_functions() {
        let hex = generate_private_key_hex();
        assert_eq!(hex.len(), 64);

        let pubkey = public_key_from_private(&hex).unwrap();
        let message = b"hello";
        let sig = sign(message, &hex).unwrap();

        assert!(verify(message, &sig, &pubkey));
        assert!(!verify(b"wrong", &sig, &pubkey));
    }

    #[test]
    fn test_public_key_coordinates() {
        let key = P256PrivateKey::random();
        let pubkey = key.public_key();

        let x = pubkey.x();
        let y = pubkey.y();

        // X and Y should be 32 bytes each
        assert_eq!(x.len(), 32);
        assert_eq!(y.len(), 32);

        // Uncompressed should be 04 || X || Y
        let uncompressed = pubkey.to_uncompressed();
        assert_eq!(uncompressed[0], 0x04);
        assert_eq!(&uncompressed[1..33], &x);
        assert_eq!(&uncompressed[33..65], &y);
    }

    #[test]
    fn test_from_compact_slice_invalid_length() {
        assert!(P256Signature::from_compact_slice(&[0u8; 63]).is_err());
        assert!(P256Signature::from_compact_slice(&[0u8; 65]).is_err());
    }

    #[test]
    fn test_subtract_mod_n() {
        // Simple test: 5 - 3 = 2
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[31] = 5;
        b[31] = 3;
        let result = subtract_mod_n(&a, &b);
        assert_eq!(result[31], 2);

        // Test with borrow
        a = [0u8; 32];
        b = [0u8; 32];
        a[30] = 1;
        a[31] = 0;
        b[31] = 1;
        let result = subtract_mod_n(&a, &b);
        assert_eq!(result[31], 0xff);
        assert_eq!(result[30], 0);
    }

    /// `to_low_s` answers what the hand-written n - S answered, on signatures
    /// made by deterministic keys over generated hashes, on each one's high-S
    /// twin and on the S values at the edges of the half order.
    #[test]
    fn to_low_s_equals_the_hand_written_normalization_over_generated_signatures_1327() {
        let mut high_seen = 0usize;
        for k in 1u8..=16 {
            let key = P256PrivateKey::from_bytes(&[k; 32]).unwrap();
            for m in 0u16..64 {
                let hash = crate::primitives::hash::sha256(&m.to_be_bytes());
                let low = key.sign_hash(&hash);
                let high =
                    P256Signature::new(low.r(), subtract_mod_n(&curve_order(), &low.s())).unwrap();
                for sig in [&low, &high] {
                    if !sig.is_low_s() {
                        high_seen += 1;
                    }
                    let normalized = sig.to_low_s();
                    assert_eq!(normalized.to_compact(), low_s_by_hand(sig).to_compact());
                    assert!(normalized.is_low_s());
                    assert_eq!(normalized.to_low_s().to_compact(), normalized.to_compact());
                }
            }
        }
        assert!(
            high_seen >= 16 * 64,
            "every twin of a low-S signature is high-S"
        );

        let half = half_order();
        let mut half_plus_one = half;
        half_plus_one[31] += 1;
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut n_minus_one = curve_order();
        n_minus_one[31] -= 1;
        for s in [one, half, half_plus_one, n_minus_one] {
            let sig = P256Signature::new([7u8; 32], s).unwrap();
            assert_eq!(
                sig.to_low_s().to_compact(),
                low_s_by_hand(&sig).to_compact()
            );
        }
    }
}

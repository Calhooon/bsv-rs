//! The unit tests of `public_key.rs`: parsing, compression and coordinates, addresses, point arithmetic, validity and off-curve keys.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_key_from_hex_compressed() {
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey = PublicKey::from_hex(hex).unwrap();
        assert_eq!(pubkey.to_hex(), hex);
    }

    #[test]
    fn test_public_key_from_hex_uncompressed() {
        let hex = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
        let pubkey = PublicKey::from_hex(hex).unwrap();

        // Should round-trip to compressed
        assert_eq!(
            pubkey.to_hex(),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }

    #[test]
    fn test_public_key_compression() {
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey = PublicKey::from_hex(hex).unwrap();

        let compressed = pubkey.to_compressed();
        assert_eq!(compressed.len(), 33);
        assert!(compressed[0] == 0x02 || compressed[0] == 0x03);

        let uncompressed = pubkey.to_uncompressed();
        assert_eq!(uncompressed.len(), 65);
        assert_eq!(uncompressed[0], 0x04);
    }

    #[test]
    fn test_public_key_x_y_coordinates() {
        // Generator point G
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey = PublicKey::from_hex(hex).unwrap();

        let x = pubkey.x();
        assert_eq!(
            to_hex(&x),
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );

        // For the generator point with even Y (prefix 02)
        assert!(pubkey.y_is_even());
    }

    #[test]
    fn test_public_key_hash160() {
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey = PublicKey::from_hex(hex).unwrap();

        let h160 = pubkey.hash160();
        assert_eq!(h160.len(), 20);
    }

    #[test]
    fn test_public_key_to_address() {
        // Known test vector: generator point
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey = PublicKey::from_hex(hex).unwrap();

        let address = pubkey.to_address();
        // This is the mainnet address for the generator point (compressed)
        assert_eq!(address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    }

    #[test]
    fn test_public_key_equality() {
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey1 = PublicKey::from_hex(hex).unwrap();
        let pubkey2 = PublicKey::from_hex(hex).unwrap();

        assert_eq!(pubkey1, pubkey2);
    }

    #[test]
    fn test_public_key_invalid_hex() {
        assert!(PublicKey::from_hex("invalid").is_err());
        assert!(PublicKey::from_hex("02").is_err());
    }

    /// #912: the door that reads the scalar from the key answers the point
    /// `mul_scalar` answers for the key's bytes, and both ECDH doors with it.
    #[test]
    fn mul_secret_is_mul_scalar_of_the_keys_bytes_912() {
        for (a, b) in [(1u8, 2u8), (2, 3), (7, 250), (255, 1)] {
            let mut a_bytes = [0u8; 32];
            a_bytes[31] = a;
            let mut b_bytes = [0x11u8; 32];
            b_bytes[0] = b;
            let alice = crate::primitives::ec::PrivateKey::from_bytes(&a_bytes).unwrap();
            let bob = crate::primitives::ec::PrivateKey::from_bytes(&b_bytes).unwrap();
            let by_scalar = bob.public_key().mul_scalar(&alice.to_bytes()).unwrap();
            let by_key = bob.public_key().mul_secret(&alice).unwrap();
            assert_eq!(by_key.to_compressed(), by_scalar.to_compressed());
            assert_eq!(
                alice
                    .derive_shared_secret(&bob.public_key())
                    .unwrap()
                    .to_compressed(),
                by_scalar.to_compressed()
            );
            assert_eq!(
                bob.public_key()
                    .derive_shared_secret(&alice)
                    .unwrap()
                    .to_compressed(),
                by_scalar.to_compressed()
            );
            // a * B = b * A
            assert_eq!(
                alice.public_key().mul_secret(&bob).unwrap().to_compressed(),
                by_scalar.to_compressed()
            );
        }
    }

    #[test]
    fn test_public_key_mul_scalar() {
        let hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let pubkey = PublicKey::from_hex(hex).unwrap();

        let mut scalar = [0u8; 32];
        scalar[31] = 2; // scalar = 2

        let result = pubkey.mul_scalar(&scalar).unwrap();
        // Should be 2G
        assert_ne!(result.to_hex(), pubkey.to_hex());
    }

    #[test]
    fn test_from_scalar_mul_generator() {
        // Scalar = 1 should give us the generator point
        let mut scalar_one = [0u8; 32];
        scalar_one[31] = 1;

        let result = PublicKey::from_scalar_mul_generator(&scalar_one).unwrap();

        // Generator point G
        let g_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let g = PublicKey::from_hex(g_hex).unwrap();

        assert_eq!(result.to_compressed(), g.to_compressed());
    }

    #[test]
    fn test_from_scalar_mul_generator_matches_private_key() {
        // Creating a public key from scalar multiplication of G should match
        // creating it from a private key with the same bytes
        use crate::primitives::PrivateKey;

        let priv_key = PrivateKey::random();
        let pub_key = priv_key.public_key();

        let scalar_bytes = priv_key.to_bytes();
        let from_scalar = PublicKey::from_scalar_mul_generator(&scalar_bytes).unwrap();

        assert_eq!(pub_key.to_compressed(), from_scalar.to_compressed());
    }

    #[test]
    fn test_public_key_add() {
        // Test that G + G = 2G
        let g_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let g = PublicKey::from_hex(g_hex).unwrap();

        // Compute G + G
        let two_g_from_add = g.add(&g).unwrap();

        // Compute 2*G directly
        let mut scalar_two = [0u8; 32];
        scalar_two[31] = 2;
        let two_g_from_mul = PublicKey::from_scalar_mul_generator(&scalar_two).unwrap();

        assert_eq!(
            two_g_from_add.to_compressed(),
            two_g_from_mul.to_compressed()
        );
    }

    #[test]
    fn test_public_key_add_associative() {
        // Test that (A + B) + C = A + (B + C)
        use crate::primitives::PrivateKey;

        let a = PrivateKey::random().public_key();
        let b = PrivateKey::random().public_key();
        let c = PrivateKey::random().public_key();

        let ab = a.add(&b).unwrap();
        let ab_c = ab.add(&c).unwrap();

        let bc = b.add(&c).unwrap();
        let a_bc = a.add(&bc).unwrap();

        assert_eq!(ab_c.to_compressed(), a_bc.to_compressed());
    }

    #[test]
    fn test_public_key_add_commutative() {
        // Test that A + B = B + A
        use crate::primitives::PrivateKey;

        let a = PrivateKey::random().public_key();
        let b = PrivateKey::random().public_key();

        let a_plus_b = a.add(&b).unwrap();
        let b_plus_a = b.add(&a).unwrap();

        assert_eq!(a_plus_b.to_compressed(), b_plus_a.to_compressed());
    }

    #[test]
    fn test_public_key_is_valid() {
        use crate::primitives::PrivateKey;

        // Any successfully parsed public key is valid
        let pubkey = PrivateKey::random().public_key();
        assert!(pubkey.is_valid());

        // Generator point is valid
        let g_hex = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let g = PublicKey::from_hex(g_hex).unwrap();
        assert!(g.is_valid());

        // Invalid point should fail at parse time (all zeros is not on curve)
        assert!(PublicKey::from_hex(
            "020000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_err());
    }

    // Go SDK TestPubKeys off-curve rejection vectors
    #[test]
    fn test_public_key_uncompressed_x_changed_off_curve() {
        // Go SDK vector: "uncompressed x changed" -- valid pubkey with X byte altered
        // Original: 0x11db93... -> changed to 0x15db93...
        let bytes: [u8; 65] = [
            0x04, 0x15, 0xdb, 0x93, 0xe1, 0xdc, 0xdb, 0x8a, 0x01, 0x6b, 0x49, 0x84, 0x0f, 0x8c,
            0x53, 0xbc, 0x1e, 0xb6, 0x8a, 0x38, 0x2e, 0x97, 0xb1, 0x48, 0x2e, 0xca, 0xd7, 0xb1,
            0x48, 0xa6, 0x90, 0x9a, 0x5c, 0xb2, 0xe0, 0xea, 0xdd, 0xfb, 0x84, 0xcc, 0xf9, 0x74,
            0x44, 0x64, 0xf8, 0x2e, 0x16, 0x0b, 0xfa, 0x9b, 0x8b, 0x64, 0xf9, 0xd4, 0xc0, 0x3f,
            0x99, 0x9b, 0x86, 0x43, 0xf6, 0x56, 0xb4, 0x12, 0xa3,
        ];
        assert!(PublicKey::from_bytes(&bytes).is_err());
    }

    #[test]
    fn test_public_key_uncompressed_y_changed_off_curve() {
        // Go SDK vector: "uncompressed y changed" -- last byte of Y changed (a3 -> a4)
        let bytes: [u8; 65] = [
            0x04, 0x11, 0xdb, 0x93, 0xe1, 0xdc, 0xdb, 0x8a, 0x01, 0x6b, 0x49, 0x84, 0x0f, 0x8c,
            0x53, 0xbc, 0x1e, 0xb6, 0x8a, 0x38, 0x2e, 0x97, 0xb1, 0x48, 0x2e, 0xca, 0xd7, 0xb1,
            0x48, 0xa6, 0x90, 0x9a, 0x5c, 0xb2, 0xe0, 0xea, 0xdd, 0xfb, 0x84, 0xcc, 0xf9, 0x74,
            0x44, 0x64, 0xf8, 0x2e, 0x16, 0x0b, 0xfa, 0x9b, 0x8b, 0x64, 0xf9, 0xd4, 0xc0, 0x3f,
            0x99, 0x9b, 0x86, 0x43, 0xf6, 0x56, 0xb4, 0x12, 0xa4,
        ];
        assert!(PublicKey::from_bytes(&bytes).is_err());
    }

    #[test]
    fn test_public_key_compressed_x_not_on_curve() {
        // 33 bytes with valid prefix 0x02 but X=5 which is not on secp256k1 curve
        // (x^3 + 7 mod p is not a quadratic residue for x=5)
        let mut bytes = [0u8; 33];
        bytes[0] = 0x02;
        bytes[32] = 0x05;
        assert!(PublicKey::from_bytes(&bytes).is_err());
    }

    // The secp256k1 group order n, big-endian.
    const GROUP_ORDER_BE: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];

    // The secp256k1 field prime p, big-endian. Every 32-byte value is below p
    // plus a small remainder and below 2n, so the band at or above p is a
    // boundary worth exercising.
    const FIELD_PRIME_BE: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff,
        0xfc, 0x2f,
    ];

    const GENERATOR_HEX: &str =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn be_cmp(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
        for i in 0..32 {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn be_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let diff = i16::from(a[i]) - i16::from(b[i]) - borrow;
            if diff < 0 {
                out[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                out[i] = diff as u8;
                borrow = 0;
            }
        }
        out
    }

    fn be_add_small(a: &[u8; 32], mut delta: u64) -> [u8; 32] {
        let mut out = *a;
        let mut i = 31usize;
        loop {
            let sum = u64::from(out[i]) + (delta & 0xff);
            out[i] = (sum & 0xff) as u8;
            delta = (delta >> 8) + (sum >> 8);
            if delta == 0 || i == 0 {
                break;
            }
            i -= 1;
        }
        out
    }

    // The oracle, written in the plainest form and sharing no code with the
    // k256 arithmetic: a 32-byte big-endian value reduced modulo the group
    // order n. Every 32-byte value is below 2n, so one conditional
    // subtraction gives the canonical representative.
    fn reduce_mod_n_oracle(k: &[u8; 32]) -> [u8; 32] {
        if be_cmp(k, &GROUP_ORDER_BE) == std::cmp::Ordering::Less {
            *k
        } else {
            be_sub(k, &GROUP_ORDER_BE)
        }
    }

    #[test]
    fn a_scalar_equal_to_the_order_yields_the_point_at_infinity() {
        // n is congruent to 0 modulo n, so G times n is the identity.
        assert!(matches!(
            PublicKey::from_scalar_mul_generator(&GROUP_ORDER_BE),
            Err(Error::PointAtInfinity)
        ));
    }

    #[test]
    fn from_scalar_mul_generator_reduces_a_large_over_range_scalar() {
        // 2^256 - 1 is above n; G times it equals G times its canonical
        // representative (2^256 - 1 - n).
        let max = [0xffu8; 32];
        let reduced = reduce_mod_n_oracle(&max);
        let from_max = PublicKey::from_scalar_mul_generator(&max).unwrap();
        let from_reduced = PublicKey::from_scalar_mul_generator(&reduced).unwrap();
        assert_eq!(from_max.to_compressed(), from_reduced.to_compressed());
    }

    #[test]
    fn mul_scalar_reduces_a_large_over_range_scalar() {
        // The base point times (2^256 - 1) equals it times the canonical
        // representative.
        let base = PublicKey::from_hex(GENERATOR_HEX).unwrap();
        let max = [0xffu8; 32];
        let reduced = reduce_mod_n_oracle(&max);
        let from_max = base.mul_scalar(&max).unwrap();
        let from_reduced = base.mul_scalar(&reduced).unwrap();
        assert_eq!(from_max.to_compressed(), from_reduced.to_compressed());
    }

    #[test]
    fn scalar_doors_match_their_canonical_representative() {
        use crate::primitives::hash::sha256;

        let base = PublicKey::from_hex(GENERATOR_HEX).unwrap();

        let mut one = [0u8; 32];
        one[31] = 1;

        // A small alphabet of shapes over the whole 32-byte range: the
        // boundaries at 0, n and p, and deterministic pseudo-random values
        // both below n and inside each over-range band.
        let mut cases: Vec<[u8; 32]> = vec![
            [0u8; 32],
            one,
            be_sub(&GROUP_ORDER_BE, &one),
            GROUP_ORDER_BE,
            be_add_small(&GROUP_ORDER_BE, 1),
            be_add_small(&GROUP_ORDER_BE, 2),
            be_sub(&FIELD_PRIME_BE, &one),
            FIELD_PRIME_BE,
            be_add_small(&FIELD_PRIME_BE, 1),
            [0xffu8; 32],
        ];
        // Deterministic pseudo-random values, this crate's own hash as the
        // generator. These land below n with overwhelming probability.
        for i in 0u8..16 {
            cases.push(sha256(&[i]));
        }
        // Deterministic pseudo-random values placed inside the band at or
        // above n (n plus a 32-bit offset, which stays below 2^256).
        for i in 0u8..16 {
            let h = sha256(&[0xa0, i]);
            let delta = u64::from(u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
            cases.push(be_add_small(&GROUP_ORDER_BE, delta));
        }

        for k in cases {
            let rk = reduce_mod_n_oracle(&k);

            let gen_k = PublicKey::from_scalar_mul_generator(&k)
                .ok()
                .map(|p| p.to_compressed());
            let gen_reduced = PublicKey::from_scalar_mul_generator(&rk)
                .ok()
                .map(|p| p.to_compressed());
            assert_eq!(gen_k, gen_reduced, "from_scalar_mul_generator at {k:02x?}");

            let mul_k = base.mul_scalar(&k).ok().map(|p| p.to_compressed());
            let mul_reduced = base.mul_scalar(&rk).ok().map(|p| p.to_compressed());
            assert_eq!(mul_k, mul_reduced, "mul_scalar at {k:02x?}");
        }
    }
}

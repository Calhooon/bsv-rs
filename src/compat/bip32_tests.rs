//! The unit tests of `bip32.rs`: test vectors 1 and 2, parsing, path forms and the helpers.

use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::encoding::from_hex;

    // The BIP-32 key-order checks and the child reduction `(IL + parent) mod n`
    // moved from `BigNumber` to the curve library's scalar field. This
    // differential pins that the move preserves every answer: the validity
    // verdict (key in [1, n)), the `IL >= n` refusal (IL may be zero), the
    // reduced child's 32 big-endian bytes and the child-zero refusal are the
    // same on both paths.
    #[test]
    fn the_bip32_scalar_checks_and_child_match_the_bignumber_path_1457() {
        use crate::primitives::hash::sha256;
        use crate::primitives::BigNumber;
        use std::cmp::Ordering;

        fn to_32(value: &BigNumber) -> [u8; 32] {
            value.to_bytes_be(32).try_into().expect("32 bytes")
        }

        let n = BigNumber::secp256k1_order();
        let mut values = vec![
            [0u8; 32],
            to_32(&BigNumber::one()),
            to_32(&n.sub(&BigNumber::one())), // n - 1
            to_32(&n),                        // n
            to_32(&n.add(&BigNumber::one())), // n + 1
            [0xffu8; 32],                     // 2^256 - 1
        ];
        for i in 0..64u32 {
            values.push(sha256(
                &[b"bip32-seed-9999".as_ref(), &i.to_be_bytes()].concat(),
            ));
        }

        // The validity predicate: canonical (< n) and non-zero, as the old
        // `key.is_zero() || key.compare(&n) != Less` refusal.
        for bytes in &values {
            let value = BigNumber::from_bytes_be(bytes);
            let old_valid = !(value.is_zero() || value.compare(&n) != Ordering::Less);
            assert_eq!(
                canonical_nonzero_scalar(bytes).is_some(),
                old_valid,
                "validity for {bytes:?}"
            );
        }

        let parents: Vec<[u8; 32]> = values
            .iter()
            .copied()
            .filter(|b| canonical_nonzero_scalar(b).is_some())
            .collect();

        // The child reduction `(IL + parent) mod n`, where IL may be zero and
        // parent is a valid key in [1, n); `IL >= n` is refused on both paths.
        for il_bytes in &values {
            let il_opt = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*il_bytes)));
            let il_below_n = BigNumber::from_bytes_be(il_bytes).compare(&n) == Ordering::Less;
            assert_eq!(il_opt.is_some(), il_below_n, "IL refusal for {il_bytes:?}");
            let Some(il_scalar) = il_opt else { continue };
            for parent_bytes in &parents {
                let parent_scalar =
                    canonical_nonzero_scalar(parent_bytes).expect("parent is a valid key");
                let child = il_scalar + parent_scalar;
                let oracle = BigNumber::from_bytes_be(il_bytes)
                    .add(&BigNumber::from_bytes_be(parent_bytes))
                    .modulo(&n);
                assert_eq!(bool::from(child.is_zero()), oracle.is_zero());
                assert_eq!(
                    child.to_bytes().as_slice(),
                    oracle.to_bytes_be(32).as_slice()
                );
            }
        }

        // The child is exactly zero when IL + parent == n: both paths refuse.
        for parent_bytes in &parents {
            let parent_value = BigNumber::from_bytes_be(parent_bytes);
            let il_bytes = to_32(&n.sub(&parent_value)); // in (0, n)
            let il_scalar = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(il_bytes)))
                .expect("n - parent < n");
            let parent_scalar = canonical_nonzero_scalar(parent_bytes).expect("valid");
            assert!(bool::from((il_scalar + parent_scalar).is_zero()));
            assert!(BigNumber::from_bytes_be(&il_bytes)
                .add(&parent_value)
                .modulo(&n)
                .is_zero());
        }
    }

    // BIP-32 Test Vector 1
    // Seed: 000102030405060708090a0b0c0d0e0f
    #[test]
    fn test_vector_1_master() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        assert_eq!(
            master.to_string(),
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        );

        let xpub = master.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        );
    }

    #[test]
    fn test_vector_1_chain_m_0h() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_child(HARDENED_KEY_START).unwrap();

        assert_eq!(
            child.to_string(),
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
        );
    }

    #[test]
    fn test_vector_1_chain_m_0h_1() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0'/1").unwrap();

        assert_eq!(
            child.to_string(),
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
        );
    }

    #[test]
    fn test_vector_1_chain_m_0h_1_2h() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0'/1/2'").unwrap();

        assert_eq!(
            child.to_string(),
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"
        );
    }

    // BIP-32 Test Vector 2
    // Seed: fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542
    #[test]
    fn test_vector_2_master() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        assert_eq!(
            master.to_string(),
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
        );

        let xpub = master.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
        );
    }

    #[test]
    fn test_vector_2_chain_m_0() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_child(0).unwrap();

        assert_eq!(
            child.to_string(),
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"
        );
    }

    // =========================================================================
    // P0-CRYPTO-5: Complete BIP-32 test vectors (depths 4-5 for Vector 1,
    // depths 2-5 for Vector 2)
    // Ported from TS SDK: compat/__tests/HD.test.ts
    // =========================================================================

    // Vector 1, depth 4: m/0'/1/2'/2
    #[test]
    fn test_vector_1_chain_m_0h_1_2h_2() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0'/1/2'/2").unwrap();

        assert_eq!(
            child.to_string(),
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"
        );
    }

    // Vector 1, depth 5: m/0'/1/2'/2/1000000000
    #[test]
    fn test_vector_1_chain_m_0h_1_2h_2_1000000000() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0'/1/2'/2/1000000000").unwrap();

        assert_eq!(
            child.to_string(),
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
        );
    }

    // Vector 1, depth 4: verify public-only derivation at m/0'/1/2'/2
    #[test]
    fn test_vector_1_public_derivation_depth_4() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive m/0'/1/2' privately, then neuter, then derive /2 publicly
        let child_priv = master.derive_path("m/0'/1/2'").unwrap();
        let child_pub = child_priv.neuter().unwrap();
        let child2 = child_pub.derive_child(2).unwrap();

        assert_eq!(
            child2.to_string(),
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"
        );
    }

    // Vector 1, depth 5: verify public-only derivation at m/0'/1/2'/2/1000000000
    #[test]
    fn test_vector_1_public_derivation_depth_5() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive m/0'/1/2'/2 privately, then neuter, then derive /1000000000 publicly
        let child_priv = master.derive_path("m/0'/1/2'/2").unwrap();
        let child_pub = child_priv.neuter().unwrap();
        let child2 = child_pub.derive_child(1000000000).unwrap();

        assert_eq!(
            child2.to_string(),
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
        );
    }

    // Vector 2, depth 2: m/0/2147483647'
    #[test]
    fn test_vector_2_chain_m_0_2147483647h() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0/2147483647'").unwrap();

        assert_eq!(
            child.to_string(),
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a"
        );
    }

    // Vector 2, depth 3: m/0/2147483647'/1
    #[test]
    fn test_vector_2_chain_m_0_2147483647h_1() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0/2147483647'/1").unwrap();

        assert_eq!(
            child.to_string(),
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"
        );
    }

    // Vector 2, depth 3: public-only derivation from m/0/2147483647'
    #[test]
    fn test_vector_2_public_derivation_depth_3() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child_priv = master.derive_path("m/0/2147483647'").unwrap();
        let child_pub = child_priv.neuter().unwrap();
        let child2 = child_pub.derive_child(1).unwrap();

        assert_eq!(
            child2.to_string(),
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"
        );
    }

    // Vector 2, depth 4: m/0/2147483647'/1/2147483646'
    #[test]
    fn test_vector_2_chain_m_0_2147483647h_1_2147483646h() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master.derive_path("m/0/2147483647'/1/2147483646'").unwrap();

        assert_eq!(
            child.to_string(),
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"
        );
    }

    // Vector 2, depth 5: m/0/2147483647'/1/2147483646'/2
    #[test]
    fn test_vector_2_chain_m_0_2147483647h_1_2147483646h_2() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child = master
            .derive_path("m/0/2147483647'/1/2147483646'/2")
            .unwrap();

        assert_eq!(
            child.to_string(),
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j"
        );

        let xpub = child.neuter().unwrap();
        assert_eq!(
            xpub.to_string(),
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"
        );
    }

    // Vector 2, depth 5: public-only derivation from m/0/2147483647'/1/2147483646'
    #[test]
    fn test_vector_2_public_derivation_depth_5() {
        let seed = from_hex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
        let child_priv = master.derive_path("m/0/2147483647'/1/2147483646'").unwrap();
        let child_pub = child_priv.neuter().unwrap();
        let child2 = child_pub.derive_child(2).unwrap();

        assert_eq!(
            child2.to_string(),
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"
        );
    }

    #[test]
    fn test_parse_xprv() {
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let key = ExtendedKey::from_string(xprv).unwrap();
        assert!(key.is_private());
        assert_eq!(key.depth(), 0);
        assert_eq!(key.to_string(), xprv);
    }

    #[test]
    fn test_parse_xpub() {
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let key = ExtendedKey::from_string(xpub).unwrap();
        assert!(!key.is_private());
        assert_eq!(key.depth(), 0);
        assert_eq!(key.to_string(), xpub);
    }

    #[test]
    fn test_hardened_from_public_fails() {
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let key = ExtendedKey::from_string(xpub).unwrap();
        let result = key.derive_child(HARDENED_KEY_START);
        assert!(result.is_err());
    }

    // P0-CRYPTO-8: Fix test_derive_path_variants -- all 5 variants must
    // produce the same key, and that key matches the known BIP-32 vector.
    #[test]
    fn test_derive_path_variants() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // All these path formats should produce the identical derived key
        let key_1 = master.derive_path("m/0'/1").unwrap();
        let key_2 = master.derive_path("m/0h/1").unwrap();
        let key_3 = master.derive_path("m/0H/1").unwrap();
        let key_4 = master.derive_path("0'/1").unwrap();
        let key_5 = master.derive_path("/0'/1").unwrap();

        // All should produce the same xprv
        let expected_xprv = "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs";
        assert_eq!(key_1.to_string(), expected_xprv, "m/0'/1 format mismatch");
        assert_eq!(key_2.to_string(), expected_xprv, "m/0h/1 format mismatch");
        assert_eq!(key_3.to_string(), expected_xprv, "m/0H/1 format mismatch");
        assert_eq!(key_4.to_string(), expected_xprv, "0'/1 format mismatch");
        assert_eq!(key_5.to_string(), expected_xprv, "/0'/1 format mismatch");

        // All should produce the same xpub
        let expected_xpub = "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";
        assert_eq!(
            key_1.neuter().unwrap().to_string(),
            expected_xpub,
            "m/0'/1 xpub mismatch"
        );
        assert_eq!(
            key_2.neuter().unwrap().to_string(),
            expected_xpub,
            "m/0h/1 xpub mismatch"
        );
        assert_eq!(
            key_3.neuter().unwrap().to_string(),
            expected_xpub,
            "m/0H/1 xpub mismatch"
        );
        assert_eq!(
            key_4.neuter().unwrap().to_string(),
            expected_xpub,
            "0'/1 xpub mismatch"
        );
        assert_eq!(
            key_5.neuter().unwrap().to_string(),
            expected_xpub,
            "/0'/1 xpub mismatch"
        );
    }

    #[test]
    fn test_public_key_derivation() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive from private key
        let priv_child = master.derive_child(0).unwrap();

        // Derive from public key
        let pub_master = master.neuter().unwrap();
        let pub_child = pub_master.derive_child(0).unwrap();

        // Public keys should match
        assert_eq!(
            priv_child.neuter().unwrap().to_string(),
            pub_child.to_string()
        );
    }

    #[test]
    fn test_testnet_keys() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Testnet).unwrap();

        assert!(master.to_string().starts_with("tprv"));

        let xpub = master.neuter().unwrap();
        assert!(xpub.to_string().starts_with("tpub"));
    }

    #[test]
    fn test_invalid_seed_length() {
        // Too short
        let result = ExtendedKey::new_master(&[0u8; 15], Network::Mainnet);
        assert!(result.is_err());

        // Too long
        let result = ExtendedKey::new_master(&[0u8; 65], Network::Mainnet);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_checksum() {
        let mut xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi".to_string();
        // Corrupt last character
        xprv.pop();
        xprv.push('j');

        let result = ExtendedKey::from_string(&xprv);
        assert!(result.is_err());
    }

    #[test]
    fn test_address_generation() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        let address = master.address(true).unwrap();
        assert!(address.starts_with('1'));

        let testnet_address = master.address(false).unwrap();
        assert!(testnet_address.starts_with('m') || testnet_address.starts_with('n'));
    }

    #[test]
    fn test_generate_hd_key() {
        let key = generate_hd_key(32, Network::Mainnet).unwrap();
        assert!(key.is_private());
        assert!(key.to_string().starts_with("xprv"));
    }

    #[test]
    fn test_generate_from_mnemonic() {
        use super::super::bip39::Mnemonic;

        let mnemonic = Mnemonic::from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();

        let master = generate_hd_key_from_mnemonic(&mnemonic, "", Network::Mainnet).unwrap();
        assert!(master.is_private());

        // With passphrase
        let master_with_pass =
            generate_hd_key_from_mnemonic(&mnemonic, "TREZOR", Network::Mainnet).unwrap();
        assert!(master_with_pass.is_private());

        // Different passwords should produce different keys
        assert_ne!(master.to_string(), master_with_pass.to_string());
    }

    #[test]
    fn test_generate_key_pair_strings() {
        // Test mainnet
        let (xpriv, xpub) = generate_key_pair_strings(32, Network::Mainnet).unwrap();
        assert!(xpriv.starts_with("xprv"));
        assert!(xpub.starts_with("xpub"));

        // Verify the keys are valid by parsing them
        let parsed_priv = ExtendedKey::from_string(&xpriv).unwrap();
        let parsed_pub = ExtendedKey::from_string(&xpub).unwrap();
        assert!(parsed_priv.is_private());
        assert!(!parsed_pub.is_private());

        // Verify the xpub matches the neutered xpriv
        assert_eq!(parsed_priv.neuter().unwrap().to_string(), xpub);

        // Test testnet
        let (tpriv, tpub) = generate_key_pair_strings(32, Network::Testnet).unwrap();
        assert!(tpriv.starts_with("tprv"));
        assert!(tpub.starts_with("tpub"));
    }

    #[test]
    fn test_generate_key_pair_strings_invalid_seed_length() {
        // Too short
        let result = generate_key_pair_strings(15, Network::Mainnet);
        assert!(result.is_err());

        // Too long
        let result = generate_key_pair_strings(65, Network::Mainnet);
        assert!(result.is_err());
    }

    #[test]
    fn test_derive_addresses_for_path() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive 5 addresses from BIP-44 path
        let addresses = derive_addresses_for_path(&master, "m/44'/0'/0'/0", 0, 5, true).unwrap();

        assert_eq!(addresses.len(), 5);

        // All addresses should be valid mainnet addresses (start with '1')
        for addr in &addresses {
            assert!(
                addr.starts_with('1'),
                "Address should start with '1': {}",
                addr
            );
        }

        // Addresses should all be different
        for i in 0..addresses.len() {
            for j in (i + 1)..addresses.len() {
                assert_ne!(addresses[i], addresses[j], "Addresses should be unique");
            }
        }
    }

    #[test]
    fn test_derive_addresses_for_path_testnet() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive testnet addresses
        let addresses = derive_addresses_for_path(&master, "m/44'/0'/0'/0", 0, 3, false).unwrap();

        assert_eq!(addresses.len(), 3);

        // Testnet addresses start with 'm' or 'n'
        for addr in &addresses {
            assert!(
                addr.starts_with('m') || addr.starts_with('n'),
                "Testnet address should start with 'm' or 'n': {}",
                addr
            );
        }
    }

    #[test]
    fn test_derive_addresses_for_path_with_offset() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive addresses starting at index 5
        let addresses_offset =
            derive_addresses_for_path(&master, "m/44'/0'/0'/0", 5, 3, true).unwrap();

        // Derive address at index 5 individually
        let child_5 = master.derive_path("m/44'/0'/0'/0/5").unwrap();
        let addr_5 = child_5.address(true).unwrap();

        // First address from offset derivation should match
        assert_eq!(addresses_offset[0], addr_5);
    }

    #[test]
    fn test_derive_public_keys_for_path() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive 5 public keys
        let pubkeys = derive_public_keys_for_path(&master, "m/44'/0'/0'/0", 0, 5).unwrap();

        assert_eq!(pubkeys.len(), 5);

        // All public keys should be valid (33 bytes compressed)
        for pk in &pubkeys {
            let compressed = pk.to_compressed();
            assert_eq!(compressed.len(), 33);
            assert!(compressed[0] == 0x02 || compressed[0] == 0x03);
        }

        // Public keys should all be different
        for i in 0..pubkeys.len() {
            for j in (i + 1)..pubkeys.len() {
                assert_ne!(
                    pubkeys[i].to_compressed(),
                    pubkeys[j].to_compressed(),
                    "Public keys should be unique"
                );
            }
        }
    }

    #[test]
    fn test_derive_public_keys_matches_individual_derivation() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive public keys using the batch function
        let pubkeys = derive_public_keys_for_path(&master, "m/44'/0'/0'/0", 0, 3).unwrap();

        // Derive individually and compare
        for (i, pk) in pubkeys.iter().enumerate() {
            let path = format!("m/44'/0'/0'/0/{}", i);
            let derived = master.derive_path(&path).unwrap();
            let expected_pk = derived.public_key().unwrap();
            assert_eq!(
                pk.to_compressed(),
                expected_pk.to_compressed(),
                "Public key at index {} should match",
                i
            );
        }
    }

    #[test]
    fn test_derive_public_keys_from_xpub() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Get xpub at m/44'/0'/0'
        let account_key = master.derive_path("m/44'/0'/0'").unwrap();
        let xpub = account_key.neuter().unwrap();

        // Derive public keys from xpub (non-hardened derivation)
        let pubkeys_from_xpub = derive_public_keys_for_path(&xpub, "0", 0, 3).unwrap();

        // Derive from xprv for comparison
        let pubkeys_from_xprv = derive_public_keys_for_path(&account_key, "0", 0, 3).unwrap();

        // Should produce the same public keys
        for i in 0..3 {
            assert_eq!(
                pubkeys_from_xpub[i].to_compressed(),
                pubkeys_from_xprv[i].to_compressed(),
                "Public key at index {} should match between xpub and xprv derivation",
                i
            );
        }
    }

    #[test]
    fn test_derive_addresses_empty_count() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive 0 addresses
        let addresses = derive_addresses_for_path(&master, "m/44'/0'/0'/0", 0, 0, true).unwrap();

        assert!(addresses.is_empty());
    }

    #[test]
    fn test_derive_public_keys_empty_count() {
        let seed = from_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();

        // Derive 0 public keys
        let pubkeys = derive_public_keys_for_path(&master, "m/44'/0'/0'/0", 0, 0).unwrap();

        assert!(pubkeys.is_empty());
    }
}

//! The unit tests of `hash.rs` for UTF-8 input to SHA-256, HMAC-SHA1 and HKDF.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    // Test UTF-8 handling consistency
    #[test]
    fn test_sha256_utf8_one_byte() {
        // ASCII characters (1 byte per char)
        let hash = sha256(b"hello");
        assert_eq!(
            hex::encode(hash),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_sha256_utf8_two_bytes() {
        // Cyrillic characters (2 bytes per char in UTF-8)
        let hash = sha256("привет".as_bytes());
        assert_eq!(
            hex::encode(hash),
            "e58f1e8c55fa105bdd3f40e5037eb0b039b5998d52c05e6cd98878dd2da5cab2"
        );
    }

    #[test]
    fn test_sha256_utf8_three_bytes() {
        // Chinese characters (3 bytes per char in UTF-8)
        let hash = sha256("您好".as_bytes());
        assert_eq!(
            hex::encode(hash),
            "609bc0751d56eb467961e2bc6f798f7d44627696248e52315e1d6d091bdf502a"
        );
    }

    #[test]
    fn test_sha256_utf8_four_bytes() {
        // Emoji (4 bytes per char in UTF-8)
        let hash = sha256("👋".as_bytes());
        assert_eq!(
            hex::encode(hash),
            "1d0452e3d194cc7950909b578c611d5ad4cd15105c6aeefc38ce213240ffc457"
        );
    }

    #[test]
    fn test_sha256_utf8_mixed() {
        // Mixed character lengths
        let hash = sha256("hello привет 您好 👋!!!".as_bytes());
        assert_eq!(
            hex::encode(hash),
            "b7858cde6e07b54bb3963e543245909a7b222619b03d647bd011b145f7b29bee"
        );
    }

    // HMAC-SHA1 test vectors (RFC 2202)
    #[test]
    fn test_sha1_hmac_rfc2202_1() {
        // Test case 1 from RFC 2202
        let key = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let data = b"Hi There";
        let result = sha1_hmac(&key, data);
        assert_eq!(
            hex::encode(result),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
    }

    #[test]
    fn test_sha1_hmac_rfc2202_2() {
        // Test case 2 from RFC 2202 ("Jefe" key)
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let result = sha1_hmac(key, data);
        assert_eq!(
            hex::encode(result),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn test_sha1_hmac_rfc2202_3() {
        // Test case 3 from RFC 2202 (0xaa key repeated 20 times)
        let key = hex::decode("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let data = hex::decode("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd").unwrap();
        let result = sha1_hmac(&key, &data);
        assert_eq!(
            hex::encode(result),
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3"
        );
    }

    #[test]
    fn test_sha1_hmac_totp_vector() {
        // TOTP RFC 6238 test vector with 20-byte secret
        let key = b"12345678901234567890";
        let data = [0u8, 0, 0, 0, 0, 0, 0, 1]; // counter = 1 as big-endian 8 bytes
        let result = sha1_hmac(key, &data);
        assert_eq!(
            hex::encode(result),
            "75a48a19d4cbe100644e8ac1397eea747a2d33ab"
        );
    }

    // HKDF (RFC 5869 Appendix A: A.1 to A.3 are HKDF-SHA256, A.4 to A.7 HKDF-SHA1).
    // The SHA-1 cases run through the same private extract and expand the public
    // SHA-256 and SHA-512 functions use, so all seven vectors exercise the construction.
    struct Rfc5869 {
        case: &'static str,
        ikm: &'static str,
        salt: &'static str,
        info: &'static str,
        l: usize,
        prk: &'static str,
        okm: &'static str,
    }

    const RFC5869_SHA256: [Rfc5869; 3] = [
        Rfc5869 {
            case: "A.1",
            ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "000102030405060708090a0b0c",
            info: "f0f1f2f3f4f5f6f7f8f9",
            l: 42,
            prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        },
        Rfc5869 {
            case: "A.2",
            ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            l: 82,
            prk: "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            okm: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
        },
        Rfc5869 {
            case: "A.3",
            ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "",
            info: "",
            l: 42,
            prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            okm: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
        },
    ];

    const RFC5869_SHA1: [Rfc5869; 4] = [
        Rfc5869 {
            case: "A.4",
            ikm: "0b0b0b0b0b0b0b0b0b0b0b",
            salt: "000102030405060708090a0b0c",
            info: "f0f1f2f3f4f5f6f7f8f9",
            l: 42,
            prk: "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243",
            okm: "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896",
        },
        Rfc5869 {
            case: "A.5",
            ikm: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            salt: "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            info: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            l: 82,
            prk: "8adae09a2a307059478d309b26c4115a224cfaf6",
            okm: "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4",
        },
        Rfc5869 {
            case: "A.6",
            ikm: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            salt: "",
            info: "",
            l: 42,
            prk: "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01",
            okm: "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918",
        },
        Rfc5869 { // salt not provided
            case: "A.7",
            ikm: "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
            salt: "",
            info: "",
            l: 42,
            prk: "2adccada18779e7c2077ad2eb19d3f3e731385dd",
            okm: "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48",
        },
    ];

    #[test]
    fn test_hkdf_sha256_rfc5869_a1_to_a3() {
        for v in &RFC5869_SHA256 {
            let (ikm, salt, info) = (
                hex::decode(v.ikm).unwrap(),
                hex::decode(v.salt).unwrap(),
                hex::decode(v.info).unwrap(),
            );
            let prk = hkdf_sha256_extract(&salt, &ikm);
            assert_eq!(hex::encode(prk), v.prk, "{} PRK", v.case);
            let mut okm = vec![0u8; v.l];
            hkdf_sha256_expand(&prk, &info, &mut okm).unwrap();
            assert_eq!(hex::encode(&okm), v.okm, "{} OKM (expand)", v.case);
            let mut okm = vec![0u8; v.l];
            hkdf_sha256(&salt, &ikm, &info, &mut okm).unwrap();
            assert_eq!(hex::encode(&okm), v.okm, "{} OKM (one call)", v.case);
        }
    }

    #[test]
    fn test_hkdf_sha1_rfc5869_a4_to_a7() {
        type HmacSha1 = Hmac<Sha1>;
        for v in &RFC5869_SHA1 {
            let (ikm, salt, info) = (
                hex::decode(v.ikm).unwrap(),
                hex::decode(v.salt).unwrap(),
                hex::decode(v.info).unwrap(),
            );
            let prk = hkdf_extract_with::<HmacSha1>(&salt, &ikm);
            assert_eq!(hex::encode(prk), v.prk, "{} PRK", v.case);
            let mut okm = vec![0u8; v.l];
            hkdf_expand_with::<HmacSha1>(&prk, &info, &mut okm).unwrap();
            assert_eq!(hex::encode(&okm), v.okm, "{} OKM", v.case);
        }
        // A.7's "salt not provided" is HashLen zero bytes (RFC 5869 §2.2), the same key as the empty salt
        let ikm = hex::decode(RFC5869_SHA1[3].ikm).unwrap();
        assert_eq!(
            hex::encode(hkdf_extract_with::<HmacSha1>(&[0u8; 20], &ikm)),
            RFC5869_SHA1[3].prk
        );
    }

    #[test]
    fn test_hkdf_absent_salt_is_hash_len_zeros() {
        let ikm = [0x0b; 22];
        assert_eq!(
            hkdf_sha256_extract(&[], &ikm),
            hkdf_sha256_extract(&[0u8; 32], &ikm)
        );
        assert_eq!(
            hkdf_sha512_extract(&[], &ikm),
            hkdf_sha512_extract(&[0u8; 64], &ikm)
        );
        // and a salt is not ignored
        assert_ne!(
            hkdf_sha256_extract(&[1], &ikm),
            hkdf_sha256_extract(&[], &ikm)
        );
    }

    /// HKDF-SHA512 on RFC 5869 A.1's inputs and on A.3's (empty salt and info), L = 42 and 64;
    /// the expected bytes are `openssl kdf -keylen L -kdfopt digest:SHA512 -kdfopt hexkey:... HKDF`
    /// (OpenSSL 3.6.2 and 3.6.4, an independent implementation).
    #[test]
    fn test_hkdf_sha512_rfc5869_inputs_vs_openssl() {
        let ikm = [0x0b; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let mut okm = [0u8; 42];
        hkdf_sha512(&salt, &ikm, &info, &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb"
        );
        let mut okm = [0u8; 64];
        hkdf_sha512(&[], &ikm, &[], &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bacc4e7cb6045faaa698e0e3b3eb91331306def1db8319e"
        );
    }

    #[test]
    fn test_hkdf_output_bound_is_255_blocks() {
        let mut okm = vec![0u8; HKDF_SHA256_MAX_OKM];
        hkdf_sha256(b"salt", b"ikm", b"info", &mut okm).unwrap();
        let mut okm = vec![0u8; HKDF_SHA512_MAX_OKM];
        hkdf_sha512(b"salt", b"ikm", b"info", &mut okm).unwrap();

        let mut over = vec![0xaau8; HKDF_SHA256_MAX_OKM + 1];
        assert_eq!(
            hkdf_sha256(b"salt", b"ikm", b"info", &mut over),
            Err(Error::InvalidDataLength {
                expected: HKDF_SHA256_MAX_OKM,
                actual: HKDF_SHA256_MAX_OKM + 1
            })
        );
        assert!(
            over.iter().all(|&b| b == 0xaa),
            "okm is not written on an error"
        );
        let mut over = vec![0xaau8; HKDF_SHA512_MAX_OKM + 1];
        assert_eq!(
            hkdf_sha512(b"salt", b"ikm", b"info", &mut over),
            Err(Error::InvalidDataLength {
                expected: HKDF_SHA512_MAX_OKM,
                actual: HKDF_SHA512_MAX_OKM + 1
            })
        );
        assert!(
            over.iter().all(|&b| b == 0xaa),
            "okm is not written on an error"
        );
    }

    #[test]
    fn test_hkdf_expand_refuses_a_short_prk() {
        let mut okm = [0u8; 32];
        assert_eq!(
            hkdf_sha256_expand(&[0u8; 31], b"", &mut okm),
            Err(Error::InvalidKeyLength {
                expected: 32,
                actual: 31
            })
        );
        assert_eq!(
            hkdf_sha512_expand(&[0u8; 63], b"", &mut okm),
            Err(Error::InvalidKeyLength {
                expected: 64,
                actual: 63
            })
        );
        // a PRK longer than HashLen is accepted (RFC 5869 §2.3: "at least HashLen octets")
        hkdf_sha256_expand(&[0u8; 33], b"", &mut okm).unwrap();
    }

    #[test]
    fn test_hkdf_empty_okm_and_block_boundaries() {
        let mut empty = [0u8; 0];
        hkdf_sha256(b"s", b"k", b"i", &mut empty).unwrap();
        // a shorter output is the prefix of a longer one at every length around a block boundary
        let mut long = [0u8; 200];
        hkdf_sha512(b"s", b"k", b"i", &mut long).unwrap();
        for l in [1, 63, 64, 65, 127, 128, 129, 200] {
            let mut short = vec![0u8; l];
            hkdf_sha512(b"s", b"k", b"i", &mut short).unwrap();
            assert_eq!(short, long[..l], "L = {l}");
        }
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        hkdf_sha256(b"s", b"k", b"info-a", &mut a).unwrap();
        hkdf_sha256(b"s", b"k", b"info-b", &mut b).unwrap();
        assert_ne!(a, b);
    }

    /// The HMAC as each function built it before the one keyed helper: the
    /// hash's `Hmac` keyed by `new_from_slice` directly.
    fn hmac_by_hand<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = <M as KeyInit>::new_from_slice(key).unwrap();
        Mac::update(&mut mac, data);
        mac.finalize().into_bytes().to_vec()
    }

    /// The one keyed helper answers what each construction it replaced
    /// answered, for keys of every length from empty to past both block
    /// sizes, and HKDF's extract and expand through it the RFC 5869 formulas
    /// written with the hand-keyed HMAC.
    #[test]
    fn the_keyed_helper_equals_the_constructions_it_replaced_1327() {
        let data = b"the keyed helper over generated keys";
        for len in 0usize..=300 {
            let key: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 31 + len) % 256).unwrap())
                .collect();
            assert_eq!(
                sha1_hmac(&key, data).to_vec(),
                hmac_by_hand::<Hmac<Sha1>>(&key, data)
            );
            assert_eq!(
                sha256_hmac(&key, data).to_vec(),
                hmac_by_hand::<Hmac<sha2::Sha256>>(&key, data)
            );
            assert_eq!(
                sha512_hmac(&key, data).to_vec(),
                hmac_by_hand::<Hmac<Sha512>>(&key, data)
            );
            let mac: Hmac<sha2::Sha256> = keyed_mac(&key);
            let mut by_hand = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            Mac::update(&mut by_hand, data);
            let mut through_helper = mac;
            Mac::update(&mut through_helper, data);
            assert_eq!(
                through_helper.finalize().into_bytes(),
                by_hand.finalize().into_bytes()
            );

            // HKDF-SHA256 and HKDF-SHA512: PRK = HMAC(salt, IKM);
            // T(1) = HMAC(PRK, info || 0x01), T(2) = HMAC(PRK, T(1) || info || 0x02).
            let ikm = b"input keying material";
            let info = b"info";
            let prk256 = hmac_by_hand::<Hmac<sha2::Sha256>>(&key, ikm);
            assert_eq!(hkdf_sha256_extract(&key, ikm).to_vec(), prk256);
            let t1 = hmac_by_hand::<Hmac<sha2::Sha256>>(&prk256, &[&info[..], &[1u8]].concat());
            let t2 =
                hmac_by_hand::<Hmac<sha2::Sha256>>(&prk256, &[&t1[..], &info[..], &[2u8]].concat());
            let mut okm = [0u8; 40];
            hkdf_sha256(&key, ikm, info, &mut okm).unwrap();
            assert_eq!(okm.to_vec(), [&t1[..], &t2[..8]].concat());

            let prk512 = hmac_by_hand::<Hmac<Sha512>>(&key, ikm);
            assert_eq!(hkdf_sha512_extract(&key, ikm).to_vec(), prk512);
            let u1 = hmac_by_hand::<Hmac<Sha512>>(&prk512, &[&info[..], &[1u8]].concat());
            let u2 = hmac_by_hand::<Hmac<Sha512>>(&prk512, &[&u1[..], &info[..], &[2u8]].concat());
            let mut okm = [0u8; 70];
            hkdf_sha512(&key, ikm, info, &mut okm).unwrap();
            assert_eq!(okm.to_vec(), [&u1[..], &u2[..6]].concat());
        }
    }

    /// RFC 4231 section 4: test cases 1 to 4, 6 and 7 for HMAC-SHA256 and
    /// HMAC-SHA512 (case 5 truncates its output and is left out). Cases 6 and 7
    /// key with 131 bytes, past both block sizes, so the key is hashed first.
    #[test]
    fn hmac_sha256_and_sha512_answer_the_rfc_4231_vectors_1327() {
        let long_key = [0xaau8; 131];
        let key_4: Vec<u8> = (1u8..=25).collect();
        let cases: [(&[u8], &[u8], &str, &str); 6] = [
            (
                &[0x0b; 20],
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ),
            (
                &[0xaa; 20],
                &[0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ),
            (
                &key_4,
                &[0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
            ),
            (
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ),
            (
                &long_key,
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ),
        ];
        for (key, data, sha256, sha512) in cases {
            assert_eq!(hex::encode(sha256_hmac(key, data)), sha256);
            assert_eq!(hex::encode(sha512_hmac(key, data)), sha512);
        }
    }
}

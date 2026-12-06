//! The unit tests of `hash.rs` for UTF-8 input to SHA-256, HMAC-SHA1 and HKDF.

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    // Test UTF-8 handling consistency
    #[test]
    fn test_sha256_utf8_one_byte() {
        // ASCII characters (1 byte per char)
        let hash = sha256("hello".as_bytes());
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
}

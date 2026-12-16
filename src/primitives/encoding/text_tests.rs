#![cfg(test)]
//! The unit tests of the text encodings: hex, Base58, Base58Check, Base64 and UTF-8.

use super::*;

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------------
    // Hex encoding tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_to_hex_basic() {
        assert_eq!(to_hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(to_hex(&[0x00, 0x01, 0x02, 0x03]), "00010203");
        assert_eq!(to_hex(&[]), "");
    }

    /// The table writes what the `hex` crate writes (the dependency
    /// `from_hex` keeps): every byte value at every position, and every
    /// length from 0 to 1,024 over a pattern that walks all 256 values.
    #[test]
    fn to_hex_writes_what_the_hex_crate_writes_at_every_length_and_byte() {
        let every_byte: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(to_hex(&every_byte), hex::encode(&every_byte));
        for byte in 0..=u8::MAX {
            assert_eq!(to_hex(&[byte]), hex::encode([byte]), "byte {byte:#04x}");
        }
        let pattern: Vec<u8> = (0..1_024_usize)
            .map(|i| u8::try_from((i * 167 + 13) % 256).unwrap())
            .collect();
        for len in 0..=pattern.len() {
            let data = &pattern[..len];
            let text = to_hex(data);
            assert_eq!(text, hex::encode(data), "length {len}");
            assert_eq!(text.len(), 2 * len, "length {len}");
        }
    }

    #[test]
    fn test_from_hex_basic() {
        assert_eq!(from_hex("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(from_hex("00010203").unwrap(), vec![0x00, 0x01, 0x02, 0x03]);
        assert_eq!(from_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn test_from_hex_case_insensitive() {
        assert_eq!(from_hex("DEADBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(from_hex("DeAdBeEf").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn test_from_hex_invalid() {
        assert!(from_hex("invalid").is_err());
        assert!(from_hex("deadbee").is_err()); // Odd length
        assert!(from_hex("gg").is_err()); // Invalid characters
    }

    // ------------------------------------------------------------------------
    // Base58 encoding tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_to_base58_leading_zeros() {
        assert_eq!(to_base58(&[0x00]), "1");
        assert_eq!(to_base58(&[0x00, 0x00, 0x00]), "111");
    }

    #[test]
    fn test_to_base58_known_values() {
        // From Go SDK tests
        let bytes = from_hex("0123456789ABCDEF").unwrap();
        assert_eq!(to_base58(&bytes), "C3CPq7c8PY");

        let bytes = from_hex("000000287FB4CD").unwrap();
        assert_eq!(to_base58(&bytes), "111233QC4");

        // Empty
        assert_eq!(to_base58(&[]), "");

        // All zeros
        assert_eq!(to_base58(&[0, 0, 0, 0]), "1111");

        // Large number
        assert_eq!(to_base58(&[255, 255, 255, 255]), "7YXq9G");
    }

    #[test]
    fn test_from_base58_leading_ones() {
        assert_eq!(from_base58("1").unwrap(), vec![0x00]);
        assert_eq!(from_base58("111").unwrap(), vec![0x00, 0x00, 0x00]);
    }

    #[test]
    fn test_from_base58_known_values() {
        assert_eq!(
            to_hex(&from_base58("C3CPq7c8PY").unwrap()),
            "0123456789abcdef"
        );
        assert_eq!(to_hex(&from_base58("111233QC4").unwrap()), "000000287fb4cd");
    }

    #[test]
    fn test_from_base58_invalid() {
        // Invalid characters (0, O, I, l are not in Base58 alphabet)
        assert!(from_base58("0").is_err());
        assert!(from_base58("O").is_err());
        assert!(from_base58("I").is_err());
        assert!(from_base58("l").is_err());
        assert!(from_base58("").is_err()); // Empty string
    }

    #[test]
    fn test_base58_roundtrip() {
        let original =
            from_hex("02c0ded2bc1f1305fb0faac5e6c03ee3a1924234985427b6167ca569d13df435cfeb05f9d2")
                .unwrap();
        let encoded = to_base58(&original);
        assert_eq!(
            encoded,
            "6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV"
        );
        let decoded = from_base58(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_from_base58_with_leading_ones() {
        let decoded = from_base58("111z").unwrap();
        assert_eq!(to_hex(&decoded), "00000039");
    }

    // ------------------------------------------------------------------------
    // Base58Check tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_base58check_address() {
        // Known Bitcoin address
        let pubkey_hash = from_hex("f5f2d624cfb5c3f66d06123d0829d1c9cebf770e").unwrap();
        let encoded = to_base58_check(&pubkey_hash, &[0x00]);
        assert_eq!(encoded, "1PRTTaJesdNovgne6Ehcdu1fpEdX7913CK");

        let (version, payload) = from_base58_check(&encoded).unwrap();
        assert_eq!(version, vec![0x00]);
        assert_eq!(payload, pubkey_hash);
    }

    #[test]
    fn test_base58check_wif() {
        // Known WIF private key
        let private_key =
            from_hex("1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD").unwrap();
        let encoded = to_base58_check(&private_key, &[0x80]);
        assert_eq!(
            encoded,
            "5J3mBbAH58CpQ3Y5RNJpUKPE62SQ5tfcvU2JpbnkeyhfsYB1Jcn"
        );

        let (version, payload) = from_base58_check(&encoded).unwrap();
        assert_eq!(version, vec![0x80]);
        assert_eq!(payload, private_key);
    }

    #[test]
    fn test_base58check_wif_compressed() {
        // WIF with compression flag (33 bytes: 32 + 0x01)
        let private_key_compressed =
            from_hex("1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD01").unwrap();
        let encoded = to_base58_check(&private_key_compressed, &[0x80]);
        assert_eq!(
            encoded,
            "KxFC1jmwwCoACiCAWZ3eXa96mBM6tb3TYzGmf6YwgdGWZgawvrtJ"
        );

        let (version, payload) = from_base58_check(&encoded).unwrap();
        assert_eq!(version, vec![0x80]);
        assert_eq!(payload, private_key_compressed);
    }

    #[test]
    fn test_base58check_invalid_checksum() {
        // Tamper with a valid address
        let _valid = "1PRTTaJesdNovgne6Ehcdu1fpEdX7913CK";
        // Change last character
        let invalid = "1PRTTaJesdNovgne6Ehcdu1fpEdX7913CL";
        let result = from_base58_check(invalid);
        assert!(result.is_err());
    }

    #[test]
    fn test_base58check_multiple_addresses() {
        // Test from TypeScript SDK
        let data = from_hex("27b5891b01da2db74cde1689a97a2acbe23d5fb1").unwrap();
        let encoded = to_base58_check(&data, &[0x00]);
        assert_eq!(encoded, "14cxpo3MBCYYWCgF74SWTdcmxipnGUsPw3");
    }

    #[test]
    fn a_prefix_length_at_the_index_limit_is_too_short_and_no_panic() {
        let text = to_base58_check(&[7; 20], &[0]);
        for prefix_length in [22, usize::MAX - 3, usize::MAX] {
            assert_eq!(
                from_base58_check_with_prefix_length(&text, prefix_length),
                Err(Error::InvalidBase58(
                    "data too short for Base58Check".to_string()
                )),
                "prefix length {prefix_length}"
            );
        }
    }

    // ------------------------------------------------------------------------
    // Base58 length bound (max_base58_len / from_base58_at_most /
    // from_base58_check_at_most)
    // ------------------------------------------------------------------------

    #[test]
    fn max_base58_len_covers_the_longest_encoding_of_every_decoded_length() {
        // The all-0xFF value of a given byte length is the longest Base58 any
        // value of that length encodes to: a leading zero byte becomes one '1'
        // but drops the magnitude by more than one character, so no value of
        // `d` bytes encodes to more characters than the all-0xFF one. The bound
        // must cover it, so a reader accepting at most `d` decoded bytes refuses
        // no value it would accept by first refusing a longer string.
        for d in 0usize..=1024 {
            let longest = to_base58(&vec![0xFF; d]);
            assert!(
                longest.len() <= max_base58_len(d),
                "max_base58_len({d}) = {} is shorter than the {}-char all-0xFF encoding",
                max_base58_len(d),
                longest.len(),
            );
        }
    }

    #[cfg(any(feature = "compat", feature = "storage"))]
    #[test]
    fn from_base58_at_most_accepts_the_longest_value_and_refuses_a_longer_string() {
        // The longest string a 25-byte value can take decodes as before; a
        // string one character longer is refused as too long, without decoding.
        let longest = to_base58(&[0xFF; 25]);
        assert_eq!(longest.len(), max_base58_len(25));
        assert_eq!(
            from_base58_at_most(&longest, 25).unwrap(),
            from_base58(&longest).unwrap(),
        );
        let over = format!("z{longest}");
        assert!(over.len() > max_base58_len(25));
        assert_eq!(
            from_base58_at_most(&over, 25),
            Err(Error::InvalidBase58(
                "string too long for a 25-byte value".to_string()
            )),
        );
    }

    #[test]
    fn from_base58_check_at_most_accepts_a_real_value_and_refuses_a_longer_string() {
        // A real 25-byte Base58Check value decodes as before; a string longer
        // than any 25-byte value can take is refused as too long.
        let encoded = to_base58_check(&[7u8; 20], &[0x00]);
        assert_eq!(
            from_base58_check_at_most(&encoded, 1, 25).unwrap(),
            from_base58_check(&encoded).unwrap(),
        );
        let over = "z".repeat(max_base58_len(25) + 1);
        assert_eq!(
            from_base58_check_at_most(&over, 1, 25),
            Err(Error::InvalidBase58(
                "string too long for a 25-byte value".to_string()
            )),
        );
    }

    // ------------------------------------------------------------------------
    // Base64 tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_to_base64_basic() {
        assert_eq!(to_base64(b"f"), "Zg==");
        assert_eq!(to_base64(b"fo"), "Zm8=");
        assert_eq!(to_base64(b"foo"), "Zm9v");
        assert_eq!(to_base64(b"Hello"), "SGVsbG8=");
    }

    #[test]
    fn test_from_base64_basic() {
        assert_eq!(from_base64("Zg==").unwrap(), b"f");
        assert_eq!(from_base64("Zm8=").unwrap(), b"fo");
        assert_eq!(from_base64("Zm9v").unwrap(), b"foo");
        assert_eq!(from_base64("SGVsbG8=").unwrap(), b"Hello");
    }

    #[test]
    fn test_from_base64_no_padding() {
        // Base64 without padding should still work with the standard engine
        assert_eq!(from_base64("SGVsbG8").unwrap(), b"Hello");
        assert_eq!(from_base64("QQ").unwrap(), b"A");
        assert_eq!(from_base64("Zm8").unwrap(), b"fo");
    }

    #[test]
    fn test_from_base64_url_safe() {
        // URL-safe characters should be converted
        assert_eq!(from_base64("_w==").unwrap(), vec![255]);
    }

    #[test]
    fn test_from_base64_whitespace() {
        // Whitespace should be ignored
        assert_eq!(from_base64("S G V s b G 8 =\n").unwrap(), b"Hello");
    }

    #[test]
    fn test_from_base64_invalid() {
        assert!(from_base64("A?==").is_err());
    }

    // ------------------------------------------------------------------------
    // UTF-8 tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_to_utf8_bytes_basic() {
        assert_eq!(to_utf8_bytes("Hello"), vec![72, 101, 108, 108, 111]);
        assert_eq!(to_utf8_bytes("€"), vec![0xE2, 0x82, 0xAC]);
        assert_eq!(to_utf8_bytes("😃"), vec![0xF0, 0x9F, 0x98, 0x83]);
    }

    #[test]
    fn test_from_utf8_bytes_basic() {
        assert_eq!(from_utf8_bytes(&[72, 101, 108, 108, 111]).unwrap(), "Hello");
        assert_eq!(from_utf8_bytes(&[0xE2, 0x82, 0xAC]).unwrap(), "€");
    }

    #[test]
    fn test_from_utf8_bytes_invalid() {
        assert!(from_utf8_bytes(&[0xFF, 0xFE]).is_err());
    }
}

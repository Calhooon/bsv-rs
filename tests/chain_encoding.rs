//! Encoding vectors from bitcoin-sv@6504a3af, as pinned by sibling@50d437b.
#![cfg(feature = "primitives")]

use bsv_rs::primitives::encoding::*;
use bsv_rs::Error;

#[path = "chain_vectors/base58.rs"]
mod vectors;

#[test]
fn node_base58_vectors_with_documented_differences() {
    assert_eq!(vectors::BASE58_ROWS.len(), 12);
    for &(raw, encoded) in vectors::BASE58_ROWS {
        let bytes = hex::decode(raw).unwrap();
        assert_eq!(to_base58(&bytes), encoded);
        if encoded.is_empty() {
            assert!(from_base58(encoded).is_err());
        } else {
            assert_eq!(from_base58(encoded).unwrap(), bytes);
        }
    }
    // bitcoin-sv@6504a3af src/test/base58_tests.cpp:73-80.
    assert!(from_base58("invalid").is_err());
    assert!(from_base58(" \t\n\x0b\x0c\r skip \r\x0c\x0b\n\t ").is_err());
    assert_eq!(from_base58("skip").unwrap(), hex::decode("971a55").unwrap());
}

#[test]
fn node_base58check_fifty_keys() {
    assert_eq!(vectors::BASE58_KEYS.len(), 50);
    for &(encoded, raw, version) in vectors::BASE58_KEYS {
        let payload = hex::decode(raw).unwrap();
        assert_eq!(
            from_base58_check(encoded).unwrap(),
            (vec![version], payload.clone())
        );
        assert_eq!(to_base58_check(&payload, &[version]), encoded);
    }
    // bitcoin-sv@6504a3af src/base58.cpp:143-156, bad checksum and short body.
    let mut raw = from_base58(vectors::BASE58_KEYS[0].0).unwrap();
    let end = raw.len() - 1;
    raw[end] ^= 1;
    assert_eq!(
        from_base58_check(&to_base58(&raw)),
        Err(Error::InvalidChecksum)
    );
    assert!(from_base58_check_with_prefix_length(&to_base58(&[1, 2, 3]), 0).is_err());
}

#[test]
fn node_seven_compact_size_refusals() {
    // bitcoin-sv@6504a3af src/test/serialize_tests.cpp:359-399 and
    // src/serialize.h:336-338. The last row is canonical but over MAX_SIZE.
    let rows = [
        ("fd0000", 3, 0),
        ("fdfc00", 3, 252),
        ("fe00000000", 5, 0),
        ("feffff0000", 5, 65535),
        ("ff0000000000000000", 9, 0),
        ("ffffffff0100000000", 9, 0x01ff_ffff),
        ("ff0000000001000000", 9, 0x1_0000_0000),
    ];
    for (raw, width, value) in rows {
        let bytes = hex::decode(raw).unwrap();
        let error = if value > MAX_COMPACT_SIZE {
            Error::CompactSizeTooLarge(value)
        } else {
            Error::NonCanonicalVarInt { width, value }
        };
        assert_eq!(Reader::new(&bytes).read_compact_size(), Err(error));
        assert_eq!(Reader::new(&bytes).read_var_int_lenient(), Ok(value));
        if value > MAX_COMPACT_SIZE {
            assert_eq!(from_var_int(&bytes), Ok((value, 9)));
        } else {
            assert_eq!(
                from_var_int(&bytes),
                Err(Error::NonCanonicalVarInt { width, value })
            );
        }
    }
}

#[test]
fn node_compact_size_boundaries_and_u64_varints() {
    // bitcoin-sv@6504a3af src/test/serialize_tests.cpp:324-347;
    // src/serialize.h:296-299 adds the writer's MAX_SIZE refusal.
    let mut count = 0;
    for power in 0..32 {
        for value in [(1u64 << power) - 1, 1u64 << power] {
            let mut writer = Writer::new();
            writer.write_compact_size(value).unwrap();
            assert_eq!(
                Reader::new(writer.as_bytes()).read_compact_size(),
                Ok(value)
            );
            count += 1;
        }
    }
    assert_eq!(count, 64);
    for value in [
        0,
        252,
        253,
        65535,
        65536,
        MAX_COMPACT_SIZE,
        MAX_COMPACT_SIZE + 1,
        i64::MAX as u64,
        u64::MAX,
    ] {
        let bytes = to_var_int(value);
        assert_eq!(bytes.len(), var_int_len(value));
        assert_eq!(from_var_int(&bytes), Ok((value, bytes.len())));
        let mut writer = Writer::new();
        writer.write_u8(42);
        if value > MAX_COMPACT_SIZE {
            assert_eq!(
                writer.write_compact_size(value).err(),
                Some(Error::CompactSizeTooLarge(value))
            );
            assert_eq!(writer.as_bytes(), [42]);
        } else {
            writer.write_compact_size(value).unwrap();
            assert_eq!(
                Reader::new(&writer.as_bytes()[1..]).read_compact_size(),
                Ok(value)
            );
        }
        for len in 0..bytes.len() {
            assert!(matches!(
                from_var_int(&bytes[..len]),
                Err(Error::ReaderUnderflow { .. })
            ));
        }
        let mut framed = bytes.clone();
        framed.push(42);
        assert_eq!(from_var_int(&framed), Ok((value, bytes.len())));
    }
}

/// `value` written is `raw`, of the width `var_int_base128_len` gives, and `raw`
/// reads back as `value`, a byte after it left to the caller. Every proper
/// prefix of it ends early.
fn assert_base128(value: u64, raw: &[u8]) {
    assert_eq!(to_var_int_base128(value), raw, "{value}");
    assert_eq!(var_int_base128_len(value), raw.len(), "{value}");
    let framed = [raw, &[42]].concat();
    let mut reader = Reader::new(&framed);
    assert_eq!(reader.read_var_int_base128(), Ok(value));
    assert_eq!(reader.position(), raw.len(), "{value}");
    for len in 0..raw.len() {
        assert_eq!(
            Reader::new(&raw[..len]).read_var_int_base128(),
            Err(Error::ReaderUnderflow {
                needed: 1,
                available: 0
            }),
            "{value} cut to {len} bytes"
        );
    }
}

#[test]
fn node_base128_bit_patterns_and_examples() {
    // SV Node v1.2.3 src/test/serialize_tests.cpp:261-311, the distinct patterns.
    let patterns = [
        (0, "00"),
        (0x7f, "7f"),
        (0x80, "8000"),
        (0x1234, "a334"),
        (0xffff, "82fe7f"),
        (0x12_3456, "c7e756"),
        (0x8012_3456, "86ffc7e756"),
        (0xffff_ffff, "8efefefe7f"),
        (0x7fff_ffff_ffff_ffff, "fefefefefefefefe7f"),
        (0xffff_ffff_ffff_ffff, "80fefefefefefefefe7f"),
    ];
    // SV Node v1.2.3 src/serialize.h:358-363.
    let examples = [
        (0, "00"),
        (1, "01"),
        (127, "7f"),
        (128, "8000"),
        (255, "807f"),
        (256, "8100"),
        (16383, "fe7f"),
        (16384, "ff00"),
        (16511, "ff7f"),
        (65535, "82fe7f"),
        (1 << 32, "8efefeff00"),
    ];
    assert_eq!((patterns.len(), examples.len()), (10, 11));
    for (value, raw) in patterns.into_iter().chain(examples) {
        assert_base128(value, &hex::decode(raw).unwrap());
    }
}

#[test]
fn node_base128_round_trip_loop() {
    // SV Node v1.2.3 src/test/serialize_tests.cpp:207-236: one stream of every number.
    let numbers = || (0..100_000).chain((0..100_000_000_000).step_by(999_999_937));
    assert_eq!(numbers().count(), 100_101);
    let mut writer = Writer::new();
    let mut size = 0;
    for value in numbers() {
        writer.write_var_int_base128(value);
        size += var_int_base128_len(value);
        assert_eq!(writer.len(), size, "{value}");
    }
    let mut reader = Reader::new(writer.as_bytes());
    for value in numbers() {
        assert_eq!(reader.read_var_int_base128(), Ok(value));
    }
    assert!(reader.is_empty());
}

#[test]
fn base128_length_boundaries() {
    // The least number of `len + 1` bytes is 128 + 128^2 + .. + 128^len, written as
    // `len` bytes of 80 and one of 00; the number before it is `len - 1` of ff, then 7f.
    let mut least: u64 = 0;
    for len in 1..=9 {
        least += 1 << (7 * len);
        let mut below = vec![0xff; len - 1];
        below.push(0x7f);
        assert_base128(least - 1, &below);
        let mut above = vec![0x80; len];
        above.push(0);
        assert_base128(least, &above);
    }
    assert_eq!(var_int_base128_len(least), 10);
    assert_base128(u64::MAX - 1, &hex::decode("80fefefefefefefefe7e").unwrap());
    assert_base128(u64::MAX, &hex::decode("80fefefefefefefefe7f").unwrap());
}

#[test]
fn base128_numbers_above_u64_max_are_refused() {
    let rows = [
        // SV Node v1.2.3 src/test/serialize_tests.cpp:244-250.
        ("80".repeat(64), 10),
        ("ff".repeat(64), 9),
        // `u64::MAX` plus one: refused before its tenth byte is read.
        ("80fefefefefefefeff00".to_owned(), 9),
        // The bytes of `u64::MAX` with another byte announced.
        ("80fefefefefefefefeff00".to_owned(), 10),
    ];
    for (raw, read) in rows {
        let bytes = hex::decode(&raw).unwrap();
        let mut reader = Reader::new(&bytes);
        assert_eq!(
            reader.read_var_int_base128(),
            Err(Error::VarIntBase128Overflow),
            "{raw}"
        );
        assert_eq!(reader.position(), read, "{raw}");
    }
}

#[test]
fn base128_gives_each_number_one_encoding() {
    // Every second and third byte after five first bytes, two of them with the high bit.
    let (mut same, mut early) = (0, 0);
    for first in [0x00, 0x01, 0x7f, 0x80, 0xff] {
        for tail in 0..=u16::MAX {
            let [second, third] = tail.to_be_bytes();
            let bytes = [first, second, third];
            let mut reader = Reader::new(&bytes);
            match reader.read_var_int_base128() {
                Ok(value) => {
                    assert_eq!(to_var_int_base128(value), bytes[..reader.position()]);
                    same += 1;
                }
                Err(error) => {
                    assert!(matches!(error, Error::ReaderUnderflow { .. }), "{error}");
                    assert!(bytes.iter().all(|byte| byte & 0x80 != 0));
                    early += 1;
                }
            }
        }
    }
    assert_eq!((same, early), (294_912, 32_768));
}

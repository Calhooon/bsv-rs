#![cfg(test)]
//! The unit tests of `Reader`, `Writer` and the varint helpers, and the TypeScript compatibility tests.

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------------
    // Reader tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_reader_basic() {
        let data = vec![0x01, 0x02, 0x03, 0x04];
        let mut reader = Reader::new(&data);

        assert_eq!(reader.position(), 0);
        assert_eq!(reader.remaining(), 4);
        assert!(!reader.is_empty());

        assert_eq!(reader.read_u8().unwrap(), 0x01);
        assert_eq!(reader.position(), 1);
        assert_eq!(reader.remaining(), 3);
    }

    #[test]
    fn test_reader_u16_le() {
        let data = vec![0x01, 0x02];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_u16_le().unwrap(), 0x0201);
    }

    #[test]
    fn test_reader_u32_le() {
        let data = vec![0x01, 0x02, 0x03, 0x04];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_u32_le().unwrap(), 0x0403_0201);
    }

    #[test]
    fn test_reader_u64_le() {
        let data = vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_u64_le().unwrap(), 0x0807_0605_0403_0201);
    }

    #[test]
    fn test_reader_signed_integers() {
        // i8: -1
        let data = vec![0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_i8().unwrap(), -1);

        // i16: -1
        let data = vec![0xFF, 0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_i16_le().unwrap(), -1);

        // i32: -1
        let data = vec![0xFF, 0xFF, 0xFF, 0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_i32_le().unwrap(), -1);

        // i64: -1
        let data = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_i64_le().unwrap(), -1);
    }

    #[test]
    fn test_reader_underflow() {
        let data = vec![0x01, 0x02];
        let mut reader = Reader::new(&data);
        assert!(reader.read_u32_le().is_err());
    }

    #[test]
    fn test_reader_read_bytes() {
        let data = vec![0x01, 0x02, 0x03, 0x04, 0x05];
        let mut reader = Reader::new(&data);

        assert_eq!(reader.read_bytes(3).unwrap(), &[0x01, 0x02, 0x03]);
        assert_eq!(reader.read_bytes(2).unwrap(), &[0x04, 0x05]);
        assert!(reader.is_empty());
    }

    #[test]
    fn test_reader_read_remaining() {
        let data = vec![0x01, 0x02, 0x03, 0x04, 0x05];
        let mut reader = Reader::new(&data);

        reader.read_u8().unwrap();
        reader.read_u8().unwrap();

        let remaining = reader.read_remaining();
        assert_eq!(remaining, &[0x03, 0x04, 0x05]);
        assert!(reader.is_empty());
    }

    #[test]
    fn test_reader_varint_single_byte() {
        // Values 0x00-0xFC are encoded as single byte
        let data = vec![0x00];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0);

        let data = vec![0xFC];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0xFC);
    }

    #[test]
    fn test_reader_varint_three_bytes() {
        // Values 0xFD-0xFFFF use 0xFD prefix + 2 bytes
        let data = vec![0xFD, 0xFD, 0x00];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0xFD);

        let data = vec![0xFD, 0xFF, 0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0xFFFF);
    }

    #[test]
    fn test_reader_varint_five_bytes() {
        // Values 0x10000-0xFFFFFFFF use 0xFE prefix + 4 bytes
        let data = vec![0xFE, 0x00, 0x00, 0x01, 0x00];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0x10000);

        let data = vec![0xFE, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0xFFFF_FFFF);
    }

    #[test]
    fn test_reader_varint_nine_bytes() {
        // Values > 0xFFFFFFFF use 0xFF prefix + 8 bytes
        let data = vec![0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), 0x0001_0000_0000);

        let data = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_int().unwrap(), u64::MAX);
    }

    #[test]
    fn test_reader_varint_incomplete() {
        // Incomplete 3-byte varint
        let data = vec![0xFD, 0x01];
        let mut reader = Reader::new(&data);
        assert!(reader.read_var_int().is_err());
    }

    #[test]
    fn test_reader_var_bytes() {
        let data = vec![0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f]; // length 5 + "hello"
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_var_bytes().unwrap(), b"hello");
        assert!(reader.is_empty());
    }

    // ------------------------------------------------------------------------
    // Writer tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_writer_basic() {
        let mut writer = Writer::new();
        assert!(writer.is_empty());
        assert_eq!(writer.len(), 0);

        writer.write_u8(0x01);
        assert!(!writer.is_empty());
        assert_eq!(writer.len(), 1);
        assert_eq!(writer.as_bytes(), &[0x01]);
    }

    #[test]
    fn test_writer_u16_le() {
        let mut writer = Writer::new();
        writer.write_u16_le(0x0201);
        assert_eq!(writer.into_bytes(), vec![0x01, 0x02]);
    }

    #[test]
    fn test_writer_u32_le() {
        let mut writer = Writer::new();
        writer.write_u32_le(0x0403_0201);
        assert_eq!(writer.into_bytes(), vec![0x01, 0x02, 0x03, 0x04]);
    }

    #[test]
    fn test_writer_u64_le() {
        let mut writer = Writer::new();
        writer.write_u64_le(0x0807_0605_0403_0201);
        assert_eq!(
            writer.into_bytes(),
            vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }

    #[test]
    fn test_writer_signed_integers() {
        let mut writer = Writer::new();
        writer.write_i8(-1);
        assert_eq!(writer.as_bytes(), &[0xFF]);

        let mut writer = Writer::new();
        writer.write_i16_le(-1);
        assert_eq!(writer.as_bytes(), &[0xFF, 0xFF]);

        let mut writer = Writer::new();
        writer.write_i32_le(-1);
        assert_eq!(writer.as_bytes(), &[0xFF, 0xFF, 0xFF, 0xFF]);

        let mut writer = Writer::new();
        writer.write_i64_le(-1);
        assert_eq!(
            writer.as_bytes(),
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn test_writer_varint_single_byte() {
        // Values 0-252 (0xFC) are encoded as single byte
        let mut writer = Writer::new();
        writer.write_var_int(0);
        assert_eq!(writer.len(), 1);
        assert_eq!(writer.as_bytes(), &[0x00]);

        let mut writer = Writer::new();
        writer.write_var_int(0xFC);
        assert_eq!(writer.len(), 1);
        assert_eq!(writer.as_bytes(), &[0xFC]);
    }

    #[test]
    fn test_writer_varint_three_bytes() {
        // Values 253-65535 use 0xFD prefix + 2 bytes
        let mut writer = Writer::new();
        writer.write_var_int(0xFD);
        assert_eq!(writer.len(), 3);
        assert_eq!(writer.as_bytes(), &[0xFD, 0xFD, 0x00]);

        let mut writer = Writer::new();
        writer.write_var_int(0xFFFF);
        assert_eq!(writer.len(), 3);
        assert_eq!(writer.as_bytes(), &[0xFD, 0xFF, 0xFF]);
    }

    #[test]
    fn test_writer_varint_five_bytes() {
        // Values 0x10000-0xFFFFFFFF use 0xFE prefix + 4 bytes
        let mut writer = Writer::new();
        writer.write_var_int(0x10000);
        assert_eq!(writer.len(), 5);
        assert_eq!(writer.as_bytes(), &[0xFE, 0x00, 0x00, 0x01, 0x00]);

        let mut writer = Writer::new();
        writer.write_var_int(0xFFFF_FFFF);
        assert_eq!(writer.len(), 5);
        assert_eq!(writer.as_bytes(), &[0xFE, 0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn test_writer_varint_nine_bytes() {
        // Values > 0xFFFFFFFF use 0xFF prefix + 8 bytes
        let mut writer = Writer::new();
        writer.write_var_int(0x0001_0000_0000);
        assert_eq!(writer.len(), 9);
        assert_eq!(
            writer.as_bytes(),
            &[0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );

        let mut writer = Writer::new();
        writer.write_var_int(u64::MAX);
        assert_eq!(writer.len(), 9);
        assert_eq!(
            writer.as_bytes(),
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn test_writer_var_bytes() {
        let mut writer = Writer::new();
        writer.write_var_bytes(b"hello");
        assert_eq!(
            writer.into_bytes(),
            vec![0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f]
        );
    }

    #[test]
    fn test_writer_write_bytes() {
        let mut writer = Writer::new();
        writer.write_bytes(&[0x01, 0x02, 0x03]);
        assert_eq!(writer.into_bytes(), vec![0x01, 0x02, 0x03]);
    }

    #[test]
    fn test_writer_chaining() {
        let mut writer = Writer::new();
        writer
            .write_u8(0x01)
            .write_u16_le(0x0302)
            .write_u32_le(0x0706_0504);
        assert_eq!(
            writer.into_bytes(),
            vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
        );
    }

    // ------------------------------------------------------------------------
    // Reader/Writer round-trip tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_reader_writer_roundtrip() {
        let mut writer = Writer::new();
        writer.write_u8(0x01);
        writer.write_u32_le(0x1234_5678);
        writer.write_var_int(0xFFFFF);
        writer.write_var_bytes(b"hello");

        let data = writer.into_bytes();
        let mut reader = Reader::new(&data);

        assert_eq!(reader.read_u8().unwrap(), 0x01);
        assert_eq!(reader.read_u32_le().unwrap(), 0x1234_5678);
        assert_eq!(reader.read_var_int().unwrap(), 0xFFFFF);
        assert_eq!(reader.read_var_bytes().unwrap(), b"hello");
        assert!(reader.is_empty());
    }

    #[test]
    fn test_varint_roundtrip() {
        fn assert_varint_roundtrip(val: u64) {
            let mut writer = Writer::new();
            writer.write_var_int(val);
            let mut reader = Reader::new(writer.as_bytes());
            assert_eq!(reader.read_var_int().unwrap(), val);
        }

        // Single byte (0x00-0xFC)
        assert_varint_roundtrip(0);
        assert_varint_roundtrip(0xFC);

        // 3-byte form (0xFD prefix)
        assert_varint_roundtrip(0xFD);
        assert_varint_roundtrip(0xFFFF);

        // 5-byte form (0xFE prefix)
        assert_varint_roundtrip(0x10000);
        assert_varint_roundtrip(0xFFFF_FFFF);

        // 9-byte form (0xFF prefix)
        assert_varint_roundtrip(0x0001_0000_0000);
        assert_varint_roundtrip(u64::MAX);
    }

    #[test]
    fn test_varint_encoding_size() {
        // Verify correct encoding sizes
        let mut w = Writer::new();
        w.write_var_int(0xFC);
        assert_eq!(w.len(), 1);

        let mut w = Writer::new();
        w.write_var_int(0xFD);
        assert_eq!(w.len(), 3);

        let mut w = Writer::new();
        w.write_var_int(0x10000);
        assert_eq!(w.len(), 5);

        let mut w = Writer::new();
        w.write_var_int(0x0001_0000_0000);
        assert_eq!(w.len(), 9);
    }

    // ------------------------------------------------------------------------
    // TypeScript compatibility tests
    // ------------------------------------------------------------------------

    #[test]
    fn test_ts_hex_conversion() {
        // From utils.test.ts
        assert_eq!(from_hex("1234").unwrap(), vec![0x12, 0x34]);
        assert_eq!(to_hex(&[0, 1, 2, 3]), "00010203");
    }

    #[test]
    fn test_ts_base58_conversion() {
        // From utils.test.ts
        let actual = from_base58("6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV").unwrap();
        assert_eq!(
            to_hex(&actual),
            "02c0ded2bc1f1305fb0faac5e6c03ee3a1924234985427b6167ca569d13df435cfeb05f9d2"
        );

        let actual = from_base58("111z").unwrap();
        assert_eq!(to_hex(&actual), "00000039");

        let actual = to_base58(
            &from_hex("02c0ded2bc1f1305fb0faac5e6c03ee3a1924234985427b6167ca569d13df435cfeb05f9d2")
                .unwrap(),
        );
        assert_eq!(actual, "6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV");

        assert_eq!(to_base58(&[0, 0, 0, 4]), "1115");
    }

    #[test]
    fn test_ts_base58check() {
        // From utils.test.ts - base58check encoding and decoding
        let data = from_hex("f5f2d624cfb5c3f66d06123d0829d1c9cebf770e").unwrap();
        let encoded = to_base58_check(&data, &[0]);
        assert_eq!(encoded, "1PRTTaJesdNovgne6Ehcdu1fpEdX7913CK");

        let (version, decoded) = from_base58_check(&encoded).unwrap();
        assert_eq!(version, vec![0]);
        assert_eq!(decoded, data);

        // Custom prefix test
        let data =
            from_hex("1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD").unwrap();
        let encoded = to_base58_check(&data, &[0x80]);
        assert_eq!(
            encoded,
            "5J3mBbAH58CpQ3Y5RNJpUKPE62SQ5tfcvU2JpbnkeyhfsYB1Jcn"
        );
    }

    #[test]
    fn test_ts_base64() {
        // From utils.test.ts - base64 decoding
        assert_eq!(from_base64("Zg==").unwrap(), vec![102]);
        assert_eq!(from_base64("Zm8=").unwrap(), vec![102, 111]);
        assert_eq!(from_base64("Zm9v").unwrap(), vec![102, 111, 111]);
        assert_eq!(
            from_base64("SGVsbG8=").unwrap(),
            vec![72, 101, 108, 108, 111]
        );
    }

    #[test]
    fn test_ts_utf8() {
        // From utils.test.ts
        assert_eq!(to_utf8_bytes("1234"), vec![49, 50, 51, 52]);

        // Unicode: U+1234 in UTF-8 is [0xE1, 0x88, 0xB4]
        assert_eq!(to_utf8_bytes("\u{1234}"), vec![0xE1, 0x88, 0xB4]);

        // Mixed
        assert_eq!(
            to_utf8_bytes("\u{1234}234"),
            vec![0xE1, 0x88, 0xB4, 50, 51, 52]
        );
    }

    #[test]
    fn test_ts_reader() {
        // From Reader.test.ts
        let buf = vec![0];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_u8().unwrap(), 0);

        // ReadUInt16LE
        let buf = vec![1, 0];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_u16_le().unwrap(), 1);

        // ReadUInt32LE
        let buf = vec![1, 0, 0, 0];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_u32_le().unwrap(), 1);

        // ReadInt8 negative
        let buf = vec![0xFF];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_i8().unwrap(), -1);

        // ReadInt32LE negative
        let buf = vec![0xFF, 0xFF, 0xFF, 0xFF];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_i32_le().unwrap(), -1);
    }

    #[test]
    fn test_ts_writer() {
        // From Writer.test.ts
        let mut writer = Writer::new();
        writer.write_u8(1);
        assert_eq!(to_hex(writer.as_bytes()), "01");

        let mut writer = Writer::new();
        writer.write_i8(-1);
        assert_eq!(to_hex(writer.as_bytes()), "ff");

        let mut writer = Writer::new();
        writer.write_u16_le(1);
        assert_eq!(to_hex(writer.as_bytes()), "0100");

        let mut writer = Writer::new();
        writer.write_i16_le(-1);
        assert_eq!(to_hex(writer.as_bytes()), "ffff");

        let mut writer = Writer::new();
        writer.write_u32_le(1);
        assert_eq!(to_hex(writer.as_bytes()), "01000000");

        let mut writer = Writer::new();
        writer.write_i32_le(-1);
        assert_eq!(to_hex(writer.as_bytes()), "ffffffff");

        let mut writer = Writer::new();
        writer.write_u64_le(1);
        assert_eq!(to_hex(writer.as_bytes()), "0100000000000000");
    }

    #[test]
    fn test_ts_varint_writer() {
        // From Writer.test.ts
        let mut writer = Writer::new();
        writer.write_var_int(1);
        assert_eq!(writer.len(), 1);

        let mut writer = Writer::new();
        writer.write_var_int(1000);
        assert_eq!(writer.len(), 3);

        let mut writer = Writer::new();
        writer.write_var_int(2u64.pow(17));
        assert_eq!(writer.len(), 5);

        let mut writer = Writer::new();
        writer.write_var_int(2u64.pow(33));
        assert_eq!(writer.len(), 9);
    }

    #[test]
    fn test_reader_consumed_since() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut reader = Reader::new(&data);

        // Read 2 bytes, then mark start
        reader.read_u8().unwrap();
        reader.read_u8().unwrap();
        let start = reader.position();
        assert_eq!(start, 2);

        // Read 3 more bytes
        reader.read_u8().unwrap();
        reader.read_u8().unwrap();
        reader.read_u8().unwrap();

        // consumed_since should return bytes [2..5]
        let consumed = reader.consumed_since(start);
        assert_eq!(consumed, &[0x03, 0x04, 0x05]);

        // consumed_since(0) returns everything read so far
        let all = reader.consumed_since(0);
        assert_eq!(all, &[0x01, 0x02, 0x03, 0x04, 0x05]);

        // consumed_since(current position) returns empty slice
        let empty = reader.consumed_since(reader.position());
        assert_eq!(empty, <[u8; 0]>::default());
    }

    #[test]
    fn test_ts_lenient_varint_reader_and_canonical_default() {
        // From Reader.test.ts
        let buf = vec![50];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_var_int().unwrap(), 50);

        let buf = vec![253, 253, 0];
        let mut reader = Reader::new(&buf);
        assert_eq!(reader.read_var_int().unwrap(), 253);

        let mut buf = vec![254, 0, 0, 0, 0];
        buf[1..5].copy_from_slice(&50000u32.to_le_bytes());
        let mut reader = Reader::new(&buf);
        assert_eq!(
            reader.read_var_int(),
            Err(Error::NonCanonicalVarInt {
                width: 5,
                value: 50000
            })
        );
        assert_eq!(Reader::new(&buf).read_var_int_lenient().unwrap(), 50000);
    }

    /// Each reader's `# Errors` section says where the reader stands after a
    /// refusal; this holds every one of those sentences.
    #[test]
    fn a_refused_read_leaves_the_reader_where_its_errors_section_says() {
        type Read = fn(&mut Reader<'_>) -> bool;
        // The fixed-width readers and `read_bytes`, one byte in: the position is unchanged
        // (not back at the start).
        let bytes = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let refusals: [(usize, Read); 9] = [
            (1, |r| r.read_u8().is_err()),
            (1, |r| r.read_i8().is_err()),
            (2, |r| r.read_u16_le().is_err()),
            (2, |r| r.read_i16_le().is_err()),
            (4, |r| r.read_u32_le().is_err()),
            (4, |r| r.read_i32_le().is_err()),
            (8, |r| r.read_u64_le().is_err()),
            (8, |r| r.read_i64_le().is_err()),
            (8, |r| r.read_bytes(8).is_err()),
        ];
        for (width, refused) in refusals {
            let mut reader = Reader::new(&bytes[..width]);
            reader.read_u8().unwrap();
            assert!(refused(&mut reader));
            assert_eq!(reader.position(), 1);
        }

        // A varint that ends early: the prefix stays read.
        let mut reader = Reader::new(&[0xFD, 0x01]);
        assert!(reader.read_var_int().is_err());
        assert_eq!(reader.position(), 1);
        let mut reader = Reader::new(&[0xFD, 0x01]);
        assert!(reader.read_var_int_lenient().is_err());
        assert_eq!(reader.position(), 1);

        // A varint written wider than it needs: the reader stands past it.
        let mut reader = Reader::new(&[0xFD, 0x01, 0x00]);
        assert!(reader.read_var_int().is_err());
        assert_eq!(reader.position(), 3);

        // A compact size above the bound: read past.
        let too_large = to_var_int(MAX_COMPACT_SIZE + 1);
        let mut reader = Reader::new(&too_large);
        assert!(reader.read_compact_size().is_err());
        assert_eq!(reader.position(), too_large.len());

        // A length that does not fit a `usize`: read past.
        #[cfg(target_pointer_width = "32")]
        {
            let wide = to_var_int(u64::from(u32::MAX) + 1);
            let mut reader = Reader::new(&wide);
            assert!(reader.read_var_int_num().is_err());
            assert_eq!(reader.position(), wide.len());
        }

        // A length longer than the bytes left: the length stays read.
        let mut reader = Reader::new(&[0x05, 0xAA, 0xBB]);
        assert!(reader.read_var_bytes().is_err());
        assert_eq!(reader.position(), 1);

        // The writer refuses a compact size above the bound and is unchanged.
        let mut writer = Writer::new();
        writer.write_u8(0x07);
        assert!(writer.write_compact_size(MAX_COMPACT_SIZE + 1).is_err());
        assert_eq!(writer.as_bytes(), &[0x07]);
    }

    // A length prefix read from untrusted input sizes a pre-allocation through
    // a heap-safe helper: the reserved count stays within
    // `isize::MAX / size_of::<T>()`, so a `with_capacity` of the result stays
    // within the `isize::MAX` reservation ceiling. Driven at the extremes so
    // the heap bound, not the count or the bytes left, is the binding term.
    #[test]
    fn a_pre_allocation_count_stays_within_the_allocation_ceiling_1768() {
        use crate::primitives::{bounded_capacity_for, bounded_capacity_for_map};

        #[allow(dead_code)]
        struct Wide([u64; 16]); // 128 bytes, far above any wire minimum
        let elem = size_of::<Wide>();

        // At this extreme the heap ceiling is the binding bound; the helper
        // caps the count by `isize::MAX / size_of::<T>()`.
        let n = bounded_capacity_for::<Wide>(usize::MAX, usize::MAX, 8);
        assert!(
            n <= isize::MAX as usize / elem,
            "count {n} exceeds the isize::MAX reservation ceiling for {elem}-byte elements"
        );

        // The count and the bytes-left bounds still hold for ordinary input.
        assert_eq!(bounded_capacity_for::<Wide>(3, 1_000_000, 8), 3);
        assert_eq!(bounded_capacity_for::<u8>(1000, 40, 1), 40);

        // The map helper over-estimates one slot, so the entry store and the
        // index stay within the ceiling.
        let m = bounded_capacity_for_map::<String, String>(usize::MAX, usize::MAX, 3);
        let slot = size_of::<(u64, String, String)>().saturating_mul(2);
        assert!(
            m <= isize::MAX as usize / slot,
            "map count {m} exceeds the isize::MAX reservation ceiling"
        );
    }

    // A pre-allocation sized from a length prefix reserves at most a fixed
    // budget of heap, whatever the count declares and however many bytes
    // remain: the helper caps the hint and the read loop grows the collection
    // as elements arrive. The honest case reserves its exact count within the
    // budget (no reallocation).
    #[test]
    fn a_wire_prealloc_hint_reserves_a_fixed_budget_whatever_the_count_1768() {
        use crate::primitives::{bounded_capacity_for, bounded_capacity_for_map};

        // One mebibyte: the fixed pre-allocation budget the helpers hold a
        // reservation to.
        const BUDGET: usize = 1 << 20;

        // Driven at the extreme (an unbounded count over unbounded bytes), so
        // the budget, not the count or the bytes left, is the binding term: a
        // `Vec` reservation of a wide pair stays within the budget.
        let items = bounded_capacity_for::<(String, String)>(usize::MAX, usize::MAX, 2);
        assert!(
            items.saturating_mul(size_of::<(String, String)>()) <= BUDGET,
            "a reservation of {items} entries reserves {} bytes, past the \
             {BUDGET}-byte pre-allocation budget",
            items.saturating_mul(size_of::<(String, String)>()),
        );

        // The map helper's budgeted slot (an over-estimate of a stored entry
        // and its index slot) stays within the budget too.
        let entries = bounded_capacity_for_map::<String, String>(usize::MAX, usize::MAX, 2);
        let slot = size_of::<(u64, String, String)>().saturating_mul(2);
        assert!(
            entries.saturating_mul(slot) <= BUDGET,
            "a map reservation of {entries} entries reserves {} bytes, past the \
             {BUDGET}-byte pre-allocation budget",
            entries.saturating_mul(slot),
        );

        // The honest case is unchanged: a count the bytes can hold reserves
        // exactly that count, so no reallocation occurs for valid input within
        // the budget.
        assert_eq!(bounded_capacity_for::<(String, String)>(3, 1_000_000, 2), 3);
        assert_eq!(
            bounded_capacity_for_map::<String, String>(5, 1_000_000, 2),
            5
        );
    }

    // The map helper keeps a real `HashMap`/`hashbrown` allocation within the
    // `isize::MAX` ceiling for any key and value, a wide pair included:
    // `hashbrown` rounds the requested capacity up to
    // `(cap * 8 / 7).next_power_of_two()` buckets and allocates
    // `buckets * (size_of::<(K, V)>() + 1)` bytes, so the helper's count must
    // leave that product within the ceiling for a 64-byte pair.
    #[test]
    fn the_map_hint_keeps_a_hashbrown_allocation_within_isize_max_1768() {
        use crate::primitives::bounded_capacity_for_map;

        // A 64-byte `(K, V)` pair: a 32-byte key to a 32-byte value.
        let cap = bounded_capacity_for_map::<[u8; 32], [u8; 32]>(usize::MAX, usize::MAX, 1);

        // `hashbrown`'s bucket count and its byte allocation for that capacity.
        let buckets = cap
            .saturating_mul(8)
            .saturating_div(7)
            .checked_next_power_of_two()
            .unwrap_or(usize::MAX);
        let elem = size_of::<([u8; 32], [u8; 32])>() + 1; // one control byte a bucket
        let allocation = buckets.saturating_mul(elem);

        assert!(
            allocation <= isize::MAX as usize,
            "a 64-byte-pair map of {cap} entries allocates {allocation} bytes across {buckets} \
             buckets, past the isize::MAX reservation ceiling"
        );
    }

    // `grow_bounded` grows a collection toward a known element count once the
    // fixed-budget pre-allocation is full, and every reservation it makes stays
    // within both the bytes left and the fixed heap budget, whatever the count
    // declares: a bogus count cannot grow a collection past what the remaining
    // bytes can back, and an honest count's capacity ends at the count, not at a
    // push-grown `Vec`'s doubling cap above it (bsv-rs #1768, the grow sibling of
    // the pre-allocation hint; the heap bound this keeps for the whole-BEEF
    // re-read is pinned by `beef_parse_budget_heap_sweep_1609`).
    #[test]
    fn grow_bounded_stays_within_the_bytes_left_and_the_budget_1768() {
        use crate::primitives::{bounded_vec, grow_bounded};

        const BUDGET: usize = 1 << 20;

        #[allow(dead_code)]
        struct Wide([u64; 16]); // 128 bytes, far above any wire minimum
        let elem = size_of::<Wide>();

        // Spare capacity: a no-op, so the read loop pays nothing until the
        // collection is full.
        let mut spare: Vec<Wide> = Vec::with_capacity(4);
        grow_bounded(&mut spare, 1000, usize::MAX, 8);
        assert_eq!(
            spare.capacity(),
            4,
            "a Vec with spare capacity is left alone"
        );

        // Full, a bogus count over few bytes: the reservation is bounded by the
        // bytes left (remaining / min), not the count, so an outside count
        // cannot force a reservation past what the bytes can back.
        let mut tight: Vec<u8> = vec![0u8; 8]; // len == capacity
        grow_bounded(&mut tight, usize::MAX, 20, 1);
        assert!(
            tight.capacity() <= 8 + 20,
            "a full Vec grows only within the {} bytes left, not the bogus count",
            20
        );
        assert!(
            tight.capacity() > 8,
            "a full Vec grows by at least one element"
        );

        // Full, a bogus count over unbounded bytes: the reservation is bounded
        // by the fixed heap budget divided by the element size.
        let mut wide: Vec<Wide> = Vec::with_capacity(1);
        wide.push(Wide([0u64; 16])); // len == capacity == 1
        grow_bounded(&mut wide, usize::MAX, usize::MAX, 8);
        let added = wide.capacity() - 1;
        assert!(
            added.saturating_mul(elem) <= BUDGET,
            "one grow reserved {added} elements ({} bytes), past the {BUDGET}-byte budget",
            added.saturating_mul(elem)
        );

        // Honest growth past the budget-capped pre-allocation lands on exactly
        // the count, not a doubling cap above it. The bytes left back each step.
        let count = 10_000usize; // > BUDGET / elem = 8192, so the Vec must grow
        let mut g: Vec<Wide> = bounded_vec(count, count * elem, 8);
        assert!(
            g.capacity() < count,
            "the pre-allocation was capped below the count"
        );
        for _ in 0..count {
            let remaining = (count - g.len()) * elem;
            grow_bounded(&mut g, count, remaining, 8);
            g.push(Wide([0u64; 16]));
        }
        assert_eq!(g.len(), count);
        assert_eq!(
            g.capacity(),
            count,
            "growth lands exactly on the count, no doubling overshoot"
        );
    }
}

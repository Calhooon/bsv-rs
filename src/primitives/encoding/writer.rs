//! The binary writer: `Writer`, and the varint helpers: `var_int_len`, `to_var_int` and `from_var_int` for the compact size, `var_int_base128_len` and `to_var_int_base128` for the node's base-128 encoding.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::Reader;
use crate::error::{Error, Result};

// ============================================================================
// Binary Writer
// ============================================================================

/// A binary writer for serializing Bitcoin data structures.
///
/// `Writer` provides methods for writing integers in little-endian format
/// and Bitcoin-specific variable-length integers (varints).
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::Writer;
///
/// let mut writer = Writer::new();
/// writer.write_u8(0x01);
/// writer.write_u16_le(0x0002);
/// writer.write_u32_le(0x00000003);
///
/// let data = writer.into_bytes();
/// assert_eq!(data, vec![0x01, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00]);
/// ```
///
/// Its `Debug` prints the buffer as its length, `<N bytes>`: a codec's
/// buffer carries whatever its caller writes, a frame's plaintext among it
/// (#1671).
#[derive(Clone, Default)]
pub struct Writer {
    data: Vec<u8>,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .finish()
    }
}

impl Writer {
    /// Creates a new empty writer.
    #[must_use]
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    /// Creates a new writer with pre-allocated capacity.
    ///
    /// # Arguments
    ///
    /// * `capacity` - The number of bytes to pre-allocate
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            data: Vec::with_capacity(capacity),
        }
    }

    /// Returns the current length of the written data.
    #[must_use]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns true if no data has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns a reference to the written bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the writer and returns the written bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    // ------------------------------------------------------------------------
    // Unsigned integers (little-endian)
    // ------------------------------------------------------------------------

    /// Writes a single unsigned byte.
    pub fn write_u8(&mut self, val: u8) -> &mut Self {
        self.data.push(val);
        self
    }

    /// Writes a 16-bit unsigned integer in little-endian format.
    pub fn write_u16_le(&mut self, val: u16) -> &mut Self {
        self.data.extend_from_slice(&val.to_le_bytes());
        self
    }

    /// Writes a 32-bit unsigned integer in little-endian format.
    pub fn write_u32_le(&mut self, val: u32) -> &mut Self {
        self.data.extend_from_slice(&val.to_le_bytes());
        self
    }

    /// Writes a 64-bit unsigned integer in little-endian format.
    pub fn write_u64_le(&mut self, val: u64) -> &mut Self {
        self.data.extend_from_slice(&val.to_le_bytes());
        self
    }

    // ------------------------------------------------------------------------
    // Signed integers (little-endian)
    // ------------------------------------------------------------------------

    /// Writes a single signed byte.
    pub fn write_i8(&mut self, val: i8) -> &mut Self {
        self.data.push(val.cast_unsigned());
        self
    }

    /// Writes a 16-bit signed integer in little-endian format.
    pub fn write_i16_le(&mut self, val: i16) -> &mut Self {
        self.data.extend_from_slice(&val.to_le_bytes());
        self
    }

    /// Writes a 32-bit signed integer in little-endian format.
    pub fn write_i32_le(&mut self, val: i32) -> &mut Self {
        self.data.extend_from_slice(&val.to_le_bytes());
        self
    }

    /// Writes a 64-bit signed integer in little-endian format.
    pub fn write_i64_le(&mut self, val: i64) -> &mut Self {
        self.data.extend_from_slice(&val.to_le_bytes());
        self
    }

    // ------------------------------------------------------------------------
    // Bitcoin-specific
    // ------------------------------------------------------------------------

    /// Writes a Bitcoin variable-length integer.
    ///
    /// Bitcoin varints are encoded as follows:
    /// - `0x00-0xFC`: 1 byte, value as-is
    /// - `0xFD-0xFFFF`: 3 bytes, `0xFD` prefix + 2 bytes little-endian uint16
    /// - `0x10000-0xFFFFFFFF`: 5 bytes, `0xFE` prefix + 4 bytes little-endian uint32
    /// - `0x100000000-0xFFFFFFFFFFFFFFFF`: 9 bytes, `0xFF` prefix + 8 bytes little-endian uint64
    ///
    /// # Arguments
    ///
    /// * `val` - The value to encode
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::encoding::Writer;
    ///
    /// let mut w = Writer::new();
    /// w.write_var_int(252); // 0xFC - single byte
    /// assert_eq!(w.len(), 1);
    ///
    /// let mut w = Writer::new();
    /// w.write_var_int(253); // 0xFD - needs 3-byte encoding
    /// assert_eq!(w.len(), 3);
    ///
    /// let mut w = Writer::new();
    /// w.write_var_int(0x10000); // needs 5-byte encoding
    /// assert_eq!(w.len(), 5);
    ///
    /// let mut w = Writer::new();
    /// w.write_var_int(0x100000000); // needs 9-byte encoding
    /// assert_eq!(w.len(), 9);
    /// ```
    pub fn write_var_int(&mut self, val: u64) -> &mut Self {
        if val < 0xFD {
            self.data.push(u8::try_from(val).unwrap_or(u8::MAX));
        } else if val <= 0xFFFF {
            self.data.push(0xFD);
            self.write_u16_le(u16::try_from(val).unwrap_or(u16::MAX));
        } else if val <= 0xFFFF_FFFF {
            self.data.push(0xFE);
            self.write_u32_le(u32::try_from(val).unwrap_or(u32::MAX));
        } else {
            self.data.push(0xFF);
            self.data.extend_from_slice(&val.to_le_bytes());
        }
        self
    }

    /// Write canonical CompactSize, refusing values above the node's `MAX_SIZE`.
    /// On error the writer is unchanged. Source: bitcoin-sv@6504a3af
    /// `src/serialize.h:296-313` (sibling #63, #64).
    /// ```
    /// use bsv_rs::primitives::{Writer, MAX_COMPACT_SIZE};
    /// let mut writer = Writer::new();
    /// assert!(writer.write_compact_size(MAX_COMPACT_SIZE + 1).is_err());
    /// assert!(writer.is_empty());
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::CompactSizeTooLarge` for a value above `MAX_COMPACT_SIZE`, the writer
    /// unchanged.
    pub fn write_compact_size(&mut self, value: u64) -> Result<&mut Self> {
        if value > MAX_COMPACT_SIZE {
            return Err(Error::CompactSizeTooLarge(value));
        }
        Ok(self.write_var_int(value))
    }

    /// Writes a number in the node's base-128 encoding, its `VARINT`: another
    /// encoding than the compact size [`write_var_int`](Self::write_var_int)
    /// writes.
    ///
    /// Seven bits a byte, the most significant group first, the high bit set on
    /// every byte but the last, and one subtracted at each step, so each number
    /// has exactly one encoding, of [`var_int_base128_len`] bytes. Source: SV Node
    /// v1.2.3 `src/serialize.h:379-394`.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::encoding::Writer;
    ///
    /// let mut writer = Writer::new();
    /// writer.write_var_int_base128(127).write_var_int_base128(128);
    /// assert_eq!(writer.as_bytes(), [0x7f, 0x80, 0x00]);
    /// ```
    pub fn write_var_int_base128(&mut self, val: u64) -> &mut Self {
        let start = self.data.len();
        // serialize.h:383-390: the groups from the least significant up, the high
        // bit on each but the first, which is the last byte written.
        let mut rest = val;
        self.data.push(low_seven_bits(rest));
        while rest > 0x7F {
            rest = (rest >> 7) - 1;
            self.data.push(0x80 | low_seven_bits(rest));
        }
        // serialize.h:391-393: written from the most significant down.
        if let Some(groups) = self.data.get_mut(start..) {
            groups.reverse();
        }
        self
    }

    // ------------------------------------------------------------------------
    // Byte sequences
    // ------------------------------------------------------------------------

    /// Writes raw bytes.
    ///
    /// # Arguments
    ///
    /// * `data` - The bytes to write
    pub fn write_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.data.extend_from_slice(data);
        self
    }

    /// Writes a variable-length byte sequence (varint length prefix followed by bytes).
    ///
    /// This is commonly used in Bitcoin for scripts and other length-prefixed data.
    ///
    /// # Arguments
    ///
    /// * `data` - The bytes to write
    pub fn write_var_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.write_var_int(data.len() as u64);
        self.data.extend_from_slice(data);
        self
    }
}

/// The node's maximum CompactSize (`bitcoin-sv@6504a3af src/serialize.h:34`).
/// ```
/// assert_eq!(bsv_rs::primitives::MAX_COMPACT_SIZE, u32::MAX as u64);
/// ```
pub const MAX_COMPACT_SIZE: u64 = u32::MAX as u64;

/// Encoded varint width, including its marker (`serialize.h:280-292` at 6504a3af).
/// ```
/// assert_eq!(bsv_rs::primitives::var_int_len(253), 3);
/// ```
#[must_use]
pub const fn var_int_len(value: u64) -> usize {
    match value {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x10000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Encode any u64 in canonical varint form; no CompactSize bound is imposed.
/// ```
/// assert_eq!(bsv_rs::primitives::to_var_int(253), [0xfd, 0xfd, 0]);
/// ```
#[must_use]
pub fn to_var_int(value: u64) -> Vec<u8> {
    let mut writer = Writer::with_capacity(var_int_len(value));
    writer.write_var_int(value);
    writer.into_bytes()
}

/// The low seven bits of `value`: one group of the base-128 encoding.
const fn low_seven_bits(value: u64) -> u8 {
    let [low, ..] = value.to_le_bytes();
    low & 0x7F
}

/// Width in bytes, 1 to 10, of a number in the node's base-128 encoding
/// (SV Node v1.2.3 `src/serialize.h:365-374`). The compact size's width is
/// [`var_int_len`].
/// ```
/// use bsv_rs::primitives::var_int_base128_len;
/// assert_eq!(var_int_base128_len(127), 1);
/// assert_eq!(var_int_base128_len(128), 2);
/// assert_eq!(var_int_base128_len(u64::MAX), 10);
/// ```
#[must_use]
pub const fn var_int_base128_len(value: u64) -> usize {
    let mut rest = value;
    let mut len = 1;
    while rest > 0x7F {
        rest = (rest >> 7) - 1;
        len += 1;
    }
    len
}

/// Encode any u64 in the node's base-128 encoding, as
/// [`Writer::write_var_int_base128`] writes it. The compact size is
/// [`to_var_int`].
/// ```
/// assert_eq!(bsv_rs::primitives::to_var_int_base128(65535), [0x82, 0xfe, 0x7f]);
/// ```
#[must_use]
pub fn to_var_int_base128(value: u64) -> Vec<u8> {
    let mut writer = Writer::with_capacity(var_int_base128_len(value));
    writer.write_var_int_base128(value);
    writer.into_bytes()
}

/// Read a canonical varint prefix and return its value and consumed byte count.
/// Following bytes are left to the caller. Short input returns `ReaderUnderflow`.
/// ```
/// assert_eq!(bsv_rs::primitives::from_var_int(&[0xfd, 0xfd, 0, 42])?, (253, 3));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// `Error::ReaderUnderflow` when the bytes end inside the varint;
/// `Error::NonCanonicalVarInt` for a value written wider than it needs.
pub fn from_var_int(bytes: &[u8]) -> Result<(u64, usize)> {
    let mut reader = Reader::new(bytes);
    let value = reader.read_var_int()?;
    Ok((value, reader.position()))
}

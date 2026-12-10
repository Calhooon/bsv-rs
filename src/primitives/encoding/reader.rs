//! The binary reader: `Reader`, and the two helpers every parser shares, `bounded_capacity` and `fixed_bytes`.

use super::{var_int_len, MAX_COMPACT_SIZE};
use crate::error::{Error, Result};

// ============================================================================
// Binary Reader
// ============================================================================

/// Computes a safe pre-allocation capacity for a collection whose element
/// count was read from untrusted input.
///
/// A malicious length prefix — e.g. a `0xFE`/`0xFF` varint decoding to
/// billions — makes `Vec::with_capacity(count)` abort the process with a
/// capacity-overflow / OOM panic *before a single element is read*. That is a
/// trivially cheap denial-of-service against any streaming parser (and on
/// `wasm32`, where `usize` is 32-bit and the build is `panic = abort`, it is
/// unrecoverable — `.ok()` cannot catch it).
///
/// Bounding the hint by the number of bytes still available (`remaining`)
/// divided by the smallest possible encoded size of one element
/// (`min_elem_bytes`) makes the pre-allocation impossible to inflate past what
/// the buffer could ever actually contain.
///
/// This only affects the *capacity hint*: the element read loop still returns
/// `Err` the instant the buffer is exhausted, so the parse result is unchanged
/// for both valid and invalid input. For valid input `count <= remaining /
/// min_elem_bytes` always holds (each element consumes at least
/// `min_elem_bytes`), so the hint equals `count` and no reallocation occurs.
///
/// `min_elem_bytes` is clamped to a minimum of 1 to avoid division by zero;
/// pass the true minimum encoded size of one element for the tightest bound.
#[inline]
#[must_use]
pub fn bounded_capacity(count: usize, remaining: usize, min_elem_bytes: usize) -> usize {
    count.min(remaining / min_elem_bytes.max(1))
}

/// `bytes` as a fixed-size array; `InvalidDataLength` when its length is not `N`.
#[cfg(any(feature = "block", feature = "compat"))]
#[inline]
pub(crate) fn fixed_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Error::InvalidDataLength {
        expected: N,
        actual: bytes.len(),
    })
}

/// A binary reader for parsing Bitcoin data structures.
///
/// `Reader` provides methods for reading integers in little-endian format
/// and Bitcoin-specific variable-length integers (varints).
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::Reader;
///
/// let data = vec![0x01, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00];
/// let mut reader = Reader::new(&data);
///
/// assert_eq!(reader.read_u8().unwrap(), 0x01);
/// assert_eq!(reader.read_u16_le().unwrap(), 0x0002);
/// assert_eq!(reader.read_u32_le().unwrap(), 0x00000003);
/// assert!(reader.is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Creates a new reader over the given byte slice.
    ///
    /// # Arguments
    ///
    /// * `data` - The data to read from
    ///
    /// # Returns
    ///
    /// A new reader positioned at the beginning
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    /// Returns the number of bytes remaining to be read.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// Returns true if there are no more bytes to read.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Returns the current read position.
    #[must_use]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Returns a slice of the underlying data from `from_pos` to the current position.
    /// Useful for capturing raw bytes consumed by a series of read operations.
    #[must_use]
    pub fn consumed_since(&self, from_pos: usize) -> &'a [u8] {
        &self.data[from_pos..self.pos]
    }

    // ------------------------------------------------------------------------
    // Unsigned integers (little-endian)
    // ------------------------------------------------------------------------

    /// Reads a single unsigned byte.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when no byte remains; the position is unchanged.
    pub fn read_u8(&mut self) -> Result<u8> {
        self.ensure_remaining(1)?;
        let val = self.data[self.pos];
        self.pos += 1;
        Ok(val)
    }

    /// Reads a 16-bit unsigned integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 2 bytes remain; the position is
    /// unchanged.
    pub fn read_u16_le(&mut self) -> Result<u16> {
        self.ensure_remaining(2)?;
        let bytes = [self.data[self.pos], self.data[self.pos + 1]];
        self.pos += 2;
        Ok(u16::from_le_bytes(bytes))
    }

    /// Reads a 32-bit unsigned integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 4 bytes remain; the position is
    /// unchanged.
    pub fn read_u32_le(&mut self) -> Result<u32> {
        self.ensure_remaining(4)?;
        let bytes = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ];
        self.pos += 4;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Reads a 64-bit unsigned integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 8 bytes remain; the position is
    /// unchanged.
    pub fn read_u64_le(&mut self) -> Result<u64> {
        self.ensure_remaining(8)?;
        let bytes = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
            self.data[self.pos + 4],
            self.data[self.pos + 5],
            self.data[self.pos + 6],
            self.data[self.pos + 7],
        ];
        self.pos += 8;
        Ok(u64::from_le_bytes(bytes))
    }

    // ------------------------------------------------------------------------
    // Signed integers (little-endian)
    // ------------------------------------------------------------------------

    /// Reads a single signed byte.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when no byte remains; the position is unchanged.
    pub fn read_i8(&mut self) -> Result<i8> {
        self.ensure_remaining(1)?;
        let val = self.data[self.pos] as i8;
        self.pos += 1;
        Ok(val)
    }

    /// Reads a 16-bit signed integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 2 bytes remain; the position is
    /// unchanged.
    pub fn read_i16_le(&mut self) -> Result<i16> {
        self.ensure_remaining(2)?;
        let bytes = [self.data[self.pos], self.data[self.pos + 1]];
        self.pos += 2;
        Ok(i16::from_le_bytes(bytes))
    }

    /// Reads a 32-bit signed integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 4 bytes remain; the position is
    /// unchanged.
    pub fn read_i32_le(&mut self) -> Result<i32> {
        self.ensure_remaining(4)?;
        let bytes = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ];
        self.pos += 4;
        Ok(i32::from_le_bytes(bytes))
    }

    /// Reads a 64-bit signed integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 8 bytes remain; the position is
    /// unchanged.
    pub fn read_i64_le(&mut self) -> Result<i64> {
        self.ensure_remaining(8)?;
        let bytes = [
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
            self.data[self.pos + 4],
            self.data[self.pos + 5],
            self.data[self.pos + 6],
            self.data[self.pos + 7],
        ];
        self.pos += 8;
        Ok(i64::from_le_bytes(bytes))
    }

    // ------------------------------------------------------------------------
    // Bitcoin-specific
    // ------------------------------------------------------------------------

    /// Reads a canonical Bitcoin variable-length integer.
    ///
    /// Since 0.6.0, wider-than-necessary encodings return `NonCanonicalVarInt`.
    /// The full u64 range is supported; `read_compact_size` also applies the
    /// node's size bound. Source: bitcoin-sv@6504a3af `src/serialize.h:315-340`,
    /// through sibling@50d437b `lean/BsvScript/Tx.lean:45-57`.
    ///
    /// Bitcoin varints are encoded as follows:
    /// - `0x00-0xFC`: 1 byte, value as-is
    /// - `0xFD`: 3 bytes total, `0xFD` prefix + 2 bytes little-endian uint16
    /// - `0xFE`: 5 bytes total, `0xFE` prefix + 4 bytes little-endian uint32
    /// - `0xFF`: 9 bytes total, `0xFF` prefix + 8 bytes little-endian uint64
    ///
    /// # Returns
    ///
    /// The decoded value as a u64
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside the varint;
    /// `Error::NonCanonicalVarInt` for a value written wider than it needs. The
    /// position is not restored on either: it stands past what was read.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::encoding::Reader;
    ///
    /// // Single byte: 0xFC (252)
    /// let mut reader = Reader::new(&[0xFC]);
    /// assert_eq!(reader.read_var_int().unwrap(), 0xFC);
    ///
    /// // 3-byte: 0xFD 0xFD 0x00 (253)
    /// let mut reader = Reader::new(&[0xFD, 0xFD, 0x00]);
    /// assert_eq!(reader.read_var_int().unwrap(), 0xFD);
    /// ```
    pub fn read_var_int(&mut self) -> Result<u64> {
        let start = self.position();
        let value = self.read_var_int_lenient()?;
        let width = self.position() - start;
        if width != var_int_len(value) {
            return Err(Error::NonCanonicalVarInt {
                width: u8::try_from(width).unwrap_or(u8::MAX),
                value,
            });
        }
        Ok(value)
    }

    /// Read a varint with the permissive behavior of 0.5, for legacy byte formats.
    /// ```
    /// use bsv_rs::primitives::Reader;
    /// assert_eq!(Reader::new(&[0xfd, 0, 0]).read_var_int_lenient()?, 0);
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside the varint; the prefix
    /// byte, once read, stays read.
    pub fn read_var_int_lenient(&mut self) -> Result<u64> {
        let prefix = self.read_u8()?;
        match prefix {
            0x00..=0xFC => Ok(u64::from(prefix)),
            0xFD => Ok(u64::from(self.read_u16_le()?)),
            0xFE => Ok(u64::from(self.read_u32_le()?)),
            0xFF => self.read_u64_le(),
        }
    }

    /// Read canonical CompactSize, then enforce the node's `MAX_SIZE`.
    /// Source: bitcoin-sv@6504a3af `src/serialize.h:315-340`, through
    /// bsv-script-lean@50d437b `lean/BsvScript/Tx.lean:45-57` (canonical half).
    /// ```
    /// use bsv_rs::primitives::{Reader, to_var_int, MAX_COMPACT_SIZE};
    /// assert!(Reader::new(&to_var_int(MAX_COMPACT_SIZE + 1)).read_compact_size().is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// The refusals of [`read_var_int`](Self::read_var_int);
    /// `Error::CompactSizeTooLarge` for a value above `MAX_COMPACT_SIZE`, read past.
    pub fn read_compact_size(&mut self) -> Result<u64> {
        let value = self.read_var_int()?;
        if value > MAX_COMPACT_SIZE {
            return Err(Error::CompactSizeTooLarge(value));
        }
        Ok(value)
    }

    /// Reads a Bitcoin varint as a usize, for use as a length.
    ///
    /// This is a convenience method that converts the u64 result to usize.
    /// It will return an error if the value exceeds `usize::MAX` on 32-bit platforms.
    ///
    /// # Errors
    ///
    /// The refusals of [`read_var_int`](Self::read_var_int); `Error::CryptoError`
    /// for a value that does not fit a `usize` (on a 32-bit target), read past.
    pub fn read_var_int_num(&mut self) -> Result<usize> {
        let val = self.read_var_int()?;
        usize::try_from(val)
            .map_err(|_| Error::CryptoError(format!("varint value {val} exceeds maximum usize")))
    }

    // ------------------------------------------------------------------------
    // Byte sequences
    // ------------------------------------------------------------------------

    /// Reads a fixed number of bytes.
    ///
    /// # Arguments
    ///
    /// * `len` - The number of bytes to read
    ///
    /// # Returns
    ///
    /// A slice of the requested bytes
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than `len` bytes remain; the position is
    /// unchanged.
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        self.ensure_remaining(len)?;
        let bytes = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(bytes)
    }

    /// Reads a variable-length byte sequence (varint length prefix followed by bytes).
    ///
    /// This is commonly used in Bitcoin for scripts and other length-prefixed data.
    ///
    /// # Returns
    ///
    /// A slice of the bytes
    ///
    /// # Errors
    ///
    /// The refusals of [`read_var_int_num`](Self::read_var_int_num) for the length,
    /// then of [`read_bytes`](Self::read_bytes) for the bytes; on the second the
    /// length stays read.
    pub fn read_var_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_var_int_num()?;
        self.read_bytes(len)
    }

    /// Reads all remaining bytes.
    ///
    /// # Returns
    ///
    /// A slice containing all bytes from the current position to the end
    pub fn read_remaining(&mut self) -> &'a [u8] {
        let bytes = &self.data[self.pos..];
        self.pos = self.data.len();
        bytes
    }

    // ------------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------------

    fn ensure_remaining(&self, needed: usize) -> Result<()> {
        if self.remaining() < needed {
            Err(Error::ReaderUnderflow {
                needed,
                available: self.remaining(),
            })
        } else {
            Ok(())
        }
    }
}

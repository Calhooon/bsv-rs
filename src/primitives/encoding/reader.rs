//! The binary reader: `Reader`, and the two helpers every parser shares, `bounded_capacity` and `fixed_bytes`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{var_int_len, MAX_COMPACT_SIZE};
use crate::error::{Error, Result};

// ============================================================================
// Binary Reader
// ============================================================================

/// The most heap a wire reader reserves up front for one collection before it
/// reads a single element: a hint, never a limit. One mebibyte comfortably
/// holds every collection this crate's readers pre-size for honest input
/// (tens of thousands of elements of any wire type) with room to spare, and is
/// a small fraction of a 128 MiB Cloudflare Worker's heap. A collection whose
/// honest element count exceeds it is not refused: the read loop grows it as
/// the real elements arrive.
const PREALLOC_BYTE_CEIL: usize = 1 << 20;

/// Computes a pre-allocation capacity for a collection whose element count was
/// read from input.
///
/// The returned count is `min(count, remaining / min_elem_bytes)`: a declared
/// count larger than the bytes left could hold is clamped to what they could
/// hold. `min_elem_bytes` is clamped to a minimum of 1 to avoid division by
/// zero; pass the true minimum encoded size of one element for the tightest
/// bound.
///
/// # A caller's duty
///
/// This returns an element *count*, not a reservation size.
/// `Vec::<T>::with_capacity(n)` reserves `n * size_of::<T>()` bytes at once,
/// which is larger than the count whenever `size_of::<T>()` exceeds
/// `min_elem_bytes`. So a caller that sizes a `Vec::<T>::with_capacity` or a
/// map's `with_capacity_and_hasher` from this count must cap it so the reserved
/// bytes stay within a modest fixed budget, and grow the collection as elements
/// are read: the capacity is a hint, not the collection's final size. Capping
/// the reserved bytes by a fixed budget such as one mebibyte holds the
/// reservation to that budget on every target width while refusing no input.
///
/// This only affects the capacity hint: the element read loop still returns
/// `Err` the instant the buffer is exhausted, so the parse result is unchanged
/// for every input.
#[inline]
#[must_use]
pub fn bounded_capacity(count: usize, remaining: usize, min_elem_bytes: usize) -> usize {
    count.min(remaining / min_elem_bytes.max(1))
}

/// A pre-allocation count for `Vec<T>` read from untrusted input, bounded by
/// the bytes remaining ([`bounded_capacity`]) and by a fixed heap budget
/// ([`PREALLOC_BYTE_CEIL`]) divided by `size_of::<T>()`, so a
/// `Vec::<T>::with_capacity` of the result reserves at most that budget
/// whatever the declared count. A larger honest collection is not refused: the
/// read loop grows it past the hint as the real elements arrive.
#[inline]
#[must_use]
pub(crate) fn bounded_capacity_for<T>(
    count: usize,
    remaining: usize,
    min_elem_bytes: usize,
) -> usize {
    let by_wire = count.min(remaining / min_elem_bytes.max(1));
    let by_budget = PREALLOC_BYTE_CEIL / size_of::<T>().max(1);
    by_wire.min(by_budget)
}

/// A `Vec<T>` pre-sized for a length prefix read from untrusted input, through
/// [`bounded_capacity_for`] so its `with_capacity` reserves at most
/// [`PREALLOC_BYTE_CEIL`] whatever the declared count.
#[inline]
pub(crate) fn bounded_vec<T>(count: usize, remaining: usize, min_elem_bytes: usize) -> Vec<T> {
    Vec::with_capacity(bounded_capacity_for::<T>(count, remaining, min_elem_bytes))
}

/// Grow `v` toward a known `count` of elements being read from input, without
/// the doubling overshoot a push-grown `Vec` holds.
///
/// Called before each `push` once the read loop has filled the fixed-budget
/// pre-allocation [`bounded_vec`] made: while `v` has spare capacity it does
/// nothing, and when `v` is full it reserves exactly the elements still to read
/// ([`bounded_capacity_for`], so no single reservation passes
/// [`PREALLOC_BYTE_CEIL`] and none is larger than the bytes left can back). The
/// elements already read have each consumed their wire bytes, so reserving the
/// rest against the bytes that remain is as safe as the first pre-allocation
/// was, and the capacity ends at the real count rather than at up to twice it
/// (the doubling cap a push-grown `Vec` would sit on). A count the bytes cannot
/// back grows no faster than those bytes allow, as the read loop still returns
/// `Err` the instant the buffer is exhausted.
#[inline]
#[cfg_attr(
    not(feature = "transaction"),
    allow(
        dead_code,
        reason = "the transaction readers grow their input and output Vecs with it"
    )
)]
pub(crate) fn grow_bounded<T>(
    v: &mut Vec<T>,
    count: usize,
    remaining: usize,
    min_elem_bytes: usize,
) {
    if v.len() < v.capacity() {
        return;
    }
    let more = bounded_capacity_for::<T>(count.saturating_sub(v.len()), remaining, min_elem_bytes);
    v.reserve_exact(more.max(1));
}

/// A pre-allocation count for a hash map (`IndexMap`/`HashMap`) keyed from an
/// untrusted count, bounded like [`bounded_capacity_for`] but sizing one stored
/// slot as twice a `(hash, key, value)` triple. That cover absorbs the hash
/// word, the bucket index and the load-factor rounding whichever such map
/// allocates, so the entry store and the index together reserve on the order of
/// [`PREALLOC_BYTE_CEIL`], and always within `isize::MAX`, whatever the declared
/// count. A larger honest map is not refused: it grows past the hint as the
/// real entries arrive.
#[inline]
#[must_use]
#[cfg_attr(
    not(feature = "wallet"),
    allow(
        dead_code,
        reason = "the wallet-wire and certificate-field readers use it"
    )
)]
pub(crate) fn bounded_capacity_for_map<K, V>(
    count: usize,
    remaining: usize,
    min_elem_bytes: usize,
) -> usize {
    let by_wire = count.min(remaining / min_elem_bytes.max(1));
    let per_slot = size_of::<(u64, K, V)>().saturating_mul(2).max(1);
    by_wire.min(PREALLOC_BYTE_CEIL / per_slot)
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
///
/// Its `Debug` prints the buffer as its length, `<N bytes>`, beside the
/// position: a codec's buffer carries whatever its caller reads, a frame's
/// plaintext among it (#1671).
#[derive(Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl core::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reader")
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .field("pos", &self.pos)
            .finish()
    }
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
    ///
    /// # Panics
    ///
    /// When `from_pos` is past the current position: a position this reader
    /// never handed out.
    #[must_use]
    #[allow(
        clippy::indexing_slicing,
        reason = "the documented panic on a position past the current one, the caller's own index; a `Result` here would retype a public door"
    )]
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
        Ok(u8::from_le_bytes(self.read_array::<1>()?))
    }

    /// Reads a 16-bit unsigned integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 2 bytes remain; the position is
    /// unchanged.
    pub fn read_u16_le(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    /// Reads a 32-bit unsigned integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 4 bytes remain; the position is
    /// unchanged.
    pub fn read_u32_le(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    /// Reads a 64-bit unsigned integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 8 bytes remain; the position is
    /// unchanged.
    pub fn read_u64_le(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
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
        Ok(i8::from_le_bytes(self.read_array::<1>()?))
    }

    /// Reads a 16-bit signed integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 2 bytes remain; the position is
    /// unchanged.
    pub fn read_i16_le(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.read_array::<2>()?))
    }

    /// Reads a 32-bit signed integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 4 bytes remain; the position is
    /// unchanged.
    pub fn read_i32_le(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.read_array::<4>()?))
    }

    /// Reads a 64-bit signed integer in little-endian format.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when fewer than 8 bytes remain; the position is
    /// unchanged.
    pub fn read_i64_le(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.read_array::<8>()?))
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
    /// A value up to `u32::MAX` is returned on every target. A value above it
    /// is returned on a 64-bit target and refused on a 32-bit one.
    ///
    /// # Errors
    ///
    /// The refusals of [`read_var_int`](Self::read_var_int); on a 32-bit target
    /// alone, `Error::CryptoError` for a value above `u32::MAX`, the varint
    /// read past.
    pub fn read_var_int_num(&mut self) -> Result<usize> {
        let val = self.read_var_int()?;
        crate::primitives::to_index(val)
            .map_err(|_| Error::CryptoError(format!("varint value {val} exceeds maximum usize")))
    }

    /// Reads a number in the node's base-128 encoding, its `VARINT`: another
    /// encoding than the compact size [`read_var_int`](Self::read_var_int) reads.
    ///
    /// Each byte carries seven bits, the most significant group first, and every
    /// byte but the last has its high bit set. One is added at each byte that is
    /// not the last, so each number has exactly one encoding, of 1 to 10 bytes;
    /// no more than 10 are read. Source: SV Node v1.2.3 `src/serialize.h:397-423`.
    ///
    /// The node refuses a number too large for the integer type it reads into:
    /// for a type narrower than `u64`, convert the number with `try_from`.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside the number;
    /// `Error::VarIntBase128Overflow` for a number above `u64::MAX`. The position
    /// is not restored on either: it stands past what was read.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::encoding::Reader;
    ///
    /// let mut reader = Reader::new(&[0x7f, 0x80, 0x00, 0x82, 0xfe, 0x7f]);
    /// assert_eq!(reader.read_var_int_base128()?, 127);
    /// assert_eq!(reader.read_var_int_base128()?, 128);
    /// assert_eq!(u16::try_from(reader.read_var_int_base128()?), Ok(65535));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    pub fn read_var_int_base128(&mut self) -> Result<u64> {
        let mut value: u64 = 0;
        loop {
            // serialize.h:405-411: a number whose next shift would lose bits is
            // refused before its next byte is read. Ten bytes that each announce
            // another always reach it, so the node's bound of 10 (:407-408) needs no
            // counter here.
            if value > u64::MAX >> 7 {
                return Err(Error::VarIntBase128Overflow);
            }
            // serialize.h:413-417.
            let byte = self.read_u8()?;
            value = (value << 7) | u64::from(byte & 0x7F);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            // serialize.h:418. Only `u64::MAX` with another byte announced has no
            // successor, and the number it begins is above `u64::MAX`.
            value = value.checked_add(1).ok_or(Error::VarIntBase128Overflow)?;
        }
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
        let bytes = self.rest().get(..len).ok_or_else(|| self.underflow(len))?;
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
    /// length stays read. For a length above `u32::MAX` the two targets part: a
    /// 32-bit target refuses it as `Error::CryptoError`, the length read past;
    /// a 64-bit target returns that many bytes when they remain, and refuses
    /// with `Error::ReaderUnderflow`, the length as its `needed`, when they do
    /// not.
    pub fn read_var_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_var_int_num()?;
        self.read_bytes(len)
    }

    /// A count or a length of outside bytes, read by
    /// [`read_compact_size`](Self::read_compact_size): a value above
    /// `MAX_COMPACT_SIZE` (`u32::MAX`, the node's `MAX_SIZE`) is refused at the
    /// count, on every target, and one at it reads on (#1863). Every index of a
    /// supported target holds what is left, so `saturating_usize` narrows
    /// nothing. Every reader of this crate reads its counts and lengths here,
    /// never through [`read_var_int_num`](Self::read_var_int_num).
    pub(crate) fn read_count(&mut self) -> Result<usize> {
        self.read_compact_size()
            .map(crate::primitives::saturating_usize)
    }

    /// A length read by [`read_count`](Self::read_count), then that many bytes:
    /// the refusals of the two, the length read on the second.
    pub(crate) fn read_counted_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_count()?;
        self.read_bytes(len)
    }

    /// Reads all remaining bytes.
    ///
    /// # Returns
    ///
    /// A slice containing all bytes from the current position to the end
    pub fn read_remaining(&mut self) -> &'a [u8] {
        let bytes = self.rest();
        self.pos = self.data.len();
        bytes
    }

    // ------------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------------

    /// The bytes not yet read; empty once the position stands at the end.
    fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or_default()
    }

    /// The next `N` bytes as an array, read past; `ReaderUnderflow` with the
    /// position unchanged when fewer remain.
    #[inline]
    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let bytes = *self
            .rest()
            .first_chunk::<N>()
            .ok_or_else(|| self.underflow(N))?;
        self.pos += N;
        Ok(bytes)
    }

    fn underflow(&self, needed: usize) -> Error {
        Error::ReaderUnderflow {
            needed,
            available: self.remaining(),
        }
    }
}

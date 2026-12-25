//! A streaming reader for one transaction (#1842): the caller hands the bytes in chunks of any
//! size and takes the transaction's parts as they pass, then its txid and its length.
//!
//! The reader holds one field that is not a script, two counters and a SHA-256 state, and
//! allocates nothing: a script is lent from the caller's own chunk, and a count or a length is a
//! number the reader counts down, never a size it reserves.
//!
//! The serialization is the node's (SV Node v1.2.3): the fields in the order of
//! `src/primitives/transaction.h:234-244`, each count and each script length a `CompactSize`
//! read as `src/serialize.h:315-340` reads one, so a length written wider than it needs and one
//! above 32 bits are refused. An output amount is any 64-bit value.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use super::Txid;
use crate::primitives::encoding::fixed_bytes;
use crate::primitives::hash::Sha256d;
use crate::primitives::{saturating_usize, Reader};
use crate::Error;

/// The bytes of an outpoint, which stand before an input's script length.
const OUTPOINT: usize = 36;
/// The bytes of an amount, which stand before an output's script length.
const AMOUNT: usize = 8;
/// The most bytes a `CompactSize` takes.
const LENGTH: usize = 9;

/// One part of a transaction, as a [`TxReader`] yields it.
///
/// `Debug` prints the length of a script's bytes, never the bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxEvent<'b> {
    /// The version.
    Version(u32),
    /// How many inputs follow. A claim until they have passed: size nothing by it.
    InputCount(u64),
    /// An input's outpoint and the length of its unlocking script, whose bytes follow.
    Input {
        /// The transaction the input spends from.
        previous_txid: Txid,
        /// The output it spends.
        index: u32,
        /// How many bytes of script follow. A claim until they have passed.
        script_len: u64,
    },
    /// The next bytes of the script in hand, lent from the caller's chunk: at least one. A script
    /// is as many of these as the chunks cut it into, and an empty script is none.
    Script(&'b [u8]),
    /// The sequence number of the input whose script has passed.
    Sequence(u32),
    /// How many outputs follow. A claim until they have passed: size nothing by it.
    OutputCount(u64),
    /// An output's amount and the length of its locking script, whose bytes follow.
    Output {
        /// The amount: any 64-bit value. Whether it is money is not judged here.
        satoshis: u64,
        /// How many bytes of script follow. A claim until they have passed.
        script_len: u64,
    },
    /// The lock time, the transaction's last field.
    LockTime(u32),
    /// The transaction is complete.
    End {
        /// Its id: the double SHA-256 of every byte read.
        txid: Txid,
        /// How many bytes it took.
        len: u64,
    },
}

// A script's length, never its bytes.
impl fmt::Debug for TxEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Version(version) => f.debug_tuple("Version").field(&version).finish(),
            Self::InputCount(count) => f.debug_tuple("InputCount").field(&count).finish(),
            Self::Input {
                previous_txid,
                index,
                script_len,
            } => f
                .debug_struct("Input")
                .field("previous_txid", &previous_txid)
                .field("index", &index)
                .field("script_len", &script_len)
                .finish(),
            Self::Script(bytes) => write!(f, "Script({} bytes)", bytes.len()),
            Self::Sequence(sequence) => f.debug_tuple("Sequence").field(&sequence).finish(),
            Self::OutputCount(count) => f.debug_tuple("OutputCount").field(&count).finish(),
            Self::Output {
                satoshis,
                script_len,
            } => f
                .debug_struct("Output")
                .field("satoshis", &satoshis)
                .field("script_len", &script_len)
                .finish(),
            Self::LockTime(lock_time) => f.debug_tuple("LockTime").field(&lock_time).finish(),
            Self::End { txid, len } => f
                .debug_struct("End")
                .field("txid", &txid)
                .field("len", &len)
                .finish(),
        }
    }
}

/// What a call to [`TxReader::next`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxStep<'b> {
    /// One part of the transaction.
    Event(TxEvent<'b>),
    /// The chunk is used up and the transaction goes on: call again with the next chunk.
    NeedMore,
    /// The transaction has ended and [`TxEvent::End`] was yielded. Nothing more is read: the
    /// bytes left in the chunk are what follows the transaction.
    Done,
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::TxReadReason;
/// Why a [`TxReader`] refused the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TxReadReason {
    /// The bytes end before the transaction does. The offset is where the missing byte would be.
    Truncated,
    /// A count or a script length written wider than it needs. The offset is its first byte.
    NonCanonicalLength,
    /// A count or a script length above 32 bits, the node's bound. The offset is its first byte.
    LengthTooLarge,
}
}

/// A refusal of a [`TxReader`]: where, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxReadRefusal {
    /// The offset in the transaction of the byte the refusal names.
    pub offset: u64,
    /// What was wrong there.
    pub reason: TxReadReason,
}

crate::util::non_exhaustive::assert_no_drop!(TxReadRefusal, bsv_rs::transaction::TxReadRefusal);

impl fmt::Display for TxReadRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words = match self.reason {
            TxReadReason::Truncated => "the bytes end inside the transaction",
            TxReadReason::NonCanonicalLength => "a length is written wider than it needs",
            TxReadReason::LengthTooLarge => "a length is above 32 bits",
        };
        write!(f, "invalid transaction at byte {}: {words}", self.offset)
    }
}

impl std::error::Error for TxReadRefusal {}

/// A field of a transaction that is no script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Version,
    InputCount,
    /// An input's outpoint and script length.
    Input,
    Sequence,
    OutputCount,
    /// An output's amount and script length.
    Output,
    LockTime,
}

impl Field {
    /// How many bytes the field has before its length, and whether it ends in one.
    fn shape(self) -> (usize, bool) {
        match self {
            Self::Version | Self::Sequence | Self::LockTime => (4, false),
            Self::InputCount | Self::OutputCount => (0, true),
            Self::Input => (OUTPOINT, true),
            Self::Output => (AMOUNT, true),
        }
    }
}

/// What the reader reads next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    Field(Field),
    /// The `left` bytes a script still has, at least one, then the field after it.
    Script {
        left: u64,
        after: Field,
    },
    /// Every byte is read; the end is not yielded yet.
    End,
    Done,
}

impl Next {
    /// The script of `left` bytes, or, when it has none, the field after it.
    fn script(left: u64, after: Field) -> Self {
        if left == 0 {
            Self::Field(after)
        } else {
            Self::Script { left, after }
        }
    }
}

/// Reads one transaction from chunks of any size, in memory that does not grow with it.
///
/// Call [`next`](Self::next) with a chunk until it answers [`TxStep::NeedMore`], then with the
/// next chunk; when the source has no more, [`finish`](Self::finish) says whether the transaction
/// was whole. The parts come in the order of the bytes, and the cuts between chunks change
/// nothing but where a script's bytes are split.
///
/// The reader takes nothing past the transaction's last byte, so a run of transactions is read
/// one after another from one stream, each with a new reader.
///
/// It reads the form and judges nothing else: not a script, an amount, a count of zero or whether
/// two inputs spend one output. Until [`TxEvent::End`] the parts are those of bytes that may
/// still be refused.
///
/// ```
/// use bsv_rs::primitives::from_hex;
/// use bsv_rs::transaction::{Transaction, TxEvent, TxReadRefusal, TxReader, TxStep};
///
/// /// The amounts paid and the txid, the scripts passed over.
/// fn paid<'a>(
///     chunks: impl IntoIterator<Item = &'a [u8]>,
/// ) -> Result<(Vec<u64>, Option<String>), TxReadRefusal> {
///     let (mut reader, mut amounts, mut id) = (TxReader::new(), Vec::new(), None);
///     for mut chunk in chunks {
///         while let TxStep::Event(event) = reader.next(&mut chunk)? {
///             match event {
///                 TxEvent::Output { satoshis, .. } => amounts.push(satoshis),
///                 TxEvent::End { txid, .. } => id = Some(txid.to_string()),
///                 _ => {}
///             }
///         }
///     }
///     reader.finish()?;
///     Ok((amounts, id))
/// }
///
/// let bytes = from_hex(concat!(
///     "01000000", "01", // the version, one input
///     "0000000000000000000000000000000000000000000000000000000000000000", "ffffffff",
///     "025151", "ffffffff", // its script and sequence
///     "01", "00f2052a01000000", "0151", // one output
///     "00000000", // the lock time
/// ))?;
/// let whole = Transaction::from_binary(&bytes)?;
/// assert_eq!(paid(bytes.chunks(7))?, (vec![5_000_000_000], Some(whole.id())));
/// // Cut short, the transaction is refused where its bytes end.
/// assert_eq!(paid([&bytes[..60]]).unwrap_err().offset, 60);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct TxReader {
    next: Next,
    /// The inputs, then the outputs, not begun yet.
    left: u64,
    /// The bytes of the field in hand, as many as `have`.
    field: [u8; OUTPOINT + LENGTH],
    have: usize,
    /// The bytes read, every one of them hashed.
    pos: u64,
    hasher: Sha256d,
    refused: Option<TxReadRefusal>,
}

impl Default for TxReader {
    fn default() -> Self {
        Self::new()
    }
}

// Where the reader stands, never a byte read.
impl fmt::Debug for TxReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxReader")
            .field("next", &self.next)
            .field("pos", &self.pos)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl TxReader {
    /// A reader at the first byte of a transaction.
    #[must_use]
    pub fn new() -> Self {
        Self {
            next: Next::Field(Field::Version),
            left: 0,
            field: [0; OUTPOINT + LENGTH],
            have: 0,
            pos: 0,
            hasher: Sha256d::new(),
            refused: None,
        }
    }

    /// Reads from `input` until one part is complete or `input` is used up, and advances `input`
    /// past what it read.
    ///
    /// [`TxEvent::End`] takes no byte of its own, so it is yielded by the call after
    /// [`TxEvent::LockTime`] even when `input` is empty: call until the answer is no event.
    ///
    /// # Errors
    ///
    /// A [`TxReadRefusal`] at a count or a script length the node refuses. It is terminal: every
    /// later call answers the same refusal and reads nothing.
    pub fn next<'b>(&mut self, input: &mut &'b [u8]) -> Result<TxStep<'b>, TxReadRefusal> {
        if let Some(refusal) = self.refused {
            return Err(refusal);
        }
        match self.next {
            Next::Field(field) => self.read_field(input, field),
            Next::Script { left, after } => Ok(self.lend_script(input, left, after)),
            Next::End => {
                self.next = Next::Done;
                Ok(TxStep::Event(TxEvent::End {
                    txid: Txid::from_wire_bytes(std::mem::take(&mut self.hasher).finalize()),
                    len: self.pos,
                }))
            }
            Next::Done => Ok(TxStep::Done),
        }
    }

    /// The source has ended: whether the transaction had.
    ///
    /// It asks and changes nothing, so it may be called at any point.
    ///
    /// # Errors
    ///
    /// The refusal [`next`](Self::next) answered, if it refused; else
    /// [`TxReadReason::Truncated`] at the offset of the missing byte, unless the lock time was
    /// read whole.
    pub fn finish(&self) -> Result<(), TxReadRefusal> {
        match (self.refused, self.next) {
            (Some(refusal), _) => Err(refusal),
            (None, Next::End | Next::Done) => Ok(()),
            (None, _) => Err(TxReadRefusal {
                offset: self.pos,
                reason: TxReadReason::Truncated,
            }),
        }
    }

    /// Takes up to `n` bytes from `input`: the one place a byte is read, so every byte read is
    /// counted and hashed.
    fn pass<'b>(&mut self, input: &mut &'b [u8], n: usize) -> &'b [u8] {
        let (taken, rest) = input.split_at_checked(n).unwrap_or((*input, &[]));
        *input = rest;
        self.pos = self.pos.saturating_add(taken.len() as u64);
        self.hasher.update(taken);
        taken
    }

    /// Lends what `input` holds of the script in hand.
    fn lend_script<'b>(&mut self, input: &mut &'b [u8], left: u64, after: Field) -> TxStep<'b> {
        let bytes = self.pass(input, saturating_usize(left));
        if bytes.is_empty() {
            return TxStep::NeedMore;
        }
        self.next = Next::script(left.saturating_sub(bytes.len() as u64), after);
        TxStep::Event(TxEvent::Script(bytes))
    }

    /// Reads `field` once `input` has brought it whole.
    fn read_field<'b>(
        &mut self,
        input: &mut &'b [u8],
        field: Field,
    ) -> Result<TxStep<'b>, TxReadRefusal> {
        if !self.gather(input, field) {
            return Ok(TxStep::NeedMore);
        }
        let event = self.take_field(field).map_err(|error| {
            // The bytes before the length are any bytes: what is refused is the length.
            let length = self.have.saturating_sub(field.shape().0) as u64;
            let refusal = TxReadRefusal {
                offset: self.pos.saturating_sub(length),
                reason: match error {
                    Error::NonCanonicalVarInt { .. } => TxReadReason::NonCanonicalLength,
                    Error::CompactSizeTooLarge(_) => TxReadReason::LengthTooLarge,
                    _ => TxReadReason::Truncated,
                },
            };
            self.refused = Some(refusal);
            refusal
        })?;
        self.have = 0;
        Ok(TxStep::Event(event))
    }

    /// Moves bytes from `input` into the field in hand: whether it is whole. A length's first
    /// byte says how many bytes it takes.
    fn gather(&mut self, input: &mut &[u8], field: Field) -> bool {
        let (fixed, counted) = field.shape();
        loop {
            let length = match self.field.get(fixed) {
                _ if !counted => 0,
                Some(0xFD) if self.have > fixed => 3,
                Some(0xFE) if self.have > fixed => 5,
                Some(0xFF) if self.have > fixed => LENGTH,
                _ => 1,
            };
            let missing = (fixed + length).saturating_sub(self.have);
            if missing == 0 {
                return true;
            }
            let bytes = self.pass(input, missing);
            if bytes.is_empty() {
                return false;
            }
            let room = self.field.iter_mut().skip(self.have);
            room.zip(bytes).for_each(|(to, from)| *to = *from);
            self.have += bytes.len();
        }
    }

    /// The event of `field`, whose bytes are whole, and what follows it.
    fn take_field(&mut self, field: Field) -> crate::Result<TxEvent<'static>> {
        let mut bytes = Reader::new(self.field.get(..self.have).unwrap_or_default());
        let (event, next) = match field {
            Field::Version => (
                TxEvent::Version(bytes.read_u32_le()?),
                Next::Field(Field::InputCount),
            ),
            Field::InputCount => {
                self.left = bytes.read_compact_size()?;
                let event = TxEvent::InputCount(self.left);
                (event, Next::Field(self.input_or_outputs()))
            }
            Field::Input => {
                let previous_txid = Txid::from_wire_bytes(fixed_bytes(bytes.read_bytes(32)?)?);
                let index = bytes.read_u32_le()?;
                let script_len = bytes.read_compact_size()?;
                self.left = self.left.saturating_sub(1);
                let event = TxEvent::Input {
                    previous_txid,
                    index,
                    script_len,
                };
                (event, Next::script(script_len, Field::Sequence))
            }
            Field::Sequence => {
                let event = TxEvent::Sequence(bytes.read_u32_le()?);
                (event, Next::Field(self.input_or_outputs()))
            }
            Field::OutputCount => {
                self.left = bytes.read_compact_size()?;
                let event = TxEvent::OutputCount(self.left);
                (event, Next::Field(self.output_or_lock_time()))
            }
            Field::Output => {
                let satoshis = bytes.read_u64_le()?;
                let script_len = bytes.read_compact_size()?;
                self.left = self.left.saturating_sub(1);
                let event = TxEvent::Output {
                    satoshis,
                    script_len,
                };
                (event, Next::script(script_len, self.output_or_lock_time()))
            }
            Field::LockTime => (TxEvent::LockTime(bytes.read_u32_le()?), Next::End),
        };
        self.next = next;
        Ok(event)
    }

    /// The next input, or the outputs' count after the last.
    fn input_or_outputs(&self) -> Field {
        if self.left == 0 {
            Field::OutputCount
        } else {
            Field::Input
        }
    }

    /// The next output, or the lock time after the last.
    fn output_or_lock_time(&self) -> Field {
        if self.left == 0 {
            Field::LockTime
        } else {
            Field::Output
        }
    }
}

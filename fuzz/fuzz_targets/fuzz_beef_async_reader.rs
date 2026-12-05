#![no_main]
//! The asynchronous BEEF reader against the reader over a `Read`: the same
//! bytes judged by `StreamVerifier` over the slice and by
//! `AsyncStreamVerifier` fed the bytes in chunks the input chooses, under one
//! scripted tracker that answers both (`Headers` for the one, `ChainTracker`
//! for the other, one rule behind the two).
//!
//! The layout: byte 0 the mode, byte 1 the chunk figure, the rest the BEEF.
//!
//! - bits 0-1, the chunking: `0` the whole at once, `1` one byte a chunk,
//!   `2` chunks of byte 1 plus one bytes, `3` each chunk's size the next byte
//!   of the BEEF itself modulo 17 (the bytes walked in order, so a size of
//!   zero is a chunk of no bytes and the walk still ends);
//! - bits 2-3, the roots the tracker carries: every root, none, the roots
//!   whose bytes XOR to an even byte, the roots at an even height (a height
//!   past `u32` is carried by neither side, as `MockChainTracker` answers);
//! - bit 4, a mining tip (mainnet's, at height 900,000, or at 100 when byte
//!   1's top bit is set); without it the tracker answers no tip;
//! - bit 5, the structure alone (no script is run);
//! - bit 6, the two budgets: 20,000 units of work and 64 KiB a stack for each
//!   input, so a decline is reached; without it both are uncapped;
//! - bit 7, a named subject: bytes 4 to 35 of the BEEF (the txid an Atomic
//!   prefix names).
//!
//! The assertion is the module's promise that the two give one verdict: the
//! `Verdict` values are equal whole (valid with the same subject and roots,
//! or the same refusal at the same offset, or the same spend refusal, decline
//! or not-judged cause for the same transaction and input), and the
//! asynchronous reader answers the same again for the whole at once. The
//! tracker and the source never fail, so neither reading is an `Err`. The
//! asynchronous reader is driven by `futures::executor::block_on`: no
//! runtime, no socket, no clock; every future of it is ready when polled.
use async_trait::async_trait;
use bsv_rs::transaction::beef_stream::{AsyncByteSource, ChainTip, Hash32, Headers};
use bsv_rs::transaction::{
    AsyncStreamVerifier, ChainTracker, ChainTrackerError, StreamVerifier, Verdict,
};
use libfuzzer_sys::fuzz_target;

/// The work budget and the memory budget of bit 6.
const WORK: u64 = 20_000;
const MEMORY: usize = 64 << 10;

/// The tracker both readers ask: one rule for the roots, one tip.
struct Scripted {
    rule: u8,
    tip: Option<ChainTip>,
}

impl Scripted {
    /// The rule on a root's bytes XORed together (the same in either byte
    /// order) and its height.
    fn carried(&self, xor: u8, height: u32) -> bool {
        match self.rule {
            0 => true,
            1 => false,
            2 => xor % 2 == 0,
            _ => height % 2 == 0,
        }
    }
}

impl Headers for Scripted {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        let xor = root.iter().fold(0, |acc, byte| acc ^ byte);
        u32::try_from(height).is_ok_and(|height| self.carried(xor, height))
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        self.tip
    }
}

#[async_trait]
impl ChainTracker for Scripted {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        // The root arrives as hex text: its bytes XORed, pair by pair.
        let digit = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
        let xor = root.as_bytes().chunks(2).fold(0, |acc, pair| match pair {
            [high, low] => acc ^ (digit(*high) << 4 | digit(*low)),
            _ => acc,
        });
        Ok(self.carried(xor, height))
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Ok(self.tip.map_or(0, |tip| tip.height))
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.tip)
    }
}

/// How the bytes are cut into chunks.
#[derive(Clone, Copy)]
enum Chunking {
    Whole,
    Fixed(usize),
    /// Each size the next of the bytes themselves, modulo 17.
    FromBytes,
}

/// The bytes as an asynchronous source, every chunk ready when asked.
struct Chunks<'a> {
    bytes: &'a [u8],
    at: usize,
    /// The chunks handed out (the index of the byte that sizes the next).
    asked: usize,
    chunking: Chunking,
    whole_given: bool,
}

impl<'a> Chunks<'a> {
    fn new(bytes: &'a [u8], chunking: Chunking) -> Self {
        Chunks {
            bytes,
            at: 0,
            asked: 0,
            chunking,
            whole_given: false,
        }
    }
}

impl AsyncByteSource for Chunks<'_> {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let left = self.bytes.len() - self.at;
        let size = match self.chunking {
            Chunking::Whole => {
                if self.whole_given {
                    return Ok(None);
                }
                self.whole_given = true;
                left
            }
            Chunking::Fixed(size) => {
                if left == 0 {
                    return Ok(None);
                }
                size.min(left)
            }
            Chunking::FromBytes => {
                // One sizing byte a chunk, so the sizes run out with the
                // bytes; what is left then goes in one chunk.
                let Some(byte) = self.bytes.get(self.asked) else {
                    if left == 0 {
                        return Ok(None);
                    }
                    self.at = self.bytes.len();
                    return Ok(Some(self.bytes[self.bytes.len() - left..].to_vec()));
                };
                self.asked += 1;
                usize::from(byte % 17).min(left)
            }
        };
        let chunk = self.bytes[self.at..self.at + size].to_vec();
        self.at += size;
        Ok(Some(chunk))
    }
}

/// What the mode byte chose for both readers.
struct Mode {
    structure_only: bool,
    budgets: bool,
    subject: Option<Hash32>,
}

fn over_a_read(beef: &[u8], tracker: &Scripted, mode: &Mode) -> Verdict {
    let mut reader = if mode.structure_only {
        StreamVerifier::structure_only(beef, tracker, mode.subject)
    } else {
        StreamVerifier::new(beef, tracker, mode.subject)
    };
    if mode.budgets {
        reader.set_work_limit(Some(WORK));
        reader.set_memory_limit(Some(MEMORY));
    }
    reader.run().expect("a slice never fails to read")
}

fn asynchronous(beef: &[u8], tracker: &Scripted, mode: &Mode, chunking: Chunking) -> Verdict {
    let mut reader = if mode.structure_only {
        AsyncStreamVerifier::structure_only(mode.subject)
    } else {
        AsyncStreamVerifier::new(mode.subject)
    };
    if mode.budgets {
        reader.set_work_limit(Some(WORK));
        reader.set_memory_limit(Some(MEMORY));
    }
    let mut source = Chunks::new(beef, chunking);
    futures::executor::block_on(reader.run(&mut source, tracker))
        .expect("neither the source nor the tracker fails")
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, figure], beef)) = data.split_first_chunk::<2>() else {
        return;
    };
    let tracker = Scripted {
        rule: (flags >> 2) & 3,
        tip: (flags & 0x10 != 0).then(|| {
            let height = if figure & 0x80 != 0 { 100 } else { 900_000 };
            ChainTip::new(height, 1_700_000_000)
        }),
    };
    let mode = Mode {
        structure_only: flags & 0x20 != 0,
        budgets: flags & 0x40 != 0,
        subject: (flags & 0x80 != 0)
            .then(|| beef.get(4..36).and_then(|named| named.try_into().ok()))
            .flatten(),
    };
    let chunking = match flags & 3 {
        0 => Chunking::Whole,
        1 => Chunking::Fixed(1),
        2 => Chunking::Fixed(usize::from(figure) + 1),
        _ => Chunking::FromBytes,
    };

    let expected = over_a_read(beef, &tracker, &mode);
    let chunked = asynchronous(beef, &tracker, &mode, chunking);
    assert_eq!(
        chunked, expected,
        "the asynchronous reader and the reader over a Read part on one BEEF"
    );
    if !matches!(chunking, Chunking::Whole) {
        let whole = asynchronous(beef, &tracker, &mode, Chunking::Whole);
        assert_eq!(
            whole, expected,
            "the asynchronous reader parts from the reader over a Read on the whole at once"
        );
    }
});

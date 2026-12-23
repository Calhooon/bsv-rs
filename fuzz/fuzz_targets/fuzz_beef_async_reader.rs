#![no_main]
//! The asynchronous BEEF reader against the reader over a `Read`: the same
//! bytes judged by `StreamVerifier` over the slice and by
//! `AsyncStreamVerifier` fed the bytes in chunks the input chooses, under one
//! scripted tracker that answers both (`Headers` for the one, `ChainTracker`
//! for the other, one rule behind the two).
//!
//! The layout: byte 0 the mode, byte 1 the chunk figure, byte 2 the further
//! settings, the rest the BEEF.
//!
//! Byte 0:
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
//! - bit 6, the two budgets: 20,000 units of work and 64 KiB of memory for each
//!   input, so a decline is reached; without it the work is uncapped and the
//!   memory budget is the default, 32,000,000 bytes for each input;
//! - bit 7, a named subject: bytes 4 to 35 of the BEEF (the txid an Atomic
//!   prefix names).
//!
//! Byte 2, the three settings both forms share by their documented promise
//! (`with_transaction_work_budget` and `with_chain_params` "as" the reader
//! over a `Read`'s; `resume` over the rest "yields the verdict of the
//! whole"):
//!
//! - bit 0, a work budget of 30,000 units across each transaction's inputs
//!   (`with_transaction_work_budget`);
//! - bit 1, mainnet's chain parameters (`with_chain_params`), so the script
//!   word is the node's standard word for the tip the tracker answers;
//! - bits 2-7, a resume: `0` none, else `k` steps of a reader over a `Read`,
//!   its cursor then handed to `AsyncStreamVerifier::resume` with the rest of
//!   the BEEF in the input's chunking, every setting applied again, as the
//!   cursor carries none of them (a cursor between a release and its fold is
//!   among those taken).
//!
//! The assertion is the module's promise that the two give one verdict: the
//! `Verdict` values are equal whole (valid with the same subject and roots,
//! or the same refusal at the same offset, or the same spend refusal, decline
//! or not-judged cause for the same transaction and input), the asynchronous
//! reader answers the same again for the whole at once, and a resumed
//! asynchronous reading answers the verdict of the whole. Every asynchronous
//! reading is also driven once more after its verdict and must answer the same
//! verdict, the reader being terminal once it reaches one (#1512). The tracker
//! and the
//! source never fail, so neither reading is an `Err`. The asynchronous reader
//! Each input is read twice: with no memory budget on the readers, then under
//! a small one drawn from the BEEF's bytes (`support/stream_budget_law.rs`,
//! #91). The readers agree under each, a resumed reading sets the budget again,
//! and the budget moves no verdict but to `Verdict::ReaderDeclined`. The
//! asynchronous reader
//! is driven by `futures::executor::block_on`: no runtime, no socket, no
//! clock; every future of it is ready when polled.
use async_trait::async_trait;
use bsv_rs::block::ChainParams;
use bsv_rs::transaction::beef_stream::{AsyncByteSource, ChainTip, Hash32, Headers};
use bsv_rs::transaction::{
    AsyncStreamVerifier, ChainTracker, ChainTrackerError, Cursor, Progress, StreamMemoryBudget,
    StreamVerifier, Timed, Verdict,
};
use libfuzzer_sys::fuzz_target;

#[path = "support/stream_budget_law.rs"]
mod stream_budget_law;

/// The work budget and the memory budget of bit 6.
const WORK: u64 = 20_000;
const MEMORY: usize = 64 << 10;
/// The per-transaction work budget of byte 2's bit 0.
const TRANSACTION_WORK: u64 = 30_000;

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
            2 => xor.is_multiple_of(2),
            _ => height.is_multiple_of(2),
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
#[derive(Clone)]
struct Mode {
    structure_only: bool,
    budgets: bool,
    subject: Option<Hash32>,
    transaction_work: bool,
    chain: bool,
    /// The steps before the cursor a resumed reading starts from (`0` none).
    resume_at: usize,
    /// The caller's memory budget on the reader (#91): none on the first
    /// reading of an input, then the one drawn from its bytes.
    memory: StreamMemoryBudget,
}

/// The reader over a `Read`, every setting of the mode applied.
fn over_a_read<'a>(
    beef: &'a [u8],
    tracker: &'a Scripted,
    mode: &Mode,
) -> StreamVerifier<&'a [u8], &'a Scripted> {
    let mut reader = if mode.structure_only {
        StreamVerifier::structure_only(beef, tracker, mode.subject)
    } else {
        StreamVerifier::new(beef, tracker, mode.subject)
    };
    if mode.budgets {
        reader.set_work_limit(Some(WORK));
        reader.set_memory_limit(Some(MEMORY));
    }
    if mode.transaction_work {
        reader = reader.with_transaction_work_budget(Some(TRANSACTION_WORK));
    }
    if mode.chain {
        reader = reader.with_chain_params(ChainParams::mainnet());
    }
    reader.with_stream_memory_budget(mode.memory.clone())
}

/// The settings a cursor does not carry, applied to an asynchronous reader.
fn settings(mut reader: AsyncStreamVerifier, mode: &Mode) -> AsyncStreamVerifier {
    if mode.budgets {
        reader.set_work_limit(Some(WORK));
        reader.set_memory_limit(Some(MEMORY));
    }
    if mode.transaction_work {
        reader = reader.with_transaction_work_budget(Some(TRANSACTION_WORK));
    }
    if mode.chain {
        reader = reader.with_chain_params(ChainParams::mainnet());
    }
    reader.with_stream_memory_budget(mode.memory.clone())
}

fn drive(
    mut reader: AsyncStreamVerifier,
    bytes: &[u8],
    tracker: &Scripted,
    chunking: Chunking,
) -> Verdict {
    let mut source = Chunks::new(bytes, chunking);
    let verdict = futures::executor::block_on(reader.run(&mut source, tracker))
        .expect("neither the source nor the tracker fails");
    // Terminal once it reaches a verdict: a re-drive of the held reader on the
    // same source re-answers that verdict (#1512). The tracker never fails, so
    // the first drive always reaches a verdict rather than a retryable error.
    let again = futures::executor::block_on(reader.run(&mut source, tracker))
        .expect("neither the source nor the tracker fails");
    assert_eq!(
        again, verdict,
        "a re-driven asynchronous reader re-answers its verdict"
    );
    verdict
}

fn asynchronous(beef: &[u8], tracker: &Scripted, mode: &Mode, chunking: Chunking) -> Verdict {
    let reader = if mode.structure_only {
        AsyncStreamVerifier::structure_only(mode.subject)
    } else {
        AsyncStreamVerifier::new(mode.subject)
    };
    drive(settings(reader, mode), beef, tracker, chunking)
}

/// The cursor of a reader over a `Read` after `steps` steps, or its verdict
/// when it reaches one before the steps run out.
fn cursor_after(
    beef: &[u8],
    tracker: &Scripted,
    mode: &Mode,
    steps: usize,
) -> Result<Cursor, Verdict> {
    let mut reader = over_a_read(beef, tracker, mode);
    for _ in 0..steps {
        match reader
            .step_until(&mut || false)
            .expect("a slice never fails to read")
        {
            Timed::Paused | Timed::Progress(Progress::Stepped) => {}
            Timed::Progress(Progress::Verdict(verdict)) => return Err(verdict),
        }
    }
    Ok(reader.cursor())
}

fuzz_target!(|data: &[u8]| {
    let Some((&[flags, figure, more], beef)) = data.split_first_chunk::<3>() else {
        return;
    };
    let tracker = Scripted {
        rule: (flags >> 2) & 3,
        tip: (flags & 0x10 != 0).then(|| {
            let height = if figure & 0x80 != 0 { 100 } else { 900_000 };
            ChainTip::new(height, 1_700_000_000)
        }),
    };
    let mut mode = Mode {
        structure_only: flags & 0x20 != 0,
        budgets: flags & 0x40 != 0,
        subject: (flags & 0x80 != 0)
            .then(|| beef.get(4..36).and_then(|named| named.try_into().ok()))
            .flatten(),
        transaction_work: more & 1 != 0,
        chain: more & 2 != 0,
        resume_at: usize::from(more >> 2),
        memory: StreamMemoryBudget::new(),
    };
    let chunking = match flags & 3 {
        0 => Chunking::Whole,
        1 => Chunking::Fixed(1),
        2 => Chunking::Fixed(usize::from(figure) + 1),
        _ => Chunking::FromBytes,
    };

    // With no memory budget, then under the one drawn from the bytes (#91):
    // the readers agree under each, and the budget moves no verdict but to the
    // reader's decline.
    let plain = the_readers_agree(beef, &tracker, &mode, chunking);
    mode.memory = stream_budget_law::drawn_from(beef);
    let bounded = the_readers_agree(beef, &tracker, &mode, chunking);
    stream_budget_law::holds(&plain, &bounded, &mode.memory);
    the_bound_holds_at_every_moment(beef, &tracker, &mode, chunking, &plain);
});

/// The law at every moment (#91): over a `Read`, the budget
/// set after a few steps, and the cursor a decline leaves resumed; on the
/// asynchronous reader, the cursor its decline leaves, resumed under the same
/// budget, declines again and never reads to `Valid`.
fn the_bound_holds_at_every_moment(
    beef: &[u8],
    tracker: &Scripted,
    mode: &Mode,
    chunking: Chunking,
    plain: &Verdict,
) {
    let unbounded = Mode {
        memory: StreamMemoryBudget::new(),
        ..mode.clone()
    };
    stream_budget_law::holds_at_every_moment(
        beef,
        plain,
        &mode.memory,
        || over_a_read(beef, tracker, &unbounded),
        |cursor| {
            let rest = beef.get(usize::try_from(cursor.offset()).ok()?..)?;
            Some(StreamVerifier::resume(cursor, rest, tracker))
        },
    );
    let reader = if mode.structure_only {
        AsyncStreamVerifier::structure_only(mode.subject)
    } else {
        AsyncStreamVerifier::new(mode.subject)
    };
    let mut reader = settings(reader, mode);
    let verdict =
        futures::executor::block_on(reader.run(&mut Chunks::new(beef, chunking), tracker))
            .expect("neither the source nor the tracker fails");
    if !matches!(verdict, Verdict::ReaderDeclined(_)) {
        return;
    }
    let cursor = reader.cursor();
    let Some(rest) = usize::try_from(cursor.offset())
        .ok()
        .and_then(|at| beef.get(at..))
    else {
        return;
    };
    let mut again = settings(AsyncStreamVerifier::resume(cursor), mode);
    let verdict = futures::executor::block_on(again.run(&mut Chunks::new(rest, chunking), tracker))
        .expect("neither the source nor the tracker fails");
    assert!(
        matches!(verdict, Verdict::ReaderDeclined(_)),
        "an asynchronous decline resumed under the same budget answered {verdict:?}"
    );
}

/// The assertion of the module's head under one mode: the verdict the readers
/// agree on.
fn the_readers_agree(beef: &[u8], tracker: &Scripted, mode: &Mode, chunking: Chunking) -> Verdict {
    let expected = over_a_read(beef, tracker, mode)
        .run()
        .expect("a slice never fails to read");
    let chunked = asynchronous(beef, tracker, mode, chunking);
    assert_eq!(
        chunked, expected,
        "the asynchronous reader and the reader over a Read part on one BEEF"
    );
    if !matches!(chunking, Chunking::Whole) {
        let whole = asynchronous(beef, tracker, mode, Chunking::Whole);
        assert_eq!(
            whole, expected,
            "the asynchronous reader parts from the reader over a Read on the whole at once"
        );
    }
    if mode.resume_at > 0 {
        let resumed = match cursor_after(beef, tracker, mode, mode.resume_at) {
            Ok(cursor) => {
                let at = usize::try_from(cursor.offset())
                    .ok()
                    .filter(|at| *at <= beef.len())
                    .expect("a cursor names a position inside the bytes read");
                let reader = settings(AsyncStreamVerifier::resume(cursor), mode);
                drive(reader, &beef[at..], tracker, chunking)
            }
            Err(verdict) => verdict,
        };
        assert_eq!(
            resumed, expected,
            "an asynchronous reading resumed from a cursor parts from the verdict of the whole"
        );
    }
    expected
}

#![no_main]
//! A stream cursor's reader and the resume it hands its answer to: bytes 0-1
//! the cursor's length (`u16`, little-endian), then the cursor's bytes for
//! `Cursor::from_binary`, then the rest of a BEEF for `StreamVerifier::resume`
//! under headers that carry every root, a work budget and a memory budget, and
//! a clock that pauses the reading at every other input. The assertion is that
//! each returns a verdict and never panics; the target also checks a round
//! trip: a cursor the reader accepts writes bytes that read back to the same
//! bytes, tip and subject, and so does every cursor the resumed reading takes
//! between its steps while its position stands below `u64::MAX`. A cursor's
//! counters are any value its writer can write, so the reading adds to them by
//! saturating sums; a position that reaches `u64::MAX` (a stream past 2^64
//! bytes) names no byte faithfully, and the cursor taken there is not held to
//! the round trip (the reader may refuse an entry recorded past it). The
//! resumed reading is also run to its verdict with no memory budget on the
//! reader and under a small one drawn from the input
//! (`support/stream_budget_law.rs`, #91): the budget moves no verdict but to
//! `Verdict::ReaderDeclined`, and the cursor taken at a decline round trips;
//! the same budget set after a few steps declines or answers the same, and the
//! cursor a decline leaves never reads to `Valid` under it again.
use bsv_rs::transaction::beef_stream::{Hash32, HeadersFn};
use bsv_rs::transaction::{
    verify_stream, Cursor, Progress, StreamMemoryBudget, StreamVerifier, Timed, Verdict,
};
use libfuzzer_sys::fuzz_target;
use std::io::{self, Read};

#[path = "support/stream_budget_law.rs"]
mod stream_budget_law;

/// The steps a reading is given before the target stops it (each step reads
/// at least one byte or releases one held transaction, so a reading of the
/// input's bytes ends well inside it).
const STEPS: usize = 1 << 16;

fn round_trips(cursor: &Cursor) {
    let bytes = cursor.to_binary();
    let again = Cursor::from_binary(&bytes).expect("a cursor the writer wrote reads back");
    assert_eq!(again.to_binary(), bytes);
    assert_eq!(again.tip(), cursor.tip());
    assert_eq!(again.subject(), cursor.subject());
}

/// Headers that carry every root.
type EveryRoot = HeadersFn<fn(u64, &Hash32) -> bool>;

/// A reading resumed from `cursor` over `rest`, the work and script memory
/// limits of the target set.
fn opened<'a>(cursor: Cursor, rest: &'a [u8]) -> StreamVerifier<&'a [u8], EveryRoot> {
    let every: fn(u64, &Hash32) -> bool = |_, _| true;
    let mut reader = StreamVerifier::resume(cursor, rest, HeadersFn(every));
    reader.set_work_limit(Some(1_000_000));
    reader.set_memory_limit(Some(1 << 20));
    reader
}

/// The verdict of a reading resumed from `cursor` under `budget`, the work and
/// script memory limits of the target set, when it comes within the steps.
fn resumed(cursor: &Cursor, rest: &[u8], budget: StreamMemoryBudget) -> Option<Verdict> {
    let mut reader = opened(cursor.clone(), rest).with_stream_memory_budget(budget);
    for _ in 0..STEPS {
        match reader.step().expect("a slice never fails to read") {
            Progress::Stepped => {}
            Progress::Verdict(verdict) => {
                // A decline is a place to continue from: its cursor is one the
                // writer writes.
                let taken = reader.cursor();
                if matches!(verdict, Verdict::ReaderDeclined(_)) && taken.offset() < u64::MAX {
                    round_trips(&taken);
                }
                return Some(verdict);
            }
        }
    }
    None
}

/// A `Read` source that hands out the leading `break_at` bytes and then fails:
/// a transport that cuts partway through the stream.
struct CutAt<'a> {
    bytes: &'a [u8],
    at: usize,
    break_at: usize,
}

impl Read for CutAt<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.break_at {
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "cut"));
        }
        let end = (self.at + buf.len()).min(self.break_at);
        let n = end - self.at;
        buf.get_mut(..n)
            .unwrap_or_default()
            .copy_from_slice(self.bytes.get(self.at..end).unwrap_or_default());
        self.at = end;
        Ok(n)
    }
}

/// A source cut mid-stream never changes the verdict: reading `body` with a
/// transport that fails at `break_at` bytes, then resuming from the cursor over
/// a fresh source, reaches the verdict of a straight read of the whole
/// (bsv-rs#1793). Only compared when the cut stopped the reading short of a
/// verdict; always a no-panic assertion.
fn cut_resume_matches_whole(body: &[u8], break_at: usize) {
    if break_at >= body.len() {
        return;
    }
    let Ok(whole) = verify_stream(body, HeadersFn(|_: u64, _: &Hash32| true), None) else {
        return;
    };
    let mut reader = StreamVerifier::new(
        CutAt {
            bytes: body,
            at: 0,
            break_at,
        },
        HeadersFn(|_: u64, _: &Hash32| true),
        None,
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            // A verdict before the cut: the reading did not stop short, so
            // there is no mid-stream cursor to compare.
            Ok(Progress::Verdict(_)) => return,
            Err(_) => break,
        }
    }
    let cursor = reader.cursor();
    let Some(rest) = body.get(cursor.offset() as usize..) else {
        return;
    };
    if let Ok(resumed) =
        StreamVerifier::resume(cursor, rest, HeadersFn(|_: u64, _: &Hash32| true)).run()
    {
        assert_eq!(
            resumed, whole,
            "a mid-stream source cut changed the verdict"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((len, body)) = data.split_first_chunk::<2>() else {
        return;
    };
    let len = usize::from(u16::from_le_bytes(*len)).min(body.len());
    // A source cut at `len` bytes into `body` never changes the verdict
    // (bsv-rs#1793): the cursor taken after the cut resumes to the verdict a
    // straight read of the whole reaches, valid or a refusal.
    cut_resume_matches_whole(body, len);
    let (stored, rest) = body.split_at(len);
    let Ok(cursor) = Cursor::from_binary(stored) else {
        return;
    };
    round_trips(&cursor);
    // The caller's memory budget (#91), a small one drawn from the bytes: a
    // resumed reading under it answers what it answers with none, or the
    // reader's decline.
    let budget = stream_budget_law::drawn_from(data);
    if let (Some(plain), Some(bounded)) = (
        resumed(&cursor, rest, StreamMemoryBudget::new()),
        resumed(&cursor, rest, budget.clone()),
    ) {
        stream_budget_law::holds(&plain, &bounded, &budget);
        // The budget set mid-reading, and the cursor a decline leaves resumed:
        // its offset is the stream's, the rest starts at the stored cursor's.
        let start = cursor.offset();
        stream_budget_law::holds_at_every_moment(
            data,
            &plain,
            &budget,
            || opened(cursor.clone(), rest),
            |taken| {
                // A stored cursor whose offsets would pass `u64::MAX` saturates
                // there, so a cursor taken later names no place in `rest`.
                start.checked_add(u64::try_from(rest.len()).ok()?)?;
                let at = usize::try_from(taken.offset().checked_sub(start)?).ok()?;
                Some(opened(taken, rest.get(at..)?))
            },
        );
    }
    let headers = HeadersFn(|_: u64, _: &Hash32| true);
    let mut reader = StreamVerifier::resume(cursor, rest, headers);
    reader.set_work_limit(Some(1_000_000));
    reader.set_memory_limit(Some(1 << 20));
    let mut tick = false;
    for _ in 0..STEPS {
        let step = reader
            .step_until(&mut || {
                tick = !tick;
                tick
            })
            .expect("a slice never fails to read");
        match step {
            Timed::Paused | Timed::Progress(Progress::Stepped) => {
                let taken = reader.cursor();
                if taken.offset() < u64::MAX {
                    round_trips(&taken);
                }
            }
            Timed::Progress(Progress::Verdict(_)) => return,
        }
    }
});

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
//! the round trip (the reader may refuse an entry recorded past it).
use bsv_rs::transaction::beef_stream::{Hash32, HeadersFn};
use bsv_rs::transaction::{Cursor, Progress, StreamVerifier, Timed};
use libfuzzer_sys::fuzz_target;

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

fuzz_target!(|data: &[u8]| {
    let Some((len, body)) = data.split_first_chunk::<2>() else {
        return;
    };
    let len = usize::from(u16::from_le_bytes(*len)).min(body.len());
    let (stored, rest) = body.split_at(len);
    let Ok(cursor) = Cursor::from_binary(stored) else {
        return;
    };
    round_trips(&cursor);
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

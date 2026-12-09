#![no_main]
//! The shipped chunk parse against the walk of before (#601 step 6): on any
//! bytes, `Script::chunks`, `Script::truncated_push` and the bounded parse
//! `chunks_bounded` answer what the two hand-written walks of before answer
//! (`support/chunk_walk_before_601.rs`, which shares no code with the crate's
//! cursor): the same chunks, the same truncated push, and under a budget
//! chosen by the input the same chunks or the same decline with the same
//! figures. Built under `shipped`, so the parse is fuzzed as a consumer
//! builds it. Never panics.
use bsv_rs::script::{Script, ScriptChunk, ScriptResource};
use bsv_rs::Error;
use libfuzzer_sys::fuzz_target;

#[path = "support/chunk_walk_before_601.rs"]
mod walk_before;

use walk_before::{oracle_parse, oracle_truncated, OpData};

fn as_op_data(chunks: &[ScriptChunk]) -> Vec<OpData> {
    chunks.iter().map(|c| (c.op, c.data.clone())).collect()
}

fuzz_target!(|data: &[u8]| {
    // The first two bytes choose a budget in chunk headers; the rest is the
    // script.
    let (budget_chunks, bytes) = match data {
        [a, b, rest @ ..] => (usize::from(u16::from_le_bytes([*a, *b])), rest),
        _ => (0, data),
    };
    let unit = core::mem::size_of::<ScriptChunk>();
    let (want, none) = oracle_parse(bytes, true, usize::MAX, unit);
    assert!(none.is_none());

    let script = Script::from_binary(bytes).expect("from_binary reads any bytes");
    assert_eq!(as_op_data(script.chunks()), want, "the chunks");
    assert_eq!(
        script.truncated_push(),
        oracle_truncated(bytes),
        "the truncated push"
    );

    // The budget a little off a whole number of headers too.
    for budget in [
        budget_chunks * unit,
        (budget_chunks * unit).saturating_sub(1),
    ] {
        let (partial, decline) = oracle_parse(bytes, true, budget, unit);
        let fresh = Script::from_binary(bytes).expect("from_binary reads any bytes");
        match (fresh.chunks_bounded(Some(budget)), decline) {
            (Ok(chunks), None) => assert_eq!(as_op_data(&chunks), partial, "budget {budget}"),
            (Err(Error::ScriptResourceLimit(limit)), Some((limit_want, attempted_want))) => {
                assert!(matches!(limit.resource, ScriptResource::ElementSize));
                assert_eq!(
                    (limit.limit, limit.attempted, limit.work_spent),
                    (limit_want, attempted_want, None),
                    "the decline's figures at budget {budget}"
                );
            }
            (got, want) => panic!("budget {budget}: got {got:?}, want {want:?}"),
        }
    }
});

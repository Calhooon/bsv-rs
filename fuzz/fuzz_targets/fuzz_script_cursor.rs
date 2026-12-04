#![no_main]
//! The in-place instruction cursor (#601, behind the unstable
//! `a8-read-in-place` feature) against the chunk parse on any bytes: the
//! cursor's walk yields the chunk parse's opcodes and data in order, the
//! truncated bit sits on the instruction `Script::truncated_push` names,
//! `count_from` from every instruction boundary at the depth the walk carried
//! there equals the instructions left, and `push_only` agrees with
//! `Script::is_push_only`. Never panics.
use bsv_rs::script::{cursor_push_only_for_test, cursor_walk_for_test, Script};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(script) = Script::from_binary(data) else {
        return;
    };
    let chunks = script.chunks();
    let steps = cursor_walk_for_test(data);
    assert_eq!(steps.len(), chunks.len());
    for (k, ((op, range, truncated, left), chunk)) in steps.iter().zip(chunks.iter()).enumerate() {
        assert_eq!(*op, chunk.op);
        assert_eq!(range.clone().map(|r| data[r].to_vec()), chunk.data);
        assert_eq!(*truncated, script.truncated_push() == Some(k));
        assert_eq!(*left, chunks.len() - k);
    }
    assert_eq!(cursor_push_only_for_test(data), script.is_push_only());
});

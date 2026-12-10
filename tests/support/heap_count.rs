//! The heap blocks and bytes a closure allocates, counted through the
//! process-wide `dhat` profiler as the least of several repeats.
//!
//! A `dhat` profiler counts the heap of every thread of the process, and a test
//! binary is never one thread: libtest's main thread starts the test's thread
//! and then waits on a channel for its answer, and the earliest time it blocks
//! to receive it allocates the channel's waiting context (three blocks of 48,
//! 64 and 96 bytes on a 64-bit host, `std::sync::mpmc`'s `Context` and its
//! waker list among them).
//! On a loaded host that thread can be descheduled before it gets there, so
//! those blocks land inside a section the test is counting, under `cargo test`
//! and under `cargo nextest` alike (one process a test does not make it one
//! thread). Read once, a count is then too high by them.
//!
//! Another thread can only ADD to a count, and each of the harness's blocks is
//! allocated once (once in the life of the process, or once a test in a binary
//! of several tests). So of [`REPEATS`] counts of one closure at least one
//! holds none of them while they number fewer than [`REPEATS`] (with one test
//! in the process, as `cargo nextest` runs a test, libtest's are five at most:
//! the three above, and its running test map and timeout queue when it runs
//! tests on several threads; in a binary of several tests under `cargo test`
//! the next test's thread spawn and a finished test's report add a few more,
//! each once a test), and a block the closure itself allocates on every call
//! is in every count (a cache the closure fills through a value it captures
//! is filled by the earliest run alone, so a test warms it before it counts,
//! as `transaction_held_output_alloc_1180.rs` does). The least count is
//! therefore the closure's own per-call cost, and a block more a call in the
//! code under test still shows in it: an equality on it stays an equality. A
//! block the code allocates once a process (a lazily filled static or
//! thread-local) is in the earliest count alone, and so is not in the answer;
//! a test of such a block reads it otherwise.
//!
//! The rule that heap-count tests read their counts here alone is
//! `tests/arch_heap_measuring_tests_take_the_guard.rs`'s.

/// How many times the closure is counted; more than the harness's one-time
/// blocks of a process that runs one test, so one count at least is free of
/// them.
pub(crate) const REPEATS: usize = 8;

/// One count: the blocks and bytes allocated while the profiler ran, and the
/// bytes of those blocks still live when it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Counted {
    pub blocks: u64,
    pub bytes: u64,
    pub live: usize,
}

/// Runs `prepare`, then starts a `dhat` testing profiler and runs `measured`
/// on what was prepared, [`REPEATS`] times, and answers the least count of
/// `measured` (by blocks, then bytes, then live bytes) with the value that
/// count's run returned. `prepare` runs before the profiler starts and every
/// value returned is dropped after it stops, so neither is counted, and a
/// block allocated before the count and freed inside it moves no figure. No
/// other profiler may be running.
pub(crate) fn least_heap<P, T>(
    mut prepare: impl FnMut() -> P,
    mut measured: impl FnMut(P) -> T,
) -> (Counted, T) {
    let mut least: Option<(Counted, T)> = None;
    for _ in 0..REPEATS {
        let input = prepare();
        let profiler = dhat::Profiler::builder().testing().build();
        let value = measured(input);
        let stats = dhat::HeapStats::get();
        drop(profiler);
        let counted = Counted {
            blocks: stats.total_blocks,
            bytes: stats.total_bytes,
            live: stats.curr_bytes,
        };
        let key = |c: &Counted| (c.blocks, c.bytes, c.live);
        if least
            .as_ref()
            .is_none_or(|(held, _)| key(&counted) < key(held))
        {
            least = Some((counted, value));
        }
    }
    least.expect("REPEATS is above zero")
}

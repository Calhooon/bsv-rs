//! The peak of the heap a reading takes through the process-wide `dhat`
//! profiler, read again where another thread's blocks can have carried it past
//! its bound.
//!
//! A `dhat` profiler counts every thread of the process, and libtest's own
//! thread allocates while a test runs: as it starts the tests after it, files
//! each in its table and its queue of timeouts, and records one's end
//! (`heap_count.rs` names the blocks; 6,761 bytes were read in one reading of
//! the 32-bit release run). A lock the tests of a file share does not hold
//! that thread back. A peak judged at the exact bytes a step reserves, or
//! within a few thousand of them, then fails with no byte of the code's own
//! past the bound.
//!
//! Another thread only ADDS to a reading, and each of its blocks is allocated
//! once, so it is in one reading alone (a profiler counts no block allocated
//! before it started). The code's own allocations are in every one: a reading
//! within the bound shows the code within it, and code that passes the bound
//! passes it in all of them. A block the code makes once a thread (the
//! transform's twiddle tables) is in every reading only where each is taken on
//! a new thread.

// A shared test helper included by several test binaries; not every binary uses
// every item, so an item unused in one of them is not dead code of the suite.
#![allow(dead_code)]

/// The readings taken at most of one peak.
pub(crate) const READINGS: usize = 5;

/// The least of up to [`READINGS`] of `reading`: another is taken only while
/// the least is past `bound`, so its verdict beside `bound` is that of them
/// all. `reading` starts its profiler itself and prepares what it reads anew.
pub(crate) fn least_within(bound: u64, mut reading: impl FnMut() -> u64) -> u64 {
    let mut least = reading();
    for _ in 1..READINGS {
        if least <= bound {
            break;
        }
        least = least.min(reading());
    }
    least
}

/// `reading` on a thread of its own, which holds nothing an earlier one made
/// for its thread.
#[allow(dead_code)] // not every file that reads a peak reads one kept by a thread
pub(crate) fn on_a_new_thread<T: Send>(reading: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(reading).join().unwrap())
}

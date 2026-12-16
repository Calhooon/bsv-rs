//! The address door allocates only a short refusal for an over-long Base58
//! string (#1723).
//!
//! Measured by this binary's own `dhat` allocator: the over-long input is built
//! before the profiler starts, so the figure is only the door's own allocation
//! and is deterministic and portable.
//! The bound refuses a string too long to be an address and allocates only its
//! short message, so the peak stays well under 16 KiB.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::script::Address;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[test]
fn the_address_door_allocates_only_a_short_refusal_for_an_over_long_string() {
    // Far longer than the 35 characters any 25-byte value can take. The string
    // is built before the profiler so only the door's own allocation is counted.
    let over_long = "z".repeat(150_000);

    let profiler = dhat::Profiler::builder().testing().build();
    let refused = Address::new_from_string(&over_long);
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);

    assert!(refused.is_err(), "the over-long address is refused");
    // The refusal allocates only its short message, so the peak stays small.
    assert!(
        peak < 16 * 1024,
        "the over-long address allocated more than a short refusal: peak {peak} bytes"
    );
}

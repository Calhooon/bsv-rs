//! A hit of `CachedKeyDeriver` asks the heap for nothing (#92). Its cache key
//! was built by `format!` from the lower-cased protocol name, the invoice
//! number and the counterparty's hex: 9 blocks, 355 bytes a hit of the
//! bench's shape (`benches/sign_paths.rs`, `sign_paths/cached_deriver_hit`).
//! It is now written on the stack, so a hit of each cache (public, private,
//! symmetric and the raw derivation's) is 0 blocks; that the key is today's,
//! byte for byte, is `src/wallet/cached_key_deriver_key_tests.rs`'s.
//! Beside it, the bytes a deriver holds as its caches fill, now that each
//! cache's table holds a pointer where it held the key (#92).
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions

use bsv_rs::primitives::PrivateKey;
use bsv_rs::wallet::{CachedKeyDeriver, Counterparty, KeyDeriverApi, Protocol, SecurityLevel};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The one dhat profiler of this process, whose heap figures are the whole
/// process's: EVERY test of this binary takes this guard as its opening
/// statement and holds it for its whole body, so no neighbour allocates while
/// another counts its blocks. `tests/arch_heap_measuring_tests_take_the_guard.rs`
/// holds the rule.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the guard; a poisoned lock still serializes the next test.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The bench's keys: 0x11 bytes with the tag last.
fn key(tag: u8) -> PrivateKey {
    let mut bytes = [0x11; 32];
    bytes[31] = tag;
    PrivateKey::from_bytes(&bytes).unwrap()
}

#[test]
fn a_hit_of_every_cache_makes_no_heap_block_92() {
    let _serial = serial();
    let deriver = CachedKeyDeriver::new(Some(key(0xa0)), None);
    // The bench's protocol, a name in mixed case with spaces at its ends
    // (lower-cased and trimmed in place), and the longest admitted name.
    let long = format!("specific linkage revelation {}", "x".repeat(402));
    for name in ["sign paths bench", "  Sign Paths BENCH\t", long.as_str()] {
        let protocol = Protocol::new(SecurityLevel::App, name);
        for counterparty in [
            Counterparty::Other(key(0xc0).public_key()),
            Counterparty::Self_,
            Counterparty::Anyone,
        ] {
            // Each cache filed once before the count: the counts read hits.
            let public = deriver
                .derive_public_key(&protocol, "known", &counterparty, false)
                .unwrap();
            let private = deriver
                .derive_private_key(&protocol, "known", &counterparty)
                .unwrap();
            let symmetric = deriver
                .derive_symmetric_key(&protocol, "known", &counterparty)
                .unwrap();
            let raw = deriver
                .derive_private_key_raw("1-sign paths bench-known", &counterparty)
                .unwrap();
            let counts = [
                (
                    "public",
                    heap_count::least_heap(
                        || (),
                        |()| {
                            assert_eq!(
                                deriver
                                    .derive_public_key(&protocol, "known", &counterparty, false)
                                    .unwrap(),
                                public
                            );
                        },
                    ),
                ),
                (
                    "private",
                    heap_count::least_heap(
                        || (),
                        |()| {
                            assert_eq!(
                                deriver
                                    .derive_private_key(&protocol, "known", &counterparty)
                                    .unwrap(),
                                private
                            );
                        },
                    ),
                ),
                (
                    "symmetric",
                    heap_count::least_heap(
                        || (),
                        |()| {
                            assert_eq!(
                                deriver
                                    .derive_symmetric_key(&protocol, "known", &counterparty)
                                    .unwrap()
                                    .as_bytes(),
                                symmetric.as_bytes()
                            );
                        },
                    ),
                ),
                (
                    "raw",
                    heap_count::least_heap(
                        || (),
                        |()| {
                            assert_eq!(
                                deriver
                                    .derive_private_key_raw(
                                        "1-sign paths bench-known",
                                        &counterparty
                                    )
                                    .unwrap(),
                                raw
                            );
                        },
                    ),
                ),
            ];
            for (which, (counted, ())) in counts {
                println!(
                    "#92 a {which} hit, a name of {} bytes, {counterparty:?}: {} blocks, {} bytes",
                    name.len(),
                    counted.blocks,
                    counted.bytes
                );
                assert_eq!(
                    (counted.blocks, counted.bytes),
                    (0, 0),
                    "a {which} hit allocated (a name of {} bytes)",
                    name.len()
                );
            }
        }
    }
}

/// The bytes a deriver holds, live, after `n` new key ids filed in each of
/// its three caches (public, private, symmetric), at the default bound.
fn held_after(n: usize) -> usize {
    let (counted, deriver) = heap_count::least_heap(
        || (),
        |()| {
            let deriver = CachedKeyDeriver::new(Some(key(0xa0)), None);
            let protocol = Protocol::new(SecurityLevel::App, "sign paths bench");
            let counterparty = Counterparty::Other(key(0xc0).public_key());
            for i in 0..n {
                let id = format!("new {i}");
                deriver
                    .derive_public_key(&protocol, &id, &counterparty, false)
                    .unwrap();
                deriver
                    .derive_private_key(&protocol, &id, &counterparty)
                    .unwrap();
                deriver
                    .derive_symmetric_key(&protocol, &id, &counterparty)
                    .unwrap();
            }
            deriver
        },
    );
    drop(deriver);
    counted.live
}

/// What a deriver holds as its caches fill: each cache's table is sized for
/// its bound when the deriver is made and holds a pointer a slot, and each
/// filed key adds its own block (#92). Printed beside the sizes of the three
/// key types; the same test on the parent, whose tables held each key inline,
/// gives that side.
#[test]
fn the_bytes_a_deriver_holds_as_its_caches_fill_92() {
    let _serial = serial();
    println!(
        "#92 size_of PublicKey {}, PrivateKey {}, SymmetricKey {} ({} build)",
        size_of::<bsv_rs::primitives::PublicKey>(),
        size_of::<PrivateKey>(),
        size_of::<bsv_rs::primitives::SymmetricKey>(),
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    let bound = bsv_rs::wallet::CacheConfig::default().max_size;
    let mut last = 0;
    for n in [0, 4, bound] {
        let held = held_after(n);
        println!("#92 a deriver after {n} new key ids in each cache: {held} bytes live");
        assert!(held > last, "a deriver holds more as its caches fill");
        last = held;
    }
}

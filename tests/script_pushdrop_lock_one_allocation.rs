//! The bytes `PushDrop::lock` writes, pinned for both lock positions, with
//! and without a signature field. The count of blocks of one lock that stood
//! here (5, the chunk list built in one `Vec`, pull request #1211) is taken
//! out with that change: its counts read a row it does not claim `SLOWER`, so
//! the speed loop's record reverts it (`docs/SPEED-LOOP.md`, #1349), and the
//! lock builds its chunks in two lists again. The binary keeps its counting
//! allocator for the helper's own test below.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::script::templates::{LockPosition, PushDrop};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The one dhat profiler of this process, whose heap figures are the whole
/// process's: EVERY test of this binary takes this guard as its opening
/// statement and holds it for its whole body, so no neighbour allocates while
/// another counts its blocks (under `cargo test` the tests are threads of one
/// process). `tests/arch_heap_measuring_tests_take_the_guard.rs` holds the rule.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the guard; a poisoned lock still serializes the next test.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER.lock().unwrap_or_else(|e| e.into_inner())
}

fn key() -> bsv_rs::primitives::PublicKey {
    PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000009")
        .unwrap()
        .public_key()
}

fn bench_fields() -> Vec<Vec<u8>> {
    vec![b"BSV20".to_vec(), b"transfer".to_vec(), b"1000".to_vec()]
}

/// A DER signature with its scope byte, as a signed token carries last.
fn signature_field() -> Vec<u8> {
    let mut sig = vec![0x30, 0x44, 0x02, 0x20];
    sig.extend([0x11; 32]);
    sig.extend([0x02, 0x20]);
    sig.extend([0x22; 32]);
    sig.push(0x41);
    sig
}

fn lock_hex(fields: Vec<Vec<u8>>, position: LockPosition) -> String {
    PushDrop::new(key(), fields)
        .with_position(position)
        .lock()
        .to_hex()
}

#[test]
fn the_lock_writes_the_same_bytes_at_both_positions_with_and_without_a_signature() {
    let _serial = serial();
    let key = format!("21{KEY_9_COMPRESSED}");
    let data = "054253563230087472616e736665720431303030";
    let mut signed = bench_fields();
    signed.push(signature_field());
    let sig = format!("47{}", hex(&signature_field()));

    assert_eq!(
        lock_hex(bench_fields(), LockPosition::Before),
        format!("{key}ac{data}6d75")
    );
    assert_eq!(
        lock_hex(bench_fields(), LockPosition::After),
        format!("{data}6d75{key}ac")
    );
    assert_eq!(
        lock_hex(signed.clone(), LockPosition::Before),
        format!("{key}ac{data}{sig}6d6d")
    );
    assert_eq!(
        lock_hex(signed, LockPosition::After),
        format!("{data}{sig}6d6d{key}ac")
    );
    // No field: the key and CHECKSIG alone, no drop.
    assert_eq!(lock_hex(vec![], LockPosition::Before), format!("{key}ac"));
    assert_eq!(lock_hex(vec![], LockPosition::After), format!("{key}ac"));
}

const KEY_9_COMPRESSED: &str = "03acd484e2f0c7f65309ad178a9f559abde09796974c57e714c35f110dfc27ccbe";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The helper answers the least of its counts: a block one run alone
/// allocates (as another thread's would land in one count) is not in the
/// answer, and a block every run allocates is.
#[test]
fn the_least_count_drops_a_block_one_run_alone_allocates() {
    let _serial = serial();
    for stray_run in [1, 4, heap_count::REPEATS] {
        let mut run = 0;
        let (counted, kept) = heap_count::least_heap(
            || (),
            |()| {
                run += 1;
                let stray = (run == stray_run).then(|| std::hint::black_box(Box::new([0u8; 48])));
                (Vec::<u8>::with_capacity(16), stray)
            },
        );
        assert_eq!(
            (counted.blocks, counted.bytes),
            (1, 16),
            "stray in run {stray_run}: {counted:?}"
        );
        assert!(kept.1.is_none());
    }
}

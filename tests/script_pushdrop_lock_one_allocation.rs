//! `PushDrop::lock` builds its chunk list in one allocation sized once, as
//! the stable release did before the lock moved onto `lock_with_key_bytes`
//! (#545, which built the key's two chunks and the fields in two `Vec`s and
//! extended one into the other: one more block and two reallocations on the
//! benchmark's three-field lock). The bytes the lock writes do not move: they
//! are pinned for both lock positions, with and without a signature field,
//! from the tree before the change.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::script::templates::{LockPosition, PushDrop};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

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

/// One `lock` of the benchmark's three fields: the chunk list is one block,
/// sized once, so the lock costs that block, the key's push and each field's
/// copy, and no reallocation.
#[test]
fn a_three_field_lock_builds_its_chunk_list_in_one_allocation_545() {
    let _serial = serial();
    for position in [LockPosition::Before, LockPosition::After] {
        let template = PushDrop::new(key(), bench_fields()).with_position(position);
        let profiler = dhat::Profiler::builder().testing().build();
        let script = template.lock();
        let stats = dhat::HeapStats::get();
        drop(profiler);
        drop(script);
        // The chunk list, the key's 33 bytes and the three fields' copies.
        assert_eq!(stats.total_blocks, 5, "{position:?}: {stats:?}");
    }
}

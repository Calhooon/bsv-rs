//! Detailed heap analysis tests using dhat profiler.
//!
//! Run with: cargo test --test `memory_profiling` --all-features -- --test-threads=1
//! CI runs: `RUST_TEST_THREADS=1` cargo nextest run --test `memory_profiling` --all-features
//!
//! These tests provide detailed heap allocation tracking:
//! - Total allocations per operation
//! - Peak heap usage
//! - Allocation hotspot identification
//!
//! Note: Only one dhat profiler can be active at a time (a second one panics), so every test
//! here holds `PROFILER` for its whole body. In CI nextest runs each test in a process of its
//! own, and `RUST_TEST_THREADS=1` on the step keeps libtest inside it on its synchronous path,
//! so the harness allocates nothing concurrently (no 60-second warning, #372); the streaming
//! BEEF heap pin is judged under that condition, or under `--test-threads=1` with `cargo test`.

#![cfg(all(feature = "dhat-profiling", feature = "script"))]

#[cfg(feature = "transaction")]
#[path = "support/beef_chain.rs"]
mod beef_chain;

#[cfg(feature = "wallet")]
#[path = "support/wire_result_cost_487.rs"]
mod wire_result_cost_487;

#[path = "support/heap_peak.rs"]
mod heap_peak;

#[cfg(feature = "wallet")]
#[path = "support/http_json_answer_697.rs"]
mod http_json_answer_697;

use bsv_rs::primitives::bsv::shamir::split_private_key;
use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::hash;
use bsv_rs::primitives::symmetric::SymmetricKey;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The one dhat profiler of this process: a test takes it before it creates a profiler.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the profiler. A test that failed while holding it poisons the lock; the next
/// test still runs alone, so its own result stands.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// #487, following #339: construct the request and answer before profiling.
/// Six frame lengths allow the typed read, transport copy, and encoded request
/// buffers exercised by output-script binding (#502).
#[cfg(feature = "wallet")]
#[test]
fn wire_64_mib_create_action_costs_the_typed_reading_487() {
    let _serial = serial();
    let (args, frame) = wire_result_cost_487::fixture(64, true);
    let budget = 6 * frame.len();
    let wallet =
        bsv_rs::wallet::wire::WalletWireTransceiver::new(wire_result_cost_487::Fixed(frame));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _profiler = dhat::Profiler::builder().testing().build();
    let result = runtime
        .block_on(wallet.create_action(args, Some("cost.invalid")))
        .unwrap();
    assert!(result.tx.as_ref().unwrap().len() > 64 * 1024 * 1024);
    let peak = dhat::HeapStats::get().max_bytes;
    println!("#487 64 MiB wire answer: peak {peak} bytes; budget {budget} bytes");
    assert!(
        peak < budget,
        "#487 typed answer peak {peak} exceeds {budget}"
    );
}

/// Profiling artifacts belong outside the source tree, including in CI.
fn heap_profile() -> dhat::Profiler {
    let path = std::env::var_os("BSV_DHAT_FILE").map_or_else(
        || std::env::temp_dir().join(format!("bsv-rs-dhat-{}.json", std::process::id())),
        std::path::PathBuf::from,
    );
    dhat::Profiler::builder().file_name(path).build()
}

/// Helper to run profiled operations and report stats
#[allow(dead_code)]
fn profile_operation<F>(name: &str, iterations: usize, mut op: F)
where
    F: FnMut(),
{
    let _profiler = heap_profile();

    for _ in 0..iterations {
        op();
    }

    let stats = dhat::HeapStats::get();
    println!("\n=== {name} ({iterations} iterations) ===");
    println!("  Total allocations: {}", stats.total_blocks);
    println!("  Total bytes allocated: {}", stats.total_bytes);
    println!("  Peak heap bytes: {}", stats.max_bytes);
    println!(
        "  Avg bytes per iteration: {}",
        stats.total_bytes / iterations as u64
    );
}

#[test]
fn test_encryption_allocations() {
    let _serial = serial();
    let key = SymmetricKey::random();

    // Test different payload sizes
    let sizes: &[usize] = &[64, 256, 1024, 4096, 16384];

    for &size in sizes {
        let plaintext = vec![0u8; size];

        let _profiler = heap_profile();

        for _ in 0..100 {
            let ciphertext = key.encrypt(&plaintext).unwrap();
            drop(key.decrypt(&ciphertext).unwrap());
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== AES-GCM Encrypt/Decrypt {size} bytes (100 cycles) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per cycle: {}", stats.total_bytes / 100);
    }
}

#[test]
fn test_key_derivation_allocations() {
    let _serial = serial();
    let alice = PrivateKey::random();
    let bob = PrivateKey::random();
    let bob_pub = bob.public_key();

    // BRC-42 key derivation
    {
        let _profiler = heap_profile();

        for i in 0..100 {
            let invoice_id = format!("invoice-{i}");
            drop(alice.derive_child(&bob_pub, &invoice_id));
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== BRC-42 Key Derivation (100 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per derivation: {}", stats.total_bytes / 100);
    }

    // ECDH shared secret
    {
        let _profiler = heap_profile();

        for _ in 0..100 {
            drop(alice.derive_shared_secret(&bob_pub));
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== ECDH Shared Secret (100 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per derivation: {}", stats.total_bytes / 100);
    }
}

#[test]
fn test_shamir_allocations() {
    let _serial = serial();
    let key = PrivateKey::random();

    // 3-of-5 split
    {
        let _profiler = heap_profile();

        for _ in 0..50 {
            drop(split_private_key(&key, 3, 5));
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== Shamir Split 3-of-5 (50 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per split: {}", stats.total_bytes / 50);
    }

    // 5-of-10 split
    {
        let _profiler = heap_profile();

        for _ in 0..50 {
            drop(split_private_key(&key, 5, 10));
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== Shamir Split 5-of-10 (50 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per split: {}", stats.total_bytes / 50);
    }

    // Recovery
    {
        let shares = split_private_key(&key, 3, 5).unwrap();
        let _profiler = heap_profile();

        for _ in 0..50 {
            let subset = bsv_rs::primitives::bsv::shamir::KeyShares::new(
                shares.points[0..3].to_vec(),
                3,
                shares.integrity.clone(),
            );
            drop(subset.recover_private_key());
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== Shamir Recover 3-of-5 (50 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per recovery: {}", stats.total_bytes / 50);
    }
}

#[test]
fn test_signing_allocations() {
    let _serial = serial();
    let key = PrivateKey::random();
    let pubkey = key.public_key();
    let msg_hash = hash::sha256(b"benchmark message for signing");

    // Sign
    {
        let _profiler = heap_profile();

        for _ in 0..100 {
            drop(key.sign(&msg_hash));
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== ECDSA Sign (100 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per sign: {}", stats.total_bytes / 100);
    }

    // Verify
    {
        let sig = key.sign(&msg_hash).unwrap();
        let _profiler = heap_profile();

        for _ in 0..100 {
            let _ = pubkey.verify(&msg_hash, &sig);
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== ECDSA Verify (100 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per verify: {}", stats.total_bytes / 100);
    }

    // Full sign+verify cycle
    {
        let _profiler = heap_profile();

        for _ in 0..100 {
            let sig = key.sign(&msg_hash).unwrap();
            let _ = pubkey.verify(&msg_hash, &sig);
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== ECDSA Sign+Verify Cycle (100 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
        println!("  Avg bytes per cycle: {}", stats.total_bytes / 100);
    }
}

#[test]
fn test_hashing_allocations() {
    let _serial = serial();
    let data_1kb = vec![0u8; 1024];
    let data_sixteen_kb = vec![0u8; 16384];

    // SHA-256 on 1KB
    {
        let _profiler = heap_profile();

        for _ in 0..1000 {
            let _ = hash::sha256(&data_1kb);
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== SHA-256 1KB (1000 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
    }

    // SHA-256 on 16KB
    {
        let _profiler = heap_profile();

        for _ in 0..100 {
            let _ = hash::sha256(&data_sixteen_kb);
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== SHA-256 16KB (100 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
    }

    // Hash160
    {
        let _profiler = heap_profile();

        for _ in 0..1000 {
            let _ = hash::hash160(&data_1kb);
        }

        let stats = dhat::HeapStats::get();
        println!("\n=== Hash160 1KB (1000 iterations) ===");
        println!("  Total allocations: {}", stats.total_blocks);
        println!("  Total bytes allocated: {}", stats.total_bytes);
        println!("  Peak heap bytes: {}", stats.max_bytes);
    }
}

/// The streaming BEEF reader holds one element and its index (bsv-stack-lean,
/// the no-limits program NL-3; the Lean's `memory_bounded_per_element`).
///
/// The P0-5 deep chain is read at 1,000, 4,000 and 16,000 links (1,000,
/// 10,000 and 100,000 until speed loop two, #670; 1,000, 3,000 and 10,000 in
/// #670 itself) from a source that writes itself link by link, so the heap
/// holds no BEEF and the peak is the reader's own. The index's table doubles,
/// so its peak is a step of the depth: at 1,000 times a power of two every
/// depth sits at the same point of the step, 351 B per element at each
/// (the #676 fold), where 3,000 and 10,000 read 234 and 281 and 100,000 read
/// 225, the step's slack and no fixed overhead. Three readings at each depth:
///
/// - the stream alone, each element dropped as it is yielded: one chunk and
///   one element, with exactly the same peak at every depth under
///   one libtest thread (`RUST_TEST_THREADS=1` on CI's nextest step,
///   `--test-threads=1` under `cargo test`; #372), judged on the minimum of
///   `STREAM_SAMPLES` measurements of each depth, with at most two of the
///   nine windows above the least of all nine (#873, below);
/// - the structure verdict and the full verdict (scripts executed, each
///   parent output kept until it is spent): the peak over the stream's is
///   the index, a bounded number of bytes per element at every depth.
///
/// Judge this pin with `cargo test --test memory_profiling --all-features --
/// --test-threads=1`, or as CI does with `RUST_TEST_THREADS=1 cargo nextest run
/// --test memory_profiling --all-features`. Libtest 1.95.0's timeout warning allocates only on the
/// concurrent path (`library/test/src/lib.rs:437-460`); a default-harness run
/// with tests reaching the 60-second warning is outside this pin's condition.
#[cfg(feature = "transaction")]
#[test]
fn test_beef_stream_memory_is_flat_per_element() {
    use beef_chain::{funding_root, subject, ChainSource, HEIGHT};
    use bsv_rs::transaction::{verify_stream, verify_stream_structure, BeefStream};
    use std::collections::HashMap;

    /// The peak heap of `f`, in bytes, counted from an empty profile.
    fn peak(f: impl FnOnce()) -> u64 {
        let _profiler = dhat::Profiler::builder().testing().build();
        f();
        dhat::HeapStats::get().max_bytes as u64
    }

    const DEPTHS: [usize; 3] = [1_000, 4_000, 16_000];
    // The stream's peak at each depth is the least of STREAM_SAMPLES windows,
    // measured round by round over the depths (#873). The profile is the
    // process's, not the stream's. A dhat profile of the opening window on macOS
    // holds the stream's five blocks alone (17,004 B, every window equal over
    // 40 runs); on Linux the opening stream window alone read 138 B high on PR
    // #872 and PR #883 (17,150 against 17,012), its later windows equal: one
    // window of one process each time. A likely source, measured here and not
    // confirmed on Linux: libtest's main thread spawns the test thread and
    // then blocks in `mpsc::Receiver::recv`, and its earliest block registers a
    // waker that stays live (the context's `Arc`, 48 B, and the waker's `Vec`,
    // 96 B; macOS adds its boxed pthread locks), so a main thread starved past
    // the test's setup, as on a runner where nextest runs the file's processes
    // side by side, lands it in whichever window is open: the scheduler picks
    // the window, so a warm-up row would not cover a later one. An allocation
    // that is not the stream's can only raise a peak, never lower it.
    //
    // Two judgments. (1) The least of each depth's windows, equal across the
    // depths to the byte: a stream whose peak grows with the depth raises
    // every window of the deeper depths. (2) At most MAX_HIGH_WINDOWS of the
    // nine windows above the least of all nine: a cache inside the stream that
    // fills once per process and keeps its capacity raises the windows of the
    // round that grows it (one per depth, the depths ascending: three) and
    // none after it, so the minima cannot see it and the count does. Two and
    // not one: the logs show one stray per process, and two leaves room for a
    // second of a cause not yet confirmed; not three: three is the cache's
    // count. What the form cannot see, stated: three or more stray allocations
    // in one process fail it (a flake, not a miss), and a cache grown in fewer
    // than three windows (one depth alone) passes it.
    const STREAM_SAMPLES: usize = 3;
    const MAX_HIGH_WINDOWS: usize = 2;
    let _serial = serial();
    let stream_peak = |n: usize| {
        let source = ChainSource::new(n);
        peak(|| {
            let mut elements = 0usize;
            for element in BeefStream::new(source) {
                element.expect("the chain reads");
                elements += 1;
            }
            assert_eq!(elements, n + 1);
        })
    };
    let mut samples = vec![Vec::new(); DEPTHS.len()];
    for _ in 0..STREAM_SAMPLES {
        for (i, n) in DEPTHS.into_iter().enumerate() {
            samples[i].push(stream_peak(n));
        }
    }

    println!("\n=== BEEF stream, the P0-5 deep chain ===");
    let mut rows = Vec::new();
    for (i, n) in DEPTHS.into_iter().enumerate() {
        let tip = subject(n);
        let headers = HashMap::from([(HEIGHT, funding_root())]);
        let stream_only = *samples[i].iter().min().expect("STREAM_SAMPLES > 0");
        let source = ChainSource::new(n);
        let structure = peak(|| {
            let verdict = verify_stream_structure(source, &headers, Some(tip));
            assert!(verdict.expect("the source does not fail").is_valid());
        });
        let source = ChainSource::new(n);
        let full = peak(|| {
            let verdict = verify_stream(source, &headers, Some(tip));
            assert!(verdict.expect("the source does not fail").is_valid());
        });
        let per = |total: u64| (total - stream_only.min(total)) as f64 / n as f64;
        println!(
            "  N={n}: stream alone {stream_only} B (the least of {:?}); structure {structure} B \
             ({:.1} B per element); scripts {full} B ({:.1} B per element)",
            samples[i],
            per(structure),
            per(full)
        );
        rows.push((n, stream_only, per(structure), per(full)));
    }

    // One chunk and one element at any depth under the single-threaded
    // harness: the minima equal to the byte, every depth that differs named.
    let (_, first, ..) = rows[0];
    let differing: Vec<String> = rows
        .iter()
        .filter(|(_, stream_only, ..)| *stream_only != first)
        .map(|(n, stream_only, ..)| format!("N={n}: {stream_only} B"))
        .collect();
    assert!(
        differing.is_empty(),
        "the stream's peak differs from N=1000's {first} B at {}; each depth is the \
         least of {STREAM_SAMPLES} windows, so a stray allocation outside the stream \
         raises it only when it lands in every window of a depth (#873); this pin is \
         judged on one libtest thread (RUST_TEST_THREADS=1 in CI, --test-threads=1 \
         under cargo test); libtest's concurrent 60-second warning allocates in the \
         process-wide profile (#372)",
        differing.join(", ")
    );
    // At most two of the nine windows above the least of all nine: a stray
    // allocation lands in one window of a process, a cache the stream fills
    // once and keeps raises a window at each depth of the round that grows it.
    let least = samples
        .iter()
        .flatten()
        .min()
        .copied()
        .expect("windows measured");
    let high: Vec<String> = (0..STREAM_SAMPLES)
        .flat_map(|round| {
            DEPTHS
                .into_iter()
                .enumerate()
                .map(move |(i, n)| (round, i, n))
        })
        .filter(|&(round, i, _)| samples[i][round] > least)
        .map(|(round, i, n)| format!("round {}, N={n}: {} B", round + 1, samples[i][round]))
        .collect();
    assert!(
        high.len() <= MAX_HIGH_WINDOWS,
        "{} of the {} stream windows read above the least, {least} B: {}; a stray \
         allocation outside the stream lands in one window of a process, and more than \
         {MAX_HIGH_WINDOWS} is read as the stream's (a cache it fills once and keeps \
         raises a window at each depth of the round that grows it); three or more \
         strays in one process fail this too, the form's stated limit (#873)",
        high.len(),
        STREAM_SAMPLES * DEPTHS.len(),
        high.join(", ")
    );
    for (_, stream_only, ..) in &rows {
        assert!(
            *stream_only < 32 * 1024,
            "the stream holds more than a chunk"
        );
    }
    // The verdicts: the index is a bounded number of bytes per element (a
    // table slot is the txid and its entry; a growing table holds old and new
    // for a moment; under the subject each link also keeps its one edge, 32
    // bytes and the entry's pointer to it, since 0.8.1), and the scripts add nothing that stays (each output goes when
    // spent).
    for (n, _, structure, full) in &rows {
        assert!(*structure < 400.0, "N={n}: {structure} B per element");
        assert!(*full < 400.0, "N={n}: {full} B per element");
        assert!(
            (*full - *structure).abs() * (*n as f64) < 16.0 * 1024.0,
            "N={n}: the scripts kept {:.0} B more than the structure",
            (*full - *structure) * *n as f64
        );
    }
    // Flat: sixteen times the depth costs no more per element, and the
    // elements from 4,000 to 16,000 cost no more each than those from 1,000
    // to 4,000 (the marginal cost, the #676 fold: a term growing with the
    // depth shows in it undiluted by the shallower elements).
    let (_, _, at_1_000, full_1_000) = rows[0];
    let (_, _, at_4_000, full_4_000) = rows[1];
    let (_, _, at_16k, full_16k) = rows[2];
    assert!(
        at_16k <= at_1_000 * 1.25,
        "the bytes per element grew with the depth: {at_1_000} then {at_16k}"
    );
    for (what, a, b, c) in [
        ("structure", at_1_000, at_4_000, at_16k),
        ("scripts", full_1_000, full_4_000, full_16k),
    ] {
        let early = (b * 4_000.0 - a * 1_000.0) / 3_000.0;
        let late = (c * 16_000.0 - b * 4_000.0) / 12_000.0;
        assert!(
            late <= early * 1.25,
            "{what}: the marginal bytes per element grew with the depth: \
             {early:.1} from 1,000 to 4,000, then {late:.1} to 16,000"
        );
    }
}

/// The heap the streaming reader holds follows the bytes its index asks for
/// (#91): on the deep chain under its subject, parents first, at 1,000, 4,000
/// and 16,000 links, with spends checked and without, the most the index held
/// at once over the reading's steps (`BeefIndex::held_peak_bytes`) is at most
/// the peak (each table's bytes read from its room as its crate lays it out),
/// and the peak above the stream's own chunk is between `LEAST` and `MOST`
/// times it, `MOST` the bound's slack (0.955 to 0.997 measured, dhat's counts
/// the same on every run).
#[cfg(feature = "transaction")]
#[test]
fn test_beef_stream_peak_follows_held_bytes_91() {
    use beef_chain::{funding_root, subject, ChainSource, HEIGHT};
    use bsv_rs::transaction::beef_stream::{Progress, StreamVerifier};
    use std::collections::HashMap;

    // The stream's chunk and the element in hand (the flat pin above holds
    // them under 32 KiB at every depth).
    const STREAM: u64 = 32 * 1024;
    const LEAST: f64 = 0.9;
    const MOST: f64 = 1.25;

    /// The peak heap of a reading, and the most `held_peak_bytes` answered.
    fn read(n: usize, spends: bool) -> (u64, u64) {
        let headers = HashMap::from([(HEIGHT, funding_root())]);
        let mut most = 0u64;
        let peak = {
            let _profiler = dhat::Profiler::builder().testing().build();
            let source = ChainSource::new(n);
            let tip = Some(subject(n));
            let mut reader = if spends {
                StreamVerifier::new(source, &headers, tip)
            } else {
                StreamVerifier::structure_only(source, &headers, tip)
            };
            loop {
                let progress = reader.step().expect("the chain reads");
                most = most.max(reader.index().held_peak_bytes());
                if let Progress::Verdict(verdict) = progress {
                    assert!(verdict.is_valid(), "{verdict:?}");
                    break;
                }
            }
            dhat::HeapStats::get().max_bytes as u64
        };
        (peak, most)
    }

    let _serial = serial();

    println!("\n=== BEEF stream, the peak against held_peak_bytes ===");
    for n in [1_000, 4_000, 16_000] {
        for spends in [false, true] {
            let (peak, held) = read(n, spends);
            let ratio = peak.saturating_sub(STREAM) as f64 / held as f64;
            println!(
                "  N={n} spends {spends}: peak {peak} B, held_peak_bytes {held} B, ratio {ratio:.3}"
            );
            assert!(
                held <= peak,
                "N={n}: held_peak_bytes {held} B above the peak {peak} B"
            );
            assert!(
                (LEAST..=MOST).contains(&ratio),
                "N={n}, spends {spends}: the peak above the chunk is {ratio:.3} times held_peak_bytes"
            );
        }
    }
}

/// The streaming reader on a BEEF made of proven transactions with many
/// inputs, their parents outside the BEEF (the shape of a BEEF of mined
/// ancestors). The index holds one entry per element; under a subject it
/// also holds, until the end, the txid each input names (0.8.1, the edges
/// the atomic walk follows, the Lean's `prevs`): 32 bytes per input, an
/// input being 41 bytes or more on the wire. Without a subject nothing walks
/// them, and the reader keeps none.
#[cfg(feature = "transaction")]
#[test]
fn test_beef_stream_memory_on_proven_transactions_with_many_inputs() {
    use bsv_rs::primitives::Writer;
    use bsv_rs::script::{LockingScript, UnlockingScript};
    use bsv_rs::transaction::beef_stream::Hash32;
    use bsv_rs::transaction::{
        verify_stream, verify_stream_structure, MerklePath, Transaction, TransactionInput,
        TransactionOutput, ATOMIC_BEEF, BEEF_V1,
    };
    use std::collections::HashMap;

    fn peak(f: impl FnOnce()) -> u64 {
        let _profiler = dhat::Profiler::builder().testing().build();
        f();
        dhat::HeapStats::get().max_bytes as u64
    }
    fn internal(txid: &str) -> Hash32 {
        let mut h: Hash32 = hex::decode(txid).unwrap().try_into().unwrap();
        h.reverse();
        h
    }

    const TXS: usize = 100;
    const INPUTS: usize = 1_000;
    let _serial = serial();
    // TXS proven transactions of INPUTS inputs each, every parent distinct
    // and outside the BEEF; one BUMP (its own block) per transaction.
    let mut bumps = Vec::new();
    let mut raws = Vec::new();
    let mut headers: HashMap<u64, Hash32> = HashMap::new();
    for t in 0..TXS {
        let mut tx = Transaction::new();
        for i in 0..INPUTS {
            let mut input =
                TransactionInput::new((format!("{:064x}", t * INPUTS + i + 1)).parse().unwrap(), 0);
            input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
            tx.inputs_mut().push(input);
        }
        tx.outputs_mut().push(TransactionOutput::new(
            1,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
        let height = 980_000 + t as u32;
        let bump = MerklePath::from_coinbase_txid(tx.txid(), height);
        headers.insert(
            u64::from(height),
            internal(&bump.compute_root(None).unwrap().to_string()),
        );
        bumps.push(bump);
        raws.push(tx.to_binary());
    }
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V1);
    w.write_var_int(TXS as u64);
    for bump in &bumps {
        w.write_bytes(
            &bump
                .to_binary()
                .expect("the path holds only states a BUMP writes (#817)"),
        );
    }
    w.write_var_int(TXS as u64);
    for (i, raw) in raws.iter().enumerate() {
        w.write_bytes(raw);
        w.write_u8(1);
        w.write_var_int(i as u64);
    }
    let plain = w.into_bytes();
    // The same behind an atomic prefix naming the last transaction (the
    // others are outside its graph: refused, after the whole read).
    let last = Transaction::from_binary(raws.last().unwrap()).unwrap().id();
    let mut atomic = Vec::with_capacity(36 + plain.len());
    atomic.extend_from_slice(&ATOMIC_BEEF.to_le_bytes());
    atomic.extend_from_slice(&internal(&last));
    atomic.extend_from_slice(&plain);

    let structure = peak(|| {
        let v = verify_stream_structure(plain.as_slice(), &headers, None).unwrap();
        assert!(v.is_valid(), "{v:?}");
    });
    let full = peak(|| {
        let v = verify_stream(plain.as_slice(), &headers, None).unwrap();
        assert!(v.is_valid(), "{v:?}");
    });
    let under_subject = peak(|| {
        let v = verify_stream_structure(atomic.as_slice(), &headers, None).unwrap();
        assert!(!v.is_valid(), "{v:?}");
    });
    let inputs = (TXS * INPUTS) as f64;
    let per_input = (under_subject.saturating_sub(structure)) as f64 / inputs;
    println!("\n=== BEEF stream, {TXS} proven transactions of {INPUTS} inputs ===");
    let per_input_scripts = (full.saturating_sub(structure)) as f64 / inputs;
    println!(
        "  BEEF {} B; no subject: structure {structure} B, scripts {full} B \
         ({per_input_scripts:.1} B per input above structure); \
         under a subject: {under_subject} B ({per_input:.1} B per input, its edge)",
        plain.len()
    );
    // The structure pass checks no spend: the element in hand (one transaction
    // of INPUTS inputs) and a few entries per element, at any input count,
    // well under the 32 bytes per input a set would cost.
    let element = (raws[0].len() * 4) as u64;
    assert!(
        structure < element + TXS as u64 * 2_048,
        "structure: {structure} B with no subject"
    );
    // The one-pass double-spend check remembers each coin spent whose maker is
    // not a raw entry of the bundle, the memory it takes to refuse a second
    // spend of one coin; here every parent is outside the BEEF, so the set
    // holds one entry per input, a cost measured and bounded per input.
    assert!(
        (36.0..120.0).contains(&per_input_scripts),
        "scripts: {per_input_scripts:.1} B per input above structure"
    );
    // Under a subject: the edge's 32 bytes per input (in the transaction's
    // entry, no table slot of its own), bounded.
    assert!(
        (28.0..160.0).contains(&per_input),
        "{per_input:.1} B per input, its edge"
    );
}

/// The deep chain written newest first, the proven funding transaction last
/// (bsv-rs#240): every unproven link is read ahead of its parent and held
/// until the funding transaction arrives. A held link is held by its index
/// entry, never its raw bytes: its txid and offset; per input the outpoint,
/// the sequence and the input's offset; with spends checked, the unlocking
/// script, the version, the lock time and the outputs (the index retains
/// every output in one pass, and the original digest of a CHRONICLE-bit
/// signature hashes them after the scriptCode the parent supplies). The
/// whole-BEEF reader's judge holds the same entry beside the `Beef` it
/// collects, an index into the bytes the `Beef` already holds, never a
/// second copy of them.
///
/// `BEEF_REVERSED_DEPTHS` (comma-separated) replaces the depths measured
/// (CHANGELOG 0.9.0's numbers: `10000,100000,1000000`).
#[cfg(feature = "transaction")]
#[test]
fn test_beef_stream_memory_on_a_reversed_chain() {
    use beef_chain::{funding, funding_root, spend, varint, ChainSource, HEIGHT};
    use bsv_rs::primitives::sha256d;
    use bsv_rs::transaction::{verify_stream, verify_stream_structure, Beef};
    use std::collections::HashMap;
    use std::io::Read;
    use std::time::Instant;

    fn peak(f: impl FnOnce()) -> u64 {
        let _profiler = dhat::Profiler::builder().testing().build();
        f();
        dhat::HeapStats::get().max_bytes as u64
    }
    /// The chain of `n` written newest first: V2, the funding BUMP, the
    /// unproven links, then the funding transaction under BUMP 0.
    fn reversed(n: usize) -> Vec<u8> {
        let mut raws = Vec::with_capacity(n - 1);
        let mut prev = funding_root();
        for _ in 1..n {
            let raw = spend(&prev, 1);
            prev = sha256d(&raw);
            raws.push(raw);
        }
        let mut bytes = 0xEFBE_0002u32.to_le_bytes().to_vec();
        bytes.push(1);
        bytes.extend(varint(HEIGHT));
        bytes.extend_from_slice(&[1, 1, 0, 2]);
        bytes.extend_from_slice(&funding_root());
        bytes.extend(varint(n as u64));
        for raw in raws.iter().rev() {
            bytes.push(0);
            bytes.extend_from_slice(raw);
        }
        bytes.extend_from_slice(&[1, 0]);
        bytes.extend_from_slice(&funding());
        bytes
    }

    let _serial = serial();
    let depths: Vec<usize> = std::env::var("BEEF_REVERSED_DEPTHS").map_or_else(
        |_| vec![10_000],
        |v| v.split(',').map(|d| d.trim().parse().unwrap()).collect(),
    );
    let headers = HashMap::from([(HEIGHT, funding_root())]);
    println!("\n=== BEEF readers on the deep chain, parents first and newest first ===");
    let mut rows = Vec::new();
    for n in depths {
        let mut ordered = Vec::new();
        ChainSource::new(n).read_to_end(&mut ordered).unwrap();
        let newest_first = reversed(n);
        assert_eq!(ordered.len(), newest_first.len());
        let mut row = Vec::new();
        for (what, bytes) in [("parents first", &ordered), ("newest first", &newest_first)] {
            let t = Instant::now();
            let structure = peak(|| {
                let v = verify_stream_structure(bytes.as_slice(), &headers, None).unwrap();
                assert!(v.is_valid(), "{what}: {v:?}");
            });
            let t_structure = t.elapsed();
            let t = Instant::now();
            let scripts = peak(|| {
                let v = verify_stream(bytes.as_slice(), &headers, None).unwrap();
                assert!(v.is_valid(), "{what}: {v:?}");
            });
            let t_scripts = t.elapsed();
            let t = Instant::now();
            let whole = peak(|| {
                let mut beef = Beef::from_binary(bytes).unwrap();
                assert!(beef.verify_structure().is_ok(), "{what}");
            });
            let t_whole = t.elapsed();
            println!(
                "  N={n} {what} ({} B): stream structure {structure} B in {t_structure:?}, \
                 stream scripts {scripts} B in {t_scripts:?}, whole path {whole} B in {t_whole:?}",
                bytes.len()
            );
            row.push((structure, scripts, whole));
        }
        rows.push((n, row[0], row[1]));
    }
    for (n, (s0, f0, w0), (s1, f1, w1)) in rows {
        let held = (n - 1) as f64;
        let per = |reversed: u64, ordered: u64| reversed.saturating_sub(ordered) as f64 / held;
        let (structure, scripts, whole) = (per(s1, s0), per(f1, f0), per(w1, w0));
        println!(
            "  N={n}: held per link over parents first: structure {structure:.1} B, \
             scripts {scripts:.1} B, whole path {whole:.1} B (a link is {} B on the wire)",
            spend(&[0; 32], 1).len()
        );
        // The entry: 56 bytes for the txid, the offset and the wire length,
        // 48 for the one input; with spends checked 8 for the version and
        // the lock time, the empty unlock and the one output's 16 bytes and
        // its script; and the tables beside it (the held set by offset, the
        // txid waited on, the count). Holding the element as read (its raw
        // bytes and the places of its fields, 0.9.0-beta's earlier fold) was
        // 321 to 349 bytes a link.
        assert!(structure < 250.0, "N={n}: {structure:.1} B per held link");
        assert!(scripts < 290.0, "N={n}: {scripts:.1} B per held link");
        // The whole path's judge holds the entry, not a second copy of the
        // bytes the `Beef` holds: the peak is the parents-first peak.
        assert!(whole < 64.0, "N={n}: {whole:.1} B per held link");
    }
}

/// The typed reading of a createAction answer costs under four times its text
/// (#339), measured on the body in memory with no server and no client in the
/// window (#697): the substrate reads a 200 answer's bytes with
/// `serde_json::from_slice::<R>` (`src/wallet/substrates/http_json/answer.rs:106`,
/// `R` the public `CreateActionResult` for createAction; the reader itself,
/// `answer::success`, is `pub(super)`), the same reading here, so the peak is
/// the reading's alone and the same on every run. Crate-contract pin, stated:
/// no `Value` tree is built for a body, on the typed reading or on its
/// fallback. A `Value` tree, about 32
/// bytes a byte, is more than four times the text. The object form
/// (`{"0":b0,..}`) the typed reading takes too (#1859), to the same bytes and
/// with no value per byte either. Its keys in order, as `JSON.stringify`
/// writes them, stream straight to the bytes: 262,144 B at the peak for
/// 1,539,192 B of text, pinned under a third of the text (513,064 B). Its
/// keys sorted as text (`"0"`, `"1"`, `"10"`, the fixture's order) are noted
/// entry by entry, each index and its byte in under half the entry's text,
/// and placed by index once the last is read (#1861): 555,429 B for the same
/// text, 0.36 times it, pinned at 700,000 B (a map keyed by index, as #1859
/// first held them, was 7,995,626 B, 5.19 times the text; a `Value` tree of
/// this object 20.6 times, #339's measurement at the fixture's head). What an
/// object out of order costs at every size is pinned in
/// `tests/wallet_json_byte_object_heap_1859.rs`. The
/// array form peaks at 262,240 B for 468,692 B of text and is pinned under
/// the text.
#[cfg(feature = "wallet")]
#[test]
fn the_typed_reading_of_a_create_action_answer_costs_under_four_times_its_text_apart_from_the_transport_697(
) {
    use bsv_rs::wallet::CreateActionResult;

    let _serial = serial();
    let answer = http_json_answer_697::answer();
    let read = |body: &[u8]| {
        let _profiler = dhat::Profiler::builder().testing().build();
        let result = serde_json::from_slice::<CreateActionResult>(body).map(|r| r.tx);
        (result, dhat::HeapStats::get().max_bytes as u64)
    };
    let (tx, array_peak) = read(&answer.array);
    assert_eq!(tx.unwrap().as_deref(), Some(&answer.tx[..]));
    let (object, object_peak) = read(&answer.object);
    assert_eq!(
        object.unwrap().as_deref(),
        Some(&answer.tx[..]),
        "the typed reading of the object form"
    );
    println!(
        "\n=== the typed reading of a createAction answer's {} B tx (#697) ===\n  \
         array form ({} B of text): peak {array_peak} B\n  \
         object form, keys sorted as text ({} B of text): peak {object_peak} B",
        http_json_answer_697::TX_PUSH,
        answer.array.len(),
        answer.object.len()
    );
    assert!(
        array_peak < answer.array.len() as u64,
        "array form: the typed reading peaks at {array_peak} B for {} B of text",
        answer.array.len()
    );
    assert!(
        object_peak <= 700_000,
        "object form, keys sorted as text: the typed reading peaks at {object_peak} B for {} B \
         of text",
        answer.object.len()
    );
    let txid = serde_json::from_slice::<serde_json::Value>(&answer.array).unwrap()["txid"].take();
    let in_order = format!(r#"{{"txid":{txid},"tx":{}}}"#, object_form(&answer.tx));
    let (object, in_order_peak) = read(in_order.as_bytes());
    assert_eq!(object.unwrap().as_deref(), Some(&answer.tx[..]));
    println!(
        "  object form, keys in order ({} B of text): peak {in_order_peak} B",
        in_order.len()
    );
    assert!(
        in_order_peak < in_order.len() as u64 / 3,
        "object form, keys in order: the typed reading peaks at {in_order_peak} B for {} B of \
         text",
        in_order.len()
    );
}

/// `HttpWalletJson` reads a createAction answer's `tx` in the array form at
/// the cost of the typed reading (#339), end to end through a wiremock server.
/// The array form is read straight into `R` by the typed reading, and since
/// #1859 the historical object form too; a form the typed reading refuses (an
/// array's byte written `1.0`) is
/// read again from the checked snapshot's normalized text, with no `Value` tree
/// for the body. The peak counts the mock's copy of the body and the client's
/// beside the reading's, so it is the transport's too: the typed reading's own
/// bound is the test above (#697), and the snapshot-read fallback of a byte
/// array member is the test below.
#[cfg(all(feature = "wallet", feature = "http"))]
#[test]
fn test_http_json_success_tx_in_the_array_form_costs_the_typed_reading() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::CreateActionArgs;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _serial = serial();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let answer = http_json_answer_697::answer();
    let peak = |body: &[u8]| -> u64 {
        runtime.block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/createAction"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_raw(body.to_vec(), "application/json"),
                )
                .mount(&server)
                .await;
            let wallet =
                HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
            let args: CreateActionArgs =
                serde_json::from_value(serde_json::json!({ "description": "a 128 KiB tx" }))
                    .unwrap();
            let _profiler = dhat::Profiler::builder().testing().build();
            let result = wallet.create_action(args, None).await.unwrap();
            assert_eq!(result.tx.as_deref(), Some(&answer.tx[..]));
            dhat::HeapStats::get().max_bytes as u64
        })
    };

    println!(
        "\n=== HttpWalletJson, a createAction answer's {} B tx ===",
        http_json_answer_697::TX_PUSH
    );
    let array_peak = peak(&answer.array);
    println!(
        "  array form ({} B of text): peak {array_peak} B",
        answer.array.len()
    );
    let object_peak = peak(&answer.object);
    println!(
        "  object form ({} B of text): peak {object_peak} B",
        answer.object.len()
    );
    // Five times the text, a stated bound (#697): the mock's copy, the
    // client's and the typed reading (2.86 times on a quiet host); on a
    // loaded runner one more body's worth may be alive at the peak (the
    // mock's write buffer and the client's accumulator growing chunk by
    // chunk, as the scheduling falls), 2,218,461 B for 468,692 B of text
    // (4.73 times) on PR #691's and #694's runs, so the array form's direct
    // typed reading is pinned here.
    assert!(
        array_peak < 5 * answer.array.len() as u64,
        "array form: peak {array_peak} B for {} B of text",
        answer.array.len()
    );
    // The object form, its keys sorted as text, read by the typed reading
    // itself (#1859), its entries noted and placed (#1861): 22,742,122 to
    // 22,872,778 B over three runs as the scheduling fell (14.8 to 14.9
    // times its 1,539,192 B of text; 24,291,295 to 25,781,597 B while the
    // typed reading held them in a map keyed by index), pinned at
    // 45,000,000 B: no more than twice the least of them.
    assert!(
        object_peak < 45_000_000,
        "object form: peak {object_peak} B for {} B of text",
        answer.object.len()
    );
}

/// A createAction answer carrying a form the typed reading refuses (a byte
/// member whose byte is written `1.0`) is read end to end through a
/// wiremock server from the checked snapshot's normalized text (#1305). The
/// body keeps `tx` in the array form and adds a `beef` member `[1.0]`, so the
/// typed reading refuses it and the answer is read again from the snapshot's
/// normalized text; both members decode to their bytes. (Until #1859 the
/// member was the object form `{"0":1}`, which the typed reading now takes.)
#[cfg(all(feature = "wallet", feature = "http"))]
#[test]
fn the_fallback_reads_a_create_action_answer_through_the_snapshot_1305() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::CreateActionArgs;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _serial = serial();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let answer = http_json_answer_697::answer();
    // `{ "txid": .., "tx": [..], "beef": [1.0] }`: a byte written `1.0` is a
    // form the typed reading refuses, so the answer is read again from the
    // snapshot, with `tx` still a byte array.
    let mut body = answer.array.clone();
    assert_eq!(body.pop(), Some(b'}'));
    body.extend_from_slice(br#","beef":[1.0]}"#);

    let peak = runtime.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/createAction"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
        let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
        let args: CreateActionArgs =
            serde_json::from_value(serde_json::json!({ "description": "a byte member reread" }))
                .unwrap();
        let _profiler = dhat::Profiler::builder().testing().build();
        let result = wallet.create_action(args, None).await.unwrap();
        assert_eq!(result.tx.as_deref(), Some(&answer.tx[..]));
        assert_eq!(result.beef.as_deref(), Some(&[1u8][..]));
        dhat::HeapStats::get().max_bytes as u64
    });

    println!(
        "\n=== HttpWalletJson, a reread createAction answer ({} B of text): peak {peak} B ===",
        body.len()
    );
    assert!(
        peak < 8 * body.len() as u64,
        "the reread held the body {peak} B for {} B of text",
        body.len()
    );
}

/// A wallet's code-5 answer carrying a byte member in the array form (an
/// action's `tx`, a double spend's `competingBeef`) is read at a small
/// multiple of its text (#1457), as the snapshot-read success path reads it.
/// The body is a 400 `WERR_REVIEW_ACTIONS` with `tx` and `competingBeef` each
/// a 128 KiB byte array; the read holds the body a small number of times.
#[cfg(all(feature = "wallet", feature = "http"))]
#[test]
fn the_error_path_reading_of_a_code_5_byte_member_array_costs_a_small_multiple_of_its_text_1457() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::CreateActionArgs;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _serial = serial();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let big = http_json_answer_697::answer().tx;
    let reviewed = "aa".repeat(32);
    let competing = "bb".repeat(32);
    let body = serde_json::to_vec(&serde_json::json!({
        "isError": true,
        "code": 5,
        "message": "Undelayed createAction or signAction results require review.",
        "sendWithResults": [],
        "reviewActionResults": [{
            "txid": reviewed,
            "status": "doubleSpend",
            "competingTxs": [competing],
            "competingBeef": big,
        }],
        "txid": reviewed,
        "tx": big,
    }))
    .unwrap();

    let peak = runtime.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/createAction"))
            .respond_with(ResponseTemplate::new(400).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
        let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
        let args: CreateActionArgs =
            serde_json::from_value(serde_json::json!({ "description": "a code-5 answer" }))
                .unwrap();
        let _profiler = dhat::Profiler::builder().testing().build();
        let error = wallet.create_action(args, None).await.unwrap_err();
        // The error path reads the body; the exact refusal is pinned by the
        // #339 suite, here it is only that the answer was an error.
        assert!(matches!(
            error,
            bsv_rs::Error::WalletReviewActions(_) | bsv_rs::Error::WalletError(_)
        ));
        dhat::HeapStats::get().max_bytes as u64
    });

    println!(
        "\n=== HttpWalletJson, a code-5 answer ({} B of text): peak {peak} B ===",
        body.len()
    );
    assert!(
        peak < 8 * body.len() as u64,
        "the error path held the body {peak} B for {} B of text",
        body.len()
    );
}

/// An executed push copies its bytes once, onto the stack (bsv-rs#331, the review of PR
/// #370's third note): each step cloned its chunk, the push's data with it, before the
/// fallible copy, an infallible allocation the size of the element that doubled the push's
/// peak. The spend is built before the profiler starts, so the peak is the evaluation's:
/// one 8,000,000-byte copy, not two.
#[test]
fn test_an_executed_push_copies_its_bytes_once() {
    use bsv_rs::script::op::{OP_1, OP_DROP};
    use bsv_rs::script::{LockingScript, Script, Spend, SpendParams, UnlockingScript};

    const ELEMENT: usize = 8_000_000;
    let _serial = serial();
    let mut unlock = Script::new();
    unlock.write_bin(&vec![0x01; ELEMENT]);
    let mut lock = Script::new();
    lock.write_opcode(OP_DROP).write_opcode(OP_1);
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    let _profiler = dhat::Profiler::builder().testing().build();
    assert_eq!(spend.validate().map_err(|e| e.message), Ok(true));
    let peak = dhat::HeapStats::get().max_bytes;
    println!("\n=== an 8,000,000-byte push: peak {peak} bytes ===");
    assert!(
        (ELEMENT..ELEMENT + ELEMENT / 2).contains(&peak),
        "the evaluation's peak: {peak} bytes for a {ELEMENT}-byte push"
    );
}

/// #374: the guard's own bookkeeping beside its probe (the operands' lengths and
/// bits, 128 bytes for two), with room to spare.
const STEP_SLACK: u64 = 4096;

/// An operand of `len` bytes, negative, its magnitude `8 * len - 2` bits.
fn step_operand(len: usize) -> Vec<u8> {
    let mut bytes = vec![0x5a; len];
    bytes[len - 1] = 0xd5;
    bytes
}

/// The heap's peak past the operands while `opcode` runs on them, under no
/// memory budget.
fn step_peak(opcode: u8, lens: &[usize]) -> u64 {
    use bsv_rs::script::op::{OP_1, OP_DROP};
    use bsv_rs::script::{LockingScript, Script, Spend, SpendParams, UnlockingScript};

    let mut unlock = Script::new();
    for &len in lens {
        unlock.write_bin(&step_operand(len));
    }
    let mut lock = Script::new();
    lock.write_opcode(opcode)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: Some(usize::MAX),
        work_limit: None,
    });
    let profiler = dhat::Profiler::builder().testing().build();
    assert_eq!(spend.validate().map_err(|e| e.message), Ok(true));
    let peak = dhat::HeapStats::get().max_bytes as u64;
    drop(profiler);
    peak.saturating_sub(lens.iter().sum::<usize>() as u64)
}

/// A bound on the room an arithmetic step's guard asks of the allocator with
/// no limit set, in figures written here by hand (`arithmetic_room.rs`,
/// `STEP_PEAK_*`, and `num_int.rs`, `transform_tables`): the operands' bytes
/// times 7 for `OP_MUL`, and beside it the transform's twiddle tables,
/// 1,572,864 bytes on 64-bit pointers and 786,432 on 32-bit ones, where the
/// shorter operand can reach the transform's threshold (`ntt_threshold_limbs`;
/// below it the guard asks 5 times, under this 7); 6 for `OP_DIV` and `OP_MOD`
/// on 64-bit pointers and 12 on 32-bit ones (#514, the design's step L6; the
/// cases here reach no tables); 2 for the rest.
fn guard_room(opcode: u8, lens: &[usize]) -> u64 {
    use bsv_rs::script::op::{OP_DIV, OP_MOD, OP_MUL};
    let limb_bytes = || size_of::<usize>();
    let operands = lens.iter().sum::<usize>() as u64;
    match opcode {
        OP_MUL => {
            let limb = size_of::<usize>();
            let shorter = lens.iter().copied().min().unwrap_or(0);
            let tables = if shorter + limb > ntt_threshold_limbs() * limb {
                if limb == 8 {
                    1_572_864
                } else {
                    786_432
                }
            } else {
                0
            };
            7 * operands + tables
        }
        OP_DIV | OP_MOD if limb_bytes() == 8 => 6 * operands,
        OP_DIV | OP_MOD => 12 * operands,
        _ => 2 * operands,
    }
}

/// `MUL_NTT_THRESHOLD` of the build in limbs: 1,024 on 64-bit pointers, 512
/// on 32-bit ones.
fn ntt_threshold_limbs() -> usize {
    if size_of::<usize>() == 8 {
        1024
    } else {
        512
    }
}

/// An arithmetic step's peak of the heap against the room its guard asks of
/// the allocator first (bsv-rs#374, the review of PR #370's fold 2): the
/// operands' bytes times 7 for an `OP_MUL` that reaches the transform, its
/// tables beside it, 6 for `OP_DIV` and `OP_MOD` on 64-bit pointers (12 on
/// 32-bit ones), 2 for the rest (`arithmetic_room.rs`, `STEP_PEAK_*`,
/// `guard_room`). Each case is the worst shape the first engine, `num-bigint`,
/// read for its opcode: `OP_MUL` where the shorter operand is just over half
/// the longer (5.1 times the operands), `OP_DIV` a dividend just past a power
/// of two of digits over a divisor just past Burnikel-Ziegler's 64 digits
/// (10.0 times). The operands are pushed by the
/// unlocking script, built before the profiler starts, so the peak past the
/// operands' stack copies is the step's own: the guard's probe (the declared
/// room, held and released before the arithmetic, beside the guard's few
/// bytes of bookkeeping, `STEP_SLACK`) or the arithmetic after it, whichever
/// is higher. A step that passed its declared room would show here.
#[test]
fn test_each_arithmetic_steps_peak_is_within_the_room_its_guard_asks() {
    use bsv_rs::script::op::{OP_1ADD, OP_ADD, OP_DIV, OP_MOD, OP_MUL};

    let _serial = serial();
    let cases: [(u8, &str, &[usize]); 5] = [
        (OP_MUL, "OP_MUL", &[262_144, 131_098]),
        (OP_DIV, "OP_DIV", &[2_098_000, 513]),
        (OP_MOD, "OP_MOD", &[2_098_000, 513]),
        (OP_ADD, "OP_ADD", &[1 << 20, 1 << 20]),
        (OP_1ADD, "OP_1ADD", &[1 << 20]),
    ];
    for (opcode, name, lens) in cases {
        let operands = lens.iter().sum::<usize>() as u64;
        let room = guard_room(opcode, lens);
        let peak = heap_peak::least_within(room + STEP_SLACK, || {
            heap_peak::on_a_new_thread(|| step_peak(opcode, lens))
        });
        println!(
            "{name} of {lens:?}: the step's peak {peak} bytes, {:.3} times the operands; its guard asks {room} bytes",
            peak as f64 / operands as f64
        );
        assert!(
            peak <= room + STEP_SLACK,
            "{name}: a peak of {peak} bytes past the {room} its guard asks"
        );
    }
}

/// `OP_MUL`'s step at each shape that reaches the transform, and the one just
/// under it, its peak against the room its guard asks
/// (`guard_room`): one limb under the threshold and at it
/// (`ntt_threshold_limbs` each), balanced where the tables reach their cap
/// (8,192 limbs each), the multiply's worst shape (the longer operand one
/// limb under twice the shorter), a square (two equal operands), 1.3 times a
/// transform length, and a product of 2 MiB by 4 MiB. Each step runs on a
/// thread that holds no tables, so each grows them from none; then the same
/// steps on one thread in turn, each growing the tables the one before it
/// left. A step whose arithmetic held more than its guard asks would read
/// past it.
#[test]
fn test_each_multiply_steps_peak_is_within_the_room_its_guard_asks_514() {
    use bsv_rs::script::op::OP_MUL;

    let _serial = serial();
    let limb = size_of::<usize>();
    let at = ntt_threshold_limbs() * limb;
    let cap = 8_192 * limb;
    let shapes: Vec<Vec<usize>> = vec![
        vec![at - limb, at - limb],
        vec![at, at],
        vec![cap, cap],
        vec![2 * cap - limb, cap],
        vec![cap + 1, cap + 1],
        vec![cap * 13 / 10, cap * 13 / 10],
        vec![4 << 20, 2 << 20],
    ];
    // the last step's peak, the ones before it run on its thread first
    let read = |steps: &[Vec<usize>]| {
        let (lens, before) = steps.split_last().unwrap();
        let operands = lens.iter().sum::<usize>() as u64;
        let room = guard_room(OP_MUL, lens);
        let peak = heap_peak::least_within(room + STEP_SLACK, || {
            heap_peak::on_a_new_thread(|| {
                for lens in before {
                    step_peak(OP_MUL, lens);
                }
                step_peak(OP_MUL, lens)
            })
        });
        println!(
            "OP_MUL of {lens:?}: the step's peak {peak} bytes, {:.3} times the operands; its guard asks {room} bytes",
            peak as f64 / operands as f64
        );
        assert!(
            peak <= room + STEP_SLACK,
            "OP_MUL of {lens:?}: a peak of {peak} bytes past the {room} its guard asks"
        );
    };
    for lens in &shapes {
        read(std::slice::from_ref(lens));
    }
    for last in 2..=shapes.len() {
        read(&shapes[..last]);
    }
}

/// A minimal splice operand past 8 bytes is not decoded (bsv-rs#382, the cold review's
/// finding): under MINIMALDATA the default mode judges its minimality from its last two
/// bytes, where the check decoded the whole operand, a second copy of it with no #374 room
/// check; since bsv-rs#1079 it then refuses the operand as the reference head does
/// (`ts-stack@57c5f130` `Spend.ts:552-570`: past nine bytes, `script number overflow`,
/// before it is decoded), where from #382 until then it read the first 8 bytes and the spend
/// was valid.
/// A 64 MiB minimal `OP_LEFT` length (its first 8 bytes zero, its last `01`), the spend built
/// before the profiler starts: the peak is the operand's one copy onto the stack and 99 bytes
/// (67,108,963; 212 bytes, 67,109,076, since #1079, the refusal's error built beside it),
/// where the decode made it 134,217,827. Until bsv-rs#401 the operand was
/// 800,000,000 bytes (800,000,099 and 1,600,000,099), about 4 GB resident for one proof
/// this size gives at a twelfth.
#[test]
fn test_issue_382_a_minimal_splice_operand_is_not_decoded_1079() {
    use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};

    const OPERAND: usize = 64 << 20;
    let _serial = serial();
    // `aabbcc`, then an OP_PUSHDATA4 of the operand
    let mut unlock = vec![0x03, 0xaa, 0xbb, 0xcc, 0x4e];
    unlock.extend_from_slice(&(OPERAND as u32).to_le_bytes());
    unlock.resize(unlock.len() + OPERAND, 0);
    *unlock.last_mut().unwrap() = 0x01;
    let unlocking_script = UnlockingScript::from_binary(&unlock).unwrap();
    drop(unlock);
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1,
        // OP_LEFT OP_0 OP_EQUAL: the data's first 0 bytes are empty
        locking_script: LockingScript::from_binary(&[0xb4, 0x00, 0x87]).unwrap(),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: Some(usize::MAX),
        work_limit: None,
    });
    // version 1 holds MINIMALDATA; the coin post-Chronicle runs 0xb4 as OP_LEFT
    spend.set_utxo_after_chronicle(true);
    let _profiler = dhat::Profiler::builder().testing().build();
    assert_eq!(
        spend.validate().map_err(|e| e.message),
        Err("script number overflow".to_string())
    );
    let peak = dhat::HeapStats::get().max_bytes;
    println!("\n=== an {OPERAND}-byte minimal OP_LEFT length: peak {peak} bytes ===");
    assert!(
        (OPERAND..OPERAND + (1 << 20)).contains(&peak),
        "the evaluation's peak: {peak} bytes for a {OPERAND}-byte operand (decoded past one copy)"
    );
}

/// The #749 link bound refuses BEFORE the clone that would cross the budget
/// (rule 5: every refusal of the budget before the allocation it would need).
///
/// A parent of one 1 MiB output spent by many inputs re-materializes one stub
/// clone of that output per repeat. With the budget at 4 MiB, the correct
/// linker retains four clones and refuses on the fifth repeat's check — BEFORE
/// cloning it — so the declined link's peak carries four re-materialized copies.
/// Were the check moved AFTER the clone, the fifth would be cloned before the
/// refusal and the peak would carry five: this test's ceiling sits between the
/// two, so it is RED if the refusal is moved after the allocation. The gap is a
/// whole 1 MiB stub and dhat's accounting is exact, so the two orders never tie.
#[cfg(feature = "transaction")]
#[test]
fn test_beef_link_bound_refuses_before_the_allocation() {
    use bsv_rs::script::{LockingScript, UnlockingScript};
    use bsv_rs::transaction::{
        Beef, BeefLinkLimits, MerklePath, Transaction, TransactionInput, TransactionOutput,
    };
    use bsv_rs::Error;

    const STUB: usize = 1024 * 1024; // one 1 MiB output
    const BUDGET: u64 = 4 * 1024 * 1024; // four clones fit; the fifth repeat trips
    const INPUTS: usize = 10; // one full link + nine repeats (the fifth trips)
                              // Measured on this fix: the correct linker (refuse before the clone) peaks
                              // ~14.0 MiB (four 1 MiB outputs re-materialized, each raw cache plus parsed
                              // chunk ≈ 2×, over the answer and the memoized stub); the clone-before-check
                              // order peaks ~16.0 MiB (a fifth copy). The 15 MiB ceiling sits between them.
    const CEILING: u64 = 15 * 1024 * 1024;

    fn peak(f: impl FnOnce()) -> u64 {
        let _profiler = dhat::Profiler::builder().testing().build();
        f();
        dhat::HeapStats::get().max_bytes as u64
    }

    let _serial = serial();
    // Build the BEEF, then drop every temporary but its bytes, so the measured
    // peak is the link's own — not the writers'.
    let bytes = {
        // A single PUSHDATA4 of STUB bytes: one script chunk holding one byte
        // vector, so its heap weight is its wire weight.
        let mut raw = vec![0x4e];
        raw.extend_from_slice(&u32::try_from(STUB).unwrap().to_le_bytes());
        raw.extend(std::iter::repeat_n(0u8, STUB));
        let big = LockingScript::from_binary(&raw).unwrap();
        let mut parent = Transaction::new();
        {
            let mut i = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
            i.unlocking_script = Some(UnlockingScript::new());
            parent.inputs_mut().push(i);
        }
        parent
            .outputs_mut()
            .push(TransactionOutput::new(1_000, big));
        let ptxid = parent.id();
        let mut beef = Beef::new();
        let bump = beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
        beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
        let mut child = Transaction::new();
        for _ in 0..INPUTS {
            let mut i = TransactionInput::new(ptxid.parse().unwrap(), 0);
            i.unlocking_script = Some(UnlockingScript::new());
            child.inputs_mut().push(i);
        }
        child.outputs_mut().push(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
        beef.merge_raw_tx(child.to_binary(), None).unwrap();
        beef.to_binary().unwrap()
    };

    let budget = BeefLinkLimits::default().with_max_link_bytes(Some(BUDGET));
    let declined = peak(|| {
        let err = Transaction::from_beef_with_limits(&bytes, None, &budget)
            .expect_err("over the byte budget");
        assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
    });
    println!("\n=== #749 link bound, declined-link peak {declined} B; stub {STUB} B, budget {BUDGET} B ===");

    assert!(
        declined < CEILING,
        "the declined link carried an extra re-materialized copy ({declined} B > {CEILING} B): \
         the refusal was moved after the allocation it would need"
    );
}

/// #749 fold2 ruling 2: a SHARED link budget caps the peak heap of several
/// concurrent links against one pool, where independent per-link budgets let it
/// grow with the number of links held at once. Measures k = 2, 3, 5 retained
/// links with and without a shared pool and prints the peaks; asserts the
/// shared pool holds the k = 5 peak at or below the k = 2 peak (bounded by the
/// pool, not by k).
#[cfg(feature = "transaction")]
#[test]
fn test_749_shared_budget_caps_concurrent_peak() {
    use bsv_rs::script::{LockingScript, UnlockingScript};
    use bsv_rs::transaction::{
        Beef, BeefLinkBudget, MerklePath, Transaction, TransactionInput, TransactionOutput,
    };

    const STUB: usize = 1024 * 1024; // one 1 MiB output per parent
    const INPUTS: usize = 9; // one full link + 8 repeats => ~8 MiB re-materialized per link
    const POOL: u64 = 24 * 1024 * 1024; // shared pool: room for ~two links' worth

    fn peak(f: impl FnOnce()) -> u64 {
        let _profiler = dhat::Profiler::builder().testing().build();
        f();
        dhat::HeapStats::get().max_bytes as u64
    }
    let _serial = serial();

    // One BEEF: a 1 MiB parent spent by INPUTS inputs of one child.
    let bytes = {
        let mut raw = vec![0x4e];
        raw.extend_from_slice(&u32::try_from(STUB).unwrap().to_le_bytes());
        raw.extend(std::iter::repeat_n(0u8, STUB));
        let big = LockingScript::from_binary(&raw).unwrap();
        let mut parent = Transaction::new();
        let mut i = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
        i.unlocking_script = Some(UnlockingScript::new());
        parent.inputs_mut().push(i);
        parent
            .outputs_mut()
            .push(TransactionOutput::new(1_000, big));
        let ptxid = parent.id();
        let mut beef = Beef::new();
        let bump = beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
        beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
        let mut child = Transaction::new();
        for _ in 0..INPUTS {
            let mut i = TransactionInput::new(ptxid.parse().unwrap(), 0);
            i.unlocking_script = Some(UnlockingScript::new());
            child.inputs_mut().push(i);
        }
        child.outputs_mut().push(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
        beef.merge_raw_tx(child.to_binary(), None).unwrap();
        beef.to_binary().unwrap()
    };

    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);

    println!("\n=== #749 fold2 shared-budget concurrent peak (stub {STUB} B, pool {POOL} B) ===");
    let ks = [2usize, 3, 5];
    let mut without_peaks = Vec::new();
    let mut with_peaks = Vec::new();
    for &k in &ks {
        // Independent per-link budgets: every link admitted, all held at once.
        let without = peak(|| {
            let mut held = Vec::new();
            for _ in 0..k {
                held.push(
                    Transaction::from_beef_with_budget(&bytes, None, &BeefLinkBudget::per_link())
                        .expect("per-link admits each link"),
                );
            }
            std::hint::black_box(&held);
        });
        // One shared pool: links past the pool are refused; the admitted ones held.
        let pool = BeefLinkBudget::shared(POOL);
        let mut held = Vec::new();
        let with = peak(|| {
            for _ in 0..k {
                if let Ok(linked) = Transaction::from_beef_with_budget(&bytes, None, &pool) {
                    held.push(linked);
                }
            }
            std::hint::black_box(&held);
        });
        println!(
            "k={k}: without-shared {:.1} MiB (all {k} held); with-shared {:.1} MiB ({} admitted)",
            mib(without),
            mib(with),
            held.len(),
        );
        without_peaks.push(without);
        with_peaks.push(with);
    }

    // Without a shared budget the peak grows with k; with one, the pool holds it
    // flat — the k=5 peak stays within one per-link link's worth of the k=3 peak
    // (the only growth is one in-flight refused attempt), and far below the
    // k=5 independent-budget peak.
    let per_link_heap = 2 * (INPUTS as u64) * STUB as u64; // generous one-link bound
    assert!(
        with_peaks[2] < without_peaks[2],
        "the shared pool must cap the k=5 peak ({} B) below the independent-budget k=5 peak ({} B)",
        with_peaks[2],
        without_peaks[2],
    );
    assert!(
        with_peaks[2] <= with_peaks[1] + per_link_heap,
        "the shared pool's k=5 peak ({} B) must not grow beyond the k=3 peak ({} B) by more than \
         one in-flight link",
        with_peaks[2],
        with_peaks[1],
    );
    assert!(
        without_peaks[2] > without_peaks[0] + per_link_heap,
        "without a shared budget the k=5 peak ({} B) must grow well past the k=2 peak ({} B)",
        without_peaks[2],
        without_peaks[0],
    );
}

/// A JSON lookup answer whose output's `beef` is a large historical object
/// form is read through the overlay facilitator at the cost of its bytes, no
/// value per byte (#1457, the overlay twin of #697/#1305). The body keeps the
/// member as `{"0":7,"1":7,..}`; the facilitator streams the member to its
/// bytes, holding the member's bytes and not a value per element. The peak
/// counts the mock's copy of the body, the client's and the read's, so it is
/// the transport's too; a value tree of the beef is more than the bound below.
/// Judge with `cargo test --test memory_profiling --all-features --
/// --test-threads=1`.
#[cfg(all(feature = "overlay", feature = "http"))]
#[test]
fn a_lookup_answers_object_form_beef_reads_at_the_cost_of_its_bytes_1457() {
    use bsv_rs::overlay::{
        HttpsOverlayLookupFacilitator, LookupAnswer, LookupQuestion, OverlayLookupFacilitator,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // A 1 MiB beef in the historical object form `{"0":7,..}`.
    const BEEF: usize = 1024 * 1024;
    let _serial = serial();
    let mut members = String::with_capacity(BEEF * 9);
    for i in 0..BEEF {
        if i != 0 {
            members.push(',');
        }
        members.push_str(&format!("\"{i}\":7"));
    }
    let body =
        format!(r#"{{"type":"output-list","outputs":[{{"beef":{{{members}}},"outputIndex":0}}]}}"#);
    drop(members);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let peak = runtime.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/lookup"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
        let facilitator = HttpsOverlayLookupFacilitator::new(true);
        let question = LookupQuestion::new("ls_demo", serde_json::json!({ "name": "alice" }));
        let _profiler = dhat::Profiler::builder().testing().build();
        let answer = facilitator
            .lookup(&server.uri(), &question, Some(30_000))
            .await
            .unwrap();
        let LookupAnswer::OutputList { outputs } = answer else {
            panic!("expected an output list");
        };
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].beef.len(), BEEF);
        assert!(outputs[0].beef.iter().all(|&b| b == 7));
        dhat::HeapStats::get().max_bytes as u64
    });

    println!(
        "\n=== a lookup answer's {BEEF} B object-form beef ({} B of text): peak {peak} B ===",
        body.len()
    );
    assert!(
        peak < 6 * body.len() as u64,
        "the object-form beef was held as a value per byte: peak {peak} B for {} B of text",
        body.len()
    );
}

/// The historical object form of a byte member `{"0":b0,..}` written back as
/// `{"i":b}` text, its keys in order, as `JSON.stringify` writes a `Uint8Array`.
#[cfg(feature = "wallet")]
fn object_form(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 9 + 2);
    text.push('{');
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 {
            text.push(',');
        }
        text.push_str(&format!("\"{index}\":{byte}"));
    }
    text.push('}');
    text
}

/// A createAction success answer whose `beef` is a large historical object
/// form is read through the substrate at a small multiple of its text (#1457,
/// the object-form twin of the array-form fallback above): the checked
/// snapshot holds the member by its bytes, not a value per byte, and the typed
/// reading takes the object form straight to its bytes (#1859; until then it
/// refused the form and the answer was read again from the snapshot's
/// normalized text). Judge with `cargo test --test memory_profiling
/// --all-features -- --test-threads=1`.
#[cfg(all(feature = "wallet", feature = "http"))]
#[test]
fn the_success_path_reading_of_an_object_form_byte_member_costs_a_small_multiple_of_its_text_1457()
{
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::CreateActionArgs;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _serial = serial();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let answer = http_json_answer_697::answer();
    // `{ "txid": .., "tx": [..], "beef": {"0":b0,..} }`: a large object-form
    // `beef` beside the array-form `tx`: the typed reading takes the body
    // as it stands.
    let mut body = answer.array.clone();
    assert_eq!(body.pop(), Some(b'}'));
    body.extend_from_slice(br#","beef":"#);
    body.extend_from_slice(object_form(&answer.tx).as_bytes());
    body.push(b'}');

    let peak = runtime.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/createAction"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
        let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
        let args: CreateActionArgs =
            serde_json::from_value(serde_json::json!({ "description": "an object-form beef" }))
                .unwrap();
        let _profiler = dhat::Profiler::builder().testing().build();
        let result = wallet.create_action(args, None).await.unwrap();
        assert_eq!(result.tx.as_deref(), Some(&answer.tx[..]));
        assert_eq!(result.beef.as_deref(), Some(&answer.tx[..]));
        dhat::HeapStats::get().max_bytes as u64
    });

    println!(
        "\n=== HttpWalletJson, an object-form beef ({} B of text): peak {peak} B ===",
        body.len()
    );
    assert!(
        peak < 5 * body.len() as u64,
        "the object-form beef was held a value per byte: peak {peak} B for {} B of text",
        body.len()
    );
}

/// A wallet's code-5 answer whose byte members are in the historical object
/// form (an action's `tx`, a double spend's `competingBeef`) is read at a
/// small multiple of its text (#1457, the object-form twin of the array-form
/// error path above): the projection carries each member by its bytes and the
/// snapshot holds it by its bytes, neither a value per byte. Judge with `cargo
/// test --test memory_profiling --all-features -- --test-threads=1`.
#[cfg(all(feature = "wallet", feature = "http"))]
#[test]
fn the_error_path_reading_of_a_code_5_byte_member_object_costs_a_small_multiple_of_its_text_1457() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::CreateActionArgs;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let _serial = serial();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let big = object_form(&http_json_answer_697::answer().tx);
    let reviewed = "aa".repeat(32);
    let competing = "bb".repeat(32);
    let body = format!(
        r#"{{"isError":true,"code":5,"message":"Undelayed createAction or signAction results require review.","sendWithResults":[],"reviewActionResults":[{{"txid":"{reviewed}","status":"doubleSpend","competingTxs":["{competing}"],"competingBeef":{big}}}],"txid":"{reviewed}","tx":{big}}}"#
    )
    .into_bytes();

    let peak = runtime.block_on(async {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/createAction"))
            .respond_with(ResponseTemplate::new(400).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
        let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
        let args: CreateActionArgs =
            serde_json::from_value(serde_json::json!({ "description": "a code-5 object answer" }))
                .unwrap();
        let _profiler = dhat::Profiler::builder().testing().build();
        let error = wallet.create_action(args, None).await.unwrap_err();
        assert!(matches!(
            error,
            bsv_rs::Error::WalletReviewActions(_) | bsv_rs::Error::WalletError(_)
        ));
        dhat::HeapStats::get().max_bytes as u64
    });

    println!(
        "\n=== HttpWalletJson, a code-5 object answer ({} B of text): peak {peak} B ===",
        body.len()
    );
    assert!(
        peak < 5 * body.len() as u64,
        "the error path held a byte member a value per byte: peak {peak} B for {} B of text",
        body.len()
    );
}

/// What a `TxReader` allocates over one transaction handed to it as `pieces`, whose reading must
/// end at the txid of the same bytes: the blocks the profiler counts from the reader's making to
/// its end. The pieces are lent from buffers made before the profiler starts.
#[cfg(feature = "transaction")]
fn blocks_of_a_tx_reading<'a>(pieces: impl Iterator<Item = &'a [u8]> + Clone) -> (u64, u64) {
    use bsv_rs::transaction::{TxEvent, TxReader, TxStep, Txid};
    let mut hasher = hash::Sha256d::new();
    let mut bytes = 0;
    for piece in pieces.clone() {
        hasher.update(piece);
        bytes += piece.len() as u64;
    }
    let expected = Txid::from_wire_bytes(hasher.finalize());

    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get().total_blocks;
    let mut reader = TxReader::new();
    let mut end = None;
    for mut piece in pieces {
        while let TxStep::Event(event) = reader.next(&mut piece).unwrap() {
            if let TxEvent::End { txid, len } = event {
                end = Some((txid, len));
            }
        }
    }
    let finished = reader.finish();
    let blocks = dhat::HeapStats::get().total_blocks - before;
    assert_eq!((finished, end), (Ok(()), Some((expected, bytes))));
    (blocks, bytes)
}

/// #1842: a script of 100 MB passes through the transaction reader and nothing is allocated.
#[cfg(feature = "transaction")]
#[test]
fn tx_reader_allocates_nothing_over_a_script_of_100_mb_1842() {
    const SCRIPT: usize = 100_000_000;
    const CHUNK: usize = 100_000;
    let _serial = serial();
    // One output, no input: the version, the counts, the amount and the script's length.
    let mut front = vec![1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0xFE];
    front.extend_from_slice(&(SCRIPT as u32).to_le_bytes());
    let chunk = vec![0x51; CHUNK];
    let script = std::iter::repeat_n(chunk.as_slice(), SCRIPT / CHUNK);
    let pieces = std::iter::once(front.as_slice())
        .chain(script)
        .chain(std::iter::once([0u8; 4].as_slice()));
    let (blocks, bytes) = blocks_of_a_tx_reading(pieces);
    println!("#1842 {bytes} bytes, one script of {SCRIPT}: {blocks} allocations");
    assert_eq!(blocks, 0, "the reader allocated over a script");
}

/// #1842: a million outputs pass through the transaction reader, each cut wherever a chunk ends,
/// and nothing is allocated.
#[cfg(feature = "transaction")]
#[test]
fn tx_reader_allocates_nothing_over_a_million_outputs_1842() {
    const OUTPUTS: usize = 1_000_000;
    const HELD: usize = 1_000;
    let _serial = serial();
    let mut front = vec![1, 0, 0, 0, 0, 0xFE];
    front.extend_from_slice(&(OUTPUTS as u32).to_le_bytes());
    let mut output = vec![1, 0, 0, 0, 0, 0, 0, 0, 25];
    output.extend_from_slice(&[0x51; 25]);
    let outputs = output.repeat(HELD);
    let pieces = std::iter::once(front.as_slice())
        .chain((0..OUTPUTS / HELD).flat_map(|_| outputs.chunks(4_093)))
        .chain(std::iter::once([0u8; 4].as_slice()));
    let (blocks, bytes) = blocks_of_a_tx_reading(pieces);
    println!("#1842 {bytes} bytes, {OUTPUTS} outputs of 25 bytes: {blocks} allocations");
    assert_eq!(blocks, 0, "the reader allocated over the outputs");
}

/// #1843: the merkle root of 100,000 leaves given one at a time holds one hash a level, 17 hashes
/// at most, where the list alone is 3,200,000 bytes.
#[cfg(feature = "block")]
#[test]
fn a_merkle_root_builder_holds_one_hash_a_level_1843() {
    use bsv_rs::block::{merkle_root, MerkleRootBuilder};
    const LEAVES: u32 = 100_000;
    const BOUND: u64 = 17 * 32;
    let _serial = serial();
    let leaf = |i: u32| hash::sha256(&i.to_le_bytes());
    let leaves: Vec<_> = (0..LEAVES).map(leaf).collect();
    let expected = merkle_root(&leaves);
    let peak = heap_peak::least_within(BOUND, || {
        let _profiler = dhat::Profiler::builder().testing().build();
        let mut builder = MerkleRootBuilder::new();
        leaves.iter().for_each(|leaf| builder.push(*leaf));
        assert_eq!(builder.root(), expected);
        dhat::HeapStats::get().max_bytes as u64
    });
    println!("#1843 {LEAVES} leaves: peak {peak} bytes; bound {BOUND} bytes");
    assert!(
        peak <= BOUND,
        "#1843 the builder's peak {peak} is past {BOUND}"
    );
}

/// #1847: `is_unspendable_output` allocates nothing, whatever the script's length: scripts of
/// 10,001 bytes and of 16 MiB, built before the profiler starts, in both eras.
#[test]
fn is_unspendable_output_allocates_nothing_on_a_script_of_any_length_1847() {
    use bsv_rs::script::is_unspendable_output;
    /// 16 MiB: 1,677 times the limit of a script before Genesis.
    const LONG: usize = 16 << 20;
    let _serial = serial();
    let over_limit = vec![0x61_u8; 10_001];
    let long = vec![0x61_u8; LONG];
    let mut carrier = vec![0x00, 0x6a];
    carrier.resize(10_001, 0x61);

    let _profiler = dhat::Profiler::builder().testing().build();
    let before = dhat::HeapStats::get();
    let answers = [
        is_unspendable_output(&over_limit, 9, 10),
        is_unspendable_output(&over_limit, 10, 10),
        is_unspendable_output(&long, 9, 10),
        is_unspendable_output(&long, 10, 10),
        is_unspendable_output(&carrier, 9, 10),
        is_unspendable_output(&carrier, 10, 10),
        is_unspendable_output(&[], 9, 10),
    ];
    let after = dhat::HeapStats::get();
    let blocks = after.total_blocks - before.total_blocks;
    let bytes = after.total_bytes - before.total_bytes;
    println!("#1847 scripts of 10,001 and {LONG} bytes: {blocks} allocations, {bytes} bytes");
    assert_eq!(answers, [true, false, true, false, true, true, false]);
    assert_eq!((blocks, bytes), (0, 0), "the predicate allocated");
}

// A frame source that yields one frame then reports the stream closed, and a
// sink that answers nothing: the least a dispatch run needs to read one frame.
#[cfg(feature = "socketio")]
struct OneFrameThenClosed(Option<bsv_rs::auth::transports::socketio::codec::EngineIoPacket>);

#[cfg(feature = "socketio")]
#[async_trait::async_trait]
impl bsv_rs::auth::transports::SocketIoFrameSource for OneFrameThenClosed {
    async fn recv_engineio(
        &mut self,
    ) -> Result<bsv_rs::auth::transports::socketio::codec::EngineIoPacket, String> {
        self.0.take().ok_or_else(|| "closed".to_string())
    }
}

#[cfg(feature = "socketio")]
struct SilentSink;

#[cfg(feature = "socketio")]
impl bsv_rs::auth::transports::SocketIoSink for SilentSink {
    fn send_socketio(
        &self,
        _pkt: &bsv_rs::auth::transports::socketio::codec::SocketIoPacket,
    ) -> Result<(), String> {
        Ok(())
    }
}

/// The inbound dispatch reads one Socket.IO frame and its `authMessage`
/// argument within a small multiple of the frame's own size. The frame here
/// carries a long argument array, built by this crate's own writer; it is not a
/// valid message, so no callback fires — the reading of the frame is what is
/// measured. The frame is built before the profiler starts, so only the
/// dispatch's own allocations are counted.
#[cfg(feature = "socketio")]
#[test]
fn the_inbound_dispatch_reads_a_frame_within_a_small_multiple_of_its_size() {
    use bsv_rs::auth::transports::run_dispatch;
    use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
    use serde_json::Value;

    /// A long argument array, so the frame is large against the budget below.
    const WIDTH: usize = 500_000;

    let _serial = serial();

    let data = vec![
        Value::String("authMessage".to_string()),
        Value::Array(vec![Value::from(0u8); WIDTH]),
    ];
    let frame_text = SocketIoPacket::Event {
        nsp: "/".to_string(),
        ack_id: None,
        data,
    }
    .encode();
    let frame_len = frame_text.len();
    // Six times the frame: the reader may copy the frame and slice out its one
    // argument.
    let budget = 6 * frame_len;
    let frames = OneFrameThenClosed(Some(EngineIoPacket::Message(frame_text)));
    let callback: std::sync::Arc<
        std::sync::Mutex<Option<Box<bsv_rs::auth::transports::TransportCallback>>>,
    > = std::sync::Arc::new(std::sync::Mutex::new(None));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let _profiler = dhat::Profiler::builder().testing().build();
    runtime.block_on(run_dispatch(frames, SilentSink, callback));
    let peak = dhat::HeapStats::get().max_bytes;
    println!("a {frame_len}-byte frame: dispatch peak {peak} bytes; budget {budget} bytes");
    assert!(
        peak < budget,
        "the dispatch of a {frame_len}-byte frame held {peak} bytes, past the {budget}-byte budget"
    );
}

//! What a transaction judged from its caller's bytes allocates (#1851): beside those bytes, the
//! parse holds and peaks at no more than 64 bytes an input, 24 bytes an output and 1 KiB on a
//! 64-bit target, 32, 12 and 1 KiB on a 32-bit one, and judging an input at no more than the
//! least memory budget its evaluation passes under.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use bsv_rs::primitives::bsv::sighash::{parse_transaction, TxSighashCache};
use bsv_rs::primitives::{to_var_int, PrivateKey};
use bsv_rs::transaction::{InputRules, SpendingTransaction, SpendingTransactionRef};

use std::sync::{Mutex, PoisonError};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_peak.rs"]
mod heap_peak;
use heap_peak::least_within;

/// The most the parse holds for an input and for an output. The table keeps three `usize` offsets
/// for each, 24 bytes on a 64-bit target and 12 on a 32-bit one, so both bounds follow the
/// pointer width: an output's is the entry itself, an input's leaves room.
#[cfg(target_pointer_width = "64")]
const INPUT_BOUND: u64 = 64;
#[cfg(not(target_pointer_width = "64"))]
const INPUT_BOUND: u64 = 32;
#[cfg(target_pointer_width = "64")]
const OUTPUT_BOUND: u64 = 24;
#[cfg(not(target_pointer_width = "64"))]
const OUTPUT_BOUND: u64 = 12;

/// One profiler counts the whole process: one test at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A transaction of `inputs` inputs, the first with the script `unlock`, and `outputs` outputs of
/// `len` bytes of script each.
fn bytes_of(unlock: &[u8], inputs: usize, outputs: usize, len: usize) -> Vec<u8> {
    let mut out = 2u32.to_le_bytes().to_vec();
    out.extend(to_var_int(inputs as u64));
    for n in 0..inputs {
        let script = if n == 0 { unlock } else { &[] };
        out.extend([7; 32]);
        out.extend((n as u32).to_le_bytes());
        out.extend(to_var_int(script.len() as u64));
        out.extend(script);
        out.extend([0xff; 4]);
    }
    out.extend(to_var_int(outputs as u64));
    for _ in 0..outputs {
        out.extend(1u64.to_le_bytes());
        out.extend(to_var_int(len as u64));
        out.resize(out.len() + len, 0x61);
    }
    out.extend([0; 4]);
    out
}

/// The most and the last heap `run` holds, its value alive at the reading.
fn heap<T>(run: impl FnOnce() -> T) -> (u64, u64) {
    let profiler = dhat::Profiler::builder().testing().build();
    let value = run();
    let stats = dhat::HeapStats::get();
    drop(profiler);
    drop(value);
    (stats.max_bytes as u64, stats.curr_bytes as u64)
}

/// The three shapes of the issue, and one of many inputs.
const SHAPES: [(usize, usize, usize); 4] = [
    (1, 1, 10_000_000),
    (1, 100, 100_000),
    (1, 100_000, 25),
    (100_000, 1, 25),
];

#[test]
fn the_parse_holds_its_table_and_no_script_1851() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    for (inputs, outputs, len) in SHAPES {
        let bytes = bytes_of(&[0x51; 100], inputs, outputs, len);
        let bound = INPUT_BOUND * inputs as u64 + OUTPUT_BOUND * outputs as u64 + 1_024;
        let read = || SpendingTransactionRef::from_bytes(&bytes).unwrap();
        let peak = least_within(bound, || heap(read).0);
        let held = least_within(bound, || heap(read).1);
        let (owned, _) = heap(|| SpendingTransaction::from_bytes(&bytes).unwrap());
        println!(
            "{inputs} in, {outputs} out of {len}: peak {peak}, held {held}, bound {bound}; owned {owned}"
        );
        assert!(peak <= bound, "peak {peak} above {bound}");
        assert!(held <= bound, "held {held} above {bound}");
        assert!(owned > bound, "the reading sees no copy: {owned}");
    }
}

#[test]
fn judging_an_input_holds_what_its_budget_counts_1851() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let key = PrivateKey::from_bytes(&[7; 32]).unwrap();
    let mut lock = vec![33];
    lock.extend(key.public_key().to_compressed());
    lock.push(0xac);
    for (inputs, outputs, len) in SHAPES {
        // the digest from the midstates, and the original one, which covers every output
        for scope in [0x41u32, 0x61] {
            let tx = parse_transaction(&bytes_of(&[], inputs, outputs, len)).unwrap();
            let cache = TxSighashCache::new(tx.version, tx.inputs, tx.outputs, tx.locktime);
            let digest = cache.sighash_dispatched_for_signing(0, &lock, 1, scope);
            let mut signature = key.sign(&digest).unwrap().to_der();
            signature.push(scope as u8);
            let unlock = [&[signature.len() as u8][..], &signature].concat();
            let bytes = bytes_of(&unlock, inputs, outputs, len);

            let rules = InputRules::reference_default();
            let tx = SpendingTransactionRef::from_bytes(&bytes).unwrap();
            let passes = |budget| {
                let rules = rules.with_memory_limit(budget);
                tx.verify_input(0, &lock, 1, &rules).is_ok()
            };
            // the least budget the evaluation passes under is what the interpreter counts
            let (mut below, mut budget) = (0, 1 << 20);
            assert!(passes(budget) && !passes(below));
            while budget - below > 1 {
                let half = below + (budget - below) / 2;
                if passes(half) {
                    budget = half;
                } else {
                    below = half;
                }
            }
            let counted = budget as u64;
            let peak = least_within(counted, || {
                // a new preparation each time: its midstates are not computed yet
                let tx = SpendingTransactionRef::from_bytes(&bytes).unwrap();
                heap(|| tx.verify_input(0, &lock, 1, &rules).unwrap()).0
            });
            // To judge input 0 the owned reader must first hold the whole
            // transaction; the in-place reader reads it where it lies. (Both
            // readers build a BIP143 preimage of the midstates and the
            // scriptCode, about 165 bytes plus the scriptCode, and no copy of
            // the transaction; the owned reader's extra heap is the parsed
            // table it holds, which the in-place reader never allocates.)
            let (owned, _) = heap(|| {
                SpendingTransaction::from_bytes(&bytes)
                    .unwrap()
                    .verify_input(0, &lock, 1, &rules)
                    .unwrap()
            });
            println!(
                "{inputs} in, {outputs} out of {len}, {scope:#x}: peak {peak}, counted {counted}; owned {owned}"
            );
            assert!(peak <= counted, "peak {peak} above {counted}");
            assert!(
                owned > counted,
                "the in-place reader holds no transaction copy: {owned}"
            );
        }
    }
}

#[test]
fn a_count_reserves_no_more_than_the_bytes_left_can_hold_1851() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    // an output is at least 9 bytes: the entries the bytes can back, and 1 KiB
    let bound = 1_000 * OUTPUT_BOUND / 9 + 1_024;
    // 4,294,967,295 inputs claimed, then none and that many outputs, in 1,000 bytes
    for head in ["01000000feffffffff", "0100000000feffffffff"] {
        let mut bytes = bsv_rs::primitives::from_hex(head).unwrap();
        bytes.resize(1_000, 0);
        let peak = least_within(bound, || {
            heap(|| SpendingTransactionRef::from_bytes(&bytes).unwrap_err()).0
        });
        println!("{head}: peak {peak}");
        assert!(peak <= bound, "peak {peak} above {bound}");
    }
}

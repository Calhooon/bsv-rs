//! A stranger's BEEF that is one long chain of unproven transactions
//! (bsv-stack-lean #57, P0-5).
//!
//! `tx[0]` carries a BUMP and every `tx[i]` spends `tx[i-1]:0` unproven, so the
//! subject's ancestry is `N - 1` links deep. Each walk over it runs ALONE on a
//! thread with a 1 MiB stack, the order of a WASM stack in a Worker: the parse
//! and link (`from_beef`, `from_atomic_beef`), `Beef::verify_valid`, the
//! serializers (`to_beef`, `to_atomic_beef`), `verify`, `Clone`, `Drop`, the
//! overlay's historians, and `id()` of a chain built by `add_input_from_tx`.
//! Whatever a test needs before or after its walk (building the chain, linking
//! it, dropping it) runs on a 1 GiB thread, so a test names exactly one walk.
//!
//! A walk that recurses once per link overflows the 1 MiB stack, and an
//! overflow aborts the process (it is not a panic and cannot be caught), so
//! each depth is probed in its own `cargo test` invocation:
//! `BEEF_DEPTH=<n> cargo test --features transaction --test beef_deep_chain --
//! --exact <name>`, the exit code being the observation.
//!
//! The scripts are `OP_TRUE` locks spent by empty unlocks, so `verify` executes
//! a real script per link without signing a hundred thousand transactions.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::time::{Duration, Instant};

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput,
};

/// The stack every walk under test runs on: 1 MiB.
const SMALL_STACK: usize = 1 << 20;

/// The stack the set-up and tear-down run on: 1 GiB, reserved, not touched.
const BIG_STACK: usize = 1 << 30;

/// The default depth: the brief's 100,000 chained transactions.
const DEFAULT_DEPTH: usize = 100_000;

const SATS: u64 = 1_000;

/// `BEEF_DEPTH` from the environment, else `default`.
fn depth(default: usize) -> usize {
    std::env::var("BEEF_DEPTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn on_stack<T: Send + 'static>(
    name: &str,
    size: usize,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::Builder::new()
        .name(name.to_string())
        .stack_size(size)
        .spawn(f)
        .expect("spawn the thread")
        .join()
        .expect("the thread panicked")
}

/// Runs the walk under test on a fresh 1 MiB thread and returns its value
/// with the time the walk took.
fn on_small_stack<T: Send + 'static>(
    name: &str,
    f: impl FnOnce() -> T + Send + 'static,
) -> (T, Duration) {
    on_stack(name, SMALL_STACK, move || {
        let started = Instant::now();
        let value = f();
        (value, started.elapsed())
    })
}

/// Held while a 1 GiB thread lives, on a target whose pointers are narrower
/// than 64 bits: its address space holds few such reservations, and the
/// harness runs this file's tests on several threads, so two set-ups at once
/// can leave no room for another thread's stack (the spawn refused with
/// `WouldBlock`). On a 64-bit target the set-ups run side by side as before.
static ONE_BIG_STACK_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Runs set-up or tear-down on a fresh 1 GiB thread.
fn on_big_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let _one = (usize::BITS < 64).then(|| {
        ONE_BIG_STACK_AT_A_TIME
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    });
    on_stack("set-up", BIG_STACK, f)
}

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A transaction spending each of `spends` with an empty unlock, paying
/// `outputs` `OP_TRUE` outputs of `SATS` each.
fn spend(spends: &[(String, u32)], outputs: usize) -> Transaction {
    let mut tx = Transaction::new();
    for (txid, vout) in spends {
        let mut input = TransactionInput::new(txid.parse().unwrap(), *vout);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.inputs_mut().push(input);
    }
    for _ in 0..outputs {
        tx.outputs_mut()
            .push(TransactionOutput::new(SATS, op_true()));
    }
    tx
}

/// The proven funding transaction and its BEEF.
fn funded_beef() -> (Beef, String) {
    let funding = spend(&[("aa".repeat(32), 0)], 2);
    let txid = funding.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        txid.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(funding.to_binary(), Some(bump))
        .expect("the bytes are one transaction");
    (beef, txid)
}

/// A BEEF of `n` transactions: `tx[0]` proven, `tx[i]` spending `tx[i-1]:0`
/// unproven. Returns the BEEF, in dependency order, and the subject's txid.
fn chain_beef(n: usize) -> (Beef, String) {
    assert!(n >= 1);
    let (mut beef, mut prev) = funded_beef();
    for _ in 1..n {
        let tx = spend(&[(prev, 0)], 1);
        prev = tx.id();
        beef.merge_raw_tx(tx.to_binary(), None)
            .expect("the bytes are one transaction");
    }
    (beef, prev)
}

/// A diamond of `levels` unproven levels over one proven funding transaction:
/// each level spends both outputs of the level below it (a wallet's change
/// chain, the 0.3.21 regression's shape).
fn diamond_beef(levels: usize) -> (Beef, String) {
    let (mut beef, mut prev) = funded_beef();
    for _ in 0..levels {
        let tx = spend(&[(prev.clone(), 0), (prev, 1)], 2);
        prev = tx.id();
        beef.merge_raw_tx(tx.to_binary(), None)
            .expect("the bytes are one transaction");
    }
    (beef, prev)
}

/// The BEEF's bytes in dependency order (oldest first).
fn chain_bytes(n: usize) -> (Vec<u8>, String) {
    let (mut beef, subject) = chain_beef(n);
    (beef.to_binary().expect("the BEEF is writable"), subject)
}

/// The subject of an `n`-deep chain, parsed and linked on the 1 GiB thread.
fn linked_chain(n: usize) -> Transaction {
    on_big_stack(move || {
        let (bytes, _) = chain_bytes(n);
        Transaction::from_beef(&bytes, None).expect("the chain parses and links")
    })
}

/// Drops `value` on the 1 GiB thread.
fn drop_on_big_stack<T: Send + 'static>(value: T) {
    on_big_stack(move || drop(value));
}

/// Walks input 0's `source_transaction` links from `tx` without recursion and
/// returns how many there are and whether the deepest carries a merkle path.
fn linked_depth(tx: &Transaction) -> (usize, bool) {
    let mut links = 0;
    let mut current = tx;
    while let Some(source) = current
        .inputs()
        .first()
        .and_then(|i| i.source_transaction.as_deref())
    {
        links += 1;
        current = source;
    }
    (links, current.merkle_path.is_some())
}

#[test]
fn a_deep_chain_links_through_from_beef_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let (bytes, subject) = chain_bytes(n);
    let (tx, elapsed) = on_small_stack("from_beef", move || {
        Transaction::from_beef(&bytes, None).expect("the chain parses and links")
    });
    println!("from_beef: N={n} in {elapsed:?}");
    let (links, proven) = linked_depth(&tx);
    assert_eq!(tx.id(), subject);
    assert_eq!(links, n - 1, "every unproven ancestor is linked");
    assert!(proven, "the root of the chain carries its BUMP");
    drop_on_big_stack(tx);
}

#[test]
fn a_deep_chain_links_through_from_atomic_beef_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let (mut beef, subject) = chain_beef(n);
    let bytes = beef
        .to_binary_atomic(subject.parse().unwrap())
        .expect("atomic bytes");
    let (tx, elapsed) = on_small_stack("from_atomic_beef", move || {
        Transaction::from_atomic_beef(&bytes).expect("the chain parses and links")
    });
    println!("from_atomic_beef: N={n} in {elapsed:?}");
    let (links, proven) = linked_depth(&tx);
    assert_eq!(tx.id(), subject);
    assert_eq!(links, n - 1);
    assert!(proven);
    drop_on_big_stack(tx);
}

#[test]
fn a_deep_chain_verify_valid_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let (bytes, _) = chain_bytes(n);
    let ((valid, txs), elapsed) = on_small_stack("verify_valid", move || {
        let mut beef = Beef::from_binary(&bytes).expect("the chain parses");
        (beef.verify_valid(false).valid, beef.txs().len())
    });
    println!("verify_valid: N={n} valid={valid} in {elapsed:?}");
    assert!(
        valid,
        "a complete chain over a proven root is structurally valid"
    );
    assert_eq!(txs, n);
}

/// The serializers' walk at a quarter of the depth on a quarter of the
/// stack: the same links per byte of stack as 100,000 on 1 MiB, so a walk
/// that recurses once per link overflows here as it would there (speed loop
/// two, #670; the chain's set-up was five of the test's seven seconds).
const ROUND_TRIP_DEPTH: usize = DEFAULT_DEPTH / 4;

/// The stack of the round trip's walk: `SMALL_STACK / 4`, 256 KiB.
const ROUND_TRIP_STACK: usize = SMALL_STACK / 4;

#[test]
fn a_deep_chain_round_trips_through_to_beef_on_a_small_stack() {
    let n = depth(ROUND_TRIP_DEPTH);
    let (original, subject) = on_big_stack(move || chain_bytes(n));
    let tx = linked_chain(n);
    let ((tx, beef, atomic), elapsed) = on_stack("to_beef", ROUND_TRIP_STACK, move || {
        let started = Instant::now();
        let beef = tx.to_beef(false).expect("to_beef");
        let atomic = tx.to_atomic_beef(false).expect("to_atomic_beef");
        ((tx, beef, atomic), started.elapsed())
    });
    println!("to_beef + to_atomic_beef: N={n} in {elapsed:?}");
    drop_on_big_stack(tx);
    assert_eq!(beef, original, "the round trip is byte-identical");
    let reparsed = Beef::from_binary(&atomic).expect("the atomic bytes parse");
    assert_eq!(reparsed.atomic_txid, Some(subject.parse().unwrap()));
    assert_eq!(reparsed.txs().len(), n);
}

#[test]
fn a_deep_chain_verifies_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let tx = linked_chain(n);
    let ((tx, verified), elapsed) = on_small_stack("verify", move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a current-thread runtime");
        let verified = runtime
            .block_on(tx.verify(&MockChainTracker::always_valid(800_100), None, None))
            .map_err(|e| e.to_string());
        (tx, verified)
    });
    println!("verify: N={n} in {elapsed:?}");
    drop_on_big_stack(tx);
    assert_eq!(verified, Ok(true), "every link's script executes");
}

#[test]
fn a_deep_chain_clones_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let tx = linked_chain(n);
    let ((tx, copy), elapsed) = on_small_stack("clone", move || {
        let copy = tx.clone();
        (tx, copy)
    });
    println!("clone: N={n} in {elapsed:?}");
    assert_eq!(
        linked_depth(&copy),
        linked_depth(&tx),
        "a clone carries the whole ancestry"
    );
    assert_eq!(copy.id(), tx.id());
    drop_on_big_stack((tx, copy));
}

#[test]
fn a_deep_chain_drops_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let tx = linked_chain(n);
    let ((), elapsed) = on_small_stack("drop", move || drop(tx));
    println!("drop: N={n} in {elapsed:?}");
}

/// A chain a wallet builds in memory with `add_input_from_tx`: every input
/// carries its parent and no `source_txid`, so `id()` reads each parent's id
/// through the parent's own serialization.
#[test]
fn a_deep_chain_built_in_memory_hashes_and_serializes_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let (tx, original) = on_big_stack(move || {
        let (bytes, _) = chain_bytes(n);
        let mut linked = Transaction::from_beef(&bytes, None).expect("links");
        // Strip every source_txid: the shape `add_input_from_tx` builds.
        let mut current = &mut linked;
        // Each `inputs_mut()` clears that level's caches before the edit.
        while let Some(input) = current.inputs_mut().first_mut() {
            if input.source_transaction.is_none() {
                break;
            }
            input.source_txid = None;
            current = input.source_transaction.as_deref_mut().expect("source");
        }
        (linked, bytes)
    });
    let ((tx, id, beef), elapsed) = on_small_stack("id", move || {
        let id = tx.id();
        let beef = tx.to_beef(false).expect("to_beef");
        (tx, id, beef)
    });
    println!("in-memory chain id + to_beef: N={n} in {elapsed:?}");
    drop_on_big_stack(tx);
    let subject = Beef::from_binary(&original)
        .expect("parses")
        .txs()
        .last()
        .expect("a tx")
        .id();
    assert_eq!(id, subject, "the same id as the parsed chain");
    assert_eq!(beef, original, "the same bytes as the parsed chain");
}

/// The chain with every input naming no txid, so each outpoint is its linked
/// parent's hash, read through the parent's own serialization (#869's third
/// fold; the cold re-read of the second fold measured `id`, `to_binary` and
/// `verify` overflowing a stack on 0.8.5 and on beta at 20,000 links). Until
/// #845 the state was a `source_txid` text that does not parse (`"zz"`),
/// which `verify` refused by the text (`Input 0 has no source transaction`);
/// no such text is a `Txid`, an input naming none is found by its linked
/// source's id, and the chain verifies, as the reference reads
/// `sourceTXID ?? sourceTransaction.id` (`Transaction.ts:1349-1351`).
#[test]
fn a_deep_chain_whose_txid_texts_do_not_parse_hashes_serializes_and_verifies_on_a_small_stack_869()
{
    let n = depth(DEFAULT_DEPTH);
    let (tx, original) = on_big_stack(move || {
        let (bytes, _) = chain_bytes(n);
        let mut linked = Transaction::from_beef(&bytes, None).expect("links");
        let mut current = &mut linked;
        while let Some(input) = current.inputs_mut().first_mut() {
            if input.source_transaction.is_none() {
                break;
            }
            input.source_txid = None;
            current = input.source_transaction.as_deref_mut().expect("source");
        }
        (linked, bytes)
    });
    let ((tx, id, bin, verified), elapsed) = on_small_stack("zz", move || {
        let id = tx.id();
        let bin = tx.to_binary();
        let verified = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a current-thread runtime")
            .block_on(tx.verify(&MockChainTracker::always_valid(800_100), None, None))
            .map_err(|e| e.to_string());
        (tx, id, bin, verified)
    });
    println!("unparsable chain id + to_binary + verify: N={n} in {elapsed:?}");
    drop_on_big_stack(tx);
    let subject = Beef::from_binary(&original).expect("parses");
    let subject = subject.txs().last().expect("a tx");
    assert_eq!(id, subject.id(), "the same id as the parsed chain");
    assert_eq!(Some(bin.as_slice()), subject.raw_tx(), "the same bytes");
    assert_eq!(verified, Ok(true));
}

/// The overlay's historians walk a transaction's linked ancestry, the one
/// `from_beef` hands them from a lookup answer.
#[cfg(feature = "overlay")]
#[test]
fn a_deep_chain_history_builds_on_a_small_stack() {
    use bsv_rs::overlay::{Historian, HistorianConfig, InterpreterFn, SyncHistorian};

    let n = depth(DEFAULT_DEPTH);
    let tx = linked_chain(n);
    let ((tx, sync_len, async_len), elapsed) = on_small_stack("historian", move || {
        let sync = SyncHistorian::<u32, ()>::new(|_tx, vout, _ctx| Some(vout));
        let sync_len = sync.build_history(&tx, None).len();
        let interpreter: InterpreterFn<u32, ()> =
            Box::new(|_tx, vout, _ctx| Box::pin(async move { Some(vout) }));
        let historian = Historian::new(interpreter, HistorianConfig::default());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a current-thread runtime");
        let async_len = runtime
            .block_on(historian.build_history(&tx, None))
            .expect("history")
            .len();
        (tx, sync_len, async_len)
    });
    println!("historians: N={n} in {elapsed:?}");
    drop_on_big_stack(tx);
    // The funding transaction has two outputs, every link one.
    assert_eq!(sync_len, n + 1);
    assert_eq!(async_len, n + 1);
}

/// The scale between the two depths the reversed chain is read at: the
/// default depth and a sixteenth of it, in one run, on one host (#1027).
const LINEAR_SCALE: usize = 16;

/// How many times longer the reading at `n` may take than the reading at
/// `n / 16`: a linear reader about 16 times as long (15.4 to 18.3 measured
/// on an Apple M-series host, debug, at the default depth and at
/// `BEEF_DEPTH=32000`, the larger tables of the longer reading costing a little more per link),
/// a quadratic one 256 times. The bound sits a
/// factor of four from each, so a load that slows the longer reading less
/// than about four times more than the shorter passes, and a host slow by any factor
/// passes, the factor cancelling in the ratio (#1027). A quadratic part is
/// caught when it costs more than four times the linear work at `n`:
/// `(1 + q) / (1/16 + q/256) > 64` exactly when `q > 4`.
const LINEAR_RATIO_BOUND: f64 = 64.0;

/// How many times each depth of the reversed chain is read, in turn with the
/// other; the least reading of each is judged.
const LINEAR_ROUNDS: usize = 2;

/// Below this many links at the smaller depth the ratio is not judged: a
/// depth set by `BEEF_DEPTH` for a stack probe reads too fast to time.
const LINEAR_MIN_SMALL: usize = 1_000;

/// The reversed chain's bytes (the funding transaction written last), the
/// funding transaction's root, the one header the stream needs, and the
/// subject's id (the newest link), which an atomic frame names.
type ReversedChain = (std::sync::Arc<Vec<u8>>, [u8; 32], bsv_rs::transaction::Txid);

/// The reversed chain of `n` links ([`ReversedChain`]).
fn reversed_chain(n: usize) -> ReversedChain {
    let (mut beef, subject) = chain_beef(n);
    beef.sort_txs();
    let root: [u8; 32] = *beef.bumps()[0].path[0][0]
        .hash()
        .expect("the funding txid")
        .as_wire_bytes();
    // The frame written from the newest entry to the oldest, entry by
    // entry with the crate's own writers: no door reorders the entries a
    // `Beef` holds (#843b; until then `txs` was reversed by hand and
    // written by `Beef::to_writer`).
    let mut writer = bsv_rs::primitives::Writer::new();
    writer.write_u32_le(beef.version);
    writer.write_var_int(beef.bumps().len() as u64);
    for bump in beef.bumps() {
        bump.to_writer(&mut writer).expect("the BUMP is writable");
    }
    writer.write_var_int(beef.txs().len() as u64);
    for entry in beef.txs().iter().rev() {
        entry
            .to_writer(&mut writer, beef.version)
            .expect("the entry is writable");
    }
    let subject = subject.parse().expect("the subject's id");
    (std::sync::Arc::new(writer.into_bytes()), root, subject)
}

/// `bytes` framed as the atomic BEEF of `subject`, by the crate's writer: the
/// stream then keeps each link's inputs for the atomic walk, the edges the
/// proven-floor read descends (#1793).
fn atomic_frame(bytes: &[u8], subject: &bsv_rs::transaction::Txid) -> Vec<u8> {
    let mut writer = bsv_rs::primitives::Writer::new();
    writer.write_u32_le(bsv_rs::transaction::ATOMIC_BEEF);
    writer.write_bytes(subject.as_wire_bytes());
    writer.write_bytes(bytes);
    writer.into_bytes()
}

/// The three readers of the reversed chain, each with the name it prints.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// The whole path: `from_binary`, then `verify_structure`.
    Whole,
    /// The stream without its scripts.
    Stream,
    /// The stream with its scripts.
    StreamWithScripts,
    /// The stream with its scripts under mainnet's chain parameters and no
    /// tip: the spend is judged in the latest era, past Chronicle, while the
    /// funding BUMP at 800,000 sits below it, so every unproven link's coin
    /// has its proven floor read (#1793), quadratic when each read walks the
    /// whole unproven ancestry again.
    StreamWithChainParams,
}

impl Reader {
    fn name(self) -> &'static str {
        match self {
            Self::Whole => "verify_structure",
            Self::Stream => "stream (scripts false)",
            Self::StreamWithScripts => "stream (scripts true)",
            Self::StreamWithChainParams => "stream (chain params)",
        }
    }
}

/// One reader of the three over a reversed chain on the 1 MiB stack: the
/// whole path (`from_binary`, then `verify_structure`, which sorts), or the
/// stream with or without its scripts. Answers whether the chain is valid
/// and the time the reading took.
fn read_reversed(reader: Reader, chain: ReversedChain) -> (Result<(), String>, Duration) {
    let (bytes, root, subject) = chain;
    on_small_stack("reversed reader", move || {
        if reader == Reader::Whole {
            let mut beef = Beef::from_binary(&bytes).expect("the chain parses");
            return beef
                .verify_structure()
                .map(|_| ())
                .map_err(|kind| format!("{kind:?}"));
        }
        let headers = std::collections::HashMap::from([(800_000u64, root)]);
        let verdict = if reader == Reader::StreamWithChainParams {
            let atomic = atomic_frame(&bytes, &subject);
            bsv_rs::transaction::StreamVerifier::new(atomic.as_slice(), &headers, None)
                .with_chain_params(bsv_rs::block::ChainParams::mainnet())
                .run()
        } else if reader == Reader::StreamWithScripts {
            bsv_rs::transaction::verify_stream(bytes.as_slice(), &headers, None)
        } else {
            bsv_rs::transaction::verify_stream_structure(bytes.as_slice(), &headers, None)
        }
        .unwrap();
        if verdict.is_valid() {
            Ok(())
        } else {
            Err(format!("{verdict:?}"))
        }
    })
}

/// The same chain written newest first: a sort that rescans the pending list
/// once per resolved link is quadratic here, so a stranger's byte order alone
/// would cost `N^2 / 2` lookups. A BEEF is valid whatever its order on the
/// wire (bsv-rs#240): the whole path sorts before judging, as the
/// reference's `Beef.verifyValid` does, and the stream holds each link until
/// its parent is in, the funding transaction, written last, releasing the
/// chain one link per step. Each reader is linear and runs on a 1 MiB stack. From
/// bsv-rs#86 to #240 the newest link, held ahead of its parent, was
/// `InputNamesNoElement` on both.
///
/// Linear is judged by a ratio in one run (#1027): each reader at `N` and at
/// `N / 16`, the two depths read in turn twice and the least reading of each
/// judged ([`LINEAR_ROUNDS`]), the longer under 64 times the shorter
/// ([`LINEAR_RATIO_BOUND`]). No counter reaches the held set's release, so
/// this claim stays on the clock; `tests/arch_wall_clock_bounds.rs` carries
/// its figures. Until #1027 each reading was held under 30 s
/// alone, a bound whose margin on the slowest hosted runner was not read:
/// the whole test took 14.9 s and 19.1 s there (macos-15-intel, the
/// full-matrix run 46243317204), so one reading could pass 30 s on a host
/// twice as slow with nothing quadratic.
#[test]
fn a_reversed_deep_chain_is_valid_on_the_three_readers_in_linear_time_on_a_small_stack() {
    let n = depth(DEFAULT_DEPTH);
    let small = n / LINEAR_SCALE;
    let big = reversed_chain(n);
    let small_chain = (small >= 1).then(|| reversed_chain(small));
    for reader in [
        Reader::Whole,
        Reader::Stream,
        Reader::StreamWithScripts,
        Reader::StreamWithChainParams,
    ] {
        let name = reader.name();
        let Some(small_chain) = small_chain.clone() else {
            let (verdict, elapsed) = read_reversed(reader, big.clone());
            println!("reversed {name}: N={n} {verdict:?} in {elapsed:?}");
            assert_eq!(verdict, Ok(()), "reversed {name} at N={n}");
            continue;
        };
        // The two depths read in turn, twice, the least of each judged: a
        // slow stretch of the host that lengthens one reading reaches the
        // other depth's next reading too.
        let (mut short, mut elapsed) = (Duration::MAX, Duration::MAX);
        for _ in 0..LINEAR_ROUNDS {
            let (verdict, t) = read_reversed(reader, small_chain.clone());
            println!("reversed {name}: N={small} {verdict:?} in {t:?}");
            assert_eq!(verdict, Ok(()), "reversed {name} at N={small}");
            short = short.min(t);
            let (verdict, t) = read_reversed(reader, big.clone());
            println!("reversed {name}: N={n} {verdict:?} in {t:?}");
            assert_eq!(verdict, Ok(()), "reversed {name} at N={n}");
            elapsed = elapsed.min(t);
        }
        if small < LINEAR_MIN_SMALL {
            continue;
        }
        let ratio = elapsed.as_secs_f64() / short.as_secs_f64().max(1e-3);
        println!("reversed {name}: {n} over {small} links, ratio {ratio:.1}");
        assert!(
            ratio < LINEAR_RATIO_BOUND,
            "reversed {name} must be linear: {n} links took {elapsed:?}, {small} took \
             {short:?}, ratio {ratio:.1}, linear about {LINEAR_SCALE}, bound {LINEAR_RATIO_BOUND}"
        );
    }
}

/// The 0.3.21 regression's shape (`a_deep_diamond_chain_links_and_verifies_in_linear_time`
/// in `src/transaction/beef/reattach_tests.rs`): each level spending both
/// outputs of the level below. Linking it by cloning every input in full is
/// 2^levels subtrees. Linear is held by a count, not a clock: the source
/// objects the linked subject holds, read at 12 levels before 24, so a linker
/// that clones every input whole is refused at 12 (thousands of objects
/// against a bound of 52) and never builds the 2^24 of the deeper diamond.
#[test]
fn a_24_deep_diamond_parses_and_links_in_linear_work_on_a_small_stack() {
    for levels in [12usize, 24] {
        let (mut beef, subject) = diamond_beef(levels);
        let bytes = beef.to_binary().expect("the BEEF is writable");
        let bound = 4 * (levels + 1);
        let (id, sources) = on_stack("diamond", SMALL_STACK, move || {
            let tx = Transaction::from_beef(&bytes, None).expect("the diamond parses and links");
            (tx.id(), linked_sources_up_to(&tx, bound + 1))
        });
        assert_eq!(id, subject);
        assert!(
            sources <= bound,
            "the linked ancestry must be linear: more than {bound} source objects for {levels} levels"
        );
        assert!(
            sources >= levels,
            "every level must still be reachable: {sources} source objects"
        );
    }
}

/// The `source_transaction` objects reachable from `tx` through every input,
/// a repeat counted again, without recursion; the walk stops at `cap`, so a
/// linked form that grows with 2^levels is counted only to the cap.
fn linked_sources_up_to(tx: &Transaction, cap: usize) -> usize {
    let mut count = 0;
    let mut stack = vec![tx];
    while let Some(next) = stack.pop() {
        for source in next
            .inputs()
            .iter()
            .filter_map(|input| input.source_transaction.as_deref())
        {
            count += 1;
            if count >= cap {
                return count;
            }
            stack.push(source);
        }
    }
    count
}

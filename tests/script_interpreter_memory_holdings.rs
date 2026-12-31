//! The heap holdings of the script interpreter and its verify doors, each
//! pinned with a counting allocator (`dhat`). A holding is heap the interpreter
//! (or the door that drives it) keeps while judging a spend, beside the one the
//! parse already owns.
//!
//! Each test asserts the real heap peak stays within a small multiple of the
//! input (not of the budget): the doors hold the input within the stated bound.
//!
//! Native only (`dhat` is a process-wide global allocator). Run single-threaded.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::op::{OP_CHECKSIG, OP_NOT};
use bsv_rs::transaction::{verify_input, InputRules};

#[path = "support/heap_peak.rs"]
mod heap_peak;
use heap_peak::on_a_new_thread;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn push(out: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len == 0 {
        out.push(0x00);
    } else if len < 0x4c {
        out.push(len as u8);
        out.extend_from_slice(data);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x4c, len as u8]);
        out.extend_from_slice(data);
    } else if len <= 0xffff {
        out.push(0x4d);
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.extend_from_slice(data);
    } else {
        out.push(0x4e);
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(data);
    }
}

fn varint(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn tx_with_output(unlock: &[u8], output: &[u8]) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes());
    varint(&mut tx, 1);
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    varint(&mut tx, unlock.len() as u64);
    tx.extend_from_slice(unlock);
    tx.extend_from_slice(&u32::MAX.to_le_bytes());
    varint(&mut tx, 1);
    tx.extend_from_slice(&0u64.to_le_bytes());
    varint(&mut tx, output.len() as u64);
    tx.extend_from_slice(output);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

fn peak_bytes(lock: Vec<u8>, tx: Vec<u8>, budget: usize) -> u64 {
    on_a_new_thread(move || {
        let rules = InputRules::reference_default().with_memory_limit(budget);
        let _p = dhat::Profiler::builder().testing().build();
        let v = verify_input(&lock, 1000, &tx, 0, &rules);
        drop(v);
        dhat::HeapStats::get().max_bytes as u64
    })
}

/// A valid compressed key and a parseable DER signature carrying SIGHASH_FORKID,
/// so OP_CHECKSIG reaches `verify_signature` and builds the sighash preimage.
fn key_and_forkid_sig() -> (Vec<u8>, Vec<u8>) {
    let sk = PrivateKey::from_bytes(&[1u8; 32]).unwrap();
    let key = sk.public_key().to_compressed().to_vec();
    let mut sig = sk.sign(&[7u8; 32]).unwrap().to_der();
    sig.push(0x41);
    (key, sig)
}

/// The sighash preimage over the transaction's outputs, built in
/// `verify_signature`, is held within the memory budget: a trivial OP_CHECKSIG
/// spend whose transaction carries one 20 MB OP_RETURN output must not drive the
/// heap past ~2x the budget, whatever the budget.
#[test]
fn a_sighash_preimage_over_outputs_is_held_within_the_memory_budget() {
    let _s = serial();
    let out_bytes = 20_000_000usize;
    let (key, sig) = key_and_forkid_sig();
    for budget in [1_000_000usize, 4_000_000] {
        let mut unlock = Vec::new();
        push(&mut unlock, &sig);
        push(&mut unlock, &key);
        let lock = vec![OP_CHECKSIG];
        let mut out = vec![0x6au8];
        out.extend(std::iter::repeat_n(0xCDu8, out_bytes));
        let tx = tx_with_output(&unlock, &out);
        let tx_len = tx.len() as u64;
        let peak = on_a_new_thread(|| peak_bytes(lock, tx, budget));
        // The transaction (its 20 MB output) is held within the bound: its bytes,
        // the budget, and a small constant.
        let limit = tx_len + budget as u64 + 128 * 1024;
        eprintln!("preimage: budget {budget}, 20MB output: peak {peak} limit {limit}");
        assert!(
            peak <= limit,
            "OP_CHECKSIG held {peak} bytes (tx {tx_len}, budget {budget}): more than the one copy \
             of the transaction the sighash preimage should hold"
        );
    }
}

/// The transaction's own bytes at the `verify_input` intake are held within the
/// single-copy plus budget bound. The large data sits in an OUTPUT (not pushed
/// on the stack), and even a trivially valid spend stays within that bound.
#[test]
fn a_large_output_transaction_copy_is_held_within_the_memory_budget() {
    let _s = serial();
    let out_bytes = 20_000_000usize;
    for budget in [1_000_000usize, 4_000_000] {
        let unlock = vec![0x51u8]; // OP_1
        let lock = vec![0x51u8]; // OP_1 (trivially valid)
        let mut out = vec![0x6au8];
        out.extend(std::iter::repeat_n(0xCDu8, out_bytes));
        let tx = tx_with_output(&unlock, &out);
        let tx_len = tx.len() as u64;
        let peak = on_a_new_thread(|| peak_bytes(lock, tx, budget));
        // The transaction's bytes are held within one copy plus the budget.
        let limit = tx_len + budget as u64 + 128 * 1024;
        eprintln!("tx copy: budget {budget}, 20MB output: peak {peak} limit {limit}");
        assert!(
            peak <= limit,
            "a {out_bytes}-byte output drove the heap to {peak} bytes (tx {tx_len}, budget \
             {budget}), above the single-copy plus budget bound at the intake"
        );
    }
}

const N: usize = 4_000_000;
fn bound(n: usize) -> u64 {
    (n as u64 * 3) / 2 + 100_000 // ~1.5x + slack
}
fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len < 0x4c {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x4c, len as u8]);
    } else if len <= 0xffff {
        out.push(0x4d);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.push(0x4e);
        out.extend_from_slice(&(len as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// The Extended-Format intake (`SpendingTransaction::from_plain_or_extended`)
/// holds each carried coin's locking script within the single-copy bound.
#[test]
fn the_ef_intake_holds_the_carried_coin_within_bound() {
    use bsv_rs::transaction::SpendingTransaction;
    let _s = serial();
    let peak = on_a_new_thread(|| {
        let mut b = Vec::new();
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&[0u8, 0, 0, 0, 0, 0xEF]);
        varint(&mut b, 1);
        b.extend_from_slice(&[7u8; 32]);
        b.extend_from_slice(&0u32.to_le_bytes());
        varint(&mut b, 0);
        b.extend_from_slice(&u32::MAX.to_le_bytes());
        b.extend_from_slice(&1001u64.to_le_bytes());
        let carried = vec![0x51u8; N];
        varint(&mut b, carried.len() as u64);
        b.extend_from_slice(&carried);
        varint(&mut b, 1);
        b.extend_from_slice(&1000u64.to_le_bytes());
        varint(&mut b, 1);
        b.push(0x51);
        b.extend_from_slice(&0u32.to_le_bytes());
        let _p = dhat::Profiler::builder().testing().build();
        let r = SpendingTransaction::from_plain_or_extended(&b);
        let peak = dhat::HeapStats::get().max_bytes as u64;
        assert!(r.is_ok());
        drop(r);
        peak
    });
    assert!(
        peak <= bound(N),
        "EF intake held {peak} B for a {N} B carried script ({:.2}x): more than the one copy it should hold",
        peak as f64 / N as f64
    );
}

/// The streaming BEEF verifier (`StreamVerifier`) holds each output script of an
/// unproven transaction within the single-copy bound the reader is entitled to,
/// with no extra held beside the bytes it reads.
///
/// The spend runs OP_CHECKSIG over the subject (the parent locks with
/// `OP_CHECKSIG OP_NOT`, the subject's unlock pushes a key and a DER signature
/// over a different message, so under the default mode's NULLFAIL-off rule at
/// version 2 the check is false, `OP_NOT` makes the spend valid, and the full
/// BIP-143 sighash runs over the N-byte output), so the sighash path is
/// exercised against the bound.
///
/// Two doors are pinned:
///
/// * **One-pass `StreamVerifier::new` (the shipped `#91` element+index
///   contract).** With no resolver (`wanted == None`) the index retains every
///   unspent output for a later spender, so the subject's N-byte output is
///   copied once into `Retained.script` — a copy the `#91` index ledger COUNTS
///   (`held_bytes() >= N`), bounded by `StreamMemoryBudget::index_bytes`. The
///   reader holds that counted copy beside the transaction body it reads
///   (`body.raw`), so the peak stays within `2.5·N` and a slack.
///
/// * **Two-pass `StreamVerifier::retaining`.** The outputs actually spent
///   (`referenced_outpoints`) are learned first; the second pass keeps only
///   those. The subject's output is unspent, so nothing is retained and only the
///   body it reads is held, within `1.5·N` and a slack.
#[test]
fn the_stream_verifier_holds_each_output_script_within_bound() {
    use bsv_rs::script::LockingScript;
    use bsv_rs::script::{Script, UnlockingScript};
    use bsv_rs::transaction::beef_stream::Hash32;
    use bsv_rs::transaction::{
        referenced_outpoints, MerklePath, Progress, StreamVerifier, Transaction, TransactionInput,
        TransactionOutput, Verdict,
    };
    use std::collections::HashMap;
    const HEIGHT: u32 = 800_000;
    let _s = serial();

    // A proven parent whose output locks with OP_CHECKSIG OP_NOT, spent by a
    // version-2 subject carrying one N-byte output. Built outside every
    // profiler, so the caller's own copies are not counted.
    let (key, sig) = key_and_forkid_sig();
    let (beef, root) = {
        let parent_lock = vec![OP_CHECKSIG, OP_NOT];
        let mut parent = Transaction::new();
        let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
        phantom.set_unlocking_script(UnlockingScript::new());
        parent.add_input(phantom).unwrap();
        parent
            .add_output(TransactionOutput::new(
                100_000,
                LockingScript::from_binary(&parent_lock).unwrap(),
            ))
            .unwrap();
        parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
        let root = parent.hash();
        let mut unlock = Script::new();
        unlock.write_bin(&sig).write_bin(&key);
        let mut input = TransactionInput::with_source_transaction(parent, 0);
        input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
        let mut subject = Transaction::new();
        subject.set_version(2);
        subject.add_input(input).unwrap();
        subject
            .add_output(TransactionOutput::new(
                900,
                LockingScript::from_binary(&vec![0x51u8; N]).unwrap(),
            ))
            .unwrap();
        (subject.to_beef(false).unwrap(), root)
    };
    let headers: HashMap<u64, Hash32> = HashMap::from([(u64::from(HEIGHT), root)]);

    // Door 1 — one-pass new(): the retained output is COUNTED in the index.
    let (peak_one_pass, held, verdict_one) = on_a_new_thread(|| {
        let _p = dhat::Profiler::builder().testing().build();
        let mut reader = StreamVerifier::new(beef.as_slice(), &headers, None);
        reader.set_memory_limit(Some(1_000));
        let verdict = loop {
            match reader.step().unwrap() {
                Progress::Stepped => {}
                Progress::Verdict(v) => break Some(v),
            }
        };
        let peak = dhat::HeapStats::get().max_bytes as u64;
        let held = reader.index().held_bytes();
        (peak, held, verdict)
    });
    assert!(
        matches!(verdict_one, Some(Verdict::Valid { .. })),
        "one-pass verdict was not Valid: {verdict_one:?}"
    );
    assert!(
        held >= N as u64,
        "the index retained {held} B for a {N} B unspent output: the copy is not counted in the \
         #91 index ledger"
    );
    let limit_one = (5 * N as u64) / 2 + 100_000; // 2.5x + slack
    assert!(
        peak_one_pass <= limit_one,
        "one-pass StreamVerifier held {peak_one_pass} B for a {N} B output ({:.2}x), budget 1 KB: \
         more than the body it reads plus the one counted retained copy",
        peak_one_pass as f64 / N as f64
    );

    // Door 2 — two-pass retaining(): only spent outputs kept, so nothing of the
    // unspent N-byte output is retained; about one copy total.
    let referenced = referenced_outpoints(beef.as_slice()).unwrap();
    let (peak_two_pass, verdict_two) = on_a_new_thread(move || {
        let _p = dhat::Profiler::builder().testing().build();
        let mut reader = StreamVerifier::retaining(beef.as_slice(), &headers, None, referenced);
        reader.set_memory_limit(Some(1_000));
        let v: std::io::Result<Verdict> = reader.run();
        let peak = dhat::HeapStats::get().max_bytes as u64;
        (peak, v)
    });
    assert!(
        matches!(verdict_two, Ok(Verdict::Valid { .. })),
        "two-pass verdict was not Valid: {verdict_two:?}"
    );
    assert!(
        peak_two_pass <= bound(N),
        "two-pass StreamVerifier held {peak_two_pass} B for a {N} B unspent output ({:.2}x), \
         budget 1 KB, above the single-copy bound",
        peak_two_pass as f64 / N as f64
    );
}

/// The public `Spend::new` on a script whose chunks were parsed before the spend
/// (a caller inspecting an untrusted script, then verifying) holds the script
/// within the single-copy bound.
#[test]
fn a_pre_parsed_script_through_public_spend_holds_within_bound() {
    use bsv_rs::primitives::bsv::sighash::TxOutput;
    use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};
    let _s = serial();
    let peak = on_a_new_thread(|| {
        let mut unlock_bytes = Vec::new();
        push_bytes(&mut unlock_bytes, &vec![0x42u8; N]);
        let unlock = UnlockingScript::from_binary(&unlock_bytes).unwrap();
        let _ = unlock.is_push_only(); // a caller inspecting untrusted script
        let lock = LockingScript::from_binary(&[0x51]).unwrap();
        let params = SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 0,
            locking_script: lock,
            transaction_version: 2,
            other_inputs: Vec::new(),
            outputs: vec![TxOutput {
                satoshis: 0,
                script: Vec::new(),
            }],
            input_index: 0,
            unlocking_script: unlock,
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: Some(usize::MAX),
            work_limit: None,
        };
        let _p = dhat::Profiler::builder().testing().build();
        let mut spend = Spend::new(params);
        let v = spend.validate();
        let peak = dhat::HeapStats::get().max_bytes as u64;
        drop(v);
        drop(spend);
        peak
    });
    assert!(
        peak <= bound(N),
        "public Spend::new held {peak} B for a {N} B pre-parsed script ({:.2}x), above the \
         single-copy bound",
        peak as f64 / N as f64
    );
}

/// The public `Spend::new` on a script held as CHUNKS alone (built from chunks,
/// its bytes never serialized) holds the script's one large push within the
/// single-copy bound. The Chunks-path case the pre-inspected test above cannot
/// reach: that one materialises the script's bytes before the profiler
/// (`from_binary` then `is_push_only`), so its bytes are already built when the
/// spend reads them. Here the script enters the spend as chunks with no bytes,
/// and the held-chunk scan reads any truncated push from the chunks, so the peak
/// stays within one copy of the script.
///
/// The script is built inside the profiler, so its one large push — held in a
/// chunk — is counted. The push sits inside a never-taken `OP_FALSE OP_IF ...
/// OP_ENDIF`, so it is not executed and does not reach the stack; the whole
/// peak is the script's own storage.
#[test]
fn a_chunk_held_script_through_public_spend_holds_its_push_about_once() {
    use bsv_rs::primitives::bsv::sighash::TxOutput;
    use bsv_rs::script::{LockingScript, ScriptChunk, Spend, SpendParams, UnlockingScript};
    let _s = serial();
    let peak = on_a_new_thread(|| {
        let _p = dhat::Profiler::builder().testing().build();
        // Chunks alone: a large push skipped inside a false conditional, then
        // OP_1 so the trivial spend is valid. Built here, under the profiler.
        let lock = LockingScript::from_chunks(vec![
            ScriptChunk::new_opcode(0x00), // OP_FALSE
            ScriptChunk::new_opcode(0x63), // OP_IF
            ScriptChunk::new_push(vec![0x42u8; N]),
            ScriptChunk::new_opcode(0x68), // OP_ENDIF
            ScriptChunk::new_opcode(0x51), // OP_1
        ]);
        let unlock = UnlockingScript::from_binary(&[]).unwrap();
        let params = SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 0,
            locking_script: lock,
            transaction_version: 2,
            other_inputs: Vec::new(),
            outputs: vec![TxOutput {
                satoshis: 0,
                script: Vec::new(),
            }],
            input_index: 0,
            unlocking_script: unlock,
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: Some(1_000_000),
            work_limit: None,
        };
        let mut spend = Spend::new(params);
        let v = spend.validate();
        let peak = dhat::HeapStats::get().max_bytes as u64;
        drop(v);
        drop(spend);
        peak
    });
    assert!(
        peak <= bound(N),
        "a chunk-held script held {peak} B for its {N} B push ({:.2}x): more than the one copy \
         of the push",
        peak as f64 / N as f64
    );
}

/// `Transaction::verify` reads each output's locking script from the
/// transaction's fields by reference for the sighash midstates, so the borrow
/// boundary holds no copy of the output scripts beside the transaction, whether
/// or not any CHECKSIG ran.
///
/// The transaction is built BEFORE the profiler, so its one large output — the
/// caller's own copy — is not counted; the profiler measures only what `verify`
/// itself allocates. `verify` still holds transient copies of the output while it
/// serializes the transaction to hash its txid and judges the spend (about twice
/// the output over the run): the peak stays below 2.5x, and this tree measures
/// 2.00x.
#[test]
fn transaction_verify_holds_outputs_within_bound() {
    use bsv_rs::script::{LockingScript, Script, UnlockingScript};
    use bsv_rs::transaction::{
        MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput,
    };
    const HEIGHT: u32 = 800_000;
    let _s = serial();
    let subject = {
        let mut lock = Script::new();
        lock.write_opcode(0x75).write_opcode(0x51); // OP_DROP OP_1 (trivially valid)
        let mut parent = Transaction::new();
        let mut phantom = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
        phantom.set_unlocking_script(UnlockingScript::new());
        parent.add_input(phantom).unwrap();
        parent
            .add_output(TransactionOutput::new(
                100_000,
                LockingScript::from_binary(&lock.to_binary()).unwrap(),
            ))
            .unwrap();
        parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
        let mut unlock = Script::new();
        unlock.write_bin(&[0x5a; 8]);
        let mut input = TransactionInput::with_source_transaction(parent, 0);
        input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
        let mut subject = Transaction::new();
        subject.set_version(2);
        subject.add_input(input).unwrap();
        subject
            .add_output(TransactionOutput::new(
                900,
                LockingScript::from_binary(&vec![0x51u8; N]).unwrap(),
            ))
            .unwrap();
        subject
    };
    let peak = on_a_new_thread(move || {
        let tracker = MockChainTracker::always_valid(HEIGHT + 200);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let _p = dhat::Profiler::builder().testing().build();
        let v = runtime.block_on(subject.verify(&tracker, None, Some(1_000)));
        let peak = dhat::HeapStats::get().max_bytes as u64;
        assert!(
            matches!(v, Ok(true)),
            "verify did not accept the transaction: {v:?}"
        );
        drop(v);
        peak
    });
    assert!(
        peak < (5 * N as u64) / 2,
        "Transaction::verify held {peak} B verifying a {N} B output ({:.2}x), above the \
         single-copy bound for the output it hashes",
        peak as f64 / N as f64
    );
}

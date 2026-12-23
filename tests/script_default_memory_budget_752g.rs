//! A run has one memory budget (GHSA-752g-c73c-cpq3): what both stacks hold,
//! the element arriving, a step's working memory and the chunk headers,
//! together, against 32,000,000 bytes where a caller sets none and against the
//! caller's figure where one is set, in every mode and at every door that runs
//! a script. What would pass it is a decline of the resource class before it is
//! allocated, never a verdict. `Some(usize::MAX)` is the opt-out.
//!
//! The scripts are a few bytes. The heap is read by `dhat::Alloc`; one profiler
//! at a time (`serial`), and each margin is wide: the test of the figure to the
//! byte is `script_default_memory_budget_exact_752g.rs`. No run here holds more
//! than 32,000,000 bytes but the opt-out's.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use bsv_rs::primitives::hash160;
use bsv_rs::script::op::{
    OP_1, OP_ADD, OP_DIV, OP_DROP, OP_DUP, OP_EQUAL, OP_HASH160, OP_MUL, OP_NUM2BIN, OP_TOALTSTACK,
};
use bsv_rs::script::{
    LockingScript, ProtocolEra, Script, ScriptChunk, ScriptFlags, ScriptResource,
    ScriptResourceLimit, Spend, SpendParams, UnlockingScript,
};
use bsv_rs::transaction::beef_stream::{AsyncByteSource, SpendRefusal};
use bsv_rs::transaction::{
    AsyncStreamVerifier, InputRefusal, InputRules, MerklePath, MockChainTracker,
    SpendingTransaction, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Verdict,
};
use bsv_rs::Error;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The budget of a caller who sets none.
const DEFAULT: usize = 32_000_000;
/// Two operands of this length: they and an `OP_MUL`'s charge of five times
/// their bytes are 32,400,000 bytes.
const PRODUCT: u32 = 2_700_000;
/// The longest two operands an `OP_ADD` takes under the default budget: they
/// and its charge of twice their bytes beside the headers of [`step_lock`]'s 7
/// chunks, 32,000,000 bytes exactly on 64-bit pointers.
const SUM_AT: u32 = ((DEFAULT - 7 * size_of::<ScriptChunk>()) / 6) as u32;
/// What a declined product may hold: what the one budget holds for it, its two
/// operands, under half of what the step would take.
const HEAP_CEILING: usize = 15_000_000;
/// A height past Genesis on every chain, so no coin is judged by the older rules.
const HEIGHT: u32 = 1_000_000;

fn serial() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `OP_1 <n> OP_NUM2BIN OP_DUP <opcode> OP_DROP OP_1`.
fn step_lock(n: u32, opcode: u8) -> Vec<u8> {
    let mut lock = Script::new();
    lock.write_opcode(OP_1)
        .write_bin(&n.to_le_bytes())
        .write_opcode(OP_NUM2BIN)
        .write_opcode(OP_DUP)
        .write_opcode(opcode)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    lock.to_binary()
}

/// `OP_HASH160 <the redeem script's hash> OP_EQUAL`.
fn script_hash_lock(redeem: &[u8]) -> Vec<u8> {
    let mut lock = Script::new();
    lock.write_opcode(OP_HASH160)
        .write_bin(&hash160(redeem))
        .write_opcode(OP_EQUAL);
    lock.to_binary()
}

fn push(bytes: &[u8]) -> Vec<u8> {
    let mut script = Script::new();
    script.write_bin(bytes);
    script.to_binary()
}

/// A version-2 child spending output 0, locked by `lock`, of a parent proven at
/// `HEIGHT` by a one-leaf BUMP.
fn child(lock: &[u8], unlock: &[u8]) -> Transaction {
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    funding.set_unlocking_script(UnlockingScript::new());
    parent.add_input(funding).unwrap();
    parent
        .add_output(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(lock).unwrap(),
        ))
        .unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.set_unlocking_script(UnlockingScript::from_binary(unlock).unwrap());
    let mut child = Transaction::new();
    child.set_version(2);
    child.add_input(input).unwrap();
    child
        .add_output(TransactionOutput::new(
            900,
            LockingScript::from_binary(&[OP_1]).unwrap(),
        ))
        .unwrap();
    child
}

fn wait<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

/// `Spend` alone: `None` when the script is valid, else its decline.
fn spend(lock: &[u8], memory_limit: Option<usize>) -> Option<ScriptResourceLimit> {
    let answer = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(lock).unwrap(),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    })
    .validate();
    match answer {
        Ok(valid) => {
            assert!(valid);
            None
        }
        Err(error) => Some(error.resource_limit.expect("a decline, never a verdict")),
    }
}

fn of_verify(answer: Result<bool, Error>) -> Option<ScriptResourceLimit> {
    match answer {
        Ok(true) => None,
        Err(Error::ScriptEvaluationDeclined { limit, .. }) => Some(limit),
        other => panic!("{other:?}"),
    }
}

fn of_stream(verdict: Verdict) -> Option<ScriptResourceLimit> {
    match verdict {
        Verdict::SpendRefused {
            why: SpendRefusal::Resource(limit),
            ..
        } => Some(limit),
        verdict if verdict.is_valid() => None,
        other => panic!("{other:?}"),
    }
}

fn of_input(rules: &InputRules, lock: &[u8]) -> Option<ScriptResourceLimit> {
    let raw = child(lock, &[]).to_binary();
    let tx = SpendingTransaction::from_bytes(&raw).unwrap();
    match tx.verify_input(0, lock, 1_000, rules) {
        Ok(_) => None,
        Err(InputRefusal::Declined(error)) => error.resource_limit,
        Err(other) => panic!("{other:?}"),
    }
}

/// A BEEF handed to the asynchronous reader in one chunk.
struct Whole(Option<Vec<u8>>);
impl AsyncByteSource for Whole {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

/// A door's answer and the most heap it held while it gave it.
fn measured(
    door: impl FnOnce() -> Option<ScriptResourceLimit>,
) -> (Option<ScriptResourceLimit>, usize) {
    let profiler = dhat::Profiler::builder().testing().build();
    let answer = door();
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    (answer, peak)
}

/// Every door, no budget set, on a script whose one product would hold
/// 32,400,000 bytes with its operands: declined, and the step never allocated.
#[test]
fn a_caller_who_sets_no_budget_is_bounded_before_a_step_allocates_752g() {
    let _one = serial();
    let lock = step_lock(PRODUCT, OP_MUL);
    let tracker = MockChainTracker::always_valid(HEIGHT + 200);
    let tx = child(&lock, &[]);
    let beef = tx.to_beef(false).unwrap();
    let root = tx.inputs()[0].source_transaction.as_ref().unwrap().hash();
    let headers = HashMap::from([(u64::from(HEIGHT), root)]);
    let redeem = child(&script_hash_lock(&lock), &push(&lock));
    let word = InputRules::under(ScriptFlags::block(ProtocolEra::PostChronicle)).unwrap();

    type Door<'a> = Box<dyn FnOnce() -> Option<ScriptResourceLimit> + 'a>;
    let doors: Vec<(&str, Door<'_>)> = vec![
        ("Spend", Box::new(|| spend(&lock, None))),
        (
            "Transaction::verify",
            Box::new(|| of_verify(wait(tx.verify(&tracker, None, None)))),
        ),
        (
            "the pay-to-script-hash step",
            Box::new(|| of_verify(wait(redeem.verify(&tracker, None, None)))),
        ),
        (
            "StreamVerifier",
            Box::new(|| {
                of_stream(
                    StreamVerifier::new(beef.as_slice(), &headers, None)
                        .run()
                        .unwrap(),
                )
            }),
        ),
        (
            "AsyncStreamVerifier",
            Box::new(|| {
                let mut source = Whole(Some(beef.clone()));
                of_stream(wait(AsyncStreamVerifier::new(None).run(&mut source, &tracker)).unwrap())
            }),
        ),
        (
            "verify_input",
            Box::new(|| of_input(&InputRules::reference_default(), &lock)),
        ),
        (
            "verify_input under a word",
            Box::new(|| of_input(&word, &lock)),
        ),
    ];
    for (name, door) in doors {
        let (answer, peak) = measured(door);
        println!("{name}: {answer:?}, {peak} bytes of heap at most");
        let limit = answer.unwrap_or_else(|| {
            panic!("{name}: the step was allocated, {peak} bytes of heap with no budget set")
        });
        assert_eq!(
            (limit.resource, limit.limit),
            (ScriptResource::Stack, DEFAULT as u64),
            "{name}"
        );
        assert!(peak < HEAP_CEILING, "{name} held {peak} bytes");
    }
}

/// `OP_1 <n> OP_NUM2BIN`: an element of `n` bytes.
fn element(lock: &mut Script, n: u32) -> &mut Script {
    lock.write_opcode(OP_1)
        .write_bin(&n.to_le_bytes())
        .write_opcode(OP_NUM2BIN)
}

/// The two stacks and a step are one count. The first script pads elements of
/// 100, 50 and 25 million bytes, one on the alt stack, and adds the last to
/// itself; the second fits each of its elements alone and not both.
#[test]
fn both_stacks_and_a_step_are_under_one_budget_752g() {
    let _one = serial();
    let mut past = Script::new();
    element(&mut past, 100_000_000).write_opcode(OP_TOALTSTACK);
    element(&mut past, 50_000_000);
    element(&mut past, 25_000_000)
        .write_opcode(OP_DUP)
        .write_opcode(OP_ADD)
        .write_opcode(OP_DROP)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    let past = past.to_binary();
    assert_eq!(past.len(), 27);
    let mut apart = Script::new();
    element(&mut apart, 16_000_000).write_opcode(OP_TOALTSTACK);
    element(&mut apart, 16_000_000);
    for (name, lock) in [("past", past), ("apart", apart.to_binary())] {
        let (answer, peak) = measured(|| spend(&lock, None));
        println!("{name}: {answer:?}, {peak} bytes of heap at most");
        let limit = answer.unwrap_or_else(|| panic!("{name}: judged, holding {peak} bytes"));
        assert_eq!(limit.limit, DEFAULT as u64, "{name}");
        assert!(peak <= DEFAULT, "{name} held {peak} bytes");
    }
}

/// A caller's figure bounds a step too, under a word as in the default mode:
/// a division of two 4,000,000-byte operands is declined under 9,000,000 bytes
/// before it reserves what it needs, 48,000,000 more.
#[test]
fn a_callers_figure_bounds_a_step_under_a_word_752g() {
    let _one = serial();
    let lock = step_lock(4_000_000, OP_DIV);
    let word = ScriptFlags::block(ProtocolEra::PostChronicle);
    let under = InputRules::under(word).unwrap();
    for (name, rules) in [("a word", under), ("none", InputRules::reference_default())] {
        let rules = rules.with_memory_limit(9_000_000);
        let (answer, peak) = measured(|| of_input(&rules, &lock));
        println!("{name}: {answer:?}, {peak} bytes of heap at most");
        let limit = answer.unwrap_or_else(|| panic!("{name}: judged, holding {peak} bytes"));
        assert_eq!(
            (limit.resource, limit.limit),
            (ScriptResource::Stack, 9_000_000),
            "{name}"
        );
        assert!(peak <= 9_000_000, "{name} held {peak} bytes");
    }
}

/// An element that fills the default budget is built; one a byte longer is
/// declined before it is.
#[test]
fn an_element_past_the_default_budget_is_declined_before_it_is_built_752g() {
    let _one = serial();
    // beside it: its 32 bytes, the byte padded, the headers of the three chunks
    let beside = 32 + 1 + 3 * size_of::<ScriptChunk>();
    let at = |n: usize| {
        let mut lock = Script::new();
        element(&mut lock, n as u32);
        measured(|| spend(&lock.to_binary(), None))
    };
    let (answer, peak) = at(DEFAULT - beside);
    assert_eq!(answer, None);
    assert!(peak >= DEFAULT - beside, "{peak} bytes");
    let (answer, peak) = at(DEFAULT - beside + 1);
    let limit = DEFAULT as u64;
    let declined = ScriptResourceLimit::new(ScriptResource::ElementSize, limit, limit + 1);
    assert_eq!(answer, Some(declined));
    assert!(peak < 1_000_000, "{peak} bytes");
}

/// `Some(usize::MAX)` is no budget: the sum the default declines is computed.
#[test]
fn a_caller_opts_out_by_naming_the_largest_budget_752g() {
    let _one = serial();
    let lock = step_lock(SUM_AT + 1, OP_ADD);
    assert_eq!(spend(&lock, Some(usize::MAX)), None);
}

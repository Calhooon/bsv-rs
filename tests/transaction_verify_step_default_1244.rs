//! A caller's memory budget bounds a step's working memory at the
//! `Transaction::verify` door (bsv-rs#1244). A single arithmetic step's WORKING
//! memory is charged against `Spend::step_memory_budget` before it allocates:
//! with a caller budget (`Some(n)`) a step whose transient passes it is
//! declined as its own resource class, so a service on a memory-tight host that
//! verifies an untrusted peer's transaction is bounded. With no budget
//! (`memory_limit: None`) the step is uncapped, as the reference's `Spend` is
//! (reference parity for element STORAGE and the step alike, bsv-rs#331): a
//! do-nothing caller's answer is the reference's, so nothing valid is refused
//! by default for its size.
//!
//! Hermetic: a one-leaf-BUMP proven parent whose output `OP_DUP OP_DIV` halves,
//! spent by a version-2 subject pushing a 1,340,000-byte operand. The step
//! holds 12 * 2,680,000 = 32,160,000 bytes past its operands, so a `verify`
//! under `Some(32_000_000)` declines it before the division allocates (no
//! abort, no 32 MB held), and a do-nothing `verify` does not decline it.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::script::{LockingScript, Script, UnlockingScript};
use bsv_rs::transaction::{
    MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::Error;

const HEIGHT: u32 = 800_000;
const OPERAND: usize = 1_340_000; // 12 * 2 * OPERAND = 32,160,000 > 32,000,000
const OP_DUP: u8 = 0x76;
const OP_DIV: u8 = 0x96;
const OP_DROP: u8 = 0x75;
const OP_1: u8 = 0x51;

/// `OP_DUP OP_DIV OP_DROP OP_1`: duplicates the pushed operand and divides it
/// by itself (quotient 1); the division's step is what the budget bounds.
fn div_lock() -> LockingScript {
    let mut lock = Script::new();
    lock.write_opcode(OP_DUP)
        .write_opcode(OP_DIV)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    LockingScript::from_binary(&lock.to_binary()).unwrap()
}

/// A positive script number of `OPERAND` bytes.
fn widest_push() -> UnlockingScript {
    let mut operand = vec![0xffu8; OPERAND];
    operand[OPERAND - 1] = 0x7f;
    let mut unlock = Script::new();
    unlock.write_bin(&operand);
    UnlockingScript::from_binary(&unlock.to_binary()).unwrap()
}

/// A parent proven by a one-leaf BUMP, output 0 locked by `div_lock`.
fn proven_parent() -> Transaction {
    let mut parent = Transaction::new();
    let mut phantom = TransactionInput::new(Txid::from_hex(&"aa".repeat(32)).unwrap(), 0);
    phantom.set_unlocking_script(UnlockingScript::new());
    parent.add_input(phantom).unwrap();
    parent
        .add_output(TransactionOutput::new(1_000, div_lock()))
        .unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(
        Txid::from_hex(&parent.id()).unwrap(),
        HEIGHT,
    ));
    parent
}

/// A version-2 subject spending the parent's output 0, pushing the operand.
fn subject(parent: Transaction) -> Transaction {
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.set_unlocking_script(widest_push());
    let mut tx = Transaction::new();
    tx.set_version(2);
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        900,
        LockingScript::from_binary(&[OP_1]).unwrap(),
    ))
    .unwrap();
    tx
}

fn tracker(root: [u8; 32]) -> MockChainTracker {
    let mut display = root;
    display.reverse();
    // Tip well past the coinbase's 100-block maturity so the proven parent is
    // not descended (bsv-rs#734); the step budget, not the proof depth, is what
    // these tests exercise.
    let mut t = MockChainTracker::new(HEIGHT + 200);
    t.add_root(HEIGHT, bsv_rs::primitives::to_hex(&display));
    t
}

#[tokio::test]
async fn a_callers_budget_declines_a_step_over_it_as_its_own_class() {
    let parent = proven_parent();
    let root = parent.hash();
    let subject = subject(parent);
    let t = tracker(root);
    // A caller on a memory-tight host sets a budget (32,000,000 bytes): the
    // step's 32,160,000-byte transient is declined as its own resource class
    // before it allocates, never folded into an invalid verdict.
    match subject.verify(&t, None, Some(32_000_000)).await {
        Err(Error::ScriptEvaluationDeclined { .. }) => {}
        other => panic!("expected a resource decline under a caller's budget, got {other:?}"),
    }
}

/// A do-nothing caller (`memory_limit: None`) does NOT decline the step for its
/// memory: with no budget the step is uncapped, as the reference's `Spend` is,
/// so the same spend reaches the division rather than a step-budget decline —
/// the default answer is restored, nothing valid refused for its size. (Its own
/// validity and the coinbase source checks are the interpreter and verify
/// suites'; here we assert only that no step-budget decline fired.)
#[tokio::test]
async fn a_do_nothing_caller_does_not_decline_the_step_for_memory() {
    let parent = proven_parent();
    let root = parent.hash();
    let subject = subject(parent);
    let t = tracker(root);
    if let Err(Error::ScriptEvaluationDeclined { .. }) = subject.verify(&t, None, None).await {
        panic!("a do-nothing caller must not decline the step for memory");
    }
}

/// A caller whose budget admits the step is NOT declined for memory: the same
/// spend under `Some(usize::MAX)` (a consensus oracle's node run) reaches the
/// division rather than a step-budget decline. (The transient the step holds is
/// bounded only in the default; the oracle keeps the reference's unbounded step.
/// The division's own validity and the coinbase source checks are exercised by
/// the interpreter and verify suites — here we assert only that the step budget
/// did NOT fire.)
#[tokio::test]
async fn a_consensus_oracles_unbounded_budget_is_not_a_step_decline() {
    let parent = proven_parent();
    let root = parent.hash();
    let subject = subject(parent);
    let t = tracker(root);
    // Ok(_) or an unrelated verdict both mean the step budget did not bite; only
    // a step decline would be wrong here.
    if let Err(Error::ScriptEvaluationDeclined { .. }) =
        subject.verify(&t, None, Some(usize::MAX)).await
    {
        panic!("an unbounded budget must not decline the step for memory");
    }
}

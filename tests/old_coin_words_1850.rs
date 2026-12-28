//! The block and standard words judge a coin made before Genesis (#1850), at
//! `verify_input` and at `Spend::validate`, which give one answer.
//!
//! Such a coin's word is its spend's with `UTXO_AFTER_GENESIS` and
//! `UTXO_AFTER_CHRONICLE` cleared (SV Node v1.2.3 `src/policy/policy.h:225-243`).
//! The cells' answers are the node's rule at the line each cites, asked of the
//! node oracle where a cell says so; the corpus entries are the specification's
//! recorded verdicts, read where `BSV_SPEC_DIR` names a checkout of it at the
//! commit `tests/sibling/PIN` holds, and skipped, said in the output, without.
//! `tests/pre_genesis_coin_rules.rs` and `tests/p2sh_redeem_step.rs` run their
//! cells under the two words too.
#![cfg(feature = "transaction")]

use std::path::PathBuf;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::{from_hex, hash160};
use bsv_rs::script::{
    ExecutionContext, LockingScript, NotJudgedCause, Script, ScriptChunk, ScriptFlags, Spend,
    SpendParams, UnlockingScript, Word,
};
use bsv_rs::transaction::{
    verify_input, InputRules, NodeFigures, Transaction, TransactionInput, TransactionOutput,
};
use serde_json::Value;

#[path = "support/two_doors.rs"]
mod two_doors;
use two_doors::{script, verdict};

const GENESIS: u32 = 620_538;
const OLD: u32 = GENESIS - 1;
/// A block after Chronicle, as the oracle was asked.
const SPEND: u32 = 943_900;
const FINAL: u32 = 0xffff_ffff;
const WORDS: [Word; 2] = [Word::Block, Word::Standard];

// ------------------------------------------------------------------------------------------------
// One spend at every door
// ------------------------------------------------------------------------------------------------

/// A spend by a transaction of one input and one output, of nothing.
#[derive(Clone)]
struct Cell {
    lock: Vec<u8>,
    unlock: Vec<u8>,
    version: u32,
    lock_time: u32,
    sequence: u32,
}

fn cell(lock: impl Into<Vec<u8>>, unlock: impl Into<Vec<u8>>, version: u32) -> Cell {
    Cell {
        lock: lock.into(),
        unlock: unlock.into(),
        version,
        lock_time: 0,
        sequence: FINAL,
    }
}

fn hex_cell(lock: &str, unlock: &str, version: u32) -> Cell {
    cell(from_hex(lock).unwrap(), from_hex(unlock).unwrap(), version)
}

fn spend(cell: &Cell, from_chunks: bool, memory: Option<usize>, work: Option<u64>) -> Spend {
    Spend::new(params(cell, from_chunks, memory, work))
}

fn params(cell: &Cell, from_chunks: bool, memory: Option<usize>, work: Option<u64>) -> SpendParams {
    SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_script(script(&cell.lock, from_chunks)),
        transaction_version: cell.version.cast_signed(),
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(script(&cell.unlock, from_chunks)),
        input_sequence: cell.sequence,
        lock_time: cell.lock_time,
        memory_limit: memory,
        work_limit: work,
    }
}

fn transaction(cell: &Cell) -> Vec<u8> {
    let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&cell.unlock).unwrap());
    input.sequence = cell.sequence;
    let nothing = TransactionOutput::new(0, LockingScript::from_hex("006a").unwrap());
    Transaction::with_params(cell.version, vec![input], vec![nothing], cell.lock_time).to_binary()
}

fn at_verify_input(cell: &Cell, rules: &InputRules) -> Result<(), String> {
    verdict(verify_input(
        &cell.lock,
        1_000,
        &transaction(cell),
        0,
        rules,
    ))
}

/// The one answer of `verify_input` and of `Spend::validate`.
fn answer(cell: &Cell, word: ScriptFlags) -> Result<(), String> {
    two_doors::answer(&cell.lock, 1_000, &transaction(cell), 0, word)
}

/// The word of a coin made at `coin`, spent after Chronicle.
fn word_at(word: Word, coin: u32) -> ScriptFlags {
    ChainParams::mainnet()
        .word_for_input(word, Some(SPEND), Some(coin))
        .unwrap()
}

/// Holds `cell` to `block` and `standard`, each `""` for a pass or the words of the refusal.
#[track_caller]
fn holds(name: &str, cell: &Cell, coin: u32, block: &str, standard: &str) {
    for (word, expected) in WORDS.into_iter().zip([block, standard]) {
        is(name, &answer(cell, word_at(word, coin)), expected);
    }
}

#[track_caller]
fn is(name: &str, got: &Result<(), String>, expected: &str) {
    let right = match got {
        Ok(()) => expected.is_empty(),
        Err(message) => !expected.is_empty() && message.contains(expected),
    };
    assert!(right, "{name}: {got:?}, not {expected:?}");
}

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    let mut lock = vec![0xa9, 0x14];
    lock.extend(hash160(redeem));
    lock.push(0x87);
    lock
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut script = Script::new();
    script.write_bin(data);
    script.to_binary()
}

/// The spend of a coin that holds the hash of `redeem`: `below`, then the redeem script.
fn redeeming(redeem: &[u8], below: &[u8], version: u32) -> Cell {
    cell(p2sh(redeem), [below, &push(redeem)].concat(), version)
}

const CLEAN_STACK: &str = "The clean stack rule requires exactly one item";
const FALSE: &str = "The top stack element must be truthy";
const PUSH_ONLY: &str = "can only contain push operations";
const LOCK_TIME: &str = "SCRIPT_ERR_UNSATISFIED_LOCKTIME";
const PUSH_SIZE: &str = "SCRIPT_ERR_PUSH_SIZE";
const OP_COUNT: &str = "SCRIPT_ERR_OP_COUNT";
const SCRIPT_SIZE: &str = "SCRIPT_ERR_SCRIPT_SIZE";
const STACK_SIZE: &str = "SCRIPT_ERR_STACK_SIZE";
const KEY_COUNT: &str = "SCRIPT_ERR_PUBKEY_COUNT";

// ------------------------------------------------------------------------------------------------
// The redeem step
// ------------------------------------------------------------------------------------------------

/// The step runs after both scripts and before the clean stack is judged
/// (`interpreter.cpp:2354`, `2380-2438`), for a coin from before Genesis alone.
#[test]
fn the_clean_stack_is_judged_after_the_redeem_step() {
    // `OP_DROP OP_1` takes its argument and leaves one item.
    let consumes = redeeming(&[0x75, 0x51], &[0x52], 1);
    holds("consumes its argument", &consumes, OLD, "", "");
    holds("no step after Genesis", &consumes, GENESIS, "", CLEAN_STACK);
    let leaves_two = redeeming(&[0x51], &[0x52], 1);
    holds("leaves two items", &leaves_two, OLD, "", CLEAN_STACK);
}

/// The step's verdict is the spend's, and push-only binds the unlocking script
/// at version 2 too (`interpreter.cpp:2386-2390`).
#[test]
fn a_redeem_script_that_fails_refuses_the_spend() {
    for version in [1, 2] {
        let fails = redeeming(&[0x75, 0x00], &[0x52], version);
        holds("leaves false", &fails, OLD, FALSE, FALSE);
        let mut not_pushes = redeeming(&[0x75, 0x51], &[0x52], version);
        not_pushes.unlock.insert(1, 0x61);
        holds(
            "an OP_NOP between pushes",
            &not_pushes,
            OLD,
            PUSH_ONLY,
            PUSH_ONLY,
        );
    }
    // After Genesis the hash alone is asked, at version 2 whatever the unlocking script holds.
    let fails = redeeming(&[0x75, 0x00], &[0x52], 2);
    holds("no step after Genesis", &fails, GENESIS, "", "");
    // Without the P2SH flag no step runs (`interpreter.cpp:2382`).
    let word = word_at(Word::Block, OLD).without(ScriptFlags::P2SH);
    is("no step without its flag", &answer(&fails, word), "");
}

/// The step runs the element the unlocking script left on the stack, as the
/// node does (`interpreter.cpp:2354`, `2393-2401`): a chunk built by hand whose
/// push its bytes do not say is no other script.
#[test]
fn the_redeem_script_is_the_element_the_unlocking_script_left() {
    let odd = |redeem: [u8; 2]| {
        let pushes = vec![
            ScriptChunk::new_opcode(0x51),
            ScriptChunk {
                op: 1,
                data: Some(redeem.to_vec()),
            },
        ];
        let unlocking = UnlockingScript::from_script(Script::from_chunks(pushes));
        let mut spend = Spend::new(SpendParams {
            unlocking_script: unlocking,
            ..params(&cell(p2sh(&redeem), [], 2), false, None, None)
        });
        spend.set_flags(word_at(Word::Block, OLD));
        spend.validate().map(|_| ()).map_err(|e| e.message)
    };
    is("OP_DROP OP_1", &odd([0x75, 0x51]), "");
    is("OP_DROP OP_0", &odd([0x75, 0x00]), FALSE);
}

/// Asked again where it stands, a `Spend` that took the step gives the same
/// verdict in the same words at the same instruction, whatever the redeem
/// script left; so does one stepped by hand to the end of its scripts first.
#[test]
fn a_spend_asked_twice_gives_the_redeem_steps_answer_again() {
    let redeems: [(&[u8], &str); 7] = [
        (&[0x75, 0x51], ""),
        (&[0x75, 0x00], FALSE),
        // `OP_2MUL` in a branch not taken: refused with the `OP_IF` open.
        (
            &[0x00, 0x63, 0x8d, 0x68, 0x51],
            "SCRIPT_ERR_DISABLED_OPCODE",
        ),
        (&[0x51, 0x63], "terminated with OP_ENDIF"),
        (&[0x51, 0x6b, 0x6a], "SCRIPT_ERR_OP_RETURN"),
        (&[0x75, 0x75], "OP_DROP requires at least one item"),
        (&[0x51], CLEAN_STACK),
    ];
    for (redeem, expected) in redeems {
        let cell = redeeming(redeem, &[0x52], 1);
        for from_chunks in [false, true] {
            for steps in [0, 1, 2, 3, 5] {
                let mut spend = spend(&cell, from_chunks, None, None);
                spend.set_flags(word_at(Word::Standard, OLD));
                for _ in 0..steps {
                    assert!(spend.step().is_ok());
                }
                let mut ask = || {
                    let answer = spend.validate();
                    answer.map_err(|e| (e.message, e.program_counter, e.stack, e.if_stack))
                };
                let first = ask();
                is(
                    "the step",
                    &first.clone().map(|_| ()).map_err(|e| e.0),
                    expected,
                );
                assert_eq!(ask(), first, "{redeem:02x?} after {steps} steps");
                spend.reset();
                let anew = spend.validate().map_err(|e| e.message);
                assert_eq!(anew, first.map_err(|e| e.0), "{redeem:02x?} after a reset");
            }
        }
    }
}

/// The shape is `OP_HASH160 <20 bytes> OP_EQUAL` to its last byte (`IsP2SH`):
/// one that ends in `OP_EQUALVERIFY` takes no step.
#[test]
fn a_hash_compared_by_another_opcode_takes_no_redeem_step() {
    let mut fails = redeeming(&[0x00], &[0x51], 2);
    holds("the shape", &fails, OLD, FALSE, FALSE);
    *fails.lock.last_mut().unwrap() = 0x88;
    holds("OP_EQUALVERIFY at its end", &fails, OLD, "", "");
}

/// The two budgets cover the step, and only ever decline: at every budget below
/// what the whole spend takes the answer is a decline, and at it the verdict.
#[test]
fn a_budget_that_ends_in_the_redeem_step_declines() {
    // A hash and a copy in the redeem script: work and memory of the step's own.
    let redeem = [&push(&[7; 400])[..], &[0x76, 0xa8, 0x75, 0x75, 0x75, 0x51]].concat();
    let cell = redeeming(&redeem, &[0x52], 2);
    for from_chunks in [false, true] {
        let ask = |memory, work| {
            let mut spend = spend(&cell, from_chunks, memory, work);
            spend.set_flags(word_at(Word::Block, OLD));
            let mut validate = || {
                spend
                    .validate()
                    .map_err(|e| (e.is_resource_limit(), e.message))
            };
            let answer = validate();
            if answer.is_err() {
                assert_eq!(validate(), answer, "asked again");
            }
            (answer, spend.work_spent())
        };
        let (answer, whole) = ask(None, Some(u64::MAX));
        assert_eq!(answer, Ok(true));
        assert!(whole > 800, "both hashes are charged: {whole}");
        for work in 0..whole {
            let answer = ask(None, Some(work)).0;
            assert!(matches!(answer, Err((true, _))), "work {work}: {answer:?}");
        }
        assert_eq!(ask(None, Some(whole)).0, Ok(true));
        // The memory the spend needs: every smaller figure declines, every greater one judges.
        let judged: Vec<bool> = (0..4_000)
            .map(|memory| match ask(Some(memory), None).0 {
                Ok(verdict) => verdict,
                Err((declined, message)) => {
                    assert!(declined, "memory {memory}: {message}");
                    false
                }
            })
            .collect();
        let needed = judged.iter().position(|judged| *judged).unwrap();
        println!(
            "from chunks {from_chunks}: {needed} bytes, unlocking {}",
            cell.unlock.len()
        );
        assert!(judged[needed..].iter().all(|judged| *judged));
        assert!(
            needed > 1_200,
            "the redeem script beside the two elements it makes: {needed}"
        );
        // The copy of the stack is asked of the budget before it is made, at
        // the unlocking script's end.
        let asked_first = (0..needed).any(|memory| {
            let mut spend = spend(&cell, from_chunks, Some(memory), None);
            spend.set_flags(word_at(Word::Block, OLD));
            let refusal = spend.validate().unwrap_err();
            (refusal.context, refusal.program_counter) == (ExecutionContext::UnlockingScript, 2)
        });
        assert!(asked_first);
        // Asked again and after a reset, the spend needs no more.
        let mut spend = spend(&cell, from_chunks, Some(needed), None);
        spend.set_flags(word_at(Word::Block, OLD));
        for _ in 0..3 {
            assert!(matches!(spend.validate(), Ok(true)));
            assert!(matches!(spend.validate(), Ok(true)));
            spend.reset();
        }
    }
}

// ------------------------------------------------------------------------------------------------
// The opcodes and the flags
// ------------------------------------------------------------------------------------------------

/// Any number of `OP_ELSE` for one `OP_IF` (`interpreter.cpp:829`).
#[test]
fn a_second_else_is_allowed_for_an_old_coin() {
    let block = hex_cell("5163516700675168", "", 2);
    let standard = hex_cell("516351670067756851", "", 2);
    let unbalanced = "OP_ELSE";
    holds("two OP_ELSE", &block, OLD, "", "");
    holds("two OP_ELSE", &standard, OLD, "", "");
    holds("two OP_ELSE", &block, GENESIS, unbalanced, unbalanced);
}

/// A lock-time opcode is enforced exactly when the word carries its own flag
/// (`interpreter.cpp:519-597`), and is a no-op for a coin from after Genesis.
#[test]
fn a_lock_time_opcode_is_enforced_when_its_flag_is_set() {
    for (lock, flag, other) in [
        (
            "51b1",
            ScriptFlags::CHECKLOCKTIMEVERIFY,
            ScriptFlags::CHECKSEQUENCEVERIFY,
        ),
        (
            "51b2",
            ScriptFlags::CHECKSEQUENCEVERIFY,
            ScriptFlags::CHECKLOCKTIMEVERIFY,
        ),
    ] {
        let cell = hex_cell(lock, "", 2);
        holds(lock, &cell, OLD, LOCK_TIME, LOCK_TIME);
        let word = word_at(Word::Block, OLD);
        is(lock, &answer(&cell, word.without(flag)), "");
        is(lock, &answer(&cell, word.without(other)), LOCK_TIME);
        is(lock, &answer(&cell, word_at(Word::Block, GENESIS)), "");
        let discouraged = answer(&cell, word_at(Word::Standard, OLD).without(flag));
        is(lock, &discouraged, "discouraged");
        let met = Cell {
            lock_time: 1,
            sequence: 1,
            ..cell
        };
        holds(lock, &met, OLD, "", "");
    }
    // Its operand is read at 5 bytes at most (`interpreter.cpp:542`, `576`): at
    // 6, `SCRIPTNUM_OVERFLOW` at the node, where the low bytes alone are met.
    for op in ["b1", "b2"] {
        for (operand, expected) in [("050500000000", ""), ("06050000000001", "overflow")] {
            let cell = Cell {
                lock_time: 5,
                sequence: 5,
                ..hex_cell(&format!("{operand}{op}7551"), "", 2)
            };
            holds(op, &cell, OLD, expected, expected);
        }
    }
}

/// The Chronicle opcodes are off (`interpreter.cpp:411-427`), and the ones a
/// coin of the era refuses are refused in every branch.
#[test]
fn an_old_coin_has_the_opcodes_of_its_era() {
    // `OP_SUBSTR` is `OP_NOP4`: a no-op, which a relaying node discourages.
    let nop4 = hex_cell("51b3", "", 2);
    holds("OP_NOP4", &nop4, OLD, "", "discouraged");
    for (name, op) in [
        ("OP_2MUL", "8d"),
        ("OP_2DIV", "8e"),
        ("OP_VERIF", "65"),
        ("OP_VERNOTIF", "66"),
    ] {
        let unexecuted = hex_cell(&format!("0063{op}6851"), "", 2);
        let refused = "A coin created before Genesis";
        holds(name, &unexecuted, OLD, refused, refused);
    }
    let version = hex_cell("627551", "", 2);
    for word in WORDS {
        assert!(answer(&version, word_at(word, OLD)).is_err());
        assert!(answer(&version, word_at(word, SPEND)).is_ok());
    }
    // `OP_RETURN` fails where it runs (`interpreter.cpp:856-871`).
    let runs = "SCRIPT_ERR_OP_RETURN";
    holds("OP_RETURN", &hex_cell("516a", "", 2), OLD, runs, runs);
    holds("OP_RETURN", &hex_cell("516a", "", 2), GENESIS, "", "");
    let skipped = hex_cell("00636a6851", "", 2);
    holds("a skipped OP_RETURN", &skipped, OLD, "", "");
}

// ------------------------------------------------------------------------------------------------
// The bounds: each at its figure and one past it
// ------------------------------------------------------------------------------------------------

/// `lock`'s script at the bound passes, and past it is refused by `rule`.
#[track_caller]
fn bound(name: &str, at: &Cell, past: &Cell, rule: &str) {
    holds(name, at, OLD, "", "");
    holds(name, past, OLD, rule, rule);
}

/// `count` `OP_NOP` after `OP_1`.
fn nops(count: usize) -> Vec<u8> {
    [vec![0x51], vec![0x61; count]].concat()
}

#[test]
fn each_push_and_element_is_bounded() {
    let dropped = |len: usize| cell([0x75, 0x51], push(&vec![7; len]), 2);
    bound("a push", &dropped(520), &dropped(521), PUSH_SIZE);
    let skipped = |len: usize| {
        let lock = [&[0x00, 0x63][..], &push(&vec![7; len]), &[0x68, 0x51]].concat();
        cell(lock, [], 2)
    };
    bound("a skipped push", &skipped(520), &skipped(521), PUSH_SIZE);
    let joined = |len: usize| {
        let halves = [push(&[7; 260]), push(&vec![8; len - 260])].concat();
        cell([0x7e, 0x75, 0x51], halves, 2)
    };
    bound("OP_CAT", &joined(520), &joined(521), PUSH_SIZE);
    let widened = |low: u8| cell([0x51, 0x02, low, 0x02, 0x80, 0x75, 0x51], [], 2);
    bound("OP_NUM2BIN", &widened(0x08), &widened(0x09), PUSH_SIZE);
    // The redeem script is the unlocking script's last push.
    let redeem = |len: usize| {
        let filler = push(&vec![7; len - 5]);
        redeeming(&[&filler[..], &[0x75, 0x51]].concat(), &[], 2)
    };
    assert_eq!(redeem(520).unlock.len(), 523);
    bound("a redeem script", &redeem(520), &redeem(521), PUSH_SIZE);
}

#[test]
fn each_scripts_opcodes_are_counted_from_zero() {
    let lock = |count| cell(nops(count), [], 2);
    bound("the locking script", &lock(500), &lock(501), OP_COUNT);
    let unlock = |count| cell(nops(500), nops(count), 2);
    bound("the unlocking script", &unlock(500), &unlock(501), OP_COUNT);
    // The locking script of the coin has two counted opcodes of its own.
    let redeem = |count| redeeming(&[0x61].repeat(count), &[0x51], 2);
    bound("the redeem script", &redeem(500), &redeem(501), OP_COUNT);
    // 20 keys and `OP_CHECKMULTISIG` itself beside the no-ops.
    let keys = |count| cell([vec![0x61; count], multisig(20)].concat(), [], 2);
    bound("a multisig's keys", &keys(479), &keys(480), OP_COUNT);
}

/// None of `keys` keys: `OP_0 OP_0 <keys> <count> OP_CHECKMULTISIG`.
fn multisig(keys: u8) -> Vec<u8> {
    let key = [&[0x02_u8][..], &[0x11; 32]].concat();
    let mut lock = vec![0x00, 0x00];
    for _ in 0..keys {
        lock.extend(push(&key));
    }
    lock.extend([0x01, keys, 0xae]);
    lock
}

#[test]
fn the_keys_the_numbers_and_the_stacks_are_bounded() {
    let keys = |count| cell(multisig(count), [], 2);
    bound("keys", &keys(20), &keys(21), KEY_COUNT);
    let number = |len: usize| {
        let value = [vec![0xff; len - 1], vec![0x7f]].concat();
        cell([0x8b, 0x75, 0x51], push(&value), 2)
    };
    holds("4 bytes", &number(4), OLD, "", "");
    for word in WORDS {
        assert!(answer(&number(5), word_at(word, OLD)).is_err());
        assert!(answer(&number(5), word_at(word, GENESIS)).is_ok());
    }
    let elements = |count: usize| cell([0x61], vec![0x51; count], 2);
    // A relaying node asks a clean stack at version 1 alone.
    bound("the stack", &elements(1_000), &elements(1_001), STACK_SIZE);
    // One element on the alternate stack, and `OP_DUP` in its place.
    let both = |count: usize| cell([0x6b, 0x76, 0x76], vec![0x51; count], 2);
    bound("both stacks", &both(998), &both(999), STACK_SIZE);
}

/// `size` bytes that leave nothing: twenty pushes and their `OP_2DROP`.
fn dropping(size: usize) -> Vec<u8> {
    let last = size - 19 * 500 - 10 - 3;
    let mut script = [push(&[9; 497]).repeat(19), push(&vec![9; last])].concat();
    script.extend([0x6d; 10]);
    assert_eq!(script.len(), size);
    script
}

#[test]
fn each_script_is_at_most_10_000_bytes() {
    let lock = |size: usize| cell([dropping(size - 1), vec![0x51]].concat(), [], 2);
    let unlock = |size: usize| cell([0x51], dropping(size), 2);
    bound(
        "the locking script",
        &lock(10_000),
        &lock(10_001),
        SCRIPT_SIZE,
    );
    bound(
        "the unlocking script",
        &unlock(10_000),
        &unlock(10_001),
        SCRIPT_SIZE,
    );
    // A `Spend` stepped by hand is held to it at the script's opening instruction.
    let mut by_hand = spend(&lock(10_001), false, None, None);
    by_hand.set_flags(word_at(Word::Block, OLD));
    let refusal = by_hand.step().unwrap_err();
    assert!(refusal.message.contains(SCRIPT_SIZE), "{refusal}");
}

/// The figures of such a coin (`configscriptpolicy.cpp:139-147`, `consensus.h:62`):
/// a node operator's two stack memory figures do not apply to it.
#[test]
fn a_nodes_stack_memory_figures_do_not_apply_to_an_old_coin() {
    let cell = cell([0x61], push(&[7; 500]), 2);
    let figures = NodeFigures::new()
        .with_stack_memory_policy(100)
        .with_stack_memory_consensus(100);
    for word in WORDS {
        // The word's own figure, whatever the two arguments say.
        for after_chronicle in [false, true] {
            let length = word_at(word, OLD).max_script_num_length(after_chronicle, 10_000);
            assert_eq!(length, 4);
        }
        for (coin, expected) in [(OLD, ""), (GENESIS, "Stack size limit exceeded")] {
            let flags = word_at(word, coin);
            let rules = InputRules::under_with(flags, figures).unwrap();
            is("a small figure", &at_verify_input(&cell, &rules), expected);
        }
        let mut spend = spend(&cell, false, None, None);
        spend.set_flags(word_at(word, OLD));
        spend.set_stack_memory_consensus(100);
        spend.set_stack_memory_policy(100);
        assert_eq!(spend.stack_memory_consensus(), None);
        assert_eq!(spend.stack_memory_policy(), None);
        assert_eq!(spend.max_script_num_length(), Some(4));
        assert!(spend.validate().is_ok());
    }
}

/// A word is refused for the first bit it lacks, `CHRONICLE` without `GENESIS` for `GENESIS`.
#[test]
fn a_word_without_genesis_is_refused_for_genesis() {
    let bits = [
        ScriptFlags::CHRONICLE,
        ScriptFlags::UTXO_AFTER_GENESIS,
        ScriptFlags::UTXO_AFTER_CHRONICLE,
        ScriptFlags::P2SH,
        ScriptFlags::CLEANSTACK,
    ];
    for set in 0..1_u32 << bits.len() {
        let mut word = ScriptFlags::SIGHASH_FORKID;
        for (at, bit) in bits.into_iter().enumerate() {
            if set >> at & 1 == 1 {
                word |= bit;
            }
        }
        let refusal = word.check().unwrap_err().to_string();
        assert!(
            refusal.starts_with("GENESIS is not set"),
            "{word:?}: {refusal}"
        );
        assert!(
            refusal.ends_with("(it requires SIGHASH_FORKID and GENESIS)"),
            "{refusal}"
        );
    }
}

/// The word is given to a spend at or above Genesis, and to no other.
#[test]
fn a_spend_from_before_genesis_has_no_word() {
    for word in WORDS {
        let ask = |spend| ChainParams::mainnet().word_for_input(word, Some(spend), Some(OLD));
        assert!(ask(GENESIS).is_ok());
        assert_eq!(
            ask(OLD),
            Err(NotJudgedCause::PreGenesisSpend {
                height: OLD,
                genesis_height: GENESIS
            })
        );
    }
}

// ------------------------------------------------------------------------------------------------
// The specification's entries
// ------------------------------------------------------------------------------------------------

/// The entries `tests/sibling/column.json` holds undecided that no word of this
/// crate judges: each spends in a block from before Genesis.
const SPENT_BEFORE_GENESIS: &[&str] = &[
    "eras-00043",
    "eras-00047",
    "eras-00048",
    "eras-00049",
    "eras-00050",
    "eras-00051",
    "eras-00052",
    "eras-00053",
    "eras-00054",
    "eras-00055",
    "eras-00056",
    "eras-00057",
    "eras-00058",
    "eras-00059",
    "eras-00060",
    "eras-00061",
    "eras-00062",
    "eras-00074",
    "gen-00994",
    "gen-00995",
    "gen-00996",
    "tx-00032",
    "tx-00033",
    "tx-00034",
    "tx-00035",
    "tx-00036",
    "tx-00037",
    "tx-00038",
    "tx-00039",
];

/// The entries of `corpus/<file>/<file>.jsonl` that spend an old coin after Genesis.
const ENTRIES: [(&str, usize); 3] = [("eras", 24), ("gen", 2), ("tx", 18)];

fn specification() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("BSV_SPEC_DIR").map(PathBuf::from) else {
        eprintln!(
            "SKIP: the corpus entries are not read: BSV_SPEC_DIR names no checkout of the \
             specification at the commit of tests/sibling/PIN"
        );
        return None;
    };
    let head = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(head.stdout).unwrap().trim(),
        include_str!("sibling/PIN").trim(),
        "BSV_SPEC_DIR's commit"
    );
    Some(root)
}

/// The recorded verdicts of the block word and of the standard word.
fn recorded(entry: &Value) -> [bool; 2] {
    ["spec@", "spec-mempool@"].map(|column| {
        let expect = entry["expect"].as_object().unwrap();
        let (_, verdict) = expect
            .iter()
            .find(|(key, _)| key.starts_with(column))
            .unwrap();
        match verdict["verdict"].as_str().unwrap() {
            "valid" => true,
            "invalid" => false,
            other => panic!("{}: {other}", entry["id"]),
        }
    })
}

#[test]
fn the_specifications_old_coin_entries_are_answered_as_recorded() {
    let Some(root) = specification() else { return };
    let mut before_genesis = Vec::new();
    let mut wrong = Vec::new();
    for (file, spent_after) in ENTRIES {
        let path = root.join(format!("corpus/{file}/{file}.jsonl"));
        let text = std::fs::read_to_string(path).unwrap();
        let (mut entries, mut inputs) = (0, 0);
        for line in text.lines() {
            let entry: Value = serde_json::from_str(line).unwrap();
            let (Some(height), Some(coins)) = (
                entry["params"]["spend_height"].as_u64(),
                entry["prevouts"].as_array(),
            ) else {
                continue;
            };
            let height = u32::try_from(height).unwrap();
            if height < GENESIS {
                before_genesis.push(entry["id"].as_str().unwrap().to_owned());
                continue;
            }
            let old = |coin: &Value| coin["height"].as_u64().is_some_and(|h| h < GENESIS.into());
            if !coins.iter().any(old) {
                continue;
            }
            entries += 1;
            inputs += coins.len();
            for (word, valid) in WORDS.into_iter().zip(recorded(&entry)) {
                // An entry is valid when every input's scripts are.
                let answers: Vec<_> = (0..coins.len())
                    .map(|input| entry_answer(&entry, input, word, height))
                    .collect();
                if answers.iter().all(Result::is_ok) != valid {
                    wrong.push(format!("{} {word:?}: {answers:?}", entry["id"]));
                }
            }
        }
        println!("{file}: {entries} entries of an old coin, {inputs} inputs");
        assert_eq!(entries, spent_after, "{file}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(before_genesis, SPENT_BEFORE_GENESIS);
}

/// One input of an entry at both doors.
fn entry_answer(entry: &Value, input: usize, word: Word, height: u32) -> Result<(), String> {
    let coin = &entry["prevouts"][input];
    let coin_height = u32::try_from(coin["height"].as_u64().unwrap()).unwrap();
    let flags = ChainParams::mainnet().word_for_input(word, Some(height), Some(coin_height));
    let raw = from_hex(entry["tx"].as_str().unwrap()).unwrap();
    let lock = from_hex(coin["script"].as_str().unwrap()).unwrap();
    let value = coin["satoshis"].as_u64().unwrap();
    two_doors::answer(&lock, value, &raw, input, flags.unwrap())
}

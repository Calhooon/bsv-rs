//! A coin created before Genesis is judged by the rules of its era at every
//! default door that proves its height (GHSA-h4m7-c6p8-725m).
//!
//! A coin is judged by the era of the block that created it (bitcoin-sv
//! v1.2.3 `src/script/interpreter.cpp:411`): for a coin from before Genesis,
//! the post-Genesis rules plus the refusals of `src/script/spend/pre_genesis.rs`.
//! `Transaction::verify` and the streaming reader prove a coin's height (the
//! parent's merkle path, the BUMP that proves the parent), and until this fix
//! judged every coin by the post-Genesis rules alone, so a spend that breaks
//! one of the older rules was answered valid. `Spend` and the one-input door
//! (`verify_input`), given no height, are unchanged; chain parameters give
//! a coin from before Genesis its own word, which holds it to the same rules
//! (#1850).
//!
//! The fixtures are this crate's writer's: a parent proven at height 600,000
//! (below mainnet's Genesis, 620,538) paying the coin, and an unproven child
//! spending it, read at a tip whose next block is 900,100. Each refused cell
//! breaks one rule of the table and keeps every other; its answer is typed
//! from the rule, never computed from the code under test.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::io::Cursor;
use std::sync::Arc;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::bsv::sighash::{parse_transaction, TxSighashCache};
use bsv_rs::primitives::{hash160, PrivateKey};
use bsv_rs::script::{
    LockingScript, NotJudgedCause, ProtocolEra, Script, ScriptFlags, SigningContext, Spend,
    TxSpendParams, UnlockingScript, Word,
};
use bsv_rs::transaction::beef_stream::{ChainTip, SpendRefusal};
use bsv_rs::transaction::{
    verify_input, verify_stream, verify_stream_two_pass, verify_stream_two_pass_with_chain_params,
    AsyncByteSource, AsyncStreamVerifier, InputRefusal, InputRules, InputVerified, MerklePath,
    MockChainTracker, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Verdict,
    WorkBudget,
};

#[path = "support/two_doors.rs"]
mod two_doors;

const COIN_HEIGHT: u32 = 600_000;
const NEXT_BLOCK: u32 = 900_100;
const COIN_VALUE: u64 = 10_000;
const FORKID_ALL: u32 = 0x41;
const MAINNET_GENESIS: u32 = 620_538;

fn key() -> PrivateKey {
    PrivateKey::from_hex("7e57000000000000000000000000000000000000000000000000000000000002")
        .unwrap()
}

fn public_key() -> Vec<u8> {
    key().public_key().to_compressed().to_vec()
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut script = Script::new();
    script.write_bin(data);
    script.to_binary()
}

fn p2pkh() -> Vec<u8> {
    let mut lock = vec![0x76, 0xa9, 0x14];
    lock.extend(hash160(&public_key()));
    lock.extend([0x88, 0xac]);
    lock
}

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    let mut lock = vec![0xa9, 0x14];
    lock.extend(hash160(redeem));
    lock.push(0x87);
    lock
}

/// `<lock time> OP_CHECKLOCKTIMEVERIFY OP_DROP <key> OP_CHECKSIG`.
fn cltv(lock_time: &[u8]) -> Vec<u8> {
    let mut lock = push(lock_time);
    lock.extend([0xb1, 0x75]);
    lock.extend(push(&public_key()));
    lock.push(0xac);
    lock
}

/// `OP_10 OP_CHECKSEQUENCEVERIFY OP_DROP <key> OP_CHECKSIG`.
fn csv() -> Vec<u8> {
    let mut lock = vec![0x5a, 0xb2, 0x75];
    lock.extend(push(&public_key()));
    lock.push(0xac);
    lock
}

/// A spend: the coin's locking script, the redeem script when the coin is a
/// P2SH, what the payer pushes below the signature, the child's version, lock
/// time and sequence, and whether the coin's script (or its redeem) is signed.
#[derive(Clone)]
struct Cell {
    name: &'static str,
    lock: Vec<u8>,
    redeem: Option<Vec<u8>>,
    below: Vec<u8>,
    version: u32,
    lock_time: u32,
    sequence: u32,
    signed: bool,
}

fn cell(name: &'static str, lock: Vec<u8>, version: u32) -> Cell {
    Cell {
        name,
        lock,
        redeem: None,
        below: Vec::new(),
        version,
        lock_time: 0,
        sequence: 0xffff_ffff,
        signed: false,
    }
}

fn signed(name: &'static str, lock: Vec<u8>, version: u32, below: Vec<u8>) -> Cell {
    Cell {
        below,
        signed: true,
        ..cell(name, lock, version)
    }
}

fn parent(lock: &[u8], height: u32) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new("ab".repeat(32).parse().unwrap(), 0);
    // These fixtures need a PROVEN parent coin. The CVE-2017-12842 rule judges
    // a 64-byte proven entry as unproven (its path is not used), so keep the
    // parent off exactly 64 bytes: with an empty input script it serializes to
    // `60 + lock.len()`, so a 4-byte lock would be 64. A proven entry's input
    // script is not executed, so a byte here changes nothing the era rules see.
    let unlocking = if 60 + lock.len() == 64 {
        vec![0x00]
    } else {
        Vec::new()
    };
    input.set_unlocking_script(UnlockingScript::from_binary(&unlocking).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        COIN_VALUE,
        LockingScript::from_binary(lock).unwrap(),
    ))
    .unwrap();
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

fn child(cell: &Cell, parent: Transaction, unlocking: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    tx.set_version(cell.version);
    tx.set_lock_time(cell.lock_time);
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.sequence = cell.sequence;
    input.set_unlocking_script(UnlockingScript::from_binary(unlocking).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        9_000,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    tx
}

fn signature(tx: &Transaction, script_code: &[u8]) -> Vec<u8> {
    let code = Script::from_binary(script_code).unwrap();
    let digest = SigningContext::new(&tx.to_binary(), 0, COIN_VALUE, &code)
        .compute_sighash(FORKID_ALL)
        .unwrap();
    let mut signature = key().sign(&digest).unwrap().to_der();
    signature.push(FORKID_ALL as u8);
    signature
}

/// The child of `cell` spending a coin proven at `height`.
fn spend_at(cell: &Cell, height: u32) -> Transaction {
    spend_of(cell, parent(&cell.lock, height))
}

/// The child of `cell` spending output 0 of `coin`.
fn spend_of(cell: &Cell, coin: Transaction) -> Transaction {
    let code = cell.redeem.clone().unwrap_or_else(|| cell.lock.clone());
    let mut unlocking = cell.below.clone();
    if cell.signed {
        let unsigned = child(cell, coin.clone(), &[]);
        unlocking.extend(push(&signature(&unsigned, &code)));
        if code == p2pkh() {
            unlocking.extend(push(&public_key()));
        }
    }
    if let Some(redeem) = &cell.redeem {
        unlocking.extend(push(redeem));
    }
    child(cell, coin, &unlocking)
}

fn spend(cell: &Cell) -> Transaction {
    spend_at(cell, COIN_HEIGHT)
}

/// One cell for each rule of the era (`pre_genesis.rs`'s table): the node
/// refuses each for a coin from before Genesis; the default mode's
/// post-Genesis rules accept each.
fn refused_by_the_rules_of_the_era() -> Vec<Cell> {
    let mut many_ops = vec![0x61; 501];
    many_ops.push(0x51);
    // 481 opcodes, then a 0-of-20 OP_CHECKMULTISIG (one opcode, 20 keys).
    let mut keys_counted = vec![0x61; 481];
    keys_counted.extend([0x00, 0x00]);
    for _ in 0..20 {
        keys_counted.extend(push(&public_key()));
    }
    keys_counted.extend([0x01, 20, 0xae]);
    let mut twenty_one = vec![0x00, 0x00];
    for _ in 0..21 {
        twenty_one.extend(push(&public_key()));
    }
    twenty_one.extend([0x01, 21, 0xae]);
    let mut wide_cat = push(&[7u8; 300]);
    wide_cat.extend(push(&[8u8; 300]));
    wide_cat.extend([0x7e, 0x75, 0x51]);
    let mut wide_operand = push(&[0, 0, 0, 0, 1]);
    wide_operand.extend([0x8b, 0x75, 0x51]);
    let mut wide_bin2num = push(&[0, 0, 0, 0, 1]);
    wide_bin2num.extend([0x81, 0x75, 0x51]);
    let mut substr = push(b"abc");
    substr.extend([0x51, 0x51, 0xb3]);
    substr.extend(push(b"b"));
    substr.push(0x87);
    let deep = vec![0x00; 1_001];
    let mut big = Vec::new();
    for _ in 0..20 {
        big.extend(push(&[9u8; 500]));
    }
    let two_mul = vec![0x52, 0x8d, 0x54, 0x87];
    vec![
        signed("a push above 520 bytes", p2pkh(), 2, push(&[7u8; 521])),
        // 997 below the signature and key: 1,001 elements once the lock
        // pushes its hash, one past the bound.
        signed("exactly 1,001 stack elements", p2pkh(), 2, vec![0x00; 997]),
        unlocking_of(10_001),
        signed("more than 1,000 stack elements", p2pkh(), 2, deep),
        signed("an unlocking script above 10,000 bytes", p2pkh(), 2, big),
        cell("more than 500 opcodes", many_ops, 2),
        cell(
            "OP_CHECKMULTISIG's keys counted as opcodes",
            keys_counted,
            2,
        ),
        cell("more than 20 keys", twenty_one, 2),
        cell("OP_2MUL executed", two_mul.clone(), 2),
        cell(
            "OP_2MUL in an unexecuted branch",
            vec![0x00, 0x63, 0x8d, 0x68, 0x51],
            1,
        ),
        cell(
            "OP_VERIF in an unexecuted branch",
            // The default mode runs the Chronicle opcodes at every version on
            // this line: an unexecuted OP_VERIF opens a branch of its own.
            vec![0x00, 0x63, 0x65, 0x68, 0x68, 0x51],
            1,
        ),
        cell("OP_VER executed", vec![0x62, 0x75, 0x51], 2),
        cell("OP_SUBSTR read as OP_NOP4", substr, 2),
        cell("an executed OP_RETURN", vec![0x51, 0x6a], 2),
        cell("a number operand of 5 bytes", wide_operand, 2),
        cell("OP_BIN2NUM's result of 5 bytes", wide_bin2num, 2),
        cell("OP_CAT's result above 520 bytes", wide_cat, 2),
        cell(
            "OP_NUM2BIN's size above 520 bytes",
            vec![0x51, 0x02, 0x09, 0x02, 0x80, 0x75, 0x51],
            2,
        ),
        signed(
            "OP_CHECKLOCKTIMEVERIFY before its lock time",
            cltv(&[0xa0, 0xbb, 0x0d]),
            2,
            vec![],
        ),
        signed(
            "OP_CHECKSEQUENCEVERIFY on a final sequence",
            csv(),
            2,
            vec![],
        ),
        Cell {
            redeem: Some(p2pkh()),
            ..signed(
                "a P2SH's redeem step with a push above 520 bytes",
                p2sh(&p2pkh()),
                2,
                push(&[7u8; 521]),
            )
        },
        Cell {
            redeem: Some(cltv(&[0xa0, 0xbb, 0x0d])),
            ..signed(
                "a P2SH's redeem step before its lock time",
                p2sh(&cltv(&[0xa0, 0xbb, 0x0d])),
                2,
                vec![],
            )
        },
        Cell {
            redeem: Some(two_mul.clone()),
            ..cell("a P2SH's redeem step executing OP_2MUL", p2sh(&two_mul), 2)
        },
    ]
}

/// Spends the node accepts for a coin from before Genesis.
fn accepted_by_the_rules_of_the_era() -> Vec<Cell> {
    let lock = cltv(&[0xa0, 0xbb, 0x0d]);
    // 4-byte operands, an 8-byte product: the era bounds operands, not results.
    let mut wide_result = push(&[0xff, 0xff, 0xff, 0x7f]);
    wide_result.extend(push(&[0xff, 0xff, 0xff, 0x7f]));
    wide_result.push(0x95);
    wide_result.extend(push(&[0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x3f]));
    wide_result.push(0x87);
    let stack_at_the_bound = vec![0x00; 996];
    // Two elements of 100 bytes joined: 200 bytes, the sum of the two lengths
    // judged against the era's 520 (`interpreter.cpp:1691-1694`; their
    // product is 10,000; the complete mutation run of 2026-12-02, #705).
    let mut narrow_cat = push(&[7u8; 100]);
    narrow_cat.extend(push(&[7u8; 100]));
    narrow_cat.extend([0x7e, 0x75, 0x51]);
    vec![
        cell(
            "OP_CAT's result of 200 bytes from two of 100",
            narrow_cat,
            2,
        ),
        signed("a P2PKH spend, version 1", p2pkh(), 1, vec![]),
        signed("a P2PKH spend, version 2", p2pkh(), 2, vec![]),
        signed(
            "a push of 520 bytes below the signature",
            p2pkh(),
            2,
            push(&[7u8; 520]),
        ),
        signed(
            "1,000 stack elements at the most",
            p2pkh(),
            2,
            stack_at_the_bound,
        ),
        Cell {
            redeem: Some(p2pkh()),
            ..signed("a P2SH(P2PKH) spend", p2sh(&p2pkh()), 2, vec![])
        },
        Cell {
            lock_time: 900_000,
            sequence: 0xffff_fffe,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY after its lock time",
                lock.clone(),
                1,
                vec![],
            )
        },
        Cell {
            sequence: 10,
            ..signed("OP_CHECKSEQUENCEVERIFY after its delay", csv(), 2, vec![])
        },
        Cell {
            redeem: Some(lock.clone()),
            lock_time: 900_000,
            sequence: 0xffff_fffe,
            ..signed(
                "a P2SH's redeem step after its lock time",
                p2sh(&lock),
                2,
                vec![],
            )
        },
        cell("a product of 8 bytes from operands of 4", wide_result, 2),
        cell("OP_MUL executed", vec![0x52, 0x53, 0x95, 0x56, 0x87], 2),
        unlocking_of(10_000),
    ]
}

/// A spend whose unlocking script is exactly `size` bytes (10,000 or
/// 10,001): twenty pushes of 497 bytes (500 bytes each), and for 10,001 an
/// `OP_0` after them; the lock drops every element and leaves `OP_1`.
fn unlocking_of(size: usize) -> Cell {
    let mut below = Vec::new();
    for _ in 0..20 {
        below.extend(push(&[9u8; 497]));
    }
    let mut lock = vec![0x6d; 10];
    if size == 10_001 {
        below.push(0x00);
        lock.push(0x75);
    }
    lock.push(0x51);
    assert_eq!(below.len(), size);
    let name = if size == 10_001 {
        "an unlocking script of exactly 10,001 bytes"
    } else {
        "an unlocking script of exactly 10,000 bytes"
    };
    Cell {
        below,
        ..cell(name, lock, 2)
    }
}

/// A coin locked by `<operand> OP_CHECKSEQUENCEVERIFY OP_DROP <key> OP_CHECKSIG`.
fn csv_of(operand: &[u8]) -> Vec<u8> {
    let mut lock = push(operand);
    lock.extend([0xb2, 0x75]);
    lock.extend(push(&public_key()));
    lock.push(0xac);
    lock
}

/// A locking script of exactly `size` bytes (10,000 or 10,001): nineteen
/// pushes of 497 bytes (500 bytes each), one push that fills the rest, ten
/// `OP_2DROP` and `OP_1`.
fn lock_of(size: usize) -> Vec<u8> {
    let mut lock = Vec::new();
    for _ in 0..19 {
        lock.extend(push(&[9u8; 497]));
    }
    // 9,500 bytes so far, 11 after the last push, 3 of its own header.
    lock.extend(push(&vec![9u8; size - 9_500 - 11 - 3]));
    lock.extend([0x6d; 10]);
    lock.push(0x51);
    assert_eq!(lock.len(), size);
    lock
}

/// Spends at the bounds of the era's rules, each on the side the node
/// accepts (#705): the bound itself where the rule refuses what is past it,
/// and the operand values at which a lock-time rule turns.
fn accepted_at_the_bounds_of_the_era() -> Vec<Cell> {
    // `OP_16` is no counted opcode (`opcode > OP_16`, `interpreter.cpp:466`):
    // 500 `OP_NOP` beside it are the 500 the rule allows.
    let mut ops_at_the_bound = vec![0x60];
    ops_at_the_bound.extend([0x61; 500]);
    // The count is each script's own (`EvalScript` starts it at zero,
    // `interpreter.cpp:432`): 300 in the unlocking script, 300 in the lock.
    let mut second_script = vec![0x61; 300];
    second_script.push(0x51);
    // A 0-of-20 `OP_CHECKMULTISIG`: 20 keys are the most the era allows.
    let mut twenty_keys = vec![0x00, 0x00];
    for _ in 0..20 {
        twenty_keys.extend(push(&public_key()));
    }
    twenty_keys.extend([0x01, 20, 0xae]);
    vec![
        cell("exactly 500 opcodes beside an OP_16", ops_at_the_bound, 2),
        Cell {
            below: vec![0x61; 300],
            ..cell("300 opcodes in each of the two scripts", second_script, 2)
        },
        cell("exactly 20 keys", twenty_keys, 2),
        cell(
            "a locking script of exactly 10,000 bytes",
            lock_of(10_000),
            2,
        ),
        Cell {
            sequence: 0xffff_fffe,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY of a lock time of zero",
                cltv(&[]),
                2,
                vec![],
            )
        },
        // 500,000,000 (`LOCKTIME_THRESHOLD`) is a time on both sides: the
        // operand and the transaction's lock time are of one kind and equal.
        Cell {
            lock_time: 500_000_000,
            sequence: 0xffff_fffe,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY at the threshold of a time",
                cltv(&[0x00, 0x65, 0xcd, 0x1d]),
                2,
                vec![],
            )
        },
        // Bit 31 of the operand (`SEQUENCE_LOCKTIME_DISABLE_FLAG`) makes the
        // opcode a no-op (`interpreter.cpp:585-590`), whatever the version
        // and the sequence.
        signed(
            "OP_CHECKSEQUENCEVERIFY with its operand's disable flag",
            csv_of(&[0x00, 0x00, 0x00, 0x80, 0x00]),
            1,
            vec![],
        ),
    ]
}

/// Spends the era's lock-time and size rules refuse, each a cell no other
/// rule refuses (#705); the default mode's post-Genesis rules accept each.
fn refused_past_the_bounds_of_the_era() -> Vec<Cell> {
    let height = [0xa0, 0xbb, 0x0d];
    vec![
        cell(
            "a locking script of exactly 10,001 bytes",
            lock_of(10_001),
            2,
        ),
        Cell {
            lock_time: 900_000,
            sequence: 0xffff_fffe,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY of a negative lock time",
                cltv(&[0x81]),
                2,
                vec![],
            )
        },
        // Six bytes: the lock-time opcodes read at most five
        // (`interpreter.cpp:546`), the bound `.cargo/mutants.toml`'s
        // `184:24` entry rests on.
        Cell {
            lock_time: 900_000,
            sequence: 0xffff_fffe,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY of a 6-byte operand",
                cltv(&[0, 0, 0, 0, 0, 1]),
                2,
                vec![],
            )
        },
        Cell {
            lock_time: 800_000,
            sequence: 0xffff_fffe,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY before its lock time on a sequence that is not final",
                cltv(&height),
                2,
                vec![],
            )
        },
        Cell {
            lock_time: 900_000,
            ..signed(
                "OP_CHECKLOCKTIMEVERIFY after its lock time on a final sequence",
                cltv(&height),
                2,
                vec![],
            )
        },
        Cell {
            sequence: 5,
            ..signed("OP_CHECKSEQUENCEVERIFY before its delay", csv(), 2, vec![])
        },
        Cell {
            sequence: 10,
            ..signed(
                "OP_CHECKSEQUENCEVERIFY after its delay at version 1",
                csv(),
                1,
                vec![],
            )
        },
        // Bit 22 (`SEQUENCE_LOCKTIME_TYPE_FLAG`): an operand counted in time
        // against a sequence counted in blocks.
        Cell {
            sequence: 10,
            ..signed(
                "OP_CHECKSEQUENCEVERIFY of a time against a sequence in blocks",
                csv_of(&[0x05, 0x00, 0x40]),
                2,
                vec![],
            )
        },
    ]
}

/// The tip of every door given one: its next block is `NEXT_BLOCK`. Built by
/// `ChainTip::new`, so its Genesis height is mainnet's; the default doors read
/// it. A chain names its own with `with_genesis_height`.
fn tip() -> ChainTip {
    ChainTip::new(NEXT_BLOCK - 1, 1_700_000_000)
}

/// A band coin height: above mainnet's Genesis, below `BAND_GENESIS`.
const BAND_COIN_HEIGHT: u32 = 700_000;
/// A tip's Genesis height above mainnet's (as a chain whose Genesis is higher
/// than mainnet's has, e.g. the testnet value 1,344,302). `BAND_COIN_HEIGHT`
/// sits below it and above mainnet's, so the band coin is before this chain's
/// Genesis and after mainnet's.
const BAND_GENESIS: u32 = 800_000;

/// A tip naming a Genesis height above mainnet's.
fn tip_above_mainnet() -> ChainTip {
    ChainTip::new(NEXT_BLOCK - 1, 1_700_000_000).with_genesis_height(BAND_GENESIS)
}

/// The first transaction up the chain of first inputs that carries a proof.
fn parent_of(tx: &Transaction) -> &Transaction {
    let mut parent = tx.inputs()[0].source_transaction.as_ref().unwrap();
    while parent.merkle_path.is_none() {
        parent = parent.inputs()[0].source_transaction.as_ref().unwrap();
    }
    parent
}

/// The tracker and headers of every door: the parent's root, and the tip
/// named (none: no tip). The way out for a caller on a test chain is its
/// tip's Genesis height (`with_genesis_height`) or its chain parameters at a
/// door that takes them (the migration line of the CHANGELOG, compiled in
/// the two `a_test_chain_names_its_genesis_height_*` tests).
fn tracker(tx: &Transaction, tip: Option<ChainTip>) -> MockChainTracker {
    let parent = parent_of(tx);
    let proof = parent.merkle_path.as_ref().unwrap();
    let mut tracker = MockChainTracker::new(NEXT_BLOCK - 1).with_mining_tip(tip);
    tracker.add_root(
        proof.block_height,
        proof.compute_root(Some(parent.txid())).unwrap().to_string(),
    );
    tracker
}

struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Valid,
    Refused,
    /// A coin outside the chain parameters' scope (a door given them alone).
    NotJudged,
    Other(String),
}

fn stream_answer(verdict: &Verdict, tx: &Transaction) -> Answer {
    match verdict {
        Verdict::Valid { .. } => Answer::Valid,
        Verdict::SpendRefused {
            txid,
            input: Some(0),
            why: SpendRefusal::Script(_),
            ..
        } if *txid == tx.hash() => Answer::Refused,
        other => Answer::Other(format!("{other:?}")),
    }
}

fn whole_answer(result: bsv_rs::Result<bool>) -> Answer {
    match result {
        Ok(true) => Answer::Valid,
        Err(bsv_rs::Error::TransactionError(text))
            if text.starts_with("Script validation failed for input 0: ") =>
        {
            Answer::Refused
        }
        other => Answer::Other(format!("{other:?}")),
    }
}

/// The seven default doors of this line that prove a coin's height.
#[derive(Clone, Copy, Debug)]
enum Door {
    Verify,
    Budget,
    Budgets,
    Stream,
    TwoPass,
    Stepping,
    Async,
}

const DOORS: [Door; 7] = [
    Door::Verify,
    Door::Budget,
    Door::Budgets,
    Door::Stream,
    Door::TwoPass,
    Door::Stepping,
    Door::Async,
];

/// `door`'s answer on `tx`, the chain named by `tip` (none: no tip).
async fn answer(door: Door, tx: &Transaction, tip: Option<ChainTip>) -> Answer {
    answer_on(door, tx, tip, tx.to_beef(false).unwrap()).await
}

/// `door`'s answer on `tx` read from `beef` (the stream doors read it).
async fn answer_on(door: Door, tx: &Transaction, tip: Option<ChainTip>, beef: Vec<u8>) -> Answer {
    let headers = tracker(tx, tip);
    match door {
        Door::Verify => whole_answer(tx.verify(&headers, None, None).await),
        Door::Budget => whole_answer(
            tx.verify_with_work_budget(&headers, None, None, Some(u64::MAX))
                .await,
        ),
        Door::Budgets => whole_answer(
            tx.verify_with_work_budgets(&headers, None, None, WorkBudget::new())
                .await,
        ),
        Door::Stream => stream_answer(&verify_stream(beef.as_slice(), &headers, None).unwrap(), tx),
        Door::TwoPass => stream_answer(
            &verify_stream_two_pass(Cursor::new(&beef), &headers, None).unwrap(),
            tx,
        ),
        Door::Stepping => stream_answer(
            &StreamVerifier::new(beef.as_slice(), &headers, None)
                .run()
                .unwrap(),
            tx,
        ),
        Door::Async => {
            let mut verifier = AsyncStreamVerifier::new(None);
            let verdict = verifier
                .run(&mut Chunk(Some(beef)), &headers)
                .await
                .unwrap();
            stream_answer(&verdict, tx)
        }
    }
}

/// Every refused cell through `door` at mainnet's tip: refused.
async fn the_rules_of_the_era_hold_at(door: Door) {
    let mut wrong = Vec::new();
    for cell in refused_by_the_rules_of_the_era() {
        let tx = spend(&cell);
        let got = answer(door, &tx, Some(tip())).await;
        if got != Answer::Refused {
            wrong.push(format!("{} through {door:?}: {got:?}", cell.name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_verify_h4m7() {
    the_rules_of_the_era_hold_at(Door::Verify).await;
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_the_budgeted_verify_h4m7() {
    the_rules_of_the_era_hold_at(Door::Budget).await;
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_the_budgets_verify_h4m7() {
    the_rules_of_the_era_hold_at(Door::Budgets).await;
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_verify_stream_h4m7() {
    the_rules_of_the_era_hold_at(Door::Stream).await;
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_the_two_pass_reader_h4m7() {
    the_rules_of_the_era_hold_at(Door::TwoPass).await;
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_the_stepping_reader_h4m7() {
    the_rules_of_the_era_hold_at(Door::Stepping).await;
}

#[tokio::test]
async fn a_coin_from_before_genesis_is_judged_by_its_eras_rules_at_the_async_reader_h4m7() {
    the_rules_of_the_era_hold_at(Door::Async).await;
}

/// GHSA-h4m7-c6p8-725m with a tip whose Genesis height is above mainnet's: a
/// coin proven in the band above mainnet's Genesis and below the tip's own is
/// judged by the rules of a coin from before Genesis at `door`, as a node of
/// that chain judges it. A tip-less or mainnet default would read the same
/// coin as after Genesis; the tip's Genesis height is read, so the door is at
/// least as strict with a tip as the tip names.
async fn the_tips_genesis_above_mainnet_holds_at(door: Door) {
    let mut wrong = Vec::new();
    for cell in refused_by_the_rules_of_the_era() {
        let tx = spend_at(&cell, BAND_COIN_HEIGHT);
        let got = answer(door, &tx, Some(tip_above_mainnet())).await;
        if got != Answer::Refused {
            wrong.push(format!("{} through {door:?}: {got:?}", cell.name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_verify_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::Verify).await;
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_the_budgeted_verify_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::Budget).await;
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_the_budgets_verify_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::Budgets).await;
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_verify_stream_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::Stream).await;
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_the_two_pass_reader_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::TwoPass).await;
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_the_stepping_reader_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::Stepping).await;
}

#[tokio::test]
async fn a_band_coin_is_judged_before_genesis_under_a_higher_tip_at_the_async_reader_h4m7() {
    the_tips_genesis_above_mainnet_holds_at(Door::Async).await;
}

/// The control: the same band coin under a tip whose Genesis is mainnet's (the
/// `new` default) keeps the after-Genesis answer at every door, so it is the
/// tip's Genesis height, not the field's mere presence, that refuses the band coin above. A
/// P2SH output is refused after Genesis whatever its era, so the P2SH cells
/// are set aside here, as the after-Genesis test sets them aside.
#[tokio::test]
async fn a_band_coin_under_a_mainnet_tip_keeps_the_after_genesis_answer_h4m7() {
    let mut wrong = Vec::new();
    for cell in refused_by_the_rules_of_the_era()
        .into_iter()
        .filter(|cell| cell.redeem.is_none())
    {
        let tx = spend_at(&cell, BAND_COIN_HEIGHT);
        for door in DOORS {
            let got = answer(door, &tx, Some(tip())).await;
            if got != Answer::Valid {
                wrong.push(format!("{} through {door:?}: {got:?}", cell.name));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same refused cells spending a coin from after Genesis keep the
/// default mode's answer (valid) at every door: the rules are the coin's era's.
#[tokio::test]
async fn a_coin_from_after_genesis_keeps_the_default_answer_at_every_door_h4m7() {
    let mut wrong = Vec::new();
    // A P2SH output is refused after Genesis (`validation.cpp:611-622`): no
    // such coin of that era exists, and the redeem step runs by shape.
    for cell in refused_by_the_rules_of_the_era()
        .into_iter()
        .filter(|cell| cell.redeem.is_none())
    {
        let tx = spend_at(&cell, MAINNET_GENESIS);
        for door in DOORS {
            let got = answer(door, &tx, Some(tip())).await;
            if got != Answer::Valid {
                wrong.push(format!("{} through {door:?}: {got:?}", cell.name));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Spends the node accepts for a coin from before Genesis stay valid at every
/// door, with mainnet's tip and with none (a lock time needs the tip).
#[tokio::test]
async fn an_honest_spend_of_a_coin_from_before_genesis_stays_valid_at_every_door_h4m7() {
    let mut wrong = Vec::new();
    for cell in accepted_by_the_rules_of_the_era() {
        let tx = spend(&cell);
        for door in DOORS {
            for named in [Some(tip()), None] {
                // Without a tip a lock time is not judged final: the streaming
                // doors decline it (`MiningCheck::Finality`), on every line.
                if named.is_none() && cell.lock_time != 0 {
                    continue;
                }
                let got = answer(door, &tx, named).await;
                if got != Answer::Valid {
                    wrong.push(format!(
                        "{} through {door:?} ({named:?}): {got:?}",
                        cell.name
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A door given no tip judges a coin's era by mainnet's Genesis height.
#[tokio::test]
async fn without_a_tip_the_doors_take_mainnets_genesis_height_h4m7() {
    let cell = signed("a push above 520 bytes", p2pkh(), 2, push(&[7u8; 521]));
    let mut wrong = Vec::new();
    for (height, expected) in [
        (MAINNET_GENESIS - 1, Answer::Refused),
        (MAINNET_GENESIS, Answer::Valid),
    ] {
        let tx = spend_at(&cell, height);
        for door in DOORS {
            let got = answer(door, &tx, None).await;
            if got != expected {
                wrong.push(format!("coin at {height} through {door:?}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The six doors that take chain parameters: the three whole-transaction
/// forms and the three readers that are built (the one-shot `verify_stream`
/// takes none).
const CHAIN_DOORS: [Door; 6] = [
    Door::Verify,
    Door::Budget,
    Door::Budgets,
    Door::TwoPass,
    Door::Stepping,
    Door::Async,
];

/// A test chain's parameters: Genesis at `genesis`, Chronicle the block
/// after it.
fn chain(genesis: u32) -> ChainParams {
    ChainParams::regtest()
        .with_activation_heights(genesis, genesis + 1)
        .unwrap()
}

fn chain_stream_answer(verdict: &Verdict, tx: &Transaction) -> Answer {
    match verdict {
        Verdict::NotJudged { .. } => Answer::NotJudged,
        other => stream_answer(other, tx),
    }
}

/// `door`'s answer on `tx` read from `beef`, under `chain` and the tip.
async fn chain_answer(door: Door, tx: &Transaction, chain: &ChainParams, beef: Vec<u8>) -> Answer {
    let headers = tracker(tx, Some(tip()));
    let whole = |result: bsv_rs::Result<bool>| match result {
        Err(bsv_rs::Error::TransactionNotJudged { .. }) => Answer::NotJudged,
        other => whole_answer(other),
    };
    match door {
        Door::Verify => whole(
            tx.verify_with_chain_params(&headers, None, None, chain)
                .await,
        ),
        Door::Budget => whole(
            tx.verify_with_chain_params_and_work_budget(
                &headers,
                None,
                None,
                Some(u64::MAX),
                chain,
            )
            .await,
        ),
        Door::Budgets => whole(
            tx.verify_with_chain_params_and_work_budgets(
                &headers,
                None,
                None,
                WorkBudget::new(),
                chain,
            )
            .await,
        ),
        Door::TwoPass => chain_stream_answer(
            &verify_stream_two_pass_with_chain_params(Cursor::new(&beef), &headers, None, chain)
                .unwrap(),
            tx,
        ),
        Door::Stepping => chain_stream_answer(
            &StreamVerifier::new(beef.as_slice(), &headers, None)
                .with_chain_params(chain.clone())
                .run()
                .unwrap(),
            tx,
        ),
        Door::Async => {
            let mut verifier = AsyncStreamVerifier::new(None).with_chain_params(chain.clone());
            let verdict = verifier
                .run(&mut Chunk(Some(beef)), &headers)
                .await
                .unwrap();
            chain_stream_answer(&verdict, tx)
        }
        Door::Stream => unreachable!("the one-shot reader takes no chain parameters"),
    }
}

/// A test chain names its Genesis height in its tip: the default doors read
/// the tip's, so the same coin is refused under mainnet's and valid under a
/// Genesis at or below it.
#[tokio::test]
async fn a_test_chain_names_its_genesis_height_by_its_tip_h4m7() {
    let cell = signed(
        "a 521-byte field on a test chain",
        p2pkh(),
        2,
        push(&[7u8; 521]),
    );
    let tx = spend_at(&cell, 800);
    let named = |genesis: u32| tip().with_genesis_height(genesis);
    let mut wrong = Vec::new();
    for door in DOORS {
        for (named, expected) in [
            (None, Answer::Refused),
            (Some(named(MAINNET_GENESIS)), Answer::Refused),
            (Some(named(1)), Answer::Valid),
            (Some(named(800)), Answer::Valid),
            (Some(named(801)), Answer::Refused),
        ] {
            let got = answer(door, &tx, named).await;
            if got != expected {
                wrong.push(format!("{door:?} ({named:?}): {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A test chain: a coin proven at a low height that uses a post-Genesis size.
/// The default doors judge by the tip's Genesis height, mainnet's with no tip
/// or with a tip built by `new`, so they judge the coin by the older rules and
/// refuse its spend. A chain names its own Genesis in its tip
/// (`a_test_chain_names_its_genesis_height_by_its_tip_h4m7`) or by its
/// parameters, at a door that takes them: with Genesis at 1 (a regtest run with
/// `-genesisactivationheight=1`) or at the coin's own height the spend is
/// judged under the chain's word and valid; with Genesis one block above the
/// coin the parameters give it the word of a coin from before Genesis, which
/// refuses it by the older rules (#1850).
#[tokio::test]
async fn a_test_chain_names_its_genesis_height_by_its_chain_parameters_h4m7() {
    let cell = signed(
        "a 521-byte field on a test chain",
        p2pkh(),
        2,
        push(&[7u8; 521]),
    );
    let tx = spend_at(&cell, 800);
    let mut wrong = Vec::new();
    for door in DOORS {
        for named in [None, Some(tip())] {
            let got = answer(door, &tx, named).await;
            if got != Answer::Refused {
                wrong.push(format!("{door:?} ({named:?}): {got:?}"));
            }
        }
    }
    for door in CHAIN_DOORS {
        for (genesis, expected) in [
            (1, Answer::Valid),
            (800, Answer::Valid),
            (801, Answer::Refused),
        ] {
            let got = chain_answer(door, &tx, &chain(genesis), tx.to_beef(false).unwrap()).await;
            if got != expected {
                wrong.push(format!("{door:?} (Genesis at {genesis}): {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The close reaches a coin whose creating transaction is proven: a coin
/// created by a transaction presented unproven (its own ancestor proven
/// below Genesis) carries no era, and every door judges its spend by the
/// post-Genesis rules, as before the fix. A verifier of outside BEEFs that
/// must hold such a coin to the older rules asks for the coin's own proof
/// (the advisory's workaround). The same spend of the same coin, proven, is
/// refused.
#[tokio::test]
async fn a_coin_whose_creating_transaction_is_unproven_is_judged_by_the_post_genesis_rules_h4m7() {
    let cell = signed("a push above 520 bytes", p2pkh(), 2, push(&[7u8; 521]));
    let ancestor = parent(&[0x51], COIN_HEIGHT);
    let mut coin = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(ancestor, 0);
    input.set_unlocking_script(UnlockingScript::new());
    coin.add_input(input).unwrap();
    coin.add_output(TransactionOutput::new(
        COIN_VALUE,
        LockingScript::from_binary(&p2pkh()).unwrap(),
    ))
    .unwrap();
    let unproven = spend_of(&cell, coin);
    let proven = spend(&cell);
    let mut wrong = Vec::new();
    for door in DOORS {
        for (tx, expected) in [(&unproven, Answer::Valid), (&proven, Answer::Refused)] {
            let got = answer(door, tx, Some(tip())).await;
            if got != expected {
                wrong.push(format!("{door:?} (expected {expected:?}): {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `tx`'s BEEF (V2, this crate's writer) with the child's entry written ahead
/// of its parent's: the reader holds the child until the parent arrives.
fn held_order(tx: &Transaction) -> Vec<u8> {
    let beef = tx.to_beef(false).unwrap();
    let (parent, child) = (parent_of(tx).to_binary(), tx.to_binary());
    let at = |raw: &[u8]| beef.windows(raw.len()).position(|w| w == raw).unwrap();
    let (p, c) = (at(&parent), at(&child));
    assert_eq!(beef[..4], [0x02, 0x00, 0xbe, 0xef]);
    // The parent's entry is `01 <bump index 0> <raw>`, the child's `00 <raw>`.
    assert_eq!((beef[p - 2], beef[p - 1], beef[c - 1]), (1, 0, 0));
    assert_eq!(c, p + parent.len() + 1);
    let held = [&beef[..p - 2], &beef[c - 1..], &beef[p - 2..c - 1]].concat();
    assert_eq!(held.len(), beef.len());
    held
}

/// A child written ahead of the parent that proves its coin is judged when
/// the parent arrives, by its coin's era: refused at the four stream doors
/// with mainnet's tip and with none, valid with a tip naming Genesis at 1.
/// The chain's parameters reach the held path too: under parameters naming
/// Genesis at 1, the 521-byte push written the same way is judged under the
/// chain's word and valid at the three readers that take them.
#[tokio::test]
async fn a_child_held_for_its_parent_is_judged_by_its_coins_era_h4m7() {
    let mut wrong = Vec::new();
    for cell in refused_by_the_rules_of_the_era()
        .into_iter()
        .filter(|cell| cell.redeem.is_none())
    {
        let tx = spend(&cell);
        for door in [Door::Stream, Door::TwoPass, Door::Stepping, Door::Async] {
            for (named, expected) in [
                (Some(tip()), Answer::Refused),
                (None, Answer::Refused),
                (Some(tip().with_genesis_height(1)), Answer::Valid),
            ] {
                let got = answer_on(door, &tx, named, held_order(&tx)).await;
                if got != expected {
                    wrong.push(format!(
                        "{} through {door:?} ({named:?}): {got:?}",
                        cell.name
                    ));
                }
            }
        }
    }
    let cell = signed("a push above 520 bytes", p2pkh(), 2, push(&[7u8; 521]));
    let tx = spend(&cell);
    for door in [Door::TwoPass, Door::Stepping, Door::Async] {
        let got = chain_answer(door, &tx, &chain(1), held_order(&tx)).await;
        if got != Answer::Valid {
            wrong.push(format!(
                "the held child under Genesis at 1, {door:?}: {got:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The doors given no height (the one-input door, `Spend` used directly)
/// still judge every coin by the post-Genesis rules: a caller who knows the
/// coin's height screens it first, and `ProtocolEra::at_height` (`None` below
/// the chain's Genesis height, `ChainParams::genesis_height`) is the screen:
/// it gives such a coin the rules `None`, or `ChainParams::word_for_input` its
/// word. The whole-transaction door with chain parameters does the latter and
/// refuses the spend (#1850).
#[tokio::test]
async fn a_caller_of_the_doors_given_no_height_screens_a_coin_from_before_genesis_h4m7() {
    let cell = signed("a push above 520 bytes", p2pkh(), 2, push(&[7u8; 521]));
    let tx = spend(&cell);
    let coin_height = parent_of(&tx).merkle_path.as_ref().unwrap().block_height;
    let main = ChainParams::mainnet();
    assert_eq!(
        ProtocolEra::at_height(coin_height, main.genesis_height, main.chronicle_height),
        None
    );
    assert_eq!(ProtocolEra::mainnet(coin_height), None);
    assert!(ProtocolEra::mainnet(MAINNET_GENESIS).is_some());
    // Given no height, the one-input door answers by the post-Genesis rules.
    let output = &parent_of(&tx).outputs()[0];
    let answered = verify_input(
        &output.locking_script.to_binary(),
        output.satoshis.unwrap(),
        &tx.to_binary(),
        0,
        &InputRules::reference_default(),
    );
    assert!(answered.is_ok(), "{answered:?}");
    // Given the coin's word, it refuses the spend.
    let word = main.word_for_input(Word::Block, Some(NEXT_BLOCK), Some(coin_height));
    let answered = verify_input(
        &output.locking_script.to_binary(),
        output.satoshis.unwrap(),
        &tx.to_binary(),
        0,
        &InputRules::under(word.unwrap()).unwrap(),
    );
    assert!(
        matches!(answered, Err(InputRefusal::Invalid(_))),
        "{answered:?}"
    );
    // So do chain parameters at the whole-transaction door.
    let tracker = tracker(&tx, Some(tip()));
    let refused = tx
        .verify_with_chain_params(&tracker, None, None, &main)
        .await;
    assert!(
        matches!(&refused, Err(e) if !matches!(e, bsv_rs::Error::TransactionNotJudged { .. })),
        "{refused:?}"
    );
}

/// The era's rules at their bounds (#705): what the node accepts for a coin
/// from before Genesis stays valid at every door.
#[tokio::test]
async fn a_spend_at_the_bounds_of_the_eras_rules_stays_valid_at_every_door_705() {
    let mut wrong = Vec::new();
    for cell in accepted_at_the_bounds_of_the_era() {
        let tx = spend(&cell);
        for door in DOORS {
            let got = answer(door, &tx, Some(tip())).await;
            if got != Answer::Valid {
                wrong.push(format!("{} through {door:?}: {got:?}", cell.name));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The lock-time and size rules of the era past their bounds (#705): refused
/// at every door for a coin from before Genesis, and the same spends of a
/// coin from after Genesis valid, so each refusal is the era's.
#[tokio::test]
async fn a_spend_past_the_bounds_of_the_eras_rules_is_refused_at_every_door_705() {
    let mut wrong = Vec::new();
    for cell in refused_past_the_bounds_of_the_era() {
        let before = spend(&cell);
        let after = spend_at(&cell, MAINNET_GENESIS);
        for door in DOORS {
            let got = answer(door, &before, Some(tip())).await;
            if got != Answer::Refused {
                wrong.push(format!("{} through {door:?}: {got:?}", cell.name));
            }
            let got = answer(door, &after, Some(tip())).await;
            if got != Answer::Valid {
                wrong.push(format!(
                    "{} after Genesis through {door:?}: {got:?}",
                    cell.name
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A tracker that counts its `mining_tip` calls and serves every call from
/// the inner tracker.
struct TipCalls {
    inner: MockChainTracker,
    calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl bsv_rs::transaction::ChainTracker for TipCalls {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, bsv_rs::transaction::ChainTrackerError> {
        self.inner.is_valid_root_for_height(root, height).await
    }
    async fn current_height(&self) -> Result<u32, bsv_rs::transaction::ChainTrackerError> {
        self.inner.current_height().await
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, bsv_rs::transaction::ChainTrackerError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.mining_tip().await
    }
}

/// The tip's `mining_tip` calls in one `verify` of `tx`, and its answer.
async fn tip_calls(tx: &Transaction, inner: MockChainTracker) -> (usize, bool) {
    let tracker = TipCalls {
        inner,
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let verified = tx.verify(&tracker, None, None).await.unwrap_or(false);
    (
        tracker.calls.load(std::sync::atomic::Ordering::SeqCst),
        verified,
    )
}

/// The default mode asks the tracker's tip for its Genesis height only where
/// a reachable transaction's merkle path gives a coin a height: once for a
/// coin proven by its parent's path; never for a graph with no path, nor for
/// one whose only path is a 64-byte transaction's, set aside by the
/// ambiguous-length rule (CVE-2017-12842), which proves no height.
#[tokio::test]
async fn the_tip_is_asked_only_where_a_reachable_path_gives_a_height_1793() {
    let proven = spend(&accepted_by_the_rules_of_the_era()[0]);
    assert_eq!(
        tip_calls(&proven, tracker(&proven, Some(tip()))).await,
        (1, true)
    );

    let lock = [0x51u8; 4];
    let mut unproven_parent = Transaction::new();
    unproven_parent
        .add_input(TransactionInput::new("ab".repeat(32).parse().unwrap(), 0))
        .unwrap();
    unproven_parent
        .add_output(TransactionOutput::new(
            COIN_VALUE,
            LockingScript::from_binary(&lock).unwrap(),
        ))
        .unwrap();
    let mut set_aside_parent = unproven_parent.clone();
    assert_eq!(set_aside_parent.to_binary().len(), 64);
    set_aside_parent.merkle_path = Some(MerklePath::from_coinbase_txid(
        set_aside_parent.txid(),
        COIN_HEIGHT,
    ));
    for coin in [unproven_parent, set_aside_parent] {
        let mut tx = Transaction::new();
        let mut input = TransactionInput::with_source_transaction(coin, 0);
        input.set_unlocking_script(UnlockingScript::from_binary(&[]).unwrap());
        tx.add_input(input).unwrap();
        tx.add_output(TransactionOutput::new(
            9_000,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ))
        .unwrap();
        let inner = MockChainTracker::new(NEXT_BLOCK - 1).with_mining_tip(Some(tip()));
        assert_eq!(tip_calls(&tx, inner).await, (0, false));
    }
}

/// What a word asks of a spend before Chronicle beside the rules of the coin's
/// era, at version 2 too: push-only (`interpreter.cpp:2321-2334`) and, for a
/// relaying node, the clean stack.
const REFUSED_BEFORE_CHRONICLE: [(&str, Word); 4] = [
    ("a push of 520 bytes below the signature", Word::Standard),
    ("1,000 stack elements at the most", Word::Standard),
    ("300 opcodes in each of the two scripts", Word::Block),
    ("300 opcodes in each of the two scripts", Word::Standard),
];

/// Every cell of this file under the word of a coin from before Genesis, the
/// block word and the standard one, spent before Chronicle and after, at
/// `verify_input` and `Spend::validate` (#1850): the answers of the default
/// mode's doors, save [`REFUSED_BEFORE_CHRONICLE`].
#[test]
fn every_cell_answers_the_same_under_the_block_and_the_standard_word_1850() {
    let refused = [
        refused_by_the_rules_of_the_era(),
        refused_past_the_bounds_of_the_era(),
    ];
    let accepted = [
        accepted_by_the_rules_of_the_era(),
        accepted_at_the_bounds_of_the_era(),
    ];
    let cells = refused.into_iter().flatten().map(|cell| (cell, false));
    let cells = cells.chain(accepted.into_iter().flatten().map(|cell| (cell, true)));
    let (mut asked, mut wrong, mut own) = (0, Vec::new(), Vec::new());
    for (cell, valid) in cells {
        let tx = spend(&cell);
        let coin = &parent_of(&tx).outputs()[0];
        let (lock, value) = (coin.locking_script.to_binary(), coin.satoshis.unwrap());
        for height in [NEXT_BLOCK, ProtocolEra::MAINNET_CHRONICLE_HEIGHT] {
            for word in [Word::Block, Word::Standard] {
                let main = ChainParams::mainnet();
                let flags = main.word_for_input(word, Some(height), Some(COIN_HEIGHT));
                let raw = tx.to_binary();
                let answer = two_doors::answer(&lock, value, &raw, 0, flags.unwrap());
                asked += 1;
                if height == NEXT_BLOCK && REFUSED_BEFORE_CHRONICLE.contains(&(cell.name, word)) {
                    assert!(answer.is_err(), "{} under {word:?}", cell.name);
                    own.push(cell.name);
                } else if answer.is_ok() != valid {
                    wrong.push(format!("{} at {height}, {word:?}: {answer:?}", cell.name));
                }
            }
        }
    }
    println!("{asked} answers");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(own.len(), REFUSED_BEFORE_CHRONICLE.len());
}

// ----------------------------------------------------------------------------
// The second evaluation a default door runs for a coin proven before Genesis
// spends work, and that work is taken from the input budget the first
// evaluation left (#1899): so a budget that holds the first evaluation but not
// both declines on work — a work-budget refusal, never a verdict of
// invalidity — and the same coin proven after Genesis, judged once, passes
// under strictly less. Before the second evaluation was budgeted it ran
// unbounded, so the old coin passed at the young coin's budget.
// ----------------------------------------------------------------------------

/// The budgeted whole-transaction door's answer on `tx`, classified.
#[derive(Debug, PartialEq, Eq)]
enum Budgeted {
    Valid,
    /// A work-budget refusal at input 0 (not a verdict on the script).
    WorkDeclined,
    /// A verdict of invalidity on the script.
    Invalid,
    Other(String),
}

/// `tx` through `verify_with_work_budget` under `budget`, classified.
async fn budgeted(tx: &Transaction, budget: u64) -> Budgeted {
    let headers = tracker(tx, Some(tip()));
    match tx
        .verify_with_work_budget(&headers, None, None, Some(budget))
        .await
    {
        Ok(true) => Budgeted::Valid,
        Err(bsv_rs::Error::TransactionNotJudged {
            cause: NotJudgedCause::WorkBudgetExceeded { input: 0, .. },
            ..
        }) => Budgeted::WorkDeclined,
        Err(bsv_rs::Error::TransactionError(text))
            if text.starts_with("Script validation failed for input 0: ") =>
        {
            Budgeted::Invalid
        }
        other => Budgeted::Other(format!("{other:?}")),
    }
}

/// The least budget `tx` passes under (the door is monotone in the budget:
/// more never fails).
async fn least_passing_budget(tx: &Transaction) -> u64 {
    let hi = 1_000_000;
    assert_eq!(
        budgeted(tx, hi).await,
        Budgeted::Valid,
        "the high budget must pass"
    );
    let (mut lo, mut hi) = (0, hi);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if budgeted(tx, mid).await == Budgeted::Valid {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

#[tokio::test]
async fn the_second_evaluation_of_an_old_coin_spends_from_the_input_budget_1899() {
    // A plain P2PKH spend: valid by the post-Genesis rules (the first
    // evaluation) and by the rules of a coin from before Genesis (the second),
    // so under a tight budget the only refusal is a work decline.
    let cell = signed("a P2PKH spend, version 2", p2pkh(), 2, vec![]);

    // The same coin proven after Genesis is judged once: its least passing
    // budget is the first evaluation's charge. The parent's height is not part
    // of its txid, so the child and its first evaluation are byte-for-byte the
    // old coin's.
    let young = spend_at(&cell, BAND_COIN_HEIGHT);
    let first = least_passing_budget(&young).await;

    // The old coin is judged twice; its least passing budget is the first
    // evaluation's plus the second's.
    let old = spend_at(&cell, COIN_HEIGHT);
    let total = least_passing_budget(&old).await;

    // The second evaluation is charged against the input budget, so the old
    // coin needs strictly more than the first evaluation alone. RED before the
    // fix: the second evaluation ran unbounded, so `total == first`.
    assert!(
        total > first,
        "the old coin passed at the young coin's budget {first} (its own least {total}): \
         the second evaluation did not spend from the input budget"
    );

    // One unit below the total declines on work, surfaced as a work budget at
    // input 0 — never a verdict of invalidity; the total passes.
    assert_eq!(
        budgeted(&old, total - 1).await,
        Budgeted::WorkDeclined,
        "a budget one below the old coin's total must decline it on work"
    );
    assert_eq!(budgeted(&old, total).await, Budgeted::Valid);
}

// ----------------------------------------------------------------------------
// A coin judged by a word of one made before Genesis takes a redeem step (a
// second script run) when it is pay-to-script-hash. That step's work is
// charged once, against the caller's budget, whatever door reads the input and
// whatever order a `Spend` is driven in (#1850 holds the run to one end;
// #1899 charges the step under the budget the run left). If a path charged the
// step twice, not at all, or outside the budget, the equal-charge or the
// decline-boundary assertion below fails.
// ----------------------------------------------------------------------------

/// A redeem script that builds `depth` empty elements, rolls the bottom one to
/// the top `rolls` times (each `OP_ROLL` charged the slots it shifts), drops
/// them all and leaves `OP_1`: a passing script whose work is the rolls', so
/// the redeem step spends a known, non-trivial amount.
fn rolling_redeem(depth: usize, rolls: usize) -> Vec<u8> {
    let mut redeem = vec![0x00; depth]; // OP_0 * depth
    for _ in 0..rolls {
        redeem.extend(push_min_num(depth as u64 - 1));
        redeem.push(0x7a); // OP_ROLL (the bottom element to the top)
    }
    redeem.extend(vec![0x75; depth]); // OP_DROP * depth
    redeem.push(0x51); // OP_1 (one truthy item)
    redeem
}

/// The minimal push of `n` as a script number.
fn push_min_num(n: u64) -> Vec<u8> {
    if n <= 16 {
        return vec![0x50 + n as u8];
    }
    let mut data = Vec::new();
    let mut x = n;
    while x > 0 {
        data.push((x & 0xff) as u8);
        x >>= 8;
    }
    if data.last().is_some_and(|b| b & 0x80 != 0) {
        data.push(0);
    }
    push(&data)
}

/// The word of a coin made before Genesis (its era stripped of Genesis and
/// Chronicle), carrying P2SH so the redeem step runs.
fn old_coin_word() -> ScriptFlags {
    ScriptFlags::standard(ProtocolEra::PostChronicle)
        .without(ScriptFlags::UTXO_AFTER_GENESIS | ScriptFlags::UTXO_AFTER_CHRONICLE)
}

/// A one-input transaction spending a P2SH coin whose redeem is `redeem`,
/// pushed by the unlocking script; the locking script and value beside it.
fn p2sh_spend(redeem: &[u8]) -> (Vec<u8>, Vec<u8>, u64) {
    let lock = p2sh(redeem);
    let unlock = push(redeem);
    let mut tx = Transaction::new();
    tx.set_version(2);
    let mut input = TransactionInput::new("cd".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::from_binary(&unlock).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        COIN_VALUE - 1,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    (lock, tx.to_binary(), COIN_VALUE)
}

/// A `Spend` of input 0 of `raw` against `lock`/`value`, under the old-coin
/// word and `budget`.
fn old_coin_spend(lock: &[u8], value: u64, raw: &[u8], budget: Option<u64>) -> Spend {
    let parsed = parse_transaction(raw).unwrap();
    let unlock = parsed.inputs[0].script.clone();
    let cache = TxSighashCache::new(
        parsed.version,
        parsed.inputs,
        parsed.outputs,
        parsed.locktime,
    );
    let mut spend = Spend::with_transaction(TxSpendParams {
        transaction: Arc::new(cache),
        input_index: 0,
        source_satoshis: value,
        locking_script: LockingScript::from_binary(lock).unwrap(),
        unlocking_script: UnlockingScript::from_binary(&unlock).unwrap(),
        memory_limit: None,
        work_limit: budget,
    })
    .unwrap();
    spend.set_flags(old_coin_word());
    spend
}

#[test]
fn an_old_coins_redeem_step_is_charged_once_against_the_budget_at_every_door_1899() {
    let redeem = rolling_redeem(40, 20);
    let (lock, raw, value) = p2sh_spend(&redeem);
    let big = 10_000_000;

    // `verify_input`, the one-input door, counts the whole charge.
    let word_rules = InputRules::under(old_coin_word())
        .unwrap()
        .with_work_limit(big);
    let through_door: InputVerified = verify_input(&lock, value, &raw, 0, &word_rules).unwrap();
    let charge = through_door.work_spent;
    assert!(charge > 0, "the spend must charge work (it did none)");

    // A `Spend` reaches the same whole charge whatever order it is driven in.
    // The redeem step and the final verdict are `validate`'s, not a step's
    // (the scripts alone are stepped), so a run driven by `step` is finished
    // by a `validate`. The paths: one `validate`; stepped to the end then
    // validated; validated twice; a setter (the same word) between. Each is
    // the step charged once.
    let validated = {
        let mut s = old_coin_spend(&lock, value, &raw, Some(big));
        s.validate().unwrap();
        s.work_spent()
    };
    let stepped_then_validated = {
        let mut s = old_coin_spend(&lock, value, &raw, Some(big));
        let mut guard = 0;
        while matches!(s.step(), Ok(true)) {
            guard += 1;
            assert!(guard < 100_000, "the run did not end");
        }
        s.validate().unwrap();
        s.work_spent()
    };
    let validated_twice = {
        let mut s = old_coin_spend(&lock, value, &raw, Some(big));
        s.validate().unwrap();
        s.validate().unwrap();
        s.work_spent()
    };
    let setter_between = {
        let mut s = old_coin_spend(&lock, value, &raw, Some(big));
        s.validate().unwrap();
        s.set_flags(old_coin_word());
        s.validate().unwrap();
        s.work_spent()
    };
    assert_eq!(
        [
            stepped_then_validated,
            validated_twice,
            setter_between,
            charge
        ],
        [validated; 4],
        "the redeem step was charged a different amount on some path (once-charging broke)"
    );

    // Charged against the budget: the full charge passes, one unit below it
    // declines on work (so the step is held by the budget, not run outside it).
    let mut at_charge = old_coin_spend(&lock, value, &raw, Some(charge));
    assert_eq!(at_charge.validate().map_err(|e| e.message), Ok(true));
    let mut below = old_coin_spend(&lock, value, &raw, Some(charge - 1));
    let declined = below
        .validate()
        .err()
        .and_then(|e| e.resource_limit)
        .is_some_and(|rl| matches!(rl.resource, bsv_rs::script::ScriptResource::Work));
    assert!(
        declined,
        "a budget one below the charge must decline on work"
    );
}

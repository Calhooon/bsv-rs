//! The interpreter's real heap peak, measured with a counting allocator, is
//! bounded by a fixed multiple of the memory budget plus a fixed multiple of the
//! script and transaction bytes handed in, plus a small constant — in the
//! default mode and under a node's flag word, across worst-case script shapes
//! and across every defined opcode. The bound is on what this crate allocates
//! between a call that runs the interpreter and its return, whichever public
//! call that is; memory the caller already holds when it calls is the caller's
//! and is not counted. The bound is pinned as ratchet constants that may only go
//! down:
//!
//! ```text
//! real_peak <= M * budget + C * script_bytes + CHUNK * chunks + K
//! ```
//!
//! The opcode coverage is derived from the live interpreter, not a hand-typed
//! list: a bijection guard walks every byte `0..=0xFF` through the interpreter
//! and asserts that a byte has an operand profile here exactly when the
//! interpreter treats it as a defined opcode. A new opcode arm added to the
//! interpreter without a profile here turns this test red at once. (The tree
//! has no opcode enum, so the guard is a runtime walk, not a compile-time
//! exhaustive match.)
//!
//! Native only (`dhat` is a process-wide global allocator). Run single-threaded.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::{ProtocolEra, ScriptFlags};
use bsv_rs::transaction::{verify_input, InputRefusal, InputRules};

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

// ---- the ratchet (may only go down) ---------------------------------------
const MAX_BUDGET_NUM: u64 = 3; // M = 3.00
const MAX_BUDGET_DEN: u64 = 1;
const MAX_SCRIPT_NUM: u64 = 2; // C = 2.00 bytes per byte of script/tx handed in
const MAX_SCRIPT_DEN: u64 = 1;
const MAX_CHUNK_BYTES: u64 = 0; // 0 bytes per chunk beyond the budget
const MAX_CONST_BYTES: u64 = 128 * 1024; // K = 128 KiB

// The transaction-overhead term, for the doors that PARSE a transaction's bytes
// into their own struct tables (`verify_input`, `SpendingTransaction`, the
// streaming reader): a byte of transaction is held at most T times beyond the
// script term, where T is set by the minimal 9-byte empty output (one parsed
// `TransactionOutput`, 120 B on 64-bit, per 9 wire bytes = 13.33) with headroom.
// The all-doors const term adds the streaming reader's fixed overhead (16 KiB
// buffer + 8 KiB reader boxes) to the interpreter's 128 KiB floor.
const MAX_TX_NUM: u64 = 17; // T = 17 bytes of heap per byte of transaction (64-bit)
const MAX_TX_DEN: u64 = 1;
const MAX_ALL_DOORS_CONST_BYTES: u64 = 160 * 1024; // K = 160 KiB (128 KiB interpreter + 32 KiB reader)

/// `v * num / den`, computed in `u128` so the multiply never saturates before
/// the divide, then clamped to `u64::MAX`. The bound is an upper limit, so the
/// one place a figure can leave `u64` (the unbounded sentinel `v == u64::MAX`)
/// clamps up and bounds nothing away; a plain `v.saturating_mul(num) / den`
/// would saturate the product first and then divide it down, understating the
/// bound for a large `v`.
fn mul_div_sat(v: u64, num: u64, den: u64) -> u64 {
    u64::try_from(u128::from(v) * u128::from(num) / u128::from(den)).unwrap_or(u64::MAX)
}

fn bound(budget: u64, script_bytes: u64, chunks: u64) -> u64 {
    mul_div_sat(budget, MAX_BUDGET_NUM, MAX_BUDGET_DEN)
        .saturating_add(mul_div_sat(script_bytes, MAX_SCRIPT_NUM, MAX_SCRIPT_DEN))
        .saturating_add(chunks.saturating_mul(MAX_CHUNK_BYTES))
        .saturating_add(MAX_CONST_BYTES)
}

/// The all-doors bound: `3·budget + 2·script_bytes + 17·tx_bytes + 160 KiB`.
/// `script_bytes` is the bytes of script handed to the door; `tx_bytes` is the
/// bytes of the transaction(s) it parses. On script-dominated payloads the
/// transaction's bytes are its script, so either term covers them; the `17·T`
/// term is reached only when the transaction is mostly structure (many tiny
/// outputs or inputs), where the parsed struct table is held beside almost no
/// script.
fn bound_all_doors(budget: u64, script_bytes: u64, tx_bytes: u64) -> u64 {
    mul_div_sat(budget, MAX_BUDGET_NUM, MAX_BUDGET_DEN)
        .saturating_add(mul_div_sat(script_bytes, MAX_SCRIPT_NUM, MAX_SCRIPT_DEN))
        .saturating_add(mul_div_sat(tx_bytes, MAX_TX_NUM, MAX_TX_DEN))
        .saturating_add(MAX_ALL_DOORS_CONST_BYTES)
}

/// The host-sizing bound as it stood before the restatement to `M = 3.00`,
/// `C = 2` (`1.25·budget + 1·script + 17·tx + 160 KiB`), kept so the worst-case
/// cells below can show the real peak crossing the earlier, too-small figure.
fn bound_all_doors_prior(budget: u64, script_bytes: u64, tx_bytes: u64) -> u64 {
    mul_div_sat(budget, 5, 4)
        .saturating_add(mul_div_sat(script_bytes, 1, 1))
        .saturating_add(mul_div_sat(tx_bytes, MAX_TX_NUM, MAX_TX_DEN))
        .saturating_add(MAX_ALL_DOORS_CONST_BYTES)
}

/// The interpreter bound as it stood before the restatement (`1.25·budget +
/// 1·script + 128 KiB`), the `Spend`-door counterpart of [`bound_all_doors_prior`].
fn bound_prior(budget: u64, script_bytes: u64) -> u64 {
    mul_div_sat(budget, 5, 4)
        .saturating_add(mul_div_sat(script_bytes, 1, 1))
        .saturating_add(MAX_CONST_BYTES)
}

/// Counts a shape-and-size cell: returns `true` if it is within the bound.
fn within(label: &str, peak: u64, budget: u64, script_bytes: u64, chunks: u64) -> bool {
    let b = bound(budget, script_bytes, chunks);
    let ok = peak <= b;
    eprintln!(
        "cell {label}: peak {peak} bound {b} (budget {budget}, script {script_bytes}, chunks {chunks}) {}",
        if ok { "OK" } else { "OVER" }
    );
    ok
}

// ---- encoders --------------------------------------------------------------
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

fn rules_default(budget: usize) -> InputRules {
    InputRules::reference_default().with_memory_limit(budget)
}
fn rules_word(budget: usize) -> InputRules {
    InputRules::under(ScriptFlags::block(ProtocolEra::PostChronicle))
        .unwrap()
        .with_memory_limit(budget)
}

/// Runs one spend through the `verify_input` door and reads the heap peak,
/// together with whether the spend was accepted.
fn peak_of(lock: Vec<u8>, tx: Vec<u8>, rules: &InputRules) -> (u64, bool) {
    on_a_new_thread(move || {
        let _p = dhat::Profiler::builder().testing().build();
        let r = verify_input(&lock, 1000, &tx, 0, rules);
        let peak = dhat::HeapStats::get().max_bytes as u64;
        let ok = r.is_ok();
        drop(r);
        (peak, ok)
    })
}

// ===========================================================================
// The opcode table, derived by a match on the opcode byte. A `None` byte is one
// the interpreter does not define; the bijection guard checks that against the
// live interpreter. `Arity` is how many stack elements the op consumes, used to
// set up a stack that reaches the handler.
// ===========================================================================
#[derive(Clone, Copy, Debug, PartialEq)]
enum Arity {
    /// handled in the push path (0x01..=0x4e, OP_1..OP_16, OP_1NEGATE, OP_0)
    Push,
    /// n stack elements consumed
    N(usize),
    /// signature-check family (builds a scriptCode)
    SigCheck,
    /// control / no stack operand of fixed arity
    Control,
}

/// The operand profile of every defined opcode, by its byte. A catch-all `None`
/// marks an undefined byte; the bijection guard pins this against the live
/// interpreter so a newly defined opcode without a profile fails at once.
fn profile(op: u8) -> Option<Arity> {
    use bsv_rs::script::op::*;
    Some(match op {
        // push data
        OP_0 => Arity::Push,
        0x01..=0x4b => Arity::Push,
        OP_PUSHDATA1 | OP_PUSHDATA2 | OP_PUSHDATA4 => Arity::Push,
        OP_1NEGATE => Arity::Push,
        OP_1..=OP_16 => Arity::Push,
        // control
        OP_NOP => Arity::Control,
        OP_IF | OP_NOTIF => Arity::N(1),
        OP_ELSE | OP_ENDIF => Arity::Control,
        OP_VERIFY => Arity::N(1),
        OP_RETURN => Arity::Control,
        // reserved / disabled ops that reach a handler and fail the script
        OP_VER | OP_VERIF | OP_VERNOTIF | OP_2MUL | OP_2DIV => Arity::Control,
        // stack ops
        OP_TOALTSTACK | OP_FROMALTSTACK => Arity::N(1),
        OP_2DROP => Arity::N(2),
        OP_2DUP => Arity::N(2),
        OP_3DUP => Arity::N(3),
        OP_2OVER => Arity::N(4),
        OP_2ROT => Arity::N(6),
        OP_2SWAP => Arity::N(4),
        OP_IFDUP => Arity::N(1),
        OP_DEPTH => Arity::Control,
        OP_DROP => Arity::N(1),
        OP_DUP => Arity::N(1),
        OP_NIP => Arity::N(2),
        OP_OVER => Arity::N(2),
        OP_PICK | OP_ROLL => Arity::N(2),
        OP_ROT => Arity::N(3),
        OP_SWAP => Arity::N(2),
        OP_TUCK => Arity::N(2),
        // splice
        OP_CAT => Arity::N(2),
        OP_SPLIT => Arity::N(2),
        OP_NUM2BIN => Arity::N(2),
        OP_BIN2NUM => Arity::N(1),
        OP_SIZE => Arity::N(1),
        // bitwise
        OP_INVERT => Arity::N(1),
        OP_AND | OP_OR | OP_XOR => Arity::N(2),
        OP_EQUAL | OP_EQUALVERIFY => Arity::N(2),
        OP_LSHIFT | OP_RSHIFT => Arity::N(2),
        // arithmetic
        OP_1ADD | OP_1SUB | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => Arity::N(1),
        OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_MOD => Arity::N(2),
        OP_BOOLAND | OP_BOOLOR | OP_NUMEQUAL | OP_NUMEQUALVERIFY | OP_NUMNOTEQUAL => Arity::N(2),
        OP_LESSTHAN | OP_GREATERTHAN | OP_LESSTHANOREQUAL | OP_GREATERTHANOREQUAL => Arity::N(2),
        OP_MIN | OP_MAX => Arity::N(2),
        OP_WITHIN => Arity::N(3),
        // crypto
        OP_RIPEMD160 | OP_SHA1 | OP_SHA256 | OP_HASH160 | OP_HASH256 => Arity::N(1),
        OP_CODESEPARATOR => Arity::Control,
        OP_CHECKSIG | OP_CHECKSIGVERIFY => Arity::SigCheck,
        OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => Arity::SigCheck,
        // reserved / upgradable NOPs defined at this version
        OP_NOP1 | OP_NOP2 | OP_NOP3 | OP_NOP4 | OP_NOP5 | OP_NOP6 | OP_NOP7 | OP_NOP8 | OP_NOP9
        | OP_NOP10 => Arity::Control,
        _ => return None,
    })
}

/// Is `op` a defined opcode at version 2 / PostChronicle, by the live
/// interpreter? A minimal probe: a stack of six 1-byte elements then the op; the
/// op is "undefined" iff the refusal's text names an invalid opcode.
fn interpreter_defines(op: u8) -> bool {
    let mut unlock = Vec::new();
    for _ in 0..6 {
        push(&mut unlock, &[0x01]);
    }
    let lock = vec![op];
    let tx = tx_with_output(&unlock, &[0x51]);
    let rules = rules_default(4_000_000);
    match verify_input(&lock, 1000, &tx, 0, &rules) {
        Ok(_) => true,
        Err(InputRefusal::Invalid(e)) | Err(InputRefusal::Declined(e)) => {
            let msg = format!("{e}");
            !(msg.contains("Invalid opcode") || msg.contains("disabled"))
        }
        Err(_) => true,
    }
}

/// THE BIJECTION GUARD: a byte has a profile here exactly when the interpreter
/// defines it. Zero hand-typed opcode list drift.
#[test]
fn every_defined_opcode_has_a_profile_and_no_other() {
    let _s = serial();
    let mut mismatches = Vec::new();
    for op in 0u8..=0xff {
        let has = profile(op).is_some();
        let defined = interpreter_defines(op);
        if has != defined {
            mismatches.push((op, has, defined));
        }
    }
    assert!(
        mismatches.is_empty(),
        "opcode profile / interpreter drift: {mismatches:02x?} (op, has_profile, interpreter_defines)"
    );
}

/// THE WALK'S ACCOUNTING: every one of the 256 opcode bytes is accounted for as
/// either WALKED (a defined opcode the peak walk below reaches through its
/// handler) or REFUSED BEFORE ANY WORK (an undefined byte the interpreter
/// rejects, for which no operand setup is possible). The two counts sum to 256
/// with none left over. Each walked byte is proven to reach a handler (its run
/// does not refuse with the undefined-opcode text), so the walk's coverage is
/// not vacuous; each refused byte is proven refused. There are no missing
/// setups: every defined opcode is walked.
#[test]
fn the_opcode_table_is_fully_accounted_for() {
    let _s = serial();
    let mut walked = 0usize;
    let mut refused = 0usize;
    for op in 0u8..=0xff {
        if profile(op).is_some() {
            walked += 1;
            assert!(
                interpreter_defines(op),
                "op {op:#04x} has a profile but its handler is not reached (refused before any work)"
            );
        } else {
            refused += 1;
            assert!(
                !interpreter_defines(op),
                "op {op:#04x} has no profile but the interpreter reaches a handler for it"
            );
        }
    }
    eprintln!(
        "opcode table: walked {walked}, refused-before-work {refused}, together {}",
        walked + refused
    );
    assert_eq!(
        walked + refused,
        256,
        "an opcode byte is neither walked nor refused"
    );
    assert_eq!(walked, 183, "the walk covers every defined opcode");
    assert_eq!(
        refused, 73,
        "73 undefined bytes are refused before any work, with no setup possible"
    );
}

/// THE OPCODE-TABLE WALK: every defined opcode, with a stack sized to the
/// budget, run through verify_input in the default mode and under a word; the
/// real peak stays within the bound. Catches an uncounted allocation in any
/// opcode handler.
#[test]
fn every_opcode_holds_within_the_bound() {
    let _s = serial();
    let budget = 4_000_000usize;
    let mut cells = 0usize;
    let mut over = 0usize;
    for op in 0u8..=0xff {
        let Some(arity) = profile(op) else { continue };
        // fill the stack toward ~0.9 of the budget across the arity's elements
        let n = match arity {
            Arity::Push | Arity::Control => 1usize,
            Arity::N(k) => k.max(1),
            Arity::SigCheck => 3,
        };
        let each = (budget * 9 / 10) / n.max(1);
        let mut unlock = Vec::new();
        for _ in 0..n {
            push(&mut unlock, &vec![0x02u8; each]);
        }
        let lock = vec![op];
        let tx = tx_with_output(&unlock, &[0x51]);
        for word in [false, true] {
            let rules = if word {
                rules_word(budget)
            } else {
                rules_default(budget)
            };
            let lockc = lock.clone();
            let txc = tx.clone();
            let (peak, _) = peak_of(lockc, txc, &rules);
            let script_bytes = (lock.len() + tx.len()) as u64;
            cells += 1;
            if !within(
                &format!("op {op:#04x} word={word}"),
                peak,
                budget as u64,
                script_bytes,
                0,
            ) {
                over += 1;
            }
        }
    }
    eprintln!("opcode walk: {cells} cells, {over} over the bound");
    assert_eq!(over, 0, "{over} of {cells} opcode cells exceeded the bound");
}

// ===========================================================================
// THE SIX SHAPES (across three budgets / sizes, default mode and under a word).
// Each cell measures the real peak and asserts the bound.
// ===========================================================================

fn key_and_forkid_sig() -> (Vec<u8>, Vec<u8>) {
    let sk = PrivateKey::from_bytes(&[1u8; 32]).unwrap();
    let key = sk.public_key().to_compressed().to_vec();
    let mut sig = sk.sign(&[7u8; 32]).unwrap().to_der();
    sig.push(0x41);
    (key, sig)
}

/// SHAPE 1 — dense one-byte opcodes (OP_NOP run), at three budgets.
#[test]
fn shape_dense_one_byte_opcodes() {
    let _s = serial();
    let mut over = 0;
    let mut cells = 0;
    for size in [256 * 1024usize, 1_000_000, 4_000_000] {
        for budget in [128 * 1024usize, 4_000_000, 40_000_000] {
            let unlock = vec![0x51u8];
            let mut lock = vec![0x61u8; size]; // OP_NOP x size
            lock.push(0x51); // OP_1 at the end
            let tx = tx_with_output(&unlock, &[0x51]);
            for word in [false, true] {
                let rules = if word {
                    rules_word(budget)
                } else {
                    rules_default(budget)
                };
                let (peak, _) = peak_of(lock.clone(), tx.clone(), &rules);
                let sb = (lock.len() + tx.len()) as u64;
                cells += 1;
                if !within(
                    &format!("dense size={size} b={budget} w={word}"),
                    peak,
                    budget as u64,
                    sb,
                    0,
                ) {
                    over += 1;
                }
            }
        }
    }
    eprintln!("shape dense: {cells} cells, {over} over");
    assert_eq!(over, 0);
}

/// SHAPE 2 — one large push, executed (OP_DROP OP_1) and skipped
/// (OP_FALSE OP_IF ... OP_ENDIF OP_1), at three sizes.
#[test]
fn shape_one_large_push() {
    let _s = serial();
    let mut over = 0;
    let mut cells = 0;
    for size in [1_000_000usize, 4_000_000, 8_000_000] {
        for budget in [128 * 1024usize, 4_000_000, 16_000_000] {
            // executed
            let mut u = Vec::new();
            push(&mut u, &vec![0x07u8; size]);
            let lock = vec![0x75u8, 0x51]; // OP_DROP OP_1
            let tx = tx_with_output(&u, &[0x51]);
            // skipped
            let mut skipped_lock = vec![0x00u8, 0x63u8]; // OP_FALSE OP_IF
            push(&mut skipped_lock, &vec![0x07u8; size]);
            skipped_lock.extend_from_slice(&[0x68u8, 0x51u8]); // OP_ENDIF OP_1
            let su = vec![0x51u8];
            let stx = tx_with_output(&su, &[0x51]);
            for word in [false, true] {
                let r = if word {
                    rules_word(budget)
                } else {
                    rules_default(budget)
                };
                let (p1, _) = peak_of(lock.clone(), tx.clone(), &r);
                let sb1 = (lock.len() + tx.len()) as u64;
                cells += 1;
                if !within(
                    &format!("push-exec size={size} b={budget} w={word}"),
                    p1,
                    budget as u64,
                    sb1,
                    0,
                ) {
                    over += 1;
                }
                let (p2, _) = peak_of(skipped_lock.clone(), stx.clone(), &r);
                let sb2 = (skipped_lock.len() + stx.len()) as u64;
                cells += 1;
                if !within(
                    &format!("push-skip size={size} b={budget} w={word}"),
                    p2,
                    budget as u64,
                    sb2,
                    0,
                ) {
                    over += 1;
                }
            }
        }
    }
    eprintln!("shape large push: {cells} cells, {over} over");
    assert_eq!(over, 0);
}

/// SHAPE 3 — a transaction carrying a large output, judged under OP_CHECKSIG and
/// under a trivial script, at three sizes.
#[test]
fn shape_large_output_transaction() {
    let _s = serial();
    let (key, sig) = key_and_forkid_sig();
    let mut over = 0;
    let mut cells = 0;
    for out_size in [4_000_000usize, 10_000_000, 20_000_000] {
        for budget in [1_000_000usize, 4_000_000, 32_000_000] {
            let mut out = vec![0x6au8];
            out.extend(std::iter::repeat_n(0xCDu8, out_size));
            // CHECKSIG spend
            let mut u = Vec::new();
            push(&mut u, &sig);
            push(&mut u, &key);
            let lock = vec![0xacu8]; // OP_CHECKSIG
            let tx = tx_with_output(&u, &out);
            // trivial spend
            let tu = vec![0x51u8];
            let tlock = vec![0x51u8];
            let ttx = tx_with_output(&tu, &out);
            for word in [false, true] {
                let r = if word {
                    rules_word(budget)
                } else {
                    rules_default(budget)
                };
                let sb = (lock.len() + tx.len()) as u64;
                let (p1, _) = peak_of(lock.clone(), tx.clone(), &r);
                cells += 1;
                if !within(
                    &format!("checksig-out out={out_size} b={budget} w={word}"),
                    p1,
                    budget as u64,
                    sb,
                    0,
                ) {
                    over += 1;
                }
                let tsb = (tlock.len() + ttx.len()) as u64;
                let (p2, _) = peak_of(tlock.clone(), ttx.clone(), &r);
                cells += 1;
                if !within(
                    &format!("trivial-out out={out_size} b={budget} w={word}"),
                    p2,
                    budget as u64,
                    tsb,
                    0,
                ) {
                    over += 1;
                }
            }
        }
    }
    eprintln!("shape large output: {cells} cells, {over} over");
    assert_eq!(
        over, 0,
        "{over} of {cells} large-output cells exceeded the bound"
    );
}

/// SHAPE 4 — deep OP_IF nesting (valid) and an unclosed OP_IF (error with a
/// conditional snapshot).
#[test]
fn shape_deep_nesting() {
    let _s = serial();
    let mut over = 0;
    let mut cells = 0;
    for budget in [128 * 1024usize, 4_000_000] {
        let depth = budget / 64;
        let mut lock = Vec::with_capacity(depth * 2 + 2);
        for _ in 0..depth {
            lock.push(0x51u8); // OP_1
            lock.push(0x63u8); // OP_IF
        }
        lock.push(0x51u8); // OP_1 body
        lock.extend(std::iter::repeat_n(0x68u8, depth)); // OP_ENDIF x depth
        let u = vec![0x51u8];
        let tx = tx_with_output(&u, &[0x51]);
        for word in [false, true] {
            let r = if word {
                rules_word(budget)
            } else {
                rules_default(budget)
            };
            let sb = (lock.len() + tx.len()) as u64;
            let (p, _) = peak_of(lock.clone(), tx.clone(), &r);
            cells += 1;
            if !within(
                &format!("nest-ok depth={depth} b={budget} w={word}"),
                p,
                budget as u64,
                sb,
                0,
            ) {
                over += 1;
            }
            // unclosed
            let mut bad = Vec::new();
            for _ in 0..depth {
                bad.push(0x51u8);
                bad.push(0x63u8);
            }
            let (pb, _) = peak_of(bad.clone(), tx.clone(), &r);
            let sbb = (bad.len() + tx.len()) as u64;
            cells += 1;
            if !within(
                &format!("nest-bad depth={depth} b={budget} w={word}"),
                pb,
                budget as u64,
                sbb,
                0,
            ) {
                over += 1;
            }
        }
    }
    eprintln!("shape deep nesting: {cells} cells, {over} over");
    assert_eq!(over, 0);
}

/// SHAPE 5 — OP_CHECKMULTISIG with empty keys and empty sigs plus a tail.
#[test]
fn shape_multisig_empties() {
    let _s = serial();
    let mut over = 0;
    let mut cells = 0;
    for budget in [1_000_000usize, 4_000_000] {
        // 0-of-N with N empty keys, tail filling toward the budget
        let n = 1000usize;
        let mut lock = vec![0x00u8]; // 0 sigs
        lock.push(0x00); // but multisig reads n sigs then n keys; keep simple: OP_0 keys
                         // Build: OP_0 (nsigs=0) OP_0..(N empty keys) OP_N OP_CHECKMULTISIG — approximate
        let mut script = Vec::new();
        script.push(0x00u8); // dummy for NULLDUMMY
        script.push(0x00u8); // nSigs = 0
        script.extend(std::iter::repeat_n(0x00u8, n)); // n empty keys
                                                       // push N as a number
        push(&mut script, &(n as u32).to_le_bytes()[..2]);
        script.push(0xaeu8); // OP_CHECKMULTISIG
        let _ = &mut lock;
        let tail_len = budget / 2;
        let mut u = Vec::new();
        push(&mut u, &vec![0x09u8; tail_len]);
        let tx = tx_with_output(&u, &[0x51]);
        for word in [false, true] {
            let r = if word {
                rules_word(budget)
            } else {
                rules_default(budget)
            };
            let sb = (script.len() + tx.len()) as u64;
            let (p, _) = peak_of(script.clone(), tx.clone(), &r);
            cells += 1;
            if !within(
                &format!("multisig n={n} b={budget} w={word}"),
                p,
                budget as u64,
                sb,
                0,
            ) {
                over += 1;
            }
        }
    }
    eprintln!("shape multisig: {cells} cells, {over} over");
    assert_eq!(over, 0);
}

/// SHAPE 6 — many small pushes filling the stack toward the budget.
#[test]
fn shape_many_small_pushes() {
    let _s = serial();
    let mut over = 0;
    let mut cells = 0;
    for budget in [256 * 1024usize, 4_000_000] {
        let elem = 8usize;
        let count = (budget * 9 / 10) / (elem + 32);
        let mut lock = Vec::new();
        for _ in 0..count {
            push(&mut lock, &vec![0x01u8; elem]);
            lock.push(0x75u8); // OP_DROP to keep depth bounded
        }
        lock.push(0x51u8);
        let u = vec![0x51u8];
        let tx = tx_with_output(&u, &[0x51]);
        for word in [false, true] {
            let r = if word {
                rules_word(budget)
            } else {
                rules_default(budget)
            };
            let sb = (lock.len() + tx.len()) as u64;
            let (p, _) = peak_of(lock.clone(), tx.clone(), &r);
            cells += 1;
            if !within(
                &format!("small-pushes count={count} b={budget} w={word}"),
                p,
                budget as u64,
                sb,
                0,
            ) {
                over += 1;
            }
        }
    }
    eprintln!("shape small pushes: {cells} cells, {over} over");
    assert_eq!(over, 0);
}

// ===========================================================================
// THE ALL-DOORS SHAPE: a transaction that is almost all structure (many tiny
// empty outputs), where the script term is ~0 and the heap is set by the parsed
// struct table held beside the transaction's bytes. This is the one shape that
// reaches the `17·T` term; it is bounded by `bound_all_doors`, across the
// transaction-parsing doors (`verify_input`, `SpendingTransaction::from_bytes`)
// and the streaming reader (`StreamVerifier::new`). A one-large-output cell is
// kept too, to show it sits far under the all-doors bound (it is pinned tightly
// by `script_interpreter_memory_holdings`).
// ===========================================================================

/// A transaction with one input and `n_out` empty (zero-length-script) outputs.
fn tx_empty_outputs(unlock: &[u8], n_out: u64) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes());
    varint(&mut tx, 1);
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    varint(&mut tx, unlock.len() as u64);
    tx.extend_from_slice(unlock);
    tx.extend_from_slice(&u32::MAX.to_le_bytes());
    varint(&mut tx, n_out);
    for _ in 0..n_out {
        tx.extend_from_slice(&0u64.to_le_bytes());
        varint(&mut tx, 0);
    }
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

fn within_all_doors(label: &str, peak: u64, budget: u64, script_bytes: u64, tx_bytes: u64) -> bool {
    let b = bound_all_doors(budget, script_bytes, tx_bytes);
    let ok = peak <= b;
    eprintln!(
        "all-doors cell {label}: peak {peak} bound {b} (budget {budget}, script {script_bytes}, tx {tx_bytes}) {}",
        if ok { "OK" } else { "OVER" }
    );
    ok
}

#[test]
fn shape_many_empty_outputs_across_doors() {
    use bsv_rs::script::{LockingScript, Script, UnlockingScript};
    use bsv_rs::transaction::beef_stream::Hash32;
    use bsv_rs::transaction::{
        MerklePath, Progress, SpendingTransaction, StreamVerifier, Transaction, TransactionInput,
        TransactionOutput,
    };
    use std::collections::HashMap;
    const HEIGHT: u32 = 800_000;
    let _s = serial();
    let mut over = 0usize;
    let mut cells = 0usize;

    // --- parsing doors: a transaction of many empty outputs -----------------
    let n_out = 50_000u64;
    let budget = 128 * 1024usize;
    let unlock = vec![0x51u8];
    let lock = vec![0x51u8];
    let tx = tx_empty_outputs(&unlock, n_out);
    let tx_bytes = tx.len() as u64;
    let script_bytes = (unlock.len() + lock.len()) as u64;

    // verify_input, default mode and under a word.
    for word in [false, true] {
        let r = if word {
            rules_word(budget)
        } else {
            rules_default(budget)
        };
        let (peak, _) = peak_of(lock.clone(), tx.clone(), &r);
        cells += 1;
        if !within_all_doors(
            &format!("verify_input empty-outputs n={n_out} w={word}"),
            peak,
            budget as u64,
            script_bytes,
            tx_bytes,
        ) {
            over += 1;
        }
    }

    // SpendingTransaction::from_bytes (budget-independent parse door).
    {
        let txc = tx.clone();
        let peak = on_a_new_thread(move || {
            let _p = dhat::Profiler::builder().testing().build();
            let r = SpendingTransaction::from_bytes(&txc);
            let peak = dhat::HeapStats::get().max_bytes as u64;
            let _ = r.is_ok();
            drop(r);
            peak
        });
        cells += 1;
        if !within_all_doors(
            &format!("SpendingTransaction::from_bytes empty-outputs n={n_out}"),
            peak,
            budget as u64,
            0,
            tx_bytes,
        ) {
            over += 1;
        }
    }

    // --- the streaming reader: one-pass over a BEEF of the same subject ------
    // A proven parent spent by a version-2 subject carrying n_out empty outputs.
    let build_beef = |out_script: &[u8], n: u64| -> (Vec<u8>, HashMap<u64, Hash32>) {
        let mut lock = Script::new();
        lock.write_opcode(0x75).write_opcode(0x51); // OP_DROP OP_1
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
        let root = parent.hash();
        let mut unlock = Script::new();
        unlock.write_bin(&[0x5a; 8]);
        let mut input = TransactionInput::with_source_transaction(parent, 0);
        input.set_unlocking_script(UnlockingScript::from_binary(&unlock.to_binary()).unwrap());
        let mut subject = Transaction::new();
        subject.set_version(2);
        subject.add_input(input).unwrap();
        for _ in 0..n {
            subject
                .add_output(TransactionOutput::new(
                    900,
                    LockingScript::from_binary(out_script).unwrap(),
                ))
                .unwrap();
        }
        let beef = subject.to_beef(false).unwrap();
        (beef, HashMap::from([(u64::from(HEIGHT), root)]))
    };

    let run_one_pass = |beef: Vec<u8>, headers: HashMap<u64, Hash32>| -> u64 {
        on_a_new_thread(move || {
            let _p = dhat::Profiler::builder().testing().build();
            let mut reader = StreamVerifier::new(beef.as_slice(), &headers, None);
            reader.set_memory_limit(Some(1_000));
            while let Progress::Stepped = reader.step().unwrap() {}
            dhat::HeapStats::get().max_bytes as u64
        })
    };

    // Stream, many empty outputs.
    {
        let (beef, headers) = build_beef(&[], n_out);
        let beef_bytes = beef.len() as u64;
        let peak = run_one_pass(beef, headers);
        cells += 1;
        if !within_all_doors(
            &format!("StreamVerifier::new empty-outputs n={n_out}"),
            peak,
            1_000,
            0,
            beef_bytes,
        ) {
            over += 1;
        }
    }

    // Stream, one large output (far under the all-doors bound; pinned tightly
    // elsewhere). Measures ~2.05x the output while the bound allows 17x.
    {
        let out = vec![0x51u8; 4_000_000];
        let (beef, headers) = build_beef(&out, 1);
        let beef_bytes = beef.len() as u64;
        let peak = run_one_pass(beef, headers);
        cells += 1;
        if !within_all_doors(
            "StreamVerifier::new one-large-output 4MB",
            peak,
            1_000,
            0,
            beef_bytes,
        ) {
            over += 1;
        }
    }

    eprintln!("shape many empty outputs across doors: {cells} cells, {over} over");
    assert_eq!(
        over, 0,
        "{over} of {cells} all-doors cells exceeded the T=17 bound"
    );
}

// ===========================================================================
// The restated bound (M = 3.00, C = 2) made true by its numbers. Three cells
// build the worst heap shapes the earlier figure (M = 1.25, C = 1) did not
// cover and show the real peak crossing that earlier figure yet holding under
// the restated one; plus one unit cell for the mul-before-divide helper.
// ===========================================================================

/// `mul_div_sat` computes `v * num / den` without saturating the product before
/// the divide, so the unbounded sentinel `budget == u64::MAX` is not understated.
#[test]
fn mul_div_sat_is_exact_at_the_unbounded_sentinel() {
    // The old `v.saturating_mul(5) / 4` returned `u64::MAX / 4` for `v = u64::MAX`
    // (a quarter of the input); the exact figure clamps up to `u64::MAX`.
    assert_eq!(mul_div_sat(u64::MAX, 5, 4), u64::MAX);
    assert_eq!(mul_div_sat(u64::MAX, 2, 1), u64::MAX);
    assert_eq!(mul_div_sat(u64::MAX, 17, 1), u64::MAX);
    // and the ordinary figure is the plain product over the divisor.
    assert_eq!(mul_div_sat(1_000_000, 2, 1), 2_000_000);
    assert_eq!(mul_div_sat(1_000_000, 5, 4), 1_250_000);
    assert_eq!(mul_div_sat(1_000_000, 17, 1), 17_000_000);
    // the bound built on it is unbounded for the unbounded budget.
    assert_eq!(bound(u64::MAX, 0, 0), u64::MAX);
    assert_eq!(bound_all_doors(u64::MAX, 0, 0), u64::MAX);
}

/// A multisig whose keys reach the stack cheaply (one element doubled by
/// `OP_CAT` then replicated by `OP_DUP`) and are popped into the key list held
/// across the scriptCode build, beside an `OP_RETURN` tail that gives the
/// scriptCode its base. The real peak is the popped keys plus the scriptCode
/// transients plus the raw script. It crosses the earlier `M = 1.25` figure and
/// holds under the restated `M = 3.00`.
#[test]
fn shape_multisig_replicated_keys_crosses_the_prior_bound() {
    let _s = serial();
    let budget = 10_400_000u64;
    // Seed one element and double it ten times (484 -> 495,616 bytes), then
    // replicate it to twenty copies on the stack (~9.9 MB, below the budget).
    let mut lock = Vec::new();
    push(&mut lock, &vec![0x51u8; 484]);
    for _ in 0..10 {
        lock.push(0x76); // OP_DUP
        lock.push(0x7e); // OP_CAT
    }
    lock.extend(std::iter::repeat_n(0x76u8, 19)); // OP_DUP x19 (twenty copies total)
    push(&mut lock, &[20u8]); // nKeys = 20
    lock.push(0xae); // OP_CHECKMULTISIG
    lock.push(0x6a); // OP_RETURN
    lock.extend(std::iter::repeat_n(0x51u8, 3_300_000)); // the scriptCode base
                                                         // dummy, one empty sig, nSigs = 1 (OP_1): layout below the keys.
    let unlock = [0x00u8, 0x00u8, 0x51u8];
    let tx = tx_with_output(&unlock, &[0x51]);
    let mut over_new = 0usize;
    let mut worst_ratio = 0.0f64;
    for word in [false, true] {
        let rules = if word {
            rules_word(budget as usize)
        } else {
            rules_default(budget as usize)
        };
        let s = (lock.len() + tx.len()) as u64;
        let t = tx.len() as u64;
        let (peak, _ok) = peak_of(lock.clone(), tx.clone(), &rules);
        let prior = bound_all_doors_prior(budget, s, t);
        let now = bound_all_doors(budget, s, t);
        let ratio = peak as f64 / now as f64;
        worst_ratio = worst_ratio.max(ratio);
        eprintln!(
            "multisig cell w={word}: peak {peak} prior {prior} now {now} (budget {budget}, S {s}, T {t}) ratio {ratio:.2}"
        );
        assert!(
            peak > prior,
            "the replicated-key multisig did not cross the earlier M=1.25 figure: peak {peak} <= prior {prior}"
        );
        if peak > now {
            over_new += 1;
        }
    }
    assert_eq!(
        over_new, 0,
        "the replicated-key multisig exceeded the restated bound (worst ratio {worst_ratio:.2})"
    );
}

/// A chunk-built script that carries one large skipped push plus a truncated
/// trailing direct push: finding the truncated push serializes the whole script
/// into the cache beside the held chunks, so the script's bytes are held twice
/// (the chunk list and the one serialization), and no more — the skipped push is
/// never copied onto the stack and the serialization becomes the one retained
/// copy, not a transient beside it. Measured at three sizes with a tiny budget
/// so the per-byte figure is read directly: it stays about two bytes per byte of
/// script (not three) at every size, crossing the earlier `C = 1` figure and
/// holding under the restated `C = 2`.
#[test]
fn shape_chunk_held_truncated_push_crosses_the_prior_bound() {
    use bsv_rs::primitives::bsv::sighash::TxOutput;
    use bsv_rs::script::{LockingScript, ScriptChunk, Spend, SpendParams, UnlockingScript};
    let _s = serial();
    let budget = 1_000u64;
    for n in [1_000_000usize, 4_000_000, 8_000_000] {
        let peak = on_a_new_thread(move || {
            let _p = dhat::Profiler::builder().testing().build();
            let lock = LockingScript::from_chunks(vec![
                ScriptChunk::new_opcode(0x00), // OP_FALSE
                ScriptChunk::new_opcode(0x63), // OP_IF
                ScriptChunk::new_push(vec![0x42u8; n]),
                ScriptChunk::new_opcode(0x68), // OP_ENDIF
                ScriptChunk::new_opcode(0x51), // OP_1
                ScriptChunk::new(0x05, Some(vec![1u8, 2, 3])), // truncated direct push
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
                memory_limit: Some(budget as usize),
                work_limit: None,
            };
            let mut spend = Spend::new(params);
            let v = spend.validate();
            let peak = dhat::HeapStats::get().max_bytes as u64;
            drop(v);
            drop(spend);
            peak
        });
        let s = n as u64; // the large push dominates the script's bytes
        let prior = bound_prior(budget, s);
        let now = bound(budget, s, 0);
        eprintln!(
            "chunk truncated-push cell S={s}: peak {peak} prior {prior} now {now} (budget {budget}) per-byte {:.3}",
            peak as f64 / s as f64
        );
        assert!(
            peak > prior,
            "the truncated chunk-held push did not cross the earlier C=1 figure at S={s}: peak {peak} <= prior {prior}"
        );
        assert!(
            peak <= now,
            "the truncated chunk-held push exceeded the restated C=2 bound at S={s}: peak {peak} > now {now}"
        );
    }
}

/// The matched-signature shape: an `OP_CHECKMULTISIG` run in the
/// unlocking-script context (legal in the default mode at transaction version 2)
/// whose one empty signature pushes `OP_0`, a byte that also stands at an
/// instruction boundary of the scriptCode. `FindAndDelete` matches it at its
/// first step and returns its incrementally built `result`, so the no-match
/// branch's extra whole-script copy is not taken. Twenty keys are built on the
/// stack and held in the key list while the scriptCode base is built and scanned
/// (the base copy, the locking-script append and the matched scan); the base is
/// gated to about a third of the budget, so the keys and those transients
/// together hold about two budgets. Built for [`unlocking_multisig_peak`].
fn unlocking_multisig_matched_chunks(seed: usize, big: usize) -> Vec<bsv_rs::script::ScriptChunk> {
    use bsv_rs::script::ScriptChunk;
    let mut chunks = vec![
        ScriptChunk::new_opcode(0x00),             // dummy element []
        ScriptChunk::new_opcode(0x00),             // one empty signature []
        ScriptChunk::new_opcode(0x51),             // nSigs = 1
        ScriptChunk::new_push(vec![0x51u8; seed]), // seed one key element
    ];
    for _ in 0..10 {
        chunks.push(ScriptChunk::new_opcode(0x76)); // OP_DUP
        chunks.push(ScriptChunk::new_opcode(0x7e)); // OP_CAT (double the element)
    }
    for _ in 0..19 {
        chunks.push(ScriptChunk::new_opcode(0x76)); // OP_DUP -> twenty copies on the stack
    }
    chunks.push(ScriptChunk::new_push(vec![20u8])); // nKeys = 20
    chunks.push(ScriptChunk::new_opcode(0xae)); // OP_CHECKMULTISIG
    chunks.push(ScriptChunk::new_opcode(0x00)); // OP_FALSE
    chunks.push(ScriptChunk::new_opcode(0x63)); // OP_IF (skip the base pad)
    chunks.push(ScriptChunk::new_push(vec![0x42u8; big])); // the scriptCode base pad
    chunks.push(ScriptChunk::new_opcode(0x68)); // OP_ENDIF
    chunks.push(ScriptChunk::new(0x05, Some(vec![1u8, 2, 3]))); // truncated direct push
    chunks
}

/// The same shape with no `OP_0` (`0x00`) opcode anywhere, so the empty
/// signature's `[0x00]` push stands at no instruction boundary of the
/// scriptCode: an empty element is pushed by `OP_1 OP_NOT` instead.
/// `FindAndDelete` then scans the whole scriptCode without a match and takes its
/// `!found` branch, which returns a fresh whole-script copy (`script.to_vec()`)
/// beside its input and its already-built capacity-sized `result` — one more
/// whole-script copy live at once than the matched shape above. Built for
/// [`unlocking_multisig_peak`].
fn unlocking_multisig_no_match_chunks(seed: usize, big: usize) -> Vec<bsv_rs::script::ScriptChunk> {
    use bsv_rs::script::ScriptChunk;
    let mut chunks = vec![
        ScriptChunk::new_opcode(0x51),             // OP_1
        ScriptChunk::new_opcode(0x91),             // OP_NOT -> dummy element []
        ScriptChunk::new_opcode(0x51),             // OP_1
        ScriptChunk::new_opcode(0x91),             // OP_NOT -> one empty signature []
        ScriptChunk::new_opcode(0x51),             // nSigs = 1
        ScriptChunk::new_push(vec![0x51u8; seed]), // seed one key element
    ];
    for _ in 0..10 {
        chunks.push(ScriptChunk::new_opcode(0x76)); // OP_DUP
        chunks.push(ScriptChunk::new_opcode(0x7e)); // OP_CAT (double the element)
    }
    for _ in 0..19 {
        chunks.push(ScriptChunk::new_opcode(0x76)); // OP_DUP -> twenty copies on the stack
    }
    chunks.push(ScriptChunk::new_push(vec![20u8])); // nKeys = 20
    chunks.push(ScriptChunk::new_opcode(0xae)); // OP_CHECKMULTISIG
    chunks.push(ScriptChunk::new_opcode(0x51)); // OP_1
    chunks.push(ScriptChunk::new_opcode(0x91)); // OP_NOT -> false, to skip the base pad
    chunks.push(ScriptChunk::new_opcode(0x63)); // OP_IF (skip the base pad)
    chunks.push(ScriptChunk::new_push(vec![0x42u8; big])); // the scriptCode base pad
    chunks.push(ScriptChunk::new_opcode(0x68)); // OP_ENDIF
    chunks.push(ScriptChunk::new(0x05, Some(vec![1u8, 2, 3]))); // truncated direct push
    chunks
}

/// Runs the twenty-key unlocking-script multisig through `Spend::new` under a
/// memory budget and returns the real heap peak. `no_match` picks the no-match
/// chunk shape over the matched one.
fn unlocking_multisig_peak(seed: usize, big: usize, budget: u64, no_match: bool) -> u64 {
    use bsv_rs::primitives::bsv::sighash::TxOutput;
    use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};
    on_a_new_thread(move || {
        let _p = dhat::Profiler::builder().testing().build();
        let chunks = if no_match {
            unlocking_multisig_no_match_chunks(seed, big)
        } else {
            unlocking_multisig_matched_chunks(seed, big)
        };
        let unlock = UnlockingScript::from_chunks(chunks);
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
            memory_limit: Some(budget as usize),
            work_limit: None,
        };
        let mut spend = Spend::new(params);
        let v = spend.validate();
        let peak = dhat::HeapStats::get().max_bytes as u64;
        drop(v);
        drop(spend);
        peak
    })
}

/// The matched shape drives the found branch of `FindAndDelete`, so no no-match
/// copy is taken. Measured through `Spend::new` at three sizes: the real peak
/// crosses the earlier `M = 1.25` figure, stays under the `M = 2.00` figure the
/// restatement replaced, and holds under the restated `M = 3.00`.
#[test]
fn shape_unlocking_multisig_matched_push_holds_under_the_restated_bound() {
    let _s = serial();
    let mut worst_ratio = 0.0f64;
    let mut ratios = Vec::new();
    for scale in [1usize, 2, 4] {
        let seed = 484 * scale;
        let budget = 10_400_000u64 * scale as u64;
        let big = 3_300_000usize * scale;
        let s_bytes = big as u64; // the skipped push dominates the script's bytes
        let peak = unlocking_multisig_peak(seed, big, budget, false);
        let prior = bound_prior(budget, s_bytes);
        // The M = 2.00 figure the restatement replaced; this matched path, with
        // one fewer whole-script copy than the no-match path, stays under it.
        let old_m2 = mul_div_sat(budget, 2, 1)
            .saturating_add(mul_div_sat(s_bytes, MAX_SCRIPT_NUM, MAX_SCRIPT_DEN))
            .saturating_add(MAX_CONST_BYTES);
        let now = bound(budget, s_bytes, 0);
        let ratio = peak as f64 / now as f64;
        worst_ratio = worst_ratio.max(ratio);
        ratios.push(ratio);
        eprintln!(
            "unlocking-multisig matched cell scale={scale}: peak {peak} prior {prior} old_M2 {old_m2} now {now} (budget {budget}, S {s_bytes}) ratio {ratio:.3}"
        );
        assert!(
            peak > prior,
            "the matched unlocking-script multisig did not cross the earlier M=1.25 figure at scale={scale}: peak {peak} <= prior {prior}"
        );
        assert!(
            peak <= now,
            "the matched unlocking-script multisig exceeded the restated M=3.00 bound at scale={scale}: peak {peak} > now {now}"
        );
    }
    eprintln!("unlocking multisig matched: worst ratio {worst_ratio:.3}, ratios {ratios:?}");
}

/// The no-match shape drives the `!found` branch of `FindAndDelete`, which
/// allocates a fresh whole-script copy beside its input and its result buffer —
/// the extra copy the `M = 2.00` figure did not count. Measured through
/// `Spend::new` at three sizes: the real peak crosses that `M = 2.00` figure and
/// holds under the restated `M = 3.00`, at a steady ratio that does not climb
/// with size. This cell is why the budget multiplier is three, not two.
#[test]
fn shape_unlocking_multisig_no_match_copy_crosses_the_m2_figure() {
    let _s = serial();
    let mut worst_ratio = 0.0f64;
    let mut ratios = Vec::new();
    for scale in [1usize, 2, 4] {
        let seed = 484 * scale;
        let budget = 10_400_000u64 * scale as u64;
        let big = 3_300_000usize * scale;
        let s_bytes = big as u64; // the skipped push dominates the script's bytes
        let peak = unlocking_multisig_peak(seed, big, budget, true);
        // The M = 2.00 figure the restatement replaced; this no-match path crosses it.
        let old_m2 = mul_div_sat(budget, 2, 1)
            .saturating_add(mul_div_sat(s_bytes, MAX_SCRIPT_NUM, MAX_SCRIPT_DEN))
            .saturating_add(MAX_CONST_BYTES);
        let now = bound(budget, s_bytes, 0);
        let ratio = peak as f64 / now as f64;
        worst_ratio = worst_ratio.max(ratio);
        ratios.push(ratio);
        eprintln!(
            "unlocking-multisig no-match cell scale={scale}: peak {peak} old_M2 {old_m2} now {now} (budget {budget}, S {s_bytes}) ratio {ratio:.3}"
        );
        assert!(
            peak > old_m2,
            "the no-match unlocking-script multisig did not cross the M=2.00 figure at scale={scale}: peak {peak} <= old_M2 {old_m2}"
        );
        assert!(
            peak <= now,
            "the no-match unlocking-script multisig exceeded the restated M=3.00 bound at scale={scale}: peak {peak} > now {now}"
        );
    }
    eprintln!("unlocking multisig no-match: worst ratio {worst_ratio:.3}, ratios {ratios:?}");
}

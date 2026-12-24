//! #601 step 3: the interpreter's in-place `Bytes` program must give the SAME
//! verdict, error, `pc`, resource limit and work as the `Chunks` program, its
//! oracle, for every input. The crate's door
//! `read_in_place_agree_for_test` runs one input through BOTH programs, forced,
//! in fourteen evaluation modes under three memory budgets (none, the node's
//! stack memory policy figure and one byte), and reports
//! the earliest disagreement, or, ahead of each run, a program that does not end
//! (a twin of the run stepped against the bound of a script's steps, so a wrong
//! interpreter is a failure naming the case, never a run without end); this
//! test drives it over every push form, every
//! truncated tail, an empty script, code separators at the first, a middle and
//! the last position, conditionals, `OP_RETURN` folds, a script too long for
//! the chunk-header budget (the #1151 decline, design row 23), and, when the
//! conformance corpus is present, a sample of its real locking/unlocking
//! scripts. A disagreement is a defect of the new path. One test more reads
//! the selector's door, `source_bytes_of_binary_for_test`: a script given as
//! bytes hands those bytes whole to the `Bytes` program.
//!
//! The door is built only beside the test doors, so this file is gated the
//! same way; without them it is empty.
#![cfg(feature = "internal-test-doors")]

use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::script::{
    read_in_place_agree_for_test, source_bytes_of_binary_for_test, LockingScript, Script,
    ScriptChunk, ScriptResource, Spend, SpendParams, UnlockingScript,
};

/// The runs of one input: fourteen modes under three budgets (none, the node's
/// stack memory policy figure and one byte; these inputs are bounded, so the
/// run with no budget is compared too).
const RUNS: usize = 14 * 3;

/// Runs `unlocking`/`locking` through both programs and asserts agreement and
/// that the `Bytes` program ran in every run (the marker), naming `label` on a
/// failure.
#[track_caller]
fn agree(label: &str, unlocking: &[u8], locking: &[u8]) {
    match read_in_place_agree_for_test(unlocking, locking, true) {
        Ok(bytes_runs) => assert_eq!(
            bytes_runs, RUNS,
            "{label}: the Bytes program was selected for {bytes_runs} of {RUNS} runs (fourteen modes, three budgets)"
        ),
        Err(detail) if detail.contains("the program did not end") => panic!("{label}: {detail}"),
        Err(detail) => panic!("{label}: Bytes and Chunks disagree:\n{detail}"),
    }
}

/// The bytes of a script built by this crate's own writer, so the fixture
/// cannot drift from the wire format.
fn written(chunks: Vec<ScriptChunk>) -> Vec<u8> {
    Script::from_chunks(chunks).to_binary()
}

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_RETURN: u8 = 0x6a;
const OP_CODESEPARATOR: u8 = 0xab;
const OP_IF: u8 = 0x63;
const OP_VERIF: u8 = 0x65;
const OP_VERIFY: u8 = 0x69;
const OP_CHECKSIG: u8 = 0xac;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_DROP: u8 = 0x75;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;

/// The selector's own door is built with the test doors and no other feature
/// named: a script given as bytes and never parsed hands those bytes whole to
/// the in-place program, an empty script and one ending in a push cut short
/// among them.
#[test]
fn a_script_given_as_bytes_hands_its_bytes_to_the_in_place_program() {
    let scripts: [&[u8]; 4] = [
        &[],
        &[OP_1, OP_DUP, OP_EQUAL],
        &[OP_PUSHDATA1, 2, 0xaa, 0xbb, OP_DROP],
        &[OP_1, OP_PUSHDATA1, 5, 0xaa],
    ];
    for bytes in scripts {
        assert_eq!(
            source_bytes_of_binary_for_test(bytes).as_deref(),
            Some(bytes)
        );
    }
}

#[test]
fn every_push_form_agrees() {
    // OP_0 and the small integers.
    for op in std::iter::once(OP_0).chain(OP_1..=OP_16) {
        agree(
            &format!("op {op:#x}"),
            &[op],
            &written(vec![
                ScriptChunk::new_opcode(op),
                ScriptChunk::new_opcode(OP_DROP),
                ScriptChunk::new_opcode(OP_1),
            ]),
        );
    }
    // Every direct push length 1..=75, minimal and (where it would differ) the
    // data carried through.
    for len in 1usize..=75 {
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(1)).collect();
        let unlocking = written(vec![ScriptChunk::new_push(data)]);
        agree(
            &format!("direct push {len}"),
            &unlocking,
            &written(vec![
                ScriptChunk::new_opcode(OP_DROP),
                ScriptChunk::new_opcode(OP_1),
            ]),
        );
    }
    // OP_PUSHDATA1/2/4 at and around their boundaries, built by the writer.
    for len in [0usize, 1, 75, 76, 255, 256, 1000] {
        let data = vec![0x42u8; len];
        let unlocking = written(vec![ScriptChunk::new_push(data)]);
        agree(
            &format!("pushdata {len}"),
            &unlocking,
            &written(vec![
                ScriptChunk::new_opcode(OP_DROP),
                ScriptChunk::new_opcode(OP_1),
            ]),
        );
    }
}

#[test]
fn every_truncated_tail_agrees() {
    // A direct push declaring N bytes with fewer present, cut at each offset.
    for declared in 1u8..=8 {
        for present in 0..declared {
            let mut raw = vec![declared];
            raw.extend(std::iter::repeat_n(0xabu8, present as usize));
            agree(&format!("direct trunc {declared}/{present}"), &[OP_1], &raw);
        }
    }
    // PUSHDATA1 with its length byte or data cut short.
    agree("pushdata1 no len", &[OP_1], &[OP_PUSHDATA1]);
    agree(
        "pushdata1 short data",
        &[OP_1],
        &[OP_PUSHDATA1, 0x05, 0x01, 0x02],
    );
    // PUSHDATA2 with its length bytes or data cut short.
    agree("pushdata2 one len byte", &[OP_1], &[OP_PUSHDATA2, 0x05]);
    agree(
        "pushdata2 short data",
        &[OP_1],
        &[OP_PUSHDATA2, 0x05, 0x00, 0x01],
    );
    // PUSHDATA4 with its length bytes or data cut short.
    agree("pushdata4 short len", &[OP_1], &[OP_PUSHDATA4, 0x05, 0x00]);
    agree(
        "pushdata4 short data",
        &[OP_1],
        &[OP_PUSHDATA4, 0x05, 0x00, 0x00, 0x00, 0x01],
    );
    // A truncated push behind a prefix, reached by the walk.
    agree(
        "trunc after ops",
        &[OP_1],
        &[OP_DUP, OP_DROP, 0x06, 0x01, 0x02],
    );
}

#[test]
fn a_truncated_push_scriptcode_tail_agrees_at_the_budget() {
    // A signature check whose scriptCode is the whole script, which ends in a
    // truncated OP_PUSHDATA4 (`4e 6c`: one byte where four frame the length).
    // The two programs must charge the signature check the same
    // scriptCode-memory figure and reach the same verdict at the tight budget
    // for this tail as for a complete script (#1823). A multisig check builds
    // the scriptCode once per signature, so the figure is asked near the
    // budget.
    const OP_10: u8 = 0x5a;
    const OP_CHECKMULTISIG: u8 = 0xae;
    const OP_UNKNOWN: u8 = 0xd0;
    agree(
        "truncated pushdata4 tail under a multisig check",
        &[
            OP_10,
            OP_0,
            OP_16,
            OP_0,
            OP_0,
            OP_0,
            OP_CHECKMULTISIG,
            OP_UNKNOWN,
            OP_0,
            OP_PUSHDATA4,
            0x6c,
        ],
        &[],
    );
}

#[test]
fn a_truncated_push_tail_in_the_appended_locking_script_agrees_at_the_budget() {
    // In the default mode a signature check running in the unlocking script
    // appends the locking script's bytes to its scriptCode (design row 17), so
    // the locking length joins the scriptCode-memory figure the budget is asked
    // for before the copy is made. The unlocking script here runs a multisig
    // check; the locking script is a complete push long enough for that figure
    // to reach the tight budget, then a truncated OP_PUSHDATA4 (`4e 6c`: one
    // byte where four frame the length). The two programs must take the
    // appended locking length from the bytes they hold, so they charge one
    // figure and reach one verdict for this tail as for a complete locking
    // script (#1823).
    const OP_10: u8 = 0x5a;
    const OP_CHECKMULTISIG: u8 = 0xae;
    let unlocking = [OP_10, OP_0, OP_16, OP_0, OP_0, OP_0, OP_CHECKMULTISIG];
    let mut locking = vec![OP_PUSHDATA2, 0x90, 0x01];
    locking.extend(std::iter::repeat_n(0x42u8, 400));
    locking.extend([OP_PUSHDATA4, 0x6c]);
    agree(
        "truncated pushdata4 tail in the appended locking script",
        &unlocking,
        &locking,
    );
}

#[test]
fn an_empty_script_agrees() {
    agree("both empty", &[], &[]);
    agree("empty locking", &[OP_1], &[]);
    agree("empty unlocking", &[], &[OP_1]);
}

#[test]
fn code_separators_at_each_position_agree() {
    // First, middle and last position in the locking script, with a push on
    // each side so the scriptCode offset is exercised by a signature check.
    agree("codesep first", &[OP_1], &[OP_CODESEPARATOR, OP_DROP, OP_1]);
    agree(
        "codesep middle",
        &[OP_1],
        &[OP_DUP, OP_CODESEPARATOR, OP_DROP, OP_1],
    );
    agree("codesep last", &[OP_1], &[OP_DROP, OP_1, OP_CODESEPARATOR]);
    agree(
        "two codeseps",
        &[OP_1],
        &[OP_CODESEPARATOR, OP_DUP, OP_CODESEPARATOR, OP_DROP, OP_1],
    );
    // A code separator in the unlocking script too (its offset resets on the
    // switch to the locking script).
    agree(
        "codesep in unlocking",
        &[OP_1, OP_CODESEPARATOR],
        &[OP_DROP, OP_1],
    );
    // A failure inside the unlocking script after its code separator: the
    // scriptCode is compared in the unlocking context with the offset set.
    agree(
        "codesep in unlocking then a failure",
        &[OP_1, OP_CODESEPARATOR, OP_DROP, OP_DROP],
        &[OP_1],
    );
    agree(
        "codesep in unlocking, failing there",
        &[OP_CODESEPARATOR, OP_0, OP_VERIFY],
        &[OP_1],
    );
    agree(
        "two codeseps in unlocking, failing there",
        &[
            OP_1,
            OP_CODESEPARATOR,
            OP_DUP,
            OP_CODESEPARATOR,
            OP_0,
            OP_VERIFY,
        ],
        &[OP_1],
    );
}

#[test]
fn op_return_folds_and_conditionals_agree() {
    // A top-level OP_RETURN folding the rest (design rows 7, 14).
    agree(
        "return folds rest",
        &[OP_1],
        &[OP_RETURN, 0x02, 0x99, 0x88, 0x77],
    );
    agree("return last byte", &[OP_1], &[OP_DROP, OP_1, OP_RETURN]);
    // A stray OP_ENDIF drives the lexical depth negative, so a later top-level
    // OP_RETURN is not folded (#634).
    agree(
        "stray endif then return",
        &[OP_1],
        &[OP_ENDIF, OP_RETURN, OP_1],
    );
    // Conditionals with executed and skipped branches, and an OP_RETURN inside
    // a conditional (the walk continues).
    agree(
        "if/else/endif",
        &[OP_1],
        &[OP_IF, OP_1, OP_ELSE, OP_0, OP_ENDIF],
    );
    agree(
        "return in conditional",
        &[OP_0],
        &[OP_IF, OP_RETURN, OP_ENDIF, OP_1],
    );
    agree(
        "nested conditionals",
        &[OP_1],
        &[OP_IF, OP_IF, OP_1, OP_ENDIF, OP_ENDIF],
    );
    // The jump's `pc` on a failing verdict: a later error names the
    // instruction count after the jump on both programs.
    agree("return leaves a false top", &[OP_1], &[OP_0, OP_RETURN]);
    agree(
        "return leaves two items",
        &[OP_1],
        &[OP_1, OP_1, OP_RETURN, 0x01],
    );
    agree(
        "unlocking top-level return",
        &[OP_1, OP_RETURN, 0x02, 0x99],
        &[OP_1],
    );
}

#[test]
fn a_return_where_the_lexical_depth_differs_from_the_executed_if_stack_agrees() {
    // A skipped OP_VERIF opens a lexical level and no IF-stack entry, so after
    // the OP_ENDIF the IF stack is empty (the OP_RETURN runs at top level and
    // jumps) while the lexical depth is 1 (the parse does not fold the rest).
    // The Bytes program's count from the return must use the lexical depth and
    // its jump hold the byte position past the commit.
    agree(
        "return at lexical depth 1",
        &[OP_0],
        &[OP_0, OP_IF, OP_VERIF, OP_ENDIF, OP_RETURN, OP_0, OP_VERIFY],
    );
    agree(
        "return at lexical depth 1, a truncated push after it",
        &[OP_0],
        &[OP_0, OP_IF, OP_VERIF, OP_ENDIF, OP_RETURN, 0x05, 0x01],
    );
    agree(
        "unlocking return at lexical depth 1",
        &[OP_0, OP_IF, OP_VERIF, OP_ENDIF, OP_RETURN, OP_0, OP_VERIFY],
        &[OP_0],
    );
    // A stray OP_ENDIF before an OP_IF: the lexical depth is 0 inside the
    // conditional while the IF stack holds one entry.
    agree(
        "stray endif then an open if then return",
        &[OP_1],
        &[OP_ENDIF, OP_0, OP_IF, OP_RETURN, OP_ENDIF, OP_1],
    );
}

/// Scripts at the interpreter's bound on its steps (#601 with #1603): each
/// instruction is counted once, after its run, whichever program runs it, so
/// the two programs count the same steps (the door compares the count beside
/// the verdict and the error). A script of one-byte instructions takes exactly
/// the bound of both programs; a push of two bytes as its last instruction
/// leaves it one step under the in-place program's bound (its bytes) and at
/// the chunk program's (its chunks); a last instruction that fails is not
/// counted by either. Here the pushes stand at the boundary.
#[test]
fn a_push_at_the_step_bound_agrees_601() {
    // Exactly the bound: every instruction one byte, a push last.
    agree("push last, exact", &[OP_1], &[OP_DROP, OP_1]);
    agree("pushes alone, exact", &[OP_1; 3], &[OP_1; 7]);
    // One under the in-place bound: a push of one byte with its length byte.
    agree("push last, one under", &[OP_1], &[OP_DROP, 0x01, 0x11]);
    agree("push first, one under", &[0x01, 0x11], &[OP_DROP, OP_1]);
    // A push of one byte that is not minimal, last: refused where the rules ask
    // a minimal push, run elsewhere.
    agree("non-minimal push last", &[OP_1], &[OP_DROP, 0x01, 0x05]);
    // A push cut short, last: it fails at the boundary in every mode.
    agree("truncated push last", &[OP_1], &[OP_DROP, 0x02, 0x11]);
    // An empty locking script: the unlocking script's last push is the last
    // step of the run.
    agree("empty locking script", &[OP_1, OP_1], &[]);
}

/// [`a_push_at_the_step_bound_agrees_601`]'s count with the flow opcodes at the
/// boundary: a conditional closed by the last instruction, a branch not taken
/// whose instructions are still each a step, a top-level `OP_RETURN` as the
/// last byte, a stray `OP_ENDIF` that fails as the last instruction, and an
/// unlocking script that ends with a conditional open, refused before any
/// step of the locking script.
#[test]
fn a_flow_opcode_at_the_step_bound_agrees_601() {
    agree("endif last, exact", &[OP_1], &[OP_IF, OP_1, OP_ENDIF]);
    agree(
        "else branch not taken, exact",
        &[OP_0],
        &[OP_IF, OP_0, OP_ELSE, OP_1, OP_ENDIF],
    );
    agree(
        "a push skipped, one under",
        &[OP_0],
        &[OP_IF, 0x02, 0xaa, 0xbb, OP_ENDIF, OP_1],
    );
    agree("return last byte, exact", &[OP_1], &[OP_1, OP_RETURN]);
    agree("stray endif last", &[OP_1], &[OP_DUP, OP_ENDIF]);
    agree("verify fails last", &[OP_1], &[OP_DROP, OP_0, OP_VERIFY]);
    agree("unlocking ends open", &[OP_1, OP_IF], &[OP_1]);
}

#[test]
fn a_second_else_agrees() {
    // A second OP_ELSE in one conditional is a failure in every mode; both
    // programs refuse it at the same instruction in the same words.
    agree(
        "second else, executed branch",
        &[OP_1],
        &[OP_1, OP_IF, OP_1, OP_ELSE, OP_0, OP_ELSE, OP_1, OP_ENDIF],
    );
    agree(
        "second else, skipped branch",
        &[OP_1],
        &[OP_0, OP_IF, OP_1, OP_ELSE, OP_1, OP_ELSE, OP_0, OP_ENDIF],
    );
    agree(
        "second else inside a skipped conditional",
        &[OP_1],
        &[
            OP_0, OP_IF, OP_1, OP_IF, OP_ELSE, OP_ELSE, OP_ENDIF, OP_ENDIF, OP_1,
        ],
    );
    agree(
        "second else in the unlocking script",
        &[OP_1, OP_IF, OP_ELSE, OP_ELSE, OP_ENDIF, OP_1],
        &[OP_1],
    );
}

#[test]
fn a_push_over_the_element_budget_agrees() {
    // A push past the pre-Genesis 520-byte element bound and past the memory
    // budget in force (the one-byte budget declines every push): refused or
    // declined on both programs at the same instruction with the same figures.
    for len in [520usize, 521, 4096, 9_000] {
        let data = vec![0x5au8; len];
        agree(
            &format!("locking push of {len}"),
            &[OP_1],
            &written(vec![
                ScriptChunk::new_push(data.clone()),
                ScriptChunk::new_opcode(OP_DROP),
            ]),
        );
        agree(
            &format!("unlocking push of {len}"),
            &written(vec![ScriptChunk::new_push(data)]),
            &[OP_DROP, OP_1],
        );
    }
    // A push in a skipped branch: walked, never pushed.
    agree(
        "skipped push of 521",
        &[OP_1],
        &written(vec![
            ScriptChunk::new_opcode(OP_0),
            ScriptChunk::new_opcode(OP_IF),
            ScriptChunk::new_push(vec![0x5a; 521]),
            ScriptChunk::new_opcode(OP_ENDIF),
        ]),
    );
}

#[test]
fn the_refusals_every_mode_makes_agree() {
    agree("undefined opcode executed", &[OP_1], &[0xba, OP_1]);
    agree(
        "undefined opcode skipped",
        &[OP_1],
        &[OP_0, OP_IF, 0xba, OP_ENDIF],
    );
    agree(
        "truncated push in a skipped branch",
        &[OP_1],
        &[OP_0, OP_IF, 0x05, 0x01],
    );
    agree(
        "chronicle opcodes",
        &[OP_1, OP_1],
        &[0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0x8d, 0x8e, OP_1],
    );
    let sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];
    let mut lock = written(vec![ScriptChunk::new_push(sig.clone())]);
    lock.extend([OP_CODESEPARATOR, OP_CHECKSIG]);
    agree("non-forkid sig push before codesep", &[OP_0, OP_0], &lock);
    let mut forkid = sig;
    forkid.pop();
    forkid.push(0x41);
    let mut lock = vec![OP_CODESEPARATOR];
    lock.extend(written(vec![ScriptChunk::new_push(forkid)]));
    lock.push(OP_CHECKSIG);
    agree("forkid sig push after codesep", &[OP_0, OP_0], &lock);
}

#[test]
fn realistic_shapes_agree() {
    // A P2PKH-shaped locking script with a benign unlocking push.
    let mut p2pkh = vec![OP_DUP, 0xa9, 0x14];
    p2pkh.extend([0u8; 20]);
    p2pkh.extend([0x88, 0xac]);
    agree(
        "p2pkh shape",
        &written(vec![ScriptChunk::new_push(vec![0u8; 72])]),
        &p2pkh,
    );
    // OP_EQUAL over two equal pushes.
    agree(
        "equal",
        &written(vec![ScriptChunk::new_push(vec![7u8; 4])]),
        &[OP_DUP, OP_EQUAL],
    );
}

#[test]
fn a_script_too_long_for_the_chunk_header_budget_agrees() {
    // `full` headers fill the 32,000,000-byte budget of a caller who names none:
    // 1,000,000 of 32 bytes on 64-bit pointers, 2,000,000 of 16 on 32-bit ones.
    // One single-byte opcode more crosses it, a decline
    // at construction. Both programs must decline identically at the same
    // crossing instruction with the same figures (design row 23, #1151 kept on
    // the Bytes path). `read_in_place_agree_for_test` runs a budget of 1,000 bytes
    // among its settings, so this exercises the decline on both paths.
    let header = size_of::<ScriptChunk>();
    let full = 32_000_000 / header;
    assert_eq!(full * header, 32_000_000);
    let big = vec![OP_DROP; full + 1];
    agree("big script decline", &[OP_1], &big);
    // At the budget and one header past it: with the unlocking script's one
    // header, `full` headers fill the budget exactly and one more crosses it.
    agree(
        "exactly the header budget",
        &[OP_1],
        &vec![OP_DROP; full - 1],
    );
    agree("one header over the budget", &[OP_1], &vec![OP_DROP; full]);
    // Which side declines (the agreement above compares the two programs, not
    // the figure): one header over, a decline at construction; at the figure
    // the headers fit and the push of `OP_1`, 33 bytes, is declined.
    let over = header_spend(&vec![OP_DROP; full]).validate().unwrap_err();
    assert_eq!(
        over.resource_limit
            .map(|l| (l.resource, l.limit, l.attempted)),
        Some((
            ScriptResource::ElementSize,
            32_000_000,
            32_000_000 + header as u64
        ))
    );
    let at = header_spend(&vec![OP_DROP; full - 1])
        .validate()
        .unwrap_err();
    assert_eq!(
        at.resource_limit
            .map(|l| (l.resource, l.limit, l.attempted)),
        Some((ScriptResource::Stack, 32_000_000, 32_000_033))
    );
}

/// A default-mode spend of `locking` by `OP_1` with no budget set, built
/// through the public `Spend::new` (the program the build selects).
fn header_spend(locking: &[u8]) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(locking).expect("locking"),
        transaction_version: 2,
        other_inputs: Vec::new(),
        outputs: vec![TxOutput {
            satoshis: 900,
            script: vec![OP_1],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(&[OP_1]).expect("unlocking"),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

#[test]
fn a_sample_of_the_conformance_corpus_agrees() {
    // When the corpus is present, run the script bytes of a sample of its
    // vectors through both programs. The whole corpus already runs feature-on
    // through `conformance_scripts`; this is a direct in-process cross-check.
    // A corpus that is named but holds no readable sample is a failure, never a
    // pass on nothing.
    let Ok(dir) = std::env::var("BSV_CONFORMANCE_DIR") else {
        eprintln!("SKIP: conformance corpus not present (set BSV_CONFORMANCE_DIR)");
        return;
    };
    let path = std::path::Path::new(&dir).join("vectors/sdk/scripts/evaluation.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "BSV_CONFORMANCE_DIR is set but {} is unreadable: {e}",
            path.display()
        )
    });
    let json: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()));
    let vectors = json
        .get("vectors")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("{} has no vectors array", path.display()));
    let mut checked = 0usize;
    for (i, vector) in vectors.iter().enumerate() {
        // Sample every 37th vector to keep the direct differential bounded; the
        // full corpus runs feature-on in `conformance_scripts`.
        if !i.is_multiple_of(37) {
            continue;
        }
        let input = vector.get("input");
        let unlocking = input
            .and_then(|i| i.get("script_sig_hex"))
            .and_then(|v| v.as_str());
        let locking = input
            .and_then(|i| i.get("script_pubkey_hex"))
            .and_then(|v| v.as_str());
        if let (Some(u), Some(l)) = (unlocking, locking) {
            let (Ok(u), Ok(l)) = (hex(u), hex(l)) else {
                panic!("corpus vector {i}: a script is not hex");
            };
            agree(&format!("corpus vector {i}"), &u, &l);
            checked += 1;
        }
    }
    assert!(
        checked >= 50,
        "the corpus was present but only {checked} sampled vectors carry both scripts"
    );
    eprintln!("checked {checked} sampled corpus vectors");
}

fn hex(s: &str) -> Result<Vec<u8>, ()> {
    if !s.len().is_multiple_of(2) {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}

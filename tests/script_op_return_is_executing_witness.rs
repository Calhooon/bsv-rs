//! The `OP_RETURN` term of the node's instruction-execution rule, for a coin
//! created after Genesis.
//!
//! The node decides whether an instruction executes by `fExec =
//! conditionals.is_active() && (!nonTopLevelReturnAfterGenesis || opcode ==
//! OP_RETURN)` (bitcoin-sv v1.2.3 `6504a3af` `src/script/interpreter.cpp:459`,
//! `:856-871`). This crate carries the `|| opcode == OP_RETURN` term in
//! `is_executing` (`src/script/spend/step.rs`), so its verdict is the node's.
//!
//! Each case carries the compiled specification's verdict (`bsv-script-lean`,
//! `bsvs eval`, `spec@387dab35`, reference bitcoin-sv v1.2.3 `6504a3af`); the
//! test asserts this crate's verdict is the node's, on both the `Bytes` and the
//! `Chunks` program, under the block word, the standard word and the default
//! mode. Every outpoint is synthetic; the previous outputs never existed on any
//! chain.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptChunk, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

#[derive(Clone, Copy)]
enum Mode {
    Block,
    Standard,
    Default,
}

#[derive(Clone, Copy)]
enum Program {
    /// Read in place from the script's bytes (the `from_binary` door every
    /// production verifier uses).
    Bytes,
    /// Walked over a held chunk list (the hand-built / pre-parsed door).
    Chunks,
}

/// The node's recorded verdict for a case (`spec@387dab35`): `pass`, with the
/// evaluator's `SCRIPT_ERR_*` name on a refusal.
#[derive(Clone, Copy)]
struct Node {
    pass: bool,
    error: Option<&'static str>,
}
const VALID: Node = Node {
    pass: true,
    error: None,
};
const fn refused(err: &'static str) -> Node {
    Node {
        pass: false,
        error: Some(err),
    }
}

struct Case {
    what: &'static str,
    locking: &'static str,
    unlocking: &'static str,
    version: i32,
    /// The spent coin's Chronicle era: `false` after Genesis and before
    /// Chronicle, `true` after Chronicle.
    utxo_after_chronicle: bool,
    node: Node,
}

/// A coin judged under `mode` on `program`, its verdict as this crate gives it.
fn verdict(c: &Case, mode: Mode, program: Program) -> Result<bool, String> {
    let bytes_lock = LockingScript::from_hex(c.locking).unwrap();
    let locking_script = match program {
        Program::Bytes => bytes_lock,
        // `from_chunks` makes the held chunk list the script's source, so the
        // interpreter runs the `Chunks` program over it (`select_program`).
        Program::Chunks => {
            let chunks: Vec<ScriptChunk> = bytes_lock.chunks().to_vec();
            LockingScript::from_chunks(chunks)
        }
    };
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script,
        transaction_version: c.version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_hex(c.unlocking).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    match mode {
        Mode::Block => spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle)),
        Mode::Standard => spend.set_flags(ScriptFlags::standard(ProtocolEra::PostChronicle)),
        Mode::Default => {}
    }
    spend.set_utxo_after_chronicle(c.utxo_after_chronicle);
    spend.validate().map_err(|e| e.message)
}

/// The cases, each with the node's recorded verdict (`spec@387dab35`).
const CASES: &[Case] = &[
    // OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN OP_IF
    Case {
        what: "a skipped OP_VERIF, then a top-level OP_RETURN, then a stray OP_IF",
        locking: "51636a65686a63",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: VALID,
    },
    // OP_1 OP_IF OP_RETURN OP_VERNOTIF OP_ENDIF OP_RETURN OP_IF
    Case {
        what: "a skipped OP_VERNOTIF, then a top-level OP_RETURN, then a stray OP_IF",
        locking: "51636a66686a63",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: VALID,
    },
    // OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN <push 5 bytes: 1 held>
    Case {
        what: "a skipped OP_VERIF, then a top-level OP_RETURN, then a truncated push",
        locking: "51636a65686a05aa",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: VALID,
    },
    // OP_1 OP_IF OP_RETURN OP_ENDIF OP_RETURN OP_IF  (no OP_VERIF)
    Case {
        what: "a top-level OP_RETURN, then a stray OP_IF, with no OP_VERIF",
        locking: "51636a686a63",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: VALID,
    },
    // OP_0 OP_IF OP_VERIF OP_ENDIF OP_RETURN OP_NOP
    Case {
        what: "a skipped OP_VERIF before a single top-level OP_RETURN",
        locking: "006365686a61",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: VALID,
    },
    // version 2 carries the same verdict
    Case {
        what: "the stray-OP_IF shape at version 2",
        locking: "51636a65686a63",
        unlocking: "51",
        version: 2,
        utxo_after_chronicle: false,
        node: VALID,
    },
    // --- direction cases: each refused at the node (spec@387dab35) ---
    // OP_1 OP_IF OP_RETURN  (the IF never closes)
    Case {
        what: "an OP_RETURN inside an unterminated conditional",
        locking: "51636a",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: refused("SCRIPT_ERR_UNBALANCED_CONDITIONAL"),
    },
    // OP_1 OP_IF OP_RETURN OP_ENDIF OP_IF  (no second top-level OP_RETURN; a
    // trailing OP_IF the node reaches and this crate reaches, left open)
    Case {
        what: "a closing OP_ENDIF then a trailing OP_IF, no second top-level OP_RETURN",
        locking: "51636a6863",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: refused("SCRIPT_ERR_UNBALANCED_CONDITIONAL"),
    },
    // OP_1 OP_IF OP_RETURN OP_ENDIF <push 5 bytes: 1 held>  (no second top-level
    // OP_RETURN; the node and this crate reach the truncated push)
    Case {
        what: "a closing OP_ENDIF then a trailing truncated push, no second top-level OP_RETURN",
        locking: "51636a6805aa",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: false,
        node: refused("SCRIPT_ERR_BAD_OPCODE"),
    },
    // OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN OP_IF, judged for a coin
    // created after Chronicle: OP_VERIF opens a conditional there, so the
    // second OP_RETURN is not top-level and the stray OP_IF leaves one open.
    Case {
        what: "the stray-OP_IF shape refused for a post-Chronicle coin",
        locking: "51636a65686a63",
        unlocking: "51",
        version: 1,
        utxo_after_chronicle: true,
        node: refused("SCRIPT_ERR_UNBALANCED_CONDITIONAL"),
    },
];

/// Every case is judged as the node judges it, on both programs and in every
/// mode: a node-valid case is `Ok(true)` here, a node-refused case an `Err`.
#[test]
fn every_case_is_judged_as_the_node_judges_it() {
    for program in [Program::Bytes, Program::Chunks] {
        for mode in [Mode::Block, Mode::Standard, Mode::Default] {
            for c in CASES {
                let got = verdict(c, mode, program);
                if c.node.pass {
                    assert_eq!(got, Ok(true), "{} (node: valid, spec@387dab35)", c.what);
                } else {
                    assert!(
                        got.is_err(),
                        "{} (node: {}, spec@387dab35) — this crate returned {got:?}",
                        c.what,
                        c.node.error.unwrap_or("refused")
                    );
                }
            }
        }
    }
}

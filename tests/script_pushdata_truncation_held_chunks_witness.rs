//! A truncated `OP_PUSHDATA1`/`OP_PUSHDATA2`/`OP_PUSHDATA4` on the held-chunks
//! construction path must be refused, as the node refuses it.
//!
//! The truncated push is reached on the held-chunks arm of the spend's
//! construction charge: a `Script` built from wire bytes whose chunk cache is
//! filled by any chunk accessor before the spend is constructed (`from_hex(..)`
//! then `.chunks()` / `.is_p2pkh()` / `.len()` / `.to_asm()` / ...), or a
//! `Script` built by `from_chunks` carrying an `OP_PUSHDATA1/2/4` chunk with
//! `data: None`. The crate refuses such a script with the node's
//! `SCRIPT_ERR_BAD_OPCODE` (or `SCRIPT_ERR_SIG_PUSHONLY` where the truncated
//! push is in the scriptSig and the push-only rule reaches it first).
//!
//! Each row's verdict is the compiled specification's (bsv-script-lean, bsvs
//! eval, `spec@387dab35`, reference bitcoin-sv v1.2.3 `6504a3af`), judged
//! through `forge-oracle check_script` and recorded in
//! `tests/vectors/script_pushdata_truncation_held_chunks.json`. Each row is
//! judged under the block (consensus) word of post-genesis and post-chronicle;
//! the crate gives the judge's verdict (`valid=false`) on both.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptChunk, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

#[derive(serde::Deserialize)]
struct Row {
    name: String,
    construction: String,
    #[serde(default)]
    locking: String,
    #[serde(default)]
    locking_ops: Vec<u8>,
    unlocking: String,
    valid: bool,
}

#[derive(serde::Deserialize)]
struct Vectors {
    rows: Vec<Row>,
}

/// Builds the (locking, unlocking) pair for the row's construction, forcing the
/// held-chunks arm the way the construction names.
fn pair(row: &Row) -> (LockingScript, UnlockingScript) {
    match row.construction.as_str() {
        "preparsed_lock" => {
            let l = LockingScript::from_hex(&row.locking).unwrap();
            let _ = l.chunks(); // fill the chunk cache, keep the raw bytes
            let u = UnlockingScript::from_hex(&row.unlocking).unwrap();
            (l, u)
        }
        "preparsed_unlock" => {
            let l = LockingScript::from_hex(&row.locking).unwrap();
            let u = UnlockingScript::from_hex(&row.unlocking).unwrap();
            let _ = u.chunks(); // fill the unlock's chunk cache
            (l, u)
        }
        "from_chunks_lock" => {
            let chunks = row
                .locking_ops
                .iter()
                .map(|&op| ScriptChunk::new_opcode(op))
                .collect();
            let l = LockingScript::from_chunks(chunks);
            let u = UnlockingScript::from_hex(&row.unlocking).unwrap();
            (l, u)
        }
        other => panic!("unknown construction {other:?}"),
    }
}

fn verdict(
    locking: &LockingScript,
    unlocking: &UnlockingScript,
    flags: ScriptFlags,
) -> Result<bool, String> {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: locking.clone(),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking.clone(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    spend.set_flags(flags);
    spend.validate().map_err(|e| e.message)
}

#[test]
fn a_truncated_pushdata_on_the_held_chunks_path_is_refused_as_the_node_refuses_it() {
    let text = include_str!("vectors/script_pushdata_truncation_held_chunks.json");
    let vectors: Vectors = serde_json::from_str(text).unwrap();
    assert!(!vectors.rows.is_empty(), "the vector is empty");
    for row in &vectors.rows {
        let (locking, unlocking) = pair(row);
        for (word, flags) in [
            (
                "block-post-genesis",
                ScriptFlags::block(ProtocolEra::PostGenesis),
            ),
            (
                "block-post-chronicle",
                ScriptFlags::block(ProtocolEra::PostChronicle),
            ),
        ] {
            let got = verdict(&locking, &unlocking, flags);
            assert_eq!(
                got.is_ok(),
                row.valid,
                "row {} ({word}): the specification says valid={}, this crate gave {got:?}",
                row.name,
                row.valid,
            );
        }
    }
}

//! `Spend::new` takes `input_index` as a free parameter, so a `Spend` returns
//! a verdict for any index a caller supplies — an index at or past the
//! transaction's own inputs included. A FORKID-scope `CHECKSIG` at such an
//! index resolves to the out-of-range sentinel both dispatch branches return;
//! this pins that verdict over the public constructor at versions 1 and 2.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};

// A P2PK lock (`<33-byte key> OP_CHECKSIG`) over the generator point — a valid
// on-curve compressed key — and a minimal, low-S DER signature carrying the
// hash-type byte 0x41 (ALL | FORKID). The dummy signature need not verify.
const PUBKEY_HEX: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const LOCK_HEX: &str = "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac";
// push 9 bytes: 30 06 02 01 01 02 01 01 41
const UNLOCK_HEX: &str = "09300602010102010141";

fn spend_at(input_index: usize, version: i32) -> Spend {
    assert_eq!(PUBKEY_HEX.len(), 66);
    Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_hex(LOCK_HEX).unwrap(),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index,
        unlocking_script: UnlockingScript::from_hex(UNLOCK_HEX).unwrap(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

#[test]
fn spend_new_judges_every_input_index_as_a_verdict() {
    // This `Spend` builds a one-input transaction (index 0), so index 5 is
    // past it. A FORKID CHECKSIG at that index still yields a verdict.
    for version in [1, 2] {
        let result = spend_at(5, version).validate();
        // It returned a verdict. The `CHECKSIG` verifies the signature against the
        // sentinel `SIGHASH_ONE`; the dummy signature fails it, so the stack top is false.
        match result {
            Ok(valid) => assert!(!valid, "version {version}: unexpectedly valid"),
            Err(e) => {
                assert!(!e.is_resource_limit(), "version {version}: {e}");
                assert_eq!(
                    e.message, "The top stack element must be truthy after script evaluation.",
                    "version {version}",
                );
            }
        }
    }
}

#[test]
fn spend_new_at_an_in_range_index_is_unchanged() {
    // Index 0 names the one input; the FORKID digest is a real BIP-143 hash,
    // the dummy signature does not verify, so the script fails the same way.
    for version in [1, 2] {
        let result = spend_at(0, version).validate();
        match result {
            Ok(valid) => assert!(!valid, "version {version}"),
            Err(e) => {
                assert!(!e.is_resource_limit(), "version {version}: {e}");
                assert_eq!(
                    e.message, "The top stack element must be truthy after script evaluation.",
                    "version {version}",
                );
            }
        }
    }
}

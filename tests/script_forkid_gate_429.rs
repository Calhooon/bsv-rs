//! #429, turned over: the default refuses a signature without `SIGHASH_FORKID`,
//! whichever digest it signs, in the words of the flag words, as the
//! reference's default does since ts-stack@21972f250 (`Spend.ts:604-614` at
//! ts-stack@9bb8cd069); an explicit word keeps the node's mandatory check. The
//! recording is the #417 recorder's `--forkid-gate` run at ts-stack@9bb8cd069;
//! ts-sdk@9e3ede6b's, which accepted, is kept as the older reference's.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::script::{LockingScript, ScriptFlags, Spend, SpendParams, UnlockingScript};
use serde::Deserialize;

#[derive(Deserialize)]
struct Recording {
    reference: String,
    node: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    name: String,
    version: i32,
    mode: String,
    scope: u32,
    unlock: String,
    lock: String,
    signed_digest: String,
    original_digest: String,
    bip143_digest: String,
    valid: Option<bool>,
    error: Option<String>,
}

fn recording() -> Recording {
    let r: Recording =
        serde_json::from_str(include_str!("vectors/script_forkid_gate_429.json")).unwrap();
    assert_eq!(
        r.reference,
        "ts-stack@9bb8cd0691d0c5037d1e3030f0febbeb2b252fb8"
    );
    assert_eq!(r.node, "v22.18.0");
    assert_eq!(r.cases.len(), 12);
    r
}

fn spend(c: &Case) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_hex(&c.lock).unwrap(),
        transaction_version: c.version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_hex(&c.unlock).unwrap(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

const REFUSAL: &str = "The signature must use SIGHASH_FORKID.";

/// The default refuses the case before its signature is verified, over
/// either digest, as the reference's head does.
fn default_case(version: i32, digest: &str) {
    let r = recording();
    let c = r
        .cases
        .iter()
        .find(|c| c.version == version && c.mode == "default" && c.signed_digest == digest)
        .unwrap();
    assert_eq!(c.scope, 0x01);
    assert_ne!(c.original_digest, c.bip143_digest);
    assert_eq!(c.valid, None, "{}", c.name);
    let error = spend(c).validate().unwrap_err();
    assert!(!error.is_resource_limit());
    assert_eq!(error.message, REFUSAL, "{}", c.name);
    assert_eq!(
        error.to_string().lines().next(),
        c.error.as_deref(),
        "{}",
        c.name
    );
}

#[test]
fn issue_429_default_version_1_refuses_no_forkid_over_the_original_digest() {
    default_case(1, "original");
}

#[test]
fn issue_429_default_version_1_refuses_no_forkid_over_the_bip143_digest() {
    default_case(1, "bip143");
}

#[test]
fn issue_429_default_version_2_refuses_no_forkid_over_either_digest() {
    default_case(2, "original");
    default_case(2, "bip143");
}

#[test]
fn issue_429_a_word_requires_forkid_in_both_versions_even_without_explicit_strictenc() {
    for c in recording().cases.iter().filter(|c| c.mode != "default") {
        let mut s = spend(c);
        let mut word =
            ScriptFlags::GENESIS | ScriptFlags::UTXO_AFTER_GENESIS | ScriptFlags::SIGHASH_FORKID;
        if c.mode == "forkid-strict-word" {
            word |= ScriptFlags::STRICTENC;
        }
        assert_eq!(
            c.error.as_deref(),
            Some("Script evaluation error: The signature must use SIGHASH_FORKID."),
            "{}",
            c.name
        );
        s.set_flags(word);
        let error = s.validate().unwrap_err();
        assert!(!error.is_resource_limit());
        assert_eq!(error.message, REFUSAL, "{}", c.name);
    }
}

/// The older reference, ts-sdk@9e3ede6b, accepted a signature without the
/// bit over the original digest in its default and under a word without
/// STRICTENC; the head refuses every case it accepted.
#[test]
fn issue_429_the_reference_head_refuses_what_the_older_sdk_pin_accepted() {
    let sdk: Recording =
        serde_json::from_str(include_str!("vectors/script_forkid_gate_429_ts_sdk.json")).unwrap();
    assert_eq!(
        sdk.reference,
        "ts-sdk@9e3ede6b6302480005259ca36cbc73d9b6509d53"
    );
    assert_eq!(sdk.node, "v22.18.0");
    assert_eq!(sdk.cases.len(), 12);
    let mut accepted = 0;
    for (head, sdk) in recording().cases.iter().zip(&sdk.cases) {
        assert_eq!(head.name, sdk.name);
        assert_eq!(head.unlock, sdk.unlock);
        assert_eq!(head.valid, None, "{}", head.name);
        if sdk.valid == Some(true) {
            accepted += 1;
            assert_eq!(head.signed_digest, "original", "{}", head.name);
            assert_ne!(head.mode, "forkid-strict-word", "{}", head.name);
        }
    }
    assert_eq!(accepted, 2);
}

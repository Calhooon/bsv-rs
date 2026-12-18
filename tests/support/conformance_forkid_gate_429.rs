//! #429: re-judge every former missing-FORKID mismatch, plus #417's
//! low-S and undefined-type rows and #397's empty-word Chronicle row, against
//! the reference's default recorded at ts-stack@9bb8cd069, which refuses a
//! signature without `SIGHASH_FORKID` as this crate's default does.

use super::{corpus_dir, load_json, run_node_script, s, validate_tx_input};
use bsv_rs::script::{ScriptFlags, ScriptFlagsError};
use bsv_rs::transaction::Transaction;
use serde_json::Value;

fn run(input: &Value) -> Result<bool, String> {
    if s(input, "fixture_type") == "node-script" {
        return run_node_script(input);
    }
    let tx = Transaction::from_hex(s(input, "tx_hex")).unwrap();
    let prevouts = input["prevouts"].as_array().unwrap();
    for (vin, txin) in tx.inputs().iter().enumerate() {
        let prevout = prevouts
            .iter()
            .find(|p| {
                txin.source_txid.is_some_and(|t| t == s(p, "txid"))
                    && p["vout"].as_u64() == Some(u64::from(txin.source_output_index))
            })
            .unwrap();
        validate_tx_input(&tx, vin, prevout)?;
    }
    Ok(true)
}

/// The rows refused in both whose words differ: the reference's hash-type
/// words against this crate's DER wrapper at version 1.
const HASH_TYPE_WORDS: [&str; 7] = [
    "node.script.bitcoin-sv.1435",
    "node.script.bitcoin-sv.1437",
    "node.script.bitcoin-sv.1441",
    "node.script.teranode.1386",
    "node.script.teranode.1388",
    "node.script.teranode.1392",
    "node.tx-valid.shared.0023",
];

#[test]
fn issue_429_former_forkid_mismatches_and_empty_word_rows_match_recorded_defaults() {
    let Some(dir) = corpus_dir() else { return };
    let corpus = load_json(&dir.join("vectors/sdk/scripts/evaluation.json"));
    let recording: Value =
        serde_json::from_str(include_str!("../vectors/script_forkid_census_429.json")).unwrap();
    assert_eq!(
        s(&recording, "reference"),
        "ts-stack@9bb8cd0691d0c5037d1e3030f0febbeb2b252fb8"
    );
    assert_eq!(s(&recording, "node"), "v22.18.0");
    let cases = recording["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 66);
    for case in cases {
        let id = s(case, "id");
        let vector = corpus["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| s(v, "id") == id)
            .unwrap();
        let want = match case["default"]["valid"].as_bool() {
            Some(valid) => Ok(valid),
            None => Err(s(&case["default"], "error")
                .strip_prefix("Script evaluation error: ")
                .unwrap()
                .to_owned()),
        };
        let got = run(&vector["input"]);
        if HASH_TYPE_WORDS.contains(&id) {
            // Refused in both; the reference's hash-type words, rethrown out
            // of its DER wrapper since ts-stack@21972f250 (Spend.ts:641 at
            // ts-stack@9bb8cd069), where this crate's version-1 default keeps
            // the wrapper's (docs/DIVERGENCES.md, #417).
            assert!(
                want.as_ref()
                    .is_err_and(|w| w.starts_with("The signature hash type is invalid")),
                "{id}: {want:?}"
            );
            assert_eq!(
                got,
                Err("The signature format is invalid.".to_owned()),
                "{id}"
            );
        } else {
            assert_eq!(got, want, "{id}: default verdict and words");
        }
        for word in case["words"].as_array().unwrap() {
            let flags = ScriptFlags::from_names(
                word["flags"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|f| f.as_str().unwrap()),
            )
            .unwrap();
            // These reference words all lack FORKID. Rust refuses them before
            // execution, independently of the reference's recorded verdict.
            assert!(!flags.contains(ScriptFlags::SIGHASH_FORKID), "{id}");
            assert_eq!(
                flags.check(),
                Err(ScriptFlagsError::NotApplicable(
                    "SIGHASH_FORKID is not set: a word without it is not implemented by this interpreter (it requires SIGHASH_FORKID, GENESIS and UTXO_AFTER_GENESIS)"
                )),
                "{id}: {flags:?} verdict and words"
            );
        }
    }
}

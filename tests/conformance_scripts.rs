//! Cross-language conformance vectors: script evaluation, sighash, whole-tx.
//!
//! Reads the shared conformance corpus maintained in the `ts-stack` repository
//! (`conformance/vectors/sdk/scripts/evaluation.json` plus the script-domain
//! regression files) and drives the bsv-rs `Spend` interpreter, sighash
//! builder, and `Script` API against the pinned consensus data.
//!
//! Corpus location: `$BSV_CONFORMANCE_DIR`, defaulting to
//! `../ts-stack/conformance` relative to the crate root. If the corpus is not
//! present the tests SKIP (print + pass) so CI without the sibling checkout
//! stays green. When the corpus IS present, every vector is either executed
//! or counted against an enumerated `unsupported` allowlist with a reason —
//! never silently dropped. Per-class unsupported counts and the total vector
//! count are pinned so corpus or harness drift is detected.
//!
//! IMPORTANT CONTEXT — why an unsupported allowlist exists at all:
//! this census runs bsv-rs's `Spend` interpreter in the ts-sdk *default*
//! evaluation mode (no flag word passed). That mode enforces, for transaction
//! version <= 1, MINIMALDATA (minimal pushes + minimally-encoded numbers),
//! `LOW_S`, NULLDUMMY, CLEANSTACK and SIGPUSHONLY (push-only unlocking scripts,
//! #816), and at every version strict DER/pubkey encodings and a signature
//! with `SIGHASH_FORKID` (as the reference's default since `ts-stack@21972f250`);
//! it has no NULLFAIL, MINIMALIF or
//! `DISCOURAGE_UPGRADABLE_NOPS` rule; and it runs the post-genesis BSV opcode
//! set (`OP_MUL/OP_CAT/OP_LSHIFT`... enabled; a second `OP_ELSE`, an undefined
//! opcode executed and a truncated push reached are failures; no pre-genesis
//! size/count limits; no P2SH redeem-script evaluation;
//! `OP_CHECKLOCKTIMEVERIFY/OP_CHECKSEQUENCEVERIFY` are NOPs), with the Chronicle
//! opcodes (`OP_2MUL`, `OP_2DIV`, `OP_VER`, `OP_VERIF`, `OP_VERNOTIF`, 0xb3-0xb7) taken
//! from each fixture's `UTXO_AFTER_CHRONICLE` flag (`set_utxo_after_chronicle`,
//! 0.3.27). The node fixtures, in contrast, are parameterized by node verify
//! flags (P2SH, STRICTENC, `UTXO_AFTER_GENESIS`, ...). Since 0.3.26
//! `Spend::set_flags(ScriptFlags::from_names(..))` can express a node word
//! (the rules above become the word's, with NULLFAIL, MINIMALIF and
//! `DISCOURAGE_UPGRADABLE_NOPS`); the node's own fixtures are driven through
//! the era words by `tests/conformance_node_words_1059.rs` (#1059), read in
//! place from a bitcoin-sv checkout. Here, in the default mode, vectors whose
//! expected outcome depends on a flag configuration the default mode cannot
//! express are counted per-class below, with the class totals pinned.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/conformance_script_allowlist.rs"]
mod conformance_script_allowlist;
use conformance_script_allowlist::{
    classify_chronicle_hash_type, EVALUATION_UNSUPPORTED_PINS, FORKID_REQUIRED,
};
#[path = "support/conformance_signature_words_417.rs"]
mod conformance_signature_words_417;
use conformance_signature_words_417::classify_signature_words_417;
#[path = "support/conformance_door_855.rs"]
mod conformance_door_855;
#[path = "support/conformance_forkid_gate_429.rs"]
mod conformance_forkid_gate_429;

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

use bsv_rs::primitives::bsv::sighash::{parse_transaction, SighashCache, TxOutput};
use bsv_rs::primitives::sha256d;
use bsv_rs::script::{op, LockingScript, Script, ScriptChunk, Spend, SpendParams, UnlockingScript};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};

// ============================================================================
// Corpus location (shared convention with conformance_beef.rs)
// ============================================================================

#[path = "support/conformance_pin.rs"]
mod conformance_pin;

/// Locates the conformance corpus, or returns None (SKIP) if absent.
fn corpus_dir() -> Option<PathBuf> {
    let dir = match std::env::var("BSV_CONFORMANCE_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ts-stack/conformance"),
    };
    if dir.join("META.json").is_file() {
        // A corpus other than the one CI pins is refused in one line, never counted.
        conformance_pin::require(&dir);
        Some(dir)
    } else {
        eprintln!(
            "SKIP: conformance corpus not found at {} (set BSV_CONFORMANCE_DIR or check out \
             ts-stack next to bsv-rs); conformance tests pass vacuously",
            dir.display()
        );
        None
    }
}

fn load_json(path: &PathBuf) -> Value {
    let data = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    serde_json::from_str(&data)
        .unwrap_or_else(|e| panic!("failed to parse {}: {}", path.display(), e))
}

// ============================================================================
// Small JSON helpers
// ============================================================================

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn n(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn b(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn from_hex(hex: &str) -> Vec<u8> {
    bsv_rs::primitives::from_hex(hex).unwrap_or_else(|e| panic!("bad hex '{hex}': {e}"))
}

fn to_hex(bytes: &[u8]) -> String {
    bsv_rs::primitives::to_hex(bytes)
}

// ============================================================================
// Result accounting
// ============================================================================

#[derive(Default)]
struct Summary {
    run: usize,
    passed: usize,
    /// class -> (reason, vector ids)
    unsupported: BTreeMap<&'static str, Vec<String>>,
    skipped: Vec<String>,
    known_failures_hit: Vec<String>,
    /// Unexplained mismatches — these FAIL the test.
    failures: Vec<String>,
    /// Vector ids whose execution PANICKED inside bsv-rs (robustness bugs:
    /// the SDK should return Err, never panic, on malformed input). Panics
    /// are converted to "spend invalid" for conformance comparison (the TS
    /// SDK throws→invalid on the same inputs) but tracked and pinned here so
    /// the robustness gap stays visible.
    panics: Vec<String>,
}

impl Summary {
    fn unsupported_total(&self) -> usize {
        self.unsupported.values().map(Vec::len).sum()
    }

    fn print(&self, name: &str) {
        println!("=== {name} summary ===");
        println!(
            "total={} run={} passed={} unsupported={} skipped={} known_failures={} failures={} panics={}",
            self.run + self.unsupported_total() + self.skipped.len(),
            self.run,
            self.passed,
            self.unsupported_total(),
            self.skipped.len(),
            self.known_failures_hit.len(),
            self.failures.len(),
            self.panics.len()
        );
        for (class, ids) in &self.unsupported {
            println!("  unsupported[{}] = {}", class, ids.len());
        }
        for f in &self.known_failures_hit {
            println!("  KNOWN FAILURE (SDK divergence, tracked): {f}");
        }
        if !self.panics.is_empty() {
            println!(
                "  PANICS (bsv-rs robustness bugs — SDK panicked instead of Err): {} vectors, e.g. {:?}",
                self.panics.len(),
                &self.panics[..self.panics.len().min(5)]
            );
        }
        for f in self.failures.iter().take(25) {
            println!("  FAILURE: {f}");
        }
    }
}

/// Runs `f`, converting a panic inside bsv-rs into `None` (recorded by the
/// caller). The panic hook is silenced by the callers around bulk loops.
fn catch<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// Silences the panic hook for the duration of a bulk vector loop (thousands
/// of malformed-input panics would otherwise flood the output). Returns the
/// previous hook, which the caller MUST restore before asserting.
fn silence_panics() -> Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Sync + Send> {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    prev
}

// ============================================================================
// sdk.scripts.evaluation — node-script fixtures
// ============================================================================

/// Builds the crediting transaction exactly like the TS conformance runner
/// (`buildCreditingTransaction`): version 1, one coinbase-style input
/// (zero txid, vout 0xffffffff, unlocking script `OP_0` `OP_0`, sequence
/// 0xffffffff), one output carrying the locking script and amount, locktime 0.
fn crediting_txid(locking_script: &LockingScript, amount: u64) -> [u8; 32] {
    let mut input = TransactionInput::new(
        "0000000000000000000000000000000000000000000000000000000000000000"
            .parse()
            .unwrap(),
        0xffff_ffff,
    );
    input.unlocking_script = Some(UnlockingScript::from_chunks(vec![
        ScriptChunk {
            op: op::OP_0,
            data: None,
        },
        ScriptChunk {
            op: op::OP_0,
            data: None,
        },
    ]));
    input.sequence = 0xffff_ffff;
    let output = TransactionOutput {
        satoshis: Some(amount),
        locking_script: locking_script.clone(),
        change: false,
    };
    Transaction::with_params(1, vec![input], vec![output], 0).hash()
}

/// Executes one node-script fixture through the bsv-rs Spend interpreter,
/// mirroring the TS runner's spending-transaction context.
///
/// Returns `Ok(valid)` or `Err(message)` — a rejection with the interpreter's
/// error message, used for precise attribution when classifying mismatches
/// (the TS runner treats evaluation exceptions as `valid=false`).
fn run_node_script(input: &Value) -> Result<bool, String> {
    let locking = LockingScript::from_hex(s(input, "script_pubkey_hex"))
        .map_err(|e| format!("locking script parse: {e}"))?;
    let sig_hex = s(input, "script_sig_hex");
    let unlocking = if sig_hex.is_empty() {
        UnlockingScript::new()
    } else {
        UnlockingScript::from_hex(sig_hex).map_err(|e| format!("unlocking script parse: {e}"))?
    };
    let amount = n(input, "amount_satoshis") as u64;
    let source_txid = crediting_txid(&locking, amount);

    let mut spend = Spend::new(SpendParams {
        source_txid,
        source_output_index: 0,
        source_satoshis: amount,
        locking_script: locking,
        transaction_version: n(input, "tx_version") as i32,
        other_inputs: vec![],
        outputs: vec![TxOutput {
            satoshis: amount,
            script: vec![],
        }],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    // The fixture's UTXO era for the Chronicle opcodes (0.3.27): the one flag of
    // the node word the default mode can take without the word.
    let after_chronicle = input["flags"]
        .as_array()
        .is_some_and(|a| a.iter().any(|f| f.as_str() == Some("UTXO_AFTER_CHRONICLE")));
    spend.set_utxo_after_chronicle(after_chronicle);
    spend.validate().map_err(|e| e.message)
}

/// Enumerated unsupported classes for node-script/node-transaction fixtures.
///
/// A mismatch (bsv-rs result != expected) is only tolerated when it is
/// attributable to a verify-flag capability the default mode (no word) cannot
/// express. Anything else is a hard failure (or a pinned `KNOWN_FAILURE`).
///
/// got=true / expected=false → bsv-rs is missing a flag-ON enforcement:
///   classified via the fixture's expected node result code.
/// got=false / expected=true → bsv-rs enforces an always-ON restriction that
///   the fixture's flag set turns off:
///   classified via the absence of the corresponding flag.
fn classify_node_mismatch(ctx: &MismatchContext<'_>) -> Option<&'static str> {
    let has = |f: &str| ctx.flags.iter().any(|x| x == f);
    if ctx.expected_valid {
        // bsv-rs rejected a spend the node fixture accepts: attribute via the
        // interpreter's own error message — an always-ON bsv-rs restriction
        // that the fixture's flag set disables.
        let msg = ctx.error_message;
        if has("P2SH") && ctx.locking_is_p2sh {
            // Fixture validity depends on evaluating the redeem script (e.g.
            // P2SH + CLEANSTACK, where the node checks the stack AFTER the
            // redeem evaluation); bsv-rs treats P2SH as a plain hash puzzle.
            return Some("no P2SH redeem-script evaluation in bsv-rs (post-genesis rules)");
        }
        if msg == "The signature must use SIGHASH_FORKID." && !has("SIGHASH_FORKID") {
            // The default mode refuses a signature without the bit, as the
            // reference's default does since ts-stack@21972f250 and the node
            // in every block past the fork; every supported word requires
            // the bit too, so a fixture of a word without it is no word here.
            return Some(FORKID_REQUIRED);
        }
        if msg.starts_with("Invalid opcode") && has("UTXO_AFTER_GENESIS") {
            // Post-genesis, OP_VERIF/OP_VERNOTIF in an UNEXECUTED branch are
            // tolerated; bsv-rs implements the pre-genesis/default rule that
            // rejects them anywhere.
            return Some(
                "flag-dependent opcode set (pre-genesis/Chronicle) not expressible in bsv-rs",
            );
        }
        if msg.contains("OP_ELSE may only be used once") && !has("UTXO_AFTER_GENESIS") {
            // Pre-Genesis, a second OP_ELSE inverts the branch again; the node
            // refuses it after Genesis (conditional_tracker.cpp:51-55), which is
            // the only UTXO era bsv-rs runs (0.3.27).
            return Some(
                "pre-genesis multiple OP_ELSE (bsv-rs runs the post-genesis single-ELSE rule)",
            );
        }
        if msg.contains("can only contain push operations") && !has("SIGPUSHONLY") {
            // version <= 1 alone since #816 (`Spend.ts:365-369`)
            return Some("the default mode enforces SIGPUSHONLY at version <= 1 (a word would express the fixture)");
        }
        // a non-minimal number in the reference's words since bsv-rs#397
        if (msg.contains("not minimally-encoded")
            || msg.contains("Invalid script number")
            || msg == "non-minimally encoded script number")
            && !has("MINIMALDATA")
        {
            return Some("the default mode enforces MINIMALDATA at version <= 1 (a word would express the fixture)");
        }
        if msg.contains("clean stack") && !has("CLEANSTACK") {
            return Some("the default mode enforces CLEANSTACK at version <= 1 (a word would express the fixture)");
        }
        // Since 0.3.29 the hash type's base is tested before the FORKID bit,
        // as the reference orders the two (interpreter.cpp:291-294, then
        // 305-306), so a legacy signature whose base is undefined (the node's
        // "undefined hashtype but no STRICTENC" fixtures) is refused at the
        // base test first. A legacy signature with a defined base is refused
        // at the fork-ID gate (`FORKID_REQUIRED` above); this class names the
        // undefined-type restriction, checked before it.
        if msg.starts_with("The signature's hash type (") && !has("SIGHASH_FORKID") {
            return Some(
                "the default mode enforces defined hash types (legacy fixtures without STRICTENC)",
            );
        }
        if msg.contains("low S") && !has("LOW_S") {
            return Some("the default mode enforces LOW_S at version <= 1 (a word would express the fixture)");
        }
        if msg.contains("dummy") && !has("NULLDUMMY") {
            return Some("the default mode enforces NULLDUMMY at version <= 1 (a word would express the fixture; the census runs the default mode)");
        }
        // The public-key encoding check is gated by STRICTENC alone, and the
        // DER signature check by DERSIG, in both the node and the reference, so
        // the two are attributed separately. The node runs CheckPubKeyEncoding
        // under SCRIPT_VERIFY_STRICTENC (interpreter.cpp:312-327 at v1.2.3); the
        // reference's #checkPublicKeyEncoding returns early unless
        // #shouldEnforceStrictEncoding(), whose default branch is true and whose
        // explicit branch is STRICTENC || SIGHASH_FORKID (Spend.ts:388-393,
        // 687-718 at edf6e03). So a public-key refusal whose flags lack STRICTENC
        // is the default mode's always-on strict encoding, which a STRICTENC-off
        // word would express, independent of DERSIG, which gates the signature,
        // not the key. The DER signature is gated by DERSIG (|| STRICTENC ||
        // LOW_S || SIGHASH_FORKID; #shouldEnforceDerSignatures, Spend.ts:376-385).
        let pubkey_refused = msg.contains("public key") || msg == "Public key is empty.";
        let signature_refused = msg.contains("signature format is invalid");
        if (pubkey_refused && !has("STRICTENC"))
            || (signature_refused && !has("STRICTENC") && !has("DERSIG"))
        {
            return Some("strict DER/pubkey encodings are always enforced (SIGHASH_FORKID implies STRICTENC on the reference too)");
        }
        None
    } else {
        // bsv-rs accepted a spend the node fixture rejects under these flags.
        // Attribution uses the fixture's expected node result code (and the
        // P2SH shape of the locking script, since P2SH failures surface under
        // many result codes).
        if has("P2SH") && ctx.locking_is_p2sh {
            // The fixture expects the redeem script to be evaluated; bsv-rs
            // (post-genesis rules) treats P2SH as a plain hash puzzle.
            return Some("no P2SH redeem-script evaluation in bsv-rs (post-genesis rules)");
        }
        match ctx.result_code {
            // Pre-genesis limits (script/number/push/stack/op-count sizes) —
            // bsv-rs runs BSV unlimited semantics.
            "SCRIPTNUM_OVERFLOW" | "OPERAND_SIZE" | "SCRIPT_SIZE" | "PUSH_SIZE" | "STACK_SIZE"
            | "OP_COUNT" | "PUBKEY_COUNT" | "SIG_COUNT" => {
                Some("pre-genesis limits (bsv-rs runs post-genesis/unlimited rules)")
            }
            // Opcodes valid post-genesis but rejected by the fixture's
            // pre-genesis flag set (OP_MUL, OP_CAT, OP_SPLIT, OP_INVERT, ...),
            // or Chronicle-era opcode remapping bsv-rs does not implement.
            "BAD_OPCODE" | "DISABLED_OPCODE" => {
                Some("flag-dependent opcode set (pre-genesis/Chronicle) not expressible in bsv-rs")
            }
            "INVALID_STACK_OPERATION" if has("UTXO_AFTER_CHRONICLE") => {
                Some("UTXO_AFTER_CHRONICLE opcode semantics not implemented in bsv-rs")
            }
            "DISCOURAGE_UPGRADABLE_NOPS" => {
                Some("DISCOURAGE_UPGRADABLE_NOPS is not in the default mode (only under a word)")
            }
            "MINIMALIF" => Some("MINIMALIF is not in the default mode (only under a word)"),
            "NULLFAIL" => Some("NULLFAIL is not in the default mode (only under a word)"),
            // OP_CHECKLOCKTIMEVERIFY / OP_CHECKSEQUENCEVERIFY are NOPs in
            // bsv-rs (post-genesis), so locktime fixtures cannot reject.
            "UNSATISFIED_LOCKTIME" | "NEGATIVE_LOCKTIME" => {
                Some("no CLTV/CSV enforcement in bsv-rs (post-genesis NOPs)")
            }
            // Pre-genesis: an executed OP_RETURN fails the script. bsv-rs
            // implements the post-genesis skip-to-end semantics only.
            "OP_RETURN" => {
                Some("pre-genesis OP_RETURN semantics (bsv-rs implements post-genesis skip)")
            }
            // Flag-dependent conditional structure rules a post-Genesis
            // interpreter cannot express (none in the corpus since 0.3.27,
            // which applies the post-Genesis single-ELSE rule and keeps the
            // conditional balance across a RETURN inside a conditional).
            "UNBALANCED_CONDITIONAL" => {
                Some("flag-dependent ELSE/ENDIF structure rules not expressible in bsv-rs")
            }
            // STRICTENC without SIGHASH_FORKID: a signature CARRYING the
            // FORKID bit must be rejected. The default permits that bit.
            "ILLEGAL_FORKID" => {
                Some("the default mode permits SIGHASH_FORKID (fixture forbids the bit)")
            }
            // node-transaction fixtures carry no result code; attribute via
            // flags.
            "" if has("CHECKLOCKTIMEVERIFY") || has("CHECKSEQUENCEVERIFY") => {
                Some("no CLTV/CSV enforcement in bsv-rs (post-genesis NOPs)")
            }
            _ => None,
        }
    }
}

/// Context for classifying a conformance mismatch.
struct MismatchContext<'a> {
    flags: &'a [String],
    expected_valid: bool,
    /// The fixture's expected node result code ("" for node-transaction).
    result_code: &'a str,
    /// bsv-rs's own rejection message ("" when bsv-rs accepted).
    error_message: &'a str,
    /// Whether the locking script under test is the canonical P2SH pattern.
    locking_is_p2sh: bool,
}

/// Canonical P2SH pattern: `OP_HASH160` <20 bytes> `OP_EQUAL`.
fn is_p2sh_hex(script_pubkey_hex: &str) -> bool {
    script_pubkey_hex.len() == 46
        && script_pubkey_hex.starts_with("a914")
        && script_pubkey_hex.ends_with("87")
}

/// The public-key encoding check is gated by STRICTENC alone (the node's
/// `CheckPubKeyEncoding` under `SCRIPT_VERIFY_STRICTENC`; the reference's
/// `#checkPublicKeyEncoding`, which returns early unless
/// `#shouldEnforceStrictEncoding()`, whose default branch is true), while the
/// DER signature check is gated by DERSIG. So a node fixture refused in the
/// default mode for a short public key under DERSIG without STRICTENC is the
/// strict-encoding flag-expressibility gap, a flag word the parity default does
/// not express: the default mode always enforces the encoding, as the
/// reference's default does, refusing with the same message.
/// `classify_node_mismatch` attributes it to that gap, so these shapes never
/// reach the known-failure list.
#[test]
fn checkmultisig_pubkey_gap_is_strict_encoding_not_dersig_1497() {
    const STRICT: &str = "strict DER/pubkey encodings are always enforced (SIGHASH_FORKID implies STRICTENC on the reference too)";
    const PUBKEY_MSG: &str = "The public key is too short, it must be at least 33 bytes.";

    let classify = |flags: &[&str], msg: &str| -> Option<&'static str> {
        let flags: Vec<String> = flags.iter().map(|s| (*s).to_string()).collect();
        classify_node_mismatch(&MismatchContext {
            flags: &flags,
            expected_valid: true,
            result_code: "OK",
            error_message: msg,
            locking_is_p2sh: false,
        })
    };

    // DERSIG without STRICTENC: a public-key refusal is the strict-encoding gap,
    // whether or not NULLFAIL rides with it (the two flag shapes of the ten
    // CHECKMULTISIG fixtures the census moved out of the known-failure list).
    assert_eq!(classify(&["DERSIG"], PUBKEY_MSG), Some(STRICT));
    assert_eq!(classify(&["DERSIG", "NULLFAIL"], PUBKEY_MSG), Some(STRICT));
    // The empty-key message takes the same gap arm as the short-key message.
    assert_eq!(classify(&["DERSIG"], "Public key is empty."), Some(STRICT));

    // STRICTENC set: the node runs the public-key check too, so a refusal is no
    // gap; the guard that keeps a genuine divergence loud is preserved.
    assert_eq!(classify(&["STRICTENC"], PUBKEY_MSG), None);

    // The DER signature check keeps its DERSIG gate: a signature-format refusal
    // under DERSIG is not the strict-encoding gap.
    assert_eq!(
        classify(&["DERSIG"], "The signature format is invalid."),
        None
    );
}

/// KNOWN SDK DIVERGENCES for `sdk.scripts.evaluation`: a behaviour difference
/// between bsv-rs and a pinned corpus vector that no verify-flag word explains,
/// where bsv-rs deliberately follows the node over the TS default. The list is
/// asserted exactly (a new divergence fails the test, and a resolved one goes
/// stale and must be removed).
///
/// A node fixture refused in the default mode for a public-key encoding under
/// DERSIG without STRICTENC is NOT listed here: the default mode always enforces
/// the public-key encoding the node gates under STRICTENC, as the reference's
/// default does (`Spend.ts:687-718` returns early only when
/// `#shouldEnforceStrictEncoding()` is false, whose default branch is true), so
/// such a fixture is the strict-encoding flag-expressibility gap classified
/// unsupported (`classify_node_mismatch`), not a bug.
///
/// *** BUG 2 (script-012), FIXED 2026-07-08: `Script::from_binary`([0x4c])
/// (truncated `OP_PUSHDATA1`) used to PANIC; it now parses to an empty-data
/// chunk like ts-sdk. ***
const EVALUATION_KNOWN_FAILURES: &[(&str, &str)] = &[
    // (script-012 FIXED 2026-07-08: truncated OP_PUSHDATA1 now parses to an
    // empty-data chunk like ts-sdk — src/script/script.rs pushdata arm.)
    // 0.3.27: TS's default accepts a second OP_ELSE for one OP_IF (its
    // single-ELSE rule applies only under explicit flags with GENESIS); the
    // node refuses it after Genesis (conditional_tracker.cpp:51-55) and so does
    // bsv-rs in every mode. A stated divergence from the TS default, not a bug.
    (
        "script-021",
        "TS-default multiple OP_ELSE; refused post-Genesis (0.3.27)",
    ),
];

#[test]
fn conformance_scripts_evaluation() {
    let Some(dir) = corpus_dir() else { return };
    let file = load_json(&dir.join("vectors/sdk/scripts/evaluation.json"));
    let vectors = file["vectors"].as_array().expect("vectors array");
    // The corpus at `ts-stack@57c5f130` (evaluation.json 3.0.2), CI's pin since
    // #1080: 5,116 at `edf6e03` and the six splice-operand vectors `script-034`
    // to `script-039` beside them, all six run and passed (none unsupported).
    assert_eq!(
        vectors.len(),
        5122,
        "evaluation.json vector count changed — review new vectors and update the pins"
    );

    let mut summary = Summary::default();
    let debug = std::env::var("BSV_CONFORMANCE_DEBUG").is_ok();
    let mut debug_lines: Vec<String> = Vec::new();

    let prev_hook = silence_panics();
    for vector in vectors {
        let id = s(vector, "id").to_string();
        // Corpus-directed skips, mirroring the reference TS runner:
        //   skip: true                    → explicitly deprecated/skipped
        //   parity_class: intended/…      → documented gap, not required
        //     (e.g. the "full-transaction-consensus" tx_invalid fixtures that
        //     no standalone script interpreter can reject)
        let parity = s(vector, "parity_class");
        if b(vector, "skip") || (!parity.is_empty() && parity != "required") {
            summary.skipped.push(id);
            continue;
        }
        let input = &vector["input"];
        let expected = &vector["expected"];

        let outcome = match s(input, "fixture_type") {
            "node-script" => eval_node_script_vector(&id, input, expected, &mut summary),
            "node-sighash" => eval_node_sighash_vector(&id, input, expected, &mut summary),
            "node-transaction" => eval_node_transaction_vector(&id, input, expected, &mut summary),
            _ => eval_misc_vector(&id, input, expected, &mut summary),
        };
        if debug {
            if let Some(line) = outcome {
                debug_lines.push(line);
            }
        }
    }

    std::panic::set_hook(prev_hook);

    if debug && !debug_lines.is_empty() {
        let out = std::env::var("BSV_CONFORMANCE_DEBUG").unwrap();
        std::fs::write(&out, debug_lines.join("\n")).ok();
        eprintln!("wrote {} debug lines to {}", debug_lines.len(), out);
    }

    finish_evaluation(&summary);
}

/// The door as a second runner over the same vectors (#855): every
/// `node-script` vector and every `node-transaction` input with its prevout
/// judged through `transaction::verify_input` on the spending transaction's
/// bytes answers what the `Spend` runner answers, valid or refused in the
/// same words. Its counts are its own; `conformance_scripts_evaluation`'s
/// pinned totals are untouched.
#[test]
fn conformance_scripts_through_the_door_855() {
    let Some(dir) = corpus_dir() else { return };
    let file = load_json(&dir.join("vectors/sdk/scripts/evaluation.json"));
    let vectors = file["vectors"].as_array().expect("vectors array");
    let prev_hook = silence_panics();
    let census = conformance_door_855::door_census(vectors);
    std::panic::set_hook(prev_hook);
    eprintln!(
        "through the door: {} node-script vectors, {} node-transaction inputs, {} not expressed ({:?})",
        census.scripts,
        census.inputs,
        census.not_expressed.len(),
        census.not_expressed
    );
    assert!(census.scripts > 0 && census.inputs > 0);
    assert!(
        census.differences.is_empty(),
        "{} differ:\n{}",
        census.differences.len(),
        census.differences.join("\n")
    );
}

/// Applies mismatch classification for node-script; returns a debug line on
/// mismatch.
fn eval_node_script_vector(
    id: &str,
    input: &Value,
    expected: &Value,
    summary: &mut Summary,
) -> Option<String> {
    let expected_valid = b(expected, "valid");
    let (got, error_message) = match catch(|| run_node_script(input)) {
        Some(Ok(v)) => (v, String::new()),
        Some(Err(msg)) => (false, msg),
        None => {
            // bsv-rs panicked on this input (robustness bug, tracked in the
            // summary + pinned). Conformance-wise a panic is a rejection.
            summary.panics.push(id.to_string());
            (false, "panicked inside bsv-rs".to_string())
        }
    };
    if got == expected_valid {
        summary.run += 1;
        summary.passed += 1;
        return None;
    }
    let flags: Vec<String> = input["flags"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| f.as_str().unwrap_or("").to_string())
                .collect()
        })
        .unwrap_or_default();
    let result_code = s(expected, "result");
    record_mismatch(
        id,
        &MismatchContext {
            flags: &flags,
            expected_valid,
            result_code,
            error_message: &error_message,
            locking_is_p2sh: is_p2sh_hex(s(input, "script_pubkey_hex")),
        },
        got,
        summary,
    );
    Some(format!(
        "{}\tflags={}\texpected={}\tgot={}\tresult={}\terr={}\tsig={}\tpubkey={}",
        id,
        s(input, "flags_csv"),
        expected_valid,
        got,
        result_code,
        error_message,
        s(input, "script_sig_hex"),
        s(input, "script_pubkey_hex"),
    ))
}

/// Shared mismatch recording: unsupported class, known failure, or failure.
fn record_mismatch(id: &str, ctx: &MismatchContext<'_>, got: bool, summary: &mut Summary) {
    if let Some(class) = classify_chronicle_hash_type(id, ctx)
        .or_else(|| classify_signature_words_417(id, ctx))
        .or_else(|| classify_node_mismatch(ctx))
    {
        summary
            .unsupported
            .entry(class)
            .or_default()
            .push(id.to_string());
    } else if let Some((_, detail)) = EVALUATION_KNOWN_FAILURES.iter().find(|(k, _)| *k == id) {
        summary.run += 1;
        summary.known_failures_hit.push(format!(
            "{}: expected valid={}, got {} — {}",
            id, ctx.expected_valid, got, detail
        ));
    } else {
        summary.run += 1;
        summary.failures.push(format!(
            "{}: expected valid={} (result={}, flags={:?}), bsv-rs got {} (err='{}')",
            id, ctx.expected_valid, ctx.result_code, ctx.flags, got, ctx.error_message
        ));
    }
}

// ============================================================================
// sdk.scripts.evaluation — node-sighash fixtures
// ============================================================================

/// Executes both recorded hashes of one node-sighash fixture.
///
/// `regular_hash` uses BIP143 for FORKID without an honored CHRONICLE bit,
/// otherwise the original digest. Teranode fixtures ignore CHRONICLE.
/// `original_hash` always uses the original digest, including its `one`
/// sentinel for an absent input or a SINGLE output beyond the outputs.
fn eval_node_sighash_vector(
    id: &str,
    input: &Value,
    expected: &Value,
    summary: &mut Summary,
) -> Option<String> {
    use bsv_rs::primitives::bsv::sighash::{
        compute_sighash_original_for_signing, SighashParams, SIGHASH_CHRONICLE, SIGHASH_FORKID,
    };

    let scope = n(input, "hash_type") as u32;
    let ignore_chronicle = input["sources"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("teranode")));
    let use_original =
        scope & SIGHASH_FORKID == 0 || (!ignore_chronicle && scope & SIGHASH_CHRONICLE != 0);

    let computed = catch(|| -> Result<[String; 2], String> {
        let raw_tx = from_hex(s(input, "tx_hex"));
        let tx = parse_transaction(&raw_tx).map_err(|e| format!("tx parse failed: {e}"))?;
        let subscript = from_hex(s(input, "script_hex"));
        let index = n(input, "input_index") as usize;
        let original = compute_sighash_original_for_signing(&SighashParams {
            version: tx.version,
            inputs: &tx.inputs,
            outputs: &tx.outputs,
            locktime: tx.locktime,
            input_index: index,
            subscript: &subscript,
            satoshis: 0, // fixture context: no amount (matches the TS runner)
            scope,
        });
        let regular = if use_original {
            original
        } else {
            // Keep the BIP143 side on the midstate-reuse cache API.
            let preimage = SighashCache::new(&tx)
                .preimage(index, &subscript, 0, scope)
                .map_err(|e| format!("sighash preimage failed: {e}"))?;
            sha256d(&preimage)
        };
        Ok([regular, original].map(|mut digest| {
            digest.reverse(); // display order, as in the fixture
            to_hex(&digest)
        }))
    });
    let got = match computed {
        Some(Ok(hashes)) => hashes,
        Some(Err(e)) => {
            summary.run += 1;
            summary.failures.push(format!("{id}: {e}"));
            return None;
        }
        None => {
            summary.run += 1;
            summary.panics.push(id.to_string());
            summary
                .failures
                .push(format!("{id}: panicked computing sighash"));
            return None;
        }
    };
    let want = [s(expected, "regular_hash"), s(expected, "original_hash")];

    summary.run += 1;
    if got == want {
        summary.passed += 1;
        None
    } else {
        let detail = format!(
            "{}: sighash mismatch: regular_hash expected={}, got={}; original_hash expected={}, got={}",
            id, want[0], got[0], want[1], got[1]
        );
        summary.failures.push(detail.clone());
        Some(detail)
    }
}

// ============================================================================
// sdk.scripts.evaluation — node-transaction fixtures
// ============================================================================

/// Executes one node-transaction fixture: parse the tx, round-trip it, then
/// validate every input against its prevout. The fixtures carry node flag
/// sets; bsv-rs has no flags, so each flag set produces the same evaluation —
/// we still honor the fixture contract (valid: all inputs validate; invalid:
/// at least one input rejects).
fn eval_node_transaction_vector(
    id: &str,
    input: &Value,
    expected: &Value,
    summary: &mut Summary,
) -> Option<String> {
    let expected_valid = b(expected, "valid");
    let tx_hex = s(input, "tx_hex");

    let parsed = if let Some(p) = catch(|| Transaction::from_hex(tx_hex)) {
        p
    } else {
        summary.panics.push(id.to_string());
        Err(bsv_rs::Error::TransactionError("panicked".into()))
    };
    // NOTE: `Transaction::from_hex` caches the raw bytes, so `tx.to_hex()`
    // always echoes the input. Re-serialize from the parsed fields instead so
    // a lenient parse of a malformed tx cannot round-trip vacuously.
    let reserialized = |t: &Transaction| {
        Transaction::with_params(
            t.version(),
            t.inputs().to_vec(),
            t.outputs().to_vec(),
            t.lock_time(),
        )
        .to_hex()
    };
    let tx = match parsed {
        Ok(t) if reserialized(&t) == tx_hex => t,
        // Parse failure or non-canonical round-trip counts as a rejection.
        _ => {
            summary.run += 1;
            if expected_valid {
                summary.failures.push(format!(
                    "{id}: expected-valid tx failed to parse/round-trip"
                ));
            } else {
                summary.passed += 1;
            }
            return None;
        }
    };

    let empty = vec![];
    let prevouts = input["prevouts"].as_array().unwrap_or(&empty);
    let mut rejected = 0usize;
    let mut first_error = String::new();
    let mut any_p2sh_prevout = false;

    for (vin, txin) in tx.inputs().iter().enumerate() {
        let prevout = prevouts.iter().find(|p| {
            txin.source_txid.is_some_and(|t| t == s(p, "txid"))
                && (n(p, "vout") as u32) == txin.source_output_index
        });
        let Some(prevout) = prevout else {
            rejected += 1;
            if first_error.is_empty() {
                first_error = format!("missing prevout fixture for input {vin}");
            }
            continue;
        };
        any_p2sh_prevout |= is_p2sh_hex(s(prevout, "script_pubkey_hex"));
        match catch(|| validate_tx_input(&tx, vin, prevout)) {
            Some(Ok(())) => {}
            Some(Err(msg)) => {
                rejected += 1;
                if first_error.is_empty() {
                    first_error = msg;
                }
            }
            None => {
                summary.panics.push(format!("{id} (input {vin})"));
                rejected += 1;
                if first_error.is_empty() {
                    first_error = "panicked inside bsv-rs".to_string();
                }
            }
        }
    }

    let flags: Vec<String> = input["flag_strings"]
        .as_array()
        .map(|a| {
            a.iter()
                .flat_map(|fs| fs.as_str().unwrap_or("").split(','))
                .filter(|f| !f.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let got_valid = rejected == 0;
    if got_valid == expected_valid {
        summary.run += 1;
        summary.passed += 1;
        return None;
    }
    record_mismatch(
        id,
        &MismatchContext {
            flags: &flags,
            expected_valid,
            result_code: "", // node-transaction fixtures carry no result code
            error_message: &first_error,
            locking_is_p2sh: any_p2sh_prevout,
        },
        got_valid,
        summary,
    );
    Some(format!(
        "{id}\tflags={flags:?}\texpected={expected_valid}\tgot={got_valid}\terr={first_error}\ttx={tx_hex}"
    ))
}

/// Validates a single input of a parsed transaction against a prevout fixture
/// using the Spend interpreter (mirrors `Transaction::verify` wiring).
/// Err carries the interpreter's rejection message for classification.
fn validate_tx_input(tx: &Transaction, vin: usize, prevout: &Value) -> Result<(), String> {
    use bsv_rs::primitives::bsv::sighash::TxInput;

    let txin = &tx.inputs()[vin];
    let locking = LockingScript::from_hex(s(prevout, "script_pubkey_hex"))
        .map_err(|e| format!("prevout script parse: {e}"))?;
    let unlocking = txin
        .unlocking_script
        .clone()
        .ok_or_else(|| "missing unlocking script".to_string())?;

    let other_inputs: Vec<TxInput> = tx
        .inputs()
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != vin)
        .map(|(_, inp)| TxInput {
            txid: inp.get_source_txid_bytes().unwrap_or([0u8; 32]),
            output_index: inp.source_output_index,
            script: inp
                .unlocking_script
                .as_ref()
                .map(UnlockingScript::to_binary)
                .unwrap_or_default(),
            sequence: inp.sequence,
        })
        .collect();
    let outputs: Vec<TxOutput> = tx
        .outputs()
        .iter()
        .map(|o| TxOutput {
            satoshis: o.satoshis.unwrap_or(0),
            script: o.locking_script.to_binary(),
        })
        .collect();

    let mut spend = Spend::new(SpendParams {
        source_txid: txin.get_source_txid_bytes().map_err(|e| e.to_string())?,
        source_output_index: txin.source_output_index,
        source_satoshis: n(prevout, "amount_satoshis") as u64,
        locking_script: locking,
        transaction_version: tx.version() as i32,
        other_inputs,
        outputs,
        input_index: vin,
        unlocking_script: unlocking,
        input_sequence: txin.sequence,
        lock_time: tx.lock_time(),
        memory_limit: None,
        work_limit: None,
    });
    match spend.validate() {
        Ok(_) => Ok(()),
        Err(e) => Err(e.message),
    }
}

// ============================================================================
// sdk.scripts.evaluation — misc Script API vectors (script-001 .. script-033)
// ============================================================================

/// Executes the non-node vectors (Script parse/encode/mutate + a handful of
/// Spend evaluations). Unknown shapes are hard failures, not silent drops.
fn eval_misc_vector(
    id: &str,
    input: &Value,
    expected: &Value,
    summary: &mut Summary,
) -> Option<String> {
    let outcome = if let Some(o) = catch(|| run_misc_vector(input, expected)) {
        o
    } else {
        summary.panics.push(id.to_string());
        MiscOutcome::Fail("panicked inside bsv-rs".to_string())
    };
    match outcome {
        MiscOutcome::Unsupported(class) => {
            summary
                .unsupported
                .entry(class)
                .or_default()
                .push(id.to_string());
            None
        }
        MiscOutcome::Pass => {
            summary.run += 1;
            summary.passed += 1;
            None
        }
        MiscOutcome::Fail(msg) => {
            summary.run += 1;
            if let Some((_, detail)) = EVALUATION_KNOWN_FAILURES.iter().find(|(k, _)| *k == id) {
                summary
                    .known_failures_hit
                    .push(format!("{id}: {msg} — {detail}"));
            } else {
                summary.failures.push(format!("{id}: {msg}"));
            }
            Some(format!("{}\t{}", id, "misc failure"))
        }
    }
}

enum MiscOutcome {
    Pass,
    Fail(String),
    Unsupported(&'static str),
}

fn check(cond: bool, msg: String) -> MiscOutcome {
    if cond {
        MiscOutcome::Pass
    } else {
        MiscOutcome::Fail(msg)
    }
}

fn run_misc_vector(input: &Value, expected: &Value) -> MiscOutcome {
    // Spend-evaluation pairs (flags or isRelaxed shapes).
    if input.get("script_pubkey_hex").is_some() {
        if b(input, "isRelaxed") {
            // bsv-rs has no relaxed/Chronicle evaluation mode.
            return MiscOutcome::Unsupported("no isRelaxed evaluation mode in bsv-rs");
        }
        let mut spend = Spend::new(SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 0,
            locking_script: match LockingScript::from_hex(s(input, "script_pubkey_hex")) {
                Ok(l) => l,
                Err(e) => return MiscOutcome::Fail(format!("pubkey parse: {e}")),
            },
            transaction_version: 1,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: {
                let sig = s(input, "script_sig_hex");
                if sig.is_empty() {
                    UnlockingScript::new()
                } else {
                    match UnlockingScript::from_hex(sig) {
                        Ok(u) => u,
                        Err(e) => return MiscOutcome::Fail(format!("sig parse: {e}")),
                    }
                }
            },
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        });
        let got = spend.validate().unwrap_or(false);
        let want = b(expected, "valid");
        return check(got == want, format!("expected valid={want}, got {got}"));
    }

    // Script.fromHex parse vectors.
    if let Some(hex) = input.get("hex").and_then(Value::as_str) {
        let parsed = Script::from_hex(hex);
        if b(expected, "throws") {
            return check(parsed.is_err(), format!("expected parse error for '{hex}'"));
        }
        let script = match parsed {
            Ok(p) => p,
            Err(e) => return MiscOutcome::Fail(format!("parse '{hex}': {e}")),
        };
        return verify_chunk_expectations(&script, expected);
    }

    // Script.fromBinary parse vectors.
    if let Some(bin) = input.get("binary").and_then(Value::as_array) {
        let bytes: Vec<u8> = bin.iter().map(|x| x.as_u64().unwrap_or(0) as u8).collect();
        let script = match Script::from_binary(&bytes) {
            Ok(p) => p,
            Err(e) => return MiscOutcome::Fail(format!("from_binary: {e}")),
        };
        return verify_chunk_expectations(&script, expected);
    }

    // P2PKH locking script construction.
    if s(input, "type") == "P2PKH_lock" {
        let hash = from_hex(s(input, "pubkey_hash_hex"));
        let mut bytes = vec![0x76, 0xa9, 0x14];
        bytes.extend_from_slice(&hash);
        bytes.extend_from_slice(&[0x88, 0xac]);
        let script = match Script::from_binary(&bytes) {
            Ok(p) => p,
            Err(e) => return MiscOutcome::Fail(format!("from_binary: {e}")),
        };
        let asm = script.to_asm();
        if script.to_hex() != s(expected, "hex") {
            return MiscOutcome::Fail(format!("hex: got {}", script.to_hex()));
        }
        if bytes.len() as i64 != n(expected, "byte_length") {
            return MiscOutcome::Fail(format!("byte_length: got {}", bytes.len()));
        }
        return check(
            asm.starts_with(s(expected, "asm_prefix")) && asm.ends_with(s(expected, "asm_suffix")),
            format!("asm affixes: got '{asm}'"),
        );
    }

    // writeBin encoding vectors (data_fill_byte / findAndDelete use fill bytes).
    if input.get("data_length_bytes").is_some() && s(input, "operation") != "findAndDelete" {
        let len = n(input, "data_length_bytes") as usize;
        let fill = parse_fill_byte(s(input, "data_fill_byte"));
        let mut script = Script::new();
        script.write_bin(&vec![fill; len]);
        let got = i64::from(script.chunks()[0].op);
        return check(
            got == n(expected, "chunk_0_op"),
            format!(
                "chunk_0_op: expected {}, got {}",
                n(expected, "chunk_0_op"),
                got
            ),
        );
    }

    // Named operations.
    match s(input, "operation") {
        "writeBn" => {
            let mut script = Script::new();
            script.write_number(n(input, "value"));
            let got = i64::from(script.chunks()[0].op);
            return check(
                got == n(expected, "chunk_0_op"),
                format!("writeBn({}): chunk op {}", n(input, "value"), got),
            );
        }
        "writeBn_range" => {
            let values = input["values"].as_array().cloned().unwrap_or_default();
            let opcodes = expected["opcodes"].as_array().cloned().unwrap_or_default();
            for (value, opcode) in values.iter().zip(opcodes.iter()) {
                let mut script = Script::new();
                script.write_number(value.as_i64().unwrap_or(0));
                if i64::from(script.chunks()[0].op) != opcode.as_i64().unwrap_or(-1) {
                    return MiscOutcome::Fail(format!(
                        "writeBn({}): expected op {}, got {}",
                        value,
                        opcode,
                        script.chunks()[0].op
                    ));
                }
            }
            return MiscOutcome::Pass;
        }
        "findAndDelete" => {
            // Build: [PUSHDATA1 data] [OP_1] [PUSHDATA1 data], delete the push.
            let len = n(input, "data_length_bytes") as usize;
            let fill = parse_fill_byte(s(input, "fill_byte"));
            let data = vec![fill; len];
            let mut target = Script::new();
            target.write_bin(&data);
            let mut source = Script::new();
            source.write_bin(&data);
            if b(input, "source_has_trailing_op1") {
                source.write_opcode(op::OP_1);
            }
            source.write_bin(&data);
            source.find_and_delete(&target);
            let chunks = source.chunks();
            if chunks.len() as i64 != n(expected, "remaining_chunks_count") {
                return MiscOutcome::Fail(format!("remaining chunks: {}", chunks.len()));
            }
            return check(
                i64::from(chunks[0].op) == n(expected, "remaining_chunk_0_op"),
                format!("remaining chunk op: {}", chunks[0].op),
            );
        }
        _ => {}
    }

    // ASM manipulation vectors.
    if let Some(asm) = input.get("script_asm").and_then(Value::as_str) {
        let mut script = match Script::from_asm(asm) {
            Ok(p) => p,
            Err(e) => return MiscOutcome::Fail(format!("from_asm: {e}")),
        };
        if let Some(append) = input.get("append_asm").and_then(Value::as_str) {
            let other = match Script::from_asm(append) {
                Ok(p) => p,
                Err(e) => return MiscOutcome::Fail(format!("from_asm append: {e}")),
            };
            script.write_script(&other);
            let got = script.to_asm();
            return check(
                got == s(expected, "result_asm"),
                format!("result_asm: got '{got}'"),
            );
        }
        if input.get("index").is_some() {
            let index = n(input, "index") as usize;
            let new_op = n(input, "new_op") as u8;
            script.set_chunk_opcode(index, new_op);
            let key = format!("chunk_{index}_op");
            let want = expected.get(&key).and_then(Value::as_i64).unwrap_or(-1);
            return check(
                i64::from(script.chunks()[index].op) == want,
                format!("chunk op after set: {}", script.chunks()[index].op),
            );
        }
    }

    MiscOutcome::Fail("unrecognized misc vector shape".to_string())
}

fn verify_chunk_expectations(script: &Script, expected: &Value) -> MiscOutcome {
    let chunks = script.chunks();
    if let Some(count) = expected.get("chunks_count").and_then(Value::as_i64) {
        if chunks.len() as i64 != count {
            return MiscOutcome::Fail(format!("chunks_count: got {}", chunks.len()));
        }
    }
    if let Some(op0) = expected.get("chunk_0_op").and_then(Value::as_i64) {
        if chunks.is_empty() || i64::from(chunks[0].op) != op0 {
            return MiscOutcome::Fail(format!(
                "chunk_0_op: got {:?}",
                chunks.first().map(|c| c.op)
            ));
        }
    }
    if let Some(data0) = expected.get("chunk_0_data").and_then(Value::as_array) {
        let want: Vec<u8> = data0
            .iter()
            .map(|x| x.as_u64().unwrap_or(0) as u8)
            .collect();
        let got = chunks
            .first()
            .and_then(|c| c.data.clone())
            .unwrap_or_default();
        if got != want {
            return MiscOutcome::Fail(format!("chunk_0_data: got {got:?}"));
        }
    }
    if let Some(round) = expected.get("hex_roundtrip").and_then(Value::as_str) {
        if script.to_hex() != round {
            return MiscOutcome::Fail(format!("hex_roundtrip: got {}", script.to_hex()));
        }
    }
    MiscOutcome::Pass
}

fn parse_fill_byte(text: &str) -> u8 {
    let trimmed = text.trim_start_matches("0x");
    u8::from_str_radix(trimmed, 16).unwrap_or(0)
}

// ============================================================================
// Pinned expectations for the evaluation suite
// ============================================================================

/// Asserts summary integrity for `sdk.scripts.evaluation`.
///
/// The per-class unsupported counts are PINNED: if the corpus or bsv-rs
/// changes behavior, these assertions fire and force a human review. This is
/// the "enumerated allowlist" — silent drops are impossible because
/// run + unsupported + skipped must equal the (also pinned) total.
fn finish_evaluation(summary: &Summary) {
    summary.print("sdk.scripts.evaluation");

    // Every mismatch must be classified, known, or fail loudly.
    assert!(
        summary.failures.is_empty(),
        "unexplained conformance failures:\n{}",
        summary.failures.join("\n")
    );

    // KNOWN_FAILURES must be hit exactly (a fixed bug must be removed here).
    assert_eq!(
        summary.known_failures_hit.len(),
        EVALUATION_KNOWN_FAILURES.len(),
        "KNOWN_FAILURES drift: hit={:?}, pinned={:?}",
        summary.known_failures_hit,
        EVALUATION_KNOWN_FAILURES
    );

    // Pinned unsupported classes (populated from the audited first run).
    let pins: BTreeMap<&str, usize> = EVALUATION_UNSUPPORTED_PINS.iter().copied().collect();
    let counts: BTreeMap<&str, usize> = summary
        .unsupported
        .iter()
        .map(|(k, v)| (*k, v.len()))
        .collect();
    assert_eq!(
        counts, pins,
        "unsupported-class drift — audit the new/removed vectors before repinning"
    );

    // No silent drops: every vector is accounted for.
    assert_eq!(
        summary.run + summary.unsupported_total() + summary.skipped.len(),
        5122,
        "vector accounting mismatch"
    );
    // 2 × skip:true + 35 × vector-level parity_class:"intended" (the
    // full-transaction-consensus tx_invalid fixtures the reference TS runner
    // also skips).
    assert_eq!(summary.skipped.len(), 37, "corpus-skipped vectors");
    assert_eq!(
        summary.passed + summary.known_failures_hit.len(),
        summary.run
    );
    // Robustness-bug panics (see EVALUATION_KNOWN_FAILURES BUG 2). A new
    // panic anywhere in the corpus fails here even if its valid/invalid
    // outcome happens to match.
    assert!(
        summary.panics.is_empty(),
        "bsv-rs panicked on vectors: {:?}",
        summary.panics
    );
}

// ============================================================================
// Script-domain regression vectors
// ============================================================================

/// Builds a minimally-encoded push chunk for `bytes` (`OP_0` / `OP_1..16` /
/// `OP_1NEGATE` / direct push), as required by the always-on MINIMALDATA rule.
fn minimal_push(bytes: &[u8]) -> ScriptChunk {
    if bytes.is_empty() {
        return ScriptChunk {
            op: op::OP_0,
            data: None,
        };
    }
    if bytes.len() == 1 {
        if (1..=16).contains(&bytes[0]) {
            return ScriptChunk {
                op: op::OP_1 + bytes[0] - 1,
                data: None,
            };
        }
        if bytes[0] == 0x81 {
            return ScriptChunk {
                op: op::OP_1NEGATE,
                data: None,
            };
        }
    }
    ScriptChunk {
        op: bytes.len() as u8,
        data: Some(bytes.to_vec()),
    }
}

/// Evaluates `<value> <shift> OP_LSHIFT/OP_RSHIFT <expected> OP_EQUAL` through
/// the real Spend interpreter, so the regression exercises bsv-rs's actual
/// opcode implementation (not a harness reimplementation).
fn shift_via_interpreter(value: &[u8], shift_bits: i64, shift_op: u8, want: &[u8]) -> bool {
    let unlocking = UnlockingScript::from_chunks(vec![minimal_push(value)]);
    let shift_num = {
        let mut script = Script::new();
        script.write_number(shift_bits);
        script.chunks()[0].clone()
    };
    let locking = LockingScript::from_script(Script::from_chunks(vec![
        shift_num,
        ScriptChunk {
            op: shift_op,
            data: None,
        },
        minimal_push(want),
        ScriptChunk {
            op: op::OP_EQUAL,
            data: None,
        },
    ]));
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: locking,
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    spend.validate().unwrap_or(false)
}

/// KNOWN SDK BUGS hit by the script regression corpus — REAL bsv-rs failures,
/// isolated here (NOT papered over) and asserted to not grow. Fixing the SDK
/// makes the corresponding entry stale, which also fails until it is removed.
///
/// *** BUG (ts-sdk#493 class): bsv-rs `OP_LSHIFT` does not truncate the result
/// to the input byte length. `Spend` shifts via
/// `BigNumber::mul(1<<n)` + `to_bytes_be(buf.len())`, and `to_bytes_be`
/// PANICS ("`BigNumber` requires N bytes, but only M requested") whenever the
/// shifted value overflows the original width, instead of dropping the high
/// bits like the node and the fixed ts-sdk/go-sdk do. src/script/spend/bitwise.rs
/// (`shifted`) + `src/primitives/bignum.rs::to_bytes_be`. ***
const REGRESSION_KNOWN_FAILURES: &[(&str, &str)] = &[
    // (lshift-truncation.0001/.0003 FIXED 2026-07-08: OP_LSHIFT/OP_RSHIFT are
    // now width-preserving bitwise byte shifts — no BigNumber, no panic, no
    // 63-bit clamp. src/script/spend/bitwise.rs, `shifted`.)
    // (writebin-empty.0001 FIXED by #723: ScriptChunk::to_asm writes OP_0
    // and OP_1NEGATE by the reference's names, OP.ts:6-7,11 at edf6e03,
    // where it wrote "0" and "-1". src/script/chunk.rs::to_asm.)
];

#[test]
fn conformance_scripts_regressions() {
    let Some(dir) = corpus_dir() else { return };
    let mut summary = Summary::default();
    let prev_hook = silence_panics();

    // script-lshift-truncation + script-shift-endianness: OP_LSHIFT/OP_RSHIFT
    // byte-order and truncation semantics through the interpreter.
    for file in [
        "script-lshift-truncation.json",
        "script-shift-endianness.json",
    ] {
        let json = load_json(&dir.join("vectors/regressions").join(file));
        for vector in json["vectors"].as_array().expect("vectors") {
            let id = s(vector, "id");
            let input = &vector["input"];
            let expected = &vector["expected"];
            let shift_op = match s(input, "operation") {
                "op_lshift" => op::OP_LSHIFT,
                "op_rshift" => op::OP_RSHIFT,
                other => panic!("{id}: unknown shift op {other}"),
            };
            let value = from_hex(s(input, "value_hex"));
            let want = from_hex(s(expected, "result_hex"));
            assert_eq!(
                want.len() as i64,
                n(expected, "result_length_bytes"),
                "{id}: corpus self-consistency"
            );
            summary.run += 1;
            let shift_bits = n(input, "shift_bits");
            let result = catch(|| shift_via_interpreter(&value, shift_bits, shift_op, &want));
            if result.is_none() {
                summary.panics.push(id.to_string());
            }
            match result {
                Some(true) => summary.passed += 1,
                got => {
                    let detail = format!(
                        "{}: {} value={} shift={} expected {} — bsv-rs {}",
                        id,
                        s(input, "operation"),
                        s(input, "value_hex"),
                        shift_bits,
                        s(expected, "result_hex"),
                        if got.is_none() {
                            "PANICKED (BigNumber::to_bytes_be overflow)"
                        } else {
                            "produced a different result"
                        }
                    );
                    if REGRESSION_KNOWN_FAILURES.iter().any(|(k, _)| *k == id) {
                        summary.known_failures_hit.push(detail);
                    } else {
                        summary.failures.push(detail);
                    }
                }
            }
        }
    }

    // script-writebin-empty: writeBin([]) must encode OP_0.
    let json = load_json(&dir.join("vectors/regressions/script-writebin-empty.json"));
    for vector in json["vectors"].as_array().expect("vectors") {
        let id = s(vector, "id");
        let input = &vector["input"];
        let expected = &vector["expected"];
        let data = from_hex(s(input, "data_hex"));
        let mut script = Script::new();
        script.write_bin(&data);
        summary.run += 1;
        let ok = match s(input, "operation") {
            "script_writeBin_toASM" => script.to_asm() == s(expected, "asm"),
            "script_writeBin_toHex" => script.to_hex() == s(expected, "hex"),
            other => panic!("{id}: unknown operation {other}"),
        };
        if ok {
            summary.passed += 1;
        } else {
            let detail = format!(
                "{}: writeBin asm='{}' hex='{}'",
                id,
                script.to_asm(),
                script.to_hex()
            );
            if REGRESSION_KNOWN_FAILURES.iter().any(|(k, _)| *k == id) {
                summary.known_failures_hit.push(detail);
            } else {
                summary.failures.push(detail);
            }
        }
    }

    // script-fromasm-numeric-token: hex-looking ASM tokens are data pushes.
    let json = load_json(&dir.join("vectors/regressions/script-fromasm-numeric-token.json"));
    for vector in json["vectors"].as_array().expect("vectors") {
        let id = s(vector, "id");
        assert_eq!(s(&vector["input"], "operation"), "fromASM_toHex", "{id}");
        let asm = s(&vector["input"], "asm");
        summary.run += 1;
        match Script::from_asm(asm) {
            Ok(script) if script.to_hex() == s(&vector["expected"], "hex") => summary.passed += 1,
            Ok(script) => summary.failures.push(format!(
                "{}: fromASM('{}') expected {}, got {}",
                id,
                asm,
                s(&vector["expected"], "hex"),
                script.to_hex()
            )),
            Err(e) => summary
                .failures
                .push(format!("{id}: fromASM('{asm}') failed: {e}")),
        }
    }

    std::panic::set_hook(prev_hook);
    summary.print("script regressions");
    assert!(
        summary.failures.is_empty(),
        "script regression failures:\n{}",
        summary.failures.join("\n")
    );
    assert_eq!(summary.run, 11, "regression vector count changed — review");
    assert_eq!(
        summary.known_failures_hit.len(),
        REGRESSION_KNOWN_FAILURES.len(),
        "KNOWN_FAILURES drift (fixed bug? new bug?): {:?}",
        summary.known_failures_hit
    );
    assert_eq!(
        summary.passed + summary.known_failures_hit.len(),
        summary.run
    );
}

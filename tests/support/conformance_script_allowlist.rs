//! The default-mode census's enumerated capability classes and their pins.
//! #429 re-judged every moved vector; since the default refuses a signature
//! without `SIGHASH_FORKID`, a legacy signature is refused at the fork-ID gate,
//! or at the hash type before it; the 66-row audit is recorded at
//! ts-stack@9bb8cd069.
//! #397 moves teranode.1388 (scope 0x21) from the legacy-FORKID class (36 to
//! 35) to the version-1 Chronicle hash gate (1); totals are unchanged.
//! #453 removes the 1,244-vector sighash exclusion: both recorded hashes
//! now run through the existing BIP143 and original-digest APIs.

use super::MismatchContext;

const CHRONICLE_HASH_TYPE: &str =
    "the default mode forbids SIGHASH_CHRONICLE at version <= 1 (a word would express the fixture)";

/// A fixture signed without `SIGHASH_FORKID`, valid under a word without it:
/// the default mode refuses the signature, and no supported word lacks it.
pub(super) const FORKID_REQUIRED: &str =
    "the default mode requires SIGHASH_FORKID (a word without it is not implemented)";

/// The fixture has no flags and scope 0x21 (ALL | CHRONICLE, no FORKID).
/// It was already refused, at the FORKID check; #397 refuses it earlier at
/// the version gate. Name the exact fixture so other mismatches fail loudly.
pub(super) fn classify_chronicle_hash_type(
    id: &str,
    ctx: &MismatchContext<'_>,
) -> Option<&'static str> {
    (id == "node.script.teranode.1388"
        && ctx.expected_valid
        && ctx.flags.is_empty()
        && ctx.error_message == "The signature format is invalid.")
        .then_some(CHRONICLE_HASH_TYPE)
}

/// Pinned per-class unsupported counts for sdk.scripts.evaluation.
/// Audited empirically against corpus stats (5,116 vectors, META.json
/// `last_updated` 2026-05-19; re-read at 5,122, `ts-stack@57c5f130`, by #1080,
/// no class moved); see `classify_node_mismatch` for what each class
/// means. THESE ARE NOT FAILURES — they are enumerated capability gaps of
/// the default mode (strict at version <= 1, post-genesis) and its
/// flag-independent default restrictions. Any drift (corpus update, SDK behavior change) fails
/// the assert and forces a re-audit.
pub(super) const EVALUATION_UNSUPPORTED_PINS: &[(&str, usize)] = &[
    (CHRONICLE_HASH_TYPE, 1),
    // The default refuses a signature without SIGHASH_FORKID (repin 968 ->
    // 999 unsupported, run 4117 -> 4086, total unchanged): 61 fixtures valid
    // under a word without the bit, 33 of them passing before, 28 refused
    // before at a later check (strict encoding 57 -> 47, CLEANSTACK 198 ->
    // 194, LOW_S 11 -> 1, NULLDUMMY 8 -> 4: the fork ID is checked first);
    // NULLFAIL 2 -> 0, its two fixtures now refused as the node refuses
    // them. Zero new mismatches; the 66-row audit recorded again at
    // ts-stack@9bb8cd069 (`conformance_forkid_gate_429.rs`).
    (FORKID_REQUIRED, 61),
    // 2026-09-23 repin (0.3.27, the five residual consensus rules): the class
    // "UTXO_AFTER_CHRONICLE opcode semantics not implemented" (5) is gone, the
    // census now sets the Chronicle gate from each fixture's flags and the five
    // fixtures execute; "flag-dependent ELSE/ENDIF structure rules" (30) is
    // gone, the post-Genesis fixtures expecting the single-ELSE refusal now
    // pass and the pre-Genesis ones that assert a second OP_ELSE inverting the
    // branch are the new class below (26); "flag-dependent opcode set"
    // 12 -> 4 (undefined opcodes and unexecuted OP_VERIF now judged as the
    // node does); "pre-genesis OP_RETURN semantics" 34 -> 28 and CLEANSTACK
    // 195 -> 194 (a RETURN inside a conditional no longer clears the
    // conditional stack, so those fixtures now match). Zero new mismatches;
    // script-021 (the TS default's multiple OP_ELSE) is a known failure.
    // 2026-07-09 repin (225 -> 195): Spend now mirrors ts-sdk's version-based
    // relaxed mode (tx version > 1 disables CLEANSTACK/LOW_S/MINIMALDATA).
    // 30 version-2 fixtures that previously died at the always-on clean-stack
    // check now execute; 27 pass conformantly (moved to `run`) and 3 progress
    // to the CLTV/CSV gap below (5 -> 8). Zero new mismatches.
    ("the default mode enforces CLEANSTACK at version <= 1 (a word would express the fixture)", 194),
    ("the default mode enforces LOW_S at version <= 1 (a word would express the fixture)", 1),
    ("the default mode enforces MINIMALDATA at version <= 1 (a word would express the fixture)", 181),
    ("the default mode enforces NULLDUMMY at version <= 1 (a word would express the fixture; the census runs the default mode)", 4),
    // #816 repin (319 -> 318; the owner's word of 2026-11-09 23:5xZ): the
    // default mode requires a push-only unlocking script at version <= 1
    // alone, as the reference's `#shouldEnforceSigPushOnly()` does, so
    // `node.tx-valid.shared.0168` (version 2, `OP_1 OP_NOP3`, expected valid)
    // leaves this class and runs and passes. Zero new mismatches.
    ("the default mode enforces SIGPUSHONLY at version <= 1 (a word would express the fixture)", 318),
    // repin (47 -> 57): the public-key encoding check is gated by STRICTENC
    // alone, not DERSIG, in the node (CheckPubKeyEncoding under
    // SCRIPT_VERIFY_STRICTENC) and the reference (#checkPublicKeyEncoding returns
    // early unless #shouldEnforceStrictEncoding, Spend.ts:687-718), so the ten
    // CHECKMULTISIG node fixtures refused in the default mode for a short public
    // key under DERSIG without STRICTENC (node.script.bitcoin-sv.{1535,1536,1537,
    // 1539,1541}, node.script.teranode.{1486,1487,1488,1490,1492}) are the
    // strict-encoding flag gap, as the reference's default refuses them too, and
    // move here from the known-failure list. Zero new mismatches.
    (
        "strict DER/pubkey encodings are always enforced (SIGHASH_FORKID implies STRICTENC on the reference too)",
        47,
    ),
    (
        "the default mode permits SIGHASH_FORKID (fixture forbids the bit)",
        6,
    ),
    (
        "the default mode enforces defined hash types (legacy fixtures without STRICTENC)",
        5,
    ),
    (
        "flag-dependent opcode set (pre-genesis/Chronicle) not expressible in bsv-rs",
        4,
    ),
    (
        "pre-genesis multiple OP_ELSE (bsv-rs runs the post-genesis single-ELSE rule)",
        26,
    ),
    ("no CLTV/CSV enforcement in bsv-rs (post-genesis NOPs)", 8),
    ("DISCOURAGE_UPGRADABLE_NOPS is not in the default mode (only under a word)", 20),
    ("MINIMALIF is not in the default mode (only under a word)", 6),
    (
        "no P2SH redeem-script evaluation in bsv-rs (post-genesis rules)",
        72,
    ),
    ("no isRelaxed evaluation mode in bsv-rs", 3),
    (
        "pre-genesis OP_RETURN semantics (bsv-rs implements post-genesis skip)",
        28,
    ),
    (
        "pre-genesis limits (bsv-rs runs post-genesis/unlimited rules)",
        14,
    ),
];

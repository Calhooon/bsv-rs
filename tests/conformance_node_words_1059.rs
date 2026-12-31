//! The node's own script and digest fixtures driven under the era words this
//! crate assembles (#1059), and the words themselves compared with the node's
//! assembly.
//!
//! `tests/conformance_scripts.rs` runs the shared corpus in the default mode
//! and names, as its next step, driving the node fixtures through
//! `Spend::set_flags`. This file is that step. It reads three things IN PLACE
//! from a bitcoin-sv checkout (`$BSV_NODE_DIR`, defaulting to `../bitcoin-sv`
//! relative to the crate root; the files are under the Open BSV licence and
//! are never copied into this tree):
//!
//! * `src/test/data/script_tests.json`: every vector is built as the node's
//!   `script_tests.cpp` builds it (`BuildCreditingTransaction`,
//!   `BuildSpendingTransaction`: one crediting transaction, one spend of its
//!   output 0, the vector's amount and version, lock time 0, sequences final),
//!   its scripts read by a port of the node's `ParseScript`
//!   (`src/core_read.cpp`, the opcode names read from `src/script/opcodes.h`
//!   and `opcodes.cpp`), and judged through the one-input door
//!   (`transaction::verify_input`, `InputRules::under`) under four words:
//!   `block` and `standard` of a post-Genesis block and of a post-Chronicle
//!   block, each with the coin bits of the vector's own UTXO era
//!   (`ChainParams::word_for_input` on mainnet's heights). The expected answer
//!   is the fixture's (`OK` or a script error under the FIXTURE's flags), so a
//!   cell is one of: AGREE (the verdict equals the fixture's); DISAGREE, named
//!   by the flag that the fixture's word and the era word set differently and
//!   that governs the rule the fixture or this crate's refusal names
//!   (`attribute`), or UNATTRIBUTED when no such flag is found (listed by row,
//!   pinned exactly); NOT DRIVABLE, counted by its reason: a vector whose coin
//!   is post-Chronicle under a post-Genesis block word (no node derives a coin
//!   younger than its block). The vectors whose coin was made before Genesis
//!   (no `UTXO_AFTER_GENESIS` in their flags) are a census of their own
//!   (`OLD_COIN_PINS`, #1850): 1,350 rows under each word.
//! * `src/test/data/sighash.json`: every vector's digest through
//!   `SigningContext::compute_sighash` (the node's `SignatureHash` dispatch,
//!   the interpreter's) and `compute_sighash_original_for_signing` against the
//!   fixture's two columns; and per era word, whether a signature carrying the
//!   vector's hash type could reach the digest at all under that word (the
//!   node's `CheckSignatureEncoding` under STRICTENC and `SIGHASH_FORKID`,
//!   bitcoin-sv v1.2.3 `src/script/interpreter.cpp:265-310`: a signature's
//!   hash type is its last byte, defined, carrying FORKID, and carrying
//!   CHRONICLE only under a word with `CHRONICLE`).
//! * `src/script/script_flags.h`, `src/test/scriptflags.cpp`,
//!   `src/script/standard.h`, `src/policy/policy.h` and
//!   `src/verify_script_flags.cpp`: the bits, the names and the node's
//!   assembly of the block and standard words per era, evaluated here from
//!   the node's text and compared with `ScriptFlags::block`,
//!   `ScriptFlags::standard` and `ChainParams::word_for_input`.
//!
//! No verdict of this crate moves: the census counts and pins what the words
//! answer. If the checkout is absent the tests SKIP (print and pass), as the
//! ts-stack census does. When present, every vector is counted in exactly one
//! cell per word and the totals are pinned, so a change of the fixtures, of
//! the words or of the interpreter is a finding this census names.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde_json::Value;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::bsv::sighash::{
    compute_sighash_original_for_signing, parse_transaction, SighashParams, TxSighashCache,
};
use bsv_rs::primitives::hash::sha256;
use bsv_rs::script::{
    LockingScript, ProtocolEra, Script, ScriptChunk, ScriptFlags, SigningContext, UnlockingScript,
    Word,
};
use bsv_rs::transaction::{
    verify_input, InputRefusal, InputRules, Transaction, TransactionInput, TransactionOutput,
};

// ============================================================================
// The checkout
// ============================================================================

/// SHA-256 of the two fixture files at bitcoin-sv v1.2.3 (`6504a3a`), the
/// checkout every pin of this file was audited on (CI's `vectors` gate checks
/// it out at that commit). A checkout of another version is refused by name
/// here rather than read as a moved census.
const SCRIPT_TESTS_SHA256: &str =
    "a77f8b94412ef61e9ee59980ebc682a64212b47a16f06d87f809d91770ba496d";
const SIGHASH_SHA256: &str = "9c1afcaf81e8482f818345efa8a3f0610f6541b975023b58550d50ad2a557f63";

/// The bitcoin-sv checkout, or `None` (SKIP) when it is absent.
///
/// `BSV_NODE_DIR` set names a checkout: one that holds none fails, never
/// skips (CI sets it). Unset, the default path `../bitcoin-sv` is tried, and
/// its absence is a SKIP said on both output streams.
fn node_dir() -> Option<PathBuf> {
    let dir = if let Ok(d) = std::env::var("BSV_NODE_DIR") {
        let dir = PathBuf::from(d);
        assert!(
            dir.join("src/test/data/script_tests.json").is_file(),
            "BSV_NODE_DIR={} holds no bitcoin-sv checkout",
            dir.display()
        );
        dir
    } else {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bitcoin-sv");
        if !dir.join("src/test/data/script_tests.json").is_file() {
            let line = format!(
                "SKIP: bitcoin-sv checkout not found at {} (set BSV_NODE_DIR to a checkout of \
                 bitcoin-sv at v1.2.3; its fixtures are read in place, never copied): the node \
                 census did not run",
                dir.display()
            );
            println!("{line}");
            eprintln!("{line}");
            return None;
        }
        dir
    };
    let digest = |rel: &str| {
        let bytes = std::fs::read(dir.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        hex::encode(sha256(&bytes))
    };
    assert_eq!(
        digest("src/test/data/script_tests.json"),
        SCRIPT_TESTS_SHA256,
        "{}: not the audited bitcoin-sv v1.2.3 (6504a3a) script fixtures",
        dir.display()
    );
    assert_eq!(
        digest("src/test/data/sighash.json"),
        SIGHASH_SHA256,
        "{}: not the audited bitcoin-sv v1.2.3 (6504a3a) digest fixtures",
        dir.display()
    );
    Some(dir)
}

fn read(dir: &Path, rel: &str) -> String {
    std::fs::read_to_string(dir.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

/// The `C++` text with `//` comments removed (the node's headers comment
/// inside their expressions).
fn uncommented(text: &str) -> String {
    text.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn identifiers(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| {
            w.contains('_')
                && w.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_string)
        .collect()
}

/// The text from `start` (after its earliest match) to the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let i = text
        .find(start)
        .unwrap_or_else(|| panic!("`{start}` not found"))
        + start.len();
    let j = text[i..]
        .find(end)
        .unwrap_or_else(|| panic!("`{end}` after `{start}` not found"));
    &text[i..i + j]
}

// ============================================================================
// The node's opcode names and its ParseScript (src/core_read.cpp)
// ============================================================================

/// `init_op_names` (`core_read.cpp:20-35`): every opcode from `OP_PUSHDATA1`
/// below `FIRST_UNDEFINED_OP_VALUE` whose `GetOpName` is not `OP_UNKNOWN`,
/// under its name and its name without `OP_`. Read from the node's
/// `opcodes.h` (the values) and `opcodes.cpp` (the names).
fn node_op_names(dir: &Path) -> HashMap<String, u8> {
    let header = uncommented(&read(dir, "src/script/opcodes.h"));
    let body = between(&header, "enum opcodetype", "};");
    let mut values: HashMap<String, u32> = HashMap::new();
    let mut next = 0u32;
    for entry in body.split(',') {
        let entry = entry.trim().trim_start_matches('{').trim();
        if entry.is_empty() {
            continue;
        }
        let (name, value) = match entry.split_once('=') {
            Some((n, v)) => {
                let v = v.trim();
                let value = if let Some(hex) = v.strip_prefix("0x") {
                    u32::from_str_radix(hex, 16).unwrap()
                } else {
                    values[v]
                };
                (n.trim().to_string(), value)
            }
            None => (entry.to_string(), next),
        };
        next = value + 1;
        values.insert(name, value);
    }
    let first_undefined = values["FIRST_UNDEFINED_OP_VALUE"];
    let source = uncommented(&read(dir, "src/script/opcodes.cpp"));
    let get_op_name = between(&source, "GetOpName(opcodetype opcode)", "\n}");
    let mut names = HashMap::new();
    let mut pending: Vec<u32> = Vec::new();
    for token in get_op_name.split(';') {
        for line in token.lines() {
            let line = line.trim();
            if let Some(case) = line.strip_prefix("case ") {
                let ident = case.trim_end_matches(':').trim();
                pending.push(values[ident]);
            }
            if let Some(ret) = line.strip_prefix("return ") {
                let name = ret.trim().trim_matches('"').to_string();
                for v in std::mem::take(&mut pending) {
                    if (0x4c..first_undefined).contains(&v) && name != "OP_UNKNOWN" {
                        names.insert(name.clone(), v as u8);
                        names.insert(name.replacen("OP_", "", 1), v as u8);
                    }
                }
            }
        }
    }
    names
}

/// `CScriptNum::serialize` of an `int64`.
fn script_num(n: i64) -> Vec<u8> {
    if n == 0 {
        return vec![];
    }
    let neg = n < 0;
    let mut abs = n.unsigned_abs();
    let mut out = Vec::new();
    while abs > 0 {
        out.push((abs & 0xff) as u8);
        abs >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if neg { 0x80 } else { 0 });
    } else if neg {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// `CScript << std::vector<uint8_t>` (`script.h`): the smallest push.
fn push_data(out: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n < 0x4c {
        out.push(n as u8);
    } else if n <= 0xff {
        out.extend([0x4c, n as u8]);
    } else if n <= 0xffff {
        out.push(0x4d);
        out.extend((n as u16).to_le_bytes());
    } else {
        out.push(0x4e);
        out.extend((n as u32).to_le_bytes());
    }
    out.extend_from_slice(data);
}

/// The node's `ParseScript` (`core_read.cpp:37-145`): decimal numbers pushed
/// as `CScript << int64_t` (`-1`, `1` to `16` their opcodes, `0` `OP_0`,
/// else the number's bytes), `0x..` inserted raw, `'..'` pushed, an opcode by
/// either name. The push-size checks only refuse malformed fixtures.
fn parse_node_script(names: &HashMap<String, u8>, text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for w in text.split([' ', '\t', '\n']).filter(|w| !w.is_empty()) {
        // boost's `all` of an empty range is true, so a bare `-` is a number
        // there: `atoi64("-")` is 0, `OP_0` (`core_read.cpp:65-71`).
        let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
        if digits(w) || (w.starts_with('-') && digits(&w[1..])) {
            let n: i64 = if w == "-" { 0 } else { w.parse().unwrap() };
            match n {
                0 => out.push(0x00),
                -1 => out.push(0x4f),
                1..=16 => out.push(0x50 + n as u8),
                _ => push_data(&mut out, &script_num(n)),
            }
        } else if let Some(hex) = w.strip_prefix("0x").filter(|h| !h.is_empty()) {
            out.extend(hex::decode(hex).unwrap_or_else(|_| panic!("bad hex token {w}")));
        } else if w.len() >= 2 && w.starts_with('\'') && w.ends_with('\'') {
            push_data(&mut out, &w.as_bytes()[1..w.len() - 1]);
        } else if let Some(op) = names.get(w) {
            out.push(*op);
        } else {
            panic!("ParseScript would throw on `{w}` in `{text}`");
        }
    }
    out
}

// ============================================================================
// The era words
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EraWord {
    BlockPostGenesis,
    StandardPostGenesis,
    BlockPostChronicle,
    StandardPostChronicle,
}

const WORDS: [EraWord; 4] = [
    EraWord::BlockPostGenesis,
    EraWord::StandardPostGenesis,
    EraWord::BlockPostChronicle,
    EraWord::StandardPostChronicle,
];

impl EraWord {
    fn era(self) -> ProtocolEra {
        match self {
            Self::BlockPostGenesis | Self::StandardPostGenesis => ProtocolEra::PostGenesis,
            _ => ProtocolEra::PostChronicle,
        }
    }

    fn word(self) -> Word {
        match self {
            Self::BlockPostGenesis | Self::BlockPostChronicle => Word::Block,
            _ => Word::Standard,
        }
    }

    /// The word for a coin of `coin` era (`None`: made before Genesis) spent
    /// in a block of this word's era, as the crate assembles it for a live
    /// door.
    fn flags(self, coin: Option<ProtocolEra>) -> ScriptFlags {
        let height = |era: Option<ProtocolEra>| match era {
            None => ProtocolEra::MAINNET_GENESIS_HEIGHT - 1,
            Some(ProtocolEra::PostGenesis) => ProtocolEra::MAINNET_GENESIS_HEIGHT,
            Some(ProtocolEra::PostChronicle) => ProtocolEra::MAINNET_CHRONICLE_HEIGHT,
            other => panic!("unknown variant: {other:?}"),
        };
        ChainParams::mainnet()
            .word_for_input(
                self.word(),
                Some(height(Some(self.era()))),
                Some(height(coin)),
            )
            .unwrap()
    }
}

/// The rules a word enforces at a transaction version, by the node's names:
/// the word's bits less those the node's malleability gate switches off for a
/// version of 2 or above under `CHRONICLE` (`EnforceNonMalleability`,
/// `interpreter.cpp:40-44`; the push-only rule `:2321-2334`).
fn effective(flags: &BTreeSet<String>, version: i32) -> BTreeSet<String> {
    let mut out = flags.clone();
    if flags.contains("CHRONICLE") && version > 1 {
        for f in [
            "MINIMALDATA",
            "LOW_S",
            "CLEANSTACK",
            "NULLDUMMY",
            "NULLFAIL",
            "MINIMALIF",
            "SIGPUSHONLY",
        ] {
            out.remove(f);
        }
    }
    // The push-only rule binds only post-Genesis before Chronicle or under
    // Chronicle at a version of 1 or below (`interpreter.cpp:2321-2334`).
    if !flags.contains("GENESIS") && !flags.contains("CHRONICLE") {
        out.remove("SIGPUSHONLY");
    }
    out
}

/// The flags that govern the rule a node script error names: the fixture's
/// word set one of them where the era word does not (or the reverse) when the
/// verdicts part. Read from the node's interpreter (`interpreter.cpp` at
/// v1.2.3: `CheckSignatureEncoding` `:265-310`, `CheckPubKeyEncoding`
/// `:312-327`, `CheckMinimalPush`, the CLEANSTACK, NULLDUMMY, NULLFAIL,
/// MINIMALIF and NOPs sites) and from this crate's refusal words for the
/// same rules.
fn governing_flags_of_node_error(code: &str) -> &'static [&'static str] {
    match code {
        "MINIMALDATA" | "SCRIPTNUM_MINENCODE" => &["MINIMALDATA"],
        "MINIMALIF" => &["MINIMALIF"],
        "DISCOURAGE_UPGRADABLE_NOPS" => &["DISCOURAGE_UPGRADABLE_NOPS"],
        "CLEANSTACK" => &["CLEANSTACK"],
        "SIG_NULLDUMMY" => &["NULLDUMMY"],
        "NULLFAIL" => &["NULLFAIL"],
        "SIG_DER" => &["DERSIG", "STRICTENC", "LOW_S"],
        "SIG_HIGH_S" => &["LOW_S"],
        "SIG_HASHTYPE" => &["STRICTENC"],
        "PUBKEYTYPE" => &["STRICTENC", "COMPRESSED_PUBKEYTYPE"],
        "SIG_PUSHONLY" => &["SIGPUSHONLY"],
        "UNSATISFIED_LOCKTIME" | "NEGATIVE_LOCKTIME" => {
            &["CHECKLOCKTIMEVERIFY", "CHECKSEQUENCEVERIFY"]
        }
        _ => &[],
    }
}

/// The flag governing a refusal this crate gave, read from its words (the
/// interpreter's sentences at `src/script/spend/`).
fn governing_flags_of_refusal(message: &str) -> &'static [&'static str] {
    let table: &[(&str, &[&str])] = &[
        ("SIGHASH_FORKID", &["SIGHASH_FORKID"]),
        ("fork ID", &["SIGHASH_FORKID"]),
        ("forkid", &["SIGHASH_FORKID"]),
        ("push operations", &["SIGPUSHONLY"]),
        ("minimally", &["MINIMALDATA"]),
        ("Non-minimally", &["MINIMALDATA"]),
        ("clean stack", &["CLEANSTACK"]),
        ("NULLFAIL", &["NULLFAIL"]),
        ("must be empty", &["NULLFAIL"]),
        ("requires failing signatures", &["NULLFAIL"]),
        ("dummy", &["NULLDUMMY"]),
        ("low S", &["LOW_S"]),
        ("MINIMALIF", &["MINIMALIF"]),
        ("discouraged", &["DISCOURAGE_UPGRADABLE_NOPS"]),
        (
            "SCRIPT_ERR_UNSATISFIED_LOCKTIME",
            &["CHECKLOCKTIMEVERIFY", "CHECKSEQUENCEVERIFY"],
        ),
        (
            "signature format is invalid",
            &["DERSIG", "STRICTENC", "LOW_S"],
        ),
        ("hash type", &["STRICTENC"]),
        ("public key", &["STRICTENC", "COMPRESSED_PUBKEYTYPE"]),
    ];
    table
        .iter()
        .find(|(needle, _)| message.contains(needle))
        .map_or(&[], |(_, flags)| *flags)
}

// ============================================================================
// script_tests.json
// ============================================================================

struct ScriptVector {
    row: usize,
    amount: u64,
    version: i32,
    script_sig: Vec<u8>,
    script_pub_key: Vec<u8>,
    flags: BTreeSet<String>,
    expected: String,
}

fn script_vectors(dir: &Path, names: &HashMap<String, u8>) -> (Vec<ScriptVector>, usize) {
    let all: Value = serde_json::from_str(&read(dir, "src/test/data/script_tests.json")).unwrap();
    let mut out = Vec::new();
    let mut comments = 0;
    for (row, v) in all.as_array().unwrap().iter().enumerate() {
        let a = v.as_array().unwrap();
        let mut pos = 0;
        let mut amount = 0u64;
        if let Some(w) = a.first().and_then(Value::as_array) {
            // AmountFromValue: the amount in coins (script_tests.cpp:1497-1500).
            amount = (w[0].as_f64().unwrap() * 1e8).round() as u64;
            pos = 1;
        }
        if a.len() < 4 + pos {
            assert_eq!(a.len(), 1, "row {row}: a bad test the node refuses");
            comments += 1;
            continue;
        }
        let text = |i: usize| a[pos + i].as_str().unwrap();
        let mut flags: BTreeSet<String> = text(3)
            .split(',')
            .map(str::trim)
            .filter(|f| !f.is_empty() && *f != "NONE")
            .map(str::to_string)
            .collect();
        // DoTest: CLEANSTACK implies P2SH (script_tests.cpp:281-282).
        if flags.contains("CLEANSTACK") {
            flags.insert("P2SH".into());
        }
        out.push(ScriptVector {
            row,
            amount,
            version: text(0).parse().unwrap(),
            script_sig: parse_node_script(names, text(1)),
            script_pub_key: parse_node_script(names, text(2)),
            flags,
            expected: text(4).to_string(),
        });
    }
    (out, comments)
}

/// The spending transaction's bytes (`BuildCreditingTransaction`,
/// `BuildSpendingTransaction`, `script_tests.cpp:236-271`).
fn spending_bytes(v: &ScriptVector) -> Vec<u8> {
    let mut credit_in = TransactionInput::new("00".repeat(32).parse().unwrap(), 0xffff_ffff);
    credit_in.unlocking_script = Some(UnlockingScript::from_chunks(vec![
        ScriptChunk::new_opcode(0x00),
        ScriptChunk::new_opcode(0x00),
    ]));
    credit_in.sequence = 0xffff_ffff;
    let credit = Transaction::with_params(
        1,
        vec![credit_in],
        vec![TransactionOutput {
            satoshis: Some(v.amount),
            locking_script: LockingScript::from_binary(&v.script_pub_key).unwrap(),
            change: false,
        }],
        0,
    );
    let mut spend_in = TransactionInput::new(credit.txid(), 0);
    spend_in.unlocking_script = Some(UnlockingScript::from_binary(&v.script_sig).unwrap());
    spend_in.sequence = 0xffff_ffff;
    Transaction::with_params(
        v.version as u32,
        vec![spend_in],
        vec![TransactionOutput {
            satoshis: Some(v.amount),
            locking_script: LockingScript::new(),
            change: false,
        }],
        0,
    )
    .to_binary()
}

#[derive(Default)]
struct WordCensus {
    agree: usize,
    disagree_attributed: BTreeMap<String, usize>,
    unattributed: Vec<(usize, String)>,
    not_drivable: BTreeMap<&'static str, usize>,
}

const COIN_AFTER_BLOCK: &str =
    "post-Chronicle coin under a post-Genesis block word: no node derives it";

fn judge(v: &ScriptVector, tx: &[u8], flags: ScriptFlags) -> Result<(), String> {
    let rules = InputRules::under(flags).expect("an era word the interpreter honors");
    match verify_input(&v.script_pub_key, v.amount, tx, 0, &rules) {
        Ok(_) => Ok(()),
        Err(InputRefusal::Invalid(e)) => Err(e.message.clone()),
        Err(other) => panic!("row {}: not a verdict: {:?}", v.row, other),
    }
}

/// Whether the locking script is the P2SH form (`CScript::IsP2SH`).
fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script.starts_with(&[0xa9, 0x14]) && script.ends_with(&[0x87])
}

fn drive_scripts<'a>(
    vectors: impl Iterator<Item = &'a ScriptVector>,
) -> BTreeMap<EraWord, WordCensus> {
    let mut census: BTreeMap<EraWord, WordCensus> = BTreeMap::new();
    for v in vectors {
        let tx = spending_bytes(v);
        let coin = if v.flags.contains("UTXO_AFTER_CHRONICLE") {
            Some(ProtocolEra::PostChronicle)
        } else if v.flags.contains("UTXO_AFTER_GENESIS") {
            Some(ProtocolEra::PostGenesis)
        } else {
            None
        };
        for w in WORDS {
            let cell = census.entry(w).or_default();
            if coin == Some(ProtocolEra::PostChronicle) && w.era() == ProtocolEra::PostGenesis {
                *cell.not_drivable.entry(COIN_AFTER_BLOCK).or_default() += 1;
                continue;
            }
            let word = w.flags(coin);
            let got = judge(v, &tx, word);
            let expected_ok = v.expected == "OK";
            if got.is_ok() == expected_ok {
                cell.agree += 1;
                continue;
            }
            let word_names: BTreeSet<String> =
                word.names().into_iter().map(str::to_string).collect();
            let theirs = effective(&v.flags, v.version);
            let ours = effective(&word_names, v.version);
            // The fixture refused, the word did not: a rule the fixture's word
            // carries and the era word does not. The fixture passed, the word
            // refused: a rule the era word carries and the fixture's does not.
            let found = match &got {
                Ok(()) => governing_flags_of_node_error(&v.expected)
                    .iter()
                    .find(|f| theirs.contains(**f) && !ours.contains(**f))
                    .map(|f| {
                        format!(
                            "fixture {} refuses under {}, the word lacks it",
                            v.expected, f
                        )
                    })
                    // The one flag whose absence refuses: a FORKID hash type
                    // where the flags do not enable it (`interpreter.cpp:296-299`).
                    .or_else(|| {
                        (v.expected == "ILLEGAL_FORKID"
                            && ours.contains("SIGHASH_FORKID")
                            && !theirs.contains("SIGHASH_FORKID"))
                        .then(|| FIXTURE_NO_FORKID.to_string())
                    }),
                Err(message) => governing_flags_of_refusal(message)
                    .iter()
                    .find(|f| ours.contains(**f) && !theirs.contains(**f))
                    .map(|f| format!("the word refuses under {f}, the fixture's flags lack it"))
                    // The redeem script runs under P2SH alone, and may fail by
                    // any rule (`interpreter.cpp:2380-2438`).
                    .or_else(|| {
                        (coin.is_none()
                            && is_p2sh(&v.script_pub_key)
                            && ours.contains("P2SH")
                            && !theirs.contains("P2SH"))
                        .then(|| WORD_P2SH.to_string())
                    }),
            };
            match found {
                Some(class) => *cell.disagree_attributed.entry(class).or_default() += 1,
                None => cell.unattributed.push((
                    v.row,
                    format!(
                        "expected {}, got {:?} (flags {:?}, v{})",
                        v.expected, got, v.flags, v.version
                    ),
                )),
            }
        }
    }
    census
}

// ============================================================================
// sighash.json
// ============================================================================

struct SighashVector {
    row: usize,
    raw_tx: Vec<u8>,
    script: Vec<u8>,
    input_index: usize,
    hash_type: u32,
    regular: String,
    original: String,
}

fn sighash_vectors(dir: &Path) -> Vec<SighashVector> {
    let all: Value = serde_json::from_str(&read(dir, "src/test/data/sighash.json")).unwrap();
    all.as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, v)| v.as_array().unwrap().len() >= 6)
        .map(|(row, v)| SighashVector {
            row,
            raw_tx: hex::decode(v[0].as_str().unwrap()).unwrap(),
            script: hex::decode(v[1].as_str().unwrap()).unwrap(),
            input_index: v[2].as_u64().unwrap() as usize,
            // The fixture writes the int32 as a JSON number, negative for a
            // high bit (sighash_tests.cpp's `nHashType`).
            hash_type: v[3].as_i64().unwrap() as i32 as u32,
            regular: v[4].as_str().unwrap().to_string(),
            original: v[5].as_str().unwrap().to_string(),
        })
        .collect()
}

fn display(mut digest: [u8; 32]) -> String {
    digest.reverse();
    hex::encode(digest)
}

/// Whether a signature with hash type `hash_type` can reach a digest under
/// `word`: a signature carries one byte (`GetHashType` reads the last byte of
/// the signature, `interpreter.cpp`), so a wider hash type is no signature's;
/// then `CheckSignatureEncoding` under STRICTENC (`:290-307`): a defined base
/// type, FORKID set since the word enables it, CHRONICLE set only where the
/// word carries `CHRONICLE`.
fn reachable(hash_type: u32, word: ScriptFlags) -> Result<(), &'static str> {
    if hash_type > 0xff {
        return Err("hash type wider than the byte a signature carries");
    }
    let base = hash_type & !(0x20 | 0x40 | 0x80);
    if !(1..=3).contains(&base) {
        return Err("undefined base type: SIG_HASHTYPE under STRICTENC");
    }
    if hash_type & 0x20 != 0 && !word.contains(ScriptFlags::CHRONICLE) {
        return Err("CHRONICLE bit under a word without CHRONICLE: ILLEGAL_CHRONICLE");
    }
    if hash_type & 0x40 == 0 {
        return Err("no FORKID bit under a word that enables it: MUST_USE_FORKID");
    }
    Ok(())
}

// ============================================================================
// The tests
// ============================================================================

/// The census pinned (audited on bitcoin-sv v1.2.3, `6504a3a`): per era word,
/// (agree, attributed disagreements, unattributed, coin after block), over the
/// vectors of a coin made at or after Genesis. A total that moves is a finding:
/// read the census print before repinning.
const SCRIPT_PINS: [(EraWord, [usize; 4]); 4] = [
    (EraWord::BlockPostGenesis, [89, 2, 0, 42]),
    (EraWord::StandardPostGenesis, [72, 19, 0, 42]),
    (EraWord::BlockPostChronicle, [116, 17, 0, 0]),
    (EraWord::StandardPostChronicle, [92, 41, 0, 0]),
];

/// The same census over the vectors of a coin made before Genesis (#1850).
/// Until then each word counted these 1,350 rows as not drivable; no other
/// number of this file moved.
const OLD_COIN_PINS: [(EraWord, [usize; 4]); 4] = [
    (EraWord::BlockPostGenesis, [1054, 296, 0, 0]),
    (EraWord::StandardPostGenesis, [959, 391, 0, 0]),
    (EraWord::BlockPostChronicle, [1054, 296, 0, 0]),
    (EraWord::StandardPostChronicle, [959, 391, 0, 0]),
];

const FIXTURE_NO_FORKID: &str =
    "fixture ILLEGAL_FORKID refuses for want of SIGHASH_FORKID, the word sets it";
const WORD_P2SH: &str = "the word runs the redeem script under P2SH, the fixture's flags lack it";
const FIXTURE_CLEANSTACK: &str = "fixture CLEANSTACK refuses under CLEANSTACK, the word lacks it";
const WORD_CLEANSTACK: &str = "the word refuses under CLEANSTACK, the fixture's flags lack it";
const WORD_SIGPUSHONLY: &str = "the word refuses under SIGPUSHONLY, the fixture's flags lack it";
const WORD_MINIMALDATA: &str = "the word refuses under MINIMALDATA, the fixture's flags lack it";

const FIXTURE_DISCOURAGE_UPGRADABLE_NOPS: &str = "fixture DISCOURAGE_UPGRADABLE_NOPS refuses under DISCOURAGE_UPGRADABLE_NOPS, the word lacks it";
const FIXTURE_MINIMALDATA: &str =
    "fixture MINIMALDATA refuses under MINIMALDATA, the word lacks it";
const FIXTURE_MINIMALIF: &str = "fixture MINIMALIF refuses under MINIMALIF, the word lacks it";
const FIXTURE_SCRIPTNUM_MINENCODE: &str =
    "fixture SCRIPTNUM_MINENCODE refuses under MINIMALDATA, the word lacks it";
const WORD_CHECKLOCKTIMEVERIFY: &str =
    "the word refuses under CHECKLOCKTIMEVERIFY, the fixture's flags lack it";
const WORD_DERSIG: &str = "the word refuses under DERSIG, the fixture's flags lack it";
const WORD_LOW_S: &str = "the word refuses under LOW_S, the fixture's flags lack it";
const WORD_NULLFAIL: &str = "the word refuses under NULLFAIL, the fixture's flags lack it";
const WORD_SIGHASH_FORKID: &str =
    "the word refuses under SIGHASH_FORKID, the fixture's flags lack it";
const WORD_STRICTENC: &str = "the word refuses under STRICTENC, the fixture's flags lack it";
const WORD_DISCOURAGE_UPGRADABLE_NOPS: &str =
    "the word refuses under DISCOURAGE_UPGRADABLE_NOPS, the fixture's flags lack it";
const WORD_NULLDUMMY: &str = "the word refuses under NULLDUMMY, the fixture's flags lack it";

/// The attributed disagreements by class, per word.
const ATTRIBUTED_PINS: &[(EraWord, &str, usize)] = &[
    (EraWord::BlockPostGenesis, FIXTURE_CLEANSTACK, 1),
    (EraWord::BlockPostGenesis, WORD_SIGPUSHONLY, 1),
    (EraWord::StandardPostGenesis, WORD_CLEANSTACK, 18),
    (EraWord::StandardPostGenesis, WORD_SIGPUSHONLY, 1),
    (EraWord::BlockPostChronicle, FIXTURE_CLEANSTACK, 1),
    (EraWord::BlockPostChronicle, WORD_SIGPUSHONLY, 16),
    (EraWord::StandardPostChronicle, WORD_CLEANSTACK, 22),
    (EraWord::StandardPostChronicle, WORD_MINIMALDATA, 3),
    (EraWord::StandardPostChronicle, WORD_SIGPUSHONLY, 16),
];

/// The same over the vectors of a coin made before Genesis: each number is the
/// rows of its class, which names the flag that parts the two answers.
const OLD_COIN_ATTRIBUTED_PINS: &[(EraWord, &str, usize)] = &[
    (
        EraWord::BlockPostGenesis,
        FIXTURE_DISCOURAGE_UPGRADABLE_NOPS,
        9,
    ),
    (EraWord::BlockPostGenesis, FIXTURE_NO_FORKID, 1),
    (EraWord::BlockPostGenesis, FIXTURE_MINIMALDATA, 21),
    (EraWord::BlockPostGenesis, FIXTURE_MINIMALIF, 7),
    (EraWord::BlockPostGenesis, FIXTURE_SCRIPTNUM_MINENCODE, 54),
    (EraWord::BlockPostGenesis, WORD_CHECKLOCKTIMEVERIFY, 1),
    (EraWord::BlockPostGenesis, WORD_DERSIG, 16),
    (EraWord::BlockPostGenesis, WORD_LOW_S, 1),
    (EraWord::BlockPostGenesis, WORD_NULLFAIL, 4),
    (EraWord::BlockPostGenesis, WORD_SIGHASH_FORKID, 25),
    (EraWord::BlockPostGenesis, WORD_SIGPUSHONLY, 148),
    (EraWord::BlockPostGenesis, WORD_STRICTENC, 8),
    (EraWord::BlockPostGenesis, WORD_P2SH, 1),
    (EraWord::StandardPostGenesis, FIXTURE_NO_FORKID, 1),
    (EraWord::StandardPostGenesis, FIXTURE_MINIMALIF, 7),
    (EraWord::StandardPostGenesis, WORD_CLEANSTACK, 87),
    (EraWord::StandardPostGenesis, WORD_DERSIG, 16),
    (
        EraWord::StandardPostGenesis,
        WORD_DISCOURAGE_UPGRADABLE_NOPS,
        1,
    ),
    (EraWord::StandardPostGenesis, WORD_LOW_S, 1),
    (EraWord::StandardPostGenesis, WORD_MINIMALDATA, 90),
    (EraWord::StandardPostGenesis, WORD_NULLDUMMY, 2),
    (EraWord::StandardPostGenesis, WORD_NULLFAIL, 4),
    (EraWord::StandardPostGenesis, WORD_SIGHASH_FORKID, 25),
    (EraWord::StandardPostGenesis, WORD_SIGPUSHONLY, 148),
    (EraWord::StandardPostGenesis, WORD_STRICTENC, 8),
    (EraWord::StandardPostGenesis, WORD_P2SH, 1),
    (
        EraWord::BlockPostChronicle,
        FIXTURE_DISCOURAGE_UPGRADABLE_NOPS,
        9,
    ),
    (EraWord::BlockPostChronicle, FIXTURE_NO_FORKID, 1),
    (EraWord::BlockPostChronicle, FIXTURE_MINIMALDATA, 21),
    (EraWord::BlockPostChronicle, FIXTURE_MINIMALIF, 7),
    (EraWord::BlockPostChronicle, FIXTURE_SCRIPTNUM_MINENCODE, 54),
    (EraWord::BlockPostChronicle, WORD_CHECKLOCKTIMEVERIFY, 1),
    (EraWord::BlockPostChronicle, WORD_DERSIG, 16),
    (EraWord::BlockPostChronicle, WORD_LOW_S, 1),
    (EraWord::BlockPostChronicle, WORD_NULLFAIL, 4),
    (EraWord::BlockPostChronicle, WORD_SIGHASH_FORKID, 25),
    (EraWord::BlockPostChronicle, WORD_SIGPUSHONLY, 148),
    (EraWord::BlockPostChronicle, WORD_STRICTENC, 8),
    (EraWord::BlockPostChronicle, WORD_P2SH, 1),
    (EraWord::StandardPostChronicle, FIXTURE_NO_FORKID, 1),
    (EraWord::StandardPostChronicle, FIXTURE_MINIMALIF, 7),
    (EraWord::StandardPostChronicle, WORD_CLEANSTACK, 87),
    (EraWord::StandardPostChronicle, WORD_DERSIG, 16),
    (
        EraWord::StandardPostChronicle,
        WORD_DISCOURAGE_UPGRADABLE_NOPS,
        1,
    ),
    (EraWord::StandardPostChronicle, WORD_LOW_S, 1),
    (EraWord::StandardPostChronicle, WORD_MINIMALDATA, 90),
    (EraWord::StandardPostChronicle, WORD_NULLDUMMY, 2),
    (EraWord::StandardPostChronicle, WORD_NULLFAIL, 4),
    (EraWord::StandardPostChronicle, WORD_SIGHASH_FORKID, 25),
    (EraWord::StandardPostChronicle, WORD_SIGPUSHONLY, 148),
    (EraWord::StandardPostChronicle, WORD_STRICTENC, 8),
    (EraWord::StandardPostChronicle, WORD_P2SH, 1),
];

/// The disagreements no flag difference names, by fixture row, per word.
const UNATTRIBUTED_PINS: &[(EraWord, usize)] = &[];

const SCRIPT_VECTORS: usize = 1483;

/// Those of a coin made before Genesis.
const OLD_COIN_VECTORS: usize = 1350;

/// The comment rows of `script_tests.json` (one string each, skipped as the
/// node skips them).
const COMMENT_ROWS: usize = 66;

#[test]
fn the_node_script_fixtures_under_the_era_words_are_a_pinned_census_1059() {
    let Some(dir) = node_dir() else { return };
    let names = node_op_names(&dir);
    let (vectors, comments) = script_vectors(&dir, &names);
    println!(
        "script_tests.json: {} vectors, {} comment rows",
        vectors.len(),
        comments
    );
    assert_eq!(vectors.len(), SCRIPT_VECTORS, "the fixture count moved");
    assert_eq!(comments, COMMENT_ROWS, "the comment rows moved");
    let old = |v: &&ScriptVector| !v.flags.contains("UTXO_AFTER_GENESIS");
    let coins = vectors.iter().filter(|v| !old(v));
    assert_census(
        SCRIPT_VECTORS - OLD_COIN_VECTORS,
        &drive_scripts(coins),
        &SCRIPT_PINS,
        ATTRIBUTED_PINS,
    );
    let old_coins = vectors.iter().filter(old);
    assert_census(
        OLD_COIN_VECTORS,
        &drive_scripts(old_coins),
        &OLD_COIN_PINS,
        OLD_COIN_ATTRIBUTED_PINS,
    );
}

/// One census against its pins: every vector in one cell of each word, the
/// totals, the attributed classes, and no disagreement left without a flag.
fn assert_census(
    vectors: usize,
    census: &BTreeMap<EraWord, WordCensus>,
    pins: &[(EraWord, [usize; 4])],
    attributed_pins: &[(EraWord, &str, usize)],
) {
    let mut unattributed = Vec::new();
    for (w, c) in census {
        let attributed: usize = c.disagree_attributed.values().sum();
        let not_drivable: usize = c.not_drivable.values().sum();
        println!(
            "{:?}: agree={} disagree_attributed={} unattributed={} not_drivable={} \
             (total {})",
            w,
            c.agree,
            attributed,
            c.unattributed.len(),
            not_drivable,
            c.agree + attributed + c.unattributed.len() + not_drivable
        );
        for (class, n) in &c.disagree_attributed {
            println!("  attributed[{class}] = {n}");
        }
        for (reason, n) in &c.not_drivable {
            println!("  not_drivable[{reason}] = {n}");
        }
        for (row, detail) in &c.unattributed {
            println!("  UNATTRIBUTED row {row}: {detail}");
            unattributed.push((*w, *row));
        }
        assert_eq!(
            c.agree + attributed + c.unattributed.len() + not_drivable,
            vectors,
            "every vector in exactly one cell of {w:?}"
        );
    }
    let got: Vec<(EraWord, [usize; 4])> = census
        .iter()
        .map(|(w, c)| {
            (
                *w,
                [
                    c.agree,
                    c.disagree_attributed.values().sum(),
                    c.unattributed.len(),
                    *c.not_drivable.get(COIN_AFTER_BLOCK).unwrap_or(&0),
                ],
            )
        })
        .collect();
    assert_eq!(got, pins.to_vec(), "the census moved: audit it");
    let classes: Vec<(EraWord, &str, usize)> = census
        .iter()
        .flat_map(|(w, c)| {
            c.disagree_attributed
                .iter()
                .map(move |(class, n)| (*w, class.as_str(), *n))
        })
        .collect();
    assert_eq!(
        classes,
        attributed_pins.to_vec(),
        "the attributed classes moved"
    );
    assert_eq!(
        unattributed,
        UNATTRIBUTED_PINS.to_vec(),
        "unattributed moved"
    );
}

/// Per word: (reachable and equal, reachable and different, unreachable).
/// Every hash type of the node's digest fixtures is a random 32-bit value
/// (`sighash_tests.cpp`'s generator), wider than the one byte a signature
/// carries, so no signature under any word reaches one of these digests: the
/// fixtures pin the digest function, which takes no word, and the census says
/// so per word rather than dropping them. The per-word columns pin only that
/// the fixtures carry no one-byte hash type; a word-reachable digest census
/// needs vectors the fixture does not hold.
const SIGHASH_PINS: [(EraWord, [usize; 3]); 4] = [
    (EraWord::BlockPostGenesis, [0, 0, 1000]),
    (EraWord::StandardPostGenesis, [0, 0, 1000]),
    (EraWord::BlockPostChronicle, [0, 0, 1000]),
    (EraWord::StandardPostChronicle, [0, 0, 1000]),
];

/// Per word, the reasons the unreachable vectors are counted under, with
/// their counts.
const WIDER: &str = "hash type wider than the byte a signature carries";
const SIGHASH_UNREACHABLE_PINS: [(EraWord, &str, usize); 4] = [
    (EraWord::BlockPostGenesis, WIDER, 1000),
    (EraWord::StandardPostGenesis, WIDER, 1000),
    (EraWord::BlockPostChronicle, WIDER, 1000),
    (EraWord::StandardPostChronicle, WIDER, 1000),
];

const SIGHASH_VECTORS: usize = 1000;

/// (dispatched to BIP143, dispatched to the original digest): the node's
/// `SignatureHash` takes BIP143 exactly when the hash type carries FORKID and
/// not CHRONICLE (`interpreter.cpp:2112-2124`), and its test checks the two
/// columns part exactly then (`sighash_tests.cpp:154-160`).
const SIGHASH_DISPATCH_PINS: (usize, usize) = (254, 746);

#[test]
fn the_node_digest_fixtures_through_the_interpreters_dispatch_and_the_era_words_1059() {
    let Some(dir) = node_dir() else { return };
    let vectors = sighash_vectors(&dir);
    let mut failures = Vec::new();
    let mut regular_by_row = HashMap::new();
    let mut dispatch = (0usize, 0usize);
    let mut through_caches = 0usize;
    for v in &vectors {
        let script = Script::from_binary(&v.script).unwrap();
        let regular = SigningContext::new(&v.raw_tx, v.input_index, 0, &script)
            .compute_sighash(v.hash_type)
            .map(display);
        let tx = parse_transaction(&v.raw_tx).unwrap();
        let original = display(compute_sighash_original_for_signing(&SighashParams {
            version: tx.version,
            inputs: &tx.inputs,
            outputs: &tx.outputs,
            locktime: tx.locktime,
            input_index: v.input_index,
            subscript: &v.script,
            satoshis: 0,
            scope: v.hash_type,
        }));
        if original != v.original {
            failures.push(format!("row {}: original digest {}", v.row, original));
        }
        // The caches the interpreter reads (#1851): the owned one, and the one that reads the
        // bytes in place, in the builds that have its test door (the `vectors` gate's).
        let owned = TxSighashCache::new(tx.version, tx.inputs, tx.outputs, tx.locktime);
        let owned = owned.sighash_dispatched_for_signing(v.input_index, &v.script, 0, v.hash_type);
        #[cfg(feature = "internal-test-doors")]
        let in_place = bsv_rs::transaction::digest_in_place_for_test(
            &v.raw_tx,
            v.input_index,
            &v.script,
            0,
            v.hash_type,
        );
        #[cfg(not(feature = "internal-test-doors"))]
        let in_place = None;
        let caches = [Some(owned), in_place];
        let agree = caches
            .into_iter()
            .flatten()
            .filter(|d| display(*d) == v.regular);
        through_caches += agree.count();
        match &regular {
            Ok(r) if *r == v.regular => {}
            other => failures.push(format!("row {}: dispatched digest {:?}", v.row, other)),
        }
        let bip143 = v.hash_type & 0x40 != 0 && v.hash_type & 0x20 == 0;
        if bip143 {
            dispatch.0 += 1;
        } else {
            dispatch.1 += 1;
        }
        if (v.regular != v.original) != bip143 {
            failures.push(format!(
                "row {}: the two columns part off the dispatch",
                v.row
            ));
        }
        regular_by_row.insert(v.row, regular.ok() == Some(v.regular.clone()));
    }
    let mut got = Vec::new();
    let mut unreachable = Vec::new();
    for w in WORDS {
        let word = w.flags(Some(w.era()));
        let mut cells = [0usize; 3];
        let mut reasons: BTreeMap<&str, usize> = BTreeMap::new();
        for v in &vectors {
            match reachable(v.hash_type, word) {
                Ok(()) if regular_by_row[&v.row] => cells[0] += 1,
                Ok(()) => cells[1] += 1,
                Err(reason) => {
                    cells[2] += 1;
                    *reasons.entry(reason).or_default() += 1;
                }
            }
        }
        println!(
            "{:?}: reachable_equal={} reachable_different={} unreachable={}",
            w, cells[0], cells[1], cells[2]
        );
        for (r, n) in reasons {
            println!("  unreachable[{r}] = {n}");
            unreachable.push((w, r, n));
        }
        got.push((w, cells));
    }
    println!(
        "sighash.json: {} vectors, {} failures",
        vectors.len(),
        failures.len()
    );
    assert!(failures.is_empty(), "digest failures: {failures:#?}");
    let caches = 1 + usize::from(cfg!(feature = "internal-test-doors"));
    println!("through {caches} caches: {through_caches} recorded digests");
    assert_eq!(through_caches, caches * SIGHASH_VECTORS);
    println!("dispatch: bip143={} original={}", dispatch.0, dispatch.1);
    assert_eq!(vectors.len(), SIGHASH_VECTORS, "the fixture count moved");
    assert_eq!(dispatch, SIGHASH_DISPATCH_PINS, "the dispatch census moved");
    assert_eq!(got, SIGHASH_PINS.to_vec(), "the census moved: audit it");
    assert_eq!(
        unreachable,
        SIGHASH_UNREACHABLE_PINS.to_vec(),
        "the unreachable reasons moved"
    );
}

/// The node's bit values (`script_flags.h`) under the node's names
/// (`test/scriptflags.cpp`'s `mapFlagNames`), against `ScriptFlags`.
fn node_bits(dir: &Path) -> (HashMap<String, u32>, BTreeMap<String, u32>) {
    let header = uncommented(&read(dir, "src/script/script_flags.h"));
    let mut by_ident = HashMap::new();
    for line in header.lines() {
        let line = line.trim().trim_end_matches(',');
        if let Some((ident, value)) = line.split_once('=') {
            let (ident, value) = (ident.trim(), value.trim());
            if !ident.starts_with("SCRIPT_") {
                continue;
            }
            let bits = if value == "0" {
                0
            } else {
                let shift = between(value, "<<", ")").trim().parse::<u32>().unwrap();
                1u32 << shift
            };
            by_ident.insert(ident.to_string(), bits);
        }
    }
    let names_src = read(dir, "src/test/scriptflags.cpp");
    let table = between(&names_src, "mapFlagNames = {", "};");
    let mut by_name = BTreeMap::new();
    for entry in table.split('}') {
        // Every entry after the earliest opens with the comma that ends the
        // one before it.
        let entry = entry.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if let Some((name, ident)) = entry
            .split_once(',')
            .and_then(|(a, b)| Some((a.split('"').nth(1)?.to_string(), b.trim().to_string())))
        {
            by_name.insert(name, by_ident[&ident]);
        }
    }
    (by_ident, by_name)
}

/// The union of the identifiers in a `C++` expression, each a flag or an
/// earlier constant.
fn union(expr: &str, known: &HashMap<String, u32>) -> u32 {
    identifiers(expr).iter().fold(0, |acc, i| {
        acc | known
            .get(i)
            .copied()
            .unwrap_or_else(|| panic!("unknown identifier {i} in `{expr}`"))
    })
}

/// The entries of the node's `mapFlagNames` (`test/scriptflags.cpp`).
const NODE_FLAG_NAMES: usize = 20;

#[test]
fn the_era_words_are_the_nodes_assembly_read_from_its_source_1059() {
    let Some(dir) = node_dir() else { return };
    let (mut known, by_name) = node_bits(&dir);
    // `mapFlagNames` holds 20 names at v1.2.3 (`NONE` among them): every one
    // read, so the comparisons below are over the whole table.
    assert_eq!(by_name.len(), NODE_FLAG_NAMES, "the node's flag names read");
    // The names and the bits: every node name is a `ScriptFlags` name with the
    // same bit, and the reverse.
    for (name, bits) in &by_name {
        assert_eq!(
            ScriptFlags::from_names([name.as_str()]).unwrap().bits(),
            *bits,
            "{name}"
        );
    }
    let all_ours: BTreeSet<&str> = ScriptFlags::from_bits(by_name.values().fold(0, |a, b| a | b))
        .unwrap()
        .names()
        .into_iter()
        .collect();
    let all_theirs: BTreeSet<&str> = by_name
        .keys()
        .map(String::as_str)
        .filter(|n| *n != "NONE")
        .collect();
    assert_eq!(all_ours, all_theirs);
    // Bit by bit: every name `ScriptFlags` gives a single bit is a node name
    // of that bit.
    for i in 0..32 {
        if let Ok(f) = ScriptFlags::from_bits(1u32 << i) {
            for n in f.names() {
                assert_eq!(
                    by_name.get(n),
                    Some(&(1u32 << i)),
                    "{n} is no node flag name of bit {i}"
                );
            }
        }
    }

    // MandatoryScriptVerifyFlags (standard.h), STANDARD_SCRIPT_VERIFY_FLAGS
    // and the two standard sets (policy.h).
    let standard_h = uncommented(&read(&dir, "src/script/standard.h"));
    for name in [
        "PRE_CHRONICLE_MANDATORY_SCRIPT_VERIFY_FLAGS",
        "POST_CHRONICLE_MANDATORY_SCRIPT_VERIFY_FLAGS",
    ] {
        let v = union(between(&standard_h, &format!("{name} ="), ";"), &known);
        known.insert(name.to_string(), v);
    }
    let policy_h = uncommented(&read(&dir, "src/policy/policy.h"));
    let v = union(
        between(&policy_h, "STANDARD_SCRIPT_VERIFY_FLAGS =", ","),
        &known,
    );
    known.insert("STANDARD_SCRIPT_VERIFY_FLAGS".into(), v);
    for name in [
        "PRE_CHRONICLE_STANDARD_SCRIPT_VERIFY_FLAGS",
        "POST_CHRONICLE_STANDARD_SCRIPT_VERIFY_FLAGS",
    ] {
        let v = union(between(&policy_h, &format!("{name} ="), ","), &known);
        known.insert(name.to_string(), v);
    }

    // The guarded `|=` lines of a function body: (guard, flags), the guard
    // the last `if` condition read before the line ("" for a height test,
    // which every mainnet height past the DAA fork passes).
    let guarded = |body: &str| -> Vec<(String, u32)> {
        let mut guard = String::new();
        let mut out = Vec::new();
        for line in body.lines() {
            let line = line.trim();
            if line.starts_with("if") {
                guard = line.to_string();
            }
            if let Some((_, rhs)) = line.split_once("|=") {
                let v = union(rhs, &known);
                if v != 0 {
                    out.push((guard.clone(), v));
                }
            }
        }
        out
    };
    let active = |guard: &str, block: ProtocolEra, coin: Option<ProtocolEra>| -> bool {
        let era = if guard.contains("utxoEra") {
            // Neither protocol is active for a coin made before Genesis.
            let Some(coin) = coin else { return false };
            coin
        } else {
            block
        };
        if guard.contains("ProtocolName::Chronicle") {
            era.is_chronicle()
        } else {
            // Genesis is active in both modelled eras; a height test passes.
            true
        }
    };
    let input_body = between(&policy_h, "InputScriptVerifyFlags(", "return");
    let input = guarded(input_body);
    let standard_body = between(
        &policy_h,
        "StandardScriptVerifyFlags(ProtocolEra era)",
        "return",
    );
    let verify_src = uncommented(&read(&dir, "src/verify_script_flags.cpp"));
    let block_body = between(&verify_src, "GetBlockScriptFlags(", "return");
    let block_lines = guarded(block_body);

    let node_input = |block: ProtocolEra, coin: Option<ProtocolEra>| -> u32 {
        input
            .iter()
            .filter(|(g, _)| active(g, block, coin))
            .fold(0, |a, (_, v)| a | v)
    };
    let node_standard = |era: ProtocolEra| -> u32 {
        let base = if era.is_chronicle() {
            known["POST_CHRONICLE_STANDARD_SCRIPT_VERIFY_FLAGS"]
        } else {
            known["PRE_CHRONICLE_STANDARD_SCRIPT_VERIFY_FLAGS"]
        };
        guarded(standard_body)
            .iter()
            .filter(|(g, _)| g.contains("ProtocolName::Genesis"))
            .fold(base, |a, (_, v)| a | v)
    };
    let node_block = |era: ProtocolEra| -> u32 {
        block_lines
            .iter()
            .filter(|(g, _)| active(g, era, Some(era)))
            .fold(0, |a, (_, v)| a | v)
    };
    let mut compared = 0;
    for w in WORDS {
        for coin in [
            None,
            Some(ProtocolEra::PostGenesis),
            Some(ProtocolEra::PostChronicle),
        ] {
            if coin > Some(w.era()) {
                continue;
            }
            let theirs = match w.word() {
                Word::Block => node_block(w.era()),
                Word::Standard => node_standard(w.era()),
            } | node_input(w.era(), coin);
            assert_eq!(
                w.flags(coin).bits(),
                theirs,
                "{:?} for a {:?} coin: ours {:?}, the node's {:?}",
                w,
                coin,
                w.flags(coin).names(),
                ScriptFlags::from_bits(theirs).map(ScriptFlags::names)
            );
            if coin == Some(w.era()) {
                let same_era = match w.word() {
                    Word::Block => ScriptFlags::block(w.era()),
                    Word::Standard => ScriptFlags::standard(w.era()),
                };
                assert_eq!(same_era.bits(), theirs, "{w:?}");
            }
            compared += 1;
        }
    }
    assert_eq!(
        compared, 10,
        "four same-era words, two mixed-era words and four of a coin made before Genesis"
    );
    assert_eq!(
        node_block(ProtocolEra::PostChronicle)
            | node_input(ProtocolEra::PostChronicle, Some(ProtocolEra::PostChronicle)),
        0x003D_462F
    );
    assert_eq!(
        node_standard(ProtocolEra::PostChronicle)
            | node_input(ProtocolEra::PostChronicle, Some(ProtocolEra::PostChronicle)),
        0x003D_47FF
    );
}

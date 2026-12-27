//! Writes the seed corpora of the fuzz targets under `fuzz/corpus/<target>/`
//! from the tree's own vectors (`tests/vectors/`, `tests/transaction/vectors/`,
//! the wallet-wire message files), each seed in its target's input shape and
//! built by this crate's own writers, so a seed cannot drift from the wire.
//!
//! `cargo run --release --manifest-path fuzz/corpus-gen/Cargo.toml -- [--rest <dir>] [--out <dir>]`
//! (`--help` prints the options and writes nothing; a folder to write that
//! begins with `-` is refused, `arguments.rs`)
//!
//! `--out <dir>` writes under `<dir>` and leaves `fuzz/corpus/` alone: a rerun
//! there is compared with the checked-in corpus by
//! `tests/fuzz_corpus_regenerates_802.rs` on every pull request (#802).
//!
//! The script target's seeds are the sibling harness's seed rows
//! (`$BSV_SCRIPT_SEED`, default `~/bsv/bsv-script-lean/corpus/seed/seed.jsonl`):
//! one row per family goes to the checked-in corpus, every other row to
//! `<dir>/fuzz_script_spend/` when `--rest` names one. Without the file the
//! target's other seeds are still written and the skip is printed.
//!
//! The BEEF targets' seeds are the Lean's rows (`tests/vectors/beef_of_any_size/`)
//! and, for each refusal the Lean names (`BeefOfAnySize.lean`, `Reason`; this
//! crate's `beef_stream::Kind`), the leading mutation of a row that the
//! streaming reader refuses with it; the census of the kinds reached is
//! printed, a kind no seed reaches named.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../../tests/transaction/vectors/beef_cross_sdk.rs"]
mod beef_cross_sdk;
#[path = "../../../tests/transaction/vectors/bigtx.rs"]
mod bigtx;
#[path = "../../../tests/transaction/vectors/bump_invalid.rs"]
mod bump_invalid;
#[path = "../../../tests/transaction/vectors/bump_valid.rs"]
mod bump_valid;
// The command line, read before anything is written (#1317).
mod arguments;
// `fuzz_beef_async_reader`'s seeds.
mod beef_async_reader;
// `fuzz_broadcast_answers`' seeds for its WhatsOnChain and fee policy doors (#1322)
// and its chain tracker doors (#1328).
mod broadcast_answers;
// `fuzz_overlay_admin_token`'s seeds (#1077).
mod overlay_admin_token;
#[path = "../../../tests/transaction/vectors/tx_valid.rs"]
mod tx_valid;
// `fuzz_block_checks`'s seeds (#1849).
mod block_checks;
// `fuzz_judge_against_coins`'s seeds (#1848).
mod judge_against_coins;
// `fuzz_tx_reader`'s seeds (#1842).
mod tx_reader;
// `fuzz_uhrp_advertisement`'s seeds (the storage downloader's advertisement reader).
mod uhrp_advertisement;
// `fuzz_kvstore_global_query`'s seeds (the key-value store's overlay read, #1326).
mod kvstore_global_query;
// `fuzz_identity_token`'s seeds (the identity client's token readers, #1335).
mod identity_token;
// `fuzz_endpoint_constructors`' seeds (#1066).
mod endpoint_constructors;
// `fuzz_totp_validate`'s seeds (#1168).
mod totp;
// `fuzz_multipart_payment`'s seeds (#1488).
mod multipart_payment;
// `fuzz_identity_lookup_output`'s seeds (#1328).
mod identity_lookup_output;
// `fuzz_script_asm`'s seeds (the ASM text reader).
mod script_asm;
// `fuzz_p256_public_key`'s seeds.
mod p256_public_key;
// `fuzz_pushdrop_lock_with_wallet`'s seeds (#816).
mod pushdrop_lock_with_wallet;
// `fuzz_pushdrop_unlock_owned_wallet`'s seeds (#816).
mod pushdrop_unlock_owned_wallet;
// `fuzz_bignumber_readers`' seeds (#514).
mod bignumber_readers;
// `fuzz_number_engine`'s seeds (#514, the design's steps L3 to L5).
mod number_engine;

use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
use bsv_rs::auth::transports::{HttpRequest, HttpResponse};
use bsv_rs::auth::{AuthMessage, Certificate, MessageType, RequestedCertificateSet};
use bsv_rs::compat::bip32::{ExtendedKey, Network};
use bsv_rs::compat::bip39::{Language, Mnemonic};
use bsv_rs::compat::{bsm, ecies};
use bsv_rs::messages;
use bsv_rs::primitives::bsv::shamir::split_private_key_with;
use bsv_rs::primitives::bsv::sighash::parse_transaction;
use bsv_rs::primitives::{from_base64, from_hex, sha256, to_base64, PrivateKey};
use bsv_rs::script::{LockingScript, ProtocolEra, ScriptFlags, UnlockingScript};
use bsv_rs::transaction::{
    verify_stream, verify_stream_structure, Beef, Headers, Kind, MerklePath, MerklePathLeaf,
    Transaction, TransactionInput, TransactionOutput, Verdict,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The tree the seeds are written from: this crate's `../..` under `main`, the
/// crate's own manifest directory under `tests/fuzz_corpus_regenerates_802.rs`,
/// which compiles this file as a module (#802).
static ROOT: OnceLock<PathBuf> = OnceLock::new();

fn root() -> &'static Path {
    ROOT.get().expect("generate() names the tree")
}

/// The response decoders' call order (`fuzz_targets/support/mod.rs`,
/// `call_shared!`), by the wallet-wire vectors' call names; the two reveals
/// are the HTTP target's 26 and 27.
const CALLS: [&str; 28] = [
    "createAction",
    "signAction",
    "abortAction",
    "listActions",
    "internalizeAction",
    "listOutputs",
    "relinquishOutput",
    "getPublicKey",
    "encrypt",
    "decrypt",
    "createHmac",
    "verifyHmac",
    "createSignature",
    "verifySignature",
    "acquireCertificate",
    "listCertificates",
    "proveCertificate",
    "relinquishCertificate",
    "discoverByIdentityKey",
    "discoverByAttributes",
    "isAuthenticated",
    "waitForAuthentication",
    "getHeight",
    "getHeaderForHeight",
    "getNetwork",
    "getVersion",
    "revealCounterpartyKeyLinkage",
    "revealSpecificKeyLinkage",
];

struct Corpus {
    dir: PathBuf,
    seen: BTreeSet<[u8; 32]>,
    bytes: usize,
}

impl Corpus {
    fn new(base: &Path, target: &str) -> Self {
        // Its own seeds are rewritten by name; an entry merged from a
        // night's artifact (docs/NIGHTLY.md) stays.
        let dir = base.join(target);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            seen: BTreeSet::new(),
            bytes: 0,
        }
    }

    /// Writes one seed named `<name>`; a seed with the bytes of an earlier
    /// one is not written again.
    fn add(&mut self, name: &str, data: &[u8]) {
        let digest: [u8; 32] = sha256(data);
        if !self.seen.insert(digest) {
            return;
        }
        let name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        fs::write(self.dir.join(name), data).unwrap();
        self.bytes += data.len();
    }

    fn report(&self, target: &str) {
        println!("{target}: {} seeds, {} bytes", self.seen.len(), self.bytes);
    }
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path)).unwrap()
}

fn vector_files() -> Vec<(String, Value)> {
    let mut out = Vec::new();
    let dir = root().join("tests/vectors/wallet_wire");
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| Path::new(n).extension().is_some_and(|ext| ext == "json"))
        .collect();
    names.sort();
    for name in names {
        let value: Value =
            serde_json::from_str(&fs::read_to_string(dir.join(&name)).unwrap()).unwrap();
        // A message file carries its frame as `wire`; the directory's recorded
        // tables (`bounds_473.json` and the like) carry none and seed nothing
        // (#802: the whole run stopped at `bounds_473.json`).
        if value["wire"].is_string() {
            out.push((name.trim_end_matches(".json").to_string(), value));
        }
    }
    out
}

fn call_index(name: &str) -> Option<u8> {
    let call = name.split('-').next()?;
    CALLS.iter().position(|c| *c == call).map(|i| i as u8)
}

struct EveryRoot;

impl Headers for EveryRoot {
    fn carries(&self, _height: u64, _root: &[u8; 32]) -> bool {
        true
    }
}

/// The refusal the streaming reader gives the bytes, under headers that
/// carry every root, else under none (the door a root not carried opens).
fn kind_of(data: &[u8]) -> Option<Kind> {
    if let Ok(Verdict::Invalid { kind, .. }) = verify_stream_structure(data, EveryRoot, None) {
        return Some(kind);
    }
    let none: std::collections::HashMap<u64, [u8; 32]> = std::collections::HashMap::new();
    if let Ok(Verdict::Invalid { kind, .. }) = verify_stream_structure(data, &none, None) {
        return Some(kind);
    }
    match verify_stream(data, EveryRoot, None) {
        Ok(Verdict::Invalid { kind, .. }) => Some(kind),
        _ => None,
    }
}

/// The doors a byte mutation does not reach: an input spent twice in one
/// transaction, a null outpoint in one that is not a coinbase (each a Lean
/// row's raw transaction with one input more), and a node computed from a
/// duplicate at an even offset (bsv-rs#167: the vector
/// `two-txids-a-node-computed-from-the-left-duplicate`'s shape as a BEEF of
/// one BUMP), each written by `Beef::to_binary`.
fn written_doors(rows: &[(String, Vec<u8>)]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, data) in rows {
        let Ok(parsed) = Beef::from_binary(data) else {
            continue;
        };
        for (i, entry) in parsed.txs().iter().enumerate() {
            let Some(tx) = entry.tx() else {
                continue;
            };
            let [spent, ..] = tx.inputs() else {
                continue;
            };
            let mut twice = tx.clone();
            twice.inputs_mut().push(spent.clone());
            let mut null = tx.clone();
            let mut input = spent.clone();
            input.source_txid = Some("00".repeat(32).parse().unwrap());
            input.source_output_index = 0xffff_ffff;
            null.inputs_mut().push(input);
            // The doors clear the caches, so each serializes its fields (#843).
            // The transaction's bytes, as `Transaction::to_binary` writes
            // them, replaced in the row where they stand.
            let original = tx.to_binary();
            let Some(at) = data.windows(original.len()).position(|w| w == original) else {
                continue;
            };
            for (door, changed) in [("DuplicateInput", twice), ("NullOutpoint", null)] {
                let mut bytes = data[..at].to_vec();
                bytes.extend_from_slice(&changed.to_binary());
                bytes.extend_from_slice(&data[at + original.len()..]);
                out.push((format!("door-{door}-{name}-{i}"), bytes));
            }
        }
    }
    let hash = |i: u8| hex::encode([i; 32]);
    // Through `merge_bump` (#843b: a push onto the public `bumps` until
    // then), which appends a BUMP whose root does not compute as it is.
    let mut beef = Beef::new();
    beef.merge_bump(MerklePath {
        block_height: 1,
        path: vec![
            vec![
                MerklePathLeaf::new_duplicate(0),
                MerklePathLeaf::new_txid(1, hash(1).parse().unwrap()),
                MerklePathLeaf::new_txid(2, hash(2).parse().unwrap()),
                MerklePathLeaf::new(3, hash(3).parse().unwrap()),
            ],
            vec![],
        ],
    });
    out.push((
        "door-LeftDuplicateBelow-hand".into(),
        beef.to_binary().unwrap(),
    ));
    out
}

fn lean_rows() -> Vec<(String, Vec<u8>)> {
    let dir = root().join("tests/vectors/beef_of_any_size");
    let mut rows: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "bin"))
        .map(|p| {
            let name = p.file_stem().unwrap().to_string_lossy().to_string();
            (name, fs::read(&p).unwrap())
        })
        .collect();
    rows.sort();
    rows
}

/// A seed that reaches `fuzz_beef_parser`'s shared-text edit (#869's
/// fourth fold): the identity law's edit loop reads the input from its
/// leading byte (`support/identity_law.rs`, `edits_keep_the_law`), so a V2
/// BEEF (`02 00 be ef`) makes two edits, the version (`data[1] = 00`, its
/// four bytes `data[2..6]`) and then `data[6] % 14`: the low byte of the
/// leading BUMP's block height written `fd <u16>`, here 269 (`0x010d`, 13:
/// every input's text one, a second input linked to a copy of the linked
/// source). The child spends its proven parent, so its linked subject has a
/// linked input; under the linker keyed by the raw text again the target
/// fails at once (`a linked source's id (#869)`). Built by this crate's own
/// writer; the layout asserted, so a writer change that moves it is loud.
fn shared_text_edit_seed() -> Vec<u8> {
    let one = || LockingScript::from_binary(&[0x51]).unwrap();
    let mut parent = Transaction::new();
    let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
    parent.inputs_mut().push(input);
    parent
        .outputs_mut()
        .push(TransactionOutput::new(1000, one()));
    let mut child = Transaction::new();
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
    child.inputs_mut().push(input);
    child.outputs_mut().push(TransactionOutput::new(900, one()));
    let mut beef = Beef::new();
    let leaf = MerklePathLeaf::new_txid(0, parent.txid());
    beef.merge_bump(MerklePath::new(269, vec![vec![leaf]]).unwrap());
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let data = beef.to_binary().unwrap();
    assert_eq!(
        &data[..8],
        &[0x02, 0x00, 0xbe, 0xef, 0x01, 0xfd, 0x0d, 0x01]
    );
    assert_eq!((data[0] % 7, data[1] % 14, data[6] % 14), (2, 0, 13));
    data
}

/// A seed that reaches `fuzz_beef_parser`'s batch merge (#1165) where one pass
/// would part from the loop of `merge_beef`: one transaction proven in two
/// BUMPs of different heights (each the txid beside a sibling of its block),
/// the entry naming the earlier. The target merges the BEEF beside itself and
/// its hand states through `merge_beefs` and through the loop. Built by this
/// crate's own writer.
fn txid_in_two_blocks_seed() -> Vec<u8> {
    let mut t = Transaction::new();
    let mut input = TransactionInput::new("b1".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    t.inputs_mut().push(input);
    t.outputs_mut().push(TransactionOutput::new(
        1000,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    let mut beef = Beef::new();
    let mut first = None;
    for (height, sibling) in [(700_000, "a1"), (700_001, "a2")] {
        let path = vec![vec![
            MerklePathLeaf::new_txid(0, t.txid()),
            MerklePathLeaf::new(1, sibling.repeat(32).parse().unwrap()),
        ]];
        let at = beef.merge_bump(MerklePath::new(height, path).unwrap());
        first.get_or_insert(at);
    }
    beef.merge_raw_tx(t.to_binary(), first).unwrap();
    let data = beef.to_binary().unwrap();
    assert_eq!(Beef::from_binary(&data).unwrap().bumps().len(), 2);
    data
}

fn beef_corpora(base: &Path) {
    let mut beef = Corpus::new(base, "fuzz_beef_parser");
    let mut bump = Corpus::new(base, "fuzz_merkle_path");
    let rows = lean_rows();
    let mut doors: BTreeMap<String, String> = BTreeMap::new();

    for (name, data) in &rows {
        beef.add(&format!("lean-{name}"), data);
        if let Some(kind) = kind_of(data) {
            doors
                .entry(format!("{kind:?}"))
                .or_insert_with(|| format!("lean-{name}"));
        }
        if let Ok(parsed) = Beef::from_binary(data) {
            for (i, path) in parsed.bumps().iter().enumerate() {
                bump.add(&format!("lean-{name}-bump{i}"), &path.to_binary().unwrap());
            }
        }
    }
    for (name, hex) in [
        ("brc62", beef_cross_sdk::BRC62_HEX),
        ("beef-set", beef_cross_sdk::BEEF_SET_HEX),
    ] {
        beef.add(&format!("cross-sdk-{name}"), &from_hex(hex).unwrap());
    }
    beef.add("fold4-869-shared-text-edit", &shared_text_edit_seed());
    beef.add("batch-1165-txid-in-two-blocks", &txid_in_two_blocks_seed());
    let atomic: Value =
        serde_json::from_str(&read("tests/transaction/vectors/atomic-beef.json")).unwrap();
    for v in atomic["vectors"].as_array().unwrap() {
        if let Some(hex) = v["input"]["beef_hex"].as_str() {
            beef.add(
                &format!("atomic-{}", v["id"].as_str().unwrap()),
                &from_hex(hex).unwrap(),
            );
        }
    }

    // The transaction door's round trip (`fuzz_targets/fuzz_beef_parser.rs`):
    // a graph with a proven root beside a missing source, the subject spending
    // both — the door's walk collects it with the subject last, where the
    // dependency sort a caller-assembled BEEF takes writes the proven root
    // after it. `tests/beef_tx_order.rs` holds the same shape as a witness.
    {
        let root = |proven: bool, salt: u8| {
            let mut r = Transaction::new();
            r.set_version(1);
            r.set_lock_time(u32::from(salt));
            let mut input = TransactionInput::new(
                (format!("{salt:02x}{}", "5e".repeat(31))).parse().unwrap(),
                u32::from(salt % 4),
            );
            input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
            r.inputs_mut().push(input);
            r.outputs_mut().push(TransactionOutput::new(
                1000 + u64::from(salt),
                LockingScript::from_binary(&[0x51]).unwrap(),
            ));
            if proven {
                let id = r.id();
                r.merkle_path = Some(
                    MerklePath::new(
                        800_000 + u32::from(salt),
                        vec![vec![MerklePathLeaf::new_txid(0, id.parse().unwrap())]],
                    )
                    .unwrap(),
                );
            }
            r
        };
        let link = |src: &Transaction| {
            let mut i = TransactionInput::with_source_transaction(src.clone(), 0);
            i.source_txid = Some(src.txid());
            i.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
            i.sequence = 0xffff_ffff;
            i
        };
        let mid = |src: &Transaction, salt: u64| {
            let mut m = Transaction::new();
            m.set_version(1);
            m.set_lock_time(salt as u32);
            m.inputs_mut().push(link(src));
            m.outputs_mut().push(TransactionOutput::new(
                500 + salt,
                LockingScript::from_binary(&[0x51]).unwrap(),
            ));
            m
        };
        let mut subject = Transaction::new();
        subject.set_version(2);
        subject.set_lock_time(0x4243);
        for src in [mid(&root(true, 1), 10), mid(&root(false, 2), 20)] {
            subject.inputs_mut().push(link(&src));
        }
        subject.outputs_mut().push(TransactionOutput::new(
            250,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
        beef.add("tx-door-order", &subject.to_beef(true).unwrap());
    }

    // A door no row reaches: the leading mutation of a row (truncated, a
    // byte replaced, a byte inserted) the reader refuses with it.
    let mutate = |data: &[u8], at: usize, how: u8| -> Vec<u8> {
        let mut m = data.to_vec();
        match how {
            0 => m.truncate(at),
            1..=5 => m[at] = [0x00, 0xff, 0xfd, 0xfe, data[at].wrapping_add(1)][how as usize - 1],
            _ => m.insert(at, 0xfd),
        }
        m
    };
    for (name, data) in rows.iter().filter(|(_, d)| d.len() <= 8 << 10) {
        for at in 0..data.len() {
            for how in 0..7u8 {
                let m = mutate(data, at, how);
                if let Some(kind) = kind_of(&m) {
                    let key = format!("{kind:?}");
                    if let std::collections::btree_map::Entry::Vacant(slot) = doors.entry(key) {
                        let seed = format!("door-{}-{name}-{at}-{how}", slot.key());
                        beef.add(&seed, &m);
                        slot.insert(seed);
                    }
                }
            }
        }
    }

    for (seed, m) in written_doors(&rows) {
        if let Some(kind) = kind_of(&m) {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                doors.entry(format!("{kind:?}"))
            {
                beef.add(&seed, &m);
                slot.insert(seed);
            }
        }
    }

    for hex in bump_valid::BUMP_VALID_VECTORS {
        bump.add(
            &format!("bump-valid-{}", &hex[..16]),
            &from_hex(hex).unwrap(),
        );
    }
    for (i, v) in bump_invalid::BUMP_INVALID_VECTORS.iter().enumerate() {
        bump.add(&format!("bump-invalid-{i}"), &from_hex(v.bump).unwrap());
    }
    bump.add("brc74", &from_hex(beef_cross_sdk::BRC74_HEX).unwrap());
    bump.add(
        "single-tx",
        &from_hex(beef_cross_sdk::SINGLE_TX_BUMP_HEX).unwrap(),
    );

    beef.report("fuzz_beef_parser");
    bump.report("fuzz_merkle_path");
    let all = [
        "BadVersion",
        "BadVarint",
        "Truncated",
        "BadFlag",
        "TreeHeightOver64",
        "TreeHeightZero",
        "OffsetOutsideTree",
        "NoTxidAtLevelZero",
        "MissingSibling",
        "MismatchedNode",
        "DuplicateOffset",
        "LeftDuplicateBelow",
        "RootNotCarried",
        "BumpIndexNamesNoBump",
        "TxidNotInBump",
        "InputNamesNoElement",
        "StubNotProven",
        "TrailingBytes",
        "SubjectMissing",
        "UnrelatedTransaction",
        "NoInputs",
        "NoOutputs",
        "UnprovenCoinbase",
        "NullOutpoint",
        "DuplicateInput",
        "ValueOutOfRange",
    ];
    for kind in all {
        match doors.get(kind) {
            Some(seed) => println!("  door {kind}: {seed}"),
            None => println!("  door {kind}: NO SEED REACHES IT"),
        }
    }
}

fn wallet_corpora(base: &Path) {
    // The wire substrate's door and getHeight's call code above the `Retry-After` bit,
    // read by the door's seeds below.
    const WIRE_DOOR: u8 = 28;
    const GET_HEIGHT: u8 = 25 << 1;
    let mut wire = Corpus::new(base, "fuzz_wire_decoders");
    let mut http = Corpus::new(base, "fuzz_http_json_responses");
    for (name, value) in vector_files() {
        let bytes = hex::decode(value["wire"].as_str().unwrap()).unwrap();
        if name.contains("-args") {
            let mut seed = vec![0u8];
            seed.extend_from_slice(&bytes);
            wire.add(&format!("request-{name}"), &seed);
        } else if let Some(call) = call_index(&name) {
            if call < 26 {
                let mut seed = vec![1u8, call];
                seed.extend_from_slice(&bytes);
                wire.add(&format!("result-{name}"), &seed);
            }
            let mut seed = vec![call, 0, 0];
            seed.extend_from_slice(value["json"].to_string().as_bytes());
            http.add(&format!("ok-{name}"), &seed);
        }
    }
    // An error frame: the code, the message, an empty stack.
    for call in 0..26u8 {
        let mut seed = vec![1u8, call, 6, 4];
        seed.extend_from_slice(b"busy");
        seed.push(0);
        wire.add(&format!("result-error-{}", CALLS[call as usize]), &seed);
    }
    // The failure answers: the busy word (status 503, a Retry-After), the
    // wallet's error body (400), a bare gateway status (502).
    for call in 0..28u8 {
        let busy = br#"1
{"code":"STORE_BUSY","message":"the store is busy"}"#;
        let mut seed = vec![call, 10, 1];
        seed.extend_from_slice(busy);
        http.add(&format!("busy-{}", CALLS[call as usize]), &seed);
        let mut seed = vec![call, 4, 0];
        seed.extend_from_slice(br#"{"code":5,"description":"invalid parameter"}"#);
        http.add(&format!("error-{}", CALLS[call as usize]), &seed);
        http.add(&format!("gateway-{}", CALLS[call as usize]), &[call, 9, 0]);
    }
    // The wire substrate's door (call 28, #94): byte 2 carries a
    // `Retry-After` in its low bit and getHeight's call code in the five
    // above it. A 503 that names a wait in seconds, as a date and in
    // neither form, a bare 503, a 429 with its wait, a bare 502, an error
    // body at 400 and an answer's bytes at 200.
    for (name, status, retry_after, rest) in [
        ("503-seconds", 10u8, 1u8, &b"5\n"[..]),
        ("503-date", 10, 1, b"Wed, 21 Oct 2015 07:28:00 GMT\n"),
        ("503-neither", 10, 1, b"soon\n"),
        ("503-bare", 10, 0, b""),
        ("429-seconds", 7, 1, b"2\nslow down"),
        ("502-bare", 9, 0, b""),
        ("400-body", 4, 0, b"the wallet refused"),
        ("200-answer", 0, 0, b"\x00\xfe\x00\x35\x0c\x00"),
    ] {
        let mut seed = vec![WIRE_DOOR, status, GET_HEIGHT | retry_after];
        seed.extend_from_slice(rest);
        http.add(&format!("wire-{name}"), &seed);
    }
    wire.report("fuzz_wire_decoders");
    http.report("fuzz_http_json_responses");
}

fn key_corpora(base: &Path) {
    let mut bip32 = Corpus::new(base, "fuzz_bip32");
    for (i, seed) in [vec![0u8; 16], (0u8..64).collect::<Vec<_>>(), vec![0xff; 32]]
        .iter()
        .enumerate()
    {
        for network in [Network::Mainnet, Network::Testnet] {
            let master = ExtendedKey::new_master(seed, network).unwrap();
            bip32.add(
                &format!("master-{i}-{network:?}"),
                master.to_string().as_bytes(),
            );
            bip32.add(
                &format!("public-{i}-{network:?}"),
                master.neuter().unwrap().to_string().as_bytes(),
            );
            let child = master.derive_path("m/0'/1/2'/2/1000000000").unwrap();
            bip32.add(
                &format!("child-{i}-{network:?}"),
                child.to_string().as_bytes(),
            );
        }
        bip32.add(&format!("seed-{i}"), seed);
    }
    for path in [
        "m",
        "m/0",
        "m/0'/1/2'/2/1000000000",
        "m/44'/236'/0'/0/0",
        "m/2147483647'",
    ] {
        bip32.add(&format!("path-{path}"), path.as_bytes());
    }
    bip32.report("fuzz_bip32");

    let mut ecies_corpus = Corpus::new(base, "fuzz_ecies");
    let to = PrivateKey::from_bytes(&[1; 32]).unwrap();
    let from = PrivateKey::from_bytes(&[2; 32]).unwrap();
    for message in [&b""[..], b"Hello!", &[0x42; 31], &[0x42; 64]] {
        let n = message.len();
        let sealed = ecies::electrum_encrypt(message, &to.public_key(), &from, false).unwrap();
        ecies_corpus.add(&format!("electrum-{n}"), &sealed);
        let sealed = ecies::electrum_encrypt(message, &to.public_key(), &from, true).unwrap();
        ecies_corpus.add(&format!("electrum-nokey-{n}"), &sealed);
        let sealed = ecies::bitcore_encrypt(message, &to.public_key(), &from, None).unwrap();
        ecies_corpus.add(&format!("bitcore-{n}"), &sealed);
        let sealed = ecies::encrypt_single_base64(message, &to).unwrap();
        ecies_corpus.add(&format!("single-base64-{n}"), sealed.as_bytes());
        let sealed = ecies::encrypt_shared_base64(message, &to.public_key(), &from).unwrap();
        ecies_corpus.add(&format!("shared-base64-{n}"), sealed.as_bytes());
        ecies_corpus.add(&format!("plain-{n}"), message);
    }
    // bsv-rs#109: the plaintext whose no-key envelope the length rule misread
    let issue = from_base64("r68gn5+fn5+fn5+fn5+fn5+fn5+fn5+fn5+fn5+9z8I=").unwrap();
    ecies_corpus.add("plain-32-bsv-rs-109", &issue);
    ecies_corpus.report("fuzz_ecies");
}

fn auth_corpus(base: &Path) {
    let mut auth = Corpus::new(base, "fuzz_auth_messages");
    let key = PrivateKey::from_bytes(&[3; 32]).unwrap();
    let certs: Value = serde_json::from_str(&read("tests/vectors/auth_certificate.json")).unwrap();
    for (i, v) in certs.as_array().unwrap().iter().enumerate() {
        let mut v = v.clone();
        v.as_object_mut().unwrap().remove("description");
        if let Ok(cert) = serde_json::from_value::<Certificate>(v.clone()) {
            auth.add(
                &format!("certificate-{i}-binary"),
                &cert.to_binary(true).unwrap(),
            );
            auth.add(
                &format!("certificate-{i}-json"),
                serde_json::to_string(&cert).unwrap().as_bytes(),
            );
        }
    }
    let mut requested = RequestedCertificateSet::new();
    requested.add_certifier(key.public_key().to_hex());
    requested.add_type(
        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        vec!["name".into()],
    );
    auth.add(
        "requested-set",
        serde_json::to_string(&requested).unwrap().as_bytes(),
    );
    for (i, message_type) in [
        MessageType::InitialRequest,
        MessageType::InitialResponse,
        MessageType::CertificateRequest,
        MessageType::CertificateResponse,
        MessageType::General,
    ]
    .into_iter()
    .enumerate()
    {
        let mut message = AuthMessage::new(message_type, key.public_key());
        message.nonce = Some("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=".into());
        message.initial_nonce = message.nonce.clone();
        message.your_nonce = message.nonce.clone();
        message.requested_certificates = Some(requested.clone());
        message.payload = Some(b"payload".to_vec());
        message.signature = Some(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
        let text = serde_json::to_string(&message).unwrap();
        auth.add(&format!("message-{i}"), text.as_bytes());
        let event = SocketIoPacket::Event {
            nsp: "/".into(),
            ack_id: None,
            data: vec![json!("authMessage"), serde_json::from_str(&text).unwrap()],
        };
        auth.add(&format!("socketio-event-{i}"), event.encode().as_bytes());
        auth.add(
            &format!("engineio-message-{i}"),
            EngineIoPacket::Message(event.encode()).encode().as_bytes(),
        );
    }
    let request = HttpRequest {
        request_id: [9; 32],
        method: "POST".into(),
        path: "/api/thing".into(),
        search: "?a=1".into(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: b"{}".to_vec(),
    };
    auth.add("http-request", &request.to_payload());
    let response = HttpResponse {
        request_id: [9; 32],
        status: 200,
        headers: vec![("x-bsv-thing".into(), "1".into())],
        body: b"ok".to_vec(),
    };
    auth.add("http-response", &response.to_payload());
    auth.add(
        "headers",
        b"x-bsv-auth-nonce: q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=\nx-bsv-auth-signature: MAYCAQECAQE=\n",
    );
    // #1490: the signed header lists, every class of the rule and a signed
    // name given twice in two cases.
    auth.add(
        "signed-headers",
        b"X-Bsv-Z: last\nAccept: text/plain\nContent-Type: multipart/form-data; boundary=b\nAuthorization: token\nx-bsv-auth-nonce: left out\nx-bsv-a: first\n",
    );
    auth.add(
        "signed-headers-twice",
        b"X-Bsv-A: 1\nx-bsv-a: 2\ncontent-type: a/b\n",
    );
    auth.add("engineio-open", br#"0{"sid":"abc","upgrades":[],"pingInterval":25000,"pingTimeout":20000,"maxPayload":1000000}"#);
    auth.add("socketio-connect", b"0/custom,{\"token\":\"x\"}");
    auth.add("socketio-ack", b"312[\"ok\"]");
    auth.report("fuzz_auth_messages");
}

fn script_corpus(base: &Path, sibling: Option<&Path>, rest: Option<&Path>) {
    let mut spend = Corpus::new(base, "fuzz_script_spend");
    let mut rest_corpus = rest.map(|dir| Corpus::new(dir, "fuzz_script_spend"));
    let shape = |mode: u8, unlocking: &[u8], locking: &[u8]| -> Vec<u8> {
        let mut seed = vec![mode];
        seed.extend_from_slice(&(unlocking.len() as u16).to_le_bytes());
        seed.extend_from_slice(unlocking);
        seed.extend_from_slice(locking);
        seed
    };
    for file in [
        "tests/vectors/script_valid.json",
        "tests/vectors/spend_valid.json",
    ] {
        let rows: Value = serde_json::from_str(&read(file)).unwrap();
        for (i, row) in rows.as_array().unwrap().iter().enumerate() {
            let (Some(sig), Some(pubkey)) =
                (row["scriptSig"].as_str(), row["scriptPubKey"].as_str())
            else {
                continue;
            };
            let (Ok(sig), Ok(pubkey)) = (from_hex(sig), from_hex(pubkey)) else {
                continue;
            };
            let stem = Path::new(file)
                .file_stem()
                .unwrap()
                .to_string_lossy()
                .to_string();
            spend.add(&format!("{stem}-{i}"), &shape(6, &sig, &pubkey));
        }
    }

    match sibling.map(|path| (path, fs::read_to_string(path))) {
        None => println!("fuzz_script_spend: SKIPPED the sibling's seed rows (no file named)"),
        Some((path, Err(e))) => println!(
            "fuzz_script_spend: SKIPPED the sibling's seed rows ({}: {e})",
            path.display()
        ),
        Some((_, Ok(text))) => {
            let mut families = BTreeSet::new();
            let mut converted = 0usize;
            for line in text.lines() {
                let row: Value = serde_json::from_str(line).unwrap();
                let Ok(tx) = from_hex(row["tx"].as_str().unwrap()) else {
                    continue;
                };
                let Ok(raw) = parse_transaction(&tx) else {
                    continue;
                };
                let [input, ..] = &raw.inputs[..] else {
                    continue;
                };
                let Ok(locking) = from_hex(row["prevouts"][0]["script"].as_str().unwrap_or(""))
                else {
                    continue;
                };
                let params = &row["params"];
                let mode = u8::from(params["consensus"] != json!(true))
                    | if params["era"] == json!("post-chronicle") {
                        2
                    } else {
                        0
                    }
                    | if params["tx_version"].as_i64().unwrap_or(1) >= 2 {
                        4
                    } else {
                        0
                    };
                let seed = shape(mode, &input.script, &locking);
                let id = row["id"].as_str().unwrap();
                converted += 1;
                if families.insert(row["family"].as_str().unwrap().to_string()) {
                    spend.add(&format!("lean-{id}"), &seed);
                } else if let Some(c) = rest_corpus.as_mut() {
                    c.add(&format!("lean-{id}"), &seed);
                }
            }
            println!(
                "fuzz_script_spend: {converted} sibling rows converted, {} families checked in",
                families.len()
            );
        }
    }
    spend.report("fuzz_script_spend");
    if let Some(c) = rest_corpus {
        c.report("fuzz_script_spend (rest)");
    }
}

/// The serde-shaped wallet arguments: which of the shared vectors' `json`
/// (the Go SDK's) this crate's types read.
fn args_census() {
    fn check<T: serde::de::DeserializeOwned>(name: &str) {
        let path = format!("tests/vectors/wallet_wire/{name}");
        let value: Value = serde_json::from_str(&read(&path)).unwrap();
        match serde_json::from_value::<T>(value["json"].clone()) {
            Ok(_) => println!("  args {name}: reads"),
            Err(e) => println!("  args {name}: REFUSED ({e})"),
        }
    }
    use bsv_rs::wallet::*;
    check::<CreateActionArgs>("createAction-1-out-args.json");
    check::<SignActionArgs>("signAction-simple-args.json");
    check::<AbortActionArgs>("abortAction-simple-args.json");
    check::<ListActionsArgs>("listActions-simple-args.json");
    check::<InternalizeActionArgs>("internalizeAction-simple-args.json");
    check::<ListOutputsArgs>("listOutputs-simple-args.json");
    check::<RelinquishOutputArgs>("relinquishOutput-simple-args.json");
    check::<AcquireCertificateArgs>("acquireCertificate-simple-args.json");
    check::<AcquireCertificateArgs>("acquireCertificate-issuance-args.json");
    check::<ListCertificatesArgs>("listCertificates-simple-args.json");
    check::<ProveCertificateArgs>("proveCertificate-simple-args.json");
    check::<RelinquishCertificateArgs>("relinquishCertificate-simple-args.json");
    check::<DiscoverByIdentityKeyArgs>("discoverByIdentityKey-simple-args.json");
    check::<DiscoverByAttributesArgs>("discoverByAttributes-simple-args.json");
    check::<GetHeaderArgs>("getHeaderForHeight-simple-args.json");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, rest, door_only) = match arguments::read(&args) {
        Ok(arguments::Command::Help) => {
            println!("{}", arguments::USAGE);
            return;
        }
        Ok(arguments::Command::Census) => {
            ROOT.get_or_init(|| {
                Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")).to_path_buf()
            });
            args_census();
            return;
        }
        Ok(arguments::Command::Generate {
            out,
            rest,
            door_only,
        }) => (out, rest, door_only),
        Err(words) => {
            eprintln!("corpus-gen: {words}");
            std::process::exit(2);
        }
    };
    let tree = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let base = out.unwrap_or_else(|| tree.join("fuzz/corpus"));
    if door_only {
        // `fuzz_verify_input`'s seeds alone (#855).
        ROOT.get_or_init(|| tree.to_path_buf());
        door_corpus(&base);
        return;
    }
    let default = format!(
        "{}/bsv/bsv-script-lean/corpus/seed/seed.jsonl",
        std::env::var("HOME").unwrap_or_default()
    );
    let sibling = PathBuf::from(std::env::var("BSV_SCRIPT_SEED").unwrap_or(default));
    generate(tree, &base, Some(&sibling), rest.as_deref());
}

/// Writes every seed this program derives from the tree at `tree` under
/// `base/<target>/`: a pure function of the tree's vectors and, when `sibling`
/// names a readable file, of the sibling's seed rows (the `lean-seed-*` seeds
/// of `fuzz_script_spend`, one per family, the others under `rest`). The gate
/// `tests/fuzz_corpus_regenerates_802.rs` calls it with no sibling and holds
/// the checked-in corpus to what it writes.
pub(crate) fn generate(tree: &Path, base: &Path, sibling: Option<&Path>, rest: Option<&Path>) {
    assert_eq!(ROOT.get_or_init(|| tree.to_path_buf()), tree);
    beef_corpora(base);
    wallet_corpora(base);
    key_corpora(base);
    auth_corpus(base);
    script_corpus(base, sibling, rest);
    parser_corpora(base);
    reader_corpora(base);
    signature_corpus(base);
    door_corpus(base);
    broadcast_corpus(base);
    registry_corpus(base);
    lookup_corpus(base);
    cursor_corpus(base);
    beef_async_reader::beef_async_reader_corpus(base);
    endpoint_constructors::endpoint_constructors_corpus(base);
    totp::totp_corpus(base);
    multipart_payment::multipart_payment_corpus(base);
    identity_lookup_output::identity_lookup_output_corpus(base);
    script_asm::script_asm_corpus(base);
    p256_public_key::p256_public_key_corpus(base);
    pushdrop_lock_with_wallet::pushdrop_lock_with_wallet_corpus(base);
    pushdrop_unlock_owned_wallet::pushdrop_unlock_owned_wallet_corpus(base);
    tx_reader::tx_reader_corpus(base);
    judge_against_coins::judge_against_coins_corpus(base);
    block_checks::block_checks_corpus(base);
}

/// The DER reader's seeds (#842): every DER of `signature_der_842.json` (the
/// six shapes on three of the reference's signatures, the short inputs) and of
/// `auth_certificate_signature_der_305.json`, each also with a scope byte
/// after it, and this crate's signer's DER over a few digests.
fn signature_corpus(base: &Path) {
    let mut der = Corpus::new(base, "fuzz_signature_der");
    let vector: Value =
        serde_json::from_str(&read("tests/vectors/signature_der_842.json")).unwrap();
    for door in ["signed_message", "bsm", "proto_wallet"] {
        for case in vector[door]["cases"].as_array().unwrap() {
            let bytes = from_hex(case["der"].as_str().unwrap()).unwrap();
            let name = case["name"].as_str().unwrap();
            der.add(&format!("842-{door}-{name}"), &bytes);
            der.add(
                &format!("842-{door}-{name}-checksig"),
                &[&bytes[..], &[0x41]].concat(),
            );
        }
    }
    for case in vector["reader"].as_array().unwrap() {
        let bytes = from_hex(case["der"].as_str().unwrap()).unwrap();
        der.add(
            &format!("842-reader-{}", case["name"].as_str().unwrap()),
            &bytes,
        );
    }
    let certificate: Value = serde_json::from_str(&read(
        "tests/vectors/auth_certificate_signature_der_305.json",
    ))
    .unwrap();
    for (i, case) in certificate["cases"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
    {
        if let Some(Ok(bytes)) = case["signature"].as_str().map(from_hex) {
            der.add(&format!("305-{i}"), &bytes);
        }
    }
    let key = PrivateKey::from_bytes(&[9; 32]).unwrap();
    for i in 0u8..8 {
        let sig = key.sign(&sha256(&[i])).unwrap();
        der.add(&format!("signer-{i}"), &sig.to_der());
    }
    der.report("fuzz_signature_der");
    // The advertisement readers' seeds (#1077), in the same run.
    overlay_admin_token::overlay_admin_token_corpus(base);
}

/// The six targets that predate this corpus: the parsers' inputs as the
/// vectors carry them.
fn parser_corpora(base: &Path) {
    let mut tx = Corpus::new(base, "fuzz_transaction_parser");
    for (i, hex) in tx_valid::TX_VALID_VECTORS.iter().enumerate() {
        tx.add(&format!("tx-valid-{i}"), &from_hex(hex).unwrap());
    }
    tx.add("tx-simple", &from_hex(tx_valid::TX_SIMPLE).unwrap());
    tx.add("multi-io", &from_hex(bigtx::MULTI_IO_TX_HEX).unwrap());
    tx.add("large", &from_hex(bigtx::LARGE_TX_HEX).unwrap());
    tx.add("ef-two-sources", &ef_two_sources());
    tx.report("fuzz_transaction_parser");

    let mut script = Corpus::new(base, "fuzz_script_parser");
    let rows: Value = serde_json::from_str(&read("tests/vectors/script_valid.json")).unwrap();
    for (i, row) in rows.as_array().unwrap().iter().enumerate().step_by(4) {
        if let Some(Ok(bytes)) = row["scriptPubKey"].as_str().map(from_hex) {
            script.add(&format!("script-valid-{i}"), &bytes);
        }
    }
    // A P2PKH whose hash is framed by OP_PUSHDATA1: the template classifiers'
    // invariant (each push by the opcode that is its length) reads it.
    let mut framed = vec![0x76, 0xa9, 0x4c, 0x14];
    framed.extend_from_slice(&[0x5a; 20]);
    framed.extend_from_slice(&[0x88, 0xac]);
    script.add("template-framed-p2pkh", &framed);
    script.report("fuzz_script_parser");

    // The in-place cursor (#601): each shape its walk reads apart from a plain
    // opcode run, a complete and a cut-short push of each form, the top-level
    // OP_RETURN fold and the conditional depth around it.
    let mut cursor = Corpus::new(base, "fuzz_script_cursor");
    cursor.add("p2pkh-framed", &framed);
    cursor.add("direct-push", &[0x51, 0x02, 0xaa, 0xbb, 0x60]);
    cursor.add("direct-push-cut", &[0x51, 0x05, 0xaa]);
    cursor.add("pushdata1-cut-length", &[0x4c]);
    cursor.add("pushdata2-cut-data", &[0x4d, 0x05, 0x00, 0xcc]);
    cursor.add(
        "pushdata4-high-bytes",
        &[0x4e, 0x01, 0x00, 0x00, 0x80, 0xdd],
    );
    cursor.add("return-fold", &[0x51, 0x6a, 0xde, 0xad]);
    cursor.add("return-in-if", &[0x63, 0x6a, 0x68, 0x6a, 0x51]);
    cursor.add("stray-endif-return", &[0x68, 0x6a, 0x51]);
    cursor.add("codeseparator", &[0xab, 0x51, 0xab]);
    cursor.report("fuzz_script_cursor");

    // The shipped parse against the walk of before (#601 step 6): two bytes
    // of a budget in chunk headers (little-endian), then the script. The
    // cursor's shapes under 65,535 headers, one header and three.
    let mut before = Corpus::new(base, "fuzz_script_parse_before");
    let shapes: [(&str, &[u8]); 10] = [
        ("p2pkh-framed", &framed),
        ("direct-push", &[0x51, 0x02, 0xaa, 0xbb, 0x60]),
        ("direct-push-cut", &[0x51, 0x05, 0xaa]),
        ("pushdata1-cut-length", &[0x4c]),
        ("pushdata2-cut-data", &[0x4d, 0x05, 0x00, 0xcc]),
        (
            "pushdata4-high-bytes",
            &[0x4e, 0x01, 0x00, 0x00, 0x80, 0xdd],
        ),
        ("return-fold", &[0x51, 0x6a, 0xde, 0xad]),
        ("return-in-if", &[0x63, 0x6a, 0x68, 0x6a, 0x51]),
        ("stray-endif-return", &[0x68, 0x6a, 0x51]),
        ("codeseparator", &[0xab, 0x51, 0xab]),
    ];
    for (name, script) in shapes {
        for (tag, budget) in [
            ("all", [0xff, 0xff]),
            ("one", [0x01, 0x00]),
            ("three", [0x03, 0x00]),
        ] {
            let mut input = budget.to_vec();
            input.extend_from_slice(script);
            before.add(&format!("{name}-{tag}"), &input);
        }
    }
    before.report("fuzz_script_parse_before");

    // The selector primitive (#601 step 2): a from_binary script of each shape
    // yields its exact bytes. The same shape families as the cursor: the
    // Bytes program reads these bytes where the chunk path reads their parse.
    let mut source = Corpus::new(base, "fuzz_script_into_source_bytes");
    source.add("p2pkh-framed", &framed);
    let mut p2pkh = vec![0x76, 0xa9, 0x14];
    p2pkh.extend_from_slice(&[0x5a; 20]);
    p2pkh.extend_from_slice(&[0x88, 0xac]);
    source.add("p2pkh", &p2pkh);
    source.add("direct-push", &[0x51, 0x02, 0xaa, 0xbb, 0x60]);
    source.add("direct-push-cut", &[0x51, 0x05, 0xaa]);
    source.add("pushdata1", &[0x4c, 0x02, 0xaa, 0xbb, 0x51]);
    source.add("pushdata2-cut-data", &[0x4d, 0x05, 0x00, 0xcc]);
    source.add(
        "pushdata4-high-bytes",
        &[0x4e, 0x01, 0x00, 0x00, 0x80, 0xdd],
    );
    source.add("return-fold", &[0x51, 0x6a, 0xde, 0xad]);
    source.add("codeseparator", &[0xab, 0x51, 0xab]);
    source.add("single-op", &[0x00]);
    source.report("fuzz_script_into_source_bytes");

    // The interpreter's Bytes/Chunks differential (#601 step 3): the first byte
    // is the unlocking script's length, the rest the unlocking then the locking
    // script. The same shape families as the cursor, as locking scripts behind a
    // benign unlocking push, plus code separators at each position.
    let mut diff = Corpus::new(base, "fuzz_script_read_in_place");
    diff.add("empty", &[0x00]);
    diff.add("push-and-drop", &[0x01, 0x51, 0x02, 0xaa, 0xbb, 0x75, 0x51]);
    diff.add("direct-push-cut", &[0x01, 0x51, 0x05, 0xaa]);
    diff.add("pushdata1-cut-length", &[0x01, 0x51, 0x4c]);
    diff.add("pushdata2-cut-data", &[0x01, 0x51, 0x4d, 0x05, 0x00, 0xcc]);
    // A scriptCode tail ending in a truncated OP_PUSHDATA4 under a multisig
    // check: the whole input is the unlocking script, the first byte over the
    // remaining length (#1823).
    diff.add(
        "pushdata4-tail-multisig",
        &[
            0x5a, 0x5a, 0x00, 0x60, 0x00, 0x00, 0x00, 0xae, 0xd0, 0x00, 0x4e, 0x6c,
        ],
    );
    diff.add("return-fold", &[0x01, 0x51, 0x6a, 0xde, 0xad]);
    diff.add("return-in-if", &[0x01, 0x00, 0x63, 0x6a, 0x68, 0x51]);
    diff.add("stray-endif-return", &[0x01, 0x51, 0x68, 0x6a, 0x51]);
    diff.add("codesep-first", &[0x01, 0x51, 0xab, 0x75, 0x51]);
    diff.add("codesep-middle", &[0x01, 0x51, 0x76, 0xab, 0x75, 0x51]);
    diff.add("codesep-last", &[0x01, 0x51, 0x75, 0x51, 0xab]);
    diff.add("p2pkh-shape", &{
        let mut m = vec![0x01, 0x51, 0x76, 0xa9, 0x14];
        m.extend_from_slice(&[0x5a; 20]);
        m.extend_from_slice(&[0x88, 0xac]);
        m
    });
    diff.report("fuzz_script_read_in_place");

    // The two number engines (#514): an operation, the minimal rule, the first
    // operand's length, the operands. The edges the small form turns on: the
    // int64 bounds, the small range's bounds and one past them, a sum and a
    // product that leave it, a shift across it, a non-minimal operand.
    let mut numbers = Corpus::new(base, "fuzz_script_numbers");
    let max127 = {
        let mut v = vec![0xffu8; 16];
        v[15] = 0x7f;
        v
    };
    let int64_min = [0, 0, 0, 0, 0, 0, 0, 0x80, 0x80];
    let mut seed = |name: &str, op: u8, minimal: u8, a: &[u8], b: &[u8]| {
        let mut input = vec![op, minimal, a.len() as u8];
        input.extend_from_slice(a);
        input.extend_from_slice(b);
        numbers.add(name, &input);
    };
    seed("add-past-the-small-range", 0, 1, &max127, &[0x01]);
    seed(
        "sub-below-the-small-range",
        1,
        1,
        &{
            let mut v = max127.clone();
            v[15] = 0xff;
            v
        },
        &[0x01],
    );
    seed("mul-int64-edges", 2, 1, &int64_min, &int64_min);
    seed("div-by-minus-one", 3, 1, &max127, &[0x81]);
    seed("rem-negative-dividend", 4, 1, &[0x87], &[0x02]);
    seed("neg-int64-min", 5, 1, &int64_min, &[]);
    seed("shl-across-the-form", 7, 1, &[0x01], &[0x7f]);
    seed("shr-toward-zero", 8, 1, &[0x87], &[0x01]);
    seed("cmp-mixed-forms", 9, 1, &max127, &[0xff; 17]);
    seed("read-non-minimal", 10, 1, &[0x01, 0x00], &[]);
    seed("read-negative-zero-loose", 10, 0, &[0x00, 0x80], &[]);
    // The long form (the minimal rule's bit and the next): two lengths of
    // three bytes and a pattern, so a divide reaches its recursion (a divisor
    // of 600 bytes under a quotient of 900) and its top rung (a divisor of 36
    // KiB under a quotient of 40), and a product the transform.
    let mut long = |name: &str, op: u8, la: u32, lb: u32| {
        let mut input = vec![op, 3];
        input.extend_from_slice(&la.to_le_bytes()[..3]);
        input.extend_from_slice(&lb.to_le_bytes()[..3]);
        input.extend_from_slice(&[0x5a, 0x13, 0x7e, 0x21, 0x44, 0x6b, 0x35]);
        numbers.add(name, &input);
    };
    long("div-long-recursion", 3, 1500, 600);
    long("rem-long-recursion", 4, 1500, 600);
    long("div-long-top-rung", 3, 76 * 1024, 36 * 1024);
    long("rem-long-top-rung", 4, 76 * 1024, 36 * 1024);
    long("mul-long-transform", 2, 5000, 6000);
    numbers.report("fuzz_script_numbers");

    // The same engines on long operands (#514): the operation, the minimal
    // rule, the first operand's length in two bytes, the operands. A product
    // at each of the multiply's rungs above the basecase, by bytes (so at
    // either limb width): Karatsuba at its threshold (288 x 288), the
    // unbalanced form at its edge (296 x 592) and over many blocks
    // (300 x 2000), and the Karatsuba square at its threshold (416 twice).
    let mut long = Corpus::new(base, "fuzz_script_numbers_long");
    let mut state = 0x0514_0002_u64;
    let mut operand = |len: usize, negative: bool| {
        let mut bytes: Vec<u8> = (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        // a top byte under the sign bit and not zero: the whole length counts
        bytes[len - 1] = (bytes[len - 1] & 0x7f) | 0x01 | if negative { 0x80 } else { 0 };
        bytes
    };
    let mut seed = |name: &str, a: &[u8], b: &[u8]| {
        let mut input = vec![2, 0];
        input.extend_from_slice(&(a.len() as u16).to_le_bytes());
        input.extend_from_slice(a);
        input.extend_from_slice(b);
        long.add(name, &input);
    };
    let (a, b) = (operand(288, false), operand(288, true));
    seed("mul-karatsuba-288x288", &a, &b);
    let (a, b) = (operand(296, true), operand(592, false));
    seed("mul-unbalanced-edge-296x592", &a, &b);
    let (a, b) = (operand(300, false), operand(2000, false));
    seed("mul-unbalanced-blocks-300x2000", &a, &b);
    let a = operand(416, true);
    seed("sqr-karatsuba-416", &a, &a);
    long.report("fuzz_script_numbers_long");
    bignumber_readers::bignumber_readers_corpus(base);
    number_engine::number_engine_corpus(base);

    let mut wire = Corpus::new(base, "fuzz_wire_protocol");
    for (name, value) in vector_files() {
        let bytes = hex::decode(value["wire"].as_str().unwrap()).unwrap();
        if name.contains("-args") && bytes.len() > 2 {
            let params = &bytes[2 + bytes[1] as usize..];
            wire.add(&format!("params-{name}"), params);
        }
    }
    wire.report("fuzz_wire_protocol");

    let mut base58 = Corpus::new(base, "fuzz_base58");
    let key = PrivateKey::from_bytes(&[5; 32]).unwrap();
    base58.add("wif", key.to_wif().as_bytes());
    base58.add("address", key.public_key().to_address().as_bytes());
    base58.add("hex", b"00ff10ab");
    base58.add("base64", b"SGVsbG8h");
    base58.report("fuzz_base58");

    let mut uhrp = Corpus::new(base, "fuzz_uhrp_url");
    let url = bsv_rs::storage::get_url_for_file(b"hello world").unwrap();
    let b58 = bsv_rs::storage::normalize_url(&url);
    uhrp.add("uhrp", url.as_bytes());
    uhrp.add("uhrp-upper", format!("UHRP://{b58}").as_bytes());
    uhrp.add("uhrp-no-slashes", format!("uhrp:{b58}").as_bytes());
    uhrp.add("web-uhrp", format!("web+uhrp://{b58}").as_bytes());
    uhrp.add("web-uhrp-no-slashes", format!("web+uhrp:{b58}").as_bytes());
    uhrp.add("slashes", format!("//{b58}").as_bytes());
    uhrp.add("bare", b58.as_bytes());
    let mut payload = bsv_rs::primitives::from_base58(&b58).unwrap();
    payload.push(0);
    uhrp.add(
        "over-long",
        format!("uhrp://{}", bsv_rs::primitives::to_base58(&payload)).as_bytes(),
    );
    let mut bad = b58.into_bytes();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'2' { b'3' } else { b'2' };
    uhrp.add("bad-checksum", &bad);
    uhrp.report("fuzz_uhrp_url");
    uhrp_advertisement::uhrp_advertisement_corpus(base);
    kvstore_global_query::kvstore_global_query_corpus(base);
    identity_token::identity_token_corpus(base);

    // #1166: the three readers of a host's answer whose maps and sets keep the
    // per-process hasher, each fed its own shape.
    let mut host = Corpus::new(base, "fuzz_host_answer_maps");
    host.add(
        "steak",
        br#"{"tm_a":{"outputsToAdmit":[0,1],"coinsToRetain":[],"coinsRemoved":[]}}"#,
    );
    host.add(
        "steak-bom",
        "\u{feff}{\"tm_b\":{\"outputsToAdmit\":[],\"coinsToRetain\":[2]}}".as_bytes(),
    );
    host.add(
        "steak-unsent-topic",
        br#"{"tm_c":{"outputsToAdmit":[],"coinsToRetain":[]}}"#,
    );
    host.add(
        "headers",
        br#"{"content-length":"11","x-amz-meta-uhrp":"a","Content-Type":"text/plain"}"#,
    );
    host.add(
        "headers-repeated-name",
        br#"{"a":"1","A":"2","__proto__":"3"}"#,
    );
    host.add(
        "record",
        br#"{"type":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","serialNumber":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","subject":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","certifier":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","revocationOutpoint":"0000000000000000000000000000000000000000000000000000000000000000.0","signature":"3006020101020101","fields":{"email":"ZQ=="},"keyring":{"email":"ZQ=="}}"#,
    );
    host.add(
        "record-lone-surrogate",
        br#"{"type":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","serialNumber":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","subject":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","certifier":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798","revocationOutpoint":"0000000000000000000000000000000000000000000000000000000000000000.0","signature":"3006020101020101","fields":{"e\ud800":"ZQ=="},"keyring":{"e\ud800":"ZQ=="}}"#,
    );
    host.report("fuzz_host_answer_maps");
    // The Socket.IO dispatch reader of relay frames (#1162): one Engine.IO
    // frame a line, as the target splits its input.
    let mut dispatch = Corpus::new(base, "fuzz_socketio_dispatch");
    let key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap()
            .public_key();
    let auth = serde_json::to_string(&AuthMessage::new(MessageType::InitialRequest, key)).unwrap();
    dispatch.add("ping", b"2");
    dispatch.add("ping-probe", b"2probe");
    dispatch.add(
        "open",
        br#"0{"sid":"a","pingInterval":25000,"pingTimeout":20000}"#,
    );
    dispatch.add(
        "auth-message",
        format!(r#"42["authMessage",{auth}]"#).as_bytes(),
    );
    dispatch.add("other-event", br#"42["joinRoom","room"]"#);
    dispatch.add(
        "ping-then-message-then-close",
        format!("2\n42[\"authMessage\",{auth}]\n1").as_bytes(),
    );
    dispatch.add("malformed-event", b"42[\"authMessage\",{");
    dispatch.report("fuzz_socketio_dispatch");
    // The WebSocket transport's upgrade answer (#98): the status's index,
    // the flags (bit 0: a `Retry-After` line up to the next line feed), the
    // rest of the answer raw.
    let mut upgrade = Corpus::new(base, "fuzz_websocket_upgrade");
    upgrade.add("refused-404", b"\x05\x00Content-Length: 0\r\n\r\n");
    upgrade.add("gateway-503", b"\x09\x00Content-Length: 0\r\n\r\n");
    upgrade.add("limited-429-wait", b"\x06\x015\nContent-Length: 0\r\n\r\n");
    upgrade.add(
        "limited-503-date",
        b"\x09\x01Wed, 14 Oct 2026 17:46:45 GMT\nContent-Length: 0\r\n\r\n",
    );
    upgrade.add(
        "switching-without-accept",
        b"\x00\x00Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    );
    upgrade.add("no-blank-line", b"\x01\x00Content-Length: 0\r\n");
    upgrade.report("fuzz_websocket_upgrade");

    let mut chain = Corpus::new(base, "fuzz_chain_primitives");
    // The genesis header, by its fields.
    let genesis = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
    chain.add("genesis-header", &from_hex(genesis).unwrap());
    chain.add("genesis-header-hex", genesis.as_bytes());
    chain.add("bits", &0x1d00_ffff_u32.to_le_bytes());
    chain.add("varint", &[0xfd, 0x00, 0x01]);
    // `u64::MAX` in the node's base-128 encoding, its longest.
    chain.add(
        "varint-base128",
        &[0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0x7f],
    );
    // A header its context takes: regtest, a parent at 1,350 whose eleven ancestors are ten
    // minutes apart, the clock at the parent's time and regtest's halving interval.
    let (parent, bits) = (1_500_000_000_u32, 0x207f_ffff_u32);
    let mut context = 4_i32.to_le_bytes().to_vec();
    context.extend([0; 64]);
    context.extend([parent + 600, bits, 0].map(u32::to_le_bytes).concat());
    context.push(2);
    context.extend(1_350_u32.to_le_bytes());
    context.extend(i64::from(parent).to_le_bytes());
    context.extend(150_u32.to_le_bytes());
    for back in 0..11 {
        context.extend([parent - 600 * back, bits].map(u32::to_le_bytes).concat());
    }
    chain.add("header-in-context", &context);
    chain.report("fuzz_chain_primitives");
}

/// The five readers of #140: the signed and encrypted messages (BRC-77,
/// BRC-78), the BSM envelope, BIP-39 and the Shamir backup. The targets'
/// fixed keys are the bytes 6, 7, 8 (sender, recipient, another) and 9 (the
/// BSM key), repeated to 32. The message writers and the share split take
/// their key id, IV and coefficients through the `_with` forms (#180), each a
/// fixed byte repeated to 32 (the key id 1, the IV 2, the coefficients 3 on),
/// so a rerun writes the same bytes.
fn reader_corpora(base: &Path) {
    let key = |b: u8| PrivateKey::from_bytes(&[b; 32]).unwrap();
    let (sender, recipient, other) = (key(6), key(7), key(8));

    let mut signed = Corpus::new(base, "fuzz_messages_signed");
    // The message `fuzz_messages_signed` verifies against.
    let message = b"fuzz_messages_signed";
    for (name, verifier) in [
        ("recipient", Some(recipient.public_key())),
        ("anyone", None),
        ("other", Some(other.public_key())),
    ] {
        let sig = messages::sign_with(message, &sender, verifier.as_ref(), [1; 32]).unwrap();
        signed.add(&format!("signed-{name}"), &sig);
        signed.add(&format!("signed-{name}-header"), &sig[..sig.len().min(102)]);
    }
    signed.report("fuzz_messages_signed");

    // `fuzz_messages_sign_with_wallet`: a mode byte, a split byte, then the
    // identity key's text and the signature (the target's header). The
    // wallet's root is the sender (bytes 6), the verifier the recipient.
    let mut wallet = Corpus::new(base, "fuzz_messages_sign_with_wallet");
    let message = b"fuzz_messages_sign_with_wallet";
    let der = messages::sign_with(message, &sender, None, [1; 32]).unwrap()[70..].to_vec();
    let compressed = sender.public_key().to_hex();
    let uncompressed = sender.public_key().to_hex_uncompressed();
    let seed = |mode: u8, text: &str, signature: &[u8]| {
        let mut seed = vec![mode, text.len() as u8];
        seed.extend_from_slice(text.as_bytes());
        seed.extend_from_slice(signature);
        seed
    };
    wallet.add("honest-anyone", &[0b0011, 0]);
    wallet.add("honest-verifier", &[0b0111, 0]);
    wallet.add("honest-signature-flipped", &[0b1011, 0, 0x01]);
    wallet.add("key-text-compressed", &seed(0b0010, &compressed, &[]));
    wallet.add("key-text-uncompressed", &seed(0b0010, &uncompressed, &[]));
    wallet.add("key-text-and-der", &seed(0b0000, &compressed, &der));
    wallet.add(
        "key-text-and-der-verifier",
        &seed(0b0100, &compressed, &der),
    );
    wallet.add("key-text-not-a-key", &seed(0b0010, "zz", &[]));
    wallet.add("own-key-der", &seed(0b0001, "", &der));
    wallet.report("fuzz_messages_sign_with_wallet");

    let mut encrypted = Corpus::new(base, "fuzz_messages_encrypted");
    for plaintext in [&b""[..], b"Secret", &[0x42; 64]] {
        let n = plaintext.len();
        let sealed = messages::encrypt_with(
            plaintext,
            &sender,
            &recipient.public_key(),
            [1; 32],
            [2; 32],
        )
        .unwrap();
        encrypted.add(&format!("encrypted-{n}"), &sealed);
        let sealed =
            messages::encrypt_with(plaintext, &sender, &other.public_key(), [1; 32], [2; 32])
                .unwrap();
        encrypted.add(&format!("encrypted-other-{n}"), &sealed);
        encrypted.add(&format!("plain-{n}"), plaintext);
    }
    encrypted.report("fuzz_messages_encrypted");

    let mut envelope = Corpus::new(base, "fuzz_bsm");
    let bsm_key = key(9);
    // Named by position: "hello world" and "Hello, BSV!" are both 11 bytes.
    for (k, message) in [&b"hello world"[..], b"", b"Hello, BSV!", &[b'a'; 300]]
        .iter()
        .enumerate()
    {
        for compressed in [true, false] {
            let sig = bsm::sign_message_with_compression(&bsm_key, message, compressed).unwrap();
            let mut seed = sig.clone();
            seed.extend_from_slice(message);
            envelope.add(&format!("compact-{compressed}-{k}"), &seed);
            let mut text = to_base64(&sig).into_bytes();
            text.push(b'\n');
            text.extend_from_slice(message);
            envelope.add(&format!("base64-{compressed}-{k}"), &text);
        }
    }
    let der = bsm_key.sign(&bsm::magic_hash(b"")).unwrap().to_der();
    envelope.add("der-empty", &der);
    // The TypeScript SDK's signature over "hello world" (`src/compat/bsm.rs`,
    // `test_cross_sdk_bsm_known_vector`), as an envelope.
    envelope.add(
        "ts-sdk-hello-world",
        b"H4T8Asr0WkC6wYfBESR6pCAfECtdsPM4fwiSQ2qndFi8dVtv/mrOFaySx9xQE7j24ugoJ4iGnsRwAC8QwaoHOXk=\nhello world",
    );
    envelope.report("fuzz_bsm");

    // The BIP-39 vectors (TREZOR's, and the Go SDK's bad sentences) as
    // `tests/compat_bip39_tests.rs` carries them, each entropy also as a
    // phrase of every language.
    let mut bip39 = Corpus::new(base, "fuzz_bip39");
    let languages = [
        Language::ChineseSimplified,
        Language::ChineseTraditional,
        Language::Czech,
        Language::English,
        Language::French,
        Language::Italian,
        Language::Japanese,
        Language::Korean,
        Language::Spanish,
    ];
    let text = read("tests/compat_bip39_tests.rs");
    let quoted = |line: &str| line.split('"').nth(1).map(str::to_string);
    let mut in_bad = false;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with("fn bad_mnemonic_sentences") {
            in_bad = true;
        } else if in_bad && line == "}" {
            in_bad = false;
        }
        if let Some(entropy) = line.strip_prefix("entropy: ").and_then(quoted) {
            let Ok(bytes) = from_hex(&entropy) else {
                continue;
            };
            bip39.add(&format!("entropy-{i}"), &bytes);
            for language in languages {
                if let Ok(m) = Mnemonic::from_entropy_with_language(&bytes, language) {
                    bip39.add(&format!("phrase-{language:?}-{i}"), m.phrase().as_bytes());
                }
            }
        } else if let Some(phrase) = line.strip_prefix("mnemonic: ").and_then(quoted) {
            bip39.add(&format!("mnemonic-{i}"), phrase.as_bytes());
            let shouted = format!("  {}  ", phrase.to_uppercase().replace(' ', "\t "));
            bip39.add(&format!("mnemonic-spelled-{i}"), shouted.as_bytes());
        } else if in_bad && line.starts_with('"') {
            if let Some(phrase) = quoted(line) {
                bip39.add(&format!("bad-{i}"), phrase.as_bytes());
            }
        }
    }
    bip39.report("fuzz_bip39");

    // Shamir backups as `split_private_key` and `to_backup_format` write
    // them (`tests/integration_tests.rs`' 3-of-5 and its subsets), one share
    // per line, the coefficients the bytes 3, 4, ... repeated to 32, the
    // BRC-140 coordinate draws fixed (#854).
    let mut shamir = Corpus::new(base, "fuzz_shamir_backup");
    for (b, threshold, total) in [(5u8, 3usize, 5usize), (10, 2, 3), (11, 5, 8)] {
        let coefficients: Vec<[u8; 32]> = (3..).take(threshold - 1).map(|c| [c; 32]).collect();
        let draws: Vec<[u8; 32]> = (0..total).map(|i| [0xa0 + i as u8; 32]).collect();
        let lines =
            split_private_key_with(&key(b), threshold, total, &coefficients, &[b; 64], &draws)
                .unwrap()
                .to_backup_format()
                .unwrap();
        shamir.add(
            &format!("split-{threshold}-of-{total}"),
            lines.join("\n").as_bytes(),
        );
        let subset = lines[..threshold].join("\n");
        shamir.add(&format!("subset-{threshold}-of-{total}"), subset.as_bytes());
        let fewer = lines[..threshold - 1].join("\n");
        shamir.add(&format!("fewer-{threshold}-of-{total}"), fewer.as_bytes());
        let mut mixed = lines[..threshold].to_vec();
        mixed[0] = mixed[0].replace(&format!(".{threshold}."), &format!(".{}.", threshold + 1));
        shamir.add(
            &format!("mismatch-{threshold}-of-{total}"),
            mixed.join("\n").as_bytes(),
        );
    }
    shamir.add("zero-point", b"1.1.2.abcd0123\n2.3J.2.abcd0123");
    // BRC-140's example shares (key-derivation/0140.md at BRCs@f7f1520) and
    // a backup bsv-rs 0.8.5 wrote, the legacy reader's form (#854).
    shamir.add(
        "brc140-example",
        b"45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43\n\
7aPzkiGZgvU4Jira5PN9Qf9o7FEg6uwy1zcxd17NBhh3.CCt7NH1sPFgceb6phTRkfviim2WvmUycJCQd2BxauxP9.3.2f804d43\n\
9GaS2Tw5sXqqbuigdjwGPwPsQuEFqzqUXo5MAQhdK3es.8MLh2wyE3huyq6hiBXjSkJRucgyKh4jVY6ESq5jNtXRE.3.2f804d43",
    );
    shamir.add(
        "legacy-0.8.5",
        b"2.GUibg2QL6Zip4QDpTAiPhM5zaMAxoXJBWFxVszov1Wch.2.GuMr\n4.CyX42Vhnhbgu336cu9nahbewE4EEv9kMYfxqv9oJ4JDj.2.GuMr",
    );
    shamir.report("fuzz_shamir_backup");
}

/// One input of `fuzz_verify_input` (#855): the mode, the flag bits, the
/// index, the amount, the locking script's length, the locking script and the
/// spending transaction (the target's layout).
fn door_input(mode: u8, bits: u32, index: u8, lock: &[u8], tx: &[u8]) -> Vec<u8> {
    let mut out = vec![mode];
    out.extend(bits.to_le_bytes());
    out.push(index);
    out.extend(1u64.to_le_bytes());
    out.extend((lock.len() as u16).to_le_bytes());
    out.extend(lock);
    out.extend(tx);
    out
}

/// The door's seeds (#855): `spend_valid.json`'s pairs, each spent by a
/// one-input transaction at versions 1 and 2 in the default mode and at
/// version 2 under the post-Chronicle block word; then the refusals before
/// evaluation on the first pair (an index past the inputs, a byte after the
/// transaction, the transaction cut, an unknown flag bit, a word without
/// GENESIS).
fn door_corpus(base: &Path) {
    let mut door = Corpus::new(base, "fuzz_verify_input");
    let vectors: Vec<Value> =
        serde_json::from_str(&read("tests/vectors/spend_valid.json")).unwrap();
    let block = ScriptFlags::block(ProtocolEra::PostChronicle).bits();
    let spend = |unlock: &[u8], version: u32| {
        let mut input = TransactionInput::new("00".repeat(32).parse().unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::from_binary(unlock).unwrap());
        Transaction::with_params(version, vec![input], vec![], 0).to_binary()
    };
    for (i, vector) in vectors.iter().enumerate() {
        let (Ok(unlock), Ok(lock)) = (
            from_hex(vector["scriptSig"].as_str().unwrap()),
            from_hex(vector["scriptPubKey"].as_str().unwrap()),
        ) else {
            continue;
        };
        door.add(
            &format!("spend-{i}-v1"),
            &door_input(0, 0, 0, &lock, &spend(&unlock, 1)),
        );
        door.add(
            &format!("spend-{i}-v2"),
            &door_input(0, 0, 0, &lock, &spend(&unlock, 2)),
        );
        door.add(
            &format!("spend-{i}-v2-block"),
            &door_input(1, block, 0, &lock, &spend(&unlock, 2)),
        );
    }
    // A coin of the P2SH shape (of `OP_1`) spent at version 2 by `OP_NOP
    // <51>`: valid before the default mode ran the node's pay-to-script-hash
    // step, refused by its push-only rule since (GHSA-fr33-7jw7-mwwh).
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend(bsv_rs::primitives::hash160(&[0x51]));
    p2sh.push(0x87);
    door.add(
        "p2sh-step-not-push-only",
        &door_input(0, 0, 0, &p2sh, &spend(&[0x61, 0x01, 0x51], 2)),
    );
    let tx = spend(&[0x51], 2);
    door.add("refused-index-past", &door_input(0, 0, 1, &[0x61], &tx));
    door.add(
        "refused-trailing-byte",
        &door_input(0, 0, 0, &[0x61], &[&tx[..], &[0]].concat()),
    );
    door.add(
        "refused-truncated",
        &door_input(0, 0, 0, &[0x61], &tx[..tx.len() - 1]),
    );
    door.add(
        "refused-unknown-bit",
        &door_input(1, 1 << 31, 0, &[0x61], &tx),
    );
    let no_genesis = ScriptFlags::block(ProtocolEra::PostChronicle)
        .without(ScriptFlags::GENESIS)
        .bits();
    door.add(
        "refused-no-genesis",
        &door_input(1, no_genesis, 0, &[0x61], &tx),
    );
    door.report("fuzz_verify_input");
}

/// An EF transaction of version 1 whose two inputs spend outputs 40 and 30
/// of one source: a multi-input Extended Format corpus seed for
/// `fuzz_transaction_parser`, written by this crate's `to_ef`.
fn ef_two_sources() -> Vec<u8> {
    let mut source = Transaction::new();
    for i in 0..41 {
        source
            .add_output(TransactionOutput::new(1_000 + i, LockingScript::new()))
            .unwrap();
    }
    let mut tx = Transaction::new();
    for vout in [40, 30] {
        let mut input = TransactionInput::with_source_transaction(source.clone(), vout);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(500, LockingScript::new()))
        .unwrap();
    tx.to_ef().unwrap()
}

/// The broadcasters' answer seeds (#1065): every 2xx body of
/// `arc_tx_status_verdicts.json` to the ARC door (byte 0 is 0) and to the
/// Teranode door (byte 0 is 1), at its status (byte 1 the target's index of
/// it), and Teranode's bare answers and the status number's shapes; then the
/// WhatsOnChain and fee policy doors' seeds (`broadcast_answers.rs`, #1322)
/// and the chain tracker doors' (#1328).
fn broadcast_corpus(base: &Path) {
    let mut answers = Corpus::new(base, "fuzz_broadcast_answers");
    let index = |status: u64| match status {
        201 => 2u8,
        202 => 3,
        204 => 4,
        _ => 0,
    };
    let vector: Value =
        serde_json::from_str(&read("tests/vectors/arc_tx_status_verdicts.json")).unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let body = case["body"].to_string();
        let status = index(case["http_status"].as_u64().unwrap());
        for (door, prefix) in [(0u8, "arc"), (1, "teranode")] {
            let mut seed = vec![door, status];
            seed.extend_from_slice(body.as_bytes());
            answers.add(&format!("{prefix}-{name}"), &seed);
        }
    }
    for (name, body) in [
        ("teranode-empty", ""),
        ("teranode-ok", "OK"),
        (
            "teranode-status-float",
            r#"{"txStatus":"MINED","status":200.0}"#,
        ),
        (
            "teranode-status-past-safe",
            r#"{"txStatus":"MINED","status":9007199254740992}"#,
        ),
        (
            "teranode-status-word-control",
            "{\"txStatus\":\"MI\\nNED\",\"status\":200}",
        ),
    ] {
        let mut seed = vec![1u8, 0];
        seed.extend_from_slice(body.as_bytes());
        answers.add(name, &seed);
    }
    broadcast_answers::add_seeds(&mut answers);
    broadcast_answers::add_tracker_seeds(&mut answers);
    answers.report("fuzz_broadcast_answers");
}

/// One input of `fuzz_registry_record` (#1075): the shape byte, the txid
/// bytes, the output index, the locking script's length, the script, the
/// BEEF.
fn registry_input(shape: u8, txid: &[u8; 32], index: u32, script: &[u8], beef: &[u8]) -> Vec<u8> {
    let mut input = vec![shape];
    input.extend_from_slice(txid);
    input.extend_from_slice(&index.to_le_bytes());
    input.extend_from_slice(&u16::try_from(script.len()).unwrap().to_le_bytes());
    input.extend_from_slice(script);
    input.extend_from_slice(beef);
    input
}

/// The record door's seeds (#1075): each recorded token of
/// `registry_unlocking_548.json` (three types, revoke and update) as an
/// honest record over this crate's BEEF of its source, and the same record
/// in upper case, at an output it lacks, under a txid of zeros, with another
/// token's script and with no BEEF; and the listing door (#1164, bit 6) over
/// one token's honest listing.
fn registry_corpus(base: &Path) {
    let mut corpus = Corpus::new(base, "fuzz_registry_record");
    let vector: Value =
        serde_json::from_str(&read("tests/vectors/registry_unlocking_548.json")).unwrap();
    let cases = vector["cases"].as_array().unwrap();
    for (i, case) in cases.iter().enumerate() {
        let kind = match case["definition_type"].as_str().unwrap() {
            "basket" => 0u8,
            "protocol" => 1,
            _ => 2,
        };
        let update = u8::from(case["operation"].as_str().unwrap() != "revoke");
        let shape = update | (kind << 1);
        let source = Transaction::from_hex(case["source_tx"].as_str().unwrap()).unwrap();
        let mut beef = Beef::new();
        beef.merge_transaction(source);
        let beef = beef.to_binary().unwrap();
        let other = from_hex(
            cases[(i + 2) % cases.len()]["locking_script"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let name = format!(
            "{}-{}",
            case["definition_type"].as_str().unwrap(),
            case["operation"].as_str().unwrap()
        );
        let zeros = [0u8; 32];
        corpus.add(
            &format!("{name}-honest"),
            &registry_input(shape, &zeros, 0, &[], &beef),
        );
        corpus.add(
            &format!("{name}-upper-case"),
            &registry_input(shape | 0x10, &zeros, 0, &[], &beef),
        );
        corpus.add(
            &format!("{name}-output-7"),
            &registry_input(shape, &zeros, 7, &[], &beef),
        );
        corpus.add(
            &format!("{name}-txid-zeros"),
            &registry_input(shape | 0x08, &zeros, 0, &[], &beef),
        );
        corpus.add(
            &format!("{name}-another-script"),
            &registry_input(shape | 0x20, &zeros, 0, &other, &beef),
        );
        corpus.add(
            &format!("{name}-no-beef"),
            &registry_input(shape | 0x20, &zeros, 0, &other, &[]),
        );
        if i == 0 {
            corpus.add(
                &format!("{name}-listing"),
                &registry_input(shape | 0x40, &zeros, 0, &[], &beef),
            );
        }
    }
    corpus.report("fuzz_registry_record");
}

/// `fuzz_lookup_answer`'s seeds (#1070): the per-output JSON answer and the
/// aggregated binary answer of `tests/lookup_whole_beef_1070.rs`'s plain BEEF
/// (a proven parent and an unproven child, this crate's writer), each under
/// every flag pair and every content type of the target's list, the last
/// written as the input's own header text before a newline.
fn lookup_corpus(base: &Path) {
    let mut lookup = Corpus::new(base, "fuzz_lookup_answer");
    let spend = |txid: &str, satoshis: u64| {
        let mut input = TransactionInput::new(txid.parse().unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
        let mut tx = Transaction::new();
        tx.add_input(input).unwrap();
        tx.add_output(TransactionOutput::new(
            satoshis,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
        tx
    };
    let parent = spend(&"11".repeat(32), 2);
    let child = spend(&parent.id(), 1);
    let mut beef = Beef::new();
    let index = beef.merge_bump(
        MerklePath::new(900, vec![vec![MerklePathLeaf::new_txid(0, parent.txid())]]).unwrap(),
    );
    beef.merge_raw_tx(parent.to_binary(), Some(index)).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let beef = beef.to_binary().unwrap();
    let txid = child.id();
    let json_body = serde_json::to_vec(&json!({
        "type": "output-list",
        "outputs": [{ "beef": beef, "outputIndex": 0, "txid": txid }],
    }))
    .unwrap();
    let mut binary_body = vec![1];
    binary_body.extend(from_hex(&txid).unwrap());
    binary_body.extend([0, 0]);
    binary_body.extend_from_slice(&beef);
    let answers = [
        ("json", "application/json", json_body),
        ("binary", "application/octet-stream", binary_body),
    ];
    for flags in 0..4u8 {
        for (kind, content_type, body) in &answers {
            for pick in 0..3u8 {
                let mut seed = vec![flags, pick];
                seed.extend_from_slice(body);
                lookup.add(&format!("{kind}-{flags}-{pick}"), &seed);
            }
            let mut seed = vec![flags, 3];
            seed.extend_from_slice(content_type.as_bytes());
            seed.push(b'\n');
            seed.extend_from_slice(body);
            lookup.add(&format!("{kind}-{flags}-own-type"), &seed);
        }
    }
    lookup.report("fuzz_lookup_answer");
}

/// The cursor seeds: every cursor this crate's writer writes while reading
/// six BEEFs of `tests/vectors/beef_of_any_size/` under headers that carry
/// every root, the reading paused at every input, each seed the cursor's
/// length (`u16`, little-endian), its bytes and the rest of the BEEF from the
/// cursor's offset (`fuzz_cursor_resume`'s layout).
fn cursor_corpus(base: &Path) {
    use bsv_rs::transaction::beef_stream::{Hash32, HeadersFn};
    use bsv_rs::transaction::{Progress, StreamVerifier, Timed};
    let mut cursors = Corpus::new(base, "fuzz_cursor_resume");
    for name in [
        "example",
        "example_atomic_parent",
        "example_atomic_payment",
        "compound",
        "lone",
        "orphan",
    ] {
        let bytes =
            fs::read(root().join(format!("tests/vectors/beef_of_any_size/{name}.bin"))).unwrap();
        let headers = HeadersFn(|_: u64, _: &Hash32| true);
        let mut reader = StreamVerifier::new(bytes.as_slice(), headers, None);
        let mut taken = vec![reader.cursor()];
        // Every step a cursor, until the verdict.
        while let Timed::Paused | Timed::Progress(Progress::Stepped) =
            reader.step_until(&mut || true).unwrap()
        {
            taken.push(reader.cursor());
        }
        for (i, cursor) in taken.iter().enumerate() {
            let stored = cursor.to_binary();
            let Ok(len) = u16::try_from(stored.len()) else {
                continue;
            };
            let at = usize::try_from(cursor.offset()).unwrap().min(bytes.len());
            let mut seed = len.to_le_bytes().to_vec();
            seed.extend_from_slice(&stored);
            seed.extend_from_slice(&bytes[at..]);
            cursors.add(&format!("{name}-{i}"), &seed);
        }
    }
    cursors.report("fuzz_cursor_resume");
}

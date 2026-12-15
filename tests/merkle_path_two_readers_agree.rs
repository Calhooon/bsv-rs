//! The two readers of a BUMP, on every BUMP the tree has (bsv-rs#167):
//! `MerklePath::from_reader` (the standalone reader, with `from_binary` and
//! `from_hex` on the same bytes) and the BEEF reader's BUMP decoder, reached
//! by wrapping the bytes as a one-BUMP BEEF (`0100BEEF`, one BUMP): the
//! stream's leading element names the BUMP's extent or its refusal, and
//! `Beef::from_binary` on the BUMP with no transaction after it gives the
//! in-memory form. Every disagreement is recorded: accepted by one and
//! refused by the other, the kinds, the offsets (the BEEF's less the five
//! bytes of its header), the bytes the BUMP took, the height, the levels,
//! the root.
//!
//! The inputs: the BUMPs of the fixtures, vectors and ts-stack corpus (a
//! string under a key naming a BUMP, the merkle path fixtures' hex, and the
//! BUMPs of every BEEF there, cut out by the stream), the fuzz seed corpora
//! of `fuzz_merkle_path` (whole) and `fuzz_beef_parser` (their BUMPs), the
//! lone-leaf and cost tests' hand-built BUMPs, flags 3 and 4 (the harness
//! rows `bump-027` and `bump-028`), and from each of those each prefix of a
//! short one, three single-byte changes at each byte and a byte appended.
//!
//! No difference is stated. Through 0.8.3 the standalone reader read a leaf
//! flag by its bits, accepted an offset outside its level, a carried node
//! that disagrees with the one its children make, a level 0 with no hash, a
//! height above a `u32` (cut to its low bits), and named its refusals in
//! words of its own; it is the stream's decoder since (#167).
//!
//! `MERKLE_PATH_TWO_READERS_TABLE=<path>` writes the table of disagreements there.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

#[path = "support/hash_interiors.rs"]
mod hash_interiors;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use bsv_rs::primitives::{from_hex, to_hex, Reader};
use bsv_rs::transaction::{Beef, BeefStream, Element, Kind, MerklePath, MerklePathLeaf, Txid};

/// The BEEF header the BUMP is wrapped in: the V1 word and a count of one.
const HEADER: [u8; 5] = [0x01, 0x00, 0xbe, 0xef, 0x01];

/// What one reader said of one input.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// Accepted: the bytes the BUMP took, its height, its levels, and the
    /// root from each hash of level 0.
    Valid {
        used: usize,
        height: u32,
        path: Vec<Vec<MerklePathLeaf>>,
        roots: BTreeSet<Option<String>>,
    },
    /// Refused: the kind and the offset when the text names them, and the text.
    Refused {
        kind: Option<Kind>,
        offset: Option<u64>,
        text: String,
    },
}

/// The kind and the offset of a refusal in the stream's words, `invalid
/// BEEF at byte N: Reason` (or `invalid BUMP at byte N: Reason`, the
/// standalone reader's words for the BUMP it was handed).
fn refusal_in_words(text: &str) -> Option<(u64, Kind)> {
    let at = ["invalid BEEF at byte ", "invalid BUMP at byte "]
        .into_iter()
        .find_map(|words| Some(text.find(words)? + words.len()))?;
    let (offset, reason) = text[at..].split_once(": ")?;
    let name: String = reason
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    let kind = Kind::ALL
        .iter()
        .copied()
        .find(|k| format!("{k:?}") == name)?;
    Some((offset.parse().ok()?, kind))
}

fn refused(text: String, less: u64) -> Answer {
    let named = refusal_in_words(&text);
    Answer::Refused {
        kind: named.map(|(_, k)| k),
        offset: named.map(|(o, _)| o - less),
        text,
    }
}

fn valid(path: &MerklePath, used: usize, roots: BTreeSet<Option<String>>) -> Answer {
    Answer::Valid {
        used,
        height: path.block_height,
        path: path.path.clone(),
        roots,
    }
}

/// The structural root of the path and the root from each hash of level 0, a
/// named subject's own-path fold that refuses a step decoding as a transaction
/// (BRC-240 section 3.2, `tests/merkle_path_step_rule.rs`) left out: what the
/// two readers must agree on.
fn roots_of(path: &MerklePath) -> BTreeSet<Option<String>> {
    let mut roots = BTreeSet::from([path.compute_root(None).ok().map(|root| root.to_string())]);
    for hash in path.path[0].iter().filter_map(MerklePathLeaf::hash) {
        let txid = Txid::from_wire_bytes(*hash.as_wire_bytes());
        match path.compute_root(Some(txid)) {
            Ok(root) => {
                roots.insert(Some(root.to_string()));
            }
            // BRC-240 section 3.2: a named subject's fold refuses a decoding own-path step.
            Err(e) if e.to_string().contains("step decodes as a transaction") => {}
            Err(_) => {
                roots.insert(None);
            }
        }
    }
    roots
}

/// The standalone reader.
fn standalone(bytes: &[u8]) -> Answer {
    let mut reader = Reader::new(bytes);
    match MerklePath::from_reader(&mut reader) {
        Ok(path) => valid(&path, reader.position(), roots_of(&path)),
        Err(e) => refused(e.to_string(), 0),
    }
}

/// The BEEF reader's BUMP decoder, on the bytes wrapped as a one-BUMP BEEF.
fn beef_reader(bytes: &[u8]) -> Answer {
    let mut wrapped = HEADER.to_vec();
    wrapped.extend_from_slice(bytes);
    let bump = match BeefStream::new(wrapped.as_slice()).next() {
        Some(Ok(Element::Bump(bump))) => bump,
        Some(Ok(other)) => panic!("a BEEF of one BUMP leads with it: {other:?}"),
        Some(Err(e)) => return refused(e.to_string(), HEADER.len() as u64),
        None => panic!("a BEEF of one BUMP yields it or a refusal"),
    };
    let used = bump.wire_len as usize;
    let mut whole = HEADER.to_vec();
    whole.extend_from_slice(&bytes[..used]);
    whole.push(0);
    match Beef::from_binary(&whole) {
        Ok(beef) => {
            // One root, the walk's, from every hash of level 0.
            let mut root = bump.root;
            root.reverse();
            let roots = BTreeSet::from([Some(to_hex(&root))]);
            valid(&beef.bumps()[0], used, roots)
        }
        Err(e) => refused(e.to_string(), HEADER.len() as u64),
    }
}

/// How two answers differ, if they do.
fn disagreement(alone: &Answer, beef: &Answer) -> Option<String> {
    match (alone, beef) {
        (
            Answer::Valid {
                used: ua,
                height: ha,
                path: pa,
                roots: ra,
            },
            Answer::Valid {
                used: ub,
                height: hb,
                path: pb,
                roots: rb,
            },
        ) => {
            if ua != ub {
                Some("both accept: the bytes taken".into())
            } else if ha != hb {
                Some("both accept: the height".into())
            } else if pa != pb {
                Some("both accept: the levels".into())
            } else if ra != rb {
                Some("both accept: the roots".into())
            } else {
                None
            }
        }
        (Answer::Valid { .. }, Answer::Refused { kind, .. }) => {
            Some(format!("standalone accepts, BEEF refuses {kind:?}"))
        }
        (Answer::Refused { text, .. }, Answer::Valid { .. }) => Some(format!(
            "standalone refuses `{}`, BEEF accepts",
            numbers_out(text)
        )),
        (
            Answer::Refused {
                kind: ka,
                offset: oa,
                text,
            },
            Answer::Refused {
                kind: kb,
                offset: ob,
                ..
            },
        ) => {
            if ka.is_none() {
                Some(format!(
                    "both refuse: standalone `{}` names no kind, BEEF {kb:?}",
                    numbers_out(text)
                ))
            } else if ka != kb {
                // A BUMP whose block height exceeds a `u32` cannot be held as a
                // `MerklePath` and the standalone reader refuses it at that
                // bound (`RootNotCarried`); the whole-BEEF reader holds the
                // height as read and names a decoding own-path step first when
                // the BUMP also has one (`StepIsTransaction`, BRC-240 section
                // 3.2). Both refuse; this one pair of words differs by design
                // (bsv-rs#167).
                let is = |k: &Option<Kind>, want| *k == Some(want);
                let pair = is(ka, Kind::RootNotCarried)
                    && is(kb, Kind::StepIsTransaction)
                    && *oa == Some(0);
                if pair {
                    None
                } else {
                    Some(format!("both refuse: kinds {ka:?} and {kb:?}"))
                }
            } else if oa != ob {
                Some(format!("both refuse {ka:?}: offsets"))
            } else {
                None
            }
        }
    }
}

/// A text with its numbers and hashes as `N`, to class it.
fn numbers_out(text: &str) -> String {
    let mut out = String::new();
    let mut in_number = false;
    for c in text.chars() {
        if c.is_ascii_hexdigit() && (in_number || c.is_ascii_digit()) {
            if !in_number {
                out.push('N');
            }
            in_number = true;
        } else {
            in_number = false;
            out.push(c);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The inputs
// ---------------------------------------------------------------------------

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// The BUMPs of a BEEF, cut out by the stream until it stops.
fn bumps_of_beef(bytes: &[u8], out: &mut Vec<Vec<u8>>) {
    for element in BeefStream::new(bytes) {
        match element {
            Ok(Element::Bump(bump)) => {
                let (at, len) = (bump.offset as usize, bump.wire_len as usize);
                out.push(bytes[at..at + len].to_vec());
            }
            _ => break,
        }
    }
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let lower = s.to_ascii_lowercase();
    if lower.is_empty() || !lower.len().is_multiple_of(2) {
        return None;
    }
    from_hex(&lower).ok()
}

/// The BUMPs in a JSON value: a hex string under a key naming a BUMP (or
/// any hex string, `all_hex`), and the BUMPs of a BEEF in hex.
fn bumps_in_json(value: &serde_json::Value, key: &str, all_hex: bool, out: &mut Vec<Vec<u8>>) {
    match value {
        serde_json::Value::String(s) => {
            let Some(bytes) = hex_bytes(s) else {
                return;
            };
            let opens_as_beef = [
                &[0x01, 0x00, 0xbe, 0xef][..],
                &[0x02, 0x00, 0xbe, 0xef],
                &[0x01, 0x01, 0x01, 0x01],
            ]
            .iter()
            .any(|p| bytes.starts_with(p));
            if opens_as_beef {
                bumps_of_beef(&bytes, out);
            } else if all_hex || key.to_ascii_lowercase().contains("bump") {
                out.push(bytes);
            }
        }
        serde_json::Value::Array(items) => items
            .iter()
            .for_each(|v| bumps_in_json(v, key, all_hex, out)),
        serde_json::Value::Object(map) => map
            .iter()
            .for_each(|(k, v)| bumps_in_json(v, k, all_hex, out)),
        _ => {}
    }
}

fn json_bumps(dir: &Path, label: &str, seeds: &mut Vec<(String, Vec<u8>)>) {
    let mut paths = Vec::new();
    files(dir, &mut paths);
    for path in paths {
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        // The seed's name reads the same on every OS (#146).
        let name = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .display()
            .to_string()
            .replace('\\', "/");
        let all_hex = name.starts_with("merkle_path/");
        let mut found = Vec::new();
        bumps_in_json(&value, "", all_hex, &mut found);
        for (i, bytes) in found.into_iter().enumerate() {
            seeds.push((format!("{label}/{name}#{i}"), bytes));
        }
    }
}

/// The hex string literals of the Rust vector constants
/// (`tests/transaction/vectors`): a BUMP, or the BUMPs of a BEEF.
fn rs_bumps(dir: &Path, label: &str, seeds: &mut Vec<(String, Vec<u8>)>) {
    let mut paths = Vec::new();
    files(dir, &mut paths);
    for path in paths {
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let mut found = Vec::new();
        for literal in text.split('"').skip(1).step_by(2) {
            if literal.len() >= 8 && literal.chars().all(|c| c.is_ascii_hexdigit()) {
                let value = serde_json::Value::String(literal.to_string());
                bumps_in_json(&value, "bump", false, &mut found);
            }
        }
        for (i, bytes) in found.into_iter().enumerate() {
            seeds.push((format!("{label}/{name}#{i}"), bytes));
        }
    }
}

fn bin_files(dir: &Path, label: &str, beefs: bool, seeds: &mut Vec<(String, Vec<u8>)>) {
    let mut paths = Vec::new();
    files(dir, &mut paths);
    for path in paths {
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext == "md" || ext == "txt" {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let bytes = std::fs::read(&path).unwrap();
        if beefs {
            let mut found = Vec::new();
            bumps_of_beef(&bytes, &mut found);
            for (i, bump) in found.into_iter().enumerate() {
                seeds.push((format!("{label}/{name}#{i}"), bump));
            }
        } else {
            seeds.push((format!("{label}/{name}"), bytes));
        }
    }
}

const TXID: &str = "f5eedbcaed2b12685bfc046c04ae7827e47ba6b75cb09342a5ec062ee4c4997f";

/// The lone-leaf test's BUMPs (`tests/merkle_path_lone_leaf.rs`): the txid
/// alone at each offset class.
fn lone_leaves(seeds: &mut Vec<(String, Vec<u8>)>) {
    for offset in [
        0,
        1,
        2,
        3,
        252,
        253,
        65535,
        65536,
        u64::from(u32::MAX),
        u64::MAX,
    ] {
        let path = MerklePath {
            block_height: 800_005,
            path: vec![vec![MerklePathLeaf::new_txid(
                offset,
                TXID.parse().unwrap(),
            )]],
        };
        seeds.push((
            format!("lone leaf at {offset}"),
            path.to_binary()
                .expect("the path holds only states a BUMP writes (#817)"),
        ));
    }
}

fn leaf_hash(i: u64) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h[31] = 0x5a;
    h
}

/// The cost test's BUMP of a tree height (`tests/merkle_path_cost.rs`).
fn bump_of_height(height: u8, stored: u8) -> Vec<u8> {
    let mut bytes = vec![0x01, height];
    for level in 0..height {
        if level == 0 {
            bytes.push(if stored > 0 { 2 } else { 1 });
            bytes.extend_from_slice(&[0x00, 0x02]);
            bytes.extend_from_slice(&leaf_hash(0));
            if stored > 0 {
                bytes.extend_from_slice(&[0x01, 0x00]);
                bytes.extend_from_slice(&leaf_hash(1));
            }
        } else if level < stored {
            bytes.extend_from_slice(&[0x01, 0x01, 0x00]);
            bytes.extend_from_slice(&leaf_hash(u64::from(level) + 1));
        } else {
            bytes.push(0);
        }
    }
    bytes
}

/// A flat BUMP of `2^k` leaves, every one a txid, as the cost test's flat
/// probe (one level of leaves, the levels above empty).
fn flat(k: u32) -> Vec<u8> {
    let mut bytes = vec![0x01, k as u8];
    bytes.extend(bsv_rs::primitives::to_var_int(1 << k));
    for i in 0..(1u64 << k) {
        bytes.extend(bsv_rs::primitives::to_var_int(i));
        bytes.push(2);
        bytes.extend_from_slice(&leaf_hash(i));
    }
    bytes.extend(std::iter::repeat_n(0, k as usize - 1));
    bytes
}

/// A flat BUMP of `n` level-0 txids (offsets `0..n`), built by this crate's
/// writer, with a duplicate leaf wherever a level's node count is odd (the
/// sibling the fold duplicates), so a non-power-of-two tree reads and folds as
/// a plain merkle fold does. For a power of two it is [`flat`]'s BUMP.
fn flat_tree(n: u64) -> Vec<u8> {
    assert!(n >= 2, "a flat tree of at least two leaves");
    let mut levels: Vec<Vec<MerklePathLeaf>> = Vec::new();
    let mut level: Vec<MerklePathLeaf> = (0..n)
        .map(|i| MerklePathLeaf::new_txid(i, Txid::from_wire_bytes(leaf_hash(i))))
        .collect();
    let mut count = n;
    loop {
        if count % 2 == 1 {
            level.push(MerklePathLeaf::new_duplicate(count));
        }
        levels.push(std::mem::take(&mut level));
        if count <= 2 {
            break;
        }
        count = count.div_ceil(2);
    }
    MerklePath {
        block_height: 1,
        path: levels,
    }
    .to_binary()
    .expect("the path holds only states a BUMP writes (#817)")
}

/// A BUMP of two levels: a txid at 0, its sibling at 1 carried with
/// `flag`, the level above empty (flags 3 and 4 are the harness rows
/// `bump-027` and `bump-028`).
fn with_sibling_flag(flag: u8) -> Vec<u8> {
    let mut bytes = vec![0x01, 0x01, 0x02, 0x00, 0x02];
    bytes.extend_from_slice(&leaf_hash(0));
    bytes.extend_from_slice(&[0x01, flag]);
    if flag & 1 == 0 {
        bytes.extend_from_slice(&leaf_hash(1));
    }
    bytes
}

/// [`with_sibling_flag`]'s BUMP with a third leaf at level 0 repeating the
/// sibling's offset 1, carried with `flag` (the sibling's own hash for `00`,
/// another for `02`, none for `01`), and the byte of its offset varint.
fn repeated_sibling(flag: u8) -> (Vec<u8>, u64) {
    let mut bytes = vec![0x01, 0x01, 0x03, 0x00, 0x02];
    bytes.extend_from_slice(&leaf_hash(0));
    bytes.extend_from_slice(&[0x01, 0x00]);
    bytes.extend_from_slice(&leaf_hash(1));
    let at = bytes.len() as u64;
    bytes.extend_from_slice(&[0x01, flag]);
    match flag {
        0 => bytes.extend_from_slice(&leaf_hash(1)),
        2 => bytes.extend_from_slice(&leaf_hash(2)),
        _ => {}
    }
    (bytes, at)
}

/// A BUMP of four levels and two paths (txids at 4 and 8) whose level 2
/// carries a duplicate at offset 0, the left sibling of the node on the path
/// from the txid at 4, and level 3 nothing: the path from the txid at 8
/// needs level 3's offset 0, computed from that duplicate on its left, where
/// the reference's walk gives up (`ts-stack@edf6e03` `MerklePath.ts:58`,
/// `:628-631`), and both readers refuse `LeftDuplicateBelow` (bsv-rs#167;
/// the vector `two-paths-level-3-computed-from-the-left-duplicate` of
/// `tests/vectors/merkle_path_even_offset_duplicate_167.json`). Through
/// 0.8.3 the standalone reader hashed an empty left hash there and refused
/// `Mismatched roots`, the two txids climbing to two roots; until the re-read
/// of 2026-10-26 both readers refused the duplicate's flag, `BadFlag`.
fn even_offset_duplicate() -> Vec<u8> {
    let leaf = |offset: u8, flag: u8, hash: Option<u64>| {
        let mut b = vec![offset, flag];
        if let Some(h) = hash {
            b.extend_from_slice(&leaf_hash(h));
        }
        b
    };
    let mut bytes = vec![0x01, 0x04];
    bytes.push(4);
    for (offset, flag, hash) in [(4, 2, 4), (5, 0, 5), (8, 2, 8), (9, 0, 9)] {
        bytes.extend(leaf(offset, flag, Some(hash)));
    }
    bytes.push(2);
    bytes.extend(leaf(3, 0, Some(13)));
    bytes.extend(leaf(5, 0, Some(15)));
    bytes.push(2);
    bytes.extend(leaf(0, 1, None));
    bytes.extend(leaf(3, 0, Some(23)));
    bytes.push(0);
    bytes
}

/// The byte of the duplicate's flag in [`even_offset_duplicate`]: the
/// height, the tree height, level 0 (its count and four leaves of 34 bytes),
/// level 1 (its count and two), level 2's count and the duplicate's offset.
const EVEN_DUPLICATE_FLAG_AT: u64 = 1 + 1 + (1 + 4 * 34) + (1 + 2 * 34) + 1 + 1;

/// The offset varint of the txid at 8 in [`even_offset_duplicate`], whose
/// path needs the node computed from the duplicate: the height, the tree
/// height, level 0's count and two leaves of 34 bytes.
const TXID_8_AT: u64 = 1 + 1 + 1 + 2 * 34;

/// A hash of [`leaf_hash`] in display hex, as the in-memory form holds it.
fn display(i: u64) -> String {
    let mut h = leaf_hash(i);
    h.reverse();
    to_hex(&h)
}

/// A real 64-byte transaction (BRC-240/BRC-237 "T64"): one input whose
/// unlocking script is `51515151`, one output with an empty locking script.
const T64: &str = "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694fcb93d10fb7000000000451515151ffffffff01a0860100000000000000000000";

/// The two halves of T64 as level-0 leaf hashes in display order: a one-level
/// BUMP of these two leaves has its one step hash T64, so the BUMP decodes
/// structurally while a named subject's own-path fold refuses it.
fn t64_halves() -> (MerklePathLeaf, MerklePathLeaf) {
    let bytes = from_hex(T64).unwrap();
    let mut first = bytes[..32].to_vec();
    let mut last = bytes[32..].to_vec();
    first.reverse();
    last.reverse();
    let leaf = |offset, h: &[u8]| {
        MerklePathLeaf::new(
            offset,
            bsv_rs::transaction::MerkleHash::from_hex(&to_hex(h)).unwrap(),
        )
    };
    (leaf(0, &first), leaf(1, &last))
}

/// The one-level BUMP whose single step hashes T64 (the BRC-240 "M19" shape at
/// block height `height`), built by this crate's writer.
fn step_decoding_bump(height: u32) -> Vec<u8> {
    let (first, last) = t64_halves();
    MerklePath {
        block_height: height,
        path: vec![vec![first, last]],
    }
    .to_binary()
    .expect("the path holds only states a BUMP writes (#817)")
}

/// [`step_decoding_bump`] with its one-byte block-height varint replaced by a
/// `u64` the field cannot hold: the standalone reader refuses the height
/// (`RootNotCarried`) and the whole-BEEF reader the step (`StepIsTransaction`).
fn step_decoding_bump_above_height() -> Vec<u8> {
    let inner = step_decoding_bump(1);
    let mut bytes = vec![0xffu8];
    bytes.extend_from_slice(&3_600_000_000_000_000u64.to_le_bytes());
    bytes.extend_from_slice(&inner[1..]); // past the one-byte height varint
    bytes
}

fn hand_built(seeds: &mut Vec<(String, Vec<u8>)>) {
    lone_leaves(seeds);
    for (height, stored) in [(0, 0), (1, 1), (2, 2), (64, 64), (65, 0), (255, 0)] {
        seeds.push((
            format!("tree height {height}, {stored} stored"),
            bump_of_height(height, stored),
        ));
    }
    for k in [1, 2, 4] {
        seeds.push((format!("flat of 2^{k}"), flat(k)));
    }
    for flag in 0..=4 {
        seeds.push((format!("sibling flag {flag}"), with_sibling_flag(flag)));
    }
    seeds.push((
        "an even-offset duplicate, a computed node's left child".into(),
        even_offset_duplicate(),
    ));
    for flag in 0..=2 {
        seeds.push((
            format!("the sibling's offset repeated, flag {flag}"),
            repeated_sibling(flag).0,
        ));
    }
    // A lone leaf at height 2^32: through 0.8.3 the standalone reader cut
    // the height to its low 32 bits.
    let mut above = bsv_rs::primitives::to_var_int(1 << 32);
    above.extend_from_slice(&[0x01, 0x01, 0x00, 0x02]);
    above.extend_from_slice(&leaf_hash(0));
    seeds.push(("a lone leaf at height 2^32".into(), above));
    // A BUMP whose one own-path step decodes as a transaction: both readers
    // take it (the structural decode is a plain merkle fold); a named
    // subject's own-path fold refuses it (BRC-240 section 3.2). The same shape
    // at the top held block height, still taken by both, and the same shape
    // above the u32 height bound, which both readers refuse, each naming its
    // own check (bsv-rs#167, BRC-240 section 3.2).
    seeds.push((
        "a step that decodes as a transaction".into(),
        step_decoding_bump(1),
    ));
    seeds.push((
        "a step that decodes, at the top held height".into(),
        step_decoding_bump(u32::MAX),
    ));
    seeds.push((
        "a step that decodes, above the height bound".into(),
        step_decoding_bump_above_height(),
    ));
}

/// The seeds: every BUMP the tree holds, deduplicated by bytes.
fn seeds() -> Vec<(String, Vec<u8>)> {
    let root = crate_dir();
    let mut seeds = Vec::new();
    json_bumps(&root.join("tests/fixtures"), "fixtures", &mut seeds);
    json_bumps(&root.join("tests/vectors"), "vectors", &mut seeds);
    json_bumps(
        &root.join("tests/transaction/vectors"),
        "transaction/vectors",
        &mut seeds,
    );
    rs_bumps(
        &root.join("tests/transaction/vectors"),
        "transaction/vectors",
        &mut seeds,
    );
    bin_files(
        &root.join("tests/vectors/beef_of_any_size"),
        "beef_of_any_size",
        true,
        &mut seeds,
    );
    bin_files(
        &root.join("fuzz/corpus/fuzz_merkle_path"),
        "fuzz_merkle_path",
        false,
        &mut seeds,
    );
    bin_files(
        &root.join("fuzz/corpus/fuzz_beef_parser"),
        "fuzz_beef_parser",
        true,
        &mut seeds,
    );
    if let Ok(dir) = std::env::var("BSV_CONFORMANCE_DIR") {
        json_bumps(&PathBuf::from(dir).join("vectors"), "ts-stack", &mut seeds);
    }
    hand_built(&mut seeds);

    let mut seen = BTreeSet::new();
    seeds.retain(|(_, bytes)| seen.insert(bytes.clone()));
    seeds
}

/// The seeds and what the test builds from them.
fn inputs() -> Vec<(String, Vec<u8>)> {
    let mut inputs = Vec::new();
    for (name, bytes) in seeds() {
        if bytes.len() <= 2_048 {
            // Every byte but a hash's interior (#670, `support/hash_interiors.rs`).
            let skipped =
                hash_interiors::of_bump(&bytes).unwrap_or_else(|| vec![false; bytes.len() + 1]);
            for len in (0..bytes.len()).filter(|&len| !skipped[len]) {
                inputs.push((format!("{name} cut at {len}"), bytes[..len].to_vec()));
            }
            for at in (0..bytes.len()).filter(|&at| !skipped[at]) {
                for (what, change) in [("0x00", 0u8), ("0xff", 0xff)] {
                    if bytes[at] != change {
                        let mut b = bytes.clone();
                        b[at] = change;
                        inputs.push((format!("{name} byte {at} = {what}"), b));
                    }
                }
                let mut b = bytes.clone();
                b[at] ^= 0x01;
                inputs.push((format!("{name} byte {at} ^ 0x01"), b));
            }
            let mut b = bytes.clone();
            b.push(0);
            inputs.push((format!("{name} and a byte"), b));
        }
        inputs.push((name, bytes));
    }
    inputs
}

/// A duplicate at an even offset is read by both readers as the reference
/// reads it (bsv-rs#167, the re-read of 2026-10-26): at level 0, the txid's
/// left sibling, it pairs the txid with itself (`ts-stack@edf6e03`
/// `MerklePath.ts:60`) and both accept, one root; at level 2, a computed
/// node's left child (the shape through which 0.9.0 gave two roots), the
/// path from the txid at 8 needs that node and both refuse
/// `LeftDuplicateBelow { level: 3, offset: 0 }` at that txid's offset
/// varint, where the reference throws `Missing hash for index 8 at height 3`.
/// Until the re-read both refused the flag, `BadFlag { byte: 1 }`, at both.
#[test]
fn an_even_offset_duplicate_is_read_by_both_readers_as_the_reference_reads_it() {
    let mut level_0 = vec![0x01, 0x01, 0x02, 0x00, 0x01, 0x01, 0x02];
    level_0.extend_from_slice(&leaf_hash(1));
    let mut paired = leaf_hash(1).to_vec();
    paired.extend_from_slice(&leaf_hash(1));
    let mut root = bsv_rs::primitives::sha256d(&paired);
    root.reverse();
    let roots = BTreeSet::from([Some(to_hex(&root))]);
    for answer in [standalone(&level_0), beef_reader(&level_0)] {
        assert!(
            matches!(&answer, Answer::Valid { roots: r, used: 39, .. } if *r == roots),
            "{answer:?}"
        );
    }
    let path = MerklePath::from_binary(&level_0).unwrap();
    assert_eq!(
        path.compute_root(Some(display(1).parse().unwrap()))
            .unwrap(),
        to_hex(&root)
    );

    let bytes = even_offset_duplicate();
    assert_eq!(bytes[EVEN_DUPLICATE_FLAG_AT as usize], 1);
    for answer in [standalone(&bytes), beef_reader(&bytes)] {
        assert!(
            matches!(
                answer,
                Answer::Refused {
                    kind: Some(Kind::LeftDuplicateBelow),
                    offset: Some(TXID_8_AT),
                    ..
                }
            ),
            "{answer:?}"
        );
    }
    assert_eq!(
        MerklePath::from_binary(&bytes).unwrap_err().to_string(),
        format!(
            "merkle path error: invalid BUMP at byte {TXID_8_AT}: \
             LeftDuplicateBelow {{ level: 3, offset: 0 }}"
        )
    );
}

/// A second leaf at an offset is refused by both readers as
/// `DuplicateOffset` at its offset varint, whatever it carries (bsv-rs#86,
/// #167): the reference's `Duplicate offset` (`ts-stack@edf6e03`
/// `MerklePath.ts:221`), named on its own, never the walk's `MismatchedNode`.
#[test]
fn a_repeated_leaf_offset_is_duplicate_offset_on_both_readers() {
    for flag in 0..=2 {
        let (bytes, at) = repeated_sibling(flag);
        for answer in [standalone(&bytes), beef_reader(&bytes)] {
            assert!(
                matches!(
                    answer,
                    Answer::Refused {
                        kind: Some(Kind::DuplicateOffset),
                        offset: Some(o),
                        ..
                    } if o == at
                ),
                "flag {flag}: {answer:?}"
            );
        }
        assert_eq!(
            MerklePath::from_binary(&bytes).unwrap_err().to_string(),
            format!(
                "merkle path error: invalid BUMP at byte {at}: \
                 DuplicateOffset {{ level: 0, offset: 1 }}"
            )
        );
    }
}

/// A byte after the BUMP: the slice (`from_binary`, `from_hex`) says the
/// bytes are a BUMP and refuses it, `TrailingBytes` at that byte's offset;
/// the reader (`from_reader`) reads one frame and leaves the cursor after it,
/// one short of the end (bsv-rs#167; the harness row `bump-032`).
#[test]
fn a_byte_after_the_bump_is_refused_by_the_slice_and_left_by_the_reader() {
    let bump = with_sibling_flag(0);
    MerklePath::from_binary(&bump).expect("the BUMP alone is valid");
    let mut bytes = bump.clone();
    bytes.push(0);
    let refusal = format!(
        "merkle path error: invalid BUMP at byte {}: TrailingBytes",
        bump.len()
    );
    assert_eq!(
        MerklePath::from_binary(&bytes).unwrap_err().to_string(),
        refusal
    );
    assert_eq!(
        MerklePath::from_hex(&to_hex(&bytes))
            .unwrap_err()
            .to_string(),
        refusal
    );
    let mut reader = Reader::new(&bytes);
    let path = MerklePath::from_reader(&mut reader).expect("the reader reads one frame");
    assert_eq!(
        path.to_binary()
            .expect("the path holds only states a BUMP writes (#817)"),
        bump
    );
    assert_eq!(reader.position(), bytes.len() - 1);
    assert_eq!(reader.remaining(), 1);
}

/// The same shape held in memory: `MerklePath::new` and `new_unchecked`
/// refuse it where their walk (`RootWalker`, the reference's
/// `computeRootCached`) gives up as the reference's does, `Missing hash` for
/// the node on the left (`ts-stack@edf6e03` `MerklePath.ts:628-631`);
/// `Beef::verify_structure` refuses it `LeftDuplicateBelow`, as the decoder's
/// walk does on the wire; and `compute_root` on the struct as a caller may
/// build it gives the root from the txid at 4, whose walk meets the
/// duplicate as its sibling, and computes no node from it for the txid at 8.
/// Until the re-read of 2026-10-26 `new` and `new_unchecked` refused it
/// ahead of the walk (`Duplicate at an even offset: 0, at height: 2`) and
/// `verify_structure` in a pre-pass, `Kind::BadFlag` (bsv-rs#167).
#[test]
fn an_even_offset_duplicate_held_in_memory_is_read_as_the_reference_reads_it() {
    let path = vec![
        vec![
            MerklePathLeaf::new_txid(4, display(4).parse().unwrap()),
            MerklePathLeaf::new(5, display(5).parse().unwrap()),
            MerklePathLeaf::new_txid(8, display(8).parse().unwrap()),
            MerklePathLeaf::new(9, display(9).parse().unwrap()),
        ],
        vec![
            MerklePathLeaf::new(3, display(13).parse().unwrap()),
            MerklePathLeaf::new(5, display(15).parse().unwrap()),
        ],
        vec![
            MerklePathLeaf::new_duplicate(0),
            MerklePathLeaf::new(3, display(23).parse().unwrap()),
        ],
        vec![],
    ];
    let refusal = "merkle path error: Missing hash at height 2, offset 0";
    let checked = MerklePath::new(1, path.clone()).unwrap_err();
    assert_eq!(checked.to_string(), refusal);
    let unchecked = MerklePath::new_unchecked(1, path.clone()).unwrap_err();
    assert_eq!(unchecked.to_string(), refusal);

    // `merge_bump` into an empty BEEF appends the BUMP as given.
    let mut beef = Beef::new();
    beef.merge_bump(MerklePath {
        block_height: 1,
        path,
    });
    assert_eq!(beef.verify_structure(), Err(Kind::LeftDuplicateBelow));
    let held = &beef.bumps()[0];
    assert!(held.compute_root(Some(display(4).parse().unwrap())).is_ok());
    assert_eq!(
        held.compute_root(Some(display(8).parse().unwrap()))
            .unwrap_err()
            .to_string(),
        refusal
    );
}

#[test]
fn the_standalone_reader_and_the_beef_reader_agree_on_every_bump_the_tree_holds() {
    let inputs = inputs();
    let mut table: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut count = 0usize;
    let mut accepted = 0usize;
    for (name, bytes) in &inputs {
        let alone = standalone(bytes);
        // The three standalone entry points are one reader; the slice's
        // bytes are the BUMP, a byte after it `TrailingBytes` there.
        let binary = MerklePath::from_binary(bytes).map(|p| {
            p.to_binary()
                .expect("the path holds only states a BUMP writes (#817)")
        });
        let hex = MerklePath::from_hex(&to_hex(bytes)).map(|p| {
            p.to_binary()
                .expect("the path holds only states a BUMP writes (#817)")
        });
        assert_eq!(binary, hex, "{name}: from_binary and from_hex");
        match (&alone, &binary) {
            (Answer::Valid { used, .. }, Ok(_)) => assert_eq!(*used, bytes.len(), "{name}"),
            (Answer::Valid { used, .. }, Err(e)) => assert_eq!(
                e.to_string(),
                format!("merkle path error: invalid BUMP at byte {used}: TrailingBytes"),
                "{name}"
            ),
            (Answer::Refused { text, .. }, Err(e)) => assert_eq!(*text, e.to_string(), "{name}"),
            (Answer::Refused { .. }, Ok(_)) => {
                panic!("{name}: the slice accepts what the reader refuses")
            }
        }
        let beef = beef_reader(bytes);
        accepted += usize::from(matches!(beef, Answer::Valid { .. }));
        if let Some(class) = disagreement(&alone, &beef) {
            count += 1;
            table
                .entry(class)
                .or_default()
                .push(format!("{name}: {alone:?} / {beef:?}"));
        }
    }
    let mut report = format!(
        "{} inputs ({} accepted by the BEEF reader), {} disagreements in {} classes\n",
        inputs.len(),
        accepted,
        count,
        table.len()
    );
    for (class, rows) in &table {
        report.push_str(&format!("{} x {}\n", rows.len(), class));
        for row in rows.iter().take(3) {
            let row: String = row.chars().take(400).collect();
            report.push_str(&format!("    {row}\n"));
        }
    }
    println!("{report}");
    if let Ok(path) = std::env::var("MERKLE_PATH_TWO_READERS_TABLE") {
        std::fs::write(path, &report).unwrap();
    }
    assert!(accepted > 0, "the inputs hold a valid BUMP");
    assert_eq!(count, 0, "the two readers disagree:\n{report}");
}

/// The leading BUMP of `data` wrapped as a one-BUMP BEEF: its own bytes and the
/// structural root the stream computes (display order), a plain merkle fold
/// with no named subject.
fn stream_bump(data: &[u8]) -> (Vec<u8>, String) {
    let mut wrapped = HEADER.to_vec();
    wrapped.extend_from_slice(data);
    let Some(Ok(Element::Bump(bump))) = BeefStream::new(wrapped.as_slice()).next() else {
        panic!("the stream yields the BUMP");
    };
    let mut root = bump.root;
    root.reverse();
    (data[..bump.wire_len as usize].to_vec(), to_hex(&root))
}

/// A BUMP whose one own-path step hashes 64 bytes that decode as a transaction
/// is taken by both readers (the structural decode is a plain merkle fold) and
/// refused only when a named subject's own path is proven (BRC-240 section
/// 3.2). The crate-built shape at block height one and at the top held
/// block height (`u32::MAX`), and two inputs kept from fuzzing.
#[test]
fn a_bump_whose_step_decodes_is_read_structurally_and_refused_only_when_proven_1476() {
    let kept_a = from_hex(
        "fe00350c00010200020b10df0101b5010101010101010101010101d9d9000000000300fff32e0101560101010101",
    )
    .unwrap();
    let kept_b = from_hex(
        "fe00350c2001020001010200000c20010200018102000001010c200102000101020c00000201200001810000",
    )
    .unwrap();
    for data in [
        step_decoding_bump(1),
        step_decoding_bump(u32::MAX),
        kept_a,
        kept_b,
    ] {
        let (bump, root) = stream_bump(&data);
        let path = MerklePath::from_binary(&bump).expect("the standalone reader takes the BUMP");
        let mut whole = HEADER.to_vec();
        whole.extend_from_slice(&bump);
        whole.push(0);
        Beef::from_binary(&whole).expect("the whole-BEEF reader takes the BUMP");
        assert_eq!(
            path.compute_root(None).unwrap().to_string(),
            root,
            "the structural root, both readers alike"
        );
        let mut hashed = 0usize;
        for leaf in &path.path[0] {
            if let Some(hash) = leaf.hash() {
                hashed += 1;
                let txid = Txid::from_wire_bytes(*hash.as_wire_bytes());
                assert_eq!(
                    path.compute_root(Some(txid)).unwrap_err().to_string(),
                    "merkle path error: Merkle path step decodes as a transaction",
                    "a named subject's own-path fold refuses the decoding step"
                );
            }
        }
        assert!(hashed > 0, "the BUMP has a hashed level-0 leaf");
    }
}

/// The same shape above the block-height bound: the standalone reader cannot
/// hold the height and refuses it (`RootNotCarried`); the whole-BEEF reader
/// holds the height as read and names the decoding step first
/// (`StepIsTransaction`). Both refuse; the two-readers check tolerates this one
/// pair of words (bsv-rs#167, BRC-240 section 3.2).
#[test]
fn a_step_decoding_bump_above_the_height_bound_is_refused_by_both_readers_1476() {
    let data = step_decoding_bump_above_height();
    let alone = standalone(&data);
    assert!(
        matches!(
            &alone,
            Answer::Refused {
                kind: Some(Kind::RootNotCarried),
                offset: Some(0),
                ..
            }
        ),
        "{alone:?}"
    );
    let beef = beef_reader(&data);
    assert!(
        matches!(
            &beef,
            Answer::Refused {
                kind: Some(Kind::StepIsTransaction),
                ..
            }
        ),
        "{beef:?}"
    );
    assert_eq!(
        disagreement(&alone, &beef),
        None,
        "both refuse; the pair of words is the documented one"
    );
}

/// A TSC proof whose one own-path step decodes as a transaction builds (its
/// constructor's root check is structural) and is refused only when the named
/// subject is proven (BRC-240 section 3.2).
#[test]
fn a_tsc_proof_whose_step_decodes_builds_and_is_refused_only_when_proven_1476() {
    let bytes = from_hex(T64).unwrap();
    let mut first = bytes[..32].to_vec();
    let mut last = bytes[32..].to_vec();
    first.reverse();
    last.reverse();
    let subject: Txid = to_hex(&first).parse().unwrap();
    let sibling = to_hex(&last);
    let path =
        MerklePath::from_tsc_proof(subject, 0, &[sibling.as_str()], 800_000).expect("builds");
    assert!(path.contains(subject));
    path.compute_root(None)
        .expect("a built path has a structural root");
    assert_eq!(
        path.compute_root(Some(subject)).unwrap_err().to_string(),
        "merkle path error: Merkle path step decodes as a transaction"
    );
}

/// The structural root is one answer the two readers must agree on, and it is
/// the plain merkle fold. Over flat BUMPs of `n` txids, powers of two and the
/// counts between them, built by this crate's writer, the standalone reader's
/// `compute_root(None)`, the stream's root and
/// a plain fold written here (double SHA-256 of each pair, sharing no code with
/// either reader's fold) all agree, and each txid proves to that root.
#[test]
fn the_two_readers_compute_the_same_structural_root_over_generated_bumps_1476() {
    use bsv_rs::primitives::sha256d;
    fn fold(leaves: &[[u8; 32]]) -> [u8; 32] {
        let mut level = leaves.to_vec();
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|p| {
                    let mut cat = p[0].to_vec();
                    cat.extend_from_slice(if p.len() == 2 { &p[1] } else { &p[0] });
                    sha256d(&cat)
                })
                .collect();
        }
        level[0]
    }
    // Powers of two and non-power-of-two counts (the fold's odd-chunk branch,
    // which a flat 2^k tree never reaches), to a higher tree than one probe.
    for n in [2u64, 3, 4, 5, 6, 7, 8, 9, 15, 16, 31, 32, 64] {
        let bytes = flat_tree(n);
        let leaves: Vec<[u8; 32]> = (0..n).map(leaf_hash).collect();
        let mut oracle = fold(&leaves);
        oracle.reverse();
        let oracle = to_hex(&oracle);
        let path = MerklePath::from_binary(&bytes).expect("a flat BUMP of n txids is valid");
        let (_, stream_root) = stream_bump(&bytes);
        assert_eq!(
            path.compute_root(None).unwrap().to_string(),
            oracle,
            "n={n}"
        );
        assert_eq!(stream_root, oracle, "n={n}");
        let mut proved = 0u64;
        for leaf in &path.path[0] {
            if let Some(txid) = leaf.txid() {
                proved += 1;
                assert_eq!(
                    path.compute_root(Some(txid)).unwrap().to_string(),
                    oracle,
                    "n={n}"
                );
            }
        }
        assert_eq!(proved, n, "every txid of the flat tree proves to the root");
    }
}

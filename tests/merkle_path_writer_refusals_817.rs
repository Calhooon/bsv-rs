//! #817: `MerklePath`'s writers (`to_binary`, `to_hex`, `to_writer`) return
//! `Result` and refuse a path their bytes cannot carry faithfully. Every
//! other state, valid or not, is written as the reference writes it
//! (`ts-stack@edf6e03` `MerklePath.ts:271-293`); validity is the readers' and
//! `verify`'s.
//!
//! Since #843 a leaf is an offset and one `MerkleNode` (a txid, a hash, a
//! duplicate), so four of #817's five refusals have no state left to refuse:
//! a leaf with no hash that is no duplicate, a hash that is not 64 hex digits
//! (a non-hex text among them), a duplicate carrying a hash, a duplicate
//! flagged as a txid. Eighteen of the thirty recorded cells hold such a leaf
//! and are counted by name, each held against the recording (a leaf of it
//! that no `MerklePathLeaf` can be); the twelve others are replayed. The one
//! refusal left is more than 255 levels.
//!
//! The reference's side is recorded in
//! `tests/vectors/merkle_path_writer_refusals_817.json` by
//! `tests/support/merkle_path_writer_refusals_817.mjs` (Node 22, the bundle
//! at the pin), each cell a path held through the public fields.

#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::path::Path;

use bsv_rs::primitives::{from_hex, to_hex, Writer};
#[path = "support/merkle_leaf_843.rs"]
mod merkle_leaf_843;

use bsv_rs::transaction::{Beef, MerkleHash, MerkleNode, MerklePath, MerklePathLeaf, Txid};
use bsv_rs::Error;
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/merkle_path_writer_refusals_817.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).expect("the vector is JSON")
}

fn cell(name: &str) -> Value {
    vector()["cells"]
        .as_array()
        .expect("cells")
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no cell {name}"))
        .clone()
}

/// The cell's path held as a caller holds one, through the public fields,
/// or `None` where a leaf of it is a state no `MerklePathLeaf` holds (#843).
fn typed(cell: &Value) -> Option<MerklePath> {
    let path = cell["path"]
        .as_array()
        .expect("path")
        .iter()
        .map(|level| {
            level
                .as_array()
                .expect("level")
                .iter()
                .map(|leaf| {
                    merkle_leaf_843::typed_leaf(
                        leaf["offset"].as_u64().expect("offset"),
                        leaf["hash"].as_str(),
                        leaf["txid"].as_bool().unwrap_or(false),
                        leaf["duplicate"].as_bool().unwrap_or(false),
                    )
                })
                .collect::<Option<Vec<MerklePathLeaf>>>()
        })
        .collect::<Option<Vec<_>>>()?;
    Some(MerklePath {
        block_height: vector()["block_height"].as_u64().expect("height") as u32,
        path,
    })
}

fn held(cell: &Value) -> MerklePath {
    typed(cell).unwrap_or_else(|| panic!("{}: a leaf no `MerklePathLeaf` holds", cell["name"]))
}

/// The three doors agree, and a refusal leaves the caller's writer as it was.
fn written(name: &str) -> Result<String, Error> {
    let path = held(&cell(name));
    let hex = path.to_hex();
    let binary = path.to_binary().map(|b| to_hex(&b));
    assert_eq!(hex, binary, "{name}: to_hex and to_binary agree");
    let mut writer = Writer::new();
    writer.write_bytes(&[0xaa, 0xbb]);
    let into = path.to_writer(&mut writer);
    match (&hex, into) {
        (Ok(hex), Ok(())) => {
            assert_eq!(to_hex(&writer.as_bytes()[2..]), *hex, "{name}: to_writer");
        }
        (Err(e), Err(f)) => {
            assert_eq!(*e, f, "{name}: to_writer refuses alike");
            assert_eq!(writer.as_bytes(), &[0xaa, 0xbb], "{name}: writer untouched");
        }
        (h, w) => panic!("{name}: to_hex {h:?}, to_writer {w:?}"),
    }
    hex
}

fn refused(name: &str) -> String {
    match written(name) {
        Err(Error::MerklePathError(words)) => words,
        other => panic!("{name}: expected a MerklePathError, got {other:?}"),
    }
}

/// The reference's `toHex` of the cell: `Ok(hex)` or `Err(words)`.
fn reference_write(name: &str) -> Result<String, String> {
    let c = cell(name);
    let w = &c["write"];
    assert_eq!(
        w, &c["to_binary"],
        "{name}: the reference's two doors agree"
    );
    if w["accepted"].as_bool().expect("accepted") {
        Ok(w["result"].as_str().expect("hex").to_string())
    } else {
        Err(w["refusal"].as_str().expect("words").to_string())
    }
}

// ---- the states a leaf no longer holds (#843) ----

/// The recorded cells that hold a leaf no `MerklePathLeaf` can be: until
/// #843 the writer refused each (in the reference's `Invalid hex string`
/// where its writer throws, in this crate's words where it writes bytes no
/// reader reads back as written), save `constructor_*` and
/// `computed_node_pairing_non_hex`, whose refusal was a walk's.
const UNBUILDABLE_843: [&str; 18] = [
    "non_hex_leaf_hash",
    "non_hex_short_hash",
    "hashless_leaf",
    "hash_of_63_digits",
    "hash_of_62_digits",
    "hash_of_66_digits",
    "empty_hash",
    "duplicate_carrying_a_hash",
    "duplicate_flagged_txid",
    "constructor_non_hex_sibling",
    "constructor_non_hex_txid",
    "constructor_non_hex_hash_no_walk_reads",
    "levels_256_with_non_hex_leaf",
    "hashless_leaf_then_non_hex",
    "hash_of_62_digits_then_non_hex",
    "hashless_leaf_at_1_then_non_hex_above",
    "duplicate_carrying_a_non_hex_hash",
    "computed_node_pairing_non_hex",
];

#[test]
fn the_four_leaf_states_the_writer_refused_are_held_by_no_leaf_843() {
    let v = vector();
    let unbuildable: Vec<&str> = v["cells"]
        .as_array()
        .expect("cells")
        .iter()
        .filter(|c| typed(c).is_none())
        .map(|c| c["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        unbuildable, UNBUILDABLE_843,
        "each by name, in recorded order"
    );
}

#[test]
fn a_text_that_is_no_hash_is_refused_where_it_is_parsed_843() {
    // Until #843 `from_coinbase_txid` took any text and the writer refused
    // it (`Invalid hex string`); the text is refused where it enters now.
    for text in [
        "zz".repeat(32),
        "ab".repeat(31),
        "ab".repeat(33),
        String::new(),
    ] {
        assert_eq!(
            text.parse::<Txid>(),
            Err(Error::TransactionError(
                "txid must be a 32-byte hexadecimal transaction ID.".into()
            )),
            "{text:?}"
        );
        assert_eq!(
            text.parse::<MerkleHash>(),
            Err(Error::MerklePathError(
                "A merkle hash must be 64 hexadecimal digits.".into()
            )),
            "{text:?}"
        );
    }
}

#[test]
fn every_leaf_form_is_written_as_its_flag_byte_843() {
    // The three forms and no other: `02` and 32 bytes, `00` and 32 bytes,
    // `01` alone.
    let txid: Txid = "11".repeat(32).parse().unwrap();
    let hash: MerkleHash = "22".repeat(32).parse().unwrap();
    let path = MerklePath {
        block_height: 7,
        path: vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, hash),
            MerklePathLeaf::new_duplicate(3),
        ]],
    };
    let hex = path.to_hex().expect("every leaf form is written");
    assert_eq!(
        hex,
        format!(
            "070103{}{}{}",
            format_args!("0002{}", "11".repeat(32)),
            format_args!("0100{}", "22".repeat(32)),
            "0301"
        )
    );
    for leaf in &path.path[0] {
        // A match outside the crate ends in a wildcard arm.
        match &leaf.node {
            MerkleNode::Txid(_) | MerkleNode::Hash(_) | MerkleNode::Duplicate => {}
            _ => unreachable!("a fourth leaf form"),
        }
    }
}

// ---- refused: the reference writes bytes no reader reads back (stated) ----

#[test]
fn a_path_of_256_levels_is_refused_by_the_writer_817() {
    assert_eq!(
        refused("levels_256"),
        "Invalid tree height: 256, over the 255 levels a BUMP's tree height byte writes"
    );
    // The reference cuts the height to its low byte, `00`.
    let theirs = reference_write("levels_256").expect("the reference writes it");
    assert!(theirs.starts_with("fe00350c0000"), "{}", &theirs[..12]);
}

// ---- written though invalid: the format carries the state ----

fn written_as_the_reference(name: &str) -> String {
    let ours = written(name).unwrap_or_else(|e| panic!("{name}: refused {e}"));
    assert_eq!(Ok(ours.clone()), reference_write(name), "{name}");
    ours
}

#[test]
fn a_path_of_no_levels_is_written_817() {
    assert_eq!(written_as_the_reference("zero_levels"), "fe00350c0000");
    // No reader accepts it (#649's `TreeHeightZero`).
    assert!(MerklePath::from_hex("fe00350c0000").is_err());
}

#[test]
fn a_path_of_65_levels_is_written_817() {
    let hex = written_as_the_reference("levels_65");
    assert!(hex.starts_with("fe00350c0041"));
    assert!(
        MerklePath::from_hex(&hex).is_err(),
        "over BRC-74's 64 levels"
    );
}

#[test]
fn a_path_of_255_levels_is_written_817() {
    let hex = written_as_the_reference("levels_255");
    assert!(hex.starts_with("fe00350c00ff"));
}

#[test]
fn an_empty_level_0_is_written_817() {
    assert_eq!(written_as_the_reference("empty_level_0"), "fe00350c000100");
}

#[test]
fn a_repeated_offset_is_written_817() {
    let hex = written_as_the_reference("duplicate_offsets");
    assert!(MerklePath::from_hex(&hex).is_err(), "DuplicateOffset");
}

#[test]
fn an_illegal_offset_and_a_mismatched_root_are_written_817() {
    written_as_the_reference("illegal_offset_and_mismatched_root");
}

#[test]
fn an_upper_case_hash_is_the_hash_its_lower_case_text_names_843() {
    // Until #843 a leaf held its text as given: an upper-case hash was
    // written, read back in lower case, and found by no lower-case lookup
    // while held (a miss in memory, a hit after a round trip). A typed leaf
    // holds the 32 bytes, so both cases name one leaf.
    let hex = written_as_the_reference("upper_case_hash");
    let back = MerklePath::from_hex(&hex).expect("reads");
    let held = held(&cell("upper_case_hash"));
    assert_eq!(back.path, held.path, "the round trip is the path held");
    let text = cell("upper_case_hash")["path"][0][0]["hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(text, text.to_lowercase(), "the recorded text is upper case");
    let txid: Txid = text.to_lowercase().parse().unwrap();
    assert_eq!(txid, text.parse::<Txid>().unwrap());
    assert!(held.contains(txid) && back.contains(txid));
}

#[test]
fn leaves_out_of_offset_order_are_written_as_held_817() {
    let hex = written_as_the_reference("leaves_out_of_offset_order");
    let back = MerklePath::from_hex(&hex).expect("reads");
    assert_eq!(back.path[0][0].offset, 0, "the reader sorts");
}

#[test]
fn a_txid_flag_above_level_0_is_written_817() {
    written_as_the_reference("txid_flag_above_level_0");
}

#[test]
fn a_lone_leaf_at_offset_1_is_written_817() {
    let hex = written_as_the_reference("lone_leaf_at_offset_1");
    assert!(MerklePath::from_hex(&hex).is_err(), "MissingSibling");
}

#[test]
fn a_leaf_not_flagged_txid_is_written_00_where_the_reference_writes_02_817() {
    // Stated: the reference flags a txid when its member is present, `false`
    // included (`MerklePath.ts:284-286`), so its `{ txid: false }` reads back
    // as a txid; this crate's hash leaf is written `00`.
    let ours = written("explicit_txid_false").expect("written");
    let theirs = reference_write("explicit_txid_false").expect("written");
    assert_eq!(&ours[..18], "fe00350c0001010000");
    assert_eq!(&theirs[..18], "fe00350c0001010002");
    assert_eq!(ours[18..], theirs[18..]);
}

// ---- the recording, cell by cell ----

/// The replayed cells where this crate's bytes are not the reference's: the
/// stated rows that still have a state.
const STATED: [&str; 2] = [
    "levels_256",          // refused here, the height byte cut there
    "explicit_txid_false", // written by both, other bytes (the reference's flag)
];

#[test]
fn every_recorded_cell_is_written_as_the_reference_or_stated_or_unbuildable_817() {
    let v = vector();
    assert_eq!(v["node"], "v22.18.0");
    let cells = v["cells"].as_array().expect("cells");
    assert_eq!(cells.len(), 30);
    let (mut stated, mut unbuildable, mut equal) = (0, 0, 0);
    for c in cells {
        let name = c["name"].as_str().unwrap();
        if UNBUILDABLE_843.contains(&name) {
            assert!(typed(c).is_none(), "{name}");
            unbuildable += 1;
            continue;
        }
        let ours = written(name).map_err(|e| match e {
            Error::MerklePathError(w) => w,
            other => panic!("{other:?}"),
        });
        let theirs = reference_write(name);
        if STATED.contains(&name) {
            assert!(theirs.is_ok(), "{name}: the reference writes it");
            assert_ne!(ours, theirs, "{name}: stated");
            stated += 1;
        } else {
            assert_eq!(ours, theirs, "{name}");
            equal += 1;
        }
    }
    assert_eq!((equal, stated, unbuildable), (10, 2, 18));
}

// ---- the sweep: every merkle path the tree's vectors hold ----

fn hex_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) if s.len() >= 8 && s.len() % 2 == 0 => {
            if s.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push(s.clone());
            }
        }
        Value::Array(a) => a.iter().for_each(|x| hex_strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| hex_strings(x, out)),
        _ => {}
    }
}

fn rust_literals(text: &str, out: &mut Vec<String>) {
    for piece in text.split('"').skip(1).step_by(2) {
        if piece.len() >= 8 && piece.len() % 2 == 0 && piece.bytes().all(|b| b.is_ascii_hexdigit())
        {
            out.push(piece.to_string());
        }
    }
}

fn paths_of(bytes: &[u8], out: &mut Vec<MerklePath>) {
    if let Ok(path) = MerklePath::from_binary(bytes) {
        out.push(path);
        return;
    }
    let magic = bytes.get(..4);
    let beefish = matches!(
        magic,
        Some([0x01, 0x00, 0xbe, 0xef])
            | Some([0x02, 0x00, 0xbe, 0xef])
            | Some([0x01, 0x01, 0x01, 0x01])
    );
    if beefish {
        if let Ok(beef) = Beef::from_binary(bytes) {
            out.extend(beef.bumps().iter().cloned());
        }
    }
}

fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("dir") {
        let p = entry.expect("entry").path();
        if p.is_dir() {
            files(&p, out);
        } else {
            out.push(p);
        }
    }
}

#[test]
fn every_merkle_path_the_vectors_hold_writes_and_reads_back_equal_817() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut all = Vec::new();
    files(&root.join("vectors"), &mut all);
    files(&root.join("transaction/vectors"), &mut all);
    all.sort();
    let mut paths = Vec::new();
    for file in &all {
        let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
        let mut texts = Vec::new();
        match ext {
            "json" => {
                let text = std::fs::read_to_string(file).expect("read");
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    hex_strings(&v, &mut texts);
                }
            }
            "jsonl" => {
                let text = std::fs::read_to_string(file).expect("read");
                for line in text.lines() {
                    if let Ok(v) = serde_json::from_str::<Value>(line) {
                        hex_strings(&v, &mut texts);
                    }
                }
            }
            "rs" => rust_literals(&std::fs::read_to_string(file).expect("read"), &mut texts),
            "bin" => paths_of(&std::fs::read(file).expect("read"), &mut paths),
            _ => {}
        }
        for t in texts {
            paths_of(&from_hex(&t).expect("hex"), &mut paths);
        }
    }
    for (i, path) in paths.iter().enumerate() {
        let bytes = path
            .to_binary()
            .unwrap_or_else(|e| panic!("path {i} refused: {e}"));
        let back = MerklePath::from_binary(&bytes).expect("its own bytes read");
        assert_eq!(back.block_height, path.block_height, "path {i}");
        assert_eq!(back.path, path.path, "path {i}");
        assert_eq!(back.to_binary().expect("again"), bytes, "path {i}");
    }
    println!(
        "{} merkle paths swept from {} files",
        paths.len(),
        all.len()
    );
    assert!(paths.len() > 100, "the sweep found {} paths", paths.len());
}

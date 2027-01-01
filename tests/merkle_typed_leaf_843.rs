//! #843, the typed merkle leaf: a `MerklePathLeaf` is an offset and one
//! `MerkleNode` (`Txid`, `Hash`, `Duplicate`: the three forms a BUMP's flag
//! byte writes, BRC-74), an interior node and the root are a `MerkleHash`,
//! and every `MerklePath` door that takes or gives a transaction id takes or
//! gives a `Txid` (`contains`, `contains_and_mark`, `compute_root`, `verify`,
//! `from_coinbase_txid`, `txids`). The text doors are gone.
//!
//! What a caller can rely on, one test each. What a caller can no longer
//! write is held by the `compile_fail` doc tests on `MerkleHash` and
//! `MerklePathLeaf`. No wire
//! byte moves: the BUMPs here are read by a walker written in this file from
//! BRC-74's layout and written back to the bytes they were read from.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::block::merkle_root;
use bsv_rs::primitives::{from_hex, sha256d, to_hex};
use bsv_rs::transaction::beef_stream::Hash32;
use bsv_rs::transaction::{
    verify_stream_structure, Beef, ChainTracker, Kind, MerkleHash, MerkleNode, MerklePath,
    MerklePathLeaf, MockChainTracker, Reason, Transaction, Txid, Verdict,
};
use bsv_rs::Error;

/// Two BUMPs of the reference's own tests (`MerklePath.test.ts`), twelve
/// levels each.
const BUMPS: [&str; 2] = [
    "fed79f0c000c02fd3803029b490d9c8358ff11afaf45628417c9eb52c1a1fd404078a101b4f71dbba06aa9fd390300fe82f2768edc3d0cfe4d06b7f390dcb0b7e61cca7f70117d83be0f023204d8ef01fd9d010060893ac65c8a8e6b9ef7ed5e05dc3bd25aa904812c09853c5dbf423b58a75d0e01cf0012c3c76d9c332e4701b27bfe7013e7963b92d1851d59c56955b35aecabbc8bae0166000894384f86a5c4d0d294f9b9441c3ee3d13afa094cca4515d32813b3fa4fdf3601320002aac507f74c9ff2676705eee1e70897a8baeecaf30c5f49bb22a0c5ce5fda9a01180021f7e27a08d61245be893a238853d72340881cbd47e0a390895231fa1cc44db9010d004d7a12738a1654777867182ee6f6efc4d692209badfa5ba9bb126d08da18ed880107004f8e96b4ee6154bd44b7709f3fb4041bf4426d5f5a594408345605e254af7cdd010200ec7d8b185bc7c096b9b88de6f63ab22baf738d5fc4cbc328f2e00644749acf520100007fd48b1d2b678907ba045b07132003db8116468cd6a3d4764e0df4a644ea0a220101009bb8ffc1a6ed2ba80ea1b09ff797387115a7129d19e93c003a74e3a20ed6ce590101001106e6ece3f70a16de42d0f87b459c71a2440201728bd8541334933726807921",
    "feb39d0c000c02fd340700ed4cb1fdd81916dabb69b63bcd378559cf40916205cd004e7f5381cc2b1ea6acfd350702957998e38434782b1c40c63a4aca0ffaf4d5d9bc3385f0e9e396f4dd3238f0df01fd9b030012f77e65627c341a3aaea3a0ed645c0082ef53995f446ab9901a27e4622fd1cc01fdcc010074026299a4ba40fbcf33cc0c64b384f0bb2fb17c61125609a666b546539c221c01e700730f99f8cf10fccd30730474449172c5f97cde6a6cf65163359e778463e9f2b9017200a202c78dee487cf96e1a6a04d51faec4debfad09eea28cc624483f2d6fa53d54013800b51ecabaa590b6bd1805baf4f19fc0eae0dedb533302603579d124059b374b1e011d00a0f36640f32a43d790bb4c3e7877011aa8ae25e433b2b83c952a16f8452b6b79010f005d68efab62c6c457ce0bb526194cc16b27f93f8a4899f6d59ffffdddc06e345c01060099f66a0ef693d151bbe9aeb10392ac5a7712243406f9e821219fd13d1865f569010200201fa17c98478675a96703ded42629a3c7bf32b45d0bff25f8be6849d02889ae010000367765c2d68e0c926d81ecdf9e3c86991ccf5a52e97c49ad5cf584c8ab030427010100237b58d3217709b6ebc3bdc093413ba788739f052a0b5b3a413e65444b146bc1",
];

/// A canonical varint at `at`, and the position after it.
fn varint(bytes: &[u8], at: usize) -> (u64, usize) {
    match bytes[at] {
        0xfd => (
            u64::from(u16::from_le_bytes([bytes[at + 1], bytes[at + 2]])),
            at + 3,
        ),
        0xfe => (
            u64::from(u32::from_le_bytes(
                bytes[at + 1..at + 5].try_into().unwrap(),
            )),
            at + 5,
        ),
        0xff => (
            u64::from_le_bytes(bytes[at + 1..at + 9].try_into().unwrap()),
            at + 9,
        ),
        small => (u64::from(small), at + 1),
    }
}

/// A leaf as the walk reads it: its offset, its flag byte and the 32 bytes
/// after the flag, none after `01`.
type WalkedLeaf = (u64, u8, Option<[u8; 32]>);

/// A BUMP's levels as BRC-74 lays them out, each leaf its offset, flag byte
/// and the 32 bytes after it (none after flag `01`): this file's own walk,
/// not the crate's reader.
fn walked(bytes: &[u8]) -> (u64, Vec<Vec<WalkedLeaf>>) {
    let (block_height, mut at) = varint(bytes, 0);
    let tree_height = bytes[at];
    at += 1;
    let mut levels = Vec::new();
    for _ in 0..tree_height {
        let (count, next) = varint(bytes, at);
        at = next;
        let mut level = Vec::new();
        for _ in 0..count {
            let (offset, next) = varint(bytes, at);
            let flag = bytes[next];
            at = next + 1;
            let hash = (flag != 1).then(|| {
                let hash: [u8; 32] = bytes[at..at + 32].try_into().unwrap();
                at += 32;
                hash
            });
            level.push((offset, flag, hash));
        }
        levels.push(level);
    }
    assert_eq!(at, bytes.len(), "the walk ends at the frame's end");
    (block_height, levels)
}

/// The leaf a flag byte and its bytes are, by BRC-74.
fn leaf_of(offset: u64, flag: u8, hash: Option<[u8; 32]>) -> MerklePathLeaf {
    match (flag, hash) {
        (0, Some(hash)) => MerklePathLeaf::new(offset, MerkleHash::from_wire_bytes(hash)),
        (1, None) => MerklePathLeaf::new_duplicate(offset),
        (2, Some(hash)) => MerklePathLeaf::new_txid(offset, Txid::from_wire_bytes(hash)),
        other => panic!("no such flag: {other:?}"),
    }
}

fn txid(byte: u8) -> Txid {
    Txid::from_wire_bytes([byte; 32])
}

fn hash(byte: u8) -> MerkleHash {
    MerkleHash::from_wire_bytes([byte; 32])
}

fn words<T: std::fmt::Debug>(result: bsv_rs::Result<T>) -> String {
    match result {
        Err(Error::MerklePathError(words)) => words,
        other => panic!("expected a MerklePathError, got {other:?}"),
    }
}

/// The wire does not move: a BUMP read is the leaf each flag byte names
/// (`00` a hash, `01` a duplicate, `02` a txid), its 32 bytes in wire order,
/// and is written back to the bytes it was read from.
#[test]
fn a_bump_reads_to_the_node_its_flag_byte_names_and_writes_its_bytes_back_843() {
    let (mut hashes, mut txids) = (0, 0);
    for bump in BUMPS {
        let bytes = from_hex(bump).unwrap();
        let (block_height, levels) = walked(&bytes);
        let path = MerklePath::from_hex(bump).unwrap();
        assert_eq!(u64::from(path.block_height), block_height);
        let expected: Vec<Vec<MerklePathLeaf>> = levels
            .iter()
            .map(|level| {
                let mut level: Vec<MerklePathLeaf> =
                    level.iter().map(|(o, f, h)| leaf_of(*o, *f, *h)).collect();
                level.sort_by_key(|leaf| leaf.offset); // the reader sorts a level
                level
            })
            .collect();
        assert_eq!(path.path, expected, "each leaf the node its flag names");
        assert_eq!(path.to_hex().unwrap(), bump, "written back byte for byte");
        assert_eq!(path.to_binary().unwrap(), bytes);
        for leaf in path.path.iter().flatten() {
            match &leaf.node {
                MerkleNode::Txid(_) => txids += 1,
                MerkleNode::Hash(_) => hashes += 1,
                MerkleNode::Duplicate => {}
                _ => unreachable!("a fourth form"),
            }
        }
    }
    assert!(hashes >= 22 && txids >= 2, "{hashes} hashes, {txids} txids");
}

/// Every leaf a caller can build is written: the four leaf states the writer
/// refused until #843 (no hash and no duplicate flag, a hash that is not 64
/// hex digits, a duplicate carrying a hash, a duplicate flagged txid) have
/// no value left, so the one refusal is the level count.
#[test]
fn every_leaf_a_caller_can_build_is_written_as_its_flag_byte_843() {
    let leaves = |seed: u8| {
        vec![
            MerklePathLeaf::new_txid(u64::from(seed), txid(seed)),
            MerklePathLeaf::new(u64::from(seed) + 1, hash(seed ^ 0xff)),
            MerklePathLeaf::new_duplicate(u64::MAX - u64::from(seed)),
        ]
    };
    for levels in [0usize, 1, 2, 64, 65, 255] {
        let path = MerklePath {
            block_height: 843,
            path: (0..levels).map(|l| leaves(l as u8)).collect(),
        };
        let bytes = path
            .to_binary()
            .unwrap_or_else(|e| panic!("{levels} levels: {e}"));
        let (block_height, read) = walked(&bytes);
        assert_eq!(block_height, 843);
        let read: Vec<Vec<MerklePathLeaf>> = read
            .iter()
            .map(|level| level.iter().map(|(o, f, h)| leaf_of(*o, *f, *h)).collect())
            .collect();
        assert_eq!(read, path.path, "{levels} levels: the bytes are the leaves");
    }
    let too_tall = MerklePath {
        block_height: 843,
        path: vec![leaves(1); 256],
    };
    assert_eq!(
        words(too_tall.to_binary()),
        "Invalid tree height: 256, over the 255 levels a BUMP's tree height byte writes"
    );
}

/// `compute_root` gives a `MerkleHash`: the node's block's root, as
/// `block::merkle_root` computes it from the whole list, and its text is
/// what a chain tracker is asked (`ChainTracker` keeps its root as `&str`).
#[tokio::test]
async fn compute_root_gives_the_blocks_root_and_verify_asks_the_tracker_its_text_843() {
    // A block of three transactions: the third is paired with itself.
    let leaves: Vec<[u8; 32]> = (1u8..=3).map(|i| sha256d(&[i])).collect();
    let root = merkle_root(&leaves);
    let node01 = sha256d(&[leaves[0], leaves[1]].concat());
    let path = MerklePath::new(
        900_000,
        vec![
            vec![
                MerklePathLeaf::new_txid(2, Txid::from_wire_bytes(leaves[2])),
                MerklePathLeaf::new_duplicate(3),
            ],
            vec![MerklePathLeaf::new(0, MerkleHash::from_wire_bytes(node01))],
        ],
    )
    .unwrap();
    let subject = Txid::from_wire_bytes(leaves[2]);
    let computed: MerkleHash = path.compute_root(Some(subject)).unwrap();
    assert_eq!(computed, MerkleHash::from_wire_bytes(root.root));
    assert_eq!(path.compute_root(None).unwrap(), computed);
    // The root's text is the display order, as a block header shows it.
    let mut display = root.root;
    display.reverse();
    assert_eq!(computed.to_string(), to_hex(&display));
    assert_eq!(computed.to_display_bytes(), display);

    let mut tracker = MockChainTracker::new(900_500);
    tracker.add_root(900_000, computed.to_string());
    assert!(path.verify(subject, &tracker).await.unwrap());
    assert!(tracker
        .is_valid_root_for_height(&computed.to_string(), 900_000)
        .await
        .unwrap());
    // Another root at the height: not proven. A txid the path does not hold:
    // the error names it.
    let mut other = MockChainTracker::new(900_500);
    other.add_root(900_000, hash(9).to_string());
    assert!(!path.verify(subject, &other).await.unwrap());
    let absent = txid(7);
    assert_eq!(
        words(path.verify(absent, &tracker).await),
        format!("Transaction ID {absent} not found in the Merkle Path")
    );
    assert_eq!(
        words(path.compute_root(Some(absent))),
        format!("Transaction ID {absent} not found in the Merkle Path")
    );
}

/// The doors take and give a `Txid`: `from_coinbase_txid`, `contains` (any
/// level-0 leaf's bytes, flagged or not), `contains_and_mark` (the leaf
/// becomes `MerkleNode::Txid`), `txids` (the flagged leaves, in leaf order).
#[test]
fn the_doors_take_and_give_a_txid_843() {
    let coinbase = txid(0x11);
    let lone = MerklePath::from_coinbase_txid(coinbase, 7);
    assert_eq!(lone.block_height, 7);
    assert_eq!(lone.path, vec![vec![MerklePathLeaf::new_txid(0, coinbase)]]);
    assert_eq!(lone.txids(), vec![coinbase]);
    // A block of one transaction: the root is its id's bytes, as a hash.
    assert_eq!(
        lone.compute_root(Some(coinbase)).unwrap(),
        MerkleHash::from_wire_bytes(*coinbase.as_wire_bytes())
    );
    assert_eq!(
        lone.to_hex().unwrap(),
        format!("0701010002{}", "11".repeat(32))
    );

    let (a, b) = (txid(0xaa), txid(0xbb));
    let mut path = MerklePath {
        block_height: 100,
        path: vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new(1, MerkleHash::from_wire_bytes(*b.as_wire_bytes())),
            MerklePathLeaf::new_duplicate(3),
        ]],
    };
    assert!(path.contains(a) && path.contains(b) && !path.contains(txid(0xcc)));
    assert_eq!(path.txids(), vec![a], "the flagged leaves alone");
    assert!(path.contains_and_mark(b));
    assert_eq!(path.path[0][1], MerklePathLeaf::new_txid(1, b));
    assert_eq!(path.txids(), vec![a, b]);
    assert!(path.contains_and_mark(a), "a flagged leaf stays flagged");
    assert!(!path.contains_and_mark(txid(0xcc)));
    assert_eq!(path.path[0][2], MerklePathLeaf::new_duplicate(3));
}

/// A text of either case names one leaf: until #843 a leaf held its text as
/// given, so a leaf built in upper case was missed by a lower-case lookup
/// while held and found after a round trip of its bytes.
#[test]
fn a_text_of_either_case_names_one_leaf_843() {
    let lower = "ab".repeat(32);
    let upper = lower.to_uppercase();
    let built_upper = MerklePath::from_coinbase_txid(upper.parse().unwrap(), 1);
    let built_lower = MerklePath::from_coinbase_txid(lower.parse().unwrap(), 1);
    assert_eq!(built_upper.path, built_lower.path);
    assert!(built_upper.contains(lower.parse().unwrap()));
    assert_eq!(
        built_upper
            .compute_root(Some(lower.parse().unwrap()))
            .unwrap(),
        *lower
    );
    let back = MerklePath::from_hex(&built_upper.to_hex().unwrap()).unwrap();
    assert_eq!(back.path, built_upper.path, "held and read back alike");
    assert_eq!(built_upper.txids()[0].to_string(), lower);
    assert_eq!(upper.parse::<MerkleHash>().unwrap().to_string(), lower);
}

/// `combine` flags a held hash the other path flags as a txid, and leaves a
/// held duplicate a duplicate. Until #843 the second made a leaf flagged
/// duplicate and txid, which the writer then refused; the combined path is
/// written now, the duplicate as `01`. Since #1863 the other order answers the
/// same: a held txid with the bytes of the node on its left becomes the
/// duplicate the other path holds, where it stayed a txid until then.
#[test]
fn combine_flags_a_held_hash_and_keeps_a_held_duplicate_843() {
    let (a, b) = (txid(0x01), txid(0x02));
    let as_hash = |t: Txid| MerkleHash::from_wire_bytes(*t.as_wire_bytes());
    let mut held = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new(1, as_hash(b)),
        ]],
    )
    .unwrap();
    let other = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new(0, as_hash(a)),
            MerklePathLeaf::new_txid(1, b),
        ]],
    )
    .unwrap();
    let root = held.compute_root(None).unwrap();
    held.combine(&other).unwrap();
    assert_eq!(
        held.path,
        vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new_txid(1, b)
        ]]
    );
    assert_eq!(held.compute_root(Some(b)).unwrap(), root);

    // A held duplicate at offset 1; the other path flags a txid there (its
    // bytes the sibling's, the roots being equal).
    let mut held = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new_duplicate(1),
        ]],
    )
    .unwrap();
    let other = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new(0, as_hash(a)),
            MerklePathLeaf::new_txid(1, a),
        ]],
    )
    .unwrap();
    let root = held.compute_root(None).unwrap();
    assert_eq!(other.compute_root(None).unwrap(), root);
    held.combine(&other).unwrap();
    assert_eq!(
        held.path,
        vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new_duplicate(1)
        ]]
    );
    assert!(held.contains(a));
    let written = held.to_hex().expect("written: a duplicate is `01`");
    assert_eq!(written, format!("0501020002{}0101", "01".repeat(32)));
    assert_eq!(MerklePath::from_hex(&written).unwrap().path, held.path);

    // The other order: the same path, the duplicate written `01`.
    let mut held = other;
    let duplicate = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new_duplicate(1),
        ]],
    )
    .unwrap();
    held.combine(&duplicate).unwrap();
    assert_eq!(held.path, duplicate.path);
    assert_eq!(held.to_hex().unwrap(), written);
}

/// `Beef::merge_bump` combines a BUMP of a held one's height and root
/// through the same rule: the held duplicate stays a duplicate where the
/// merged path flags a txid at its offset, and the BEEF's BUMP is written
/// `01` there, whichever of the two is held first (#1863; a held txid stayed
/// one until then).
#[test]
fn merge_bump_keeps_a_held_duplicate_where_the_other_flags_a_txid_843() {
    let a = txid(0x01);
    let as_hash = |t: Txid| MerkleHash::from_wire_bytes(*t.as_wire_bytes());
    let duplicate = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new_txid(0, a),
            MerklePathLeaf::new_duplicate(1),
        ]],
    )
    .unwrap();
    let other = MerklePath::new(
        5,
        vec![vec![
            MerklePathLeaf::new(0, as_hash(a)),
            MerklePathLeaf::new_txid(1, a),
        ]],
    )
    .unwrap();
    for (first, second) in [(&duplicate, &other), (&other, &duplicate)] {
        let mut beef = Beef::new();
        assert_eq!(beef.merge_bump(first.clone()), 0);
        let index = beef.merge_bump(second.clone());
        assert_eq!(index, 0, "one height and root: combined");
        assert_eq!(beef.bumps().len(), 1);
        assert_eq!(
            beef.bumps()[0].to_hex().unwrap(),
            format!("0501020002{}0101", "01".repeat(32))
        );
    }
}

/// The bytes the reference writes for `combine`'s duplicate-and-txid pair:
/// the txid at offset 0, then offset 1 flagged `03` (duplicate and txid).
fn flagged_both_hex() -> String {
    format!("0501020002{}0103", "01".repeat(32))
}

/// A leaf whose flag byte carries both bits (`03`) is refused by the BUMP
/// reader, `BadFlag` at the flag's byte (38), where the reference reads it as
/// a plain duplicate (`MerklePath.ts:133-134` at `ts-stack@edf6e03`).
#[test]
fn a_leaf_flagged_both_is_refused_by_the_binary_reader_843() {
    let bytes = from_hex(&flagged_both_hex()).unwrap();
    let words = "invalid BUMP at byte 38: BadFlag { byte: 3 }";
    assert_eq!(
        MerklePath::from_binary(&bytes).unwrap_err(),
        Error::MerklePathError(words.into())
    );
    let mut reader = bsv_rs::primitives::Reader::new(&bytes);
    assert_eq!(
        MerklePath::from_reader(&mut reader).unwrap_err(),
        Error::MerklePathError(words.into())
    );
}

/// The hex reader reads the bytes as the binary reader does.
#[test]
fn a_leaf_flagged_both_is_refused_by_the_hex_reader_843() {
    assert_eq!(
        MerklePath::from_hex(&flagged_both_hex()).unwrap_err(),
        Error::MerklePathError("invalid BUMP at byte 38: BadFlag { byte: 3 }".into())
    );
}

/// Inside a BEEF the whole reader and the streaming reader refuse the same
/// leaf at the same byte, `BadFlag`.
#[test]
fn a_leaf_flagged_both_is_refused_inside_a_beef_843() {
    // A V1 BEEF of that one BUMP and no transaction.
    let mut beef = from_hex("0100beef01").unwrap();
    beef.extend(from_hex(&flagged_both_hex()).unwrap());
    beef.push(0);
    let refused = Beef::from_binary(&beef).unwrap_err().to_string();
    assert!(
        refused.contains("at byte 43: BadFlag { byte: 3 }"),
        "{refused}"
    );
    let verdict = verify_stream_structure(
        beef.as_slice(),
        std::collections::HashMap::<u64, Hash32>::new(),
        None,
    )
    .unwrap();
    match verdict {
        Verdict::Invalid {
            offset,
            kind,
            reason,
            ..
        } => {
            assert_eq!(
                offset, 43,
                "the flag's byte: 5 of the BEEF's head, 38 into the BUMP"
            );
            assert_eq!(kind, Kind::BadFlag);
            assert_eq!(reason, Reason::BadFlag { byte: 3 });
        }
        other => panic!("a refusal expected, got {other:?}"),
    }
}

/// The migration lines of the CHANGELOG, each compiled: the form a caller's
/// code takes after the change.
#[test]
fn the_migration_forms_compile_843() -> bsv_rs::Result<()> {
    let text = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
    let sibling = "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098";
    let tx = Transaction::new();

    // `MerklePathLeaf::new_txid(o, text)` and `new(o, text)`: parse the text.
    let level = vec![
        MerklePathLeaf::new_txid(0, text.parse()?),
        MerklePathLeaf::new(1, sibling.parse()?),
    ];
    // `leaf.hash` / `leaf.txid` / `leaf.duplicate` (fields): the accessors,
    // or a match on `leaf.node` ending in a wildcard arm.
    let leaf = &level[0];
    let hash_text: Option<String> = leaf.hash().map(|hash| hash.to_string());
    assert_eq!(hash_text.as_deref(), Some(text));
    assert!(leaf.is_txid() && !leaf.is_duplicate());
    let described = match &leaf.node {
        MerkleNode::Txid(txid) => format!("txid {txid}"),
        MerkleNode::Hash(hash) => format!("hash {hash}"),
        MerkleNode::Duplicate => "duplicate".to_string(),
        _ => "another form".to_string(),
    };
    assert_eq!(described, format!("txid {text}"));

    let mut path = MerklePath::new(1, vec![level])?;
    // `compute_root(Some(&text))` returning a `String`.
    let root: String = path.compute_root(Some(text.parse()?))?.to_string();
    assert_eq!(root.len(), 64);
    // `compute_root(Some(&tx.id()))`: the transaction's own typed id.
    assert!(path.compute_root(Some(tx.txid())).is_err());
    // `contains(&text)`, `contains_and_mark(&text)`.
    assert!(path.contains(text.parse()?));
    assert!(path.contains_and_mark(sibling.parse()?));
    // `txids()` as texts.
    let texts: Vec<String> = path.txids().iter().map(Txid::to_string).collect();
    assert_eq!(texts, [text, sibling]);
    // `from_coinbase_txid(&tx.id(), h)`.
    let lone = MerklePath::from_coinbase_txid(tx.txid(), 1);
    assert_eq!(lone.txids(), vec![tx.txid()]);
    // A txid's bytes held as a sibling hash, and the reverse: the byte doors.
    let as_hash = MerkleHash::from_wire_bytes(*tx.txid().as_wire_bytes());
    assert_eq!(Txid::from_wire_bytes(*as_hash.as_wire_bytes()), tx.txid());
    Ok(())
}

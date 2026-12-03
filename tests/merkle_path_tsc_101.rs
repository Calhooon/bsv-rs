//! #101: `MerklePath::from_tsc_proof`, a merkle path from a TSC proof (the
//! transaction's index, one node per level, `*` for a duplicate), so a
//! caller builds no leaf by hand. Against `vectors/merkle_path_tsc_101.json`,
//! the reference's `convertProofToMerklePath` run on each case
//! (`ts-stack@57c5f130`
//! `packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts:10-79`;
//! recorder `support/merkle_path_tsc_101.mjs`, bun 1.4.2, two runs
//! byte-identical): every accepted case's BUMP bytes and root the
//! reference's, every refused case refused in the reference's words; the
//! roots of the block cases `block::merkle_root`'s over the same txids; each
//! path read back from its own bytes; the path built by hand through
//! `MerklePath::new` (the way a caller built one before the door) written to
//! the same bytes; and the paths of every transaction of a block combined
//! into one.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::merkle_root;
use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf, Txid};
use serde_json::Value;

fn vector() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/merkle_path_tsc_101.json"
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

struct Case {
    name: String,
    txid: Txid,
    index: u64,
    nodes: Vec<String>,
    height: u32,
    value: Value,
}

fn cases() -> Vec<Case> {
    vector()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().unwrap().to_string(),
            txid: c["txid"].as_str().unwrap().parse().unwrap(),
            index: c["index"].as_u64().unwrap(),
            nodes: c["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap().to_string())
                .collect(),
            height: u32::try_from(c["height"].as_u64().unwrap()).unwrap(),
            value: c.clone(),
        })
        .collect()
}

fn built(case: &Case) -> bsv_rs::Result<MerklePath> {
    MerklePath::from_tsc_proof(case.txid, case.index, &case.nodes, case.height)
}

/// The txids of a block of `n` transactions as the recorder makes them:
/// SHA-256d of the byte `i`, in wire order.
fn block(n: u8) -> Vec<Txid> {
    (0..n)
        .map(|i| Txid::from_wire_bytes(sha256d(&[i])))
        .collect()
}

#[test]
fn every_case_is_answered_as_the_reference_answers_it_101() {
    let cases = cases();
    assert_eq!(cases.len(), 51, "the recorded cases");
    let (mut accepted, mut refused) = (0, 0);
    for case in &cases {
        match (built(case), case.value["ok"].as_bool().unwrap()) {
            (Ok(path), true) => {
                accepted += 1;
                assert_eq!(
                    path.to_hex().unwrap(),
                    case.value["hex"].as_str().unwrap(),
                    "{}: the BUMP's bytes",
                    case.name
                );
                assert_eq!(
                    path.compute_root(Some(case.txid)).unwrap().to_string(),
                    case.value["root"].as_str().unwrap(),
                    "{}: the root",
                    case.name
                );
                assert!(path.contains(case.txid), "{}", case.name);
                assert_eq!(path.txids(), vec![case.txid], "{}: flagged", case.name);
            }
            (Err(e), false) => {
                refused += 1;
                assert_eq!(
                    e,
                    bsv_rs::Error::MerklePathError(
                        case.value["words"].as_str().unwrap().to_string()
                    ),
                    "{}",
                    case.name
                );
            }
            (got, _) => panic!("{}: {got:?}, recorded {}", case.name, case.value),
        }
    }
    assert_eq!((accepted, refused), (36, 15));
}

#[test]
fn a_block_cases_root_is_the_blocks_merkle_root_101() {
    let mut checked = 0;
    for n in [2u8, 3, 5, 7, 8] {
        let ids = block(n);
        let wire: Vec<[u8; 32]> = ids.iter().map(|t| *t.as_wire_bytes()).collect();
        let root = MerkleHash::from_wire_bytes(merkle_root(&wire).root);
        for case in cases()
            .iter()
            .filter(|c| c.name.starts_with(&format!("block_{n}_index_")))
        {
            assert_eq!(case.txid, ids[usize::try_from(case.index).unwrap()]);
            assert_eq!(
                built(case).unwrap().compute_root(Some(case.txid)).unwrap(),
                root,
                "{}",
                case.name
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 25);
}

#[test]
fn each_path_reads_back_from_its_own_bytes_101() {
    for case in cases().iter().filter(|c| c.value["ok"] == true) {
        let path = built(case).unwrap();
        let bytes = path.to_binary().unwrap();
        let read = MerklePath::from_binary(&bytes).unwrap();
        assert_eq!(read.to_binary().unwrap(), bytes, "{}", case.name);
        assert_eq!(read.block_height, case.height, "{}", case.name);
        assert_eq!(
            read.compute_root(Some(case.txid)).unwrap(),
            path.compute_root(Some(case.txid)).unwrap(),
            "{}",
            case.name
        );
    }
}

/// The leaves a caller wrote by hand before the door: the txid at its index,
/// the node beside it at each level, `*` a duplicate.
fn by_hand(case: &Case) -> MerklePath {
    let mut levels = Vec::new();
    let mut position = case.index;
    for (level, node) in case.nodes.iter().enumerate() {
        let sibling = if node == "*" {
            MerklePathLeaf::new_duplicate(position ^ 1)
        } else {
            MerklePathLeaf::new(position ^ 1, node.parse().unwrap())
        };
        let mut leaves = vec![sibling];
        if level == 0 {
            leaves.push(MerklePathLeaf::new_txid(case.index, case.txid));
            leaves.sort_by_key(|l| l.offset);
        }
        levels.push(leaves);
        position /= 2;
    }
    MerklePath::new(case.height, levels).unwrap()
}

#[test]
fn the_door_writes_the_path_a_caller_built_by_hand_101() {
    let mut checked = 0;
    for case in cases()
        .iter()
        .filter(|c| c.name.starts_with("block_") || c.name == "upper_case_nodes")
    {
        assert_eq!(
            built(case).unwrap().to_binary().unwrap(),
            by_hand(case).to_binary().unwrap(),
            "{}",
            case.name
        );
        checked += 1;
    }
    assert_eq!(checked, 26);
}

#[test]
fn the_paths_of_a_whole_block_combine_into_one_101() {
    for n in [3u8, 5, 7, 8] {
        let ids = block(n);
        let prefix = format!("block_{n}_index_");
        let mut paths = cases()
            .iter()
            .filter(|c| c.name.starts_with(&prefix))
            .map(|c| built(c).unwrap())
            .collect::<Vec<_>>()
            .into_iter();
        let mut whole = paths.next().unwrap();
        for path in paths {
            whole.combine(&path).unwrap();
        }
        let mut flagged = whole.txids();
        flagged.sort_by_key(|t| *t.as_wire_bytes());
        let mut expected = ids.clone();
        expected.sort_by_key(|t| *t.as_wire_bytes());
        assert_eq!(flagged, expected, "block of {n}");
        let root = whole.compute_root(Some(ids[0])).unwrap();
        for txid in &ids {
            assert_eq!(whole.compute_root(Some(*txid)).unwrap(), root);
        }
        let bytes = whole.to_binary().unwrap();
        assert_eq!(
            MerklePath::from_binary(&bytes)
                .unwrap()
                .to_binary()
                .unwrap(),
            bytes
        );
    }
}

#[test]
fn a_level_zero_node_naming_the_txid_is_its_duplicate_101() {
    let case = cases()
        .into_iter()
        .find(|c| c.name == "last_odd_node_the_txid_itself")
        .unwrap();
    let path = built(&case).unwrap();
    let sibling = path.path[0].iter().find(|l| l.offset == 5).unwrap();
    assert!(sibling.is_duplicate());
    // The same as the `*` form of the same proof.
    let star = cases()
        .into_iter()
        .find(|c| c.name == "block_5_index_4")
        .unwrap();
    assert_eq!(star.nodes[0], "*");
    assert_eq!(
        path.compute_root(Some(case.txid)).unwrap(),
        built(&star).unwrap().compute_root(Some(case.txid)).unwrap()
    );
}

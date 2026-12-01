//! The cached walk from a level-0 leaf to the root, the reference's
//! `computeRootCached` (`ts-stack@edf6e03` `MerklePath.ts:335-366`), and
//! `hash_pair`: the walk the constructors' root check and `compute_root`
//! share, moved out of `merkle_path.rs` unchanged (#93 P0).

use super::merkle_path::offset_at_height;
use super::{MerkleHash, MerklePathLeaf, Txid};
use crate::primitives::SeededHashMap;
use crate::Result;

/// A level of at most this many leaves is scanned, not indexed: a single
/// `compute_root` over a typical BUMP stays as fast as the 0.3.34 scan.
const SCAN_MAX: usize = 16;

/// A node found at its offset or computed from the level below: its hash,
/// or none for a duplicate (a leaf is one or the other since #843).
type Node = Option<MerkleHash>;

/// The walk from a level-0 leaf to the root, sharing every node it finds or
/// computes with the walks after it (the reference's `computeRootCached`,
/// `cachedFindLeaf` and `cachedMerkleRoot`). Each level is indexed by offset
/// once, each node is found or computed once (an error included: it depends
/// only on the node), and a walk that reaches a node an earlier walk passed
/// through stops there: the rest of its walk is the earlier one's.
pub(super) struct RootWalker<'a> {
    path: &'a [Vec<MerklePathLeaf>],
    /// Each level's offsets, to the first leaf at that offset; `None` for a
    /// level short enough to scan (a scan finds the same first leaf).
    index: Vec<Option<SeededHashMap<u64, usize>>>,
    /// Every sibling found or computed, keyed by (height, offset).
    nodes: SeededHashMap<(usize, u64), std::result::Result<Node, String>>,
    /// The working hash a finished walk carried through (height, offset).
    walked: SeededHashMap<(usize, u64), MerkleHash>,
    /// The root of the first finished walk.
    root: Option<MerkleHash>,
    /// Whether walks meet: false for a single `compute_root`.
    shared: bool,
}

impl<'a> RootWalker<'a> {
    pub(super) fn new(path: &'a [Vec<MerklePathLeaf>]) -> Self {
        let index = path
            .iter()
            .map(|level| {
                if level.len() <= SCAN_MAX {
                    return None;
                }
                let mut at =
                    SeededHashMap::with_capacity_and_hasher(level.len(), Default::default());
                for (i, leaf) in level.iter().enumerate() {
                    at.entry(leaf.offset).or_insert(i);
                }
                Some(at)
            })
            .collect();
        Self {
            path,
            index,
            nodes: SeededHashMap::default(),
            walked: SeededHashMap::default(),
            root: None,
            shared: false,
        }
    }

    /// A walker whose walks stop where they meet an earlier one (the root
    /// check of every level-0 leaf).
    pub(super) fn shared(path: &'a [Vec<MerklePathLeaf>]) -> Self {
        Self {
            shared: true,
            ..Self::new(path)
        }
    }

    /// The root computed from `txid` at level-0 offset `index`. Every walk on
    /// one walker must finish with the same root: a walk that differs from an
    /// earlier one where they meet is refused as `Mismatched roots`.
    pub(super) fn root_from(&mut self, txid: Txid, index: u64) -> Result<MerkleHash> {
        let mut working_hash = MerkleHash::of_txid(txid);

        // A block with one transaction has its lone leaf at offset 0.
        // Match the BEEF reader and the reference since @bsv/sdk 4.0.0
        // (ts-stack@57c5f130 MerklePath.ts:22-27; the pin edf6e03 did not).
        if self.path.len() == 1 && self.path[0].len() == 1 {
            if index != 0 {
                return Err(crate::Error::MerklePathError(format!(
                    "{:?}",
                    super::beef_stream::Reason::MissingSibling {
                        level: 0,
                        offset: index ^ 1,
                    }
                )));
            }
            return Ok(working_hash);
        }

        let mut passed = Vec::new();
        for height in 0..self.path.len() {
            let node = (height, offset_at_height(index, height));
            let seen = if self.shared {
                self.walked.get(&node)
            } else {
                None
            };
            if let (Some(seen), Some(root)) = (seen, self.root.as_ref()) {
                if *seen != working_hash {
                    return Err(crate::Error::MerklePathError(
                        "Mismatched roots".to_string(),
                    ));
                }
                let root = *root;
                self.walked.extend(passed);
                return Ok(root);
            }
            if self.shared {
                passed.push((node, working_hash));
            }

            let offset = node.1 ^ 1;
            let leaf = self
                .find_or_compute(height, offset)
                .map_err(crate::Error::MerklePathError)?;

            working_hash = match leaf {
                // A duplicate: the working hash paired with itself.
                None => hash_pair(working_hash, working_hash),
                // Odd offset means sibling is on the RIGHT, working_hash is on the LEFT
                Some(sibling) if offset % 2 != 0 => hash_pair(working_hash, sibling),
                // Even offset means sibling is on the LEFT, working_hash is on the RIGHT
                Some(sibling) => hash_pair(sibling, working_hash),
            };
        }

        // Only a finished walk that agrees with the first marks its nodes.
        match &self.root {
            None => self.root = Some(working_hash),
            Some(root) if *root != working_hash => return Ok(working_hash),
            Some(_) => {}
        }
        self.walked.extend(passed);
        Ok(working_hash)
    }

    /// Finds the node at `height` and `offset`, or computes it from the level
    /// below, once.
    fn find_or_compute(&mut self, height: usize, offset: u64) -> std::result::Result<Node, String> {
        // Try to find existing leaf
        let stored = match &self.index[height] {
            Some(at) => at.get(&offset).copied(),
            None => self.path[height].iter().position(|l| l.offset == offset),
        };
        if let Some(i) = stored {
            return Ok(self.path[height][i].hash());
        }
        if let Some(found) = self.nodes.get(&(height, offset)) {
            return found.clone();
        }
        let found = self.find_or_compute_once(height, offset);
        self.nodes.insert((height, offset), found.clone());
        found
    }

    fn find_or_compute_once(
        &mut self,
        height: usize,
        offset: u64,
    ) -> std::result::Result<Node, String> {
        // Not stored (`find_or_compute` looked); can't compute at level 0
        if height == 0 {
            return Err(format!("Missing hash at height 0, offset {}", offset));
        }

        // Compute from level below
        let h = height - 1;
        let l = offset << 1;

        // A duplicate on the left (an even offset) has no hash to pair, as
        // the reference's walk gives up there (`ts-stack@edf6e03`
        // `MerklePath.ts:437`); through 0.8.3 an empty hash stood in (#167).
        let Some(left) = self.find_or_compute(h, l)? else {
            return Err(format!("Missing hash at height {}, offset {}", h, l));
        };

        // The right child at offset l+1 (odd), or the left one again where it
        // is a duplicate.
        let right = self.find_or_compute(h, l + 1)?.unwrap_or(left);
        Ok(Some(hash_pair(left, right)))
    }
}

#[cfg(test)]
thread_local! {
    /// The pairs [`hash_pair`] was asked on this thread: a count of work that
    /// is no clock, read by the tests that hold a walk linear.
    pub(super) static PAIRS_HASHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The parent of two nodes, `left` at the even offset: the double SHA-256 of
/// their bytes in wire order, as the reference's `hashPair` hashes two
/// 32-byte hashes (`ts-stack@edf6e03` `MerklePath.ts:30-32`). Until #843 the
/// sides were texts of any length, a non-hex one refused and an odd-length
/// one padded as the reference pads it (#817); a `MerkleHash` is 32 bytes, so
/// neither state reaches the walk.
pub(super) fn hash_pair(left: MerkleHash, right: MerkleHash) -> MerkleHash {
    #[cfg(test)]
    PAIRS_HASHED.with(|n| n.set(n.get() + 1));
    MerkleHash::from_wire_bytes(crate::block::merkle_parent(
        left.as_wire_bytes(),
        right.as_wire_bytes(),
    ))
}

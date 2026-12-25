//! `MerklePath::position_of`: a transaction's 0-based place in its block, read from a leaf the
//! path proves to a given merkle root (#1846).
//!
//! A root does not fix a place alone. A level of odd length pairs its last node with itself
//! (SV Node `bitcoin-sv@6504a3af` `src/consensus/merkle.cpp:291-310`, the side taken at each
//! level: the offset's lowest bit, the offset halved), so the third of three transactions climbs
//! to the block's root from offset 2 and from offset 3, and a list that repeats a run of
//! transactions keeps its root. The node refuses a block whose tree pairs two equal nodes
//! outside that padding (`src/consensus/merkle.cpp:210-213`, asked after the root is compared:
//! `src/validation.cpp:5769-5781`), so in a block it accepts no transaction stands at the
//! right-hand node of two equal nodes, at any level. The place is answered under that rule.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_path::{offset_at_height, MerkleHash, MerklePath};
use super::merkle_path_walk::{hash_pair, RootWalker};
use super::Txid;
use crate::{Error, Result};

fn refused(words: String) -> Error {
    Error::MerklePathError(words)
}

impl MerklePath {
    /// The 0-based place of `txid` in the block whose merkle root is `root`: 0 is the coinbase.
    ///
    /// The path is not trusted for it: a leaf's offset is a number a constructor or a field
    /// assignment may set to anything. The offset is answered only when all four hold:
    ///
    /// 1. Level 0 holds `txid`. Where it holds it more than once, the lowest offset is judged.
    /// 2. The path computes `root` from that leaf, by the climb and the refusals of
    ///    [`compute_root`](Self::compute_root) with the transaction named.
    /// 3. The offset lies inside the tree: below 2 to the power of the number of levels. A path
    ///    of one level with one leaf is a block of one transaction, place 0.
    /// 4. On the way up, the working hash is never the right-hand node of two equal nodes,
    ///    whether the left one is written as a hash or as a duplicate marker. SV Node refuses
    ///    a block whose list repeats transactions (`src/validation.cpp:5777-5781`); in a block
    ///    it accepts, a right-hand node equal to its left is the padding of an odd level
    ///    (`src/consensus/merkle.cpp:210-213`), and no transaction stands there.
    ///
    /// Whether `root` is the root of a block of the best chain is the caller's to know, as is
    /// the number of transactions in the block.
    ///
    /// ```
    /// use bsv_rs::block::merkle_root;
    /// use bsv_rs::transaction::{MerkleHash, MerklePath, Txid};
    ///
    /// let block = [[1; 32], [2; 32], [3; 32]];
    /// let root = MerkleHash::from_wire_bytes(merkle_root(&block).root);
    /// let path = MerklePath::from_leaves(100, &block, &[2])?;
    /// assert_eq!(path.position_of(Txid::from_wire_bytes(block[2]), root)?, 2);
    /// // not in the path, and not under another root
    /// assert!(path.position_of(Txid::from_wire_bytes(block[0]), root).is_err());
    /// let other = MerkleHash::from_wire_bytes([9; 32]);
    /// assert!(path.position_of(Txid::from_wire_bytes(block[2]), other).is_err());
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError`, its text naming the rule that failed: `Transaction ID ... not
    /// found in the Merkle Path` (1); what [`compute_root`](Self::compute_root) refuses, or
    /// `The Merkle Path computes the root ..., not ...` (2); `Offset ... lies outside a tree of
    /// ... levels` (3); `Offset ... is the right-hand node of two equal nodes at level ...` (4).
    pub fn position_of(&self, txid: Txid, root: MerkleHash) -> Result<u64> {
        // Rule 1: the lowest offset that holds the transaction.
        let held = self.level0().iter().filter(|leaf| leaf.holds(txid));
        let Some(offset) = held.map(|leaf| leaf.offset).min() else {
            return Err(refused(format!(
                "Transaction ID {txid} not found in the Merkle Path"
            )));
        };

        // Rule 3, before a hash: `offset >> levels` is 0 for an offset inside the tree, and for
        // every offset where the levels are 64 or more.
        let levels = self.path.len();
        if offset_at_height(offset, levels) != 0 {
            return Err(refused(format!(
                "Offset {offset} lies outside a tree of {levels} levels"
            )));
        }

        // Rule 2: `compute_root`'s own climb from that leaf, the transaction named.
        let mut walker = RootWalker::new(&self.path);
        let computed = walker.root_from(txid, offset, true)?;
        if computed != root {
            return Err(refused(format!(
                "The Merkle Path computes the root {computed}, not {root}"
            )));
        }

        // Rule 4: the climb again, by the nodes the walker found or computed. Where the offset
        // at a level is 0 the working hash is a left-hand node from there to the root.
        let mut working = MerkleHash::of_txid(txid);
        for level in 0..levels {
            let at = offset_at_height(offset, level);
            if at == 0 {
                break;
            }
            // `None` is a duplicate marker: the node beside is the working hash again.
            let beside = walker.sibling(level, (level, at))?.unwrap_or(working);
            working = if at % 2 == 1 {
                if beside == working {
                    return Err(refused(format!(
                        "Offset {offset} is the right-hand node of two equal nodes at level {level}"
                    )));
                }
                hash_pair(beside, working)
            } else {
                hash_pair(working, beside)
            };
        }
        Ok(offset)
    }
}

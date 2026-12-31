//! `MerklePath` (BRC-74 BUMP format) for SPV proofs.
//!
//! The `MerklePath` represents a Merkle proof for one or more transactions in a block.
//! It is used for Simplified Payment Verification (SPV) to prove that a transaction
//! is included in a block without needing the full block data.
//!
//! A computed root can be compared with [`crate::block::BlockHeader::merkle_root_hex`].
//! [`crate::block::merkle_root`] computes the same root from the full transaction list.
//!
//! # BRC-74 Binary Format
//!
//! ```text
//! [varint]  block height
//! [1]       tree height (number of levels)
//! For each level:
//!   [varint]  leaf count
//!   For each leaf:
//!     [varint]  offset
//!     [1]       flags (00 hash, 01 duplicate, 02 client txid; no other)
//!     [32]      hash (if not duplicate, little-endian)
//! ```
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::MerklePath;
//!
//! // Parse from hex
//! let merkle_path = MerklePath::from_hex("...")?;
//!
//! // Compute the merkle root
//! let txid: Txid = "f418...".parse()?;
//! let root = merkle_path.compute_root(Some(txid))?;
//!
//! // Verify against chain tracker
//! let is_valid = merkle_path.verify(txid, &chain_tracker).await?;
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_path_legal;
use super::merkle_path_walk::{PairMemo, RootWalker};
use super::Txid;
use crate::primitives::{from_hex, to_hex, Reader, Writer};
use crate::primitives::{SeededHashMap, SeededHashSet, SeededState};
use crate::Result;

pub use super::merkle_node::{MerkleHash, MerkleNode, MerklePathLeaf};

/// The most levels a path may have. Offsets are `u64`, so a path of 64 levels
/// shifts an offset by at most 63; a tree-height byte over this is refused
/// before any shift (bsv-stack-lean #57, P0-5c).
pub(super) const MAX_TREE_HEIGHT: usize = 64;

pub(super) fn tree_height_error(height: usize) -> crate::Error {
    crate::Error::MerklePathError(format!(
        "Invalid tree height: {height}, over the maximum height {MAX_TREE_HEIGHT}"
    ))
}

/// `offset >> height`, 0 when the shift is out of range, so no build panics.
pub(super) fn offset_at_height(offset: u64, height: usize) -> u64 {
    u32::try_from(height)
        .ok()
        .and_then(|h| offset.checked_shr(h))
        .unwrap_or(0)
}

/// Whether `offset` on `level` lies outside the tree of a path of `levels`
/// levels, whose level `h` holds the offsets below 2 to the power
/// `levels - h`: the one bound of the constructors, of the BUMP decoder at the
/// read and of [`MerklePath::position_of`]. At a width of 64 bits no offset is
/// outside.
pub(super) fn outside_tree(offset: u64, level: usize, levels: usize) -> bool {
    offset_at_height(offset, levels.saturating_sub(level)) != 0
}

/// Represents a Merkle Path (BRC-74 BUMP format) for SPV verification.
///
/// A `MerklePath` provides a compact proof that a transaction is included in a block.
/// It contains the block height and a tree structure of hashes needed to compute
/// the merkle root from a transaction ID.
#[derive(Debug, Clone)]
pub struct MerklePath {
    /// The height of the block containing the transaction(s).
    pub block_height: u32,
    /// The merkle path tree structure. Each level contains leaves sorted by offset.
    pub path: Vec<Vec<MerklePathLeaf>>,
}

impl MerklePath {
    /// Creates a new `MerklePath` from block height and path data.
    ///
    /// Validates that:
    /// - Level 0 is not empty and carries a hashed leaf (#641)
    /// - No duplicate offsets at the same level
    /// - All non-level-0 offsets are legal (derivable from level 0 txids)
    /// - All txids compute to the same root
    /// - Every offset lies inside the tree the level count describes, below 2
    ///   to the power of the levels from its own to the root, as
    ///   [`from_binary`](Self::from_binary) reads it (#1863)
    ///
    /// # Arguments
    ///
    /// * `block_height` - The block height
    /// * `path` - The merkle path tree structure
    ///
    /// # Errors
    ///
    /// Returns an error if the path is invalid.
    pub fn new(block_height: u32, path: Vec<Vec<MerklePathLeaf>>) -> Result<Self> {
        Self::new_internal(block_height, path, true)
    }

    /// Creates a new `MerklePath` as [`new`](Self::new) does but for the legal
    /// offsets above level 0, the reference's constructor with
    /// `legalOffsetsOnly` false (`MerklePath.ts:185-264`): every root checked,
    /// a level 0 of duplicates alone refused (#641). For a trimmed path.
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` for a path with no level or more than 64, for
    /// an empty level 0 or one of duplicates alone, for an offset held twice in
    /// a level, for leaves that do not climb to one root, and, judged last, for
    /// an offset outside the tree of the path's level count (#1863).
    pub fn new_unchecked(block_height: u32, path: Vec<Vec<MerklePathLeaf>>) -> Result<Self> {
        Self::new_internal(block_height, path, false)
    }

    fn new_internal(
        block_height: u32,
        path: Vec<Vec<MerklePathLeaf>>,
        legal_offsets_only: bool,
    ) -> Result<Self> {
        if path.is_empty() {
            return Err(merkle_path_legal::no_levels());
        }

        if path.len() > MAX_TREE_HEIGHT {
            return Err(tree_height_error(path.len()));
        }

        if path.first().is_some_and(Vec::is_empty) {
            return Err(crate::Error::MerklePathError(
                "Empty level at height: 0".to_string(),
            ));
        }

        // Compute legal offsets based on level 0 txid positions
        let mut legal_offsets = merkle_path_legal::LegalOffsets::new(path.len());

        for (height, leaves) in path.iter().enumerate() {
            let mut offsets_at_height = SeededHashSet::default();

            for leaf in leaves {
                // Check for duplicate offsets
                if offsets_at_height.contains(&leaf.offset) {
                    return Err(crate::Error::MerklePathError(format!(
                        "Duplicate offset: {}, at height: {}",
                        leaf.offset, height
                    )));
                }
                offsets_at_height.insert(leaf.offset);

                // For level 0 non-duplicate leaves, compute legal offsets for higher levels
                if height == 0 && !leaf.is_duplicate() {
                    legal_offsets.name(leaf.offset);
                } else if height > 0 && legal_offsets_only {
                    legal_offsets.check(leaf.offset, height)?;
                }
            }
        }

        let merkle_path = Self { block_height, path };

        Self::with_one_root(merkle_path)?.inside_its_tree()
    }

    /// The constructors' last check (#1863): every offset inside the tree.
    /// Judged last, so a path refused for anything else is refused in the
    /// words it was refused in before the bound was drawn here.
    fn inside_its_tree(self) -> Result<Self> {
        let levels = self.path.len();
        for (height, leaves) in self.path.iter().enumerate() {
            if let Some(leaf) = leaves
                .iter()
                .find(|leaf| outside_tree(leaf.offset, height, levels))
            {
                return Err(crate::Error::MerklePathError(format!(
                    "Invalid offset: {}, at height: {height}, outside a tree of {levels} levels",
                    leaf.offset
                )));
            }
        }
        Ok(self)
    }

    /// The constructors' root check: every hashed level-0 leaf of
    /// `merkle_path` climbs to one root.
    fn with_one_root(merkle_path: Self) -> Result<Self> {
        // Verify all txids compute to the same root. The walks share every
        // node found or computed, as the reference's `computeRootCached` does
        // (`@bsv/sdk` `MerklePath` constructor), so the check is linear in the
        // leaves: at 0.3.34 each walk recomputed the tree (P0-5c).
        let level0: &[MerklePathLeaf] = merkle_path.path.first().map_or(&[], Vec::as_slice);
        let mut first_offset: SeededHashMap<MerkleHash, u64> = SeededHashMap::default();
        for leaf in level0 {
            if let Some(hash) = leaf.hash() {
                first_offset.entry(hash).or_insert(leaf.offset);
            }
        }
        let mut walker = RootWalker::shared(&merkle_path.path);
        let mut root: Option<MerkleHash> = None;
        for leaf in level0 {
            if let Some(hash) = leaf.hash() {
                let offset = first_offset.get(&hash).copied().unwrap_or(leaf.offset);
                // The structural root check folds every level-0 leaf; a pair off
                // a given transaction's own path is a pair the tree gives, so the
                // step-decodes check (a named-subject proof's) stays off here.
                let computed = walker.root_from(hash.as_txid(), offset, false)?;
                if let Some(ref expected) = root {
                    if &computed != expected {
                        return Err(crate::Error::MerklePathError(
                            "Mismatched roots".to_string(),
                        ));
                    }
                } else {
                    root = Some(computed);
                }
            }
        }

        merkle_path_legal::rooted(root, merkle_path)
    }

    /// Creates a `MerklePath` from binary data: the bytes are one BUMP, read
    /// as [`from_reader`](Self::from_reader) reads it, and a byte after its
    /// frame is refused, `TrailingBytes` at that byte's offset (bsv-rs#167).
    ///
    /// # Arguments
    ///
    /// * `bin` - The binary data in BRC-74 format
    ///
    /// # Returns
    ///
    /// The parsed `MerklePath`.
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` (`invalid BUMP at byte N: ...`) for bytes that
    /// are not one BUMP, as [`from_reader`](Self::from_reader) refuses them,
    /// and for a byte after its frame.
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        Self::read_bump(bin, true).map(|(path, _)| path)
    }

    /// Creates a `MerklePath` from a hex string, the bytes one BUMP as
    /// [`from_binary`](Self::from_binary) reads them.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded BRC-74 data
    ///
    /// # Returns
    ///
    /// The parsed `MerklePath`.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for text that is not hexadecimal; then what
    /// [`from_binary`](Self::from_binary) refuses.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bin = from_hex(hex)?;
        Self::from_binary(&bin)
    }

    /// Creates a `MerklePath` from a Reader: one BUMP, read by the BEEF
    /// reader's BUMP decoder (bsv-rs#167), so a BUMP means one thing
    /// wherever this crate reads it. A leaf flag is `00`, `01` or `02`; an
    /// offset lies within its level and appears once there; the tree height
    /// is 1 to 64; every hashed leaf of level 0 climbs to one root; the block
    /// height fits a `u32`. A refusal is the stream's, `invalid BUMP at byte
    /// N: Reason`, `N` counted from the BUMP's leading byte. The reader is
    /// advanced past the BUMP alone, the bytes after it left to the caller
    /// (TS's `fromBinary` reads through a reader, `ts-stack@edf6e03`
    /// `MerklePath.ts:161-168`).
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` (`invalid BUMP at byte N: ...`) for bytes that
    /// break any rule above; the reader does not move.
    pub fn from_reader(reader: &mut Reader<'_>) -> Result<Self> {
        let (path, used) = Self::read_bump(reader.clone().read_remaining(), false)?;
        reader.read_bytes(used)?;
        Ok(path)
    }

    /// Creates a `MerklePath` for a coinbase transaction in a block with no other transactions.
    ///
    /// This is an edge case for blocks containing only the coinbase.
    ///
    /// # Arguments
    ///
    /// * `txid` - The coinbase transaction ID
    /// * `height` - The block height
    ///
    /// # Returns
    ///
    /// A `MerklePath` for the coinbase.
    #[must_use]
    pub fn from_coinbase_txid(txid: Txid, height: u32) -> Self {
        Self {
            block_height: height,
            path: vec![vec![MerklePathLeaf::new_txid(0, txid)]],
        }
    }

    /// Serializes the `MerklePath` to binary format (BRC-74).
    ///
    /// # Errors
    ///
    /// Refuses, as [`to_writer`](Self::to_writer) refuses, a path its bytes
    /// cannot carry faithfully (#817).
    pub fn to_binary(&self) -> Result<Vec<u8>> {
        let mut writer = Writer::new();
        self.to_writer(&mut writer)?;
        Ok(writer.into_bytes())
    }

    /// Writes the `MerklePath` to a Writer (BRC-74), as the reference's
    /// `toWriter` writes it (`ts-stack@edf6e03` `MerklePath.ts:271-293`).
    ///
    /// Every state the format can carry is written, valid or not (validity is
    /// the readers' and [`verify`](Self::verify)'s): no level, more than 64
    /// levels, an empty level 0, a repeated or illegal offset, roots that do
    /// not agree.
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` for a path of more than 255 levels (the
    /// one-byte tree height), judged before any byte is written, so `writer`
    /// is untouched on `Err`:
    /// `Invalid tree height: N, over the 255 levels a BUMP's tree height byte writes`
    /// (#817).
    ///
    /// Until #843 a leaf could also hold no hash, a hash that was not 64 hex
    /// digits, a duplicate carrying a hash, or a duplicate flagged as a
    /// transaction id, and the writer refused each (#817); a
    /// [`MerklePathLeaf`] holds none of them now, so those four refusals are
    /// gone with the states.
    pub fn to_writer(&self, writer: &mut Writer) -> Result<()> {
        self.check_writable()?;
        self.write_unchecked(writer);
        Ok(())
    }

    /// Serializes the `MerklePath` to a hex string.
    ///
    /// # Errors
    ///
    /// Refuses what [`to_writer`](Self::to_writer) refuses (#817).
    pub fn to_hex(&self) -> Result<String> {
        Ok(to_hex(&self.to_binary()?))
    }

    /// The writer's check (#817): more levels than the tree height byte
    /// writes. Read-only; `Beef`'s writers run it on each BUMP before any
    /// byte (`beef_writable.rs`). The four leaf states it refused until #843
    /// cannot be held.
    pub(crate) fn check_writable(&self) -> Result<()> {
        if self.path.len() > usize::from(u8::MAX) {
            return Err(crate::Error::MerklePathError(format!(
                "Invalid tree height: {}, over the 255 levels a BUMP's tree height byte writes",
                self.path.len()
            )));
        }
        Ok(())
    }

    /// The bytes of a path [`check_writable`](Self::check_writable)
    /// accepted: for `to_writer` and `Beef`'s writers, each after the check.
    #[allow(clippy::cast_possible_truncation, reason = "path length fits one byte")]
    pub(crate) fn write_unchecked(&self, writer: &mut Writer) {
        writer.write_var_int(u64::from(self.block_height));
        writer.write_u8(self.path.len() as u8);

        for level in &self.path {
            writer.write_var_int(level.len() as u64);

            for leaf in level {
                writer.write_var_int(leaf.offset);

                // The flag byte, then the 32 bytes in wire order.
                match &leaf.node {
                    MerkleNode::Hash(hash) => {
                        writer.write_u8(0);
                        writer.write_bytes(hash.as_wire_bytes());
                    }
                    MerkleNode::Duplicate => {
                        writer.write_u8(1);
                    }
                    MerkleNode::Txid(txid) => {
                        writer.write_u8(2);
                        writer.write_bytes(txid.as_wire_bytes());
                    }
                }
            }
        }
    }

    /// Returns the index (offset) of a transaction in the path.
    pub(super) fn index_of(&self, txid: Txid) -> Result<u64> {
        for leaf in self.level0() {
            if leaf.holds(txid) {
                return Ok(leaf.offset);
            }
        }
        Err(crate::Error::MerklePathError(format!(
            "Transaction ID {txid} not found in the Merkle Path"
        )))
    }

    /// Computes the Merkle root from a transaction ID.
    ///
    /// # Arguments
    ///
    /// * `txid` - Optional transaction ID. If None, uses the first leaf of
    ///   level 0 that is no duplicate.
    ///
    /// # Returns
    ///
    /// The computed Merkle root, a [`MerkleHash`] (#843; a hex `String` until
    /// then): its text, `root.to_string()`, is what a
    /// [`ChainTracker`](super::ChainTracker) is asked.
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` when `txid` is `None` and level 0 holds no leaf
    /// that is not a duplicate, when the path does not hold the txid, when a
    /// level lacks the node the climb needs, and, when `txid` is given, when a
    /// step's two nodes read as a transaction (`Merkle path step decodes as a
    /// transaction`).
    pub fn compute_root(&self, txid: Option<Txid>) -> Result<MerkleHash> {
        self.compute_root_in(txid, None)
    }

    /// [`compute_root`](Self::compute_root), its pairs hashed through `pairs`,
    /// the memo one verification shares across its proofs (#93): the same
    /// root and the same refusal, a pair an earlier proof hashed looked up.
    ///
    /// # Errors
    ///
    /// What [`compute_root`](Self::compute_root) refuses.
    pub(super) fn compute_root_in(
        &self,
        txid: Option<Txid>,
        pairs: Option<&mut PairMemo>,
    ) -> Result<MerkleHash> {
        // Get the txid to work with
        let txid_given = txid.is_some();
        let txid = match txid {
            Some(t) => t,
            None => {
                // Find the first valid hash
                self.level0()
                    .iter()
                    .find_map(MerklePathLeaf::hash)
                    .map(MerkleHash::as_txid)
                    .ok_or_else(|| {
                        crate::Error::MerklePathError(
                            "No valid leaf found in the Merkle Path".to_string(),
                        )
                    })?
            }
        };

        // A named txid is a request to prove that transaction's inclusion, so
        // its own path's steps are checked; an unnamed fold (combine, a plain
        // root) does not prove a given transaction and leaves the check off.
        let check_steps = txid_given;
        let index = self.index_of(txid)?;
        match pairs {
            Some(pairs) => RootWalker::with_pairs(&self.path, pairs),
            None => RootWalker::new(&self.path),
        }
        .root_from(txid, index, check_steps)
    }

    /// Combines this `MerklePath` with another to create a compound proof.
    ///
    /// Both paths must have the same block height and compute to the same root.
    ///
    /// The answer is the same in both orders (#1863), by the rule of
    /// [`combine_many`](Self::combine_many). A node both paths hold at one
    /// offset is held once, a [`MerkleNode::Txid`] where either flags it. A
    /// duplicate marker at an odd offset and the bytes of the node on its left
    /// are one node, the padding of an odd level (where neither path has that left
    /// node, the bytes are its own where they climb to the root): the marker is kept (on level 0
    /// where a path flags the transaction on its left beside it, or flags those
    /// bytes), and on level 0 a flag on those bytes goes to the left node, where the
    /// transaction stands. Any other difference is a disagreement. A union that
    /// flags no transaction proves none, and is answered as it is.
    ///
    /// The result is trimmed as [`trim`](Self::trim) trims, and holds each node
    /// above level 0 that a transaction's climb or a kept marker reads and that
    /// neither path holds, where the paths give the nodes below it instead: two true
    /// proofs of one block combine, save where one holds a marker that no climb
    /// reads and nothing in either path proves the other's bytes there. A path
    /// combined with itself is itself.
    ///
    /// # Arguments
    ///
    /// * `other` - Another `MerklePath` to combine with this one
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` for paths of different block heights, for one
    /// whose root does not compute, for different roots, for paths that
    /// disagree at an offset of one level (`Cannot combine paths that disagree
    /// at an offset`), and for a union that would not prove every transaction
    /// it flags: one in which a level-0 hash does not climb to the paths' root
    /// (`Cannot combine paths into one that does not climb to their root`), or
    /// whose climb [`compute_root`](Self::compute_root) refuses, in that
    /// refusal's words. A refused call leaves this path as it was.
    pub fn combine(&mut self, other: &Self) -> Result<()> {
        if self.block_height != other.block_height {
            return Err(crate::Error::MerklePathError(
                "Cannot combine paths with different block heights".to_string(),
            ));
        }

        let root1 = self.compute_root(None)?;
        let root2 = other.compute_root(None)?;
        if root1 != root2 {
            return Err(crate::Error::MerklePathError(
                "Cannot combine paths with different roots".to_string(),
            ));
        }
        self.combine_verified(other, root1)
    }

    /// The merge of [`combine`](Self::combine) once its other checks hold (the
    /// same block height, each path computing `root`): `Beef::merge_bump`
    /// computes both roots itself and calls this.
    ///
    /// # Errors
    ///
    /// Paths that disagree at an offset, or whose union flags a transaction
    /// and does not climb to `root`; this path is then as it was.
    pub(crate) fn combine_verified(&mut self, other: &Self, root: MerkleHash) -> Result<()> {
        *self = super::merkle_path_batch::united_pair(self, other, root)?;
        Ok(())
    }

    /// Removes all internal nodes that are not required by level zero txid nodes.
    ///
    /// After trimming, all levels are sorted by increasing offset.
    ///
    /// Linear in the node count: each level is indexed by offset once (a set),
    /// so the level-0 peer lookup and the higher-level drop test are O(1), where
    /// each was a linear scan (`drop_offsets.contains` over a `Vec`, a `find`
    /// per non-txid leaf) and the whole walk quadratic in the compound's leaf
    /// count. The nodes kept and dropped, and the sort, are those of the scan it
    /// replaces, so the written bytes do not change (pinned by the recorded
    /// cells of `merkle_path_603_tests.rs` and the `combine_many_verified` differential).
    pub fn trim(&mut self) {
        // Sort all levels first
        for level in &mut self.path {
            level.sort_by_key(|l| l.offset);
        }

        // The parents that level-0 txid nodes make computable, and the non-txid
        // level-0 nodes whose peer is also non-txid (a pair #649 drops).
        let mut computed_offsets: SeededHashSet<u64> = SeededHashSet::default();
        let mut drop_offsets: SeededHashSet<u64> = SeededHashSet::default();
        {
            let level0 = self.level0();
            // The txid flag of the first leaf at each offset, the leaf the
            // scan's `find` read where a hand-built level holds two.
            let mut first_txid: SeededHashMap<u64, bool> =
                SeededHashMap::with_capacity_and_hasher(level0.len(), SeededState::default());
            for l in level0 {
                first_txid.entry(l.offset).or_insert_with(|| l.is_txid());
            }
            for leaf in level0 {
                if leaf.is_txid() {
                    computed_offsets.insert(leaf.offset >> 1);
                } else {
                    let is_odd = leaf.offset % 2 == 1;
                    let peer_offset = if is_odd {
                        leaf.offset - 1
                    } else {
                        leaf.offset + 1
                    };
                    if first_txid.get(&peer_offset) == Some(&false) {
                        drop_offsets.insert(peer_offset);
                    }
                }
            }
        }

        // Remove non-txid pairs from level 0, if there is one (#649)
        if let Some(level0) = self.path.first_mut() {
            level0.retain(|l| !drop_offsets.contains(&l.offset));
        }

        // Process higher levels: a node computable from the level below is
        // dropped, its parent computable in turn.
        for level in self.path.iter_mut().skip(1) {
            drop_offsets = computed_offsets;
            computed_offsets = drop_offsets.iter().map(|o| o >> 1).collect();

            level.retain(|l| !drop_offsets.contains(&l.offset));
        }
    }

    /// Returns true if level 0 holds `txid`'s 32 bytes, as a flagged
    /// transaction id or as a sibling hash.
    #[must_use]
    pub fn contains(&self, txid: Txid) -> bool {
        self.level0().iter().any(|leaf| leaf.holds(txid))
    }

    /// Returns true if this path contains the given txid, and marks the
    /// matching leaf as a transaction id ([`MerkleNode::Txid`]). This is used
    /// during BEEF merging to both check containment and ensure the leaf is
    /// properly flagged for subsequent validation. Matches the TS SDK's
    /// pattern where `tryToValidateBumpIndex` sets `node.txid = true` after
    /// finding a match.
    pub fn contains_and_mark(&mut self, txid: Txid) -> bool {
        for leaf in self.path.iter_mut().take(1).flatten() {
            if leaf.holds(txid) {
                leaf.node = MerkleNode::Txid(txid);
                return true;
            }
        }
        false
    }

    /// Returns the transaction ids level 0 flags, in leaf order.
    pub fn txids(&self) -> Vec<Txid> {
        self.level0()
            .iter()
            .filter_map(MerklePathLeaf::txid)
            .collect()
    }
}

#[cfg(test)]
#[path = "merkle_path_unit_tests.rs"]
mod unit_tests;

#[cfg(test)]
use super::merkle_path_walk;

#[cfg(test)]
#[path = "merkle_path_linear_tests.rs"]
pub(super) mod linear_unit_tests;

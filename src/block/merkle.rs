//! List roots: bitcoin-sv@6504a3af `src/consensus/merkle.cpp:247-282,312-319`,
//! through bsv-script-lean@50d437b `lean/BsvChain/Merkle.lean:19-52` (#63, #65).

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{sha256d, Hash32};

/// A list root and the equal-sibling indication.
/// ```
/// let result = bsv_rs::block::merkle_root(&[]);
/// assert_eq!(result.root, [0; 32]);
/// assert!(!result.mutated);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleRoot {
    /// Root digest in internal order.
    pub root: Hash32,
    /// True when actual siblings were equal at any level.
    pub mutated: bool,
}

/// Double SHA-256 of two internal-order hashes concatenated left to right.
/// ```
/// use bsv_rs::{block::merkle_parent, primitives::sha256d};
/// assert_eq!(merkle_parent(&[0; 32], &[0; 32]), sha256d(&[0; 64]));
/// ```
#[must_use]
pub fn merkle_parent(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(left);
    bytes[32..].copy_from_slice(right);
    sha256d(&bytes)
}

/// Compute a block-order list root using one O(n) working buffer.
///
/// Empty gives zero; one leaf gives itself. Odd padding does not set `mutated`.
/// A caller accepting a transaction list must refuse a mutated result:
/// bitcoin-sv@6504a3af `src/consensus/merkle.cpp:18-50` (CVE-2012-2459).
/// ```
/// use bsv_rs::block::merkle_root;
/// assert_eq!(merkle_root(&[[1; 32]]).root, [1; 32]);
/// assert!(merkle_root(&[[1; 32], [1; 32]]).mutated);
/// ```
#[must_use]
pub fn merkle_root(leaves: &[Hash32]) -> MerkleRoot {
    reduce(leaves.to_vec())
}

fn reduce(mut level: Vec<Hash32>) -> MerkleRoot {
    let mut mutated = false;
    while level.len() > 1 {
        mutated |= to_parents(&mut level);
    }
    MerkleRoot {
        root: level.first().copied().unwrap_or([0; 32]),
        mutated,
    }
}

/// Replaces a level's nodes by their parents, an odd last node paired with itself, and answers
/// whether two siblings of the level were equal; that padding is no such pair.
pub(crate) fn to_parents(level: &mut Vec<Hash32>) -> bool {
    let mut mutated = false;
    // The parent of the pair at `2 * i` is written at `i`, a position at
    // or below the pair's, so no pair is overwritten before it is read.
    let mut i = 0;
    while let Some(&left) = level.get(2 * i) {
        let right = level.get(2 * i + 1).copied();
        mutated |= right == Some(left);
        let parent = merkle_parent(&left, &right.unwrap_or(left));
        if let Some(slot) = level.get_mut(i) {
            *slot = parent;
        }
        i += 1;
    }
    level.truncate(i);
    mutated
}

/// The root and the mutation flag of a list given one leaf at a time: what [`merkle_root`]
/// answers for the same leaves, asked at any point, without the list in memory.
///
/// It holds one hash for each whole subtree not yet paired, at most one a level: 17 hashes at
/// most for 100,000 leaves, 64 for any list. The rule is SV Node's
/// (bitcoin-sv@6504a3af `src/consensus/merkle.cpp:247-282`), and a caller accepting a
/// transaction list refuses a mutated result, as [`merkle_root`] says.
/// ```
/// use bsv_rs::block::{merkle_root, MerkleRootBuilder};
/// let leaves = [[1; 32], [2; 32], [3; 32]];
/// let mut builder = MerkleRootBuilder::new();
/// assert_eq!(builder.root(), merkle_root(&[]));
/// for (i, leaf) in leaves.iter().enumerate() {
///     builder.push(*leaf);
///     assert_eq!(builder.root(), merkle_root(&leaves[..=i]));
/// }
/// assert_eq!(builder.len(), 3);
/// ```
#[derive(Debug, Clone, Default)]
pub struct MerkleRootBuilder {
    /// The roots of the whole subtrees, the leftmost and highest first: one for each set bit of
    /// `len`, at that bit's level.
    whole: Vec<Hash32>,
    len: u64,
    mutated: bool,
}

impl MerkleRootBuilder {
    /// A builder that holds no leaf.
    /// ```
    /// assert!(bsv_rs::block::MerkleRootBuilder::new().is_empty());
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the list's next leaf, in block order and internal byte order.
    /// ```
    /// let mut builder = bsv_rs::block::MerkleRootBuilder::new();
    /// builder.push([7; 32]);
    /// assert_eq!(builder.root().root, [7; 32]);
    /// ```
    pub fn push(&mut self, leaf: Hash32) {
        let mut node = leaf;
        // Each low set bit of the count is a whole subtree waiting for the one this leaf ends:
        // the carry of the node's counter (`merkle.cpp:263-267`, `src/binary_counter.h:49-60`),
        // each pair of equal siblings a mutation (`merkle.cpp:210-213`).
        for _ in 0..self.len.trailing_ones() {
            if let Some(left) = self.whole.pop() {
                self.mutated |= left == node;
                node = merkle_parent(&left, &node);
            }
        }
        self.whole.push(node);
        // 2^64 leaves are never pushed
        self.len = self.len.saturating_add(1);
    }

    /// How many leaves were pushed.
    /// ```
    /// let mut builder = bsv_rs::block::MerkleRootBuilder::new();
    /// builder.push([7; 32]);
    /// assert_eq!(builder.len(), 1);
    /// ```
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether no leaf was pushed.
    /// ```
    /// assert!(bsv_rs::block::MerkleRootBuilder::new().is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The root and the mutation flag of the leaves pushed so far; more may follow.
    ///
    /// No leaf gives zero and one leaf itself (`merkle.cpp:249-255`).
    /// ```
    /// use bsv_rs::block::{merkle_parent, MerkleRootBuilder};
    /// let mut builder = MerkleRootBuilder::new();
    /// builder.push([1; 32]);
    /// builder.push([1; 32]);
    /// assert_eq!(builder.root().root, merkle_parent(&[1; 32], &[1; 32]));
    /// assert!(builder.root().mutated);
    /// ```
    #[must_use]
    pub fn root(&self) -> MerkleRoot {
        let mut mutated = self.mutated;
        let mut whole = self.whole.iter().rev();
        let mut root = whole.next().copied().unwrap_or([0; 32]);
        let mut level = self.len.trailing_zeros();
        // the subtrees left of the lowest one
        let mut rest = self.len & self.len.wrapping_sub(1);
        for left in whole {
            // The right side is lifted to its left sibling's level, hashed with itself, which is
            // no mutation (`merkle.cpp:215-222,239-244,269-270`), and the two are combined. They
            // are equal only where the left holds an equal pair of its own, flagged as it was
            // pushed; the node's `combine` reads the flag here too.
            root = lift(root, rest.trailing_zeros().saturating_sub(level));
            level = rest.trailing_zeros() + 1;
            rest &= rest.wrapping_sub(1);
            mutated |= *left == root;
            root = merkle_parent(left, &root);
        }
        MerkleRoot { root, mutated }
    }
}

/// `node` hashed with itself `levels` times.
fn lift(node: Hash32, levels: u32) -> Hash32 {
    (0..levels).fold(node, |node, _| merkle_parent(&node, &node))
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::block::SubtreeError;
/// Why [`merkle_root_of_subtrees`] refused a list: the root of such subtrees is not the root of
/// their leaves in one list, or a subtree has none.
/// ```
/// use bsv_rs::block::{merkle_root, merkle_root_of_subtrees, SubtreeError};
/// let three = merkle_root(&[[1; 32], [2; 32], [3; 32]]);
/// assert_eq!(
///     merkle_root_of_subtrees(&[(three, 3), (three, 3)]),
///     Err(SubtreeError::NotPowerOfTwo { leaves: 3 })
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SubtreeError {
    /// A subtree of no leaves.
    #[error("subtree {index} has no leaves")]
    Empty {
        /// The subtree's place in the list.
        index: usize,
    },
    /// The first of several subtrees has a number of leaves that is no power of two.
    #[error("the first of several subtrees has {leaves} leaves, not a power of two")]
    NotPowerOfTwo {
        /// The first subtree's leaves.
        leaves: u64,
    },
    /// A subtree before the last has another number of leaves than the first, or the last has
    /// more.
    #[error("subtree {index} has {leaves} leaves where the first has {first}")]
    UnlikeTheFirst {
        /// The subtree's place in the list.
        index: usize,
        /// Its leaves.
        leaves: u64,
        /// The first subtree's leaves.
        first: u64,
    },
}
}

/// The root and the mutation flag of a list cut into subtrees, from each subtree's own (what
/// [`merkle_root`] or a [`MerkleRootBuilder`] answers for its leaves) and its number of leaves,
/// in list order.
///
/// It is what [`merkle_root`] answers for the whole list. That holds when every subtree but the
/// last has the same power-of-two number of leaves and the last has no more, and any other list
/// is refused. A smaller last subtree is lifted to the height of the others by hashing it with
/// itself, as SV Node lifts the right side (bitcoin-sv@6504a3af
/// `src/consensus/merkle.cpp:215-222,239-244`), which is no mutation. One subtree, of any
/// number of leaves, is the whole list and is not lifted; no subtree is the empty list.
///
/// The flag is set when a subtree's own is, or when two sibling subtrees, or two nodes above
/// them, are equal. A root is taken as given: nothing here checks that it is its leaves'.
/// ```
/// use bsv_rs::block::{merkle_root, merkle_root_of_subtrees};
/// let leaves = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
/// let subtrees = [
///     (merkle_root(&leaves[..4]), 4),
///     (merkle_root(&leaves[4..]), 1),
/// ];
/// assert_eq!(merkle_root_of_subtrees(&subtrees)?, merkle_root(&leaves));
/// # Ok::<(), bsv_rs::block::SubtreeError>(())
/// ```
///
/// # Errors
///
/// For the first subtree in list order at fault: `SubtreeError::Empty` when it has no leaves,
/// `SubtreeError::NotPowerOfTwo` when it is the first of several and its number of leaves is no
/// power of two, and `SubtreeError::UnlikeTheFirst` when it is not the last and has another
/// number of leaves than the first, or is the last and has more.
pub fn merkle_root_of_subtrees(subtrees: &[(MerkleRoot, u64)]) -> Result<MerkleRoot, SubtreeError> {
    let first = subtrees.first().map_or(0, |&(_, leaves)| leaves);
    let last = subtrees.len().saturating_sub(1);
    let mut mutated = false;
    let mut roots = MerkleRootBuilder::new();
    // a first subtree of no leaves is refused as empty, below
    if last > 0 && first != 0 && !first.is_power_of_two() {
        return Err(SubtreeError::NotPowerOfTwo { leaves: first });
    }
    for (index, &(subtree, leaves)) in subtrees.iter().enumerate() {
        if leaves == 0 {
            return Err(SubtreeError::Empty { index });
        }
        if leaves > first || (leaves < first && index < last) {
            return Err(SubtreeError::UnlikeTheFirst {
                index,
                leaves,
                first,
            });
        }
        mutated |= subtree.mutated;
        // Only a smaller last subtree has levels to climb: a tree of `n` leaves is as high as
        // the least power of two not below `n`.
        let levels = if leaves < first {
            first.trailing_zeros() - leaves.next_power_of_two().trailing_zeros()
        } else {
            0
        };
        roots.push(lift(subtree.root, levels));
    }
    let above = roots.root();
    Ok(MerkleRoot {
        root: above.root,
        mutated: mutated || above.mutated,
    })
}

/// Hash the transactions in block order, then compute their root and mutation flag.
/// ```
/// use bsv_rs::block::block_merkle_root;
/// assert_eq!(block_merkle_root(&[]).root, [0; 32]);
/// ```
#[cfg(feature = "transaction")]
pub fn block_merkle_root(txs: &[crate::transaction::Transaction]) -> MerkleRoot {
    reduce(
        txs.iter()
            .map(crate::transaction::Transaction::hash)
            .collect(),
    )
}

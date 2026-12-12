//! A merkle path's leaf as a value (#843): [`MerklePathLeaf`] holds an offset
//! and one [`MerkleNode`], and a node above the transactions, the root
//! included, is a [`MerkleHash`], a type of its own beside
//! [`Txid`].
//!
//! Until this change a leaf held `hash: Option<String>`, `txid: bool` and
//! `duplicate: bool`, so a caller could spell states a BUMP's bytes cannot
//! carry: a leaf that is neither a duplicate nor holds a hash, a hash that is
//! not 64 hex digits, a duplicate that carries a hash, a duplicate flagged as
//! a transaction id. The writers refused each (#817). None can be built now:
//! a leaf is exactly one of the three forms the flag byte writes (`00` a
//! hash, `01` a duplicate, `02` a transaction id).
//!
//! The two 32-byte types do not convert into each other by `From`: a root
//! handed to a door that wants a transaction id, or the reverse, does not
//! compile. Where the bytes of one are meant as the other (a block's
//! neighbouring transaction held as a sibling hash), the byte doors say so:
//! `MerkleHash::from_wire_bytes(*txid.as_wire_bytes())`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;
use std::str::FromStr;

use super::Txid;
use crate::{Error, Result};

/// The refusal of a text that is not 64 hex digits; the text is not echoed.
fn not_a_merkle_hash() -> Error {
    Error::MerklePathError("A merkle hash must be 64 hexadecimal digits.".to_string())
}

/// A node of a block's merkle tree: an interior node, the root, or a level-0
/// sibling held as a hash. 32 bytes, held in wire order (the order a BUMP
/// writes); the display text is those bytes reversed, as a block header's
/// merkle root is shown.
///
/// # Example
///
/// ```
/// use bsv_rs::transaction::{MerkleHash, MerklePath, MerklePathLeaf, Txid};
///
/// let text = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
/// let hash = MerkleHash::from_hex(text).unwrap();
/// assert_eq!(hash.to_string(), text);
/// assert_eq!(hash, *text);
/// // Upper case names the same hash; anything but 64 hex digits is refused.
/// assert_eq!(text.to_uppercase().parse::<MerkleHash>().unwrap(), hash);
/// assert!(MerkleHash::from_hex("abcd").is_err());
///
/// // A block of one transaction: the root is that transaction's id, as a
/// // `MerkleHash`, and the tracker's door takes its text.
/// let txid = Txid::from_hex(text).unwrap();
/// let path = MerklePath::from_coinbase_txid(txid, 100);
/// let root: MerkleHash = path.compute_root(Some(txid)).unwrap();
/// assert_eq!(root.to_string(), text);
/// assert_eq!(path.path[0][0], MerklePathLeaf::new_txid(0, txid));
/// ```
///
/// A root is not a transaction id, and a transaction id is not a hash (#843):
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::{MerklePath, Txid};
/// fn root_as_txid(path: &MerklePath, txid: Txid) -> bool {
///     let root = path.compute_root(Some(txid)).unwrap();
///     path.contains(root)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::{MerklePathLeaf, Txid};
/// fn txid_as_hash(txid: Txid) -> MerklePathLeaf {
///     MerklePathLeaf::new(0, txid)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::{MerkleHash, TransactionInput};
/// fn root_as_outpoint(root: MerkleHash) -> TransactionInput {
///     TransactionInput::new(root, 0)
/// }
/// ```
///
/// ```compile_fail,E0277
/// use bsv_rs::transaction::{MerkleHash, Txid};
/// fn no_conversion(txid: Txid) -> MerkleHash {
///     txid.into()
/// }
/// ```
///
/// The text doors are gone (#843): a text is parsed where it enters.
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::MerklePath;
/// fn text_door(path: &MerklePath) -> bool {
///     path.contains("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16")
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::MerklePath;
/// fn text_door(path: &mut MerklePath, txid: &str) -> bool {
///     path.contains_and_mark(txid)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::MerklePath;
/// fn text_door(path: &MerklePath, txid: &str) -> String {
///     path.compute_root(Some(txid)).unwrap().to_string()
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::{MerklePath, Txid};
/// fn text_answer(path: &MerklePath, txid: Txid) -> String {
///     path.compute_root(Some(txid)).unwrap()
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::MerklePath;
/// fn text_door(txid: &str) -> MerklePath {
///     MerklePath::from_coinbase_txid(txid, 1)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::MerklePath;
/// fn text_answer(path: &MerklePath) -> Vec<String> {
///     path.txids()
/// }
/// ```
///
/// ```compile_fail,E0308
/// use bsv_rs::transaction::{ChainTracker, MerklePath};
/// async fn text_door(path: &MerklePath, tracker: &dyn ChainTracker) -> bool {
///     path.verify("f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16", tracker)
///         .await
///         .unwrap()
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MerkleHash([u8; 32]);

impl MerkleHash {
    /// Reads a hash from its display text: exactly 64 hex digits, either
    /// case, nothing trimmed.
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError("A merkle hash must be 64 hexadecimal
    /// digits.")` for any other text; the text is not echoed.
    pub fn from_hex(text: &str) -> Result<Self> {
        // One reading of 64 hex digits for both 32-byte types.
        Txid::from_hex(text)
            .map(Self::of_txid)
            .map_err(|_| not_a_merkle_hash())
    }

    /// The hash whose wire-order bytes are `bytes` (a BUMP's 32 bytes as
    /// written, a block header's merkle root as serialized).
    #[must_use]
    pub const fn from_wire_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The bytes in wire order.
    #[must_use]
    pub const fn as_wire_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The hash whose display-order bytes are `bytes` (the decoded hex text).
    #[must_use]
    pub fn from_display_bytes(mut bytes: [u8; 32]) -> Self {
        bytes.reverse();
        Self(bytes)
    }

    /// The bytes in display order (the hex text, decoded).
    #[must_use]
    pub fn to_display_bytes(&self) -> [u8; 32] {
        let mut bytes = self.0;
        bytes.reverse();
        bytes
    }

    /// A transaction id's bytes as a tree node: where a walk starts, and the
    /// root of a block of one transaction.
    pub(crate) const fn of_txid(txid: Txid) -> Self {
        Self(*txid.as_wire_bytes())
    }

    /// These bytes as a transaction id: a level-0 hash a door marks as the
    /// transaction it was asked for.
    pub(crate) const fn as_txid(self) -> Txid {
        Txid::from_wire_bytes(self.0)
    }
}

/// The display text: 64 lower-case hex digits.
impl fmt::Display for MerkleHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0.iter().rev() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for MerkleHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MerkleHash({self})")
    }
}

impl FromStr for MerkleHash {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::from_hex(text)
    }
}

/// A `MerkleHash` against its display text, either case: `root == "f418.."`.
/// A text compare is no type check: `root == txid.to_string()` compiles;
/// compare a `Txid` through `MerkleHash::from_wire_bytes(*txid.as_wire_bytes())`
/// where that is meant.
impl PartialEq<str> for MerkleHash {
    fn eq(&self, text: &str) -> bool {
        Self::from_hex(text).is_ok_and(|other| other == *self)
    }
}

impl PartialEq<&str> for MerkleHash {
    fn eq(&self, text: &&str) -> bool {
        *self == **text
    }
}

impl PartialEq<String> for MerkleHash {
    fn eq(&self, text: &String) -> bool {
        *self == **text
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::MerkleNode;
/// What a merkle path holds at one offset of one level: the three forms a
/// BUMP's flag byte writes (BRC-74), and no other.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MerkleNode {
    /// A transaction id the path proves (flag `02`). The type does not
    /// hold it to level 0: a reader takes the flag at any level, and the
    /// doors that ask for a txid read level 0 alone.
    Txid(Txid),
    /// A sibling or an interior node (flag `00`).
    Hash(MerkleHash),
    /// The node is its sibling's copy (flag `01`): no bytes follow.
    Duplicate,
}
}

impl MerkleNode {
    /// The node's 32 bytes as a tree node, none for a duplicate.
    #[must_use]
    pub fn hash(&self) -> Option<MerkleHash> {
        match self {
            Self::Txid(txid) => Some(MerkleHash::of_txid(*txid)),
            Self::Hash(hash) => Some(*hash),
            Self::Duplicate => None,
        }
    }
}

/// A leaf node in the Merkle path tree: an offset in its level and the one
/// node held there.
///
/// ```
/// use bsv_rs::transaction::{MerkleHash, MerkleNode, MerklePathLeaf, Txid};
///
/// let text = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
/// let leaf = MerklePathLeaf::new_txid(4, Txid::from_hex(text).unwrap());
/// assert_eq!(leaf.offset, 4);
/// assert!(leaf.is_txid() && !leaf.is_duplicate());
/// assert_eq!(leaf.hash(), Some(MerkleHash::from_hex(text).unwrap()));
/// assert_eq!(leaf.txid().unwrap(), *text);
///
/// let sibling = MerklePathLeaf::new(5, MerkleHash::from_hex(text).unwrap());
/// assert!(matches!(sibling.node, MerkleNode::Hash(_)));
/// assert_eq!(sibling.txid(), None);
///
/// let copy = MerklePathLeaf::new_duplicate(5);
/// assert_eq!(copy.node, MerkleNode::Duplicate);
/// assert_eq!(copy.hash(), None);
/// ```
///
/// The three fields a leaf held until #843 are gone, with every state they
/// spelled that a BUMP cannot carry:
///
/// ```compile_fail,E0560
/// use bsv_rs::transaction::MerklePathLeaf;
/// let _ = MerklePathLeaf { offset: 0, hash: None, txid: true, duplicate: true };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePathLeaf {
    /// The offset position in this level of the tree.
    pub offset: u64,
    /// What the path holds at this position.
    pub node: MerkleNode,
}

impl MerklePathLeaf {
    /// A sibling or interior node at `offset`.
    #[must_use]
    pub fn new(offset: u64, hash: MerkleHash) -> Self {
        Self {
            offset,
            node: MerkleNode::Hash(hash),
        }
    }

    /// A transaction id the path proves, at `offset` of level 0.
    #[must_use]
    pub fn new_txid(offset: u64, txid: Txid) -> Self {
        Self {
            offset,
            node: MerkleNode::Txid(txid),
        }
    }

    /// A node that is its sibling's copy.
    #[must_use]
    pub fn new_duplicate(offset: u64) -> Self {
        Self {
            offset,
            node: MerkleNode::Duplicate,
        }
    }

    /// The leaf's 32 bytes as a tree node, none for a duplicate.
    #[must_use]
    pub fn hash(&self) -> Option<MerkleHash> {
        self.node.hash()
    }

    /// The transaction id of a leaf flagged as one, none for a sibling hash
    /// or a duplicate.
    #[must_use]
    pub fn txid(&self) -> Option<Txid> {
        match self.node {
            MerkleNode::Txid(txid) => Some(txid),
            MerkleNode::Hash(_) | MerkleNode::Duplicate => None,
        }
    }

    /// Whether the leaf is flagged as a transaction id the path proves.
    #[must_use]
    pub fn is_txid(&self) -> bool {
        matches!(self.node, MerkleNode::Txid(_))
    }

    /// Whether the leaf is its sibling's copy.
    #[must_use]
    pub fn is_duplicate(&self) -> bool {
        matches!(self.node, MerkleNode::Duplicate)
    }

    /// Whether the leaf's bytes are `txid`'s, flagged or not: how every
    /// level-0 lookup reads a leaf.
    pub(crate) fn holds(&self, txid: Txid) -> bool {
        self.hash() == Some(MerkleHash::of_txid(txid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";

    #[test]
    fn a_merkle_hash_reads_exactly_64_hex_digits_of_either_case_843() {
        let hash = MerkleHash::from_hex(TEXT).unwrap();
        assert_eq!(hash.to_string(), TEXT);
        assert_eq!(format!("{hash:?}"), format!("MerkleHash({TEXT})"));
        assert_eq!(MerkleHash::from_hex(&TEXT.to_uppercase()).unwrap(), hash);
        assert_eq!(hash.as_wire_bytes()[0], 0x16);
        assert_eq!(hash.to_display_bytes()[0], 0xf4);
        assert_eq!(
            MerkleHash::from_display_bytes(hash.to_display_bytes()),
            hash
        );
        assert_eq!(MerkleHash::from_wire_bytes(*hash.as_wire_bytes()), hash);
        for bad in [
            "",
            "abcd",
            &TEXT[1..],
            &format!("{TEXT}00"),
            &format!(" {}", &TEXT[1..]),
        ] {
            let refused = MerkleHash::from_hex(bad).unwrap_err();
            assert_eq!(
                refused,
                Error::MerklePathError("A merkle hash must be 64 hexadecimal digits.".into()),
                "{bad:?}"
            );
        }
        let non_hex = format!("zz{}", &TEXT[2..]);
        assert!(MerkleHash::from_hex(&non_hex).is_err());
        let owned: String = TEXT.to_string();
        assert!(hash == *TEXT && hash == TEXT && hash == owned);
        assert!(hash != "abcd");
        let short: String = "abcd".to_string();
        assert!(hash != short);
    }

    #[test]
    fn a_leaf_is_one_of_the_three_forms_a_flag_byte_writes_843() {
        let txid = Txid::from_hex(TEXT).unwrap();
        let hash = MerkleHash::from_hex(TEXT).unwrap();
        let flagged = MerklePathLeaf::new_txid(0, txid);
        let sibling = MerklePathLeaf::new(1, hash);
        let copy = MerklePathLeaf::new_duplicate(1);
        assert_eq!(flagged.node, MerkleNode::Txid(txid));
        assert_eq!(sibling.node, MerkleNode::Hash(hash));
        assert_eq!(copy.node, MerkleNode::Duplicate);
        assert_eq!(flagged.hash(), Some(hash));
        assert_eq!(sibling.hash(), Some(hash));
        assert_eq!(copy.hash(), None);
        assert_eq!(
            (flagged.txid(), sibling.txid(), copy.txid()),
            (Some(txid), None, None)
        );
        assert!(flagged.is_txid() && !sibling.is_txid() && !copy.is_txid());
        assert!(copy.is_duplicate() && !flagged.is_duplicate() && !sibling.is_duplicate());
        // A flagged leaf and a sibling of the same bytes are two leaves.
        assert_ne!(flagged.node, sibling.node);
        assert!(flagged.holds(txid) && sibling.holds(txid) && !copy.holds(txid));
    }
}

//! The cached walk from a level-0 leaf to the root, the reference's
//! `computeRootCached` (`ts-stack@edf6e03` `MerklePath.ts:335-366`), and
//! `hash_pair`: the walk the constructors' root check and `compute_root`
//! share, moved out of `merkle_path.rs` unchanged (#93 P0).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::merkle_path::offset_at_height;
use super::{MerkleHash, MerklePathLeaf, Txid};
use crate::primitives::{SeededHashMap, SeededState};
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
    /// level short enough to scan (a scan finds the same first leaf). Empty,
    /// so no allocation, when every level is short enough to scan (#93).
    index: Vec<Option<SeededHashMap<u64, usize>>>,
    /// Every sibling found or computed, keyed by (height, offset).
    nodes: SeededHashMap<(usize, u64), std::result::Result<Node, String>>,
    /// The working hash a finished walk carried through (height, offset).
    walked: SeededHashMap<(usize, u64), MerkleHash>,
    /// The root of the first finished walk.
    root: Option<MerkleHash>,
    /// Whether walks meet: false for a single `compute_root`.
    shared: bool,
    /// The pairs hashed by the earlier walks of one verification, or none.
    pairs: Option<&'a mut PairMemo>,
}

/// The levels [`PairMemo`] holds a pair for: a block of up to 2^32
/// transactions. A pair hashed above them is hashed every time.
const MEMO_LEVELS: usize = 32;

/// A pair of nodes and their parent.
type Pair = (MerkleHash, MerkleHash, MerkleHash);

/// The last pair of nodes hashed at each level in one verification (#93),
/// with its parent: a walk that meets the same two nodes at that level, in
/// this proof or the next, takes the parent and does not hash again. A parent
/// is a function of its two nodes alone and both are compared, so a proof
/// walked with the memo computes the root, the refusal and the step reading
/// it computes alone; no node is trusted for its place, and a proof whose
/// nodes differ from the last one's hashes its own. Proofs of one block in
/// offset order share every node above the level where their offsets part,
/// so each such node is hashed once. It holds one pair a level and no heap:
/// 32 levels of 96 bytes, whatever the input.
#[derive(Default)]
pub(super) struct PairMemo([Option<Pair>; MEMO_LEVELS]);

impl PairMemo {
    /// The parent of `left` and `right`, two nodes at `level`: the held one
    /// where the level's last pair is these two nodes, else hashed and held.
    fn parent(&mut self, level: usize, left: MerkleHash, right: MerkleHash) -> MerkleHash {
        let Some(slot) = self.0.get_mut(level) else {
            return hash_pair(left, right);
        };
        if let Some((l, r, parent)) = slot {
            if *l == left && *r == right {
                return *parent;
            }
        }
        let parent = hash_pair(left, right);
        *slot = Some((left, right, parent));
        parent
    }
}

impl<'a> RootWalker<'a> {
    pub(super) fn new(path: &'a [Vec<MerklePathLeaf>]) -> Self {
        // A path of short levels only (one transaction's proof: two leaves at
        // the bottom, one at each level above) has nothing to index, and a
        // level the index does not hold is scanned as a `None` one is.
        if path.iter().all(|level| level.len() <= SCAN_MAX) {
            return Self::with_index(path, Vec::new());
        }
        let index = path
            .iter()
            .map(|level| {
                if level.len() <= SCAN_MAX {
                    return None;
                }
                let mut at =
                    SeededHashMap::with_capacity_and_hasher(level.len(), SeededState::default());
                for (i, leaf) in level.iter().enumerate() {
                    at.entry(leaf.offset).or_insert(i);
                }
                Some(at)
            })
            .collect();
        Self::with_index(path, index)
    }

    fn with_index(
        path: &'a [Vec<MerklePathLeaf>],
        index: Vec<Option<SeededHashMap<u64, usize>>>,
    ) -> Self {
        Self {
            path,
            index,
            nodes: SeededHashMap::default(),
            walked: SeededHashMap::default(),
            root: None,
            shared: false,
            pairs: None,
        }
    }

    /// A walker that hashes through `pairs`, the memo of one verification.
    pub(super) fn with_pairs(path: &'a [Vec<MerklePathLeaf>], pairs: &'a mut PairMemo) -> Self {
        Self {
            pairs: Some(pairs),
            ..Self::new(path)
        }
    }

    /// The parent of two nodes at `level`: through the memo when the walker
    /// holds one.
    fn parent(&mut self, level: usize, left: MerkleHash, right: MerkleHash) -> MerkleHash {
        match self.pairs.as_deref_mut() {
            Some(pairs) => pairs.parent(level, left, right),
            None => hash_pair(left, right),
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
    ///
    /// When `check_steps` is set, the fold is proving a named transaction's own
    /// path, and each step's two nodes, read in the order hashed, are refused
    /// when they decode as a transaction (see [`pair_decodes_as_transaction`]):
    /// a step that so decodes is not a step a block's tree produces for that
    /// transaction. The structural root check of the constructors, which folds
    /// every level-0 leaf, leaves it unset: there the pairs off a given
    /// transaction's own path are pairs the tree gives, hashed plainly.
    pub(super) fn root_from(
        &mut self,
        txid: Txid,
        index: u64,
        check_steps: bool,
    ) -> Result<MerkleHash> {
        let mut working_hash = MerkleHash::of_txid(txid);

        // A block with one transaction has its lone leaf at offset 0.
        // Match the BEEF reader and the reference since @bsv/sdk 4.0.0
        // (ts-stack@57c5f130 MerklePath.ts:22-27; the pin edf6e03 did not).
        if matches!(self.path, [only] if only.len() == 1) {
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

            let (left, right) = step_pair(self.sibling(height, node)?, node.1 ^ 1, working_hash);
            check_step(check_steps, left, right)?;
            working_hash = self.parent(height, left, right);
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

    /// The node beside `node` at `height`, found or computed: `None` where it
    /// is a duplicate of the working hash.
    pub(super) fn sibling(
        &mut self,
        height: usize,
        node: (usize, u64),
    ) -> Result<Option<MerkleHash>> {
        self.find_or_compute(height, node.1 ^ 1)
            .map_err(crate::Error::MerklePathError)
    }

    /// Finds the node at `height` and `offset`, or computes it from the level
    /// below, once.
    fn find_or_compute(&mut self, height: usize, offset: u64) -> std::result::Result<Node, String> {
        // Try to find existing leaf
        let level = self.path.get(height).map_or(&[][..], Vec::as_slice);
        // Every arm named, no catch-all: an arm taken away does not compile.
        let stored = match self.index.get(height) {
            Some(Some(at)) => at.get(&offset).copied(),
            Some(None) | None => level.iter().position(|l| l.offset == offset),
        };
        if let Some(leaf) = stored.and_then(|i| level.get(i)) {
            return Ok(leaf.hash());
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
            return Err(format!("Missing hash at height 0, offset {offset}"));
        }

        // Compute from level below
        let h = height - 1;
        // An offset whose double is past 64 bits is outside every tree: it has no node below.
        let Some(l) = offset.checked_mul(2) else {
            return Err(format!("Missing hash at height {height}, offset {offset}"));
        };

        // A duplicate on the left (an even offset) has no hash to pair, as
        // the reference's walk gives up there (`ts-stack@edf6e03`
        // `MerklePath.ts:437`); through 0.8.3 an empty hash stood in (#167).
        let Some(left) = self.find_or_compute(h, l)? else {
            return Err(format!("Missing hash at height {h}, offset {l}"));
        };

        // The right child at offset l+1 (odd), or the left one again where it
        // is a duplicate.
        let right = self.find_or_compute(h, l + 1)?.unwrap_or(left);
        Ok(Some(self.parent(h, left, right)))
    }
}

#[cfg(test)]
thread_local! {
    /// The pairs [`hash_pair`] was asked on this thread: a count of work that
    /// is no clock, read by the tests that hold a walk linear.
    pub(super) static PAIRS_HASHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The pairs [`hash_pair`] has been asked on this thread so far, for a test
/// outside `transaction` that holds a merge linear by them.
#[cfg(test)]
pub(crate) fn pairs_hashed() -> u64 {
    PAIRS_HASHED.with(std::cell::Cell::get)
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

/// Whether two 32-byte nodes, `left` and `right` in wire (internal) byte
/// order, read in the order hashed as 64 bytes that
/// [decode as a transaction](decodes_as_transaction). The 64 bytes are
/// `left` then `right`, the bytes [`crate::block::merkle_parent`] hashes, so
/// the streaming BEEF fold ([`crate::transaction::beef_stream::bump_root`])
/// and the named-subject fold ([`RootWalker::root_from`]) read the same step.
///
/// The streaming fold tests every pair it computes: every hashed level-0 leaf
/// is a txid the BUMP proves, and every pair the fold computes is a step on
/// such a leaf's own path, so BRC-240 section 3.2's rule holds at each (a pair
/// off one leaf's own path is another proven leaf's step). A real block's node
/// hashes do not decode as a transaction, so no block's proof is refused.
pub(super) fn pair_decodes_as_transaction(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(left);
    pair[32..].copy_from_slice(right);
    decodes_as_transaction(&pair)
}

/// Whether 64 bytes read as a standard transaction serialization that ends
/// exactly at byte 64, with at least one input and at least one output, every
/// output value and the running sum of the values at or below the maximum, and
/// counts and lengths read as CompactSize in any of their forms. This is the
/// reading a transaction's bytes receive, bounded to the shape a mined
/// transaction meets (no empty input set, no empty output set, no value or sum
/// out of range).
pub(super) fn decodes_as_transaction(bytes: &[u8; 64]) -> bool {
    /// The highest value and running sum of values a transaction may carry.
    const MAX_VALUE: u64 = 2_100_000_000_000_000;

    fn parse(bytes: &[u8; 64]) -> Option<()> {
        let b = &bytes[..];
        let mut at = 0usize;
        take(b, &mut at, 4)?; // version
        let inputs = var_int(b, &mut at)?;
        if inputs < 1 {
            return None;
        }
        for _ in 0..inputs {
            take(b, &mut at, 32)?; // source txid
            take(b, &mut at, 4)?; // source index
            let script_len = crate::primitives::to_index(var_int(b, &mut at)?).ok()?;
            take(b, &mut at, script_len)?;
            take(b, &mut at, 4)?; // sequence
        }
        let outputs = var_int(b, &mut at)?;
        if outputs < 1 {
            return None;
        }
        let mut sum: u64 = 0;
        for _ in 0..outputs {
            let value = read_le8(b, &mut at)?;
            if value > MAX_VALUE {
                return None;
            }
            sum = sum.checked_add(value)?;
            if sum > MAX_VALUE {
                return None;
            }
            let script_len = crate::primitives::to_index(var_int(b, &mut at)?).ok()?;
            take(b, &mut at, script_len)?;
        }
        take(b, &mut at, 4)?; // lock time
        (at == bytes.len()).then_some(())
    }

    parse(bytes).is_some()
}

/// A step's two nodes in the order hashed, the left node first: the working
/// hash paired with itself where the sibling is a duplicate (`None`).
fn step_pair(
    leaf: Option<MerkleHash>,
    offset: u64,
    working_hash: MerkleHash,
) -> (MerkleHash, MerkleHash) {
    match leaf {
        None => (working_hash, working_hash),
        // Odd offset means sibling is on the RIGHT, working_hash is on the LEFT
        Some(sibling) if !offset.is_multiple_of(2) => (working_hash, sibling),
        // Even offset means sibling is on the LEFT, working_hash is on the RIGHT
        Some(sibling) => (sibling, working_hash),
    }
}

/// A step refused when `check_steps` is set and its two nodes decode as a
/// transaction.
fn check_step(check_steps: bool, left: MerkleHash, right: MerkleHash) -> Result<()> {
    if check_steps && pair_decodes_as_transaction(left.as_wire_bytes(), right.as_wire_bytes()) {
        return Err(crate::Error::MerklePathError(
            "Merkle path step decodes as a transaction".to_string(),
        ));
    }
    Ok(())
}

/// Steps `at` past `n` bytes of `bytes`, or none where fewer remain.
fn take(bytes: &[u8], at: &mut usize, n: usize) -> Option<()> {
    if n > bytes.len().saturating_sub(*at) {
        return None;
    }
    *at += n;
    Some(())
}

/// The eight bytes at `at` as a little-endian `u64`, `at` stepped past them.
fn read_le8(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let slice = bytes.get(*at..*at + 8)?;
    *at += 8;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

/// The CompactSize at `at`, in any of its forms, `at` stepped past it.
fn var_int(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let first = *bytes.get(*at)?;
    *at += 1;
    let value = match first {
        0xff => read_le8(bytes, at)?,
        0xfe => {
            let slice = bytes.get(*at..*at + 4)?;
            *at += 4;
            u64::from(u32::from_le_bytes(slice.try_into().ok()?))
        }
        0xfd => {
            let slice = bytes.get(*at..*at + 2)?;
            *at += 2;
            u64::from(u16::from_le_bytes(slice.try_into().ok()?))
        }
        n => u64::from(n),
    };
    Some(value)
}

#[cfg(test)]
mod decode_tests {
    use super::decodes_as_transaction;
    use crate::primitives::from_hex;

    fn pair_of(sixty_four_hex: &str) -> [u8; 64] {
        let bytes = from_hex(sixty_four_hex).expect("hex");
        assert_eq!(bytes.len(), 64, "a step is 64 bytes");
        let mut pair = [0u8; 64];
        pair.copy_from_slice(&bytes);
        pair
    }

    #[test]
    fn the_two_halves_of_a_real_64_byte_transaction_decode() {
        // T64 from BRC-240/BRC-237: one input (unlocking script 51515151), one
        // output with an empty locking script; exactly 64 bytes.
        let t64 = "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694fcb93d10fb7000000000451515151ffffffff01a0860100000000000000000000";
        assert!(decodes_as_transaction(&pair_of(t64)));
    }

    #[test]
    fn sixty_four_zero_bytes_do_not_decode() {
        // Version zero, then an input count of zero: an empty input set is
        // refused, as a mined transaction has at least one input.
        assert!(!decodes_as_transaction(&[0u8; 64]));
    }

    #[test]
    fn a_pair_that_does_not_end_at_byte_64_does_not_decode() {
        // T64 with its last byte changed so the lock time overruns: the length
        // no longer lands exactly at 64.
        let short = "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694fcb93d10fb7000000000451515151ffffffff02a0860100000000000000000000";
        assert!(!decodes_as_transaction(&pair_of(short)));
    }

    // T64's single output value is the eight bytes at offset 51 (little-endian).
    const T64: &str = "40787e2b013ab07cad586de9433539ffc6c8d5710e46c423fe7a1dad88ad694fcb93d10fb7000000000451515151ffffffff01a0860100000000000000000000";
    const VALUE_AT: usize = 51;
    // The highest value and running total a transaction may carry (MoneyRange).
    const MAX_VALUE: u64 = 2_100_000_000_000_000;

    #[test]
    fn an_output_value_at_the_maximum_decodes_and_over_it_does_not() {
        // A 64-byte pair fits exactly one input and one output, so the running
        // total is the one output's value: the boundary is the per-value
        // check. At the maximum the pair decodes; one satoshi over, it does
        // not (the running total over two or more outputs cannot arise in 64
        // bytes, nor can a 0xff-form count or length).
        let mut at_max = pair_of(T64);
        at_max[VALUE_AT..VALUE_AT + 8].copy_from_slice(&MAX_VALUE.to_le_bytes());
        assert!(
            decodes_as_transaction(&at_max),
            "value == MAX_VALUE decodes"
        );
        let mut over = pair_of(T64);
        over[VALUE_AT..VALUE_AT + 8].copy_from_slice(&(MAX_VALUE + 1).to_le_bytes());
        assert!(
            !decodes_as_transaction(&over),
            "value == MAX_VALUE + 1 does not decode"
        );
    }

    #[test]
    fn an_empty_output_set_does_not_decode() {
        // T64's output count byte (offset 50) set to zero: an empty output set
        // is refused, as a mined transaction has at least one output.
        let mut pair = pair_of(T64);
        pair[50] = 0x00;
        assert!(!decodes_as_transaction(&pair));
    }

    /// A 64-byte transaction: version, one input (its script-length prefix the
    /// `script_len_form` bytes, then a script to make the whole 64), one output
    /// of value 100000 and an empty script, lock time. Panics unless it is 64.
    fn one_input_one_output_64(script_len_form: &[u8], script: &[u8]) -> [u8; 64] {
        let mut tx: Vec<u8> = Vec::new();
        tx.extend_from_slice(&[0x40, 0x78, 0x7e, 0x2b]); // version
        tx.push(0x01); // one input
        tx.extend_from_slice(&[0x11u8; 32]); // previous txid
        tx.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // previous index
        tx.extend_from_slice(script_len_form); // the script length, any CompactSize form
        tx.extend_from_slice(script); // the unlocking script
        tx.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // sequence
        tx.push(0x01); // one output
        tx.extend_from_slice(&100_000u64.to_le_bytes()); // value
        tx.push(0x00); // empty locking script
        tx.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // lock time
        let mut pair = [0u8; 64];
        assert_eq!(tx.len(), 64, "the crafted transaction is 64 bytes");
        pair.copy_from_slice(&tx);
        pair
    }

    #[test]
    fn a_two_byte_compact_size_script_length_is_read() {
        // An input script length encoded 0xfd 0x0002 (two bytes of value) with
        // a two-byte script: the 2-byte CompactSize arm is read, the pair
        // decodes.
        let pair = one_input_one_output_64(&[0xfd, 0x02, 0x00], &[0x51, 0x51]);
        assert!(decodes_as_transaction(&pair));
    }

    #[test]
    fn a_four_byte_compact_size_script_length_is_read() {
        // An input script length encoded 0xfe 0x00000000 (four bytes of value)
        // with no script: the 4-byte CompactSize arm is read, the pair decodes.
        let pair = one_input_one_output_64(&[0xfe, 0x00, 0x00, 0x00, 0x00], &[]);
        assert!(decodes_as_transaction(&pair));
    }
}

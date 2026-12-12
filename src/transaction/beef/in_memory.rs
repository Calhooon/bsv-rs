//! The streaming reader's rules on the in-memory forms (bsv-rs#86): a
//! [`MerklePath`] walked by the stream's [`bump_root`], a [`BeefTx`] judged
//! by the stream's [`check_transaction`], the entries of a [`Beef`](super::Beef) as the
//! atomic walk reads them, and the in-memory form of a streamed [`Bump`].
//! [`Beef::verify_structure`](super::Beef::verify_structure) answers with these what the stream answers on
//! the same bytes; a refusal names the kind, its offset being the stream's
//! alone.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::super::beef_stream::{
    bump_root, check_transaction, AtomicNode, BeefDecoder, Bump, Element, Hash32, InputRef, Kind,
    Leaf, Node, OutputRef, Reason, Refusal, Step,
};
use super::super::beef_tx::BeefTx;
use super::super::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use super::super::txid::Txid;
use crate::primitives::{SeededHashMap, SeededHashSet, SeededState};

impl Bump {
    /// The BUMP as the in-memory [`MerklePath`] (each node a
    /// [`MerkleNode`](crate::transaction::MerkleNode), 32 bytes in wire
    /// order). A block height above `u32::MAX` has no in-memory form.
    ///
    /// # Errors
    ///
    /// `Error::MerklePathError` for a block height above `u32::MAX`.
    pub fn to_merkle_path(&self) -> crate::Result<MerklePath> {
        let block_height = u32::try_from(self.block_height).map_err(|_| {
            crate::Error::MerklePathError(format!(
                "block height {} has no in-memory form",
                self.block_height
            ))
        })?;
        let path = self
            .levels
            .iter()
            .map(|level| {
                level
                    .iter()
                    .map(|l| match &l.node {
                        Node::Hash(h) if l.client => {
                            MerklePathLeaf::new_txid(l.offset, Txid::from_wire_bytes(*h))
                        }
                        Node::Hash(h) => {
                            MerklePathLeaf::new(l.offset, MerkleHash::from_wire_bytes(*h))
                        }
                        Node::Duplicate => MerklePathLeaf::new_duplicate(l.offset),
                    })
                    .collect()
            })
            .collect();
        Ok(MerklePath { block_height, path })
    }

    /// One BUMP read alone (`MerklePath::read_bump`, bsv-rs#167) by the
    /// decoder that reads one in a BEEF, behind the header of a BEEF of one
    /// BUMP: the same flags, offsets, tree height and walk, each refusal the
    /// stream's, every offset counted from the BUMP's leading byte. The
    /// bytes after the BUMP are not read; `wire_len` is the bytes it took.
    pub(crate) fn read_alone(mut bin: &[u8]) -> Result<Bump, Refusal> {
        const HEADER: [u8; 5] = [0x01, 0x00, 0xbe, 0xef, 0x01];
        let back = |r: Refusal| Refusal {
            offset: r.offset.saturating_sub(HEADER.len() as u64),
            ..r
        };
        let mut decoder = BeefDecoder::new();
        // A frame's header: read whole, it yields nothing.
        let _ = decoder.next(&mut &HEADER[..]);
        let Step::Element(Element::Bump(mut bump)) = decoder.next(&mut bin).map_err(back)? else {
            // Stopped inside the BUMP: the refusal names the field cut short.
            return Err(decoder.finish().map_or_else(back, |()| {
                back(Refusal {
                    offset: decoder.offset(),
                    reason: Reason::BadVarint,
                })
            }));
        };
        bump.offset = 0;
        for leaf in bump.levels.iter_mut().flatten() {
            leaf.at = leaf.at.saturating_sub(HEADER.len() as u64);
        }
        Ok(bump)
    }

    /// The in-memory form both readers keep, each level's leaves by offset.
    /// The in-memory height is a `u32` (go-sdk's too): a BUMP that claims a
    /// block above it claims a block no chain's headers carry, and is
    /// refused as the stream refuses it under them, `RootNotCarried` at the
    /// BUMP (bsv-rs#86 for the whole BEEF, #167 for a BUMP read alone).
    pub(crate) fn in_memory(&self) -> Result<MerklePath, Refusal> {
        let mut path = self.to_merkle_path().map_err(|_| Refusal {
            offset: self.offset,
            reason: Reason::RootNotCarried {
                height: self.block_height,
                root: self.root,
            },
        })?;
        for level in &mut path.path {
            level.sort_by_key(|leaf| leaf.offset);
        }
        Ok(path)
    }
}

impl MerklePath {
    /// One BUMP the caller handed (`MerklePath::from_binary`, `from_hex`,
    /// `from_reader`; bsv-rs#167), read by [`Bump::read_alone`] into
    /// [`Bump::in_memory`]'s form, with the bytes it took. `whole`: the bytes
    /// are the BUMP (a slice), a byte after its frame refused `TrailingBytes`
    /// at that byte's offset (the Lean's `trailingBytes`); otherwise one frame
    /// is read and the rest left (a reader). A refusal is `invalid BUMP at
    /// byte N: Reason`, `N` counted from the bytes given, the refusal type
    /// and the words after "at byte" the stream's.
    pub(crate) fn read_bump(bin: &[u8], whole: bool) -> crate::Result<(MerklePath, usize)> {
        let refused = |r: Refusal| {
            let (at, reason) = (r.offset, r.reason);
            crate::Error::MerklePathError(format!("invalid BUMP at byte {at}: {reason:?}"))
        };
        let bump = Bump::read_alone(bin).map_err(refused)?;
        let path = bump.in_memory().map_err(refused)?;
        let used = crate::primitives::saturating_usize(bump.wire_len);
        if whole && used < bin.len() {
            let reason = Reason::TrailingBytes;
            return Err(refused(Refusal {
                offset: bump.wire_len,
                reason,
            }));
        }
        Ok((path, used))
    }
}

/// The root of an in-memory BUMP by the same walk ([`bump_root`]): the one
/// walker under the stream and under [`Beef::verify_valid`](super::Beef::verify_valid)
/// (0.4.2; at 0.4.1 the whole path walked the BUMP once per leaf, NL-8 W1).
/// The levels keep their in-memory order (a leaf's hash is 32 bytes since
/// #843; until then a text that was not, built by hand, was passed over).
/// A second leaf at an offset of a level is refused ahead of the walk, as
/// the decoder refuses it on the wire (`DuplicateOffset`, bsv-rs#86); a
/// duplicate at an even offset is the walk's to read, as on the wire
/// (bsv-rs#167). A refusal names the kind; its offset is 0, there being no
/// stream.
pub(super) fn merkle_path_root(path: &MerklePath) -> Result<Hash32, Refusal> {
    for (level, leaves) in path.path.iter().enumerate() {
        let mut seen =
            SeededHashSet::with_capacity_and_hasher(leaves.len(), SeededState::default());
        if let Some(repeated) = leaves.iter().find(|l| !seen.insert(l.offset)) {
            let level = u8::try_from(level).unwrap_or(u8::MAX);
            let reason = Reason::DuplicateOffset {
                level,
                offset: repeated.offset,
            };
            return Err(Refusal { offset: 0, reason });
        }
    }
    let levels: Vec<Vec<Leaf>> = path
        .path
        .iter()
        .map(|level| {
            level
                .iter()
                .map(|l| Leaf {
                    at: 0,
                    offset: l.offset,
                    node: l
                        .hash()
                        .map_or(Node::Duplicate, |h| Node::Hash(*h.as_wire_bytes())),
                    client: l.is_txid(),
                })
                .collect()
        })
        .collect();
    // The in-memory verify proves every level-0 txid: the own-path step-decode
    // check is on (BRC-240 section 3.2), as the stream's fold runs it.
    bump_root(0, &levels, true)
}

/// The txids a raw transaction's inputs spend, proven or not.
pub(super) fn spent_txids(tx: &BeefTx) -> Vec<Txid> {
    tx.parsed().map_or_else(Vec::new, |t| {
        t.inputs()
            .iter()
            .filter_map(crate::transaction::transaction::outpoint_txid_name)
            .collect()
    })
}

/// The stream's rules on a raw entry's content ([`check_transaction`], the
/// node's checks in the Lean's order): an unproven coinbase, no input, no
/// output, a value outside `MoneyRange`, a null outpoint, a repeated outpoint.
/// A txid-only entry has no content to judge. `bump_index` is the entry's
/// effective proof index the one shared rule gives
/// ([`classify_proof_claim`](super::super::proof_ambiguity::classify_proof_claim)),
/// `None` for an unclaimed entry and for a set-aside 64-byte one
/// (CVE-2017-12842), so a coinbase-shaped set-aside entry is refused as an
/// unproven coinbase here, as the streaming reader folds it.
pub(super) fn content_refused(tx: &BeefTx, bump_index: Option<u64>) -> Option<Kind> {
    let t = tx.parsed()?;
    let inputs: Vec<InputRef> = t
        .inputs()
        .iter()
        .map(|i| InputRef {
            at: 0,
            // A hand-built input naming no txid is no outpoint the rules know.
            // The outpoint the bytes carry (#869's third fold).
            prev: crate::transaction::transaction::outpoint_txid_name(i)
                .map_or([0xEE; 32], |txid| *txid.as_wire_bytes()),
            vout: i.source_output_index,
            script: 0..0,
            sequence: i.sequence,
        })
        .collect();
    let outputs: Vec<OutputRef> = t
        .outputs()
        .iter()
        .map(|o| OutputRef {
            at: 0,
            satoshis: o.satoshis.unwrap_or(0),
            script: 0..0,
        })
        .collect();
    check_transaction(0, &inputs, &outputs, bump_index)
        .err()
        .map(|r| r.kind())
}

/// An entry of a BEEF as the atomic walk reads it.
#[derive(Default)]
pub(super) struct AtomicEntry {
    raw: bool,
    prevs: Vec<Hash32>,
    reached: bool,
}

impl AtomicNode for AtomicEntry {
    fn raw(&self) -> bool {
        self.raw
    }
    fn prevs(&self) -> &[Hash32] {
        &self.prevs
    }
    fn reached(&mut self) -> &mut bool {
        &mut self.reached
    }
}

/// The entries by txid (wire order): raw when any of its entries is, with
/// the txids a raw entry's inputs name, proven or not.
pub(super) fn atomic_table(txs: &[BeefTx]) -> SeededHashMap<Hash32, AtomicEntry> {
    let mut table: SeededHashMap<Hash32, AtomicEntry> = SeededHashMap::default();
    for tx in txs {
        let entry = table.entry(*tx.txid().as_wire_bytes()).or_default();
        if !tx.is_txid_only() && !entry.raw {
            entry.raw = true;
            entry.prevs = spent_txids(tx).iter().map(|t| *t.as_wire_bytes()).collect();
        }
    }
    table
}

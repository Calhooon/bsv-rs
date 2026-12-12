//! The per-clone and per-node heap weights the link meter charges, and the
//! resource-limit errors it returns (bsv-rs #749): the weighing helpers the
//! linker in [`link`](super::link) and the signing door
//! (`find_transaction_for_signing`) share, kept in their own child module of
//! `beef` so `link.rs` stays within its size.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::transaction::merkle_path::MerklePath;
use crate::transaction::Transaction;

pub(super) fn wire_limit_error(budget: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "linking would re-materialize more than {budget} wire bytes for a shared parent spent by \
         many inputs (bsv-rs #749). Raise or disable the bound with \
         Transaction::from_beef_with_limits / BeefLinkLimits::with_max_link_bytes / \
         BeefLinkLimits::unbounded."
    ))
}

pub(super) fn heap_limit_error(budget: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "linking would hold more than {budget} heap bytes of re-materialized shared-parent stubs \
         and proofs at once (bsv-rs #749). Raise or disable the bound with \
         Transaction::from_beef_with_limits / BeefLinkLimits::with_max_link_heap_bytes / \
         BeefLinkLimits::unbounded."
    ))
}

pub(super) fn form_limit_error(budget: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "linking would hold more than {budget} heap bytes in the whole linked form, every link \
         counted and a distinct parent included (bsv-rs #749). Raise or disable the bound with \
         Transaction::from_beef_with_limits / BeefLinkLimits::with_max_linked_form_heap_bytes / \
         BeefLinkLimits::unbounded."
    ))
}

/// The HEAP a cloned `MerklePath` holds: the leaf structs its level `Vec`s carry
/// plus the hash each leaf owns.
///
/// Linking clones the proof (`MerklePath`) into every proven transaction it
/// links and into every stub a repeat input spends, but [`Transaction`]'s
/// `to_binary` serializes only its four fields, never the attached path, so the
/// stub byte-meter did not weigh the BUMP: a BEEF of K parents sharing one
/// K-leaf BUMP holds ~2K copies of that O(K) path, uncounted, the DoS sibling
/// of the shared-parent output amplification (bsv-rs #749 fold). A
/// `MerklePathLeaf` holds more heap than the ~34 wire bytes it serializes to:
/// its struct in the level's `Vec`, the offset as a `u64` beside the node.
/// Since #843 the leaf owns no buffer of its own (its 32 bytes sit in the
/// struct; until then its hash was a 64-character hex `String`, charged 64
/// bytes a leaf beside the struct), so the charge is the struct size per
/// leaf, which brings the proof's clone within the budget the heap it costs
/// on native and wasm32 alike (bsv-rs #749 fold-c). Charging this at each BUMP
/// clone brings the proof under the
/// [`max_link_heap_bytes`](crate::transaction::BeefLinkLimits::max_link_heap_bytes) bound.
pub(super) fn bump_heap(mp: &MerklePath) -> u64 {
    let per_leaf = core::mem::size_of::<crate::transaction::merkle_path::MerklePathLeaf>() as u64;
    let leaves: u64 = mp.path.iter().map(|level| level.len() as u64).sum();
    leaves.saturating_mul(per_leaf)
}

/// The HEAP a cloned stub re-materializes beyond its wire bytes: the `Vec`
/// backings of its inputs and outputs, and the box each repeat input holds it
/// in. A transaction's `to_binary` is a flat byte count (a one-byte-locked
/// output is ~10 wire bytes but holds ~150 heap bytes once cloned, its struct in
/// the output `Vec`, its script's own container), so the stub byte-meter
/// under-weighed each repeat clone, letting a 16 MiB budget admit hundreds of MB
/// of heap, past the 128 MB Worker isolate. Adding the struct backings brings
/// the charge within a small factor of the heap the clone holds, so the budget
/// bounds the heap the default link re-materializes, on native and on wasm32
/// alike (bsv-rs #749 fold-c, the declined-late / accepted sibling of the
/// shared-proof fold).
pub(super) fn stub_struct_heap(tx: &Transaction) -> u64 {
    use core::mem::size_of;
    // Each input's struct is charged less its inline `source_output`
    // (#1180), for a stub, a full node (`node_form_heap`) and a signing
    // clone (`clone_weight`) alike. The input `Vec` backing holds that field
    // at its full size even when it is `None`, so the charge is short by that
    // size per input (120 of 288 bytes on a 64-bit target, 72 of 176 on
    // wasm32); it is left out so that the published default onsets (616
    // plain-payment outputs) do not move with the field. The declined link of
    // `tests/memory_profiling.rs` (a 4 MiB budget) peaks 3,120 bytes higher
    // with the field (14,696,704 against 14,693,584). A stub holds no held
    // output's own heap: the copy a BEEF stores drops it
    // (`Transaction::clone_for_beef`). A full node or a signing clone of an
    // entry stored as given (`merge_transaction`, `BeefTx::from_tx`,
    // `Beef::edit_tx`) keeps its held outputs, whose scripts' heap this
    // charge does not weigh: the caller's own transaction, never one read
    // from bytes (no BEEF's bytes carry one).
    let per_input = (size_of::<crate::transaction::TransactionInput>() as u64)
        .saturating_sub(size_of::<Option<crate::transaction::TransactionOutput>>() as u64);
    (size_of::<Transaction>() as u64)
        .saturating_add((tx.inputs().len() as u64).saturating_mul(per_input))
        .saturating_add(
            (tx.outputs().len() as u64)
                .saturating_mul(size_of::<crate::transaction::TransactionOutput>() as u64),
        )
}

/// The HEAP one linked node holds in the whole linked form, as a faithful upper
/// bound of what that node retains (bsv-rs #749): the opt-in
/// [`max_linked_form_heap_bytes`](crate::transaction::BeefLinkLimits::max_linked_form_heap_bytes)
/// dimension sums this over every node the form holds (the subject, each
/// distinct parent linked in full, and each repeat stub), so a long chain of
/// distinct unproven parents, which the shared-parent wire and heap bounds leave
/// uncounted, is weighed link by link.
///
/// A parsed or cloned node holds its content TWICE, structured (its script
/// `Vec`s) and serialized (its cached `to_binary`, once a caller asks for its
/// bytes or id; linking itself fills no such cache, #1607), plus the struct backings of
/// its input and output `Vec`s, its cached txid hex `String`, and the proof it
/// carries (which `to_binary` leaves out). The charge weighs each: the struct
/// backings ([`stub_struct_heap`], which hold each input's source txid inline
/// since #845: a `Txid` of 32 bytes in the input's struct, where a 64-character
/// hex `String` on the heap was charged apart until then); twice the wire
/// length, which bounds the cached serialization plus the script `Vec` buffers
/// (the wire is never shorter than the scripts it serializes); a fixed 64 for the
/// txid hex cache; and the proof.
/// It is an upper bound for a form read from bytes whose scripts have not been
/// parsed into chunks; a held BEEF whose entries' scripts a caller has parsed
/// (chunks are cached through `&`) holds more than this weighs.
pub(super) fn node_form_heap(tx: &Transaction, proof_heap: u64) -> u64 {
    // The txid hex a node caches on the heap beyond its struct: 32 bytes rendered
    // as 64 hex characters.
    const TXID_CACHE_HEAP: u64 = 64;
    let wire = tx.wire_len() as u64;
    stub_struct_heap(tx)
        .saturating_add(wire.saturating_mul(2))
        .saturating_add(TXID_CACHE_HEAP)
        .saturating_add(proof_heap)
}

/// The (wire, heap) weight one full clone of `tx` re-materializes: its
/// serialized length (`wire_len`, the published wire meter's basis), and the heap it holds
/// (that wire, the proof it carries, and the struct backings of its inputs and
/// outputs). For a door that clones a held source directly, without the stub
/// walk of [`add_input_proof`](super::Beef::add_input_proof): the signing door
/// (`find_transaction_for_signing`), which hands each input a full clone of the
/// parent it names and was unmetered before (bsv-rs #749 fold-c, the signing
/// sibling: a caller signing against an untrusted BEEF).
pub(super) fn clone_weight(tx: &Transaction) -> (u64, u64) {
    let wire = tx.wire_len() as u64;
    let proof = tx.merkle_path.as_ref().map_or(0, bump_heap);
    let heap = wire
        .saturating_add(proof)
        .saturating_add(stub_struct_heap(tx));
    (wire, heap)
}

// The struct backings a clone re-materializes are target-sized: wasm32's
// pointers and `usize` are 4 bytes where native's are 8, so every `size_of`
// above only SHRINKS on wasm32 (the native-sized charge over-weighs the wasm32
// clone, and the same budget bounds the smaller wasm32 heap too). These
// assertions are recompiled on every target the crate builds (the CI wasm32
// slice among them), so a struct that grew past these native-side bounds, which
// would make the heap accounting above stale, fails the build rather than
// silently loosening the bound.
const _: () = assert!(core::mem::size_of::<Transaction>() <= 1024);
const _: () = assert!(core::mem::size_of::<crate::transaction::TransactionInput>() <= 512);
const _: () = assert!(core::mem::size_of::<crate::transaction::TransactionOutput>() <= 512);
const _: () =
    assert!(core::mem::size_of::<crate::transaction::merkle_path::MerklePathLeaf>() <= 256);

#[cfg(test)]
mod bump_heap_843_tests {
    use crate::transaction::{MerklePath, MerklePathLeaf, Txid};

    /// A leaf owns no buffer since #843, so a BUMP's clone is charged its
    /// leaf structs alone (64 bytes a leaf beside the struct until then).
    #[test]
    fn a_bump_leaf_is_charged_its_struct_alone_843() {
        let path = MerklePath::from_coinbase_txid(Txid::from_wire_bytes([7; 32]), 1);
        assert_eq!(
            super::bump_heap(&path),
            core::mem::size_of::<MerklePathLeaf>() as u64
        );
    }
}

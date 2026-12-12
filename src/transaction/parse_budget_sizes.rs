//! The struct sizes the proportional parse budget's charge is made of, by
//! target, and the figures the rustdoc of
//! [`BeefParseBudget::per_element_overhead_multiple`](super::BeefParseBudget::per_element_overhead_multiple)
//! states, each a `const` assertion (bsv-rs #1293). The table of the build's
//! own target is chosen by `cfg` (a target with none does not build) and held
//! to the build's own `size_of` by a `const` assertion, and every figure of
//! every table is a `const` assertion over its sizes and the wire layout of its
//! shapes. A column is proven by a build for its target that compiles this
//! module: the 64-bit column by the Test Suite job of `ci.yml` (its unit
//! tests); the `wasm32` column by the `checks` job's step `wasm32 (combined)`,
//! whose `cargo build --lib --target wasm32-unknown-unknown` builds this module
//! into the library there (no test build compiles for `wasm32`); the 32-bit x86
//! column by the job `tests-32-bit` of `features.yml` (`cargo test --target
//! i686-unknown-linux-gnu --features full --lib --tests`), which runs on a
//! dispatch, once a week and before every tag, and not on a pull request.
//!
//! Each figure is computed, never typed: a kind's ceiling is the rule (the
//! per-element struct bytes the reader holds over the fewest wire bytes the
//! element can carry, rounded up), and the worst shape of the kind the model
//! enumerates (every level count from 1 to 64, the leaf placed at the block's
//! last transaction, at its leftmost with every sibling a duplicate, and every
//! one-byte offset of every level held by a duplicate) is held equal to it, so
//! the ceiling is reached and not only bounded. The module's tests
//! (`ratio_tests.rs`) hold each layout to the bytes this crate's writers write,
//! each figure to its door, and a sweep of generated proofs under the ceiling.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{MerkleHash, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput};

/// The deepest BUMP the format allows (BRC-74's 64 levels, which the readers
/// hold).
pub(super) const DEEPEST: u32 = 64;

/// The struct sizes the charge is made of, so a figure is computed for a target
/// the test cannot run on as for the one it runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Sizes {
    pub(super) transaction: u64,
    pub(super) input: u64,
    pub(super) output: u64,
    pub(super) stream_leaf: u64,
    pub(super) path_leaf: u64,
    pub(super) hash: u64,
}

impl Sizes {
    /// This build's sizes, the ones `tx_entry_heap` and `peak_heap_per_leaf`
    /// read.
    pub(super) const NATIVE: Sizes = Sizes {
        transaction: core::mem::size_of::<Transaction>() as u64,
        input: core::mem::size_of::<TransactionInput>() as u64,
        output: core::mem::size_of::<TransactionOutput>() as u64,
        stream_leaf: core::mem::size_of::<crate::transaction::beef_stream::Leaf>() as u64,
        path_leaf: core::mem::size_of::<MerklePathLeaf>() as u64,
        hash: core::mem::size_of::<MerkleHash>() as u64,
    };

    /// The sizes on a 64-bit target (`x86_64` and `aarch64`, Linux, macOS and
    /// Windows alike), read from that target's compiler at the tree this test
    /// lands with.
    pub(super) const SIXTY_FOUR: Sizes = Sizes {
        transaction: 248,
        input: 288,
        output: 120,
        stream_leaf: 56,
        path_leaf: 48,
        hash: 32,
    };

    /// The sizes on `wasm32-unknown-unknown` (4-byte pointers, a `u64` aligned
    /// to 8).
    pub(super) const WASM32: Sizes = Sizes {
        transaction: 160,
        input: 176,
        output: 72,
        stream_leaf: 56,
        path_leaf: 48,
        hash: 32,
    };

    /// The sizes on `i686-unknown-linux-gnu` (4-byte pointers, a `u64` aligned
    /// to 4, so a struct holding one packs tighter than on wasm32).
    pub(super) const X86_32: Sizes = Sizes {
        transaction: 152,
        input: 168,
        output: 64,
        stream_leaf: 52,
        path_leaf: 44,
        hash: 32,
    };

    pub(super) const fn same(self, other: Sizes) -> bool {
        self.transaction == other.transaction
            && self.input == other.input
            && self.output == other.output
            && self.stream_leaf == other.stream_leaf
            && self.path_leaf == other.path_leaf
            && self.hash == other.hash
    }

    pub(super) const fn tx(self, n_in: u64, n_out: u64) -> u64 {
        self.transaction + n_in * self.input + n_out * self.output
    }

    pub(super) const fn bump(self, leaves: u64) -> u64 {
        leaves * self.leaf_peak()
    }
}

// The table this build is, chosen at compile time by its target: a target no
// workflow tests on has no table and does not build, so no lookup at run time
// can answer nothing. Each arm holds the `u64` alignment that tells wasm32 from
// 32-bit x86, and `THIS_TARGET` is held to this build's own sizes below.
#[cfg(all(
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) const THIS_TARGET: Sizes = {
    assert!(core::mem::align_of::<u64>() == 8);
    Sizes::SIXTY_FOUR
};
#[cfg(all(target_arch = "x86", target_pointer_width = "32"))]
pub(super) const THIS_TARGET: Sizes = {
    assert!(core::mem::align_of::<u64>() == 4);
    Sizes::X86_32
};
#[cfg(target_arch = "wasm32")]
pub(super) const THIS_TARGET: Sizes = {
    assert!(core::mem::align_of::<u64>() == 8);
    Sizes::WASM32
};
#[cfg(not(any(
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(target_arch = "x86", target_pointer_width = "32"),
    target_arch = "wasm32"
)))]
compile_error!(
    "parse_budget ratio_tests: this target is none of 64-bit x86_64 or aarch64, \
     32-bit x86 or wasm32, and has no size table: add one beside the three"
);

const _: () = assert!(Sizes::NATIVE.same(THIS_TARGET), "this target's sizes");

/// The least multiple that admits `overhead` over `wire`, at compile time.
pub(super) const fn ceil_div(overhead: u64, wire: u64) -> u64 {
    overhead.div_ceil(wire)
}

/// A varint's width in bytes.
pub(super) const fn varint_len(v: u64) -> u64 {
    if v < 0xfd {
        1
    } else if v <= 0xffff {
        3
    } else if v <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// The fewest wire bytes a BUMP leaf carries: a one-byte offset varint and its
/// flag byte, a duplicate carrying no hash. Every leaf the reader admits
/// carries at least these, so a BUMP's struct bytes over its wire bytes are at
/// most a leaf's peak struct bytes over this.
pub(super) const FEWEST_LEAF_WIRE: u64 = 2;

/// The greatest offset a one-byte varint writes.
pub(super) const ONE_BYTE_OFFSET: u64 = 0xfc;

/// The fewest wire bytes of a transaction (its version, an input count and an
/// output count of zero, its lock time), of an input (an outpoint, an empty
/// script's length, its sequence) and of an output (an amount, an empty
/// script's length). The reader parses a transaction with no input and no
/// output (the node's rule that a transaction has both is judged after the
/// parse, by `verify_structure`).
pub(super) const FEWEST_TX_WIRE: u64 = 10;
pub(super) const FEWEST_INPUT_WIRE: u64 = 41;
pub(super) const FEWEST_OUTPUT_WIRE: u64 = 9;

/// A txid-only entry's wire bytes: its format byte and its txid.
pub(super) const TXID_ONLY_WIRE: u64 = 33;

impl Sizes {
    /// A BUMP leaf's peak struct bytes in the reader: the streaming decoder's
    /// leaf, the path leaf and the walk's hash node (`peak_heap_per_leaf`).
    pub(super) const fn leaf_peak(self) -> u64 {
        self.stream_leaf + self.path_leaf + self.hash
    }
}

/// The three placements of a BUMP's proven leaf the model enumerates, each at
/// block height 0 (the shortest height varint).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BumpShape {
    /// The proof of a block's last transaction, `2^(h-1) + 1` of them: every
    /// sibling below the top a duplicate, the top sibling a hash.
    RightEdge,
    /// The leftmost leaf (offset 0) with every sibling a duplicate.
    CoinbaseSpine,
    /// The leftmost leaf, and every one-byte offset of every level (1 to the
    /// level's width, at most 252) held by a duplicate: the most leaves of the
    /// fewest wire bytes a level carries.
    Dense,
}

/// The shapes `worst_bump` reads.
pub(super) const BUMP_SHAPES: [BumpShape; 3] = [
    BumpShape::RightEdge,
    BumpShape::CoinbaseSpine,
    BumpShape::Dense,
];

/// The leaves and wire bytes of `shape` at `h` levels, from its layout. The
/// test holds each to the writer's bytes.
pub(super) const fn bump_shape(shape: BumpShape, h: u32) -> (u64, u64) {
    match shape {
        BumpShape::RightEdge => right_edge_shape(h),
        BumpShape::CoinbaseSpine => coinbase_spine_shape(h),
        BumpShape::Dense => dense_shape(h),
    }
}

/// Block height 0 and the tree height, then for one level a lone hashed leaf at
/// 0; else level 0 a txid leaf and a duplicate, each level up to the last but
/// one a duplicate, the last a hash at 0.
const fn right_edge_shape(h: u32) -> (u64, u64) {
    if h == 1 {
        return (1, 1 + 1 + 1 + 1 + 1 + 32);
    }
    let pos: u64 = 1 << (h - 1);
    let mut wire = 1 + 1;
    wire += 1 + varint_len(pos) + 1 + 32 + varint_len(pos + 1) + 1;
    let mut l = 1;
    while l < h - 1 {
        wire += 1 + varint_len((pos >> l) + 1) + 1;
        l += 1;
    }
    wire += 1 + 1 + 1 + 32;
    (h as u64 + 1, wire)
}

/// Block height 0 and the tree height, then for one level a lone txid leaf at
/// 0; else level 0 the txid at 0 and a duplicate at 1, each level above a
/// duplicate at 1.
const fn coinbase_spine_shape(h: u32) -> (u64, u64) {
    if h == 1 {
        return (1, 1 + 1 + 1 + 1 + 1 + 32);
    }
    let level_zero = 1 + (1 + 1 + 32) + (1 + 1);
    let above = (h as u64 - 1) * (1 + 1 + 1);
    (h as u64 + 1, 1 + 1 + level_zero + above)
}

/// The duplicates a level of `width_log` (its width `2^width_log`) holds in
/// the dense shape: every offset from 1 to the level's last, at most 252.
const fn dense_duplicates(width_log: u32) -> u64 {
    if width_log >= 8 {
        ONE_BYTE_OFFSET
    } else {
        let last = (1u64 << width_log) - 1;
        if last < ONE_BYTE_OFFSET {
            last
        } else {
            ONE_BYTE_OFFSET
        }
    }
}

/// Block height 0 and the tree height, then each level `l` its leaf count and
/// `dense_duplicates(h - l)` duplicates of one-byte offsets, level 0 the txid
/// at 0 beside them.
const fn dense_shape(h: u32) -> (u64, u64) {
    let mut leaves = 0;
    let mut wire = 1 + 1;
    let mut l = 0;
    while l < h {
        let dups = dense_duplicates(h - l);
        let count = if l == 0 { dups + 1 } else { dups };
        wire += varint_len(count) + dups * FEWEST_LEAF_WIRE;
        if l == 0 {
            wire += 1 + 1 + 32;
        }
        leaves += count;
        l += 1;
    }
    (leaves, wire)
}

/// The wire bytes of `empty_script_tx(n_in, n_out)`.
pub(super) const fn tx_wire(n_in: u64, n_out: u64) -> u64 {
    4 + varint_len(n_in)
        + n_in * FEWEST_INPUT_WIRE
        + varint_len(n_out)
        + n_out * FEWEST_OUTPUT_WIRE
        + 4
}

/// The counts the transaction shapes take, each as `(0, n)`, `(n, 0)`,
/// `(1, n)` and `(n, 1)`, beside `(0, 0)`.
pub(super) const TX_COUNTS: [u64; 9] = [1, 2, 3, 4, 8, 16, 64, 256, 4096];

/// A BUMP shape's figure at `h` levels on a table.
pub(super) const fn bump_k(s: Sizes, shape: BumpShape, h: u32) -> u64 {
    let (leaves, wire) = bump_shape(shape, h);
    ceil_div(s.bump(leaves), wire)
}

/// The rule for a BUMP: a leaf's peak struct bytes over the fewest wire bytes
/// a leaf carries, rounded up. No BUMP the bytes can carry needs more.
pub(super) const fn bump_ceiling(s: Sizes) -> u64 {
    ceil_div(s.leaf_peak(), FEWEST_LEAF_WIRE)
}

/// A BUMP's least admitting multiple on a 64-bit target: a multiple, not a
/// length.
const BUMP_CEILING_SIXTY_FOUR: u64 = 68;

/// A BUMP's least admitting multiple on `wasm32`: a multiple, not a length.
const BUMP_CEILING_WASM32: u64 = 68;

/// A BUMP's least admitting multiple on 32-bit x86: a multiple, not a length.
const BUMP_CEILING_X86_32: u64 = 64;

/// The greatest BUMP figure over 1 to 64 levels and the three shapes.
#[allow(
    clippy::indexing_slicing,
    reason = "each index is below the length its loop compares it to"
)]
pub(super) const fn worst_bump(s: Sizes) -> u64 {
    let mut k = 0;
    let mut i = 0;
    while i < BUMP_SHAPES.len() {
        let mut h = 1;
        while h <= DEEPEST {
            let b = bump_k(s, BUMP_SHAPES[i], h);
            if b > k {
                k = b;
            }
            h += 1;
        }
        i += 1;
    }
    k
}

/// The greatest figure of one shape over 1 to 64 levels.
pub(super) const fn worst_of_shape(s: Sizes, shape: BumpShape) -> u64 {
    let mut k = 0;
    let mut h = 1;
    while h <= DEEPEST {
        let b = bump_k(s, shape, h);
        if b > k {
            k = b;
        }
        h += 1;
    }
    k
}

const fn max(a: u64, b: u64) -> u64 {
    if a > b {
        a
    } else {
        b
    }
}

/// The rule for a transaction: the greatest of its struct over the fewest
/// wire bytes of a transaction, an input's over an input's and an output's
/// over an output's. A transaction's struct bytes over its wire bytes lie
/// between the least and the greatest of these, so none needs more.
pub(super) const fn tx_ceiling(s: Sizes) -> u64 {
    max(
        ceil_div(s.transaction, FEWEST_TX_WIRE),
        max(
            ceil_div(s.input, FEWEST_INPUT_WIRE),
            ceil_div(s.output, FEWEST_OUTPUT_WIRE),
        ),
    )
}

/// The worst transaction of the shapes, `(0, 0)` and every count of
/// `TX_COUNTS` with zero or one of the other.
#[allow(
    clippy::indexing_slicing,
    reason = "each index is below the length its loop compares it to"
)]
pub(super) const fn tx_k(s: Sizes) -> u64 {
    let mut most = ceil_div(s.tx(0, 0), tx_wire(0, 0));
    let mut index = 0;
    while index < TX_COUNTS.len() {
        let n = TX_COUNTS[index];
        let shapes = [(0, n), (n, 0), (1, n), (n, 1)];
        let mut j = 0;
        while j < shapes.len() {
            let (i, o) = shapes[j];
            most = max(most, ceil_div(s.tx(i, o), tx_wire(i, o)));
            j += 1;
        }
        index += 1;
    }
    most
}

/// The worst transaction under the node's rule (at least one input and one
/// output), and the limits its two counts approach (an output's struct over
/// its 9 wire bytes, an input's over its 41).
#[allow(
    clippy::indexing_slicing,
    reason = "each index is below the length its loop compares it to"
)]
pub(super) const fn tx_k_node_rule(s: Sizes) -> u64 {
    let mut most = max(
        ceil_div(s.output, FEWEST_OUTPUT_WIRE),
        ceil_div(s.input, FEWEST_INPUT_WIRE),
    );
    let mut index = 0;
    while index < TX_COUNTS.len() {
        let n = TX_COUNTS[index];
        most = max(most, ceil_div(s.tx(1, n), tx_wire(1, n)));
        most = max(most, ceil_div(s.tx(n, 1), tx_wire(n, 1)));
        index += 1;
    }
    most
}

/// A txid-only entry's figure: a transaction struct for its 33 wire bytes.
pub(super) const fn txid_only_k(s: Sizes) -> u64 {
    ceil_div(s.tx(0, 0), TXID_ONLY_WIRE)
}

/// The multiple at or above which every element the reader admits is
/// admitted on a table: the greatest of the three kinds' ceilings.
pub(super) const fn element_ceiling(s: Sizes) -> u64 {
    max(bump_ceiling(s), max(tx_ceiling(s), txid_only_k(s)))
}

// The figures the rustdoc of `per_element_overhead_multiple` states, computed
// at compile time from each table's sizes: any build of this module holds the
// arithmetic of all three tables, and a struct's size moved fails the build of
// the target it moved on (`THIS_TARGET` above), which is what proves a column.
#[allow(
    clippy::indexing_slicing,
    reason = "each index is below the length its loop compares it to"
)]
const _: () = {
    let tables = [Sizes::SIXTY_FOUR, Sizes::WASM32, Sizes::X86_32];
    let mut i = 0;
    while i < tables.len() {
        let s = tables[i];
        // Each ceiling is reached by a shape the model enumerates.
        assert!(worst_bump(s) == bump_ceiling(s));
        assert!(worst_of_shape(s, BumpShape::Dense) == bump_ceiling(s));
        assert!(tx_k(s) == tx_ceiling(s));
        assert!(element_ceiling(s) == bump_ceiling(s));
        i += 1;
    }
    let sixty_four = Sizes::SIXTY_FOUR;
    let wasm32 = Sizes::WASM32;
    let x86_32 = Sizes::X86_32;
    // A leaf's peak struct bytes: 136 on 64-bit and wasm32, 128 on 32-bit x86.
    assert!(bump_ceiling(sixty_four) == BUMP_CEILING_SIXTY_FOUR);
    assert!(bump_ceiling(wasm32) == BUMP_CEILING_WASM32);
    assert!(bump_ceiling(x86_32) == BUMP_CEILING_X86_32);
    // The coinbase proof at 64 levels, every sibling a duplicate.
    assert!(bump_k(sixty_four, BumpShape::CoinbaseSpine, 64) == 39);
    assert!(bump_k(wasm32, BumpShape::CoinbaseSpine, 64) == 39);
    assert!(bump_k(x86_32, BumpShape::CoinbaseSpine, 64) == 37);
    // The proof of a block's last transaction, the earlier text's shape.
    assert!(worst_of_shape(sixty_four, BumpShape::RightEdge) == 19);
    assert!(worst_of_shape(wasm32, BumpShape::RightEdge) == 19);
    assert!(worst_of_shape(x86_32, BumpShape::RightEdge) == 18);
    // A transaction with no input and no output; under the node's rule.
    assert!(tx_ceiling(sixty_four) == 25 && tx_ceiling(wasm32) == 16);
    assert!(tx_ceiling(x86_32) == 16);
    assert!(tx_k_node_rule(sixty_four) == 14 && tx_k_node_rule(wasm32) == 8);
    assert!(tx_k_node_rule(x86_32) == 8);
    // A txid-only entry.
    assert!(txid_only_k(sixty_four) == 8 && txid_only_k(wasm32) == 5);
    assert!(txid_only_k(x86_32) == 5);
    // The multiple a caller plans by is the greatest over the targets: 68.
    assert!(
        max(
            element_ceiling(sixty_four),
            max(element_ceiling(wasm32), element_ceiling(x86_32))
        ) == BUMP_CEILING_SIXTY_FOUR
    );
};

//! The struct sizes the proportional parse budget's charge is made of, by
//! target, and the figures the rustdoc of
//! [`BeefParseBudget::per_element_overhead_multiple`](super::BeefParseBudget::per_element_overhead_multiple)
//! states, proved at compile time (bsv-rs #1293). Built with the library, so a
//! build or `cargo check` for a target proves its column: the table of the
//! build's own target is chosen by `cfg` (a target with none does not build)
//! and held to the build's own `size_of` by a `const` assertion, and every
//! figure of every table is a `const` assertion over its sizes and the wire
//! layout of its shapes. The module's tests (`ratio_tests.rs`) hold the layout
//! to the bytes this crate's writers write and each figure to its door.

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
        leaves * (self.stream_leaf + self.path_leaf + self.hash)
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

/// The leaves and wire bytes of `right_edge_bump(h)`, from its layout: block
/// height 0 and the tree height, then for one level a lone hashed leaf at 0;
/// else level 0 a txid leaf and a duplicate, each level up to the last but one
/// a duplicate, the last a hash at 0. The test holds it to the writer's bytes.
pub(super) const fn bump_shape(h: u32) -> (u64, u64) {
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

/// The wire bytes of `empty_script_tx(n_in, n_out)`.
pub(super) const fn tx_wire(n_in: u64, n_out: u64) -> u64 {
    4 + varint_len(n_in) + n_in * 41 + varint_len(n_out) + n_out * 9 + 4
}

/// The counts the transaction shapes take, each as `(1, n)` and `(n, 1)`.
pub(super) const TX_COUNTS: [u64; 9] = [1, 2, 3, 4, 8, 16, 64, 256, 4096];

/// A BUMP's figure at `h` levels on a table.
pub(super) const fn bump_k(s: Sizes, h: u32) -> u64 {
    let (leaves, wire) = bump_shape(h);
    ceil_div(s.bump(leaves), wire)
}

/// The worst transaction of the shapes and the limits its two counts approach
/// (an output's struct over its 9 wire bytes, an input's over its 41).
pub(super) const fn tx_k(sizes: Sizes) -> u64 {
    let mut most = ceil_div(sizes.output, 9);
    let by_inputs = ceil_div(sizes.input, 41);
    if by_inputs > most {
        most = by_inputs;
    }
    let mut index = 0;
    while index < TX_COUNTS.len() {
        let count = TX_COUNTS[index];
        let one_in = ceil_div(sizes.tx(1, count), tx_wire(1, count));
        let one_out = ceil_div(sizes.tx(count, 1), tx_wire(count, 1));
        if one_in > most {
            most = one_in;
        }
        if one_out > most {
            most = one_out;
        }
        index += 1;
    }
    most
}

/// A txid-only entry's figure: a transaction struct for 33 wire bytes.
pub(super) const fn txid_only_k(s: Sizes) -> u64 {
    ceil_div(s.tx(0, 0), 33)
}

/// The greatest BUMP figure over 1 to 64 levels.
pub(super) const fn worst_bump(s: Sizes) -> u64 {
    let mut k = 0;
    let mut h = 1;
    while h <= DEEPEST {
        let b = bump_k(s, h);
        if b > k {
            k = b;
        }
        h += 1;
    }
    k
}

/// Whether, for every level count, `bump_k(s, h) >= at_least` (and, when
/// `exactly` is set, `== at_least`) holds at exactly the levels `lo..=hi`.
pub(super) const fn levels_are(s: Sizes, at_least: u64, exactly: bool, lo: u32, hi: u32) -> bool {
    let mut h = 1;
    while h <= DEEPEST {
        let k = bump_k(s, h);
        let hit = if exactly {
            k == at_least
        } else {
            k >= at_least
        };
        if hit != (lo <= h && h <= hi) {
            return false;
        }
        h += 1;
    }
    true
}

// The figures the rustdoc of `per_element_overhead_multiple` states, proved at
// compile time from each table's sizes: `cargo check --tests` on any target
// proves all three columns, and a struct's size moved fails the build of the
// target it moved on (`THIS_TARGET` above).
const _: () = {
    let sixty_four = Sizes::SIXTY_FOUR;
    let wasm32 = Sizes::WASM32;
    let x86_32 = Sizes::X86_32;
    // 64-bit and wasm32: a leaf's three structs are 136 bytes on both.
    assert!(worst_bump(sixty_four) == 19 && worst_bump(wasm32) == 19);
    assert!(levels_are(sixty_four, 19, true, 30, 32));
    assert!(levels_are(wasm32, 19, true, 30, 32));
    assert!(levels_are(sixty_four, 18, false, 16, 35));
    assert!(levels_are(wasm32, 18, false, 16, 35));
    assert!(bump_k(sixty_four, 20) == 18 && bump_k(wasm32, 20) == 18);
    assert!(bump_k(sixty_four, 64) == 15 && bump_k(wasm32, 64) == 15);
    assert!(bump_k(sixty_four, 1) == 4 && bump_k(wasm32, 1) == 4);
    assert!(txid_only_k(sixty_four) == 8 && tx_k(sixty_four) == 14);
    assert!(txid_only_k(wasm32) == 5 && tx_k(wasm32) == 8);
    // 32-bit x86: a leaf's three structs are 128 bytes, so a BUMP's figures
    // are lower and its deepest ratio is reached at 32 levels alone.
    assert!(worst_bump(x86_32) == 18);
    assert!(levels_are(x86_32, 18, true, 32, 32));
    assert!(levels_are(x86_32, 17, false, 16, 35));
    assert!(bump_k(x86_32, 20) == 17);
    assert!(bump_k(x86_32, 64) == 14);
    assert!(bump_k(x86_32, 1) == 4);
    assert!(txid_only_k(x86_32) == 5 && tx_k(x86_32) == 8);
    // The multiple a caller plans by is the greatest over the targets: 19.
    assert!(worst_bump(sixty_four) >= tx_k(sixty_four));
    assert!(worst_bump(sixty_four) >= txid_only_k(sixty_four));
    assert!(worst_bump(wasm32) <= 19 && tx_k(wasm32) <= 19 && txid_only_k(wasm32) <= 19);
    assert!(worst_bump(x86_32) <= 19 && tx_k(x86_32) <= 19 && txid_only_k(x86_32) <= 19);
};

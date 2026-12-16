#![cfg(test)]
//! The sizing figures of the proportional parse budget (bsv-rs #1293): the
//! per-element struct overhead over its own wire bytes of every kind of element
//! at its worst shape the reader admits, computed from the types' own sizes on
//! the build the test runs on, each figure held by the door itself (admitted at
//! its ceiling, refused one under it, the refusal naming the element's own wire
//! span and overhead), and the figures the rustdoc of
//! [`BeefParseBudget::per_element_overhead_multiple`] states, each a `const`
//! assertion of the sizes module: the table of the build's own target is chosen
//! by `cfg` and held to its sizes by a `const` assertion, so a build for a
//! target proves its column (the module's doc names the job of each).
//!
//! The figures are the reader's: an element is counted when the reader admits
//! it, whatever a block holds. A BUMP's ceiling is a leaf's peak struct bytes
//! over the two wire bytes a duplicate leaf of a one-byte offset carries, and a
//! BUMP that holds such a duplicate at every one-byte offset of every level
//! reaches it; a transaction's is its struct over the ten wire bytes of a
//! transaction with no input and no output, which the reader parses. Beside the
//! shapes the model names, a sweep of proofs generated across level counts,
//! leaf positions, block sizes and block heights, with and without duplicates
//! added and with a duplicate at every one-byte offset of every level, holds
//! that none needs more than the stated ceiling and that the worst needs it
//! exactly. What an element needs is the least multiple that admits it, its
//! overhead over its wire bytes rounded up. Every fixture is built by this
//! crate's own writers.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use super::sizes::{
    bump_ceiling, bump_k, bump_shape, ceil_div, element_ceiling, tx_ceiling, tx_wire, txid_only_k,
    BumpShape, Sizes, BUMP_SHAPES, DEEPEST, ONE_BYTE_OFFSET, THIS_TARGET, TX_COUNTS,
};
use super::*;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{
    Beef, MerklePath, Transaction, TransactionInput, TransactionOutput, Txid,
};

fn parse_limit<T>(r: &Result<T>) -> bool {
    matches!(r, Err(crate::Error::BeefElementResourceLimit(_)))
}

/// Whether `r` is the proportional refusal of one element of `wire` wire bytes
/// and `overhead` bytes of overhead: the span the charge judged is the
/// element's own, to the byte.
fn refused_naming<T>(r: &Result<T>, wire: u64, overhead: u64) -> bool {
    let want = format!("one element of {wire} wire bytes would retain {overhead} bytes");
    matches!(r, Err(crate::Error::BeefElementResourceLimit(m)) if m.contains(&want))
}

/// A transaction of `n_in` inputs and `n_out` outputs, every script empty: the
/// fewest wire bytes a transaction of those counts can carry.
fn empty_script_tx(n_in: u32, n_out: u32) -> Vec<u8> {
    let mut tx = Transaction::new();
    for i in 0..n_in {
        let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), i);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    for _ in 0..n_out {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    tx.to_binary()
}

/// A hash no walk reads back, distinct by `n`.
fn some_hash(n: u64) -> MerkleHash {
    let mut b = [0x5a; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    MerkleHash::from_wire_bytes(b)
}

/// The levels of `shape` at `h` levels proving `txid`, as the model lays them
/// out: the block's last transaction of `2^(h-1) + 1` with every sibling
/// below the top a duplicate; the leftmost leaf with every sibling a
/// duplicate; or the leftmost leaf with every one-byte offset of every level
/// held by a duplicate. For one level, a lone leaf at 0.
fn shape_levels(shape: BumpShape, h: u32, txid: Txid) -> Vec<Vec<MerklePathLeaf>> {
    if h == 1 && shape != BumpShape::Dense {
        return vec![vec![MerklePathLeaf::new_txid(0, txid)]];
    }
    match shape {
        BumpShape::RightEdge => {
            let pos: u64 = 1 << (h - 1);
            let mut path = vec![vec![
                MerklePathLeaf::new_txid(pos, txid),
                MerklePathLeaf::new_duplicate(pos + 1),
            ]];
            for l in 1..h - 1 {
                path.push(vec![MerklePathLeaf::new_duplicate((pos >> l) + 1)]);
            }
            path.push(vec![MerklePathLeaf::new(0, some_hash(9))]);
            path
        }
        BumpShape::CoinbaseSpine => {
            let mut path = vec![vec![
                MerklePathLeaf::new_txid(0, txid),
                MerklePathLeaf::new_duplicate(1),
            ]];
            for _ in 1..h {
                path.push(vec![MerklePathLeaf::new_duplicate(1)]);
            }
            path
        }
        BumpShape::Dense => (0..h)
            .map(|l| {
                let width_log = h - l;
                let last = if width_log >= 8 {
                    ONE_BYTE_OFFSET
                } else {
                    ((1u64 << width_log) - 1).min(ONE_BYTE_OFFSET)
                };
                let mut level = Vec::new();
                if l == 0 {
                    level.push(MerklePathLeaf::new_txid(0, txid));
                }
                level.extend((1..=last).map(MerklePathLeaf::new_duplicate));
                level
            })
            .collect(),
    }
}

/// `shape` at `h` levels written by the merkle-path writer, at block height 0.
fn shape_bump(shape: BumpShape, h: u32) -> Vec<u8> {
    let levels = shape_levels(shape, h, "33".repeat(32).parse().unwrap());
    MerklePath::new_unchecked(0, levels)
        .unwrap()
        .to_binary()
        .unwrap()
}

/// A transaction's figure, held at the transaction door: its ceiling admits it,
/// one under refuses it.
fn tx_figure(bytes: &[u8]) -> u64 {
    let mut r = crate::primitives::Reader::new(bytes);
    // The proportional form judges the per-element overhead the scan's input and
    // output counts imply ([`tx_entry_heap`]), not the committed heap the fixed
    // and shared forms accumulate.
    let (n_in, n_out) = scan_one_tx(&mut r).unwrap();
    let overhead = tx_entry_heap(n_in, n_out);
    let k = ceil_div(overhead, bytes.len() as u64);
    let at = Transaction::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(at.is_ok(), "a transaction is admitted at its ceiling");
    let under = Transaction::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    let wire = bytes.len() as u64;
    assert!(
        refused_naming(&under, wire, overhead),
        "refused one under it"
    );
    k
}

/// A BUMP's figure, held at the merkle-path door the same way.
fn bump_figure(bytes: &[u8]) -> u64 {
    let mut r = crate::primitives::Reader::new(bytes);
    let leaves = scan_one_bump(&mut r).unwrap().0;
    let overhead = leaves * peak_heap_per_leaf();
    let k = ceil_div(overhead, bytes.len() as u64);
    let at = MerklePath::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(
        at.is_ok(),
        "a BUMP the reader admits is admitted at its ceiling"
    );
    let under = MerklePath::from_binary_with_parse_budget(
        bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    let wire = bytes.len() as u64;
    assert!(
        refused_naming(&under, wire, overhead),
        "refused one under it"
    );
    k
}

/// The figure of a txid-only entry: a transaction struct for its 33 wire bytes
/// (the format byte and the txid), held at the BEEF door.
fn txid_only_figure() -> u64 {
    let mut beef = Beef::new();
    beef.merge_txid_only("22".repeat(32).parse().unwrap());
    let bytes = beef.to_binary().unwrap();
    let k = ceil_div(tx_entry_heap(0, 0), 33);
    let at = Beef::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_element_overhead_multiple(k),
    );
    assert!(
        !parse_limit(&at),
        "a txid-only entry is admitted at its ceiling"
    );
    let under = Beef::from_binary_with_parse_budget(
        &bytes,
        &BeefParseBudget::per_element_overhead_multiple(k - 1),
    );
    let overhead = tx_entry_heap(0, 0);
    assert!(refused_naming(&under, 33, overhead), "refused one under it");
    k
}

/// The figures on the build this test runs on, held by the doors: every shape
/// the const figures are computed from is written by this crate's writers and
/// its wire bytes and leaves read back equal to the const layout, and each
/// door admits it at this target's figure and refuses it one under. The
/// figures of every target are `const` assertions of the sizes module.
#[test]
fn every_element_kind_has_its_measured_figure_1293() {
    let mut tx_shapes = vec![(0, 0)];
    for n in TX_COUNTS {
        let n32 = u32::try_from(n).expect("a small count");
        tx_shapes.extend([(0, n32), (n32, 0), (1, n32), (n32, 1)]);
    }
    for (n_in, n_out) in tx_shapes {
        let bytes = empty_script_tx(n_in, n_out);
        let (i, o) = (u64::from(n_in), u64::from(n_out));
        assert_eq!(bytes.len() as u64, tx_wire(i, o), "{n_in} in, {n_out} out");
        let k = tx_figure(&bytes);
        assert_eq!(
            k,
            ceil_div(THIS_TARGET.tx(i, o), tx_wire(i, o)),
            "the transaction door, {n_in} in, {n_out} out"
        );
        assert!(k <= tx_ceiling(THIS_TARGET), "{n_in} in, {n_out} out");
    }
    for shape in BUMP_SHAPES {
        for h in 1..=DEEPEST {
            let bytes = shape_bump(shape, h);
            let mut r = crate::primitives::Reader::new(&bytes);
            let scanned = scan_one_bump(&mut r);
            assert_eq!(
                scanned.map(|s| (s.0, bytes.len() as u64)),
                Some(bump_shape(shape, h)),
                "{shape:?} of {h} levels"
            );
            assert!(MerklePath::from_binary(&bytes).is_ok(), "{shape:?} {h}");
            assert_eq!(
                bump_figure(&bytes),
                bump_k(THIS_TARGET, shape, h),
                "{shape:?} of {h} levels"
            );
        }
    }
    assert_eq!(txid_only_figure(), txid_only_k(THIS_TARGET), "txid-only");
}

/// The worst BUMP the reader admits, built by this crate's writers (a path
/// through `MerklePath::new_unchecked`, a BEEF through `Beef::merge_bump`,
/// `Beef::merge_transaction` and `Beef::to_binary`), is admitted at the stated
/// BUMP ceiling and refused one under it, at the merkle-path door and inside
/// the BEEF; and a transaction with no input and no output, the worst the
/// reader parses, at the stated transaction ceiling. The multiple a caller
/// plans by, the greatest over the kinds, admits both.
#[test]
fn the_worst_shapes_are_admitted_at_the_stated_ceilings_and_refused_under_them_1293() {
    let stated = bump_ceiling(THIS_TARGET);
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, LockingScript::new()))
        .unwrap();
    let path =
        MerklePath::new_unchecked(0, shape_levels(BumpShape::Dense, DEEPEST, tx.txid())).unwrap();
    let bump = path.to_binary().unwrap();
    let mut r = crate::primitives::Reader::new(&bump);
    let overhead = scan_one_bump(&mut r).unwrap().0 * peak_heap_per_leaf();
    let wire = bump.len() as u64;
    assert_eq!(
        ceil_div(overhead, wire),
        stated,
        "the shape reaches the ceiling"
    );

    let at = |k| {
        MerklePath::from_binary_with_parse_budget(
            &bump,
            &BeefParseBudget::per_element_overhead_multiple(k),
        )
    };
    assert!(at(stated).is_ok(), "admitted at the stated ceiling");
    assert!(
        refused_naming(&at(stated - 1), wire, overhead),
        "refused one under"
    );

    let mut beef = Beef::new();
    beef.merge_bump(path);
    beef.merge_transaction(tx);
    let bytes = beef.to_binary().unwrap();
    assert!(
        bytes.windows(bump.len()).any(|w| w == bump.as_slice()),
        "the BEEF carries the BUMP as written"
    );
    let in_beef = |k| {
        Beef::from_binary_with_parse_budget(
            &bytes,
            &BeefParseBudget::per_element_overhead_multiple(k),
        )
    };
    assert!(
        in_beef(stated).is_ok(),
        "the BEEF is admitted at the ceiling"
    );
    assert!(
        refused_naming(&in_beef(stated - 1), wire, overhead),
        "the BEEF is refused one under, at the BUMP"
    );
    assert!(in_beef(element_ceiling(THIS_TARGET)).is_ok());

    let empty = Transaction::new().to_binary();
    assert_eq!(empty.len(), 10, "the fewest wire bytes of a transaction");
    assert_eq!(tx_figure(&empty), tx_ceiling(THIS_TARGET));
    assert!(Transaction::from_binary_with_parse_budget(
        &empty,
        &BeefParseBudget::per_element_overhead_multiple(element_ceiling(THIS_TARGET))
    )
    .is_ok());
}

/// A seeded stream for the sweep.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// A value in `lo..hi` (`hi > lo`).
    fn within(&mut self, lo: u128, hi: u128) -> u128 {
        lo + u128::from(self.next()) % (hi - lo)
    }
}

/// The duplicates a generated proof carries beside the nodes its walk needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fill {
    /// None.
    Bare,
    /// Every odd one-byte offset of every level that no node of the proof is
    /// next to or above or below.
    Odd,
    /// Every one-byte offset of every level (to the level's width, at most 252)
    /// but the walk's own node there: each sibling the walk needs a duplicate
    /// too, the dense shape that reaches the BUMP ceiling.
    Dense,
}

/// The highest one-byte offset of a level `width_log` holds (its width
/// `2^width_log`).
fn last_one_byte_offset(width_log: u32) -> u64 {
    if width_log >= 8 {
        ONE_BYTE_OFFSET
    } else {
        ((1u64 << width_log) - 1).min(ONE_BYTE_OFFSET)
    }
}

/// The proof of the transaction at `position` in a block of `n` transactions
/// (`2^(h-1) < n <= 2^h`, `h` levels), each sibling the walk needs a hash where
/// the level holds it and a duplicate where it does not, and the duplicates
/// `fill` names besides.
fn generated_proof(h: u32, n: u128, position: u64, fill: Fill) -> Vec<Vec<MerklePathLeaf>> {
    let txid: Txid = "44".repeat(32).parse().unwrap();
    if fill == Fill::Dense {
        return (0..h)
            .map(|l| {
                let index = position >> l;
                let mut level = Vec::new();
                if l == 0 {
                    level.push(MerklePathLeaf::new_txid(index, txid));
                }
                let last = last_one_byte_offset(h - l);
                level.extend(
                    (0..=last)
                        .filter(|&o| o != index)
                        .map(MerklePathLeaf::new_duplicate),
                );
                if (index ^ 1) > last {
                    level.push(MerklePathLeaf::new_duplicate(index ^ 1));
                }
                level.sort_by_key(|leaf| leaf.offset);
                level
            })
            .collect();
    }
    let mut levels: Vec<Vec<MerklePathLeaf>> = Vec::new();
    for l in 0..h {
        let index = position >> l;
        let width = n.div_ceil(1u128 << l);
        let sibling = index ^ 1;
        let mut level = Vec::new();
        if l == 0 {
            level.push(MerklePathLeaf::new_txid(index, txid));
        }
        if u128::from(sibling) < width {
            level.push(MerklePathLeaf::new(sibling, some_hash(u64::from(l))));
        } else {
            level.push(MerklePathLeaf::new_duplicate(sibling));
        }
        levels.push(level);
    }
    if fill == Fill::Odd {
        let held: Vec<Vec<u64>> = levels
            .iter()
            .map(|level| level.iter().map(|leaf| leaf.offset).collect())
            .collect();
        for l in 0..h as usize {
            let last = last_one_byte_offset(h - l as u32);
            for o in (1..=last).step_by(2) {
                let near = held[l].contains(&o) || held[l].contains(&(o - 1));
                let above = l + 1 < held.len() && held[l + 1].contains(&(o >> 1));
                let below =
                    l > 0 && (held[l - 1].contains(&(2 * o)) || held[l - 1].contains(&(2 * o + 1)));
                if !near && !above && !below {
                    levels[l].push(MerklePathLeaf::new_duplicate(o));
                }
            }
        }
    }
    for level in &mut levels {
        level.sort_by_key(|leaf| leaf.offset);
    }
    levels
}

/// The stated BUMP ceiling holds over proofs this crate's writers build across
/// every level count from 1 to 64, the leaf at position 0, 1, the last and the
/// middle position and one drawn, the block of `2^(h-1) + 1` transactions, of
/// `2^h` and of a drawn count between, at block height 0, 252 (the widest one
/// byte writes) and `u32::MAX` (the widest of all), with and without duplicates
/// added at every free odd one-byte offset, and at block height 0 with a
/// duplicate at every one-byte offset of every level (the dense shape): each is
/// admitted by the reader, needs (the least multiple that admits it) no more
/// than the stated ceiling and is admitted at it, and the most any needs is the
/// stated ceiling itself. On the model of before, which placed the leaf at the
/// block's last transaction alone, the stated ceiling is under what these
/// proofs need.
#[test]
fn no_generated_proof_needs_more_than_the_stated_ceiling_1293() {
    let stated = bump_ceiling(THIS_TARGET);
    let mut draw = Draw(0x1293_0bad_5eed_cafe);
    let mut cases = 0u32;
    let mut most = 0u64;
    for h in 1..=DEEPEST {
        let full = 1u128 << h;
        let fewest = (full >> 1) + 1;
        let drawn_n = if fewest < full {
            draw.within(fewest, full)
        } else {
            full
        };
        for n in [fewest.max(2), full, drawn_n] {
            let last = u64::try_from(n - 1).unwrap();
            let drawn = u64::try_from(draw.within(0, n)).unwrap();
            let mut positions = vec![0, 1, last, last / 2, drawn];
            positions.sort_unstable();
            positions.dedup();
            for &position in &positions {
                for (block_height, fill) in [
                    (0u32, Fill::Bare),
                    (252, Fill::Bare),
                    (u32::MAX, Fill::Bare),
                    (0, Fill::Odd),
                    (0, Fill::Dense),
                ] {
                    if fill != Fill::Bare
                        && !(position == 0 || position == last || position == drawn)
                    {
                        continue;
                    }
                    let levels = generated_proof(h, n, position, fill);
                    let bytes = MerklePath::new_unchecked(block_height, levels)
                        .unwrap()
                        .to_binary()
                        .unwrap();
                    assert!(
                        MerklePath::from_binary(&bytes).is_ok(),
                        "the reader admits h {h} n {n} position {position} fill {fill:?}"
                    );
                    let mut r = crate::primitives::Reader::new(&bytes);
                    let leaves = scan_one_bump(&mut r).unwrap().0;
                    let need = ceil_div(leaves * peak_heap_per_leaf(), bytes.len() as u64);
                    most = most.max(need);
                    assert!(
                        need <= stated,
                        "h {h} n {n} position {position} height {block_height} fill {fill:?} \
                         needs {need}, over the stated {stated}"
                    );
                    assert!(
                        MerklePath::from_binary_with_parse_budget(
                            &bytes,
                            &BeefParseBudget::per_element_overhead_multiple(stated)
                        )
                        .is_ok(),
                        "admitted at the stated ceiling"
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 3_969, "the sweep's cases");
    assert_eq!(
        most, stated,
        "the worst proof of the sweep needs the stated ceiling, no less"
    );
}

/// The rustdoc of `per_element_overhead_multiple` states the figures the size
/// tables compute: each row's three columns and the greatest over them.
#[test]
fn the_rustdoc_states_the_computed_figures_1293() {
    let doc = include_str!("../../parse_budget_forms.rs");
    let tables = [Sizes::SIXTY_FOUR, Sizes::WASM32, Sizes::X86_32];
    let row = |name: &str, figure: fn(Sizes) -> u64| {
        let line = doc
            .lines()
            .find(|l| l.contains(name))
            .unwrap_or_else(|| panic!("the rustdoc has no row {name}"));
        let [a, b, c] = tables.map(figure);
        assert!(line.ends_with(&format!("| {a} | {b} | {c} |")), "{line}");
    };
    row("| A txid-only BEEF entry", txid_only_k);
    row(
        "| A raw transaction with no input and no output",
        tx_ceiling,
    );
    row("| A BUMP holding a duplicate leaf", bump_ceiling);
    let most = tables.map(element_ceiling).into_iter().max().unwrap();
    assert!(doc.contains(&format!("So {most}, the greatest")), "{most}");
}

/// The levels at which `shape` reaches its worst figure on a table, as the
/// least and the greatest; the levels between them reach it too.
fn levels_at_worst(s: Sizes, shape: BumpShape) -> (u32, u32) {
    let worst = super::sizes::worst_of_shape(s, shape);
    let at: Vec<u32> = (1..=DEEPEST)
        .filter(|&h| bump_k(s, shape, h) == worst)
        .collect();
    let (lo, hi) = (at[0], at[at.len() - 1]);
    assert_eq!(
        at.len() as u32,
        hi - lo + 1,
        "{shape:?} reaches its worst on a run"
    );
    (lo, hi)
}

/// The figures of the rustdoc's parenthetical and of its sentence on what a
/// smaller multiple refuses are the ones the size tables compute, each in the
/// column the text gives it.
#[test]
fn the_rustdoc_states_the_computed_figures_in_its_prose_1293() {
    let doc = include_str!("../../parse_budget_forms.rs");
    let flat = doc
        .lines()
        .map(|l| l.trim().trim_start_matches("///").trim())
        .collect::<Vec<_>>()
        .join(" ");
    let says = |text: String| assert!(flat.contains(&text), "the rustdoc does not say: {text}");
    let tables = [Sizes::SIXTY_FOUR, Sizes::WASM32, Sizes::X86_32];
    let figures = |f: &dyn Fn(Sizes) -> u64| tables.map(f);

    // The parenthetical.
    let [a, b, c] = figures(&super::sizes::tx_k_node_rule);
    says(format!(
        "many empty-script outputs its worst: {a}, {b} and {c}."
    ));
    let spine = |s| bump_k(s, BumpShape::CoinbaseSpine, DEEPEST);
    let [a, b, c] = figures(&spine);
    says(format!("at {DEEPEST} levels: {a}, {b} and {c};"));
    let edge = |s| super::sizes::worst_of_shape(s, BumpShape::RightEdge);
    let [a, b, c] = figures(&edge);
    let [r64, rw, rx] = tables.map(|s| levels_at_worst(s, BumpShape::RightEdge));
    let run = |(lo, hi): (u32, u32)| {
        if lo == hi {
            format!("{lo}")
        } else {
            format!("{lo} to {hi}")
        }
    };
    assert_eq!(r64, rw, "the 64-bit and wasm32 columns share their levels");
    let levels = if rx == r64 {
        format!("{} levels", run(r64))
    } else {
        format!("{} levels ({} on 32-bit x86)", run(r64), run(rx))
    };
    says(format!("a duplicate, at {levels}: {a}, {b} and {c}."));
    let sizes_source = include_str!("../../parse_budget_sizes.rs");
    let align = |arm: &str| {
        let at = sizes_source.find(arm).unwrap();
        let before = &sizes_source[..at];
        let from = before.rfind("align_of::<u64>() == ").unwrap() + "align_of::<u64>() == ".len();
        before[from..].split(')').next().unwrap().to_owned()
    };
    let (w, x) = (align("Sizes::WASM32\n};"), align("Sizes::X86_32\n};"));
    says(format!(
        "a `u64` aligns to {w} on `wasm32`, to {x} on 32-bit x86"
    ));

    // The sentence on what a smaller multiple refuses: the parenthetical is
    // the column whose figure differs from the 64-bit one.
    let [b64, bw, bx] = figures(&bump_ceiling);
    assert_eq!(b64, bw);
    says(format!(
        "under {b64} ({bx} on 32-bit x86) a BUMP dense in duplicate leaves"
    ));
    let [s64, sw, sx] = figures(&spine);
    assert_eq!(s64, sw);
    says(format!(
        "under {s64} ({sx} on 32-bit x86) a proof of a block's leftmost transaction of {DEEPEST} levels"
    ));
    let [t64, tw, tx] = figures(&tx_ceiling);
    assert_eq!(tw, tx);
    says(format!(
        "under {t64} ({tw} on `wasm32` and 32-bit x86) a transaction with no input and no output"
    ));
    let [n64, nw, nx] = figures(&super::sizes::tx_k_node_rule);
    assert_eq!(nw, nx);
    says(format!(
        "under {n64} ({nw} on `wasm32` and 32-bit x86) one of many empty-script outputs"
    ));
    let [x64, xw, xx] = figures(&txid_only_k);
    assert_eq!(xw, xx);
    says(format!(
        "under {x64} ({xw} on `wasm32` and 32-bit x86) a txid-only entry"
    ));
}

/// The wasm32 column is proven by the library's own build for that target, so
/// the size table and its `const` assertions are in the library's module tree
/// there: the declaration of `sizes` carries exactly its three attributes, the
/// one `cfg` naming `wasm32`, and nothing above it (the module `parse_budget`
/// in `beef`, the file's own inner attributes) leaves it out on that target.
#[test]
fn the_sizes_module_builds_with_the_wasm32_library_1293() {
    let parent = include_str!("../parse_budget.rs");
    let lines: Vec<&str> = parent.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == "mod sizes;")
        .expect("mod sizes;");
    let attributes: Vec<&str> = lines[..at]
        .iter()
        .rev()
        .map(|l| l.trim())
        .take_while(|l| l.starts_with("#["))
        .collect();
    assert_eq!(
        attributes,
        [
            "#[path = \"../parse_budget_sizes.rs\"]",
            "#[cfg_attr(not(test), allow(dead_code, reason = \"the tests read it\"))]",
            "#[cfg(any(test, target_arch = \"wasm32\"))]",
        ],
        "the declaration of the size table's module"
    );
    let beef = include_str!("../../beef.rs");
    let beef_lines: Vec<&str> = beef.lines().collect();
    let at = beef_lines
        .iter()
        .position(|l| l.trim() == "mod parse_budget;")
        .expect("mod parse_budget;");
    let above = beef_lines[..at]
        .iter()
        .rev()
        .map(|l| l.trim())
        .find(|l| !l.starts_with("//"))
        .unwrap_or("");
    assert!(
        !above.starts_with("#["),
        "no attribute on `mod parse_budget;`: {above}"
    );
    for (name, source) in [
        ("parse_budget.rs", parent),
        (
            "parse_budget_sizes.rs",
            include_str!("../../parse_budget_sizes.rs"),
        ),
    ] {
        // An inner `cfg` would leave the file out; a `cfg_attr` (the
        // lint denials, #1335) leaves it in on every target.
        assert!(!source.contains("#![cfg("), "{name} carries an inner cfg");
    }
}

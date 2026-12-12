//! The root of a BUMP, folded bottom up (the Lean's `Bump.root` and `climb`).
//!
//! Split out of `beef_stream.rs` to keep each file under the ratchet's line
//! ceiling, as `beef_stream/reason.rs` sits beside the stream it serves. A pure
//! move of the `pair`/`PathNode`/`bump_root` block: no line of logic changes,
//! only the module header and the imports the block needs on its own.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{Hash32, SeededHashMap, SeededState};
use crate::transaction::merkle_path_walk::pair_decodes_as_transaction;

use super::{Leaf, Node, Reason, Refusal};

// ---------------------------------------------------------------------------
// The root of a BUMP
// ---------------------------------------------------------------------------

/// The parent of two nodes: the double SHA-256 of left then right.
fn pair(left: &Hash32, right: &Hash32) -> Hash32 {
    crate::block::merkle_parent(left, right)
}

/// A node on a hashed leaf's path: its offset at the current level, its hash,
/// the stream offset of the level-0 leaf whose path it is on, and whether the
/// reference's walk can compute it as another path's sibling: not when it
/// rests on a duplicate at an even offset (bsv-rs#167).
struct PathNode {
    offset: u64,
    hash: Hash32,
    at: u64,
    whole: bool,
}

/// The root of a BUMP, bottom up, one level at a time (the Lean's `Bump.root`
/// and `climb`). The path nodes of a level are the nodes the hashed leaves of
/// level 0 climb through; each one's sibling is the leaf the level carries at
/// `offset ^ 1` or, when the level carries none there, the path node computed
/// at that offset from the level below; every path node agrees with whatever
/// the level carries at its own offset. A duplicate sibling, at either
/// offset, pairs the node with itself (`ts-stack@edf6e03` `MerklePath.ts:60`);
/// a computed sibling that rests on a duplicate at an even offset, a left
/// node with no hash, is `LeftDuplicateBelow`, where the reference's walk
/// gives up (`:58`, `:628-631`; bsv-rs#167). Two map operations per leaf and
/// a constant number per path node per level: linear in the BUMP.
///
/// The maps are keyed by offsets a stranger chose, so they keep the standard
/// library's keyed hasher. `check_steps` (the BEEF-proving callers) refuses a
/// step whose two nodes decode as a transaction (`StepIsTransaction`, BRC-240).
pub(crate) fn bump_root(
    offset: u64,
    levels: &[Vec<Leaf>],
    check_steps: bool,
) -> Result<Hash32, Refusal> {
    let Some(bottom) = levels.first() else {
        return Err(Refusal::new(offset, Reason::TreeHeightZero));
    };
    let mut needed: Vec<PathNode> = bottom
        .iter()
        .filter_map(|l| match l.node {
            Node::Hash(hash) => Some(PathNode {
                offset: l.offset,
                hash,
                at: l.at,
                whole: true,
            }),
            Node::Duplicate => None,
        })
        .collect();
    let Some(first_at) = needed.first().map(|n| n.at) else {
        return Err(Refusal::new(offset, Reason::NoTxidAtLevelZero));
    };

    // The Lean's Bump.lone?: a block with only one transaction. Its merkle root is that txid, so its
    // BUMP is one level holding the one leaf at offset 0 and nothing to pair
    // it with (the reference, `ts-stack@edf6e03 MerklePath.ts:345,390-391`;
    // `MerklePath::from_coinbase_txid` writes this shape). Other lone-leaf
    // shapes still require their sibling.
    if let [only] = levels {
        if let [Leaf {
            offset: 0,
            node: Node::Hash(txid),
            ..
        }] = only.as_slice()
        {
            return Ok(*txid);
        }
    }

    for (level, leaves) in levels.iter().enumerate() {
        let level = u8::try_from(level).unwrap_or(u8::MAX);
        let next = climb_level(level, leaves, &needed, check_steps)?;
        needed = next;
    }

    root_of(levels, &needed, first_at)
}

/// One level of [`bump_root`]'s climb: the path nodes of the level above,
/// from this level's leaves and the path nodes `needed` that reach it.
fn climb_level(
    level: u8,
    leaves: &[Leaf],
    needed: &[PathNode],
    check_steps: bool,
) -> Result<Vec<PathNode>, Refusal> {
    // The level's leaves by offset, one at each (a second is refused before, `DuplicateOffset`).
    let mut given: SeededHashMap<u64, Node> =
        SeededHashMap::with_capacity_and_hasher(leaves.len(), SeededState::default());
    for l in leaves {
        given.entry(l.offset).or_insert(l.node);
    }
    // The path nodes of this level by offset.
    let mut computed: SeededHashMap<u64, (Hash32, bool)> =
        SeededHashMap::with_capacity_and_hasher(needed.len(), SeededState::default());
    for n in needed {
        computed.insert(n.offset, (n.hash, n.whole));
    }
    let mut parents: SeededHashMap<u64, Hash32> =
        SeededHashMap::with_capacity_and_hasher(needed.len(), SeededState::default());
    let mut next: Vec<PathNode> = Vec::with_capacity(needed.len());
    for n in needed {
        climb_node(
            n,
            level,
            &given,
            &computed,
            &mut parents,
            &mut next,
            check_steps,
        )?;
    }
    Ok(next)
}

/// One path node of a level in [`climb_level`]: checked against what the
/// level carries at its offset, paired with its sibling, and its parent
/// joined to the level above.
fn climb_node(
    n: &PathNode,
    level: u8,
    given: &SeededHashMap<u64, Node>,
    computed: &SeededHashMap<u64, (Hash32, bool)>,
    parents: &mut SeededHashMap<u64, Hash32>,
    next: &mut Vec<PathNode>,
    check_steps: bool,
) -> Result<(), Refusal> {
    // A node the level carries is found, not computed.
    let mut whole = n.whole;
    match given.get(&n.offset) {
        Some(Node::Hash(g)) if *g == n.hash => whole = true,
        Some(_) => {
            return Err(Refusal::new(
                n.at,
                Reason::MismatchedNode {
                    level,
                    offset: n.offset,
                },
            ))
        }
        None => {}
    }
    let s = n.offset ^ 1;
    let sibling: Option<Hash32> = match given.get(&s) {
        Some(Node::Hash(h)) => Some(*h),
        Some(Node::Duplicate) => {
            // On the left it is no hash: the node above is not whole.
            whole &= s % 2 == 1;
            None
        }
        None => match computed.get(&s) {
            Some((h, true)) => Some(*h),
            Some((_, false)) => {
                return Err(Refusal::new(
                    n.at,
                    Reason::LeftDuplicateBelow { level, offset: s },
                ))
            }
            None => {
                return Err(Refusal::new(
                    n.at,
                    Reason::MissingSibling { level, offset: s },
                ))
            }
        },
    };
    let (left, right): (&Hash32, &Hash32) = match &sibling {
        None => (&n.hash, &n.hash),
        Some(h) if s % 2 == 1 => (&n.hash, h),
        Some(h) => (h, &n.hash),
    };
    if check_steps && pair_decodes_as_transaction(left, right) {
        return Err(Refusal::new(n.at, Reason::StepIsTransaction));
    }
    let parent = pair(left, right);
    join_parent(n, level, whole, parent, parents, next)?;
    Ok(())
}

/// The parent of the path node `n` in [`climb_node`], joined to the level
/// above: the first node to reach its offset is pushed as a path node, a
/// later one must agree with it.
fn join_parent(
    n: &PathNode,
    level: u8,
    whole: bool,
    parent: Hash32,
    parents: &mut SeededHashMap<u64, Hash32>,
    next: &mut Vec<PathNode>,
) -> Result<(), Refusal> {
    let up = n.offset / 2;
    match parents.get(&up) {
        Some(p) if *p == parent => {}
        Some(_) => {
            return Err(Refusal::new(
                n.at,
                Reason::MismatchedNode {
                    level: level + 1,
                    offset: up,
                },
            ))
        }
        None => {
            parents.insert(up, parent);
            next.push(PathNode {
                offset: up,
                hash: parent,
                at: n.at,
                whole,
            });
        }
    }
    Ok(())
}

/// The end of [`bump_root`]'s climb: the one path node left above the top
/// level is the root.
fn root_of(levels: &[Vec<Leaf>], needed: &[PathNode], first_at: u64) -> Result<Hash32, Refusal> {
    let height = u8::try_from(levels.len()).unwrap_or(u8::MAX);
    match needed {
        [root] => Ok(root.hash),
        [] => Err(Refusal::new(
            first_at,
            Reason::MissingSibling {
                level: height,
                offset: 0,
            },
        )),
        [r, ..] => Err(Refusal::new(
            r.at,
            Reason::OffsetOutsideTree {
                level: height,
                offset: r.offset,
            },
        )),
    }
}

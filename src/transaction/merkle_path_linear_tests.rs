//! The equivalence of the linear root check and `compute_root` of `merkle_path.rs` with their 0.3.34 forms, on seeded random paths.
#![cfg(test)]

use super::*;

/// The parse's root check and `compute_root` made linear in 0.3.35
/// (bsv-stack-lean #57, P0-5c) against their 0.3.34 forms, kept here verbatim
/// as the reference, on seeded random paths: single paths, compound paths from
/// a block, flat level-0 sets, duplicate flags, txid flags, a hash at two
/// offsets, missing siblings, bad roots, heights 1 to 64 and offsets up to
/// 2^40. Same answers, same errors.
#[cfg(test)]
pub(in crate::transaction) mod linear_root_equivalence_tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{RngExt, SeedableRng};

    /// The 0.3.34 `hash_pair` on the typed hashes of #843: the legacy forms
    /// below are the 0.3.34 walks retyped, a leaf one of the three forms a
    /// flag byte writes (the 0.3.34 leaf could also hold no hash without
    /// being a duplicate, which these generators no longer make).
    fn hash_pair(left: MerkleHash, right: MerkleHash) -> MerkleHash {
        merkle_path_walk::hash_pair(left, right)
    }

    // ---- the 0.3.34 forms, verbatim but for being free functions ----

    fn legacy_new_internal(
        block_height: u32,
        path: Vec<Vec<MerklePathLeaf>>,
        legal_offsets_only: bool,
    ) -> Result<MerklePath> {
        if path.is_empty() {
            return Err(crate::Error::MerklePathError(
                "Path cannot be empty".to_string(),
            ));
        }

        if path[0].is_empty() {
            return Err(crate::Error::MerklePathError(
                "Empty level at height: 0".to_string(),
            ));
        }

        // Compute legal offsets based on level 0 txid positions
        let mut legal_offsets: Vec<SeededHashSet<u64>> = vec![SeededHashSet::default(); path.len()];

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
                    #[allow(clippy::needless_range_loop)]
                    for h in 1..path.len() {
                        legal_offsets[h].insert((leaf.offset >> h) ^ 1);
                    }
                } else if height > 0
                    && legal_offsets_only
                    && !legal_offsets[height].contains(&leaf.offset)
                {
                    return Err(crate::Error::MerklePathError(format!(
                        "Invalid offset: {}, at height: {}",
                        leaf.offset, height
                    )));
                }
            }
        }

        let merkle_path = MerklePath { block_height, path };

        // Verify all txids compute to the same root
        let mut root: Option<MerkleHash> = None;
        for leaf in &merkle_path.path[0] {
            if let Some(hash) = leaf.hash() {
                let computed = legacy_compute_root(&merkle_path, Some(hash.as_txid()))?;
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

        Ok(merkle_path)
    }

    fn legacy_compute_root(mp: &MerklePath, txid: Option<Txid>) -> Result<MerkleHash> {
        // Get the txid to work with
        let txid = match txid {
            Some(t) => t,
            None => {
                // Find the first valid hash
                mp.path[0]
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

        let index = mp.index_of(txid)?;
        let mut working_hash = MerkleHash::of_txid(txid);

        // Special case for blocks with only one transaction
        if mp.path.len() == 1 && mp.path[0].len() == 1 {
            return Ok(working_hash);
        }

        for height in 0..mp.path.len() {
            let offset = (index >> height) ^ 1;
            let leaf = legacy_find_or_compute_leaf(mp, height, offset)?;

            working_hash = match leaf.hash() {
                None => hash_pair(working_hash, working_hash),
                // Odd offset means sibling is on the RIGHT, working_hash is on the LEFT
                Some(sibling) if offset % 2 != 0 => hash_pair(working_hash, sibling),
                // Even offset means sibling is on the LEFT, working_hash is on the RIGHT
                Some(sibling) => hash_pair(sibling, working_hash),
            };
        }

        Ok(working_hash)
    }

    fn legacy_find_or_compute_leaf(
        mp: &MerklePath,
        height: usize,
        offset: u64,
    ) -> Result<MerklePathLeaf> {
        // Try to find existing leaf
        if let Some(leaf) = mp.path[height].iter().find(|l| l.offset == offset) {
            return Ok(leaf.clone());
        }

        // Can't compute at level 0
        if height == 0 {
            return Err(crate::Error::MerklePathError(format!(
                "Missing hash at height 0, offset {offset}"
            )));
        }

        // Compute from level below
        let h = height - 1;
        let l = offset << 1;

        // The reference's walk (#167), as `expected_after_lone_leaf_ruling`
        // carries the offset-0 rule: a duplicate on the left is no hash to
        // pair; 0.3.34 hashed an empty left hash, and a path's walks could
        // disagree.
        let Some(left) = legacy_find_or_compute_leaf(mp, h, l)?.hash() else {
            return Err(crate::Error::MerklePathError(format!(
                "Missing hash at height {h}, offset {l}"
            )));
        };

        // h0 is at offset l (even, LEFT), h1 is at offset l+1 (odd, RIGHT),
        // or h0 again where h1 is a duplicate.
        let right = legacy_find_or_compute_leaf(mp, h, l + 1)?
            .hash()
            .unwrap_or(left);
        Ok(MerklePathLeaf::new(offset, hash_pair(left, right)))
    }

    // ---- the generators ----

    fn random_hash(rng: &mut StdRng) -> MerkleHash {
        MerkleHash::from_display_bytes(rng.random())
    }

    /// A leaf holding `hash`, flagged as a transaction id or not.
    fn hashed(offset: u64, hash: MerkleHash, txid: bool) -> MerklePathLeaf {
        if txid {
            MerklePathLeaf::new_txid(offset, hash.as_txid())
        } else {
            MerklePathLeaf::new(offset, hash)
        }
    }

    /// One txid at `index` under a tree of `height` levels, a sibling (a hash
    /// or a duplicate flag) at every level.
    fn single_path(rng: &mut StdRng, height: usize, index: u64) -> Vec<Vec<MerklePathLeaf>> {
        let mut path = vec![Vec::new(); height];
        path[0].push(MerklePathLeaf::new_txid(index, random_hash(rng).as_txid()));
        for (h, level) in path.iter_mut().enumerate() {
            let offset = (index >> h) ^ 1;
            if offset % 2 == 1 && rng.random_ratio(1, 6) {
                level.push(MerklePathLeaf::new_duplicate(offset));
            } else {
                level.push(MerklePathLeaf::new(offset, random_hash(rng)));
            }
        }
        path
    }

    /// The compound path of `count` leaves out of a block of `n` leaves
    /// (the last odd node at each level paired with a duplicate flag), its
    /// leaves placed at `base + i` under a tree of `height` levels, the levels
    /// above the block a random sibling each. `extra` stores computable nodes
    /// too; `flat` leaves every level above 0 empty.
    fn compound_path(
        rng: &mut StdRng,
        n: usize,
        count: usize,
        height: usize,
        base: u64,
        extra: bool,
        flat: bool,
    ) -> Vec<Vec<MerklePathLeaf>> {
        // The block's tree, display hex, each level padded by a duplicate.
        let mut levels: Vec<Vec<Option<MerkleHash>>> =
            vec![(0..n).map(|_| Some(random_hash(rng))).collect()];
        while levels.last().unwrap().len() > 1 {
            let below = levels.last().unwrap();
            let above = below
                .chunks(2)
                .map(|pair| {
                    let left = pair[0].unwrap();
                    match pair.get(1) {
                        Some(Some(right)) => Some(hash_pair(left, *right)),
                        _ => Some(hash_pair(left, left)),
                    }
                })
                .collect();
            levels.push(above);
        }
        let block_height = levels.len() - 1;
        let mut chosen: Vec<u64> = (0..n as u64).collect();
        chosen.shuffle(rng);
        chosen.truncate(count.min(n).max(1));
        chosen.sort_unstable();

        let mut path = vec![Vec::new(); height];
        if flat {
            for (i, hash) in levels[0].iter().enumerate() {
                path[0].push(hashed(base + i as u64, hash.unwrap(), rng.random_bool(0.7)));
            }
            return path;
        }
        let mut nodes: SeededHashSet<u64> = chosen.iter().copied().collect();
        for (h, level) in path.iter_mut().enumerate() {
            let at = |o: u64| base.checked_shr(h as u32).unwrap_or(0) + o;
            if h < block_height {
                let width = levels[h].len() as u64;
                let mut offsets: Vec<u64> = nodes.iter().flat_map(|o| [*o, o ^ 1]).collect();
                offsets.sort_unstable();
                offsets.dedup();
                for o in offsets {
                    let is_node = nodes.contains(&o);
                    if h == 0 && is_node {
                        let hash = levels[0][o as usize].unwrap();
                        level.push(hashed(at(o), hash, rng.random_bool(0.8)));
                    } else if !is_node || (extra && rng.random_ratio(1, 4)) {
                        if o >= width {
                            level.push(MerklePathLeaf::new_duplicate(at(o)));
                        } else {
                            level.push(MerklePathLeaf::new(at(o), levels[h][o as usize].unwrap()));
                        }
                    }
                }
                nodes = nodes.iter().map(|o| o >> 1).collect();
            } else {
                // Above the block: the block's root climbs a single path.
                let node = base >> h;
                level.push(MerklePathLeaf::new(node ^ 1, random_hash(rng)));
            }
        }
        path
    }

    /// Damages a path: a lost leaf, a changed hash, a stray leaf, a duplicate
    /// offset, a level-0 hash repeated at another offset, a flipped flag.
    pub(in crate::transaction) fn damage(rng: &mut StdRng, path: &mut [Vec<MerklePathLeaf>]) {
        let h = rng.random_range(0..path.len());
        if path[h].is_empty() {
            path[h].push(MerklePathLeaf::new(
                rng.random_range(0..64),
                random_hash(rng),
            ));
            return;
        }
        let i = rng.random_range(0..path[h].len());
        match rng.random_range(0..7) {
            0 => {
                path[h].remove(i);
            }
            1 => {
                // A changed hash, the leaf's form kept.
                let hash = random_hash(rng);
                let leaf = &mut path[h][i];
                if !leaf.is_duplicate() {
                    *leaf = hashed(leaf.offset, hash, leaf.is_txid());
                }
            }
            2 => {
                let offset = path[h][i].offset ^ 2;
                path[h].push(MerklePathLeaf::new(offset, random_hash(rng)));
            }
            3 => {
                let copy = path[h][i].clone();
                path[h].push(copy);
            }
            4 if !path[0].is_empty() => {
                let hash = path[0][rng.random_range(0..path[0].len())].hash();
                let offset = path[0].iter().map(|l| l.offset).max().unwrap() + 1;
                path[0].push(match hash {
                    Some(hash) => MerklePathLeaf::new_txid(offset, hash.as_txid()),
                    None => MerklePathLeaf::new_duplicate(offset),
                });
            }
            5 => {
                // A flipped duplicate flag.
                let offset = path[h][i].offset;
                path[h][i] = if path[h][i].is_duplicate() {
                    MerklePathLeaf::new(offset, random_hash(rng))
                } else {
                    MerklePathLeaf::new_duplicate(offset)
                };
            }
            _ => {
                // A flipped txid flag.
                let leaf = &mut path[h][i];
                if let Some(hash) = leaf.hash() {
                    *leaf = hashed(leaf.offset, hash, !leaf.is_txid());
                }
            }
        }
    }

    /// A random path of one of the shapes, damaged or not.
    pub(in crate::transaction) fn random_path(rng: &mut StdRng) -> Vec<Vec<MerklePathLeaf>> {
        let mut path = match rng.random_range(0..5) {
            0 => {
                let height = rng.random_range(1..=64);
                let span = height.min(40) as u32;
                let index = rng.random_range(0..1u64 << span);
                single_path(rng, height, index)
            }
            arm @ (1 | 2) => {
                let n: usize = rng.random_range(1..=[80, 32][arm - 1]); // 80 in both until #670
                let count = rng.random_range(1..=n);
                let block = usize::BITS - (n - 1).leading_zeros();
                let height = (block as usize).max(1);
                let extra = rng.random_bool(0.3);
                compound_path(rng, n, count, height, 0, extra, false)
            }
            3 => {
                // A block's subtree placed high: offsets up to 2^40, up to 64 levels.
                let n: usize = rng.random_range(1..=32); // 64 until #670
                let count = rng.random_range(1..=n);
                let block = (usize::BITS - (n - 1).leading_zeros()) as usize;
                let height = rng.random_range(block.max(1) + 1..=64);
                let span = (height.min(40) - block) as u32;
                let base = rng.random_range(0..1u64 << span) << block;
                let extra = rng.random_bool(0.3);
                compound_path(rng, n, count, height, base, extra, false)
            }
            _ => {
                let k = rng.random_range(0..8);
                let n = rng.random_range(1..=1usize << k);
                let height = rng.random_range(1..=k + 2);
                compound_path(rng, n, n, height, 0, false, true)
            }
        };
        if rng.random_bool(0.4) {
            for _ in 0..rng.random_range(1..=3) {
                damage(rng, &mut path);
            }
        }
        if rng.random_bool(0.5) {
            for level in &mut path {
                level.shuffle(rng);
            }
        }
        path
    }

    fn outcome(result: &Result<MerklePath>) -> std::result::Result<(), String> {
        result.as_ref().map(|_| ()).map_err(|e| format!("{e:?}"))
    }

    fn roots(
        mp: &MerklePath,
        root: impl Fn(&MerklePath, Option<Txid>) -> Result<MerkleHash>,
    ) -> Vec<String> {
        let mut asked: Vec<Option<Txid>> = vec![None, Some(Txid::from_wire_bytes([0; 32]))];
        asked.extend(
            mp.path[0]
                .iter()
                .filter_map(MerklePathLeaf::hash)
                .map(|hash| Some(hash.as_txid())),
        );
        asked
            .iter()
            .map(|txid| format!("{:?}", root(mp, *txid)))
            .collect()
    }

    // The legacy routines above remain verbatim. The L2-offset0
    // rule intentionally changes their successful nonzero lone-leaf answer,
    // and #631 lists the legal offsets after their offset refusal; every
    // other answer, including a missing requested txid, stays identical.
    fn expected_after_lone_leaf_ruling<T>(
        path: &[Vec<MerklePathLeaf>],
        legacy: Result<T>,
    ) -> Result<T> {
        let legacy = legacy.map_err(|err| match err {
            crate::Error::MerklePathError(w) => {
                crate::Error::MerklePathError(merkle_path_legal::with_legal_offsets(path, w))
            }
            other => other,
        });
        legacy.and_then(|value| {
            if let [level] = path {
                if let [leaf] = level.as_slice() {
                    if leaf.hash().is_some() && leaf.offset != 0 {
                        return Err(crate::Error::MerklePathError(format!(
                            "MissingSibling {{ level: 0, offset: {} }}",
                            leaf.offset ^ 1
                        )));
                    }
                }
            }
            merkle_path_legal::with_a_hashed_leaf(path, value)
        })
    }

    /// Whether a level of `path` holds an offset its tree does not, counted in
    /// 128 bits, apart from the constructors' own shift.
    fn holds_an_offset_outside(path: &[Vec<MerklePathLeaf>]) -> bool {
        let widths = (0..path.len()).map(|h| 1u128 << (path.len() - h));
        path.iter()
            .zip(widths)
            .any(|(level, width)| level.iter().any(|leaf| u128::from(leaf.offset) >= width))
    }

    // ---- the differentials ----

    #[test]
    fn the_root_check_matches_the_rescan_except_the_ruled_lone_leaf() {
        let mut rng = StdRng::seed_from_u64(0x5c);
        let (mut accepted, mut refused, mut outside, mut moved) = (0, 0, 0, 0);
        for round in 0..1500 {
            let path = random_path(&mut rng);
            for legal_offsets_only in [false, true] {
                let new = MerklePath::new_internal(800_000, path.clone(), legal_offsets_only);
                let old = expected_after_lone_leaf_ruling(
                    &path,
                    legacy_new_internal(800_000, path.clone(), legal_offsets_only),
                );
                if holds_an_offset_outside(&path) {
                    outside += 1;
                    // #1863: a path the rescan takes is refused for its offset
                    // now; one it refuses keeps its words, compared below.
                    if old.is_ok() {
                        let words = new.expect_err("an offset outside the tree").to_string();
                        assert!(words.contains("outside a tree of "), "{round}: {words}");
                        moved += 1;
                        continue;
                    }
                }
                assert_eq!(
                    outcome(&new),
                    outcome(&old),
                    "round {round}, legal_offsets_only {legal_offsets_only}: {path:?}"
                );
                if new.is_ok() {
                    accepted += 1;
                } else {
                    refused += 1;
                }
            }
        }
        println!("accepted {accepted}, refused {refused}, outside {outside}, moved {moved}");
        assert!(accepted > 500 && refused > 500, "both sides are exercised");
        assert!(
            moved > 10 && outside > moved + 100,
            "outside the tree {outside}, of them taken until #1863 {moved}"
        );
    }

    #[test]
    fn compute_root_matches_the_rescan_except_the_ruled_lone_leaf() {
        let mut rng = StdRng::seed_from_u64(0x5c5c);
        let (mut answered, mut erred) = (0, 0);
        for round in 0..1000 {
            let mut path = random_path(&mut rng);
            // The struct as a caller may build it, unchecked; an empty level 0
            // is out of scope (both index it).
            if path[0].is_empty() {
                path[0].push(MerklePathLeaf::new_txid(0, random_hash(&mut rng).as_txid()));
            }
            let mp = MerklePath {
                block_height: 800_000,
                path,
            };
            let new = roots(&mp, MerklePath::compute_root);
            let old = roots(&mp, |mp, txid| {
                expected_after_lone_leaf_ruling(&mp.path, legacy_compute_root(mp, txid))
            });
            assert_eq!(new, old, "round {round}: {:?}", mp.path);
            for answer in &new {
                if answer.starts_with("Ok") {
                    answered += 1;
                } else {
                    erred += 1;
                }
            }
        }
        println!("answered {answered}, erred {erred}");
        assert!(answered > 1000 && erred > 500, "both sides are exercised");
    }

    #[test]
    fn the_parse_matches_the_rescan_except_the_ruled_lone_leaf() {
        let mut rng = StdRng::seed_from_u64(0x0335);
        let (mut parsed, mut stricter) = (0, 0usize);
        for round in 0..1000 {
            let path = random_path(&mut rng);
            // The bytes of the path as held, damaged paths included: the
            // writer's check of #817 (the level count) is not this test's
            // subject.
            let mut writer = Writer::new();
            MerklePath {
                block_height: 800_000,
                path,
            }
            .write_unchecked(&mut writer);
            let bytes = writer.into_bytes();
            let new = MerklePath::from_binary(&bytes);
            // The 0.3.34 parse: read, sort each level, the unchecked check. Its
            // offset was a 64-bit `usize`, read here as the `u64` it was on that
            // width, so the comparison is the same on a narrower target.
            let legacy_read = || -> Result<Vec<Vec<MerklePathLeaf>>> {
                let mut reader = Reader::new(&bytes);
                let _ = reader.read_var_int()?;
                let height = reader.read_u8()? as usize;
                let mut path = vec![Vec::new(); height];
                for level in &mut path {
                    for _ in 0..reader.read_count()? {
                        let offset = reader.read_var_int()?;
                        let flags = reader.read_u8()?;
                        if flags & 1 != 0 {
                            level.push(MerklePathLeaf::new_duplicate(offset));
                        } else {
                            let wire: [u8; 32] = reader.read_bytes(32)?.try_into().unwrap();
                            let hash = MerkleHash::from_wire_bytes(wire);
                            level.push(hashed(offset, hash, flags & 2 != 0));
                        }
                    }
                    level.sort_by_key(|l| l.offset);
                }
                Ok(path)
            };
            let old = legacy_read().and_then(|path| {
                let legacy = legacy_new_internal(800_000, path.clone(), false);
                expected_after_lone_leaf_ruling(&path, legacy)
            });
            // Since #167 the parse is the BEEF reader's BUMP decoder: what it
            // accepts the 0.3.34 parse accepted, to the same roots and bytes;
            // every refusal is the decoder's, in its words, and it refuses
            // more (an offset outside its level, a carried node its children
            // contradict, a level 0 with no hash).
            match (&new, &old) {
                (Ok(new), Ok(old)) => {
                    assert_eq!(
                        roots(new, MerklePath::compute_root),
                        roots(old, legacy_compute_root)
                    );
                    assert_eq!(
                        new.to_binary()
                            .expect("the path holds only states a BUMP writes (#817)"),
                        old.to_binary()
                            .expect("the path holds only states a BUMP writes (#817)")
                    );
                    parsed += 1;
                }
                (Ok(_), Err(e)) => panic!("round {round}: accepted what 0.3.34 refused: {e}"),
                (Err(e), old) => {
                    let text = e.to_string();
                    assert!(
                        text.contains("invalid BUMP at byte "),
                        "round {round}: {text}"
                    );
                    stricter += usize::from(old.is_ok());
                }
            }
        }
        println!("parsed {parsed}, refused where 0.3.34 parsed {stricter}");
        assert!(parsed > 250);
    }
}

//! The twiddle tables built without a division (#514): every entry of the
//! forward table and of the inverse one, to the tables' cap, is the entry a
//! division gives (each power of the level's root by `mulmod`, each quotient
//! by `shoup`), for each of the three primes; the roots and the scales the
//! compiler tabulates are the ones `powmod` and `invmod` give at each length;
//! a leaf's level over every block is each block's butterflies.
#![cfg(test)]

use super::*;
use field::{invmod, powmod, NTT_MAX_LOG};

/// The table of a direction as the division builds it: at each level `h`,
/// the powers of the root of order `2h` (its inverse going back).
fn by_division(pr: &Prime, half: usize, inverse: bool) -> Vec<Twiddle> {
    let mut t = vec![[0, 0]; 2 * half];
    let mut h = 1;
    while h <= half {
        let root = powmod(pr.g, pr.p >> (h.trailing_zeros() + 1), pr.p);
        let step = if inverse { invmod(root, pr.p) } else { root };
        let mut w = 1;
        for slot in &mut t[h..2 * h] {
            *slot = [w, shoup(w, pr.p)];
            w = mulmod(w, step, pr.p);
        }
        h *= 2;
    }
    t
}

#[test]
fn the_tables_built_without_a_division_are_the_divisions_tables_514() {
    for pr in &P {
        for half in [0, 1, 2, 64, NTT_TABLE_HALF_CAP] {
            let forward = build_table(pr, half).unwrap();
            assert_eq!(forward, by_division(pr, half, false), "{} {half}", pr.p);
            let inverse = inverse_table(&forward, pr).unwrap();
            assert_eq!(inverse, by_division(pr, half, true), "{} {half}", pr.p);
        }
    }
}

#[test]
fn barretts_quotient_is_shoups_at_every_edge_and_on_random_words_514() {
    let mut x = 0x0051_407a_b1e5_u64;
    for pr in &P {
        let mut words = vec![0, 1, 2, pr.p - 2, pr.p - 1, pr.p / 2, pr.p / 2 + 1, pr.r];
        for _ in 0..100_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            words.push(x % pr.p);
        }
        for w in words {
            assert_eq!(shoup_quick(w, pr), shoup(w, pr.p), "{w} mod {}", pr.p);
        }
    }
}

#[test]
fn the_roots_and_scales_the_compiler_tabulates_are_the_computed_ones_514() {
    for pr in &P {
        for log in 1..=NTT_MAX_LOG {
            let root = powmod(pr.g, pr.p >> log, pr.p);
            assert_eq!(roots(pr, log), [root, invmod(root, pr.p)], "{log}");
            let n = 1usize << log;
            let s = mulmod(invmod(n as u64, pr.p), pr.r, pr.p);
            assert_eq!(field::scale_for(n, pr), [s, shoup(s, pr.p)], "{log}");
        }
        // a length that is not a power of two takes the division
        let s = mulmod(invmod(3, pr.p), pr.r, pr.p);
        assert_eq!(field::scale_for(3, pr), [s, shoup(s, pr.p)]);
    }
}

/// The compiler tabulates a root and a scale for every transform length the
/// form admits, the longest included, so no product raises a root to a power
/// or inverts a length at run time.
#[test]
fn the_compilers_tables_hold_a_root_and_a_scale_for_every_length_the_form_admits_514() {
    for pr in &P {
        for log in 0..=NTT_MAX_LOG {
            let at = log as usize;
            let root = if log == 0 {
                1
            } else {
                powmod(pr.g, pr.p >> log, pr.p)
            };
            assert_eq!(pr.roots.get(at), Some(&[root, invmod(root, pr.p)]), "{log}");
            let s = mulmod(invmod(1 << log, pr.p), pr.r, pr.p);
            assert_eq!(pr.scales.get(at), Some(&[s, shoup(s, pr.p)]), "{log}");
        }
    }
}

/// Past the compiler's table, the root of order `2^log` is still one of that
/// exact order: its `2^(log - 1)`th power is `-1`, and its inverse times it
/// is one. The first prime's two-adicity (57) passes the longest transform's
/// (55), so its roots of orders `2^56` and `2^57` exist and are computed.
#[test]
fn a_root_past_the_compilers_table_has_the_order_its_log_names_514() {
    let pr = &P[0];
    for log in NTT_MAX_LOG + 1..=NTT_MAX_LOG + 2 {
        let [root, inv] = roots(pr, log);
        assert_eq!(powmod(root, 1 << (log - 1), pr.p), pr.p - 1, "{log}");
        assert_eq!(mulmod(root, inv, pr.p), 1, "{log}");
    }
}

/// A leaf's level over every block at once gives the words the butterflies
/// of each block alone give, bit for bit: every level of a leaf, both
/// directions, each prime, the words anywhere in the bound each direction
/// takes (below `2p` going forward, `4p` coming back) with both ends among
/// them, a level of one block and of many; and with no table, where each
/// block makes its twiddles as it goes.
#[test]
fn a_leaf_level_over_every_block_is_each_blocks_butterflies_514() {
    let mut x = 0x514b_10c4_u64;
    let mut word = |i: usize, bound: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        match i % 7 {
            0 => bound - 1,
            1 => 0,
            _ => x % bound,
        }
    };
    ensure_tables(LEAF / 2).unwrap();
    let mut levels = 0;
    TABLES.with(|t| {
        let t = t.borrow();
        for (pr, tab) in P.iter().zip(&t.primes) {
            let directions = [
                (Direction::Forward, &tab.forward, 2 * pr.p),
                (Direction::Inverse, &tab.inverse, 4 * pr.p),
            ];
            for (dir, table, bound) in directions {
                let mut h = 1;
                while h <= LEAF / 2 {
                    for (len, table) in [(2 * h, &table[..]), (LEAF, table), (4 * h, &[][..])] {
                        let words: Vec<u64> = (0..len.min(LEAF)).map(|i| word(i, bound)).collect();
                        let mut by_level = words.clone();
                        every_block(&mut by_level, h, pr, table, dir);
                        let mut by_block = words;
                        for block in by_block.chunks_exact_mut(2 * h) {
                            butterflies(block, pr, table, dir);
                        }
                        assert!(by_level == by_block, "{} h {h} len {len}", pr.p);
                        levels += 1;
                    }
                    h *= 2;
                }
            }
        }
    });
    assert_eq!(levels, 3 * 2 * 10 * 3);
}

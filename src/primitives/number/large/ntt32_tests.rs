//! `ntt32.rs`'s unit tests (#514, the design's step L4, section 3.3): the
//! field's arithmetic at its bounds, every form of the transform against
//! `num-bigint`, the residue checks at every transform length and one limb
//! either side of it, the split above the longest length and above the
//! budget, the plans' bounds, the tables' cap and every reservation refused
//! an `Err`. They run on every target the suite runs on, so the 32-bit form
//! is held where the suite runs whole, and on 32-bit pointers, where a limb
//! is its word, by the 32-bit job. The longer lengths and the sweep are
//! ignored tests run by hand in a release build. No test starts a thread:
//! wasm32 has none, and the suite runs there too.

#![cfg(test)]
use super::super::with_engine_ceiling;
use super::field::{bound_holds, low as low_word, MODULUS, PRIMES};
use super::*;
use num_bigint::BigUint;

/// A deterministic generator of words (splitmix64's high half).
struct Words(u64);

impl Words {
    fn word(&mut self) -> Word {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        low_word((z ^ (z >> 31)) >> 32)
    }

    /// `len` words of `shape`, the top one not zero.
    fn operand(&mut self, len: usize, shape: Kind) -> Vec<Word> {
        let mut v: Vec<Word> = (0..len)
            .map(|i| match shape {
                Kind::Drawn => self.word(),
                Kind::Witness if i == 0 => Word::MAX - 1,
                Kind::Ones | Kind::Witness => Word::MAX,
                Kind::OneBit => Word::from(i + 1 == len) << 31,
            })
            .collect();
        if let Some(top) = v.last_mut() {
            *top |= 1 << 31;
        }
        v
    }
}

/// The operand shapes of section 3.3 and a power of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Drawn,
    Ones,
    /// #378's witness: every bit but the lowest.
    Witness,
    OneBit,
}

use Kind::{Drawn, OneBit, Ones, Witness};

/// The shapes of a row's two operands: each kind, and one all-ones operand
/// beside a random one.
const PAIRS: [(Kind, Kind); 4] = [
    (Drawn, Drawn),
    (Ones, Ones),
    (Witness, Witness),
    (Ones, Drawn),
];

fn number(words: &[Word]) -> BigUint {
    BigUint::from_slice(words)
}

/// The transform's product of `a` and `b`, as `num-bigint` reads its words.
fn by_transform(a: &[Word], b: &[Word], max_log: u32) -> BigUint {
    BigUint::new(mag_mul_ntt(a, b, max_log).unwrap())
}

/// The plan of a product by its own budget.
fn plan_of(la: usize, lb: usize, square: bool) -> Plan {
    plan(la, lb, square, NTT_MAX_LOG, budget(la + lb))
}

// ----------------------------------------------------------------------------
// The field
// ----------------------------------------------------------------------------

/// Every reduction of the field at the edges of the ranges its butterflies
/// give it, against the remainder: the value's class and its bound.
#[test]
fn the_fields_reductions_hold_at_the_edges_of_their_ranges_514() {
    let mut words = Words(1);
    for f in &FIELDS {
        let p = u64::from(f.p);
        let r_inverse = (0..32).fold(1u64, |r, _| {
            if r % 2 == 0 {
                r / 2
            } else {
                u64::midpoint(r, p)
            }
        });
        let edges = |top: Word| [0, 1, f.p - 1, f.p.min(top), 2 * f.p - 1, top];
        let drawn: Vec<Word> = (0..200).map(|_| words.word()).collect();
        for w in [0, 1, 2, f.p / 2, f.p - 1, drawn[7] % f.p] {
            // Shoup's quotient: any word by a factor below the prime
            for &x in edges(Word::MAX).iter().chain(&drawn) {
                let got = f.shoup(x, twiddle(w, f.p));
                assert!(u64::from(got) < 2 * p, "{x} {w}");
                assert_eq!(u64::from(got) % p, u64::from(x) * u64::from(w) % p);
            }
            // Montgomery's: one factor below 4p, one below p
            for &x in edges(4 * f.p - 1).iter().chain(&drawn) {
                let x = if x < 4 * f.p { x } else { x % f.p };
                let got = u64::from(f.montgomery(x, w));
                assert!(got < 2 * p, "{x} {w}");
                assert_eq!(got % p, u64::from(x) * u64::from(w) % p * r_inverse % p);
            }
        }
        // both below 2p
        for (x, y) in [(2 * f.p - 1, 2 * f.p - 1), (2 * f.p - 1, 1), (f.p, f.p)] {
            let got = u64::from(f.montgomery(x, y));
            assert!(got < 2 * p);
            assert_eq!(got % p, u64::from(x) * u64::from(y) % p * r_inverse % p);
        }
        // a coefficient of any 64 bits
        for x in [
            0,
            1,
            p - 1,
            p,
            (1 << 32) - 1,
            1 << 32,
            (1 << 42) - 1,
            u64::MAX,
        ] {
            assert_eq!(u64::from(f.reduce(x)), x % p, "{x}");
        }
        assert_eq!(f.minus(0, f.p - 1), 1);
        assert_eq!(f.minus(f.p - 1, 0), f.p - 1);
        assert_eq!((f.half(2 * f.p), f.half(2 * f.p - 1)), (0, 2 * f.p - 1));
        assert_eq!((f.canonical(f.p), f.canonical(f.p - 1)), (0, f.p - 1));
    }
}

/// Garner's step on the edges of each residue and on drawn ones: the one
/// value below the modulus with those residues.
#[test]
fn garner_gives_the_value_of_every_residue_triple_514() {
    let mut words = Words(2);
    let edges = PRIMES.map(|p| [0, 1, 2, p / 2, p - 2, p - 1]);
    let mut cases = Vec::new();
    for x in edges[0] {
        for y in edges[1] {
            cases.extend(edges[2].map(|z| [x, y, z]));
        }
    }
    assert_eq!(cases.len(), 216);
    cases.extend((0..3000).map(|_| PRIMES.map(|p| words.word() % p)));
    for residues in cases {
        let [w0, w1, w2] = recombine(residues).map(u128::from);
        let value = w0 | (w1 << 32) | (w2 << 64);
        assert!(value < MODULUS, "{residues:?}");
        assert_eq!(
            PRIMES.map(|p| value % u128::from(p)),
            residues.map(u128::from)
        );
    }
}

/// The inverse transform undoes the forward one at every length to 2^17:
/// below the leaf, above it, and past the tables' cap, where a level's
/// twiddles are computed as it goes.
#[test]
fn the_inverse_transform_undoes_the_forward_one_514() {
    let mut words = Words(3);
    for log in 0..=17u32 {
        let n = 1usize << log;
        lengthen_tables(n).unwrap();
        TABLES.with(|tables| {
            for (f, [forth, home]) in FIELDS.iter().zip(tables.borrow().iter()) {
                let x: Vec<Word> = (0..n).map(|_| words.word() % f.p).collect();
                let mut y = x.clone();
                ahead(&mut y, f, forth);
                assert!(y.iter().all(|&v| v < 2 * f.p), "2^{log}");
                back(&mut y, f, home);
                let n_mod = n as u64 % u64::from(f.p);
                for (&got, &was) in y.iter().zip(&x) {
                    let want = u64::from(was) * n_mod % u64::from(f.p);
                    assert_eq!(u64::from(got % f.p), want, "2^{log}");
                }
            }
        });
    }
}

// ----------------------------------------------------------------------------
// Coefficients in and out
// ----------------------------------------------------------------------------

/// Every coefficient of a magnitude at every width is its bits, and their
/// count covers the magnitude.
#[test]
fn every_coefficient_at_every_width_is_its_bits_514() {
    let mag = Words(4).operand(45, Drawn);
    let whole = number(&mag);
    for (bits, _) in widths() {
        let c = Coefficients { mag: &mag, bits };
        let n = count(mag.len(), bits);
        assert!(n as u64 * u64::from(bits) >= 45 * 32);
        assert!((n as u64 - 1) * u64::from(bits) < 45 * 32);
        for i in 0..n + 2 {
            let want = (&whole >> (i as u64 * u64::from(bits))) % (BigUint::from(1u8) << bits);
            assert_eq!(BigUint::from(c.at(i)), want, "{bits} bits, {i}");
        }
    }
    // a count past a 32-bit `usize`'s bits
    assert_eq!(count(1 << 27, 32), 1 << 27);
    assert_eq!(count((1 << 27) + 1, 42), 102_261_127);
}

/// A coefficient added at any bit, the carry run up past it, and nothing
/// written past the end.
#[test]
fn a_coefficient_is_added_at_its_bit_with_its_carry_514() {
    for bit in 0..130u64 {
        for x in [[Word::MAX; 3], [1, 0, 0], [0, 0, 1 << 24], [0, 0, 0]] {
            for fill in [0, Word::MAX] {
                let mut out = vec![fill; 9];
                out[8] = 0;
                let want = number(&out) + (number(&x) << bit);
                add_shifted(&mut out, bit, x);
                assert_eq!(number(&out), want, "bit {bit} {x:?} over {fill}");
            }
        }
    }
    let mut out = [7, 7];
    add_shifted(&mut out, 64, [0, 0, 0]);
    add_shifted(&mut out, 1 << 40, [1, 1, 1]);
    assert_eq!(out, [7, 7]);
}

// ----------------------------------------------------------------------------
// The forms against num-bigint
// ----------------------------------------------------------------------------

/// Every product of 1 to 48 limbs by 1 to 48, and every square, each shape.
#[test]
fn every_product_to_48_limbs_by_the_32_bit_transform_is_num_bigints_514() {
    let mut words = Words(5);
    let mut cases = 0;
    for la in 1..=48 {
        for (one, other) in [
            (Drawn, Ones),
            (Ones, Ones),
            (Witness, Drawn),
            (OneBit, Ones),
        ] {
            let a = words.operand(la, one);
            assert_eq!(by_transform(&a, &a, NTT_MAX_LOG), number(&a) * number(&a));
            for lb in 1..=48 {
                let b = words.operand(lb, other);
                let want = number(&a) * number(&b);
                assert_eq!(by_transform(&a, &b, NTT_MAX_LOG), want, "{la}x{lb} {one:?}");
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 48 * 48 * 4);
    assert_eq!(mag_mul_ntt(&[], &[1, 2], NTT_MAX_LOG).unwrap(), [0, 0]);
}

/// One whole product by a form the test names.
fn whole_by(a: &[Word], b: &[Word], log: u32, bits: u32) -> BigUint {
    let peel = (count(a.len(), bits) + count(b.len(), bits) - 1).saturating_sub(1 << log);
    let mut out = vec![0; a.len() + b.len()];
    let other = (a != b).then_some(b);
    add_whole(&mut out, a, other, Shape { log, bits }, peel).unwrap();
    BigUint::new(out)
}

/// Each width of the packing with every bit one and the most terms its bound
/// admits (to 18,742 of them, 37 bits; the wider counts at 300): the largest
/// sum a coefficient holds, in the middle of the product.
#[test]
fn every_packed_width_at_the_most_terms_it_admits_is_num_bigints_514() {
    let mut words = Words(6);
    let mut at_the_bound = 0;
    for (bits, terms) in widths() {
        let held = if terms > 20_000 { 300 } else { terms };
        let len = held * bits as usize / 32;
        assert!(count(len, bits) <= terms && count(len, bits) + 1 >= held);
        at_the_bound += usize::from(held == terms);
        let ones = words.operand(len, Ones);
        let log = (2 * count(len, bits) - 1)
            .next_power_of_two()
            .trailing_zeros();
        assert_eq!(
            whole_by(&ones, &ones, log, bits),
            number(&ones) * number(&ones),
            "{bits}"
        );
        // a longer operand beside it, as a product
        let longer = words.operand(len + 5, Ones);
        let want = number(&ones) * number(&longer);
        assert_eq!(
            whole_by(&longer, &ones, log + 1, bits),
            want,
            "{bits} product"
        );
        let drawn = words.operand(len, Drawn);
        assert_eq!(
            whole_by(&ones, &drawn, log, bits),
            number(&ones) * number(&drawn),
            "{bits}"
        );
    }
    assert_eq!(at_the_bound, 6);
}

/// The peel at every excess from none to its limit, products and squares.
#[test]
fn the_32_bit_peel_at_every_excess_is_num_bigints_514() {
    let mut words = Words(7);
    let n = 256;
    for excess in 0..=NTT_PEEL_LIMIT {
        for shape in [Ones, Drawn] {
            let a = words.operand(n - 30, shape);
            let b = words.operand(31 + excess, shape);
            assert_eq!(
                whole_by(&a, &b, 8, 32),
                number(&a) * number(&b),
                "{excess} {shape:?}"
            );
        }
        if excess % 2 == 1 {
            let s = words.operand((n + excess).div_ceil(2), Ones);
            assert_eq!(
                whole_by(&s, &s, 8, 32),
                number(&s) * number(&s),
                "{excess} square"
            );
        }
    }
}

/// The block form at several lengths and widths, the last block short.
#[test]
fn the_32_bit_blocks_are_num_bigints_514() {
    let mut words = Words(8);
    for (la, lb, log) in [(900, 20, 6), (3000, 9, 4), (1025, 128, 8), (5000, 2900, 13)] {
        for bits in [32, 35, 38] {
            let block = (1 << log) + 1 - count(lb, bits);
            for (one, other) in PAIRS {
                let (a, b) = (words.operand(la, one), words.operand(lb, other));
                let mut out = vec![0; la + lb];
                add_blocks(&mut out, [&a, &b], Shape { log, bits }, block).unwrap();
                assert_eq!(
                    BigUint::new(out),
                    number(&a) * number(&b),
                    "{la}x{lb} {bits}"
                );
            }
        }
    }
}

/// The split above the longest length: the longest transform held at 2^6,
/// products and squares far past it halved until each piece has a form; and
/// above the budget: a product whose forms all pass it.
#[test]
fn the_32_bit_split_above_the_longest_length_is_num_bigints_514() {
    let mut words = Words(9);
    for (la, lb) in [
        (200, 200),
        (500, 37),
        (129, 128),
        (90, 90),
        (2000, 1801),
        (700, 1),
    ] {
        for (one, other) in PAIRS {
            let (a, b) = (words.operand(la, one), words.operand(lb, other));
            let want = number(&a) * number(&b);
            assert_eq!(by_transform(&a, &b, 6), want, "{la}x{lb} {one:?}");
            assert_eq!(
                by_transform(&b, &a, NTT_MIN_LOG),
                want,
                "{la}x{lb} at the least"
            );
            assert_eq!(
                by_transform(&a, &a, 6),
                number(&a) * number(&a),
                "{la} square"
            );
        }
        let held = plan(la, lb, false, 6, budget(la + lb));
        assert_eq!(held == Plan::Split, lb > 37, "{la}x{lb} {held:?}");
    }
    // a budget that no form but the shortest meets
    let (a, b) = (words.operand(333, Ones), words.operand(300, Drawn));
    assert_eq!(
        plan(333, 300, false, NTT_MAX_LOG, LEAST_BUDGET),
        Plan::Split
    );
    let mut out = vec![0; 633];
    add_product(&mut out, &a, &b, NTT_MAX_LOG, LEAST_BUDGET).unwrap();
    assert_eq!(BigUint::new(out), number(&a) * number(&b));
}

// ----------------------------------------------------------------------------
// The residue checks (section 3.3)
// ----------------------------------------------------------------------------

/// Four primes between 2^30 and 2^31, drawn: none a transform prime, each
/// tried by every odd number to its root.
fn residue_primes(words: &mut Words) -> [Word; 4] {
    [0; 4].map(|_| loop {
        let q = (words.word() >> 2) | (1 << 30) | 1;
        if (3..46_341).step_by(2).all(|d| !q.is_multiple_of(d)) {
            return q;
        }
    })
}

fn residue(mag: &[Word], q: Word) -> u64 {
    mag.iter()
        .rev()
        .fold(0, |r, &w| ((r << 32) | u64::from(w)) % u64::from(q))
}

/// Whether `product` is `a * b` modulo each of `primes`.
fn residues_agree(product: &[Word], a: &[Word], b: &[Word], primes: &[Word]) -> bool {
    primes
        .iter()
        .all(|&q| residue(product, q) == residue(a, q) * residue(b, q) % u64::from(q))
}

/// One row: the product's residues and its length (the operands' limbs, the
/// top two not both zero: each operand's top bit is one).
fn row(a: &[Word], b: &[Word], primes: &[Word], what: &str) {
    let product = mag_mul_ntt(a, b, NTT_MAX_LOG).unwrap();
    assert_eq!(product.len(), a.len() + b.len(), "{what}");
    assert!(
        product.iter().rev().take(1).any(|&w| w != 0),
        "{what}: the top limb"
    );
    assert!(
        residues_agree(&product, a, b, primes),
        "{what}: a residue differs"
    );
}

/// The rows at the transform length `2^log` and one limb either side: the
/// operands together that many limbs, balanced and with the shorter a fifth,
/// each pair of shapes, and the longer operand's square.
fn rows_at(log: u32, words: &mut Words, primes: &[Word]) -> usize {
    let n = 1usize << log;
    let mut rows = 0;
    for limbs in [n - 1, n, n + 1] {
        for lb in [limbs / 2, (limbs / 5).max(1)] {
            for (one, other) in PAIRS {
                let (a, b) = (words.operand(limbs - lb, one), words.operand(lb, other));
                row(
                    &a,
                    &b,
                    primes,
                    &format!("ntt32 mul {one:?} {other:?} {limbs} limbs, {lb}"),
                );
                row(
                    &a,
                    &a,
                    primes,
                    &format!("ntt32 sqr {one:?} {} limbs", a.len()),
                );
                rows += 2;
            }
        }
    }
    rows
}

#[test]
fn the_32_bit_residue_rows_to_2_16_agree_514() {
    let mut words = Words(0x514_0004);
    let primes = residue_primes(&mut words);
    let rows: usize = (NTT_MIN_LOG..=16)
        .map(|log| rows_at(log, &mut words, &primes))
        .sum();
    // thirteen lengths, three sums of limbs, two ratios, four pairs, two forms
    assert_eq!(rows, 13 * 3 * 2 * 4 * 2);
}

/// The longer lengths, 2^17 to the longest, 2^23 (the unbalanced rows'
/// squares there past it, so split), by hand in a release build:
/// `cargo test --release --lib --features a8-numbers the_32_bit_residue_rows_from -- --ignored --nocapture`.
#[test]
#[ignore = "long: run by hand in a release build"]
fn the_32_bit_residue_rows_from_2_17_to_2_23_agree_514() {
    let mut words = Words(0x514_0005);
    let primes = residue_primes(&mut words);
    let mut rows = 0;
    for log in 17..=NTT_MAX_LOG {
        rows += rows_at(log, &mut words, &primes);
        println!("2^{log}: {rows} rows agreed");
    }
    assert_eq!(rows, 7 * 3 * 2 * 4 * 2);
}

/// The least balanced products past the form's longest transform, by hand as
/// the rows above: the last length one transform holds at each width, and one
/// limb past it, where the product is split; every bit one, and drawn.
#[test]
#[ignore = "long: run by hand in a release build"]
fn the_products_at_the_split_above_2_23_agree_514() {
    let mut words = Words(0x514_0006);
    let primes = residue_primes(&mut words);
    let longest = 1usize << (NTT_MAX_LOG - 1);
    let last = LAST_WHOLE_BALANCED;
    for len in [longest - 1, longest, longest + 1, last, last + 1, 5 << 20] {
        for shape in [Ones, Drawn] {
            let (a, b) = (words.operand(len, shape), words.operand(len, Ones));
            row(&a, &b, &primes, &format!("{len} limbs each {shape:?}"));
            row(&a, &a, &primes, &format!("{len} limbs squared {shape:?}"));
        }
        println!("{len} limbs: {:?}", plan_of(len, len, false));
    }
}

/// The residue check sees a wrong word and a product off by the transform's
/// own modulus, which a residue modulo one of its primes could not.
#[test]
fn the_32_bit_residue_check_sees_a_wrong_product_514() {
    let mut words = Words(10);
    let primes = residue_primes(&mut words);
    assert!(primes.iter().all(|q| !PRIMES.contains(q)));
    let (a, b) = (words.operand(70, Drawn), words.operand(51, Ones));
    let right = mag_mul_ntt(&a, &b, NTT_MAX_LOG).unwrap();
    assert!(residues_agree(&right, &a, &b, &primes));
    let mut wrong = right.clone();
    wrong[33] ^= 1 << 9;
    assert!(!residues_agree(&wrong, &a, &b, &primes));
    let off = number(&right) + (BigUint::from(MODULUS) << 96u32);
    assert!(!residues_agree(&off.to_u32_digits(), &a, &b, &primes));
    assert!(residues_agree(&off.to_u32_digits(), &a, &b, &PRIMES));
}

// ----------------------------------------------------------------------------
// The plan
// ----------------------------------------------------------------------------

/// The most limbs each of two equal operands holds in one transform: at 33
/// bits, 4,325,409 limbs are 4,194,336 coefficients, their product's 64 past
/// 2^23 less one.
const LAST_WHOLE_BALANCED: usize = 4_325_409;

/// The split above the longest length, pinned: what one transform of 2^23
/// holds, at 32 bits to one limb past it by the peel, then at 33, and one
/// limb past the last of those the split.
#[test]
fn the_longest_transform_and_the_split_above_it_are_pinned_514() {
    let longest = 1usize << (NTT_MAX_LOG - 1);
    let log = NTT_MAX_LOG;
    for (len, bits, peel) in [
        (longest - 1, 32, 0),
        (longest, 32, 0),
        (longest + 1, 32, 1),
        (longest + 32, 32, 63),
        (longest + 33, 33, 0),
        (LAST_WHOLE_BALANCED, 33, 63),
    ] {
        let whole = Plan::Whole { log, bits, peel };
        assert_eq!(plan_of(len, len, false), whole, "{len}");
        assert_eq!(plan_of(len, len, true), whole, "{len} squared");
    }
    for len in [LAST_WHOLE_BALANCED + 1, 5 << 20, 1 << 23, 1 << 27] {
        assert_eq!(plan_of(len, len, true), Plan::Split, "{len}");
        assert_eq!(whole_at(len, len, log), None, "{len}");
    }
    assert_eq!(
        plan_of(LAST_WHOLE_BALANCED + 1, LAST_WHOLE_BALANCED + 1, false),
        Plan::Split
    );
}

/// The most words of a product's buffers at once, the deepest its split
/// goes, and the forms it takes, followed as `add_product` follows the plan.
fn walk(la: usize, lb: usize, square: bool, budget: usize, forms: &mut [usize; 4]) -> (usize, u32) {
    let (la, lb) = (la.max(lb), la.min(lb));
    let chosen = plan(la, lb, square, NTT_MAX_LOG, budget);
    match chosen {
        Plan::Whole { log, bits, peel } => {
            let (ca, cb) = (count(la, bits), count(lb, bits));
            assert!(bound_holds(cb as u128, bits), "{la}x{lb}: the bound");
            assert!(ca <= 1 << log && ca + cb - 1 <= (1 << log) + peel);
            assert!(peel <= NTT_PEEL_LIMIT);
            forms[usize::from(bits > MIN_BITS)] += 1;
        }
        Plan::Blocks { log, bits, block } => {
            let cb = count(lb, bits);
            assert!(
                bound_holds(block.min(cb) as u128, bits),
                "{la}x{lb}: the bound"
            );
            assert!(block + cb - 1 <= 1 << log && BLOCK_PART * block >= cb);
            assert!(!square);
            forms[2] += 1;
        }
        Plan::Split => {
            forms[3] += 1;
            let half = la.div_ceil(2);
            let (x, deep) = walk(half, lb, false, budget, forms);
            let (y, deeper) = walk(la - half, lb, false, budget, forms);
            return (x.max(y), 1 + deep.max(deeper));
        }
    }
    (chosen.buffer_words(square), 0)
}

/// Over lengths from the threshold to 2^25 limbs: every plan holds its
/// product within the bound of section 3.3, its buffers are at most five
/// words a limb of the operands, the split ends within five halvings, and
/// each form is chosen somewhere.
#[test]
fn the_32_bit_plans_hold_every_product_within_the_budget_514() {
    let mut forms = [0; 4];
    let (mut worst, mut deepest) = (0f64, 0);
    let mut la = 64usize;
    while la < 1 << 25 {
        for part in [100, 98, 91, 80, 70, 60, 50, 40, 33, 25, 12, 2] {
            let lb = (la * part / 100).max(1);
            for square in [false, true] {
                if square && lb != la {
                    continue;
                }
                let (words, depth) = walk(la, lb, square, budget(la + lb), &mut forms);
                worst = worst.max(words as f64 / (la + lb) as f64);
                deepest = deepest.max(depth);
            }
        }
        la = la * 17 / 16 + 1;
    }
    println!("worst {worst:.3} words a limb, depth {deepest}, forms {forms:?}");
    assert!(worst <= NTT_BUFFER_CEILING as f64 && worst > 4.9, "{worst}");
    assert!(deepest <= 5, "{deepest}");
    assert!(forms.iter().all(|&n| n > 100), "{forms:?}");
}

// ----------------------------------------------------------------------------
// The tables and the reservations
// ----------------------------------------------------------------------------

/// The thread's tables dropped, as a new thread finds them.
fn forget_tables() {
    TABLES.with(|kept| *kept.borrow_mut() = Default::default());
}

/// The bytes the thread's tables hold.
fn table_bytes() -> usize {
    TABLES.with(|kept| {
        let held = kept
            .borrow()
            .iter()
            .flatten()
            .map(Vec::capacity)
            .sum::<usize>();
        held * std::mem::size_of::<Twiddle>()
    })
}

/// The tables grow a level at a time and stop at their cap however long the
/// product; a table grown is the table built at once (`ntt32_growth_tests.rs`
/// holds how a table grows).
#[test]
fn the_32_bit_tables_grow_to_their_cap_and_no_further_514() {
    forget_tables();
    lengthen_tables(16).unwrap();
    lengthen_tables(1 << 10).unwrap();
    let grown = TABLES.with(|kept| kept.borrow().clone());
    forget_tables();
    lengthen_tables(1 << 10).unwrap();
    assert!(TABLES.with(|kept| *kept.borrow() == grown));
    for (f, [forth, home]) in FIELDS.iter().zip(&grown) {
        for h in (0..10).map(|k| 1usize << k) {
            let root = f.root(h, false);
            assert_eq!(field::power(root, h as Word, f.p), f.p - 1, "order 2h");
            let last = u64::from(forth[2 * h - 1][0]) * u64::from(root) % u64::from(f.p);
            assert_eq!(last, u64::from(f.p - 1), "the {h}-th power is -1");
            let inverse = u64::from(forth[2 * h - 1][0]) * u64::from(home[2 * h - 1][0]);
            assert_eq!(inverse % u64::from(f.p), 1);
        }
    }
    lengthen_tables(1 << 20).unwrap();
    assert_eq!(table_bytes(), NTT_TABLE_BYTES);
}

/// Every reservation of the 32-bit transform refused is an `Err`: the
/// product, the buffers, each table; a product's largest reservation is one
/// transform's length or the product's, each buffer reserved on its own (the
/// design's section 2.2), and its buffers together its budget's at most.
#[test]
fn every_32_bit_transform_reservation_refused_is_an_err_514() {
    let mut words = Words(11);
    let (a, b) = (words.operand(1200, Drawn), words.operand(1100, Ones));
    let want = number(&a) * number(&b);
    let mut refused = 0;
    for ceiling in (0..=48 * 1024).step_by(512) {
        forget_tables();
        match with_engine_ceiling(ceiling, || mag_mul_ntt(&a, &b, NTT_MAX_LOG)) {
            Ok(p) => assert_eq!(BigUint::new(p), want, "ceiling {ceiling}"),
            Err(_) => refused += 1,
        }
    }
    // every ceiling below the largest reservation's bytes: a buffer of a
    // transform's length (each its own), a table of as many twiddles (two
    // words each, the tables forgotten before each try), or the product
    let Plan::Whole { log, .. } = plan_of(1200, 1100, false) else {
        panic!("1200x1100: a whole product")
    };
    let n = 1usize << log;
    let largest = (4 * n)
        .max(8 * n.min(2 * NTT_TABLE_HALF_CAP))
        .max(4 * (1200 + 1100));
    assert_eq!(refused, largest.div_ceil(512));
    // the tables alone: one byte under one table refuses and keeps none
    forget_tables();
    assert!(with_engine_ceiling(16 * 8 - 1, || lengthen_tables(16)).is_err());
    assert_eq!(table_bytes(), 0);
    // at the budget, every length class; its opening reservation the product
    lengthen_tables(1 << 20).unwrap();
    for (la, lb) in [
        (1024, 1024),
        (1331, 1331),
        (2661, 2661),
        (9000, 1500),
        (40_000, 1024),
    ] {
        let (a, b) = (words.operand(la, Ones), words.operand(lb, Drawn));
        let bytes = 4 * budget(la + lb);
        let product = with_engine_ceiling(bytes, || mag_mul_ntt(&a, &b, NTT_MAX_LOG));
        assert_eq!(
            BigUint::new(product.unwrap()),
            number(&a) * number(&b),
            "{la}x{lb}"
        );
        let short = 4 * (la + lb) - 1;
        assert!(with_engine_ceiling(short, || mag_mul_ntt(&a, &b, NTT_MAX_LOG)).is_err());
    }
}

/// The sweep that sets the thresholds on 32-bit pointers: the rungs below
/// the transform against it, balanced, squared and with the longer operand
/// four times the shorter, two attempts; the record is
/// `docs/a8/sweep-514-l4.md`. By hand, in a release build for the target.
#[cfg(target_pointer_width = "32")]
#[test]
#[ignore = "a timing, run by hand in a release build"]
fn sweep_514_l4() {
    use super::super::mul::{mag_mul, mag_sqr};
    use crate::util::growth_tests::least_time_ratio;
    let mut words = Words(12);
    for attempt in 1..=2 {
        for n in [
            256usize, 384, 512, 640, 768, 896, 1024, 1152, 1280, 1536, 1792, 2048, 3072, 4096,
        ] {
            let (a, b) = (words.operand(n, Drawn), words.operand(n, Drawn));
            let long = words.operand(4 * n, Drawn);
            let reps = (3_000_000 / (n * n)).max(1);
            let mut line = format!("{attempt} {n:5}");
            for (name, x, y) in [("mul", &a, &b), ("sqr", &a, &a), ("unbalanced", &long, &b)] {
                // The transform and the rungs timed in turn, the least of
                // nine of each (`least_time_ratio`); the ratio is the rungs'
                // time over the transform's.
                let (transform, rungs, ratio) = least_time_ratio(
                    9,
                    || {
                        (0..reps).for_each(|_| {
                            std::hint::black_box(mag_mul_ntt(x, y, NTT_MAX_LOG).unwrap());
                        });
                    },
                    || {
                        (0..reps).for_each(|_| {
                            let product = if x == y { mag_sqr(x) } else { mag_mul(x, y) };
                            std::hint::black_box(product.unwrap());
                        });
                    },
                );
                line += &format!(
                    " | {name} {} {} {ratio:.3}",
                    rungs.as_nanos() / reps as u128,
                    transform.as_nanos() / reps as u128,
                );
            }
            println!("{line}");
        }
    }
}

#[path = "ntt32_grants_tests.rs"]
mod grants;

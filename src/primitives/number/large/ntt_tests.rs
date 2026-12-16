//! `ntt.rs`'s unit tests (#514, the design's step L3, section 3.3): every
//! form of the transform (whole, square, packed widths, the peel, blocks,
//! the split) against `num-bigint` and the rungs below the transform; the
//! residue checks at every transform length the tests can hold and one limb
//! either side, the all-ones operands, #378's witness and one all-ones
//! operand beside a random one among them; Garner's step on its own; the
//! tables' cap; every reservation refused an `Err`. The longer lengths are
//! an ignored test run by hand in a release build.

#![cfg(test)]
use super::super::mul::mag_mul;
use super::super::{to_bigint, with_engine_ceiling, with_engine_grants, Large, Limb};
use super::field::{powmod, PRIMES};
use super::*;
use crate::util::growth_tests::least_time_ratio;
use num_bigint::BigInt;

/// A small deterministic generator (xorshift).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The operand kinds of section 3.3.
#[derive(Clone, Copy, Debug)]
enum Kind {
    Random,
    AllOnes,
    /// #378's witness shape: every bit but the lowest.
    Witness,
}

/// A magnitude of exactly `len` limbs of `kind`, its top limb nonzero.
fn limbs(rng: &mut Rng, len: usize, kind: Kind) -> Vec<Limb> {
    let mut v: Vec<Limb> = match kind {
        Kind::Random => (0..len).map(|_| rng.next()).collect(),
        Kind::AllOnes => vec![Limb::MAX; len],
        Kind::Witness => {
            let mut v = vec![Limb::MAX; len];
            v[0] = Limb::MAX - 1;
            v
        }
    };
    if v.last() == Some(&0) {
        *v.last_mut().unwrap() = 1;
    }
    v
}

fn big(mag: &[Limb]) -> BigInt {
    to_bigint(&Large::from_parts(false, mag.to_vec())).unwrap()
}

/// Trimmed: the engine's product carries no zero limb on top.
fn trimmed(mut v: Vec<Limb>) -> Vec<Limb> {
    while v.last() == Some(&0) {
        v.pop();
    }
    v
}

/// The product by `num-bigint`, as limbs.
fn oracle(a: &[Limb], b: &[Limb]) -> Vec<Limb> {
    trimmed((big(a) * big(b)).magnitude().iter_u64_digits().collect())
}

// ----------------------------------------------------------------------------
// The residue checks (section 3.3)
// ----------------------------------------------------------------------------

/// Whether `n` is prime (Miller-Rabin to bases that decide every 64-bit
/// number).
fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    for p in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        if n.is_multiple_of(p) {
            return n == p;
        }
    }
    let (mut d, mut s) = (n - 1, 0);
    while d % 2 == 0 {
        d /= 2;
        s += 1;
    }
    'bases: for a in [2u64, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37] {
        let mut x = powmod(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        for _ in 1..s {
            x = mulmod(x, x, n);
            if x == n - 1 {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

/// Several primes of 61 bits drawn for the run, none a transform prime.
fn residue_primes(rng: &mut Rng) -> Vec<u64> {
    let mut out = Vec::new();
    while out.len() < 3 {
        let q = (1u64 << 60) | rng.below(1 << 60) | 1;
        if is_prime(q) && !PRIMES.contains(&q) {
            out.push(q);
        }
    }
    out
}

/// A magnitude modulo `q`, linear in its limbs.
fn residue(mag: &[Limb], q: u64) -> u64 {
    mag.iter()
        .rev()
        .fold(0u128, |r, &l| ((r << 64) | u128::from(l)) % u128::from(q)) as u64
}

/// `(a * b) mod q = ((a mod q)(b mod q)) mod q` at each prime.
fn residues_agree(product: &[Limb], a: &[Limb], b: &[Limb], primes: &[u64]) -> bool {
    primes
        .iter()
        .all(|&q| residue(product, q) == mulmod(residue(a, q), residue(b, q), q))
}

/// One residue row: the transform's product of `a` and `b` (a square where
/// they are equal) against the residues, and its length (the product's
/// limbs, top limb nonzero, or one less).
fn residue_row(a: &[Limb], b: &[Limb], primes: &[u64], what: &str) {
    let product = trimmed(mag_mul_ntt(a, b, NTT_MAX_LOG).unwrap());
    let want_len = a.len() + b.len();
    assert!(
        product.len() == want_len || product.len() + 1 == want_len,
        "{what}: {} limbs for {want_len}",
        product.len()
    );
    assert!(
        residues_agree(&product, a, b, primes),
        "{what}: a residue differs"
    );
}

/// The operand lengths of a product whose coefficient count is each
/// transform length `2^log` and one limb either side, balanced and with the
/// shorter a quarter of the longer.
fn lengths_around(log: u32) -> Vec<(usize, usize)> {
    let n = 1usize << log;
    let mut out = Vec::new();
    for d in [-1i64, 0, 1] {
        let half = (n / 2) as i64 + d;
        out.push((half as usize, half as usize));
        let short = (n / 5) as i64 + d;
        out.push(((n as i64 - short) as usize, short as usize));
    }
    out
}

/// The rows at one transform length `2^log` and one limb either side:
/// random limbs, every limb all ones, #378's witness, one all-ones operand
/// beside a random one; each as a product and as a square.
fn residue_rows_at(log: u32, primes: &[u64], rng: &mut Rng) -> usize {
    let mut rows = 0;
    for (la, lb) in lengths_around(log) {
        let pairs = [
            (Kind::Random, Kind::Random, "random"),
            (Kind::AllOnes, Kind::AllOnes, "all ones"),
            (Kind::Witness, Kind::Witness, "witness"),
            (Kind::AllOnes, Kind::Random, "all ones beside random"),
        ];
        for (ka, kb, name) in pairs {
            let a = limbs(rng, la, ka);
            let b = limbs(rng, lb, kb);
            residue_row(
                &a,
                &b,
                primes,
                &format!("ntt64 mul {name} {la}x{lb} 2^{log}"),
            );
            residue_row(&a, &a, primes, &format!("ntt64 sqr {name} {la} 2^{log}"));
            rows += 2;
        }
    }
    rows
}

/// The rows at each transform length from 2^4 to `2^max`.
fn residue_rows(max: u32, rng: &mut Rng) -> usize {
    let primes = residue_primes(rng);
    (NTT_MIN_LOG..=max)
        .map(|log| residue_rows_at(log, &primes, rng))
        .sum()
}

#[test]
fn the_residue_rows_at_every_transform_length_to_2_16_agree_514() {
    let rows = residue_rows(16, &mut Rng(0x514_0003));
    // thirteen lengths, six shapes, four kinds, product and square
    assert_eq!(rows, 13 * 6 * 4 * 2);
}

/// The rows at `2^from` to `2^to` with primes of their own, each length's
/// time printed.
fn residue_rows_between(from: u32, to: u32) -> usize {
    let mut rng = Rng(0x514_0022 ^ u64::from(from));
    let primes = residue_primes(&mut rng);
    let mut rows = 0;
    for log in from..=to {
        rows += residue_rows_at(log, &primes, &mut rng);
        println!("2^{log}: rows agreed");
    }
    println!("{rows} residue rows agreed");
    rows
}

/// The longer lengths, 2^17 to 2^20 coefficients, by hand in a release build:
/// `cargo test --release --lib --features "full,a8-numbers" residue_rows_from_2_17 -- --ignored --nocapture`.
#[test]
#[ignore = "long: run by hand in a release build"]
fn the_residue_rows_from_2_17_to_2_20_agree_514() {
    assert_eq!(residue_rows_between(17, 20), 4 * 6 * 4 * 2);
}

/// The longest the tests reach, 2^21 and 2^22 coefficients (a product of two
/// 16 MiB operands), by hand in a release build:
/// `cargo test --release --lib --features "full,a8-numbers" residue_rows_at_2_21 -- --ignored --nocapture`.
#[test]
#[ignore = "long: run by hand in a release build"]
fn the_residue_rows_at_2_21_and_2_22_agree_514() {
    assert_eq!(residue_rows_between(21, 22), 2 * 6 * 4 * 2);
}

/// The residue check sees a product that is wrong by one limb or by a
/// multiple of a transform prime's product (an overflow of the
/// recombination), which a residue modulo one of its own primes could not.
#[test]
fn the_residue_check_sees_a_wrong_product_514() {
    let mut rng = Rng(7);
    let primes = residue_primes(&mut rng);
    let a = limbs(&mut rng, 40, Kind::Random);
    let b = limbs(&mut rng, 33, Kind::AllOnes);
    let mut p = oracle(&a, &b);
    assert!(residues_agree(&p, &a, &b, &primes));
    p[17] ^= 1 << 40;
    assert!(!residues_agree(&p, &a, &b, &primes));
    // the product plus M at limb 3: a multiple of each transform prime
    let mut p = big(&oracle(&a, &b));
    let m = BigInt::from(PRIMES[0]) * PRIMES[1] * PRIMES[2];
    p += m << (64 * 3);
    let p: Vec<Limb> = p.magnitude().iter_u64_digits().collect();
    assert!(!residues_agree(&p, &a, &b, &primes));
    for &q in &PRIMES {
        assert_eq!(
            residue(&p, q),
            mulmod(residue(&a, q), residue(&b, q), q),
            "{q}"
        );
    }
}

// ----------------------------------------------------------------------------
// The forms against num-bigint and the rungs below
// ----------------------------------------------------------------------------

/// Every product of 1 to 40 limbs by 1 to 40, through the transform's every
/// plan, against `num-bigint` and the rungs below the transform.
#[test]
fn every_product_to_40_limbs_is_num_bigints_and_the_rungs_514() {
    let mut rng = Rng(0x40);
    for la in 1..=40 {
        for lb in 1..=40 {
            for kind in [Kind::Random, Kind::AllOnes, Kind::Witness] {
                let a = limbs(&mut rng, la, kind);
                let b = limbs(&mut rng, lb, Kind::Random);
                let got = trimmed(mag_mul_ntt(&a, &b, NTT_MAX_LOG).unwrap());
                assert_eq!(got, oracle(&a, &b), "{la}x{lb} {kind:?}");
                assert_eq!(got, trimmed(mag_mul(&a, &b).unwrap()), "{la}x{lb} rungs");
                let sq = trimmed(mag_mul_ntt(&a, &a, NTT_MAX_LOG).unwrap());
                assert_eq!(sq, oracle(&a, &a), "{la} square {kind:?}");
            }
        }
    }
}

/// Runs a plan on `a * b` and answers the product.
fn run_plan(a: &[Limb], b: &[Limb], plan: Plan) -> Vec<Limb> {
    let mut out = vec![0; a.len() + b.len()];
    let square = a == b;
    match plan {
        Plan::Whole { log, bits, peel } => {
            whole(&mut out, a, b, square, log, bits, peel).unwrap();
        }
        Plan::Blocks { log, bits, block } => blocks(&mut out, a, b, log, bits, block).unwrap(),
        Plan::Split => mul_add(&mut out, a, b, 6, 0).unwrap(),
    }
    trimmed(out)
}

/// Each coefficient width of the packing, forced, at a length its bound
/// admits: every width's load, recombination and emission.
#[test]
fn every_packed_width_is_num_bigints_514() {
    let mut rng = Rng(0x90);
    for bits in MIN_BITS..=MAX_BITS {
        let terms = MAX_TERMS[(bits - MIN_BITS) as usize];
        // the shorter operand at its bound's limit, or 24 limbs
        let lb = (((terms as usize).min(30) * bits as usize) / 64).clamp(1, 24);
        for (ka, kb) in [
            (Kind::AllOnes, Kind::AllOnes),
            (Kind::Random, Kind::Witness),
        ] {
            let a = limbs(&mut rng, lb + 3, ka);
            let b = limbs(&mut rng, lb, kb);
            let (ca, cb) = (count(a.len(), bits), count(b.len(), bits));
            assert!(
                ca.min(cb) as u64 <= terms,
                "{bits}: the case passes its bound"
            );
            let log = (ca + cb - 1)
                .next_power_of_two()
                .trailing_zeros()
                .max(NTT_MIN_LOG);
            let plan = Plan::Whole { log, bits, peel: 0 };
            assert_eq!(run_plan(&a, &b, plan), oracle(&a, &b), "{bits} bits {ka:?}");
            let log = (2 * cb - 1)
                .next_power_of_two()
                .trailing_zeros()
                .max(NTT_MIN_LOG);
            let plan = Plan::Whole { log, bits, peel: 0 };
            assert_eq!(run_plan(&b, &b, plan), oracle(&b, &b), "{bits} bits square");
        }
    }
}

/// The peel, forced at every count past the transform length from 1 to the
/// limit: the wrapped coefficients told apart.
#[test]
fn the_peel_at_every_excess_is_num_bigints_514() {
    let mut rng = Rng(0x7ee1);
    let log = 7; // 128 coefficients
    let n = 1usize << log;
    for excess in 0..=NTT_PEEL_LIMIT {
        let coeffs = n + excess;
        // la + lb - 1 coefficients at 64 bits, each operand within the length
        let la = n - 3;
        let lb = coeffs + 1 - la;
        for kind in [Kind::AllOnes, Kind::Random] {
            let a = limbs(&mut rng, la, kind);
            let b = limbs(&mut rng, lb, kind);
            let plan = Plan::Whole {
                log,
                bits: 64,
                peel: excess,
            };
            assert_eq!(
                run_plan(&a, &b, plan),
                oracle(&a, &b),
                "excess {excess} {kind:?}"
            );
            let s = limbs(&mut rng, coeffs.div_ceil(2), kind);
            let sq_peel = (2 * s.len() - 1).saturating_sub(n);
            let plan = Plan::Whole {
                log,
                bits: 64,
                peel: sq_peel,
            };
            assert_eq!(
                run_plan(&s, &s, plan),
                oracle(&s, &s),
                "square excess {sq_peel}"
            );
        }
    }
}

/// The block form, forced at several block lengths and transform lengths,
/// the last block short and the blocks' products overlapping.
#[test]
fn the_blocks_are_num_bigints_514() {
    let mut rng = Rng(0xb10c);
    for (la, lb, log) in [
        (300, 20, 6),
        (1000, 7, 4),
        (513, 64, 8),
        (77, 33, 7),
        (257, 120, 8),
    ] {
        for bits in [64, 72, 80] {
            let cb = count(lb, bits);
            let block = (1usize << log) + 1 - cb;
            for kind in [Kind::AllOnes, Kind::Random, Kind::Witness] {
                let a = limbs(&mut rng, la, kind);
                let b = limbs(&mut rng, lb, kind);
                let plan = Plan::Blocks { log, bits, block };
                assert_eq!(
                    run_plan(&a, &b, plan),
                    oracle(&a, &b),
                    "{la}x{lb} 2^{log} {bits}"
                );
            }
        }
    }
}

/// The split above the longest length: with the longest transform held at
/// 2^6, products and squares far past it are halved until each piece fits.
#[test]
fn the_split_above_the_longest_length_is_num_bigints_514() {
    let mut rng = Rng(0x5911);
    for (la, lb) in [(200, 200), (500, 37), (129, 128), (90, 90), (1000, 900)] {
        for kind in [Kind::AllOnes, Kind::Random, Kind::Witness] {
            let a = limbs(&mut rng, la, kind);
            let b = limbs(&mut rng, lb, kind);
            assert_eq!(plan(la, lb, false, 6), Plan::Split, "{la}x{lb}");
            let got = trimmed(mag_mul_ntt(&a, &b, 6).unwrap());
            assert_eq!(got, oracle(&a, &b), "{la}x{lb} {kind:?}");
            let sq = trimmed(mag_mul_ntt(&a, &a, 6).unwrap());
            assert_eq!(sq, oracle(&a, &a), "{la} square {kind:?}");
        }
    }
}

/// The split's depth bound: past it a piece is the rungs below the
/// transform, and still right.
#[test]
fn a_piece_past_the_split_depth_is_the_rungs_514() {
    let mut rng = Rng(3);
    let a = limbs(&mut rng, 90, Kind::AllOnes);
    let b = limbs(&mut rng, 70, Kind::Random);
    let mut out = vec![0; 160];
    mul_add(&mut out, &a, &b, 6, NTT_SPLIT_DEPTH).unwrap();
    assert_eq!(trimmed(out), oracle(&a, &b));
}

// ----------------------------------------------------------------------------
// The plan
// ----------------------------------------------------------------------------

/// The planner's choices over lengths from the threshold to 2^24 limbs:
/// every plan admitted by its bound and holding the product, its buffers at
/// most five times the operands' limbs (four for a power of two), the
/// packing, the peel and the blocks each chosen somewhere.
#[test]
fn the_plans_hold_every_product_and_bound_their_buffers_514() {
    let (mut packed, mut peeled, mut blocked, mut worst) = (0, 0, 0, 0f64);
    let mut la = 64usize;
    while la < 1 << 24 {
        for ratio in [1.0f64, 1.05, 1.3, 1.7, 2.0, 3.0, 8.0, 64.0] {
            let lb = ((la as f64 / ratio) as usize).max(1);
            for square in [false, true] {
                if square && lb != la {
                    continue;
                }
                let plan = plan(la, lb, square, NTT_MAX_LOG);
                let words = plan.buffer_words(square);
                let multiple = words as f64 / (la + lb) as f64;
                worst = worst.max(multiple);
                match plan {
                    Plan::Whole { log, bits, peel } => {
                        let (ca, cb) = (count(la, bits), count(lb, bits));
                        assert!(ca.min(cb) as u64 <= MAX_TERMS[(bits - MIN_BITS) as usize]);
                        assert!(ca + cb - 1 <= (1 << log) + peel && ca.max(cb) <= 1 << log);
                        assert!(peel <= NTT_PEEL_LIMIT.min(1 << log));
                        packed += usize::from(bits > MIN_BITS);
                        peeled += usize::from(peel > 0);
                    }
                    Plan::Blocks { log, bits, block } => {
                        let cb = count(lb, bits);
                        assert!(block + cb - 1 <= 1 << log);
                        assert!(block.min(cb) as u64 <= MAX_TERMS[(bits - MIN_BITS) as usize]);
                        blocked += 1;
                    }
                    Plan::Split => panic!("{la}x{lb}: no split below the longest length"),
                }
            }
        }
        la = la * 9 / 8 + 1;
    }
    assert!(
        worst <= 5.0 + 1e-9,
        "a plan's buffers {worst:.2} times the operands"
    );
    assert!(worst <= NTT_BUFFER_CEILING as f64);
    assert!(
        packed > 50 && peeled > 5 && blocked > 50,
        "{packed} {peeled} {blocked}"
    );
}

/// At a power of two the whole product holds exactly four transform
/// lengths of words, the operands' own limbs (three for a square).
#[test]
fn a_power_of_two_product_holds_four_operand_lengths_514() {
    for log in 9..=24u32 {
        let half = 1usize << (log - 1);
        let plan = plan(half, half, false, NTT_MAX_LOG);
        assert_eq!(
            plan,
            Plan::Whole {
                log,
                bits: 64,
                peel: 0
            },
            "2^{log}"
        );
        assert_eq!(plan.buffer_words(false), 4 * 2 * half);
        assert_eq!(plan.buffer_words(true), 3 * 2 * half);
    }
}

// ----------------------------------------------------------------------------
// Garner, the tables, the reservations
// ----------------------------------------------------------------------------

/// Garner's step on generated residues and the edges: the value below `M`
/// whose residues they are.
#[test]
fn garner_recombines_every_residue_triple_514() {
    let m = BigInt::from(PRIMES[0]) * PRIMES[1] * PRIMES[2];
    let mut rng = Rng(0x9a);
    let edges = |i: usize| [0, 1, PRIMES[i] - 1, PRIMES[i] / 2];
    let mut cases: Vec<[u64; 3]> = Vec::new();
    for x in edges(0) {
        for y in edges(1) {
            for z in edges(2) {
                cases.push([x, y, z]);
            }
        }
    }
    for _ in 0..2000 {
        cases.push([
            rng.below(PRIMES[0]),
            rng.below(PRIMES[1]),
            rng.below(PRIMES[2]),
        ]);
    }
    for r in cases {
        let x = recombine(r);
        let v = big(&x);
        assert!(v < m, "{r:?}");
        for (i, &p) in PRIMES.iter().enumerate() {
            assert_eq!(&v % p, BigInt::from(r[i]), "{r:?} mod prime {i}");
        }
    }
}

/// The tables never hold more than their cap, however long the product.
#[test]
fn the_tables_hold_at_most_their_cap_514() {
    let mut rng = Rng(11);
    let a = limbs(&mut rng, 1 << 15, Kind::Random);
    let b = limbs(&mut rng, 1 << 15, Kind::Random);
    let primes = residue_primes(&mut rng);
    residue_row(&a, &b, &primes, "past the cap");
    assert!(table_bytes() > 0);
    assert!(table_bytes() <= NTT_TABLE_BYTES, "{}", table_bytes());
}

/// The entries the thread's tables hold (each prime's two tables).
fn table_entries() -> usize {
    TABLES.with(|t| {
        t.borrow()
            .primes
            .iter()
            .map(|p| p.forward.len() + p.inverse.len())
            .sum()
    })
}

/// The tables hold every entry they reserve (`2 * half` a table, six
/// tables), up to their cap; and a growth drops the old tables before it
/// reserves the new, so a refused growth leaves none, never the old beside
/// a part of the new.
#[test]
fn the_tables_hold_what_they_reserve_and_grow_from_none_514() {
    std::thread::spawn(|| {
        ensure_tables(256).unwrap();
        assert_eq!(table_entries(), 6 * 2 * 256);
        assert_eq!(
            table_bytes(),
            table_entries() * std::mem::size_of::<Twiddle>()
        );
        assert!(with_engine_grants(0, || ensure_tables(512)).is_err());
        assert_eq!((table_entries(), table_bytes()), (0, 0));
        ensure_tables(NTT_TABLE_HALF_CAP * 4).unwrap();
        assert_eq!(table_entries(), 6 * 2 * NTT_TABLE_HALF_CAP);
        assert_eq!(table_bytes(), NTT_TABLE_BYTES);
    })
    .join()
    .unwrap();
}

/// Every reservation of the transform refused is an `Err`: the buffers, the
/// tables, the product.
#[test]
fn every_transform_reservation_refused_is_an_err_514() {
    let mut rng = Rng(5);
    let a = limbs(&mut rng, 600, Kind::Random);
    let b = limbs(&mut rng, 500, Kind::Random);
    let want = oracle(&a, &b);
    let mut refused = 0;
    // from nothing up to what the product needs, by steps
    for ceiling in (0..=64 * 1024).step_by(512) {
        // a thread of its own: its tables start empty
        let (a, b) = (a.clone(), b.clone());
        let got = std::thread::spawn(move || {
            with_engine_ceiling(ceiling, || mag_mul_ntt(&a, &b, NTT_MAX_LOG))
        })
        .join()
        .unwrap();
        match got {
            Ok(p) => assert_eq!(trimmed(p), want, "ceiling {ceiling}"),
            Err(_) => refused += 1,
        }
    }
    assert!(refused > 10, "{refused}");
    // the tables themselves: a ceiling under one table refuses
    let got =
        std::thread::spawn(move || with_engine_ceiling(2 * 16 * 16 - 1, || ensure_tables(16)))
            .join()
            .unwrap();
    assert!(got.is_err());
}

/// The transform's own product, the one the interpreter reaches past the
/// threshold, through `mul`: signs and the square's path.
#[test]
fn mul_past_the_threshold_takes_the_transform_514() {
    use super::super::mul::{mul, MUL_NTT_THRESHOLD};
    let mut rng = Rng(0x7);
    for (la, lb) in [
        (MUL_NTT_THRESHOLD, MUL_NTT_THRESHOLD),
        (MUL_NTT_THRESHOLD + 1, 3 * MUL_NTT_THRESHOLD),
    ] {
        let a = limbs(&mut rng, la, Kind::AllOnes);
        let b = limbs(&mut rng, lb, Kind::Random);
        for (na, nb) in [(false, false), (true, false), (true, true)] {
            let p = mul(
                &Large::from_parts(na, a.clone()),
                &Large::from_parts(nb, b.clone()),
            )
            .unwrap();
            assert_eq!(
                to_bigint(&p).unwrap(),
                to_bigint(&Large::from_parts(na, a.clone())).unwrap()
                    * to_bigint(&Large::from_parts(nb, b.clone())).unwrap()
            );
        }
        let s = mul(
            &Large::from_parts(true, a.clone()),
            &Large::from_parts(true, a.clone()),
        )
        .unwrap();
        assert_eq!(to_bigint(&s).unwrap(), big(&a) * big(&a));
    }
}

/// The sweep that sets `MUL_NTT_THRESHOLD`: the rungs below the transform
/// against the transform at shorter-operand lengths around it, balanced,
/// squared and with the longer four times the shorter, two attempts; the
/// record is `docs/a8/sweep-514-l3.md`. Run with
/// `cargo test --release --lib --features "full,a8-numbers" sweep_514_l3 -- --ignored --nocapture`.
#[test]
#[ignore = "a timing, run by hand in a release build"]
fn sweep_514_l3() {
    let mut rng = Rng(0x40);
    for attempt in 1..=2 {
        println!("attempt {attempt}");
        for n in [
            128usize, 192, 256, 320, 384, 448, 512, 640, 768, 1024, 1536, 2048,
        ] {
            let a = limbs(&mut rng, n, Kind::Random);
            let b = limbs(&mut rng, n, Kind::Random);
            let long = limbs(&mut rng, 4 * n, Kind::Random);
            let reps = (400_000 / (n * n)).max(2);
            let mut row = Vec::new();
            for (name, x, y) in [("mul", &a, &b), ("sqr", &a, &a), ("unbal", &long, &b)] {
                // The transform and the rungs timed in turn, the least of
                // seven of each (`least_time_ratio`); the ratio is the
                // rungs' time over the transform's.
                let (transform, rungs, ratio) = least_time_ratio(
                    7,
                    || {
                        for _ in 0..reps {
                            std::hint::black_box(mag_mul_ntt(x, y, NTT_MAX_LOG).unwrap());
                        }
                    },
                    || {
                        for _ in 0..reps {
                            std::hint::black_box(if x == y {
                                super::super::mul::mag_sqr(x).unwrap()
                            } else {
                                mag_mul(x, y).unwrap()
                            });
                        }
                    },
                );
                row.push(format!(
                    "{name} rungs {:9} ntt {:9} ratio {ratio:.3}",
                    rungs.as_nanos() / reps as u128,
                    transform.as_nanos() / reps as u128,
                ));
            }
            println!("n={n:5} | {}", row.join(" | "));
        }
    }
}

/// The ceiling: a plan whose buffers pass five times the operands' limbs is
/// refused by the guard, and a product taken past it is the rungs' (forced
/// here with a whole plan of a length far past the operands).
#[test]
fn a_plan_past_the_buffer_ceiling_is_the_rungs_514() {
    let past = Plan::Whole {
        log: 12,
        bits: 64,
        peel: 0,
    };
    assert!(!within_ceiling(past, 300, 300, false));
    assert!(within_ceiling(
        Plan::Whole {
            log: 10,
            bits: 64,
            peel: 0
        },
        420,
        420,
        false
    ));
    assert!(within_ceiling(
        Plan::Whole {
            log: 10,
            bits: 64,
            peel: 0
        },
        420,
        420,
        true
    ));
    // every product of the threshold's lengths and above that the planner
    // answers is within it (the planner's own test covers the grid)
    for (la, lb) in [(512, 512), (665, 665), (1331, 1331), (887, 5324)] {
        let p = plan(la, lb, false, NTT_MAX_LOG);
        assert!(within_ceiling(p, la, lb, false), "{la}x{lb} {p:?}");
    }
}

#[path = "ntt_grants_tests.rs"]
mod grants;

/// The plans at the lengths each of the planner's comparisons turns on,
/// written out by hand: the coefficients' count (a product of 8 and of 9
/// limbs fits 2^4 with no peel), the most terms a width admits (45 by 17
/// limbs is whole at 90 bits, whose 13 terms its 13 coefficients reach), the
/// block form's work and its cap (23 by 1 in blocks, 23 by 9 whole, 221 and
/// 224 balanced whole).
#[test]
fn the_plans_at_the_planners_edges_are_written_ones_514() {
    let whole = |log, bits, peel| Plan::Whole { log, bits, peel };
    for (la, lb, want) in [
        (8, 8, whole(4, 64, 0)),
        (9, 8, whole(4, 64, 0)),
        (45, 17, whole(5, 90, 12)),
        (
            23,
            1,
            Plan::Blocks {
                log: 4,
                bits: 64,
                block: 16,
            },
        ),
        (23, 9, whole(5, 64, 0)),
        (221, 221, whole(9, 64, 0)),
        (224, 224, whole(9, 64, 0)),
    ] {
        assert_eq!(plan(la, lb, false, NTT_MAX_LOG), want, "{la} x {lb}");
        assert_eq!(plan(lb, la, false, NTT_MAX_LOG), want, "{lb} x {la}");
    }
}

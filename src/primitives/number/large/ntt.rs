//! The transform multiply on 64-bit pointers (#514, the design's step L3,
//! `docs/a8/design-514-large-form.md`, sections 1.1, 2.2 and 3.3): a
//! number-theoretic transform over three primes below 2^62 (the transform
//! over a prime field: Pollard, 1971), each operand's coefficients loaded
//! modulo each prime, transformed forward by decimation in frequency and back
//! by decimation in time (Gentleman and Sande, 1966: no permutation between
//! the two), depth first so a block's levels run while it is in the cache
//! (Bailey, 1990), with Harvey's lazy butterflies (JSC 60, 2014: values held
//! below `2p` or `4p`, one conditional subtraction a butterfly) and Shoup's
//! precomputed twiddle quotients; the pointwise products by Montgomery's
//! reduction; the three residues of each coefficient recombined by Garner's
//! step (Garner, 1959) and added into the product as they come.
//!
//! The forms the design asks of it:
//!
//! - **Square**: two equal magnitudes transform one operand a prime, not two.
//! - **Packing** (section 1.1, item 1): a coefficient is `bits` bits of the
//!   magnitude, 64 to 90, the least width whose coefficient count fits the
//!   transform length; each width admits a coefficient count by the bound of
//!   section 3.3 (`MAX_TERMS`, held by `const` assertions).
//! - **The peel** (item 2): a product whose coefficients pass the transform
//!   length by at most [`NTT_PEEL_LIMIT`] computes its lowest coefficients
//!   modulo each prime by a short product, so the wrapped coefficients are
//!   told apart and the length does not double.
//! - **Unbalanced blocks**: the longer operand cut into blocks, the shorter's
//!   three transforms kept and reused for every block, chosen by cost
//!   ([`NTT_COST_CAP`]) under a bound on the buffers ([`NTT_BUFFER_LIMIT`]).
//! - **The split** above the form's longest length ([`NTT_MAX_LOG`], the
//!   root bound): the longer operand halved, each half's product added at its
//!   place, recursing until each fits; never an `assert`, never a refusal.
//!
//! Memory (section 2.2): the buffers of a product (four transform lengths of
//! words, three for a square, six for the block form) are reserved fallibly
//! before any is written, through the engine's `reserve`. The twiddle tables
//! are kept per thread, capped at [`NTT_TABLE_HALF_CAP`] entries a level, so
//! they never hold more than [`NTT_TABLE_BYTES`] whatever the operands; a
//! level above the cap computes its twiddles as it goes. Every table is
//! reserved fallibly too.
//!
//! Depth: the transform's recursion is one level a halving of a length of
//! at most `2^NTT_MAX_LOG`; the split's is bounded by [`NTT_SPLIT_DEPTH`],
//! past which a product is the rungs below the transform's (always right).
//!
//! No code is taken from any library (the design's section 4).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::mul::{self, mag_mul, mag_sqr};
use super::plan::Plan;
use super::{too_large, with_room, Limb};
use std::cell::RefCell;
use std::collections::TryReserveError;

mod field;

pub(in crate::primitives::number::large) use field::NTT_MAX_LOG;
// the interpreter's charge and the tables' tests
#[cfg(any(test, feature = "script"))]
pub(crate) use field::NTT_TABLE_BYTES;
use field::{
    mulmod, recombine, redc, reduce_wide, roots, running, scale_for, shoup, shoup_mul, shoup_quick,
    sub_if, wide, Prime, Twiddle, MAX_BITS, MAX_TERMS, MIN_BITS, NTT_MIN_LOG, NTT_PEEL_LIMIT,
    NTT_TABLE_HALF_CAP, P,
};

/// The transform buffers of a product, as a multiple of its operands'
/// limbs, past which the planner looks for a cheaper form in memory.
pub(super) const NTT_BUFFER_LIMIT: usize = 4;

/// The most transform words a product holds, as a multiple of its operands'
/// limbs: a plan past it is computed by the rungs below the transform (always
/// right, slower), so the step's peak is bounded whatever the lengths (the
/// buffers, the operands' copies and the product: `STEP_PEAK_MUL_TRANSFORM` 7).
pub(super) const NTT_BUFFER_CEILING: usize = 5;

const _: () = assert!(NTT_BUFFER_LIMIT < NTT_BUFFER_CEILING);

/// Whether a plan's buffers are within [`NTT_BUFFER_CEILING`] times the
/// operands' limbs.
pub(super) fn within_ceiling(plan: Plan, la: usize, lb: usize, square: bool) -> bool {
    plan.buffer_words(square) <= NTT_BUFFER_CEILING.saturating_mul(la.saturating_add(lb))
}

/// The most a form chosen for its memory may cost in transform work, as a
/// multiple of the whole product's: three halves (numerator, denominator).
pub(super) const NTT_COST_CAP: (usize, usize) = (3, 2);

/// The deepest the split above the longest length recurses; past it the
/// rungs below the transform compute the piece.
pub(super) const NTT_SPLIT_DEPTH: u32 = 128;

// ----------------------------------------------------------------------------
// The twiddle tables
// ----------------------------------------------------------------------------

/// One prime's tables: at index `h + j` (`h` a power of two up to the
/// built half), the `j`-th power of the root of order `2h`, forward and
/// inverse.
#[derive(Default)]
struct PrimeTables {
    forward: Vec<Twiddle>,
    inverse: Vec<Twiddle>,
}

/// A thread's tables: the largest half built, and each prime's.
#[derive(Default)]
struct Tables {
    half: usize,
    primes: [PrimeTables; 3],
}

thread_local! {
    /// The tables kept for the thread: at most [`NTT_TABLE_BYTES`].
    static TABLES: RefCell<Tables> = RefCell::new(Tables::default());
}

/// The forward table of `2 * half` entries, the root of order `2h` at each
/// level `h`: each power by Shoup's product with the level's root, each
/// quotient by Barrett's estimate, so a level takes one division and an entry
/// none.
fn build_table(pr: &Prime, half: usize) -> Result<Vec<Twiddle>, TryReserveError> {
    let mut t: Vec<Twiddle> = with_room(2 * half)?;
    t.resize(2 * half, [0, 0]);
    let mut h = 1usize;
    while h <= half {
        let [root, _] = roots(pr, h.trailing_zeros() + 1);
        let root_q = shoup(root, pr.p);
        let mut w = 1u64;
        for slot in t.get_mut(h..2 * h).into_iter().flatten() {
            *slot = [w, shoup_quick(w, pr)];
            w = sub_if(shoup_mul(w, root, root_q, pr.p), pr.p);
        }
        h *= 2;
    }
    Ok(t)
}

/// The inverse table from the forward one: at level `h` the root `w` has
/// order `2h`, so `w^-j = w^(2h - j) = -w^(h - j)`, the entry `p - w^(h - j)`
/// for `j` from one, whose Shoup quotient is the word's complement of
/// `w^(h - j)`'s (`w^(h - j)` is not zero, so `p` does not divide
/// `w^(h - j) 2^64`); the entry at zero is one, as forward.
fn inverse_table(forward: &[Twiddle], pr: &Prime) -> Result<Vec<Twiddle>, TryReserveError> {
    let mut t: Vec<Twiddle> = with_room(forward.len())?;
    t.extend_from_slice(forward.get(..2).unwrap_or_default());
    let mut h = 2usize;
    while let Some(level) = forward.get(h..2 * h) {
        t.extend(level.first());
        t.extend(level.iter().skip(1).rev().map(|&[w, q]| [pr.p - w, !q]));
        h *= 2;
    }
    Ok(t)
}

/// The tables built up to `half` (capped). The old ones are dropped before
/// the new are reserved, so the tables never hold more than
/// [`NTT_TABLE_BYTES`] at once, the figure the interpreter charges for them;
/// a refusal leaves none, and the next product builds them.
fn ensure_tables(half: usize) -> Result<(), TryReserveError> {
    let half = half.min(NTT_TABLE_HALF_CAP);
    if TABLES.with(|t| t.borrow().half) >= half {
        return Ok(());
    }
    TABLES.with(|t| *t.borrow_mut() = Tables::default());
    let mut built: [PrimeTables; 3] = Default::default();
    for (slot, pr) in built.iter_mut().zip(&P) {
        slot.forward = build_table(pr, half)?;
        slot.inverse = inverse_table(&slot.forward, pr)?;
    }
    TABLES.with(|t| {
        let mut t = t.borrow_mut();
        t.primes = built;
        t.half = half;
    });
    Ok(())
}

/// The bytes the thread's tables hold now (the tests' reading of the cap).
#[cfg(test)]
pub(super) fn table_bytes() -> usize {
    TABLES.with(|t| {
        let t = t.borrow();
        t.primes
            .iter()
            .map(|p| (p.forward.capacity() + p.inverse.capacity()) * size_of::<Twiddle>())
            .sum()
    })
}

// ----------------------------------------------------------------------------
// The transforms
// ----------------------------------------------------------------------------

/// A length below which a transform's levels run breadth first (the block
/// fits the cache).
const LEAF: usize = 1 << 10;

/// The direction of a transform.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// Decimation in frequency: natural order in, bit-reversed out, values
    /// in `[0, 2p)` in and out.
    Forward,
    /// Decimation in time: bit-reversed in, natural order out (times the
    /// length), values in `[0, 4p)` in and out.
    Inverse,
}

/// The transform of `x` in place, depth first: a block of [`LEAF`] or
/// fewer runs its levels breadth first; a longer one runs its own level and
/// its halves (the level first going forward, last going back). The
/// recursion halves the length, so its depth is the length's logarithm.
fn transform(x: &mut [u64], pr: &Prime, table: &[Twiddle], dir: Direction) {
    let n = x.len();
    if n <= 1 {
        return;
    }
    if n <= LEAF {
        let logs = n.trailing_zeros();
        for k in 0..logs {
            let level = if dir == Direction::Forward {
                logs - 1 - k
            } else {
                k
            };
            every_block(x, 1 << level, pr, table, dir);
        }
        return;
    }
    if dir == Direction::Forward {
        butterflies(x, pr, table, dir);
    }
    {
        let (left, right) = x.split_at_mut(n / 2);
        transform(left, pr, table, dir);
        transform(right, pr, table, dir);
    }
    if dir == Direction::Inverse {
        butterflies(x, pr, table, dir);
    }
}

/// The forward transform in place.
fn forward(x: &mut [u64], pr: &Prime, table: &[Twiddle]) {
    transform(x, pr, table, Direction::Forward);
}

/// The inverse transform in place.
fn inverse(x: &mut [u64], pr: &Prime, table: &[Twiddle]) {
    transform(x, pr, table, Direction::Inverse);
}

/// One level over a block of `2h`, Harvey's lazy butterflies: going forward
/// `X + Y` and `(X - Y) w^j`, going back `X + Y w^-j` and `X - Y w^-j`; the
/// twiddles from the tables, or as they go above the cap.
fn butterflies(block: &mut [u64], pr: &Prime, table: &[Twiddle], dir: Direction) {
    let h = block.len() / 2;
    let (xs, ys) = block.split_at_mut(h);
    // a twiddle of the tables by Shoup's quotient; one above the cap, in
    // Montgomery's form, by Montgomery's reduction: `x w mod p` in `[0, 2p)`
    let shoup_twiddle = |w: &Twiddle, x: u64| shoup_mul(x, w[0], w[1], pr.p);
    let running_twiddle = |w: u64, x: u64| redc(x, w, pr);
    match (dir, table.get(h..2 * h)) {
        (Direction::Forward, Some(ws)) => level::<_, true>(xs, ys, ws.iter(), shoup_twiddle, pr),
        (Direction::Forward, None) => {
            level::<_, true>(xs, ys, running(pr, h, false), running_twiddle, pr);
        }
        (Direction::Inverse, Some(ws)) => level::<_, false>(xs, ys, ws.iter(), shoup_twiddle, pr),
        (Direction::Inverse, None) => {
            level::<_, false>(xs, ys, running(pr, h, true), running_twiddle, pr);
        }
    }
}

/// One level over every block of `2h` of a leaf, its twiddles read once, so
/// a short block pays no call of its own (a call cost a block of two words
/// three times its butterfly); the shortest three take their length as a
/// constant, so they unroll with the twiddles held. Above the tables' cap
/// (no leaf level reaches it) each block is [`butterflies`].
fn every_block(x: &mut [u64], h: usize, pr: &Prime, table: &[Twiddle], dir: Direction) {
    let Some(ws) = table.get(h..2 * h) else {
        x.chunks_exact_mut(2 * h)
            .for_each(|b| butterflies(b, pr, table, dir));
        return;
    };
    match (dir, h) {
        (Direction::Forward, 1) => leaf_blocks::<2, true>(x, ws, pr),
        (Direction::Forward, 2) => leaf_blocks::<4, true>(x, ws, pr),
        (Direction::Forward, 4) => leaf_blocks::<8, true>(x, ws, pr),
        (Direction::Forward, _) => leaf_blocks::<0, true>(x, ws, pr),
        (Direction::Inverse, 1) => leaf_blocks::<2, false>(x, ws, pr),
        (Direction::Inverse, 2) => leaf_blocks::<4, false>(x, ws, pr),
        (Direction::Inverse, 4) => leaf_blocks::<8, false>(x, ws, pr),
        (Direction::Inverse, _) => leaf_blocks::<0, false>(x, ws, pr),
    }
}

/// One level over every block of `N` words, or of twice the twiddles `ws`
/// where `N` is zero.
fn leaf_blocks<const N: usize, const FORWARD: bool>(x: &mut [u64], ws: &[Twiddle], pr: &Prime) {
    let n = if N == 0 { 2 * ws.len() } else { N };
    for block in x.chunks_exact_mut(n) {
        let (xs, ys) = block.split_at_mut(n / 2);
        level::<_, FORWARD>(xs, ys, ws.iter(), |w, x| shoup_mul(x, w[0], w[1], pr.p), pr);
    }
}

/// The butterflies of one level, their twiddles `ws`, each applied by
/// `times`; `FORWARD` the direction, a constant so each direction's loop is
/// built on its own.
fn level<W, const FORWARD: bool>(
    xs: &mut [u64],
    ys: &mut [u64],
    ws: impl Iterator<Item = W>,
    times: impl Fn(W, u64) -> u64,
    pr: &Prime,
) {
    let two_p = 2 * pr.p;
    for ((x, y), w) in xs.iter_mut().zip(ys.iter_mut()).zip(ws) {
        if FORWARD {
            let (left, right) = (*x, *y);
            *x = sub_if(left + right, two_p);
            *y = times(w, left + two_p - right);
        } else {
            let left = sub_if(*x, two_p);
            let turned = times(w, *y);
            *x = left + turned;
            *y = left + two_p - turned;
        }
    }
}

// ----------------------------------------------------------------------------
// Coefficients in and out
// ----------------------------------------------------------------------------

/// Coefficient `i` of `mag` at `bits` bits a coefficient (zero past its end).
fn coeff(mag: &[Limb], i: usize, bits: u32) -> u128 {
    let start = i.saturating_mul(bits as usize);
    let (at, off) = (start / 64, start % 64);
    let limb = |k: usize| wide(mag.get(at + k).copied().unwrap_or(0));
    let mut v = limb(0) >> off;
    v |= limb(1) << (64 - off);
    if off > 0 {
        v |= limb(2) << (128 - off);
    }
    if bits >= 128 {
        v
    } else {
        v & ((1u128 << bits) - 1)
    }
}

/// The count of `bits`-bit coefficients of `len` limbs.
fn count(len: usize, bits: u32) -> usize {
    (len.saturating_mul(64)).div_ceil(bits as usize)
}

/// `buf` filled with coefficients `from..from + buf.len()` of `mag`, each
/// modulo `pr` (zero past `end`, the last coefficient taken).
fn load(buf: &mut [u64], mag: &[Limb], from: usize, end: usize, bits: u32, pr: &Prime) {
    for (k, slot) in buf.iter_mut().enumerate() {
        let i = from + k;
        *slot = if i < end {
            reduce_wide(coeff(mag, i, bits), pr)
        } else {
            0
        };
    }
}

/// The product's lowest `e` coefficients modulo `pr`, computed directly:
/// coefficient `t` is the sum of `a_i b_(t-i)` (the peel). Each operand's
/// lowest coefficients are read once, `b`'s put in Montgomery's form, so a
/// term is one reduction.
fn peel(out: &mut [u64], a: (&[Limb], usize, usize), b: (&[Limb], usize), bits: u32, pr: &Prime) {
    let (a_mag, a_from, a_end) = a;
    let (b_mag, b_end) = b;
    let mut xs = [0u64; NTT_PEEL_LIMIT];
    let mut ys = [0u64; NTT_PEEL_LIMIT];
    for (k, (x, y)) in xs.iter_mut().zip(ys.iter_mut()).enumerate() {
        if k >= out.len() {
            break;
        }
        if a_from + k < a_end {
            *x = reduce_wide(coeff(a_mag, a_from + k, bits), pr);
        }
        if k < b_end {
            *y = mulmod(reduce_wide(coeff(b_mag, k, bits), pr), pr.r, pr.p);
        }
    }
    let two_p = 2 * pr.p;
    for (t, slot) in out.iter_mut().enumerate() {
        let mut sum = 0u64;
        let (Some(x), Some(y)) = (xs.get(..=t), ys.get(..=t)) else {
            continue;
        };
        for (xi, yj) in x.iter().zip(y.iter().rev()) {
            sum = sub_if(sum + redc(*xi, *yj, pr), two_p);
        }
        *slot = sub_if(sum, pr.p);
    }
}

/// The values of `x` brought from `[0, 4p)` times the length to
/// `[0, p)`: multiplied by `scale` (`n^-1 2^64` where the pointwise products
/// left a `2^-64`).
fn finish(x: &mut [u64], scale: Twiddle, pr: &Prime) {
    for v in x.iter_mut() {
        *v = sub_if(shoup_mul(*v, scale[0], scale[1], pr.p), pr.p);
    }
}

/// Adds a sequence of coefficients, each `bits` bits above the last, into a
/// magnitude: an accumulator of four limbs holds what is not yet written,
/// limb-aligned at `pos`; each full limb is added into the magnitude, its
/// carry run up.
struct Emitter<'o> {
    out: &'o mut [Limb],
    acc: [u64; 4],
    /// The limb `acc`'s lowest limb is added to.
    pos: usize,
    /// The next coefficient's bit, from `pos`'s limb.
    off: usize,
    bits: usize,
}

impl<'o> Emitter<'o> {
    /// An emitter whose coefficients start at coefficient `start` of the
    /// product (bit `start * bits`).
    fn new(out: &'o mut [Limb], start: usize, bits: u32) -> Self {
        let bit = start.saturating_mul(bits as usize);
        Self {
            out,
            acc: [0; 4],
            pos: bit / 64,
            off: bit % 64,
            bits: bits as usize,
        }
    }

    /// The next coefficient, `x` below 2^192.
    fn push(&mut self, x: [u64; 3]) {
        // x << off, into the accumulator (off below 64: four limbs hold it)
        let s = self.off;
        let shifted = if s == 0 {
            [x[0], x[1], x[2], 0]
        } else {
            [
                x[0] << s,
                // each word's two parts hold disjoint bits: their sum is
                // their union
                (x[1] << s) + (x[0] >> (64 - s)),
                (x[2] << s) + (x[1] >> (64 - s)),
                x[2] >> (64 - s),
            ]
        };
        let mut carry = false;
        for (a, b) in self.acc.iter_mut().zip(shifted) {
            *a = super::add_carry(*a, b, &mut carry);
        }
        self.off += self.bits;
        while self.off >= 64 {
            self.emit_low();
            self.off -= 64;
        }
    }

    /// The accumulator's low limb added at `pos`, the accumulator shifted.
    fn emit_low(&mut self) {
        let limb = self.acc[0];
        self.acc = [self.acc[1], self.acc[2], self.acc[3], 0];
        add_limb(self.out, self.pos, limb);
        self.pos += 1;
    }

    /// The rest of the accumulator written.
    fn finish(mut self) {
        while self.acc.iter().any(|&l| l != 0) {
            self.emit_low();
        }
    }
}

/// `out += limb << (64 * at)`, the carry run up `out` (none runs past its
/// end where the sum is a prefix of the product).
fn add_limb(out: &mut [Limb], at: usize, limb: Limb) {
    let mut carry = false;
    let mut add = limb;
    for slot in out.iter_mut().skip(at) {
        *slot = super::add_carry(*slot, add, &mut carry);
        if !carry {
            return;
        }
        add = 0;
    }
}

// ----------------------------------------------------------------------------
// The plan
// ----------------------------------------------------------------------------

/// The least whole plan for operands of `la` and `lb` limbs with no
/// transform past `2^max_log`.
fn whole_plan(la: usize, lb: usize, max_log: u32) -> Option<Plan> {
    for log in NTT_MIN_LOG..=max_log {
        let n = 1usize << log;
        for (bits, &terms) in (MIN_BITS..=MAX_BITS).zip(&MAX_TERMS) {
            let (ca, cb) = (count(la, bits), count(lb, bits));
            if ca.min(cb) as u64 > terms {
                continue;
            }
            let coeffs = ca + cb - 1;
            // each operand's coefficients fit the length; the product's may
            // pass it by the peel
            if ca.max(cb) <= n && coeffs <= n + NTT_PEEL_LIMIT.min(n) {
                let peel = coeffs.saturating_sub(n);
                return Some(Plan::Whole { log, bits, peel });
            }
        }
    }
    None
}

/// The block plans below the whole plan's length: for each length, the
/// narrowest width whose blocks fit beside the shorter operand.
fn block_plans(la: usize, lb: usize, below_log: u32) -> impl Iterator<Item = (Plan, usize)> {
    (NTT_MIN_LOG..below_log).filter_map(move |log| {
        let n = 1usize << log;
        (MIN_BITS..=MAX_BITS)
            .zip(&MAX_TERMS)
            .find_map(|(bits, &terms)| {
                let (ca, cb) = (count(la, bits), count(lb, bits));
                let block = (n + 1).checked_sub(cb)?;
                if block == 0 || block.min(cb) as u64 > terms {
                    return None;
                }
                let blocks = ca.div_ceil(block);
                (blocks >= 2).then_some((Plan::Blocks { log, bits, block }, blocks))
            })
    })
}

/// The plan for `a * b` (of `la` and `lb` limbs, either order; a square where `square`): the
/// whole product unless its buffers pass [`NTT_BUFFER_LIMIT`] times the
/// operands and a block form costs at most [`NTT_COST_CAP`] times its work;
/// then the cheapest form inside the limit, or the least in memory.
pub(super) fn plan(la: usize, lb: usize, square: bool, max_log: u32) -> Plan {
    let (la, lb) = (la.max(lb), la.min(lb));
    let Some(whole) = whole_plan(la, lb, max_log) else {
        return Plan::Split;
    };
    if square {
        return whole;
    }
    let Plan::Whole { log, .. } = whole else {
        return whole;
    };
    // work in transform lengths: three transforms a prime for the whole,
    // one for the shorter and two a block for the blocks
    let whole_work = 3usize << log;
    let limit = NTT_BUFFER_LIMIT.saturating_mul(la + lb);
    let cap = whole_work.saturating_mul(NTT_COST_CAP.0) / NTT_COST_CAP.1;
    let mut best = (whole, whole_work, whole.buffer_words(false));
    for (candidate, blocks) in block_plans(la, lb, log) {
        let Plan::Blocks { log: b_log, .. } = candidate else {
            continue;
        };
        let work = (1 + 2 * blocks).saturating_mul(1usize << b_log);
        let words = candidate.buffer_words(false);
        if work > cap {
            continue;
        }
        let (fits, best_fits) = (words <= limit, best.2 <= limit);
        let better = match (fits, best_fits) {
            (true, false) => true,
            (false, true) => false,
            (true, true) => (work, words) < (best.1, best.2),
            (false, false) => (words, work) < (best.2, best.1),
        };
        if better {
            best = (candidate, work, words);
        }
    }
    best.0
}

// ----------------------------------------------------------------------------
// The products
// ----------------------------------------------------------------------------

/// `len` zero words, reserved before they are written.
fn zeroed(len: usize) -> Result<Vec<u64>, TryReserveError> {
    let mut v = with_room(len)?;
    v.resize(len, 0);
    Ok(v)
}

/// The two operands, the longer first.
fn longer_first<'a>(a: &'a [Limb], b: &'a [Limb]) -> [&'a [Limb]; 2] {
    if b.len() > a.len() {
        [b, a]
    } else {
        [a, b]
    }
}

/// `out += a * b`: the transform's form for the lengths, the split above
/// `2^max_log`. `out` long enough for the product at its place.
pub(super) fn mul_add(
    out: &mut [Limb],
    a: &[Limb],
    b: &[Limb],
    max_log: u32,
    depth: u32,
) -> Result<(), TryReserveError> {
    let [a, b] = longer_first(a, b);
    if b.is_empty() {
        return Ok(());
    }
    let square = a == b;
    let chosen = plan(a.len(), b.len(), square, max_log);
    // past the split's depth, or a plan past the buffers' ceiling: the rungs
    // below the transform (always right, only slower)
    if depth >= NTT_SPLIT_DEPTH || !within_ceiling(chosen, a.len(), b.len(), square) {
        let product = if square { mag_sqr(a)? } else { mag_mul(a, b)? };
        add_at(out, 0, &product);
        return Ok(());
    }
    match chosen {
        Plan::Whole { log, bits, peel } => whole(out, a, b, square, log, bits, peel),
        Plan::Blocks { log, bits, block } => blocks(out, a, b, log, bits, block),
        Plan::Split => {
            let m = a.len().div_ceil(2);
            let (a0, a1) = a.split_at(m);
            mul_add(out, a0, b, max_log, depth + 1)?;
            let upper = out.get_mut(m..).ok_or_else(too_large)?;
            mul_add(upper, a1, b, max_log, depth + 1)
        }
    }
}

/// `out[at..] += x`, the carry run up (the rungs' `add_at`).
fn add_at(out: &mut [Limb], at: usize, x: &[Limb]) {
    if let Some(dst) = out.get_mut(at..) {
        mul::add_at(dst, x);
    }
}

/// `buf`'s coefficients times another's transform `by` (its own square
/// where `None`) modulo one prime: `buf` transformed, multiplied pointwise,
/// transformed back and brought to `[0, p)`.
fn product_of(buf: &mut [u64], by: Option<&[u64]>, pr: &Prime, tab: &PrimeTables) {
    forward(buf, pr, &tab.forward);
    match by {
        None => buf.iter_mut().for_each(|v| *v = redc(*v, *v, pr)),
        Some(other) => {
            for (v, w) in buf.iter_mut().zip(other) {
                *v = redc(*v, *w, pr);
            }
        }
    }
    inverse(buf, pr, &tab.inverse);
    finish(buf, scale_for(buf.len(), pr), pr);
}

/// Three buffers of `len` words, each reserved before any is written.
fn three(len: usize) -> Result<[Vec<u64>; 3], TryReserveError> {
    Ok([zeroed(len)?, zeroed(len)?, zeroed(len)?])
}

/// `body` run with the thread's tables built for a transform of `n`.
fn with_tables<T>(n: usize, body: impl FnOnce(&Tables) -> T) -> Result<T, TryReserveError> {
    ensure_tables(n / 2)?;
    Ok(TABLES.with(|t| body(&t.borrow())))
}

/// Coefficients `0..count` of a product from their residues (`low` holding
/// the lowest `low[0].len()`, `high` the rest), recombined and added into
/// `out` from coefficient `start`.
fn emit(
    out: &mut [Limb],
    start: usize,
    bits: u32,
    count: usize,
    low: &[Vec<u64>; 3],
    high: &[Vec<u64>; 3],
) {
    let n = low[0].len();
    let mut emitter = Emitter::new(out, start, bits);
    for t in 0..count {
        let (from, k) = if t < n { (low, t) } else { (high, t - n) };
        let r = [from[0].get(k), from[1].get(k), from[2].get(k)];
        emitter.push(recombine(r.map(|v| v.copied().unwrap_or(0))));
    }
    emitter.finish();
}

/// The whole product in one transform a prime, its residues recombined and
/// added into `out`.
fn whole(
    out: &mut [Limb],
    a: &[Limb],
    b: &[Limb],
    square: bool,
    log: u32,
    bits: u32,
    peel_len: usize,
) -> Result<(), TryReserveError> {
    let n = 1usize << log;
    let (ca, cb) = (count(a.len(), bits), count(b.len(), bits));
    let mut res = three(n)?;
    let mut other = if square { Vec::new() } else { zeroed(n)? };
    let mut wrapped = three(peel_len)?;
    with_tables(n, |t| {
        for (((buf, pr), tab), extra) in res.iter_mut().zip(&P).zip(&t.primes).zip(&mut wrapped) {
            load(buf, a, 0, ca, bits, pr);
            peel(extra, (a, 0, ca), (b, cb), bits, pr);
            let by = if square {
                None
            } else {
                load(&mut other, b, 0, cb, bits, pr);
                forward(&mut other, pr, &tab.forward);
                Some(other.as_slice())
            };
            product_of(buf, by, pr, tab);
            // the wrapped coefficients: w_t = c_t + c_(t+n) for t below the
            // peel; c_t computed directly, c_(t+n) the difference
            for (w, c) in buf.iter_mut().zip(extra.iter_mut()) {
                let high = if *w >= *c { *w - *c } else { *w + pr.p - *c };
                *w = *c;
                *c = high;
            }
        }
    })?;
    drop(other);
    emit(out, 0, bits, ca + cb - 1, &res, &wrapped);
    Ok(())
}

/// The block form: `b`'s three transforms kept, `a` cut into blocks of
/// `block` coefficients, each block's product added at its place (a block's
/// product has at most the transform's length of coefficients: no wrap).
fn blocks(
    out: &mut [Limb],
    a: &[Limb],
    b: &[Limb],
    log: u32,
    bits: u32,
    block: usize,
) -> Result<(), TryReserveError> {
    let (ca, cb) = (count(a.len(), bits), count(b.len(), bits));
    let n = 1usize << log;
    // the shorter's transforms, kept for every block, then the blocks'
    let mut kept = three(n)?;
    let mut res = three(n)?;
    let none = three(0)?;
    with_tables(n, |t| {
        for ((buf, pr), tab) in kept.iter_mut().zip(&P).zip(&t.primes) {
            load(buf, b, 0, cb, bits, pr);
            forward(buf, pr, &tab.forward);
        }
        let mut from = 0;
        while from < ca {
            let end = (from + block).min(ca);
            for (((buf, pr), tab), k) in res.iter_mut().zip(&P).zip(&t.primes).zip(&kept) {
                load(buf, a, from, end, bits, pr);
                product_of(buf, Some(k), pr, tab);
            }
            emit(out, from, bits, ((end - from) + cb - 1).min(n), &res, &none);
            from = end;
        }
    })
}

/// The product of two magnitudes by the transform: the buffer reserved, the
/// product added into it. `max_log` the longest transform (the form's
/// [`NTT_MAX_LOG`]; a test's shorter one reaches the split).
pub(super) fn mag_mul_ntt(
    a: &[Limb],
    b: &[Limb],
    max_log: u32,
) -> Result<Vec<Limb>, TryReserveError> {
    #[cfg(test)]
    super::transform_entered();
    let (mut out, len) = mul::product_room(a, b)?;
    out.resize(len, 0);
    mul_add(&mut out, a, b, max_log, 0)?;
    Ok(out)
}

#[cfg(test)]
#[path = "ntt_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "ntt_tables_tests.rs"]
mod tables_tests;

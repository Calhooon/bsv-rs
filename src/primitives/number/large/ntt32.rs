//! The transform multiply on 32-bit pointers (#514, the design's step L4,
//! `docs/a8/design-514-large-form.md`, sections 1.1, 2.2 and 3.3), wasm32
//! the target it is for: a number-theoretic transform over three primes
//! below 2^30, its butterflies on 32-bit words with 64-bit products alone.
//! The algorithms are those of the 64-bit form (`ntt.rs` names each with its
//! source): decimation in frequency going forward and in time coming back,
//! depth first, Harvey's lazy butterflies, Shoup's quotients, Montgomery's
//! reduction and Garner's recombination.
//!
//! What this form does of its own:
//!
//! - **The plan** ([`plan`]): of every whole product (with the packing of 32
//!   to 42 bits and the peel) and every block form whose buffers are inside
//!   the product's budget, the one of least work.
//! - **The budget** ([`NTT_BUFFER_CEILING`]): the buffers of a product never
//!   pass five words a limb of its operands, so `STEP_PEAK_MUL_TRANSFORM`
//!   bounds the step whatever the lengths.
//! - **The split**: a product no form holds within that budget, one past the
//!   longest transform (2^[`NTT_MAX_LOG`], the root bound) among them, has
//!   its longer operand halved, the halves' products computed one after the
//!   other and added at their places; never an `assert`, never a refusal. A
//!   bit of packing is 1.1 percent of a coefficient at 90 bits and 3 percent
//!   at 32, so this form meets the budget at lengths where the 64-bit one
//!   packs, and the split keeps those products on the transform.
//!
//! Memory (section 2.2): each of a product's buffers and the twiddle tables,
//! reserved one by one through the engine's `reserve` before it is written.
//! The tables are kept per thread and capped at [`NTT_TABLE_BYTES`].
//!
//! A count of bits passes a 32-bit `usize` from 2^27 limbs, so bit positions
//! and the plan's work are 64-bit numbers here.
//!
//! The file is compiled on a target of 32-bit pointers, where a limb is its
//! word, and in the unit tests of every target, where its tests hold the same
//! arithmetic. No code is taken from any library (the design's section 4).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod field;

use super::{plan::Plan, reserve, too_large, with_room};
use crate::primitives::saturating_usize;
use field::{
    low, recombine, twiddle, Field, Twiddle, Word, FIELDS, MAX_TERMS, MIN_BITS, NTT_MIN_LOG,
    NTT_PEEL_LIMIT, NTT_TABLE_HALF_CAP,
};
use std::{cell::RefCell, collections::TryReserveError};

pub(in crate::primitives::number::large) use field::NTT_MAX_LOG;
// the interpreter's charge and the tables' tests
#[cfg(any(test, feature = "script"))]
pub(crate) use field::NTT_TABLE_BYTES;

/// The most words a product's buffers hold, as a multiple of its operands'
/// limbs.
pub(super) const NTT_BUFFER_CEILING: usize = 5;

/// The least budget: the buffers of the shortest transform, so a product of
/// a few limbs has a form whatever its length (the split ends there).
const LEAST_BUDGET: usize = 4 << NTT_MIN_LOG;

/// A block holds at least this part of the shorter operand's coefficients
/// (a fourth): a shorter block transforms almost nothing but the operand it
/// is multiplied by, and the split does the same product in less work.
const BLOCK_PART: usize = 4;

/// The longest run of words whose levels go breadth first: it fits the
/// nearest cache.
const LEAF: usize = 1 << 11;

// ----------------------------------------------------------------------------
// The twiddle tables
// ----------------------------------------------------------------------------

/// A prime's twiddles, going forward and coming back: the `j`-th power of
/// the root of order `2h` (its inverse) at `h + j`, `h` each power of two.
type Pair = [Vec<Twiddle>; 2];

thread_local! {
    /// The tables kept for the thread: at most [`NTT_TABLE_BYTES`].
    static TABLES: RefCell<[Pair; 3]> = RefCell::default();
}

/// `table` lengthened to `len` entries (a power of two), a level at a time.
/// A table whose buffer does not hold `len` entries is built again from
/// empty: its old buffer is freed before the new one is reserved, so the
/// tables never hold more than [`NTT_TABLE_BYTES`] at once, the figure the
/// interpreter charges for them.
fn lengthen(
    table: &mut Vec<Twiddle>,
    f: &Field,
    len: usize,
    inverse: bool,
) -> Result<(), TryReserveError> {
    if table.len() >= len {
        return Ok(());
    }
    if table.capacity() < len {
        *table = Vec::new();
    }
    reserve(table, len - table.len())?;
    if table.is_empty() {
        table.push([0, 0]);
    }
    while table.len() < len {
        let h = table.len();
        let step = twiddle(f.root(h, inverse), f.p);
        let mut w = 1;
        for _ in 0..h {
            table.push(twiddle(w, f.p));
            w = f.canonical(f.shoup(w, step));
        }
    }
    Ok(())
}

/// The thread's tables lengthened for a transform of `n` words, to their cap.
fn lengthen_tables(n: usize) -> Result<(), TryReserveError> {
    let len = n.min(2 * NTT_TABLE_HALF_CAP);
    TABLES.with(|kept| {
        for (f, [ahead, back]) in FIELDS.iter().zip(kept.borrow_mut().iter_mut()) {
            lengthen(ahead, f, len, false)?;
            lengthen(back, f, len, true)?;
        }
        Ok(())
    })
}

// ----------------------------------------------------------------------------
// The transforms
// ----------------------------------------------------------------------------

/// The twiddles of a level above the tables' cap, in Montgomery's form,
/// each from the one before it.
fn powers(f: &Field, h: usize, inverse: bool) -> impl Iterator<Item = Word> + '_ {
    // `montgomery` takes a factor below `2p` beside one below `p`, and its
    // answer is brought below `p`, so the step is taken as Shoup leaves it
    let step = f.shoup(f.root(h, inverse), f.r);
    let mut next = f.r[0];
    std::iter::repeat_with(move || {
        let w = next;
        next = f.canonical(f.montgomery(w, step));
        w
    })
}

/// A butterfly, its turned word multiplied by `turn`. Going forward, `x + y`
/// and `(x - y) w`, from `[0, 2p)` to `[0, 2p)`; coming back (`BACK`),
/// `x + y w` and `x - y w`, from `[0, 4p)` to `[0, 4p)`.
fn butterfly<const BACK: bool>(f: &Field, x: &mut Word, y: &mut Word, turn: impl Fn(Word) -> Word) {
    if BACK {
        let (kept, turned) = (f.half(*x), turn(*y));
        *x = kept + turned;
        *y = kept + 2 * f.p - turned;
    } else {
        let apart = *x + 2 * f.p - *y;
        *x = f.half(*x + *y);
        *y = turn(apart);
    }
}

/// A level over one block: the kept twiddles, or above the tables' cap each
/// made as it goes.
fn level<const BACK: bool>(block: &mut [Word], f: &Field, table: &[Twiddle]) {
    let h = block.len() / 2;
    let (xs, ys) = block.split_at_mut(h);
    let pairs = xs.iter_mut().zip(ys);
    if let Some(ws) = table.get(h..2 * h) {
        for ((x, y), &w) in pairs.zip(ws) {
            butterfly::<BACK>(f, x, y, |v| f.shoup(v, w));
        }
    } else {
        for ((x, y), w) in pairs.zip(powers(f, h, BACK)) {
            butterfly::<BACK>(f, x, y, |v| f.montgomery(v, w));
        }
    }
}

/// The transform of `x` in place: natural order in, bit-reversed out. The
/// recursion halves the length, at most [`NTT_MAX_LOG`] times.
fn ahead(x: &mut [Word], f: &Field, table: &[Twiddle]) {
    let mut span = x.len();
    if span > LEAF {
        level::<false>(x, f, table);
        x.chunks_exact_mut(span / 2)
            .for_each(|half| ahead(half, f, table));
        return;
    }
    while span > 1 {
        x.chunks_exact_mut(span)
            .for_each(|block| level::<false>(block, f, table));
        span /= 2;
    }
}

/// The inverse transform of `x` in place, times its length: bit-reversed in,
/// natural order out.
fn back(x: &mut [Word], f: &Field, table: &[Twiddle]) {
    let len = x.len();
    if len > LEAF {
        x.chunks_exact_mut(len / 2)
            .for_each(|half| back(half, f, table));
        level::<true>(x, f, table);
        return;
    }
    let mut span = 2;
    while span <= len {
        x.chunks_exact_mut(span)
            .for_each(|block| level::<true>(block, f, table));
        span *= 2;
    }
}

/// `x` transformed, multiplied pointwise by the transform `by` (by itself
/// where there is none), transformed back and brought to `[0, p)`.
fn convolve(x: &mut [Word], by: Option<&[Word]>, f: &Field, [forth, home]: &Pair) {
    ahead(x, f, forth);
    if let Some(by) = by {
        x.iter_mut()
            .zip(by)
            .for_each(|(v, &w)| *v = f.montgomery(*v, w));
    } else {
        for v in x.iter_mut() {
            *v = f.montgomery(*v, *v);
        }
    }
    back(x, f, home);
    let scale = f.scale(x.len());
    for v in x.iter_mut() {
        *v = f.canonical(f.shoup(*v, scale));
    }
}

// ----------------------------------------------------------------------------
// Coefficients in and out
// ----------------------------------------------------------------------------

/// A magnitude read as coefficients of `bits` bits (32 to 42).
#[derive(Clone, Copy)]
struct Coefficients<'a> {
    mag: &'a [Word],
    bits: u32,
}

impl Coefficients<'_> {
    /// Coefficient `i`, zero past the magnitude's end.
    fn at(&self, i: usize) -> u64 {
        let bit = i as u64 * u64::from(self.bits);
        let (limb, off) = (saturating_usize(bit / 32), bit % 32);
        let word = |k: usize| u64::from(self.mag.get(limb + k).copied().unwrap_or(0));
        // the two words' bits are disjoint: their sum is their union
        let mut v = (word(0) + (word(1) << 32)) >> off;
        if off > 0 {
            v |= word(2) << (64 - off);
        }
        v & ((1 << self.bits) - 1)
    }

    /// `into` filled with the coefficients `from..end`, each modulo `f`'s
    /// prime, and with zeros past them.
    fn load(&self, into: &mut [Word], from: usize, end: usize, f: &Field) {
        into.fill(0);
        for (slot, i) in into.iter_mut().zip(from..end) {
            *slot = f.reduce(self.at(i));
        }
    }
}

/// The count of `bits`-bit coefficients in `len` limbs.
fn count(len: usize, bits: u32) -> usize {
    saturating_usize((len as u64 * 32).div_ceil(u64::from(bits)))
}

/// The lowest coefficients of the product of `a` and `b` modulo `f`'s prime,
/// as many as `out` holds (at most [`NTT_PEEL_LIMIT`]): coefficient `t` the
/// sum of `a_i b_(t-i)`.
fn peel(out: &mut [Word], a: Coefficients<'_>, b: Coefficients<'_>, f: &Field) {
    let mut xs = [0; NTT_PEEL_LIMIT];
    let mut ys = [0; NTT_PEEL_LIMIT];
    a.load(&mut xs, 0, out.len(), f);
    b.load(&mut ys, 0, out.len(), f);
    // one factor of each term in Montgomery's form, below `2p` as Shoup
    // leaves it: `montgomery` takes it beside an `x` below `p`
    for y in &mut ys {
        *y = f.shoup(*y, f.r);
    }
    for (t, slot) in out.iter_mut().enumerate() {
        let terms = xs.iter().zip(ys.iter().take(t + 1).rev());
        let sum = terms.fold(0, |sum, (&x, &y)| f.half(sum + f.montgomery(x, y)));
        *slot = f.canonical(sum);
    }
}

/// `out += x * 2^bit`, the carry run up (a word past `out`'s end is zero: the
/// sum is a product's prefix).
fn add_shifted(out: &mut [Word], bit: u64, x: [Word; 3]) {
    let off = bit % 32;
    let Some(out) = out.get_mut(saturating_usize(bit / 32)..) else {
        return;
    };
    let mut over = 0;
    for (k, slot) in out.iter_mut().enumerate() {
        match x.get(k) {
            // the shifted word below 2^63, the rest below 2^34
            Some(&word) => over += u64::from(word) << off,
            None if over == 0 => return,
            None => {}
        }
        over += u64::from(*slot);
        *slot = low(over);
        over >>= 32;
    }
}

/// Coefficients `start..` of a product recombined from their residues and
/// added into `out` at their bits.
fn emit(out: &mut [Word], start: usize, bits: u32, residues: [&[Word]; 3]) {
    let [r0, r1, r2] = residues;
    let mut bit = start as u64 * u64::from(bits);
    for ((&x, &y), &z) in r0.iter().zip(r1).zip(r2) {
        add_shifted(out, bit, recombine([x, y, z]));
        bit += u64::from(bits);
    }
}

// ----------------------------------------------------------------------------
// The plan
// ----------------------------------------------------------------------------

impl Plan {
    /// The plan's work for a longer operand of `la` limbs: the levels of its
    /// transforms, in words a prime.
    fn work(self, la: usize, square: bool) -> u64 {
        let (log, transforms) = match self {
            Self::Whole { log, .. } => (log, 3 - u64::from(square)),
            Self::Blocks { log, bits, block } => {
                (log, 1 + 2 * count(la, bits).div_ceil(block) as u64)
            }
            Self::Split => return u64::MAX,
        };
        (transforms * u64::from(log)) << log
    }
}

/// Each width and the most terms a coefficient of the product may sum at it.
fn widths() -> impl Iterator<Item = (u32, usize)> {
    (MIN_BITS..).zip(MAX_TERMS.iter().map(|&terms| terms as usize))
}

/// The whole product of `la` by `lb` limbs (`la` not the shorter) at
/// `2^log`, at the narrowest width that fits it.
fn whole_at(la: usize, lb: usize, log: u32) -> Option<Plan> {
    let n = 1usize << log;
    widths().find_map(|(bits, terms)| {
        let (ca, cb) = (count(la, bits), count(lb, bits));
        let peel = (ca + cb - 1).saturating_sub(n);
        // each operand fits the length; the product passes it by the peel
        let fits = cb <= terms && ca <= n && peel <= NTT_PEEL_LIMIT.min(n);
        fits.then_some(Plan::Whole { log, bits, peel })
    })
}

/// The block form at `2^log`, at the narrowest width whose blocks fit beside
/// the shorter operand.
fn blocks_at(la: usize, lb: usize, log: u32) -> Option<Plan> {
    widths().find_map(|(bits, terms)| {
        let cb = count(lb, bits);
        let block = ((1usize << log) + 1).checked_sub(cb)?;
        let fits =
            block >= cb.div_ceil(BLOCK_PART) && block.min(cb) <= terms && block < count(la, bits);
        fits.then_some(Plan::Blocks { log, bits, block })
    })
}

/// The plan of least work for `la` by `lb` limbs (`la` not the shorter; a
/// square where `square`) whose buffer is within `budget` words, no
/// transform past `2^max_log`; of equal work, the least buffer.
pub(super) fn plan(la: usize, lb: usize, square: bool, max_log: u32, budget: usize) -> Plan {
    (NTT_MIN_LOG..=max_log)
        .flat_map(|log| {
            let blocks = if square { None } else { blocks_at(la, lb, log) };
            [whole_at(la, lb, log), blocks]
        })
        .flatten()
        .filter(|plan| plan.buffer_words(square) <= budget)
        .min_by_key(|plan| (plan.work(la, square), plan.buffer_words(square)))
        .unwrap_or(Plan::Split)
}

/// The budget of a product of `limbs` limbs of operands together.
pub(super) fn budget(limbs: usize) -> usize {
    NTT_BUFFER_CEILING.saturating_mul(limbs).max(LEAST_BUDGET)
}

// ----------------------------------------------------------------------------
// The products
// ----------------------------------------------------------------------------

/// The length and the width of a form's coefficients.
#[derive(Clone, Copy)]
struct Shape {
    log: u32,
    bits: u32,
}

/// A buffer of `len` words, reserved before it is written.
fn zeroed(len: usize) -> Result<Vec<Word>, TryReserveError> {
    let mut v = with_room(len)?;
    v.resize(len, 0);
    Ok(v)
}

/// Three buffers of `len` words, one a prime, each reserved on its own (the
/// design's section 2.2: each buffer `try_reserve_exact`), as the 64-bit
/// form reserves them: no request is longer than one transform's length.
fn three(len: usize) -> Result<[Vec<Word>; 3], TryReserveError> {
    Ok([zeroed(len)?, zeroed(len)?, zeroed(len)?])
}

/// `out += a * b`, the buffers within `budget` words: the plan's form, or the
/// split. The split ends: it halves the longer operand, and two operands of
/// 16 limbs or fewer together have a whole form at the shortest transform,
/// within the least budget.
pub(super) fn add_product(
    out: &mut [Word],
    a: &[Word],
    b: &[Word],
    max_log: u32,
    budget: usize,
) -> Result<(), TryReserveError> {
    let (a, b) = if a.len() < b.len() { (b, a) } else { (a, b) };
    if b.is_empty() {
        return Ok(());
    }
    let square = a == b;
    match plan(a.len(), b.len(), square, max_log, budget) {
        Plan::Whole { log, bits, peel } => {
            let other = (!square).then_some(b);
            add_whole(out, a, other, Shape { log, bits }, peel)
        }
        Plan::Blocks { log, bits, block } => add_blocks(out, [a, b], Shape { log, bits }, block),
        Plan::Split => {
            let half = a.len().div_ceil(2);
            for (i, piece) in a.chunks(half).enumerate() {
                let out = out.get_mut(i * half..).ok_or_else(too_large)?;
                add_product(out, piece, b, max_log, budget)?;
            }
            Ok(())
        }
    }
}

/// `out += a * b` (`a * a` where there is no `b`) by one transform a prime.
fn add_whole(
    out: &mut [Word],
    a: &[Word],
    b: Option<&[Word]>,
    Shape { log, bits }: Shape,
    peeled: usize,
) -> Result<(), TryReserveError> {
    let n = 1usize << log;
    let a = Coefficients { mag: a, bits };
    let b = b.map(|mag| Coefficients { mag, bits });
    let (ca, cb) = (
        count(a.mag.len(), bits),
        count(b.unwrap_or(a).mag.len(), bits),
    );
    // the plan's buffers (`Plan::buffer_words`), each its own reservation
    let mut residues = three(n)?;
    let mut tops = three(peeled)?;
    let mut other = zeroed(if b.is_some() { n } else { 0 })?;
    lengthen_tables(n)?;
    TABLES.with(|tables| {
        let tables = tables.borrow();
        for (((f, x), top), pair) in FIELDS
            .iter()
            .zip(&mut residues)
            .zip(&mut tops)
            .zip(tables.iter())
        {
            let (x, top) = (x.as_mut_slice(), top.as_mut_slice());
            a.load(x, 0, ca, f);
            peel(top, a, b.unwrap_or(a), f);
            if let Some(b) = b {
                b.load(&mut other, 0, cb, f);
                ahead(&mut other, f, &pair[0]);
            }
            convolve(x, b.is_some().then_some(&other[..]), f, pair);
            // a wrapped word holds c_t + c_(t+n): c_t is the peel's, so the
            // word becomes it and the peel's slot c_(t+n)
            for (wrapped, c) in x.iter_mut().zip(top) {
                let high = f.minus(*wrapped, *c);
                *wrapped = std::mem::replace(c, high);
            }
        }
    });
    let used = (ca + cb - 1).min(n);
    emit(
        out,
        0,
        bits,
        residues
            .each_ref()
            .map(|r| r.get(..used).unwrap_or_default()),
    );
    emit(out, n, bits, tops.each_ref().map(Vec::as_slice));
    Ok(())
}

/// `out += a * b` (the `operands`) by blocks of `a`, `b`'s three transforms
/// kept. A block's
/// product has at most the transform's length of coefficients: none wraps.
fn add_blocks(
    out: &mut [Word],
    operands: [&[Word]; 2],
    Shape { log, bits }: Shape,
    block: usize,
) -> Result<(), TryReserveError> {
    let n = 1usize << log;
    let [ca, cb] = operands.map(|mag| count(mag.len(), bits));
    let [a, b] = operands.map(|mag| Coefficients { mag, bits });
    // the plan's buffers (`Plan::buffer_words`), each its own reservation
    let mut kept = three(n)?;
    let mut residues = three(n)?;
    lengthen_tables(n)?;
    TABLES.with(|tables| {
        let tables = tables.borrow();
        for ((f, x), pair) in FIELDS.iter().zip(&mut kept).zip(tables.iter()) {
            b.load(x, 0, cb, f);
            ahead(x, f, &pair[0]);
        }
        for from in (0..ca).step_by(block) {
            let end = ca.min(from + block);
            for (((f, x), k), pair) in FIELDS
                .iter()
                .zip(&mut residues)
                .zip(&kept)
                .zip(tables.iter())
            {
                a.load(x, from, end, f);
                convolve(x, Some(k.as_slice()), f, pair);
            }
            let used = end - from + cb - 1;
            let parts = residues
                .each_ref()
                .map(|r| r.get(..used).unwrap_or_default());
            emit(out, from, bits, parts);
        }
    });
    Ok(())
}

/// The product of two magnitudes by the transform, no transform past
/// `2^max_log` ([`NTT_MAX_LOG`] the form's; a test's shorter one reaches the
/// split).
pub(super) fn mag_mul_ntt(
    a: &[Word],
    b: &[Word],
    max_log: u32,
) -> Result<Vec<Word>, TryReserveError> {
    #[cfg(test)]
    super::transform_entered();
    let limbs = a.len().checked_add(b.len()).ok_or_else(too_large)?;
    let mut out = zeroed(limbs)?;
    let max_log = max_log.clamp(NTT_MIN_LOG, NTT_MAX_LOG);
    add_product(&mut out, a, b, max_log, budget(limbs))?;
    Ok(out)
}

#[cfg(test)]
#[path = "ntt32_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "ntt32_growth_tests.rs"]
mod growth_tests;

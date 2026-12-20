//! The divide's top rung (#514, the design's step L5,
//! `docs/a8/design-514-large-form.md`, section 1.2): Newton's reciprocal of
//! the divisor (Brent and Zimmermann, *Modern Computer Arithmetic*, 3.4.1,
//! the integer form) and Barrett's quotient (3.4.2), each product on the
//! engine's multiply ladder ([`product`]): the transform, with its packing
//! and its peel (section 1.1), where the shorter operand reaches the
//! transform's threshold, the rungs below it elsewhere. A quotient and a
//! divisor that both reach [`DIV_NEWTON_THRESHOLD`] limbs are divided here,
//! so no divide of any length leaves the engine.
//!
//! Notation: `B` a limb's range; a divisor's top bit is set, so one of `n`
//! limbs is at least `B^n / 2`.
//!
//! The reciprocal. For `d` of `k` limbs, [`reciprocal`] answers an integer
//! `X` of `k + 1` limbs at or below `B^(2k) / d` and less than three below
//! it. Below the base length it is `floor((B^(2k) - 1) / d)` by the
//! recursive division, short by at most one. Above, with
//! `h = floor(k / 2) + 1` (so `2h > k`: the guard limb), `dh` the top `h`
//! limbs of `d` and `xh` its reciprocal:
//!
//! ```text
//! Xs = xh B^(k-h)          |B^(2k)/d - Xs| < 4 B^(k-h)
//! T  = B^(k+h) - d xh      |T| < 4 B^k
//! X  = Xs + xh T / B^(2h)  Newton's step: Xs (2 - d Xs / B^(2k))
//! ```
//!
//! `Xs` is within `4 B^(k-h)` of the true value because `xh` is within three
//! of its own and `dh B^(k-h)` is within `B^(k-h)` of `d`. The step's result
//! is below the true value by the square of that distance over the value,
//! under `16 B^(k-2h) <= 16 / B` (without the guard limb, `2h = k`, it is
//! sixteen and the bound is lost). The code computes `xh T / B^(2h)` from
//! `T`'s limbs from `h - 1` up alone (a product of about `h` by `h` limbs,
//! not `h` by `2h`), which loses less than `2 / B`, and floors it, which
//! loses less than one. Where `T` is above zero the floor is added; where it
//! is not, the floor and [`STEP_GUARD`] (2) more are taken away. Either way
//! `X` is at or below the true value, by less than `1 + 18/B` or
//! `2 + 16/B`: under three.
//!
//! The quotient. Barrett's step reads the reciprocal of the divisor `D` (of
//! `n` limbs) with a zero limb below it, `X = reciprocal(D B)`, of `n + 2`
//! limbs: at or below `B^(2n+1) / D`, less than three below. For a dividend
//! `A < B^j D`, `j <= n`, and `A1 = floor(A / B^(n-1))`:
//!
//! ```text
//! e = floor(A1 X / B^(n+2))        A/D - 5/B < A1 X / B^(n+2) <= A/D
//! ```
//!
//! (`A1` drops less than `B^(n-1)`, a share `B^(n-1) / D <= 2/B` of the
//! quotient; `X`'s three cost `3 A / B^(2n+1) < 3/B`.) So `e` is the quotient
//! or one below it, the remainder `A - e D` is at or above zero and below
//! `2 D`, and at most [`BARRETT_CORRECTION_LIMIT`] (1) times is the quotient
//! raised by one and the divisor taken from the remainder. A remainder below
//! zero, a second correction, a limb of `T` or of `e` past its bound cannot
//! come from this arithmetic: each would be an `Err`, never a wrong answer
//! and never a loop without an end.
//!
//! Memory: every buffer is reserved fallibly before it is written: the
//! divisor with its zero limb while the reciprocal is computed, the
//! reciprocal (the divisor's length and two limbs), and each product with
//! the ladder's own buffers, one at a time, each dropped before the next is
//! asked for.
//!
//! Depth: each level of the reciprocal halves the length;
//! [`RECIPROCAL_DEPTH_LIMIT`] bounds the levels, and a length whose halvings
//! would pass it (past any buffer an allocator grants, a `const` assertion
//! holds) is the engine's refusal.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::super::mul::{add_at, mag_mul, split, sub_at, zeroed, MUL_NTT_THRESHOLD};
use super::super::{mag_cmp, too_large, transform, with_room, Limb};
use super::{div_scratch, divide_blocks, each_block, DIV_NEWTON_THRESHOLD};
use std::cmp::Ordering;
use std::collections::TryReserveError;

/// The limbs of a divisor below which its reciprocal is one division by the
/// recursive rung (the design's "its base case this engine's divide and
/// conquer"): 4 KiB, an eighth of Newton's threshold, the length from which
/// the step's products ride the transform. Set by the same sweep
/// (`docs/a8/sweep-514-l5.md`: a base from 2 KiB to 8 KiB reads alike, one
/// at the threshold itself slower just above it), provisional as it is.
const RECIPROCAL_BASE: usize = DIV_NEWTON_THRESHOLD / 8;

/// The least length Newton's step halves: below it the half with its guard
/// limb is no shorter than the whole.
const RECIPROCAL_LEAST: usize = 3;

/// What Newton's step takes away beside the floor of its update where the
/// residual is not above zero, so the reciprocal stays at or below the true
/// value (the module's docs derive it).
const STEP_GUARD: Limb = 2;

/// The most corrections Barrett's quotient takes (the module's docs derive
/// it).
const BARRETT_CORRECTION_LIMIT: u32 = 1;

/// The most levels the reciprocal goes down: one call a level, each halving
/// the length (the recursive division's own bound is the shorter, its
/// levels splitting in two).
const RECIPROCAL_DEPTH_LIMIT: u32 = 32;

// The base case is the rungs below, which never come back to this one; and
// from the base the depth bound's halvings pass 2^40 limbs, more than any
// buffer holds.
const _: () = assert!(RECIPROCAL_BASE >= RECIPROCAL_LEAST);
const _: () = assert!(RECIPROCAL_BASE <= DIV_NEWTON_THRESHOLD);
const _: () = assert!(RECIPROCAL_BASE.ilog2() + RECIPROCAL_DEPTH_LIMIT > 40);

// What this rung did on this thread, the tests' witness: Barrett's
// quotients by the corrections each took, and Newton's steps by the sign of
// the residual.
#[cfg(test)]
thread_local! {
    static RAISED: std::cell::Cell<[u64; 2]> = const { std::cell::Cell::new([0; 2]) };
    static STEPS: std::cell::Cell<[u64; 2]> = const { std::cell::Cell::new([0; 2]) };
}

/// The product of two magnitudes on the engine's ladder: the transform where
/// the shorter reaches its threshold (its plan packs by width and peels a
/// length just past a power of two, so a product of a divisor's length and
/// a few limbs does not double its transform), the rungs below it elsewhere.
pub(super) fn product(a: &[Limb], b: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    if a.len().min(b.len()) >= MUL_NTT_THRESHOLD {
        transform::mag_mul_ntt(a, b, transform::NTT_MAX_LOG)
    } else {
        mag_mul(a, b)
    }
}

/// [`divide_blocks`]'s contract for a quotient at least as long as the
/// divisor, by this rung: one reciprocal, then a Barrett step for each block
/// of the divisor's length, from the top.
pub(super) fn divide(q: &mut [Limb], a: &mut [Limb], b: &[Limb]) -> Result<(), TryReserveError> {
    divide_from(q, a, b, RECIPROCAL_BASE)
}

/// [`divide`] with the reciprocal's base length named (a test's short one
/// reaches every level of the reciprocal at short lengths).
fn divide_from(
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
    base: usize,
) -> Result<(), TryReserveError> {
    let n = b.len();
    if n == 0 {
        return Err(too_large());
    }
    #[cfg(test)]
    super::entered(2);
    let recip = guarded_reciprocal(b, base)?;
    each_block(q, a, n, |block, window| barrett(block, window, b, &recip))
}

/// Barrett's step for one block: the quotient of `a` (`q.len() + b.len()`
/// limbs, its top `b.len()` below `b`) into `q` (no longer than `b`), the
/// remainder left in `a`'s low `b.len()` limbs, its limbs above them zero.
/// `recip` is [`guarded_reciprocal`]'s of `b`.
fn barrett(
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
    recip: &[Limb],
) -> Result<(), TryReserveError> {
    let n = b.len();
    // the estimate: the dividend from limb `n - 1` up, times the reciprocal,
    // from limb `n + 2` up
    let top = a.get(n.saturating_sub(1)..).ok_or_else(too_large)?;
    let estimate = product(top, recip)?;
    let (digits, over) = estimate
        .get(n + 2..)
        .and_then(|from| from.split_at_checked(q.len()))
        .ok_or_else(too_large)?;
    // at most the quotient, which is below `B^j`
    if over.iter().any(|&limb| limb != 0) {
        return Err(too_large());
    }
    q.copy_from_slice(digits);
    drop(estimate);
    // the remainder: at or above zero, below twice the divisor
    let taken = product(q, b)?;
    if taken.len() != a.len() || sub_at(a, &taken) {
        return Err(too_large());
    }
    drop(taken);
    raise(q, a, b, BARRETT_CORRECTION_LIMIT)
}

/// Raises an estimated quotient to the true one: while the remainder (the
/// whole of `rest`) is not below the divisor, the quotient plus one and the
/// divisor taken away. At most `limit` times: a correction past it is the
/// engine's refusal. The corrections still allowed are counted down and the
/// count refuses at zero, so the loop ends within `limit` turns whatever
/// remainder it is handed.
fn raise(q: &mut [Limb], rest: &mut [Limb], b: &[Limb], limit: u32) -> Result<(), TryReserveError> {
    let mut left = limit;
    while !is_below(rest, b) {
        left = left.checked_sub(1).ok_or_else(too_large)?;
        if add_at(q, &[1]) || sub_at(rest, b) {
            return Err(too_large());
        }
    }
    #[cfg(test)]
    RAISED.with(|c| {
        let mut seen = c.get();
        if let Some(slot) = seen.get_mut((limit - left) as usize) {
            *slot += 1;
        }
        c.set(seen);
    });
    Ok(())
}

/// Whether the value of `rest` (zero limbs above the divisor's length
/// allowed) is below `b`, whose top limb is not zero.
fn is_below(rest: &[Limb], b: &[Limb]) -> bool {
    match rest.split_at_checked(b.len()) {
        Some((low, high)) => {
            high.iter().all(|&limb| limb == 0) && mag_cmp(low, b) == Ordering::Less
        }
        // shorter than the divisor
        None => true,
    }
}

/// The reciprocal Barrett's step reads: of `b` with a zero limb below it, so
/// `b.len() + 2` limbs at or below `B^(2n+1) / b` and less than three below.
fn guarded_reciprocal(b: &[Limb], base: usize) -> Result<Vec<Limb>, TryReserveError> {
    let mut wide = with_room(b.len().checked_add(1).ok_or_else(too_large)?)?;
    wide.push(0);
    wide.extend_from_slice(b);
    reciprocal(&wide, base, 0)
}

/// The reciprocal of `d` (`k` limbs, its top bit set): `k + 1` limbs at or
/// below `B^(2k) / d` and less than three below it. Below `base` limbs one
/// division by the rungs below; above, the reciprocal of the top half and a
/// guard limb, then Newton's step.
fn reciprocal(d: &[Limb], base: usize, depth: u32) -> Result<Vec<Limb>, TryReserveError> {
    let k = d.len();
    if k < base.max(RECIPROCAL_LEAST) {
        return reciprocal_below(d);
    }
    if depth >= RECIPROCAL_DEPTH_LIMIT {
        return Err(too_large());
    }
    let h = k / 2 + 1;
    let (_, top) = d.split_at_checked(k - h).ok_or_else(too_large)?;
    let xh = reciprocal(top, base, depth + 1)?;
    newton_step(d, &xh)
}

/// `floor((B^(2k) - 1) / d)` by the rungs below: all ones over the divisor.
fn reciprocal_below(d: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    let k = d.len();
    let ones = k.checked_mul(2).ok_or_else(too_large)?;
    // a zero limb on top: the dividend's top `k` limbs below the divisor
    let mut a = with_room(ones.checked_add(1).ok_or_else(too_large)?)?;
    a.resize(ones, Limb::MAX);
    a.push(0);
    // the quotient's `k + 1` limbs are a block of `k` and one of a limb, below
    // the recursive threshold, which asks no scratch: the block's figure is
    // the whole
    let need = div_scratch(k, k, DIV_NEWTON_THRESHOLD).ok_or_else(too_large)?;
    let mut q = zeroed(k + 1)?;
    let mut scratch = zeroed(need)?;
    divide_blocks(&mut q, &mut a, d, &mut scratch, DIV_NEWTON_THRESHOLD)?;
    Ok(q)
}

/// Newton's step: the reciprocal of `d` (`k` limbs) from `xh`, the
/// reciprocal of its top `h` limbs (`h + 1` limbs, `2h > k`).
fn newton_step(d: &[Limb], xh: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    let k = d.len();
    let h = xh.len().checked_sub(1).ok_or_else(too_large)?;
    // the residual `T = B^(k + h) - d xh`: the product's top limb says its
    // sign, the limbs below it its size (negated where the product is short
    // of `B^(k + h)`)
    let mut whole = product(d, xh)?;
    let (size, sign) = split(&mut whole, k + h)?;
    let negative = match *sign {
        [0] => false,
        [1] => true,
        _ => return Err(too_large()),
    };
    if !negative {
        negate(size);
    }
    #[cfg(test)]
    STEPS.with(|c| {
        let mut seen = c.get();
        seen[usize::from(negative)] += 1;
        c.set(seen);
    });
    // below `4 B^k`: no limb past `k + 1`
    let (size, over) = split(size, k + 1)?;
    if over.iter().any(|&limb| limb != 0) {
        return Err(too_large());
    }
    // the update: `xh` times the residual from limb `h - 1` up, from limb
    // `h + 1` up
    let (_, upper) = split(size, h.saturating_sub(1))?;
    let update = product(xh, upper)?;
    drop(whole);
    let update = update.get(h + 1..).ok_or_else(too_large)?;
    let mut next = zeroed(k + 1)?;
    let (_, shifted) = split(&mut next, k.saturating_sub(h))?;
    if shifted.len() != xh.len() || update.len() > k {
        return Err(too_large());
    }
    shifted.copy_from_slice(xh);
    let past = if negative {
        sub_at(&mut next, update) || sub_at(&mut next, &[STEP_GUARD])
    } else {
        add_at(&mut next, update)
    };
    if past {
        return Err(too_large());
    }
    Ok(next)
}

/// `mag = B^len - mag` in its own limbs (zero stays zero).
fn negate(mag: &mut [Limb]) {
    let mut carry = true;
    for limb in mag.iter_mut() {
        let (value, over) = (!*limb).overflowing_add(Limb::from(carry));
        *limb = value;
        carry = over;
    }
}

#[cfg(test)]
#[path = "newton_tests.rs"]
mod tests;

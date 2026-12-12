//! The divide below Newton's reciprocal (#514, the design's step L5,
//! `docs/a8/design-514-large-form.md`, section 1.2): a schoolbook basecase
//! (Knuth, TAOCP vol. 2, 4.3.1, Algorithm D: each quotient digit estimated
//! from the remainder's top two limbs, refined by the third, corrected) and
//! the recursive division of Burnikel and Ziegler ("Fast recursive
//! division", 1998; Brent and Zimmermann, *Modern Computer Arithmetic*,
//! 1.4.3), its products on this engine's multiply (`mul.rs`). A divide
//! whose quotient and divisor both reach [`DIV_NEWTON_THRESHOLD`] limbs goes
//! through the bridge to `num-bigint`: the rung it waits for, Newton's
//! reciprocal and Barrett's quotient, rides the transform of the design's
//! step L3.
//!
//! The shape. The divisor is shifted until its top bit is set and the
//! dividend by as much, each in its own buffer. The quotient is cut into
//! blocks of the divisor's length, computed from the top, each by
//! [`divide`]: a quotient of `m` limbs by an `n`-limb divisor, `m <= n`,
//! the dividend's top `n` limbs below the divisor. Where `m < n` the top
//! `2m` limbs are divided by the divisor's top `m` limbs and the quotient's
//! product with the rest of the divisor is taken away ([`divide_by_top`]);
//! where `m = n` the quotient's two halves are computed so, one after the
//! other. The remainder is left in the dividend's buffer.
//!
//! The correction. `divide_by_top`'s quotient `e` is that of the dividend's
//! top by the divisor's top, so it is at least the true quotient `q` and may
//! pass it. With `B` a limb's range, the divisor `D = D1 B^s + D0` (`D1` of
//! `m` limbs, its top bit set, so `D1 >= B^m / 2`) and the dividend
//! `N < B^m D`: `e <= N / (B^s D1)` and `q > N / D - 1`, so
//!
//! ```text
//! e - q < N D0 / (B^s D1 D) + 1 < B^m D0 / (B^s D1) + 1 < B^m / D1 + 1 <= 3
//! ```
//!
//! and at most [`DIV_CORRECTION_LIMIT`] (2) times is the quotient taken down
//! by one and the divisor added back. A digit of the basecase is refined by
//! the divisor's second limb before it is used, after which it passes the
//! true digit by at most one (Knuth's theorem B and exercise 21 of 4.3.1):
//! [`DIGIT_CORRECTION_LIMIT`]. A correction past either bound cannot come
//! from this arithmetic; it would be an `Err`, never a wrong answer and
//! never a loop without an end.
//!
//! Memory: the dividend's buffer grown by a limb, the quotient's buffer and
//! one scratch buffer, each reserved fallibly and once before any digit is
//! computed; the scratch's length is computed beforehand by [`div_scratch`],
//! which follows the recursion, and the recursion only splits that buffer.
//! Every split is checked: a length the scratch does not hold is an `Err`,
//! never a panic.
//!
//! Depth: each level halves the quotient, and the recursion is entered only
//! for a quotient below [`DIV_NEWTON_THRESHOLD`] limbs;
//! [`DIV_DEPTH_LIMIT`] bounds it whatever the lengths, a block past it
//! computed by the basecase, and a `const` assertion holds the threshold
//! inside that bound.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::mul::{add_at, high, low, mul_scratch, mul_slices, split, sub_at, zeroed, Wide};
use super::{bridge, mag_cmp, reserve, too_large, with_room, Large, Limb, LIMB_BYTES};
use std::cmp::Ordering;
use std::collections::TryReserveError;

/// The limbs the quotient and the divisor both reach where a divide leaves
/// this file's rungs: through the bridge to `num-bigint` until the Newton
/// and Barrett rung is built over the transform, which sets this constant by
/// its own sweep. 16 KiB, the native length where the prototypes' Newton
/// division passed `num-bigint` (the design, section 1.2).
pub(in crate::primitives::number) const DIV_NEWTON_THRESHOLD: usize = 16384 / LIMB_BYTES;

/// The limbs of the quotient block and of the divisor from which a divide
/// takes the recursive form rather than the basecase. Set by the sweep of
/// section 3.5 (`docs/a8/sweep-514-l5.md`), provisional: the host was not
/// quiet.
#[cfg(target_pointer_width = "64")]
pub(in crate::primitives::number) const DIV_DC_THRESHOLD: usize = 40;
/// The recursive form's threshold on 32-bit limbs, where the sweep has not
/// run: twice the 64-bit figure, the same bytes, until it does.
#[cfg(target_pointer_width = "32")]
pub(in crate::primitives::number) const DIV_DC_THRESHOLD: usize = 80;

/// The most corrections a recursive step's quotient takes (the module's
/// docs derive it).
const DIV_CORRECTION_LIMIT: u32 = 2;

/// The most corrections a refined digit of the basecase takes.
const DIGIT_CORRECTION_LIMIT: u32 = 1;

/// The deepest the recursion goes: past it a block is computed by the
/// basecase. A bound the code states whatever the lengths.
const DIV_DEPTH_LIMIT: u32 = 32;

// The rungs' order and the depth bound, held by the compiler: a half of a
// block at the threshold still holds the two limbs the basecase's divisor
// needs, and from Newton's threshold down the quotient halves fewer times
// than the bound.
const _: () = assert!(DIV_DC_THRESHOLD >= 4);
// The recursive threshold is the same bytes on both limb widths, the figure
// `tests/number_div_peak_514.rs` writes its lengths from.
const _: () = assert!(DIV_DC_THRESHOLD * LIMB_BYTES == 40 * 8);
const _: () = assert!(DIV_DC_THRESHOLD < DIV_NEWTON_THRESHOLD);
const _: () = assert!(
    DIV_NEWTON_THRESHOLD.ilog2() + 4 < DIV_DEPTH_LIMIT,
    "the threshold's depth must sit inside the depth bound"
);

// How many corrections each step of the basecase (the array's one half) and
// of the recursion (the other) made on this thread: the tests' witness that
// each bound is reached and never passed.
#[cfg(test)]
thread_local! {
    static CORRECTIONS: std::cell::Cell<[[u64; 3]; 2]> = const { std::cell::Cell::new([[0; 3]; 2]) };
}

/// `a / b` truncated toward zero. The caller has refused a zero divisor; one
/// reaching here is an `Err`, never a panic.
pub(in crate::primitives::number) fn div(a: Large, b: Large) -> Result<Large, TryReserveError> {
    if waits_for_newton(a.mag.len(), b.mag.len()) {
        return bridge::div(a, b);
    }
    let negative = a.negative != b.negative;
    let (quotient, _) = mag_divrem(a.mag, b.mag)?;
    Ok(Large::from_parts(negative, quotient))
}

/// `a % b`, of the dividend's sign. The caller has refused a zero divisor.
pub(in crate::primitives::number) fn rem(a: Large, b: Large) -> Result<Large, TryReserveError> {
    let negative = a.negative;
    if waits_for_newton(a.mag.len(), b.mag.len()) {
        return bridge::rem(a, b);
    }
    let (_, remainder) = mag_divrem(a.mag, b.mag)?;
    Ok(Large::from_parts(negative, remainder))
}

/// Whether the quotient of an `a`-limb by a `b`-limb magnitude and the
/// divisor both reach [`DIV_NEWTON_THRESHOLD`].
fn waits_for_newton(a: usize, b: usize) -> bool {
    b >= DIV_NEWTON_THRESHOLD && a.saturating_sub(b) + 1 >= DIV_NEWTON_THRESHOLD
}

/// The quotient and the remainder of two magnitudes, computed in their own
/// buffers beside the quotient's and the scratch. A zero divisor is an
/// `Err`.
fn mag_divrem(
    mut a: Vec<Limb>,
    mut b: Vec<Limb>,
) -> Result<(Vec<Limb>, Vec<Limb>), TryReserveError> {
    let Some(&top) = b.last() else {
        return Err(too_large());
    };
    if mag_cmp(&a, &b) == Ordering::Less {
        return Ok((Vec::new(), a));
    }
    if b.len() == 1 {
        let mut rest = with_room(1)?;
        rest.push(divide_by_limb(&mut a, top));
        return Ok((a, rest));
    }
    reserve(&mut a, 1)?;
    let shift = top.leading_zeros();
    // the divisor's top bit set: nothing carried out
    shift_up(&mut b, shift);
    // the dividend's top `b.len()` limbs have to be below the divisor: the
    // limb carried out is below the divisor's top limb, and where it is zero
    // and the dividend's top limb is already below it, no limb is added (the
    // dividend is then the longer, being no smaller than the divisor)
    let carried = shift_up(&mut a, shift);
    if carried != 0 || a.last() >= b.last() {
        a.push(carried);
    }
    let m = a.len() - b.len();
    let need = div_scratch(m, b.len()).ok_or_else(too_large)?;
    let mut q = zeroed(m)?;
    let mut scratch = zeroed(need)?;
    divide_blocks(&mut q, &mut a, &b, &mut scratch)?;
    a.truncate(b.len());
    shift_down(&mut a, shift);
    Ok((q, a))
}

/// `mag = mag / d` (`d` not zero), the remainder returned.
fn divide_by_limb(mag: &mut [Limb], d: Limb) -> Limb {
    let mut rest: Limb = 0;
    for limb in mag.iter_mut().rev() {
        (*limb, rest) = divide_wide(rest, *limb, d);
    }
    rest
}

/// `(hi B + lo) / d` and its remainder, `hi < d`.
fn divide_wide(hi: Limb, lo: Limb, d: Limb) -> (Limb, Limb) {
    let n = (Wide::from(hi) << Limb::BITS) | Wide::from(lo);
    let d = Wide::from(d);
    let digit = n / d;
    (low(digit), low(n - digit * d))
}

/// `mag = mag * 2^shift` in its own limbs (`shift` below a limb's bits), the
/// bits carried out returned.
fn shift_up(mag: &mut [Limb], shift: u32) -> Limb {
    let mut carry: Limb = 0;
    if shift != 0 {
        for limb in mag.iter_mut() {
            let next = *limb >> (Limb::BITS - shift);
            *limb = (*limb << shift) | carry;
            carry = next;
        }
    }
    carry
}

/// `mag = mag / 2^shift` in its own limbs (`shift` below a limb's bits).
fn shift_down(mag: &mut [Limb], shift: u32) {
    if shift != 0 {
        let mut carry: Limb = 0;
        for limb in mag.iter_mut().rev() {
            let next = *limb << (Limb::BITS - shift);
            *limb = (*limb >> shift) | carry;
            carry = next;
        }
    }
}

// ----------------------------------------------------------------------------
// The scratch, following the recursion
// ----------------------------------------------------------------------------

/// The scratch limbs [`divide_blocks`] uses for an `m`-limb quotient by an
/// `n`-limb divisor (`n` not zero); `None` past `usize`.
fn div_scratch(m: usize, n: usize) -> Option<usize> {
    if m.min(n) < DIV_DC_THRESHOLD {
        return Some(0);
    }
    if m < n {
        return divide_scratch(m, n, 0);
    }
    Some(divide_scratch(n, n, 0)?.max(divide_scratch(m % n, n, 0)?))
}

/// The scratch limbs [`divide`] uses.
fn divide_scratch(m: usize, n: usize, depth: u32) -> Option<usize> {
    if m < DIV_DC_THRESHOLD || depth >= DIV_DEPTH_LIMIT {
        return Some(0);
    }
    if m < n {
        return by_top_scratch(m, n, depth);
    }
    let k = m / 2;
    Some(by_top_scratch(m - k, n, depth)?.max(by_top_scratch(k, n, depth)?))
}

/// The scratch limbs [`divide_by_top`] uses: the division by the top, or the
/// product after it (`n` limbs) beside the multiply's own scratch.
fn by_top_scratch(m: usize, n: usize, depth: u32) -> Option<usize> {
    let product = mul_scratch(m, n - m, 0)?.checked_add(n)?;
    Some(divide_scratch(m, m, depth + 1)?.max(product))
}

// ----------------------------------------------------------------------------
// The recursion
// ----------------------------------------------------------------------------

/// The quotient of `a` by `b` into `q` (`a` exactly `q.len() + b.len()`
/// limbs, its top `b.len()` limbs below `b`; `b`'s top bit set), the
/// remainder left in `a`'s low `b.len()` limbs, its limbs above them zero:
/// `q` cut into blocks of `b`'s length from the bottom, computed from the
/// top.
fn divide_blocks(
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
    scratch: &mut [Limb],
) -> Result<(), TryReserveError> {
    let n = b.len();
    if q.len().min(n) < DIV_DC_THRESHOLD {
        return divide_basecase(q, a, b);
    }
    for (i, block) in q.chunks_mut(n).enumerate().rev() {
        let (_, from) = split(a, i * n)?;
        let (window, _) = split(from, block.len() + n)?;
        divide(block, window, b, scratch, 0)?;
    }
    Ok(())
}

/// [`divide_blocks`]'s contract for a quotient no longer than the divisor.
fn divide(
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
    scratch: &mut [Limb],
    depth: u32,
) -> Result<(), TryReserveError> {
    if q.len() < DIV_DC_THRESHOLD || depth >= DIV_DEPTH_LIMIT {
        return divide_basecase(q, a, b);
    }
    if q.len() < b.len() {
        return divide_by_top(depth, scratch, q, a, b);
    }
    // the quotient's high half, then its low half from what is left
    let half = q.len() / 2;
    let (q0, q1) = split(q, half)?;
    let (_, high_part) = split(a, half)?;
    divide_by_top(depth, scratch, q1, high_part, b)?;
    let (low_part, _) = split(a, b.len() + half)?;
    divide_by_top(depth, scratch, q0, low_part, b)
}

/// [`divide`]'s contract for a quotient of `m` limbs shorter than the
/// divisor: the quotient of `a`'s top `2m` limbs by `b`'s top `m`, its
/// product with the rest of `b` taken away, then corrected.
fn divide_by_top(
    depth: u32,
    scratch: &mut [Limb],
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
) -> Result<(), TryReserveError> {
    let m = q.len();
    let (b0, b1) = b
        .split_at_checked(b.len().saturating_sub(m))
        .ok_or_else(too_large)?;
    let (_, upper) = split(a, b0.len())?;
    let (_, top) = split(upper, m)?;
    if mag_cmp(top, b1) == Ordering::Less {
        divide(q, upper, b1, scratch, depth + 1)?;
    } else {
        // the tops are equal (the dividend's is not above the divisor's):
        // the largest quotient `B^m - 1`, whose remainder is the limbs
        // below the top and `b1`
        top.fill(0);
        q.fill(Limb::MAX);
        add_at(upper, b1);
    }
    let (product, rest) = split(scratch, b.len())?;
    mul_slices(product, q, b0, rest, 0)?;
    let below = sub_at(a, product);
    correct(q, a, b, below, DIV_CORRECTION_LIMIT)
}

/// Takes an estimated quotient down to the true one: while the remainder is
/// below zero (`below`, its limbs wrapped), the quotient less one and the
/// divisor added back. At most `limit` times: a correction past it is the
/// engine's refusal.
fn correct(
    q: &mut [Limb],
    rest: &mut [Limb],
    b: &[Limb],
    mut below: bool,
    limit: u32,
) -> Result<(), TryReserveError> {
    let mut made = 0;
    while below {
        if made == limit {
            return Err(too_large());
        }
        made += 1;
        sub_at(q, &[1]);
        // the carry out is the wrapped remainder back at or above zero
        below = !add_at(rest, b);
    }
    #[cfg(test)]
    CORRECTIONS.with(|c| {
        let mut seen = c.get();
        seen[limit as usize - 1][made as usize] += 1;
        c.set(seen);
    });
    Ok(())
}

// ----------------------------------------------------------------------------
// The basecase
// ----------------------------------------------------------------------------

/// [`divide_blocks`]'s contract by Algorithm D, for a divisor of two limbs
/// or more and a quotient of any length.
fn divide_basecase(q: &mut [Limb], a: &mut [Limb], b: &[Limb]) -> Result<(), TryReserveError> {
    let [.., second, first] = *b else {
        return Err(too_large());
    };
    for (j, digit) in q.iter_mut().enumerate().rev() {
        let (_, from) = split(a, j)?;
        let (window, _) = split(from, b.len() + 1)?;
        let [.., u0, u1, u2] = *window else {
            return Err(too_large());
        };
        *digit = estimate([u2, u1, u0], first, second);
        let carry = mul_sub_row(window, b, *digit);
        let mut below = false;
        if let Some(top) = window.last_mut() {
            (*top, below) = top.overflowing_sub(carry);
        }
        let digit = std::slice::from_mut(digit);
        correct(digit, window, b, below, DIGIT_CORRECTION_LIMIT)?;
    }
    Ok(())
}

/// A quotient digit from the window's top three limbs (`u`, the highest
/// first; its highest at most `first`) and the divisor's top two: the top
/// two over `first`, taken down while its product with `second` passes what
/// is left. `first` is at least half a limb's range, so what is left passes
/// a limb after two steps down and the loop ends.
fn estimate([u2, u1, u0]: [Limb; 3], first: Limb, second: Limb) -> Limb {
    let (mut digit, left) = if u2 < first {
        divide_wide(u2, u1, first)
    } else {
        // `first` itself: the largest digit, which leaves `u1 + first`
        match u1.checked_add(first) {
            Some(left) => (Limb::MAX, left),
            None => return Limb::MAX,
        }
    };
    let mut left = Some(left);
    while let Some(r) = left {
        let rest = (Wide::from(r) << Limb::BITS) | Wide::from(u0);
        if Wide::from(digit) * Wide::from(second) <= rest {
            break;
        }
        digit -= 1;
        left = r.checked_add(first);
    }
    digit
}

/// `row[..b.len()] -= b * d`, the limb still to be taken from the limb above
/// returned.
fn mul_sub_row(row: &mut [Limb], b: &[Limb], d: Limb) -> Limb {
    let wide_d = Wide::from(d);
    let mut carry: Limb = 0;
    for (r, &x) in row.iter_mut().zip(b) {
        // at most (B - 1)^2 + (B - 1) = B (B - 1): the high limb is B - 1
        // only beside a low limb of zero, which borrows nothing
        let t = Wide::from(x) * wide_d + Wide::from(carry);
        let (left, borrow) = r.overflowing_sub(low(t));
        *r = left;
        carry = high(t) + Limb::from(borrow);
    }
    carry
}

#[cfg(test)]
#[path = "div_tests.rs"]
mod tests;

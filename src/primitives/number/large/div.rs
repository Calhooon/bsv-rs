//! The divide (#514, the design's step L5,
//! `docs/a8/design-514-large-form.md`, section 1.2): a schoolbook basecase
//! (Knuth, TAOCP vol. 2, 4.3.1, Algorithm D: each quotient digit estimated
//! from the remainder's top two limbs, refined by the third, corrected),
//! the recursive division of Burnikel and Ziegler ("Fast recursive
//! division", 1998; Brent and Zimmermann, *Modern Computer Arithmetic*,
//! 1.4.3), its products on this engine's multiply (`mul.rs`), and, where
//! the quotient and the divisor both reach [`DIV_NEWTON_THRESHOLD`] limbs,
//! Newton's reciprocal and Barrett's quotient over the transform
//! ([`newton`]). No divide and no remainder of any length leaves the
//! engine.
//!
//! The shape. The divisor is shifted until its top bit is set and the
//! dividend by as much, each in its own buffer. The quotient is cut into
//! blocks of the divisor's length, computed from the top, each by
//! [`divide`]: a quotient of `m` limbs by an `n`-limb divisor, `m <= n`,
//! the dividend's top `n` limbs below the divisor. Where `m < n` the top
//! `2m` limbs are divided by the divisor's top `m` limbs and the quotient's
//! product with the rest of the divisor is taken away ([`divide_by_top`]);
//! where `m = n` the quotient's two halves are computed so, one after the
//! other. The remainder is left in the dividend's buffer. From Newton's
//! threshold the same shape holds with the top rung in the recursion's
//! place: a quotient at least as long as the divisor is computed block by
//! block from one reciprocal ([`newton::divide`]), and a shorter one by the
//! divisor's top as here, its inner division that rung's and its product
//! the whole ladder's ([`newton::product`]).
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
//! never a panic. The top rung takes no scratch: it reserves its reciprocal
//! and each product fallibly as it goes ([`newton`]'s docs).
//!
//! Depth: each level halves the quotient; with `Rungs::Every` the recursion
//! is entered only below [`DIV_NEWTON_THRESHOLD`] limbs, with
//! `Rungs::TableFree` at any length; [`DIV_DEPTH_LIMIT`] bounds it, a block past it
//! computed by the basecase, and a `const` assertion holds the halvings from
//! that threshold down to the recursive one inside the bound. A digit's
//! estimate is taken down at most [`ESTIMATE_STEPS`] times, a count the loop
//! states: no loop of the divide stands on its operands being as the caller
//! promised.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::mul::{add_at, high, low, mul_scratch, mul_slices, split, sub_at, zeroed, Wide};
use super::{
    lent_pair, mag_cmp, reserve, too_large, with_room, Large, Limb, Operand, Rungs, LIMB_BYTES,
    STACK,
};
use std::borrow::Cow;

mod newton;
use std::cmp::Ordering;
use std::collections::TryReserveError;

/// The limbs the quotient and the divisor both reach where a divide takes
/// Newton's reciprocal and Barrett's quotient ([`newton`]) rather than the
/// recursive division: 32 KiB of each. Set by the sweep of section 3.5
/// (`docs/a8/sweep-514-l5.md`: the recursive division is the faster at 24
/// KiB and the slower at 32), provisional: the host was not quiet, and the
/// sweep ran on 64-bit limbs alone, so a 32-bit target takes the same bytes
/// until it runs there.
pub(in crate::primitives::number) const DIV_NEWTON_THRESHOLD: usize = 32768 / LIMB_BYTES;

/// [`DIV_NEWTON_THRESHOLD`] in bytes of magnitude.
pub(crate) const DIV_NEWTON_THRESHOLD_BYTES: usize = DIV_NEWTON_THRESHOLD * LIMB_BYTES;

/// Whether a quotient of `m` limbs by a divisor of `n` limbs takes the top
/// rung ([`newton`]): both at least [`DIV_NEWTON_THRESHOLD`]. The one rule
/// the divide routes by ([`divide_blocks`] for a quotient at least as long as
/// the divisor; a shorter one reaches the rung through [`divide_by_top`]
/// exactly when its own length reaches the threshold, the divisor then
/// longer still), and the one the interpreter's charge of the transform's
/// tables reads, through [`can_take_top_rung`].
const fn takes_top_rung(m: usize, n: usize) -> bool {
    m >= DIV_NEWTON_THRESHOLD && n >= DIV_NEWTON_THRESHOLD
}

/// Whether a divide of a magnitude of `dividend` bits by one of `divisor`
/// bits can take the top rung: [`takes_top_rung`] on the divisor's limbs and
/// the longest quotient [`mag_divrem`] forms from them, the dividend's limbs
/// and the one its shift may add, less the divisor's. The magnitudes as the
/// divide reads them, never the length of an encoding: a divisor's zero
/// padding makes its encoding longer and its quotient no shorter.
pub(crate) fn can_take_top_rung(dividend: u64, divisor: u64) -> bool {
    use crate::primitives::saturating_usize;
    let limb_bits = LIMB_BYTES as u64 * 8;
    let (a, n) = (dividend.div_ceil(limb_bits), divisor.div_ceil(limb_bits));
    let m = a.saturating_add(1).saturating_sub(n);
    takes_top_rung(saturating_usize(m), saturating_usize(n))
}

/// The limbs of the quotient block and of the divisor from which a divide
/// takes the recursive form rather than the basecase. Set by instructions
/// retired (`docs/a8/sweep-514-l5.md`, "Read again by instructions"): one
/// level of the recursion costs fewer than the basecase from 72 limbs, and
/// below that the basecase also keeps a short quotient to the heap blocks
/// of `num-bigint`'s schoolbook.
#[cfg(target_pointer_width = "64")]
pub(in crate::primitives::number) const DIV_DC_THRESHOLD: usize = 72;
/// The recursive form's threshold on 32-bit limbs, where the sweep has not
/// run: twice the 64-bit figure, the same bytes, until it does.
#[cfg(target_pointer_width = "32")]
pub(in crate::primitives::number) const DIV_DC_THRESHOLD: usize = 144;

/// The most corrections a recursive step's quotient takes (the module's
/// docs derive it).
const DIV_CORRECTION_LIMIT: u32 = 2;

/// The most corrections a refined digit of the basecase takes.
const DIGIT_CORRECTION_LIMIT: u32 = 1;

/// The deepest the recursion goes: past it a block is computed by the
/// basecase, whose time is quadratic in the block: on the rungs below the
/// transform, from a divisor of about 2.25 MiB. A few levels past the
/// halvings from Newton's threshold down to the recursive one, and no
/// further: each level splits in two, so the bound is also the most a walk
/// of the recursion (the scratch's length, [`div_scratch`]) can cost.
const DIV_DEPTH_LIMIT: u32 = 12;

/// The most steps down a digit's estimate takes ([`estimate`]'s docs).
const ESTIMATE_STEPS: u32 = 2;

// The rungs' order and the depth bound, held by the compiler: a half of a
// block at the threshold still holds the two limbs the basecase's divisor
// needs, and from Newton's threshold down the quotient halves fewer times
// than the bound.
const _: () = assert!(DIV_DC_THRESHOLD >= 4);
// The recursive threshold is the same bytes on both limb widths, the figure
// `tests/number_div_peak_514.rs` writes its lengths from.
const _: () = assert!(DIV_DC_THRESHOLD * LIMB_BYTES == 72 * 8);
const _: () = assert!(DIV_DC_THRESHOLD < DIV_NEWTON_THRESHOLD);
// Newton's threshold is the same bytes on both limb widths too: the figure
// the interpreter's charge, the peak file and the fuzz seeds are written
// from, and the length the unit tests take their longest operands from.
const _: () = assert!(DIV_NEWTON_THRESHOLD * LIMB_BYTES == 32 * 1024);
const _: () = assert!(DIV_NEWTON_THRESHOLD_BYTES == 32 * 1024);
const _: () = assert!(
    (DIV_NEWTON_THRESHOLD / DIV_DC_THRESHOLD).ilog2() + 4 < DIV_DEPTH_LIMIT,
    "the halvings from Newton's threshold to the recursive one must sit inside the depth bound"
);

// How many corrections each step of the basecase (the array's one half) and
// of the recursion (the other) made on this thread: the tests' witness that
// each bound is reached and never passed.
#[cfg(test)]
thread_local! {
    static CORRECTIONS: std::cell::Cell<[[u64; 3]; 2]> = const { std::cell::Cell::new([[0; 3]; 2]) };
    // The rungs entered on this thread: the basecase, a recursive step by
    // the divisor's top, the top rung.
    static RUNGS: std::cell::Cell<[u64; 3]> = const { std::cell::Cell::new([0; 3]) };
}

/// Counts an entry of rung `at` for the tests.
#[cfg(test)]
fn entered(at: usize) {
    RUNGS.with(|c| {
        let mut seen = c.get();
        seen[at] += 1;
        c.set(seen);
    });
}

/// `a / b` truncated toward zero, on `rungs`. The caller has refused a zero
/// divisor; one reaching here is an `Err`, never a panic.
pub(in crate::primitives::number) fn div(
    a: Large,
    b: Large,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    let negative = a.negative != b.negative;
    let (quotient, _) = mag_divrem(a.mag, b.mag, top_rung(rungs))?;
    Ok(Large::from_parts(negative, quotient))
}

/// `a % b`, of the dividend's sign, on `rungs`. The caller has refused a
/// zero divisor.
pub(in crate::primitives::number) fn rem(
    a: Large,
    b: Large,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    let negative = a.negative;
    let (_, remainder) = mag_divrem(a.mag, b.mag, top_rung(rungs))?;
    Ok(Large::from_parts(negative, remainder))
}

/// The part of a division a borrowed divide answers.
#[derive(Clone, Copy)]
pub(in crate::primitives::number) enum Part {
    /// `a / b`, truncated toward zero.
    Quotient,
    /// `a % b`, of the dividend's sign.
    Remainder,
}

/// One part of `a` over `b`, both borrowed: the dividend copied once, with
/// room for the limb its normalisation may carry into, and the divisor read
/// where it lies where its top bit is set (a modulus of whole limbs, the
/// curve's two among them), so a remainder reserves the dividend's copy, the
/// quotient and the scratch alone. A dividend below its divisor reserves
/// nothing for the quotient, zero, and its one copy for the remainder.
pub(in crate::primitives::number) fn divide_ref(
    (a, b): (Operand<'_>, Operand<'_>),
    part: Part,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    let mut stack = STACK;
    let (a, b) = lent_pair(a, b, &mut stack);
    let parts = if mag_cmp(a.mag, b.mag) == Ordering::Less {
        None
    } else {
        Some(divrem(
            copy(a.mag, 1)?,
            Cow::Borrowed(b.mag),
            top_rung(rungs),
        )?)
    };
    Ok(match (part, parts) {
        (Part::Quotient, Some((quotient, _))) => {
            Large::from_parts(a.negative != b.negative, quotient)
        }
        (Part::Quotient, None) => Large::default(),
        (Part::Remainder, Some((_, remainder))) => Large::from_parts(a.negative, remainder),
        (Part::Remainder, None) => Large::from_parts(a.negative, copy(a.mag, 0)?),
    })
}

/// A copy of `mag` in a buffer of `spare` limbs more, reserved first.
fn copy(mag: &[Limb], spare: usize) -> Result<Vec<Limb>, TryReserveError> {
    let mut held = with_room(mag.len().checked_add(spare).ok_or_else(too_large)?)?;
    held.extend_from_slice(mag);
    Ok(held)
}

/// The least length, in limbs, of a quotient and a divisor that take the top
/// rung on `rungs`: [`DIV_NEWTON_THRESHOLD`], or none (`usize::MAX`) where
/// the transform is barred, every length then on the recursive division.
const fn top_rung(rungs: Rungs) -> usize {
    match rungs {
        Rungs::Every => DIV_NEWTON_THRESHOLD,
        Rungs::TableFree => usize::MAX,
    }
}

/// The quotient and the remainder of two magnitudes, computed in their own
/// buffers beside the quotient's and the scratch, the top rung taken from
/// `rung` limbs ([`top_rung`]). A zero divisor is an `Err`.
fn mag_divrem(
    a: Vec<Limb>,
    b: Vec<Limb>,
    rung: usize,
) -> Result<(Vec<Limb>, Vec<Limb>), TryReserveError> {
    divrem(a, Cow::Owned(b), rung)
}

/// [`mag_divrem`] of a divisor owned or lent: an owned one is shifted in its
/// own buffer; a lent one is read where it lies where its top bit is set,
/// and copied to be shifted where it is not.
fn divrem(
    mut a: Vec<Limb>,
    b: Cow<'_, [Limb]>,
    rung: usize,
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
    let mut shifted = match b {
        Cow::Borrowed(lent) if shift == 0 => Cow::Borrowed(lent),
        Cow::Borrowed(lent) => Cow::Owned(copy(lent, 0)?),
        owned @ Cow::Owned(_) => owned,
    };
    if let Cow::Owned(own) = &mut shifted {
        shift_up(own, shift);
    }
    let b = &*shifted;
    // the dividend's top `b.len()` limbs have to be below the divisor: the
    // limb carried out is below the divisor's top limb, and where it is zero
    // and the dividend's top limb is already below it, no limb is added (the
    // dividend is then the longer, being no smaller than the divisor)
    let carried = shift_up(&mut a, shift);
    if carried != 0 || a.last() >= b.last() {
        a.push(carried);
    }
    let m = a.len() - b.len();
    let need = div_scratch(m, b.len(), rung).ok_or_else(too_large)?;
    let mut q = zeroed(m)?;
    let mut scratch = zeroed(need)?;
    divide_blocks(&mut q, &mut a, b, &mut scratch, rung)?;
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
/// `n`-limb divisor (`n` not zero), the top rung from `top` limbs; `None`
/// past `usize`.
fn div_scratch(m: usize, n: usize, top: usize) -> Option<usize> {
    if m.min(n) < DIV_DC_THRESHOLD {
        return Some(0);
    }
    if m < n {
        return divide_scratch(m, n, 0, top);
    }
    if n >= top {
        // the top rung reserves its own buffers
        return Some(0);
    }
    Some(divide_scratch(n, n, 0, top)?.max(divide_scratch(m % n, n, 0, top)?))
}

/// The scratch limbs [`divide`] uses.
fn divide_scratch(m: usize, n: usize, depth: u32, top: usize) -> Option<usize> {
    if m < DIV_DC_THRESHOLD || depth >= DIV_DEPTH_LIMIT {
        return Some(0);
    }
    if m < n {
        return by_top_scratch(m, n, depth, top);
    }
    if m >= top {
        return Some(0);
    }
    let k = m / 2;
    Some(by_top_scratch(m - k, n, depth, top)?.max(by_top_scratch(k, n, depth, top)?))
}

/// The scratch limbs [`divide_by_top`] uses: the division by the top, or the
/// product after it (`n` limbs) beside the multiply's own scratch; none for
/// a quotient at the top rung, whose product is the ladder's.
fn by_top_scratch(m: usize, n: usize, depth: u32, top: usize) -> Option<usize> {
    if m >= top {
        return Some(0);
    }
    let product = mul_scratch(m, n - m, 0)?.checked_add(n)?;
    Some(divide_scratch(m, m, depth + 1, top)?.max(product))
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
    top: usize,
) -> Result<(), TryReserveError> {
    let n = b.len();
    if q.len().min(n) < DIV_DC_THRESHOLD {
        return divide_basecase(q, a, b);
    }
    // [`takes_top_rung`]'s rule at `top`
    if q.len() >= n && q.len() >= top && n >= top {
        return newton::divide(q, a, b);
    }
    each_block(q, a, n, |block, window| {
        divide(block, window, b, scratch, (0, top))
    })
}

/// The blocks of a quotient from the top, each with its window of the
/// dividend: `step(block, window)` for each block of `n` limbs of `q` (the
/// top one the shorter where `n` does not divide the quotient's length), the
/// window the dividend's limbs from the block's place, the block's length and
/// `n` of them, where the step leaves its remainder for the block below.
fn each_block(
    q: &mut [Limb],
    a: &mut [Limb],
    n: usize,
    mut step: impl FnMut(&mut [Limb], &mut [Limb]) -> Result<(), TryReserveError>,
) -> Result<(), TryReserveError> {
    if n == 0 {
        return Err(too_large());
    }
    for (i, block) in q.chunks_mut(n).enumerate().rev() {
        let (_, from) = split(a, i * n)?;
        let (window, _) = split(from, block.len() + n)?;
        step(block, window)?;
    }
    Ok(())
}

/// [`divide_blocks`]'s contract for a quotient no longer than the divisor,
/// at `(depth, top)`: the recursion's depth and the top rung's least length.
fn divide(
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
    scratch: &mut [Limb],
    at: (u32, usize),
) -> Result<(), TryReserveError> {
    let (depth, top) = at;
    if q.len() < DIV_DC_THRESHOLD || depth >= DIV_DEPTH_LIMIT {
        return divide_basecase(q, a, b);
    }
    if q.len() < b.len() {
        return divide_by_top(at, scratch, q, a, b);
    }
    if q.len() >= top {
        return newton::divide(q, a, b);
    }
    // the quotient's high half, then its low half from what is left
    let half = q.len() / 2;
    let (q0, q1) = split(q, half)?;
    let (_, high_part) = split(a, half)?;
    divide_by_top(at, scratch, q1, high_part, b)?;
    let (low_part, _) = split(a, b.len() + half)?;
    divide_by_top(at, scratch, q0, low_part, b)
}

/// [`divide`]'s contract for a quotient of `m` limbs shorter than the
/// divisor: the quotient of `a`'s top `2m` limbs by `b`'s top `m`, its
/// product with the rest of `b` taken away, then corrected.
fn divide_by_top(
    (depth, rung): (u32, usize),
    scratch: &mut [Limb],
    q: &mut [Limb],
    a: &mut [Limb],
    b: &[Limb],
) -> Result<(), TryReserveError> {
    #[cfg(test)]
    entered(1);
    let m = q.len();
    let (b0, b1) = b
        .split_at_checked(b.len().saturating_sub(m))
        .ok_or_else(too_large)?;
    let (_, upper) = split(a, b0.len())?;
    let (_, top) = split(upper, m)?;
    if mag_cmp(top, b1) == Ordering::Less {
        divide(q, upper, b1, scratch, (depth + 1, rung))?;
    } else {
        // the tops are equal (the dividend's is not above the divisor's):
        // the largest quotient `B^m - 1`, whose remainder is the limbs
        // below the top and `b1`
        top.fill(0);
        q.fill(Limb::MAX);
        add_at(upper, b1);
    }
    let below = if m >= rung {
        // the top rung's product, on the whole ladder
        let product = newton::product(q, b0)?;
        sub_at(a, &product)
    } else {
        let (product, rest) = split(scratch, b.len())?;
        mul_slices(product, q, b0, rest, 0)?;
        sub_at(a, product)
    };
    correct(q, a, b, below, DIV_CORRECTION_LIMIT)
}

/// Takes an estimated quotient down to the true one: while the remainder is
/// below zero (`below`, its limbs wrapped), the quotient less one and the
/// divisor added back. At most `limit` times: a correction past it is the
/// engine's refusal. The corrections still allowed are counted down and the
/// count refuses at zero, so the loop ends within `limit` turns whatever
/// remainder it is handed.
fn correct(
    q: &mut [Limb],
    rest: &mut [Limb],
    b: &[Limb],
    mut below: bool,
    limit: u32,
) -> Result<(), TryReserveError> {
    let mut left = limit;
    while below {
        left = left.checked_sub(1).ok_or_else(too_large)?;
        sub_at(q, &[1]);
        // the carry out is the wrapped remainder back at or above zero
        below = !add_at(rest, b);
    }
    #[cfg(test)]
    CORRECTIONS.with(|c| {
        let mut seen = c.get();
        seen[limit as usize - 1][(limit - left) as usize] += 1;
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
    #[cfg(test)]
    entered(0);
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
/// a limb after [`ESTIMATE_STEPS`] steps down; the loop takes that many and
/// no more, so a divisor whose top bit is not set (none comes from
/// [`mag_divrem`]'s shift) cannot keep it turning: its digit is judged by
/// the correction's bound like any other.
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
    for _ in 0..ESTIMATE_STEPS {
        let Some(r) = left else {
            break;
        };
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

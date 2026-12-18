//! The multiply below the transform (#514, the design's step L2,
//! `docs/a8/design-514-large-form.md`, section 1.1): a schoolbook basecase
//! (Knuth, TAOCP vol. 2, 4.3.1, Algorithm M), Karatsuba's split in its
//! subtractive form (Karatsuba and Ofman, 1962; Brent and Zimmermann,
//! *Modern Computer Arithmetic*, 1.3.2), the unbalanced form (the longer
//! operand cut into blocks of the shorter's length, each block a balanced
//! product), and the squares (a basecase square that forms each cross
//! product once, a Karatsuba square of three half squares). A product whose
//! shorter operand reaches [`MUL_NTT_THRESHOLD`] limbs takes the transform
//! (`ntt.rs` on 64-bit pointers, the design's step L3; `ntt32.rs` on 32-bit
//! ones, step L4).
//! No Toom-3 rung: the sweep of section 3.5 kept none (its record,
//! `docs/a8/sweep-514-l2.md`).
//!
//! Memory: the product's buffer and one scratch buffer are reserved, each
//! fallibly and once, before any limb is written; the scratch's length is
//! computed beforehand by [`mul_scratch`] and [`sqr_scratch`], which
//! follow the recursion exactly, and the recursion only splits that buffer
//! (design, section 2.2). Every split is checked: a length the scratch does not hold
//! is an `Err`, never a panic.
//!
//! Depth: Karatsuba halves its operands at each level and is entered only
//! below [`MUL_NTT_THRESHOLD`], so the recursion is at most a few levels
//! deep; [`MUL_DEPTH_LIMIT`] bounds it whatever the lengths, a product past
//! it computed by the basecase (always right, only slower), and a `const`
//! assertion holds the threshold well inside that bound.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{add_carry, sub_borrow, too_large, with_room, Large, Limb, Rungs, LIMB_BYTES};
use std::cmp::Ordering;
use std::collections::TryReserveError;

/// Two limbs' width: a limb times a limb plus two limbs fits it.
#[cfg(target_pointer_width = "64")]
pub(super) type Wide = u128;
/// Two limbs' width: a limb times a limb plus two limbs fits it.
#[cfg(target_pointer_width = "32")]
pub(super) type Wide = u64;

/// The shorter operand's limbs from which a product takes Karatsuba's
/// split rather than the basecase. Set by the sweep of section 3.5
/// (`docs/a8/sweep-514-l2.md`: the least length where Karatsuba won on both
/// attempts), provisional: the host was not quiet.
#[cfg(target_pointer_width = "64")]
pub(in crate::primitives::number) const MUL_KARATSUBA_THRESHOLD: usize = 36;
/// The shorter operand's limbs from which a product takes Karatsuba's
/// split. On 32-bit limbs the sweep has not run (the design's U2 and U4):
/// twice the 64-bit figure, the same bytes, until it does.
#[cfg(target_pointer_width = "32")]
pub(in crate::primitives::number) const MUL_KARATSUBA_THRESHOLD: usize = 72;

/// The operand's limbs from which a square takes Karatsuba's split of three
/// half squares rather than the basecase square. Set by the sweep of
/// section 3.5 (`docs/a8/sweep-514-l2.md`), provisional as above.
#[cfg(target_pointer_width = "64")]
pub(in crate::primitives::number) const SQR_KARATSUBA_THRESHOLD: usize = 52;
/// The square's Karatsuba threshold on 32-bit limbs: twice the 64-bit
/// figure until the sweep runs there.
#[cfg(target_pointer_width = "32")]
pub(in crate::primitives::number) const SQR_KARATSUBA_THRESHOLD: usize = 104;

/// The shorter operand's limbs from which a product leaves this file's
/// rungs for the transform (step L3), on 64-bit pointers: 1024, 8 KiB of
/// operand. Set by instructions retired, the measure the hosted counts judge
/// a change by (`docs/a8/sweep-514-l3.md`, "Read again by instructions"): on
/// an Apple M1 Max (`aarch64-apple-darwin`, rustc 1.100.1, one codegen unit)
/// each product counted once on a thread of its own, its tables built in
/// that call, at 512 to 2048 limbs. The rungs read fewer at 512 (1,258,758
/// against the transform's 1,689,649), 640, 768, 896 and 1536 (the
/// transform's power-of-two step), the transform from 1024 on but at 1536
/// (3,535,062 against 3,837,229 at 1024, 7,369,620 against 11,618,148 at
/// 2048). The time sweep of step L3 had set 512, where its transform won by
/// less than one percent; the hosted counts read the product of two 4 KiB
/// operands there 144 percent above `num-bigint`'s (run 49586971211).
#[cfg(target_pointer_width = "64")]
pub(in crate::primitives::number) const MUL_NTT_THRESHOLD: usize = 1024;
/// The product's transform threshold on 32-bit pointers: 512 limbs, 2 KiB of
/// operand, set by the sweep of step L4 (`docs/a8/sweep-514-l4.md`: the
/// least length where the transform won on both attempts), provisional: the
/// host was not quiet.
#[cfg(target_pointer_width = "32")]
pub(in crate::primitives::number) const MUL_NTT_THRESHOLD: usize = 512;

/// The operand's limbs from which a square leaves this file's rungs, on
/// 64-bit pointers: 1024, set by the same count as the product's. The rungs'
/// square won at 512 to 896 limbs (1,260,779 against 1,369,896 at 640), the
/// transform's from 1024 on (2,513,011 against 2,709,594 at 1024, 5,231,836
/// against 8,230,821 at 2048); the time sweep of step L3 had set 640.
#[cfg(target_pointer_width = "64")]
pub(in crate::primitives::number) const SQR_NTT_THRESHOLD: usize = 1024;
/// The square's transform threshold on 32-bit limbs, set by the sweep of
/// step L4 (`docs/a8/sweep-514-l4.md`), provisional as above.
#[cfg(target_pointer_width = "32")]
pub(in crate::primitives::number) const SQR_NTT_THRESHOLD: usize = 512;

/// [`MUL_NTT_THRESHOLD`] in bytes of magnitude: the interpreter charges the
/// transform's twiddle tables to a step whose shorter operand reaches it.
pub(crate) const MUL_NTT_THRESHOLD_BYTES: usize = MUL_NTT_THRESHOLD * LIMB_BYTES;

/// The deepest the recursion goes: past it a product is computed by the
/// basecase. A bound the code states whatever the lengths.
const MUL_DEPTH_LIMIT: u32 = 32;

// The rungs' order and the depth bound, held by the compiler: Karatsuba's
// split needs two limbs, and from the transform's threshold down to the
// Karatsuba threshold the operands halve fewer times than the bound (a
// balanced product's longer operand at most twice the shorter, and one
// unbalanced level, below each threshold).
const _: () = assert!(MUL_KARATSUBA_THRESHOLD >= 2);
const _: () = assert!(SQR_KARATSUBA_THRESHOLD >= 2);
const _: () = assert!(MUL_KARATSUBA_THRESHOLD < MUL_NTT_THRESHOLD);
const _: () = assert!(SQR_KARATSUBA_THRESHOLD < MUL_NTT_THRESHOLD);
// The interpreter's differential tests write their lengths for these
// thresholds' bytes (`differential_tests.rs`: the rungs at 287 to 289, 415 to
// 417, 576, 580 and 1000 bytes, one byte either side of each Karatsuba
// threshold and two, three and four blocks of it; the transform at one limb
// either side of its thresholds, 1.3 times a length and six blocks): a sweep
// that moves a threshold turns the build red here, and those lengths move
// with it.
const _: () = assert!(MUL_KARATSUBA_THRESHOLD * LIMB_BYTES == 36 * 8);
const _: () = assert!(SQR_KARATSUBA_THRESHOLD * LIMB_BYTES == 52 * 8);
#[cfg(target_pointer_width = "64")]
const _: () =
    assert!(MUL_NTT_THRESHOLD * LIMB_BYTES == 8192 && SQR_NTT_THRESHOLD * LIMB_BYTES == 8192);
#[cfg(target_pointer_width = "32")]
const _: () =
    assert!(MUL_NTT_THRESHOLD * LIMB_BYTES == 2048 && SQR_NTT_THRESHOLD * LIMB_BYTES == 2048);
// the tables' charge (`MUL_NTT_THRESHOLD_BYTES`) reads the lower threshold
const _: () = assert!(MUL_NTT_THRESHOLD <= SQR_NTT_THRESHOLD);
const _: () = assert!(
    (2 * SQR_NTT_THRESHOLD).ilog2() + 4 < MUL_DEPTH_LIMIT,
    "the threshold's depth must sit inside the depth bound"
);

/// `a * b` on every rung: the unit tests' and the differential door's
/// way to [`mul_on`].
#[cfg(any(test, feature = "internal-test-doors"))]
pub(in crate::primitives::number) fn mul(a: &Large, b: &Large) -> Result<Large, TryReserveError> {
    mul_on(a, b, Rungs::Every)
}

/// `a * b`, the sign the product of the signs: this file's rungs below
/// [`MUL_NTT_THRESHOLD`] ([`SQR_NTT_THRESHOLD`] for a square), the transform
/// at and above it; with [`Rungs::TableFree`] this file's rungs at every
/// length, the transform never taken. Two equal magnitudes take the square (a
/// comparison of the limbs, stopping at a limb that differs). The operands are
/// borrowed: no copy of either is made.
pub(in crate::primitives::number) fn mul_on(
    a: &Large,
    b: &Large,
    rungs: Rungs,
) -> Result<Large, TryReserveError> {
    if a.mag.is_empty() || b.mag.is_empty() {
        return Ok(Large::default());
    }
    // read from the top limb, where two values most often differ
    let square = a.mag.len() == b.mag.len() && a.mag.iter().rev().eq(b.mag.iter().rev());
    let threshold = if square {
        SQR_NTT_THRESHOLD
    } else {
        MUL_NTT_THRESHOLD
    };
    if rungs == Rungs::Every && a.mag.len().min(b.mag.len()) >= threshold {
        return above_threshold(a, b);
    }
    let negative = a.negative != b.negative;
    let product = if square {
        mag_sqr(&a.mag)?
    } else {
        mag_mul(&a.mag, &b.mag)?
    };
    Ok(Large::from_parts(negative, product))
}

/// A product whose shorter operand reaches [`MUL_NTT_THRESHOLD`]: the
/// target's transform, its longest length the form's.
fn above_threshold(a: &Large, b: &Large) -> Result<Large, TryReserveError> {
    let negative = a.negative != b.negative;
    let product = super::transform::mag_mul_ntt(&a.mag, &b.mag, super::transform::NTT_MAX_LOG)?;
    Ok(Large::from_parts(negative, product))
}

/// The product of two magnitudes, its buffer and its scratch reserved before it is computed.
pub(super) fn mag_mul(a: &[Limb], b: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    if short.len() < MUL_KARATSUBA_THRESHOLD {
        return mag_mul_basecase(long, short);
    }
    let len = a.len().checked_add(b.len()).ok_or_else(too_large)?;
    let need = mul_scratch(a.len(), b.len(), 0).ok_or_else(too_large)?;
    let mut out = zeroed(len)?;
    let mut scratch = zeroed(need)?;
    mul_slices(&mut out, a, b, &mut scratch, 0)?;
    Ok(out)
}

/// The basecase's product of two magnitudes (`a` the longer, `b` below
/// Karatsuba's threshold), its one buffer reserved and then written in
/// order: the opening row pushed, then each later row added onto the limbs
/// the rows before it wrote and its top limb pushed, so no limb is cleared
/// first and no scratch is asked for.
fn mag_mul_basecase(a: &[Limb], b: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    let (mut out, len) = product_room(a, b)?;
    let Some((&b0, rest)) = b.split_first() else {
        out.resize(len, 0);
        return Ok(out);
    };
    let wide_b0 = Wide::from(b0);
    let mut carry: Limb = 0;
    out.extend(a.iter().map(|&x| {
        // at most (B - 1)^2 + (B - 1) < B^2
        let t = Wide::from(x) * wide_b0 + Wide::from(carry);
        carry = high(t);
        low(t)
    }));
    out.push(carry);
    for (j, &bj) in rest.iter().enumerate() {
        // row `j + 1` over the limbs from `j + 1`: exactly `a.len()` of them
        let top = match out.get_mut(j + 1..) {
            Some(row) => mul_add_row(row, a, bj),
            None => 0,
        };
        out.push(top);
    }
    Ok(out)
}

/// An empty buffer with room for the product of `a` and `b`, and that
/// length.
pub(super) fn product_room(a: &[Limb], b: &[Limb]) -> Result<(Vec<Limb>, usize), TryReserveError> {
    let len = a.len().checked_add(b.len()).ok_or_else(too_large)?;
    Ok((with_room(len)?, len))
}

/// The square of a magnitude, its buffer and its scratch reserved before it is computed.
pub(super) fn mag_sqr(a: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    if a.len() < SQR_KARATSUBA_THRESHOLD {
        return mag_sqr_basecase(a);
    }
    let len = a.len().checked_mul(2).ok_or_else(too_large)?;
    let need = sqr_scratch(a.len(), 0).ok_or_else(too_large)?;
    let mut out = zeroed(len)?;
    let mut scratch = zeroed(need)?;
    sqr_slices(&mut out, a, &mut scratch, 0)?;
    Ok(out)
}

/// `len` zero limbs, reserved before they are written.
pub(super) fn zeroed(len: usize) -> Result<Vec<Limb>, TryReserveError> {
    let mut v = with_room(len)?;
    v.resize(len, 0);
    Ok(v)
}

/// A split of `s` at `at`, or the engine's refusal where `s` is shorter
/// (a scratch length that did not follow the recursion: never a panic).
pub(super) fn split(
    s: &mut [Limb],
    at: usize,
) -> Result<(&mut [Limb], &mut [Limb]), TryReserveError> {
    s.split_at_mut_checked(at).ok_or_else(too_large)
}

/// The leading `len` limbs of `s`, or the engine's refusal.
fn head(s: &mut [Limb], len: usize) -> Result<&mut [Limb], TryReserveError> {
    Ok(split(s, len)?.0)
}

/// Three disjoint parts of a scratch buffer.
type Room<'s> = (&'s mut [Limb], &'s mut [Limb], &'s mut [Limb]);

/// Karatsuba's room at a split `m` in `scratch`: the middle's (`2m + 1`
/// limbs), the middle product's (`2m`), and the rest for the level below.
fn karatsuba_room(scratch: &mut [Limb], m: usize) -> Result<Room<'_>, TryReserveError> {
    let (middle, after) = split(scratch, 2 * m + 1)?;
    let (z1, rest) = split(after, 2 * m)?;
    Ok((middle, z1, rest))
}

/// The scratch limbs [`mul_slices`] uses for a product of an `n`-limb and a
/// `k`-limb operand at `depth`, following its dispatch exactly; `None` past
/// `usize`.
pub(super) fn mul_scratch(n: usize, k: usize, depth: u32) -> Option<usize> {
    let (n, k) = if n >= k { (n, k) } else { (k, n) };
    if k < MUL_KARATSUBA_THRESHOLD || depth >= MUL_DEPTH_LIMIT {
        return Some(0);
    }
    let m = n.div_ceil(2);
    if k <= m {
        // the unbalanced form: one block's product beside its own scratch
        let full = mul_scratch(k, k, depth + 1)?;
        let last = match n % k {
            0 => 0,
            r => mul_scratch(r, k, depth + 1)?,
        };
        return k.checked_mul(2)?.checked_add(full.max(last));
    }
    // Karatsuba: the two differences and their sum's room (2m + 1), the
    // middle product (2m), then the deepest of the three products
    let own = m.checked_mul(4)?.checked_add(1)?;
    let below = mul_scratch(m, m, depth + 1)?.max(mul_scratch(n - m, k - m, depth + 1)?);
    own.checked_add(below)
}

/// The scratch limbs [`sqr_slices`] uses for the square of an `n`-limb
/// operand at `depth`; `None` past `usize`.
pub(super) fn sqr_scratch(n: usize, depth: u32) -> Option<usize> {
    if n < SQR_KARATSUBA_THRESHOLD || depth >= MUL_DEPTH_LIMIT {
        return Some(0);
    }
    let m = n.div_ceil(2);
    let own = m.checked_mul(4)?.checked_add(1)?;
    let below = sqr_scratch(m, depth + 1)?.max(sqr_scratch(n - m, depth + 1)?);
    own.checked_add(below)
}

/// `out = a * b`, `out` exactly `a.len() + b.len()` limbs, its old limbs
/// overwritten; `scratch` at least [`mul_scratch`]'s length.
pub(super) fn mul_slices(
    out: &mut [Limb],
    a: &[Limb],
    b: &[Limb],
    scratch: &mut [Limb],
    depth: u32,
) -> Result<(), TryReserveError> {
    let (a, b) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    if b.len() < MUL_KARATSUBA_THRESHOLD || depth >= MUL_DEPTH_LIMIT {
        mul_basecase(out, a, b);
        return Ok(());
    }
    if b.len() <= a.len().div_ceil(2) {
        return mul_unbalanced(a, b, depth, out, scratch);
    }
    mul_karatsuba(scratch, depth, a, b, out)
}

/// `out = a * b` by rows (Algorithm M): `out` exactly `a.len() + b.len()`,
/// its old limbs overwritten. The opening row is written and each later
/// row added onto what the rows before it wrote, so no limb is cleared
/// first; each row's top limb is written, as no earlier row reached it.
fn mul_basecase(out: &mut [Limb], a: &[Limb], b: &[Limb]) {
    if b.is_empty() {
        out.fill(0);
        return;
    }
    for (j, &bj) in b.iter().enumerate() {
        if let Some(row) = out.get_mut(j..) {
            let carry = if j == 0 {
                mul_row(row, a, bj)
            } else {
                mul_add_row(row, a, bj)
            };
            if let Some(top) = row.get_mut(a.len()) {
                *top = carry;
            }
        }
    }
}

/// `row[..a.len()] = a * m`, the carry out returned.
fn mul_row(row: &mut [Limb], a: &[Limb], m: Limb) -> Limb {
    row_times::<false>(row, a, m)
}

/// `row[..a.len()] += a * m`, the carry out returned.
fn mul_add_row(row: &mut [Limb], a: &[Limb], m: Limb) -> Limb {
    row_times::<true>(row, a, m)
}

/// `row[..a.len()] = a * m`, plus the row's own limbs where `ADD`; the
/// carry out returned.
fn row_times<const ADD: bool>(row: &mut [Limb], a: &[Limb], m: Limb) -> Limb {
    let mut carry: Limb = 0;
    let wide_m = Wide::from(m);
    for (r, &x) in row.iter_mut().zip(a) {
        // at most (B - 1)^2 + 2 (B - 1) = B^2 - 1
        let below = if ADD { Wide::from(*r) } else { 0 };
        let t = Wide::from(x) * wide_m + below + Wide::from(carry);
        *r = low(t);
        carry = high(t);
    }
    carry
}

/// The low limb of a double limb.
pub(super) fn low(t: Wide) -> Limb {
    Limb::try_from(t & Wide::from(Limb::MAX)).unwrap_or(0)
}

/// The high limb of a double limb.
pub(super) fn high(t: Wide) -> Limb {
    Limb::try_from(t >> Limb::BITS).unwrap_or(0)
}

/// `dst = dst ± src` limb by limb (a subtract with its borrow when `SUB`,
/// an add with its carry otherwise), the carry run up `dst`; the carry past
/// its end returned (none where the answer is known to fit).
fn run_at<const SUB: bool>(dst: &mut [Limb], src: &[Limb]) -> bool {
    // the step named by a constant rather than passed as a function: passed,
    // LLVM builds the loop before it sees the step and keeps the carry in a
    // register, about half again the instructions a limb on x86_64
    let step = |x, y, carry: &mut bool| {
        if SUB {
            sub_borrow(x, y, carry)
        } else {
            add_carry(x, y, carry)
        }
    };
    let mut carry = false;
    // both runs cut to one length first, so the loop checks one bound and
    // its carry stays in the flags from limb to limb
    let n = src.len().min(dst.len());
    let (low, rest) = dst.split_at_mut(n);
    let (src, _) = src.split_at(n);
    // four limbs a trip, written out as statements, so the carry is kept in
    // the flags along the trip and saved once (an inner loop of four, or a
    // trip of eight, rebuilds the trip's first carry from the saved one:
    // about a third more instructions a limb on x86_64)
    let (low4, low) = low.as_chunks_mut::<4>();
    let (src4, src) = src.as_chunks::<4>();
    for (d, s) in low4.iter_mut().zip(src4) {
        let [d0, d1, d2, d3] = d;
        let [s0, s1, s2, s3] = *s;
        *d0 = step(*d0, s0, &mut carry);
        *d1 = step(*d1, s1, &mut carry);
        *d2 = step(*d2, s2, &mut carry);
        *d3 = step(*d3, s3, &mut carry);
    }
    for (d, &s) in low.iter_mut().zip(src) {
        *d = step(*d, s, &mut carry);
    }
    for d in rest {
        if !carry {
            break;
        }
        *d = step(*d, 0, &mut carry);
    }
    carry
}

/// `dst += src`, the carry run up `dst`.
pub(super) fn add_at(dst: &mut [Limb], src: &[Limb]) -> bool {
    run_at::<false>(dst, src)
}

/// `dst -= src`, the borrow run up `dst`.
pub(super) fn sub_at(dst: &mut [Limb], src: &[Limb]) -> bool {
    run_at::<true>(dst, src)
}

/// Karatsuba's last step, for a product and a square alike: the middle,
/// `z0 + z2` (the two halves of `out`, split at `2m`) and then `z1` taken
/// away where `subtract` or added, added into `out` at `m`. The middle is
/// nonnegative and fits the product's room from `m` on, so the limbs of
/// `middle` past `out`'s end are zero.
fn fold_middle(
    out: &mut [Limb],
    middle: &mut [Limb],
    z1: &[Limb],
    m: usize,
    subtract: bool,
) -> Result<(), TryReserveError> {
    middle.fill(0);
    let (z0, z2) = out.split_at_checked(2 * m).ok_or_else(too_large)?;
    add_at(middle, z0);
    add_at(middle, z2);
    if subtract {
        sub_at(middle, z1);
    } else {
        add_at(middle, z1);
    }
    let at = out.get_mut(m..).ok_or_else(too_large)?;
    add_at(at, middle);
    Ok(())
}

/// The order of `x` and `y`, `y` read with zero limbs above its end
/// (`x.len() >= y.len()`).
fn cmp_padded(x: &[Limb], y: &[Limb]) -> Ordering {
    let (low_x, high_x) = x.split_at_checked(y.len()).unwrap_or((x, &[]));
    if high_x.iter().any(|&l| l != 0) {
        return Ordering::Greater;
    }
    low_x.iter().rev().cmp(y.iter().rev())
}

/// `dst = |x - y|` (`dst` and `x` of one length, `y` no longer), and whether
/// `x < y`. The order is read first, so each run is one subtraction with
/// its borrow: `y - x` over `y`'s length where `x` is the less (its limbs
/// above `y`'s are zero, and so are `dst`'s there), else `x - y` with the
/// borrow run up `x`'s upper limbs.
fn abs_diff(dst: &mut [Limb], x: &[Limb], y: &[Limb]) -> bool {
    let less = cmp_padded(x, y) == Ordering::Less;
    let n = y.len().min(x.len()).min(dst.len());
    let (low, high) = dst.split_at_mut(n);
    let (x_low, x_high) = x.split_at(n);
    let (big, small) = if less { (y, x_low) } else { (x_low, y) };
    let mut borrow = false;
    for ((d, &b), &s) in low.iter_mut().zip(big).zip(small) {
        *d = sub_borrow(b, s, &mut borrow);
    }
    if less {
        high.fill(0);
    } else {
        for (d, &xi) in high.iter_mut().zip(x_high) {
            *d = sub_borrow(xi, 0, &mut borrow);
        }
    }
    less
}

/// `out = a * b`, `b` at most half `a`: `a` cut into blocks of `b`'s
/// length, each block's product added at its place.
fn mul_unbalanced(
    a: &[Limb],
    b: &[Limb],
    depth: u32,
    out: &mut [Limb],
    scratch: &mut [Limb],
) -> Result<(), TryReserveError> {
    let k = b.len();
    out.fill(0);
    let (tmp, rest) = split(scratch, 2 * k)?;
    for (i, block) in a.chunks(k).enumerate() {
        let product = head(tmp, block.len() + k)?;
        mul_slices(product, block, b, rest, depth + 1)?;
        let at = out.get_mut(i * k..).ok_or_else(too_large)?;
        // the sum so far is a prefix of the product: no carry past `out`
        add_at(at, product);
    }
    Ok(())
}

/// `out = a * b` by Karatsuba's subtractive split at `m = ceil(n / 2)`
/// (`b` longer than `m`): `a0 b0` and `a1 b1` into `out`'s halves,
/// `(a0 - a1)(b1 - b0)` beside them, and the middle
/// `a0 b0 + a1 b1 + (a0 - a1)(b1 - b0) = a0 b1 + a1 b0` added at `m`.
fn mul_karatsuba(
    scratch: &mut [Limb],
    depth: u32,
    a: &[Limb],
    b: &[Limb],
    out: &mut [Limb],
) -> Result<(), TryReserveError> {
    let m = a.len().div_ceil(2);
    let (a0, a1) = a.split_at_checked(m).ok_or_else(too_large)?;
    let (b0, b1) = b.split_at_checked(m).ok_or_else(too_large)?;
    let (middle, z1, rest) = karatsuba_room(scratch, m)?;
    // the differences, in the middle's room
    let (da, db) = split(middle, m)?;
    let a_less = abs_diff(da, a0, a1);
    let db = head(db, m)?;
    let b_less = abs_diff(db, b0, b1);
    mul_slices(z1, da, db, rest, depth + 1)?;
    {
        let (z0, z2) = split(out, 2 * m)?;
        mul_slices(z0, a0, b0, rest, depth + 1)?;
        mul_slices(z2, a1, b1, rest, depth + 1)?;
    }
    // (a0 - a1)(b1 - b0) is negative where exactly one of `a0 < a1` and
    // `b1 < b0` holds
    fold_middle(out, middle, z1, m, a_less == b_less)
}

/// `out = a^2`, `out` exactly `2 a.len()` limbs; `scratch` at least
/// [`sqr_scratch`]'s length.
fn sqr_slices(
    out: &mut [Limb],
    a: &[Limb],
    scratch: &mut [Limb],
    depth: u32,
) -> Result<(), TryReserveError> {
    if a.len() < SQR_KARATSUBA_THRESHOLD || depth >= MUL_DEPTH_LIMIT {
        sqr_basecase(out, a);
        return Ok(());
    }
    let m = a.len().div_ceil(2);
    let (a0, a1) = a.split_at_checked(m).ok_or_else(too_large)?;
    let (middle, z1, rest) = karatsuba_room(scratch, m)?;
    let da = head(middle, m)?;
    abs_diff(da, a0, a1);
    sqr_slices(z1, da, rest, depth + 1)?;
    {
        let (z0, z2) = split(out, 2 * m)?;
        sqr_slices(z0, a0, rest, depth + 1)?;
        sqr_slices(z2, a1, rest, depth + 1)?;
    }
    // the middle: a0^2 + a1^2 - (a0 - a1)^2 = 2 a0 a1
    fold_middle(out, middle, z1, m, true)
}

/// The basecase's square of a magnitude below Karatsuba's threshold, its
/// one buffer reserved and then written in order as [`mag_mul_basecase`]
/// writes a product: the cross products' opening row pushed after a zero
/// limb, each later row (row `i` from limb `2i + 1`) added onto the limbs
/// before it and its top limb pushed, the rest pushed as zeros; then
/// doubled and the squares added, as [`sqr_basecase`] does.
fn mag_sqr_basecase(a: &[Limb]) -> Result<Vec<Limb>, TryReserveError> {
    let len = a.len().checked_mul(2).ok_or_else(too_large)?;
    let mut out = with_room(len)?;
    out.push(0);
    if let Some((&a0, above)) = a.split_first() {
        let wide_a0 = Wide::from(a0);
        let mut carry: Limb = 0;
        out.extend(above.iter().map(|&x| {
            let t = Wide::from(x) * wide_a0 + Wide::from(carry);
            carry = high(t);
            low(t)
        }));
        out.push(carry);
    }
    for (i, &ai) in a.iter().enumerate().skip(1) {
        let Some(above) = a.get(i + 1..).filter(|above| !above.is_empty()) else {
            break;
        };
        // before row `i` the buffer holds `n + i` limbs, so the row's
        // `n - i - 1` limbs from `2i + 1` are there and its top is pushed
        let top = match out.get_mut(2 * i + 1..) {
            Some(row) => mul_add_row(row, above, ai),
            None => 0,
        };
        out.push(top);
    }
    out.resize(len, 0);
    double_and_add_squares(&mut out, a);
    Ok(out)
}

/// `out = a^2` by the basecase square: each cross product `a_i a_j`
/// (`i < j`) once, the sum doubled, the squares `a_i^2` added on the
/// diagonal. `out` exactly `2 a.len()` limbs.
fn sqr_basecase(out: &mut [Limb], a: &[Limb]) {
    out.fill(0);
    for (i, &ai) in a.iter().enumerate() {
        let (Some(above), Some(row)) = (a.get(i + 1..), out.get_mut(2 * i + 1..)) else {
            continue;
        };
        if ai == 0 || above.is_empty() {
            continue;
        }
        let carry = mul_add_row(row, above, ai);
        // row `i`'s top limb, at `i + n`: no earlier row reached it
        if let Some(top) = row.get_mut(above.len()) {
            *top = carry;
        }
    }
    double_and_add_squares(out, a);
}

/// `out = 2 out + sum of a_i^2 B^(2i)`: the cross products' sum doubled and
/// the squares added on the diagonal (`out` exactly `2 a.len()` limbs).
fn double_and_add_squares(out: &mut [Limb], a: &[Limb]) {
    // doubled: the cross products' sum is below B^(2n) / 2
    let mut high_bit: Limb = 0;
    for limb in out.iter_mut() {
        let next = *limb >> (Limb::BITS - 1);
        *limb = (*limb << 1) | high_bit;
        high_bit = next;
    }
    let mut carry = false;
    for ([lo, hi], &ai) in out.as_chunks_mut::<2>().0.iter_mut().zip(a) {
        let sq = Wide::from(ai) * Wide::from(ai);
        *lo = add_carry(*lo, low(sq), &mut carry);
        *hi = add_carry(*hi, high(sq), &mut carry);
    }
}

#[cfg(test)]
#[path = "mul_tests.rs"]
mod tests;

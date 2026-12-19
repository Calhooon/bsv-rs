//! The large form's engine (#514, the design's step L1,
//! `docs/a8/design-514-large-form.md`): this crate's own representation of
//! an integer outside [`Int`](super::Int)'s small range, its linear
//! operations, its byte forms and its decimal text, and (step L2) the
//! multiply below the transform ([`mod@mul`]: the basecase, Karatsuba, the
//! unbalanced form and the squares) and the transform above it (step L3 on
//! 64-bit pointers, `ntt`; step L4 on 32-bit ones, `ntt32`). The divide
//! (step L5) is [`mod@div`]'s: the basecase, the recursive division and,
//! from Newton's threshold, a reciprocal and Barrett's quotient over the
//! transform, so no multiply and no divide of any length leaves the engine.
//! The powers and the greatest common divisor (step L7) are `Int`'s, over
//! these (`number/powers.rs`); the bridge to `num-bigint`'s value is built
//! for the unit tests alone.
//!
//! The value is a sign and a magnitude, the magnitude a vector of limbs,
//! least significant first, with no zero limb at the top (zero is the empty
//! magnitude and is never negative), so equal values are held alike and the
//! derived equality and hash are the value's. A limb is a `u64` on a target
//! of 64-bit pointers and a `u32` on one of 32-bit pointers, as `num-bigint`
//! chooses.
//!
//! Every function that allocates reserves its buffer fallibly before it
//! writes, through [`reserve`], and returns the reservation's
//! `TryReserveError`: a refusal is an `Err` its caller maps to a decline,
//! never an abort (on wasm32 a panic is an abort nobody can catch). No
//! function here panics on any value: no `unwrap`, `expect`, `panic!` or
//! run-time `assert!` (`tests/arch_number_engine_no_panic_514.rs`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

// `num-bigint`'s value and back: the unit tests' alone (the differential
// doors hand bytes), so no operation of the engine reaches `num-bigint`
// (#514, step L7, `tests/arch_number_engine_no_bridge_514.rs`)
#[cfg(test)]
mod bridge;
mod bytes;
mod div;
#[cfg(test)]
mod div_held_tests;
#[cfg(feature = "internal-test-doors")]
mod door;
mod mul;
#[cfg(target_pointer_width = "64")]
mod ntt;
// the 32-bit form: a 32-bit target's, every target's unit tests, and the
// engine's differential door, which reaches it on a 64-bit target too (where
// the door is its one caller outside the tests)
#[cfg(any(target_pointer_width = "32", test, feature = "internal-test-doors"))]
#[cfg_attr(
    all(target_pointer_width = "64", not(test)),
    allow(
        dead_code,
        unused_imports,
        reason = "on a 64-bit target outside the tests the differential door is its one caller"
    )
)]
mod ntt32;
mod plan;
mod text;

#[cfg(test)]
pub(crate) use bridge::CROSSINGS;
#[cfg(test)]
pub(super) use bridge::{from_bigint, to_bigint};
pub(super) use bytes::{
    from_be_magnitude, from_le_magnitude, from_script_bytes, from_signed_be, magnitude_bytes,
    write_magnitude,
};
// the interpreter's charges alone
#[cfg(feature = "script")]
pub(crate) use div::{can_take_top_rung, DIV_NEWTON_THRESHOLD_BYTES};
#[cfg(not(test))]
pub(super) use div::{div, divide_ref, rem};
// In the unit tests the two doors to the divide are held ones: each runs
// the door above and holds its answer to `num-bigint`'s before a caller
// sees it, so a wrong quotient fails the test that asked for it and never
// reaches a loop that stands on it (`large/div_held_tests.rs`).
pub(super) use div::Part;
#[cfg(test)]
pub(super) use div_held_tests::{div, divide_ref, rem};
#[cfg(any(test, feature = "internal-test-doors"))]
pub(super) use mul::mul;
pub(super) use mul::mul_on;
#[cfg(test)]
use text::{dec_chunk_room, dec_chunks};
#[cfg(test)]
pub(super) use {
    // the rungs' thresholds, read by the powers' tests (`number/powers_tests.rs`)
    div::{DIV_DC_THRESHOLD, DIV_NEWTON_THRESHOLD},
    mul::{MUL_KARATSUBA_THRESHOLD, MUL_NTT_THRESHOLD, SQR_KARATSUBA_THRESHOLD, SQR_NTT_THRESHOLD},
};
// The engine's differential door (#514): NO PART OF THE API, built only with
// `internal-test-doors`.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use door::number_engine_mul_for_test;
// the interpreter's charges alone
#[cfg(feature = "script")]
pub(crate) use mul::MUL_NTT_THRESHOLD_BYTES;
// the target's transform, by one name
#[cfg(target_pointer_width = "64")]
use ntt as transform;
#[cfg(target_pointer_width = "32")]
use ntt32 as transform;
pub(crate) use text::TextRefusal;
pub(super) use text::{
    from_digits, magnitude_hex, signed_digits, to_dec_string, unsigned_digits, Radix,
};
// the interpreter's charges alone
#[cfg(feature = "script")]
pub(crate) use transform::NTT_TABLE_BYTES;

use std::cmp::Ordering;
use std::collections::TryReserveError;

/// One limb of a magnitude: the width of a pointer, as `num-bigint` chooses.
#[cfg(target_pointer_width = "64")]
pub(super) type Limb = u64;
/// One limb of a magnitude: the width of a pointer, as `num-bigint` chooses.
#[cfg(target_pointer_width = "32")]
pub(super) type Limb = u32;
#[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
compile_error!("the large form's limb is chosen for 32- and 64-bit targets alone");

/// A limb's bits.
pub(super) const LIMB_BITS: u32 = Limb::BITS;
/// A limb's bytes.
pub(super) const LIMB_BYTES: usize = size_of::<Limb>();

/// The rungs a multiply or a divide may take (#1520): every one, or every
/// one but the transform, whose twiddle tables outlive the step. The
/// interpreter takes the second where a caller's memory budget does not hold
/// the tables and the transform's multiple together, or the allocator refuses
/// their room, and charges that rung's own multiple (`arithmetic_room.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rungs {
    /// Every rung: the transform from its threshold, and the divide's top
    /// rung, whose products ride it, from its own.
    Every,
    /// The rungs below the transform at every length: Karatsuba's product
    /// and the recursive division. No table is built.
    TableFree,
}

/// A value outside the small range, in the engine's own form (see the
/// module's docs for the invariant).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub(super) struct Large {
    /// The magnitude's limbs, least significant first, no zero limb on top.
    mag: Vec<Limb>,
    /// Below zero; never set on zero.
    negative: bool,
}

// The size of the value, chosen per target at compile time: a vector and a
// flag, the flag's spare values left for `Int`'s tag (`mod.rs` pins `Int`).
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Large>() == 32);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(size_of::<Large>() == 16);

// ----------------------------------------------------------------------------
// Reservation: every buffer asked of the allocator first
// ----------------------------------------------------------------------------

#[cfg(test)]
thread_local! {
    /// How many products the transform took on this thread: a test's witness
    /// that a step charged for the rungs below it built no table (#1520).
    pub(crate) static TRANSFORMS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts an entry of the transform for the tests.
#[cfg(test)]
fn transform_entered() {
    TRANSFORMS.with(|c| c.set(c.get() + 1));
}

#[cfg(test)]
thread_local! {
    /// The unit tests' model of an allocator that refuses a buffer of more
    /// than this many bytes (the `ALLOCATOR_CEILING` of `arithmetic_room.rs`
    /// is the model): an engine reservation past it is refused.
    static CEILING: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

#[cfg(test)]
thread_local! {
    /// The count of reservations the unit tests' allocator grants before it
    /// refuses every later one.
    static GRANTS: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// Runs `body` with the engine's reservations refused after the first
/// `grants`, the count put back after.
#[cfg(test)]
pub(crate) fn with_engine_grants<T>(grants: usize, body: impl FnOnce() -> T) -> T {
    let before = GRANTS.with(|c| c.replace(grants));
    let out = body();
    GRANTS.with(|c| c.set(before));
    out
}

/// The count of reservations the unit tests' allocator has left to grant
/// (`usize::MAX` where no test set one, less one for each it was asked).
#[cfg(test)]
pub(crate) fn engine_grants_left() -> usize {
    GRANTS.with(std::cell::Cell::get)
}

/// The most bytes one vector can hold, `isize::MAX`: a size past it is
/// refused as a capacity overflow before any allocator is asked. One body on
/// every build, so the unit tests read the reach the library reads; in them
/// the engine's ceiling, where it is lower, is the reach, as it answers every
/// reservation past it as one past a vector's reach.
pub(super) fn vector_reach() -> u64 {
    let reach = u64::try_from(isize::MAX.unsigned_abs()).unwrap_or(u64::MAX);
    #[cfg(test)]
    let reach = reach.min(u64::try_from(CEILING.with(std::cell::Cell::get)).unwrap_or(u64::MAX));
    reach
}

/// Runs `body` with the engine's reservations refused past `bytes`, the
/// ceiling put back after (the unit tests' door to every `Err` path).
#[cfg(test)]
pub(crate) fn with_engine_ceiling<T>(bytes: usize, body: impl FnOnce() -> T) -> T {
    let before = CEILING.with(|c| c.replace(bytes));
    let out = body();
    CEILING.with(|c| c.set(before));
    out
}

/// Room for `additional` more elements in `v`, asked of the allocator only
/// where its capacity does not hold them already.
pub(super) fn reserve<T>(v: &mut Vec<T>, additional: usize) -> Result<(), TryReserveError> {
    if v.capacity() - v.len() >= additional {
        return Ok(());
    }
    #[cfg(test)]
    let additional = {
        let bytes = v
            .len()
            .saturating_add(additional)
            .saturating_mul(size_of::<T>());
        let granted = GRANTS.with(|g| {
            let left = g.get();
            g.set(left.saturating_sub(1));
            left > 0
        });
        if bytes > CEILING.with(std::cell::Cell::get) || !granted {
            usize::MAX
        } else {
            additional
        }
    };
    v.try_reserve_exact(additional)
}

/// An empty text with room for `len` bytes.
pub(super) fn text_with_room(len: usize) -> Result<String, TryReserveError> {
    let bytes: Vec<u8> = with_room(len)?;
    // empty: valid UTF-8, its capacity kept
    Ok(String::from_utf8(bytes).unwrap_or_default())
}

/// An empty vector with room for `len` elements.
pub(super) fn with_room<T>(len: usize) -> Result<Vec<T>, TryReserveError> {
    let mut v = Vec::new();
    reserve(&mut v, len)?;
    Ok(v)
}

/// The refusal of a size no allocator can give (a length past `usize`):
/// `usize::MAX` elements of two bytes pass the address space, a capacity
/// overflow every allocator answers before it is asked.
pub(super) fn too_large() -> TryReserveError {
    let mut v = Vec::<u16>::new();
    loop {
        if let Err(e) = v.try_reserve_exact(usize::MAX) {
            return e;
        }
    }
}

/// Drops the zero limbs on top of a magnitude.
fn trim(mag: &mut Vec<Limb>) {
    while mag.last() == Some(&0) {
        mag.pop();
    }
}

// ----------------------------------------------------------------------------
// Operands read where they lie
// ----------------------------------------------------------------------------

/// The limbs of a small value's magnitude (below `2^127`).
const SMALL_LIMBS: usize = (128 / LIMB_BITS) as usize;

/// An operand a borrowed operation reads where it lies: a large value, or
/// a small one beside it, whose limbs are written on the stack for the call
/// and never into a buffer of their own.
#[derive(Clone, Copy)]
pub(super) enum Operand<'a> {
    /// A value in the engine's form.
    Large(&'a Large),
    /// A value of the small range.
    Small(i128),
}

/// A sign and a magnitude's limbs, lent for one operation.
#[derive(Clone, Copy)]
struct Lent<'a> {
    mag: &'a [Limb],
    negative: bool,
}

impl<'a> Operand<'a> {
    /// The operand's sign and limbs: a large value's own, a small one's
    /// written into `stack`.
    fn lent(self, stack: &'a mut [Limb; SMALL_LIMBS]) -> Lent<'a> {
        let value = match self {
            Operand::Large(value) => return lent_large(value),
            Operand::Small(value) => value,
        };
        let (mut rest, mut len) = (value.unsigned_abs(), 0);
        for limb in stack.iter_mut() {
            if rest == 0 {
                break;
            }
            *limb = low_limb(rest);
            rest >>= LIMB_BITS;
            len += 1;
        }
        Lent {
            mag: stack.get(..len).unwrap_or_default(),
            negative: value < 0,
        }
    }
}

/// A large value's sign and limbs, lent where they lie.
fn lent_large(value: &Large) -> Lent<'_> {
    Lent {
        mag: &value.mag,
        negative: value.negative,
    }
}

/// The stack room of two small operands' limbs.
type Stack = [[Limb; SMALL_LIMBS]; 2];
/// That room, empty.
const STACK: Stack = [[0; SMALL_LIMBS]; 2];

/// Both operands' signs and limbs, each small one's written into its half of
/// `stack`.
fn lent_pair<'a>(a: Operand<'a>, b: Operand<'a>, stack: &'a mut Stack) -> (Lent<'a>, Lent<'a>) {
    let [x, y] = stack;
    (a.lent(x), b.lent(y))
}

// ----------------------------------------------------------------------------
// Construction and reading
// ----------------------------------------------------------------------------

impl Large {
    /// A value from its parts, held canonical.
    pub(super) fn from_parts(negative: bool, mut mag: Vec<Limb>) -> Self {
        trim(&mut mag);
        let negative = negative && !mag.is_empty();
        Self { mag, negative }
    }

    /// A copy, its buffer reserved first.
    pub(super) fn try_clone(&self) -> Result<Self, TryReserveError> {
        self.try_clone_with_room(0)
    }

    /// A copy whose buffer holds `spare` limbs more than its value, reserved
    /// first.
    pub(super) fn try_clone_with_room(&self, spare: usize) -> Result<Self, TryReserveError> {
        let len = self.mag.len().checked_add(spare).ok_or_else(too_large)?;
        let mut mag = with_room(len)?;
        mag.extend_from_slice(&self.mag);
        Ok(Self {
            mag,
            negative: self.negative,
        })
    }
}

/// An `i128` in the engine's form.
pub(super) fn from_i128(value: i128) -> Result<Large, TryReserveError> {
    let magnitude = value.unsigned_abs();
    let mut mag = with_room(128 / LIMB_BITS as usize)?;
    let mut rest = magnitude;
    while rest != 0 {
        mag.push(low_limb(rest));
        rest >>= LIMB_BITS;
    }
    Ok(Large::from_parts(value < 0, mag))
}

/// The sum (or the difference, where `subtract`) of two values of the small
/// range whose own arithmetic left that range, in the engine's form with one
/// reservation: the operands are never widened into buffers of their own
/// first. Each operand is above `-2^127`, so each magnitude is below `2^127`
/// and the sum of two below `2^128`.
pub(super) fn small_sum(a: i128, b: i128, subtract: bool) -> Result<Large, TryReserveError> {
    let b_negative = (b < 0) != subtract;
    let (x, y) = (a.unsigned_abs(), b.unsigned_abs());
    let (negative, magnitude) = if (a < 0) == b_negative {
        (a < 0, x.wrapping_add(y))
    } else if x >= y {
        (a < 0, x - y)
    } else {
        (b_negative, y - x)
    };
    from_words(negative, [magnitude, 0])
}

/// The product of two values of the small range whose own product left that
/// range, in the engine's form with one reservation (as [`small_sum`]).
pub(super) fn small_product(a: i128, b: i128) -> Result<Large, TryReserveError> {
    let (x, y) = (a.unsigned_abs(), b.unsigned_abs());
    let half = u128::from(u64::MAX);
    let (x0, x1, y0, y1) = (x & half, x >> 64, y & half, y >> 64);
    // each magnitude is below 2^127, so `x1` and `y1` are below 2^63, each
    // cross product below 2^127 and their sum below 2^128
    let middle = x0 * y1 + x1 * y0;
    let low = (x0 * y0).wrapping_add(middle << 64);
    let carry = u128::from(low < middle << 64);
    let high = x1 * y1 + (middle >> 64) + carry;
    from_words((a < 0) != (b < 0), [low, high])
}

/// A magnitude of two 128-bit words, low first, its exact limbs reserved.
fn from_words(negative: bool, words: [u128; 2]) -> Result<Large, TryReserveError> {
    let [low, high] = words;
    let bits = if high == 0 {
        128 - low.leading_zeros()
    } else {
        256 - high.leading_zeros()
    };
    let len = bits.div_ceil(LIMB_BITS) as usize;
    let mut mag = with_room(len)?;
    let per_word = 128 / LIMB_BITS;
    let limbs = words
        .into_iter()
        .flat_map(|word| (0..per_word).map(move |i| low_limb(word >> (i * LIMB_BITS))));
    mag.extend(limbs.take(len));
    Ok(Large::from_parts(negative, mag))
}

/// The low limb of a `u128`.
fn low_limb(value: u128) -> Limb {
    Limb::try_from(value & u128::from(Limb::MAX)).unwrap_or(Limb::MAX)
}

/// The value as an `i128`, if it fits (`i128::MIN` included).
pub(super) fn to_i128(value: &Large) -> Option<i128> {
    if bits(value) > 128 {
        return None;
    }
    let magnitude = value
        .mag
        .iter()
        .rev()
        .fold(0u128, |acc, &limb| (acc << LIMB_BITS) | u128::from(limb));
    if !value.negative {
        return i128::try_from(magnitude).ok();
    }
    if magnitude == 1 << 127 {
        return Some(i128::MIN);
    }
    i128::try_from(magnitude).ok().map(|v| -v)
}

/// Whether the value is below zero.
pub(super) fn is_negative(value: &Large) -> bool {
    value.negative
}

/// Whether the value is even.
pub(super) fn is_even(value: &Large) -> bool {
    value.mag.first().is_none_or(|limb| limb & 1 == 0)
}

/// The magnitude's bits (0 for zero).
pub(super) fn bits(value: &Large) -> u64 {
    mag_bits(&value.mag)
}

/// The bit length of a magnitude's limbs, its top limb not zero.
fn mag_bits(mag: &[Limb]) -> u64 {
    match mag.last() {
        None => 0,
        Some(top) => {
            let below = (mag.len() as u64 - 1) * u64::from(LIMB_BITS);
            below + u64::from(LIMB_BITS - top.leading_zeros())
        }
    }
}

/// Whether bit `at` of the magnitude is set (a bit past the top is clear).
pub(super) fn bit(value: &Large, at: u64) -> bool {
    let limb = crate::primitives::to_index(at / u64::from(LIMB_BITS))
        .ok()
        .and_then(|index| value.mag.get(index));
    limb.is_some_and(|limb| (limb >> (at % u64::from(LIMB_BITS))) & 1 == 1)
}

/// `-value`: the sign flipped, no copy.
pub(super) fn neg(mut value: Large) -> Large {
    value.negative = !value.negative && !value.mag.is_empty();
    value
}

/// `|value|`: the sign cleared, no copy.
pub(super) fn abs(mut value: Large) -> Large {
    value.negative = false;
    value
}

// ----------------------------------------------------------------------------
// Compare
// ----------------------------------------------------------------------------

/// The order of two magnitudes: by length, then limbs from the top.
fn mag_cmp(a: &[Limb], b: &[Limb]) -> Ordering {
    a.len()
        .cmp(&b.len())
        .then_with(|| a.iter().rev().cmp(b.iter().rev()))
}

/// The order of two values.
pub(super) fn cmp(a: &Large, b: &Large) -> Ordering {
    match (a.negative, b.negative) {
        (false, true) => Ordering::Greater,
        (true, false) => Ordering::Less,
        (false, false) => mag_cmp(&a.mag, &b.mag),
        (true, true) => mag_cmp(&b.mag, &a.mag),
    }
}

// ----------------------------------------------------------------------------
// Add and subtract, in place on the owned operand
// ----------------------------------------------------------------------------

/// `x + y + carry`, the carry out written back. The two carries are joined
/// by `|`, not `||`: the compiler reads the pair of overflowing adds joined
/// so as one add with carry (`adc` on `x86_64`, `adcs` on `aarch64`), where the
/// short-circuit form is built as flags saved and joined, about twice the
/// instructions a limb on `x86_64`.
fn add_carry(x: Limb, y: Limb, carry: &mut bool) -> Limb {
    let (s1, c1) = x.overflowing_add(y);
    let (s2, c2) = s1.overflowing_add(Limb::from(*carry));
    *carry = c1 | c2;
    s2
}

/// `x - y - borrow`, the borrow out written back; the borrows joined by `|`
/// as in [`add_carry`] (`sbb` on `x86_64`, `sbcs` on `aarch64`).
fn sub_borrow(x: Limb, y: Limb, borrow: &mut bool) -> Limb {
    let (d1, b1) = x.overflowing_sub(y);
    let (d2, b2) = d1.overflowing_sub(Limb::from(*borrow));
    *borrow = b1 | b2;
    d2
}

/// Each limb of `a` replaced by `step` of it and `b`'s limb at its place
/// (zero past `b`'s end).
fn each_limb(a: &mut [Limb], b: &[Limb], mut step: impl FnMut(Limb, Limb) -> Limb) {
    for (x, &y) in a.iter_mut().zip(b.iter().chain(std::iter::repeat(&0))) {
        *x = step(*x, y);
    }
}

/// `a += b` on magnitudes, `a`'s buffer grown first to one limb past the
/// longer length.
fn mag_add_in_place(a: &mut Vec<Limb>, b: &[Limb]) -> Result<(), TryReserveError> {
    let width = a.len().max(b.len());
    reserve(a, width + 1 - a.len())?;
    a.resize(width, 0);
    if mul::add_at(a, b) {
        a.push(1);
    }
    Ok(())
}

/// `a -= b` on magnitudes, `a >= b`.
fn mag_sub_in_place(a: &mut Vec<Limb>, b: &[Limb]) {
    mul::sub_at(a, b);
    trim(a);
}

/// `a = b - a` on magnitudes, `b >= a`, into `a`'s buffer grown first.
fn mag_rsub_in_place(a: &mut Vec<Limb>, b: &[Limb]) -> Result<(), TryReserveError> {
    reserve(a, b.len().saturating_sub(a.len()))?;
    a.resize(b.len(), 0);
    let mut borrow = false;
    each_limb(a, b, |x, y| sub_borrow(y, x, &mut borrow));
    trim(a);
    Ok(())
}

/// `a + b`, or `a - b` where `subtract`, computed in `a`'s buffer; a small
/// `b` is read from the stack.
pub(super) fn add(mut a: Large, b: Operand<'_>, subtract: bool) -> Result<Large, TryReserveError> {
    let mut stack = STACK;
    let [room, _] = &mut stack;
    let b = b.lent(room);
    let b_negative = b.negative != subtract;
    if b.mag.is_empty() {
        return Ok(a);
    }
    if a.mag.is_empty() {
        a.mag.clear();
        reserve(&mut a.mag, b.mag.len())?;
        a.mag.extend_from_slice(b.mag);
        return Ok(Large::from_parts(b_negative, a.mag));
    }
    if a.negative == b_negative {
        mag_add_in_place(&mut a.mag, b.mag)?;
        return Ok(Large::from_parts(a.negative, a.mag));
    }
    match mag_cmp(&a.mag, b.mag) {
        Ordering::Equal => Ok(Large::default()),
        Ordering::Greater => {
            mag_sub_in_place(&mut a.mag, b.mag);
            Ok(Large::from_parts(a.negative, a.mag))
        }
        Ordering::Less => {
            mag_rsub_in_place(&mut a.mag, b.mag)?;
            Ok(Large::from_parts(b_negative, a.mag))
        }
    }
}

/// `a + b`, or `a - b` where `subtract`, both borrowed: the result written
/// into one buffer of the longer magnitude's length (the larger's, where the
/// signs differ), filled with that magnitude and the other added into it or
/// taken from it, grown by one limb only where a carry leaves the top. A
/// small operand is read from the stack; two large ones take [`sum_large`].
pub(super) fn sum_ref(
    a: Operand<'_>,
    b: Operand<'_>,
    subtract: bool,
) -> Result<Large, TryReserveError> {
    let mut stack = STACK;
    let stack = &mut stack;
    sum_of(move || lent_pair(a, b, stack), subtract)
}

/// [`sum_ref`] of two large values, read where they lie: no operand built
/// and no stack room.
pub(super) fn sum_large(a: &Large, b: &Large, subtract: bool) -> Result<Large, TryReserveError> {
    sum_of(|| (lent_large(a), lent_large(b)), subtract)
}

/// [`sum_ref`]'s body, generic over how its two operands are lent so that
/// each of its two callers has a copy of its own, inlined where it is called
/// (one body shared by both is a call on the sum of two large values).
fn sum_of<'a>(
    lend: impl FnOnce() -> (Lent<'a>, Lent<'a>),
    subtract: bool,
) -> Result<Large, TryReserveError> {
    let (a, b) = lend();
    let b_negative = b.negative != subtract;
    if a.negative == b_negative {
        let (long, short) = if a.mag.len() >= b.mag.len() {
            (a.mag, b.mag)
        } else {
            (b.mag, a.mag)
        };
        let mut mag = with_room(long.len())?;
        mag.extend_from_slice(long);
        if mul::add_at(&mut mag, short) {
            reserve(&mut mag, 1)?;
            mag.push(1);
        }
        // no zero limb on top: the longer's top limb is not zero, and its sum
        // with the rest is either no less than it or carries a limb above;
        // the sum of two zeros is empty, and zero is never negative
        return Ok(Large {
            mag,
            negative: a.negative && !long.is_empty(),
        });
    }
    let (larger, smaller, negative) = match mag_cmp(a.mag, b.mag) {
        Ordering::Equal => return Ok(Large::default()),
        Ordering::Greater => (a.mag, b.mag, a.negative),
        Ordering::Less => (b.mag, a.mag, b_negative),
    };
    let mut mag = with_room(larger.len())?;
    mag.extend_from_slice(larger);
    mul::sub_at(&mut mag, smaller);
    Ok(Large::from_parts(negative, mag))
}

// ----------------------------------------------------------------------------
// Shifts of the magnitude, the sign kept
// ----------------------------------------------------------------------------

/// `value * 2^bits`.
pub(super) fn shl(value: &Large, bits: u64) -> Result<Large, TryReserveError> {
    if value.mag.is_empty() {
        return Ok(Large::default());
    }
    let whole = usize::try_from(bits / u64::from(LIMB_BITS)).map_err(|_| too_large())?;
    let part = u32::try_from(bits % u64::from(LIMB_BITS)).unwrap_or(0);
    let len = value
        .mag
        .len()
        .checked_add(whole)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(too_large)?;
    let mut mag = with_room(len)?;
    mag.resize(whole, 0);
    if part == 0 {
        mag.extend_from_slice(&value.mag);
    } else {
        let mut carry: Limb = 0;
        for &limb in &value.mag {
            mag.push((limb << part) | carry);
            carry = limb >> (LIMB_BITS - part);
        }
        mag.push(carry);
    }
    Ok(Large::from_parts(value.negative, mag))
}

/// `value / 2^bits` on the magnitude, the sign kept: a shift toward zero.
pub(super) fn shr_toward_zero(value: &Large, bits: u64) -> Result<Large, TryReserveError> {
    let whole = usize::try_from(bits / u64::from(LIMB_BITS)).unwrap_or(usize::MAX);
    let part = u32::try_from(bits % u64::from(LIMB_BITS)).unwrap_or(0);
    let Some(kept) = value.mag.get(whole..).filter(|rest| !rest.is_empty()) else {
        return Ok(Large::default());
    };
    let mut mag = with_room(kept.len())?;
    if part == 0 {
        mag.extend_from_slice(kept);
    } else {
        let next = kept.iter().skip(1).chain(std::iter::once(&0));
        for (&limb, &above) in kept.iter().zip(next) {
            mag.push((limb >> part) | (above << (LIMB_BITS - part)));
        }
    }
    Ok(Large::from_parts(value.negative, mag))
}

/// Which way `refused` (the number module's) ends a refusal.
pub(super) enum Refused {
    /// A size past what one allocation can reach ([`too_large`]): it unwinds
    /// as a standard vector's `capacity overflow` does.
    PastReach,
    /// An allocator's refusal: it goes to the allocator's failure handler.
    Allocator,
}

/// The way `refused` ends `refusal`: [`Refused::PastReach`] for the refusal
/// [`too_large`] makes, [`Refused::Allocator`] for any other.
pub(super) fn refused_as(refusal: &TryReserveError) -> Refused {
    if *refusal == too_large() {
        Refused::PastReach
    } else {
        Refused::Allocator
    }
}

#[cfg(test)]
#[path = "large_tests.rs"]
mod tests;

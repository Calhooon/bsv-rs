//! #514: every public `BigNumber` operation (the engine on the crate-private
//! `Int`) against the same method built over the first engine
//! (`bignum_oracle.rs`: `bignum.rs` and its children over `num-bigint`'s
//! `BigInt`, the code that shipped before the crate's own engine). The operands are a boundary matrix (zero; one; the `i64`, `u64` and
//! `i128` bounds from both sides; the small form's edges at `2^127 - 1`;
//! every byte width from 0 to 40, where the small form hands over to the
//! large at 16; the curve's order and prime; numbers of 512 to 4096 bits)
//! and generated values over every width to 48 bytes, both signs. Each
//! answer is compared as text, bytes, sign and order, a value computed two
//! ways is compared for equality and hash on both sides, and the reach of
//! each operand class (both small, mixed, both large, a small result of
//! large operands, a large result of small operands) is held to a floor.

#![cfg(test)]

use super::Oracle;
use crate::primitives::BigNumber;
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// One value on both sides, built from the same text.
#[derive(Clone, Debug)]
struct Pair {
    new: BigNumber,
    old: Oracle,
    text: String,
}

fn pair(hex: &str) -> Pair {
    let new = BigNumber::from_hex(hex).expect("hex");
    let old = Oracle::from_hex(hex).expect("hex");
    Pair {
        new,
        old,
        text: hex.to_string(),
    }
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

/// Every reading of a result, compared.
fn same(what: &str, new: &BigNumber, old: &Oracle) {
    assert_eq!(new.to_hex(), old.to_hex(), "{what}: to_hex");
    assert_eq!(new.to_dec_string(), old.to_dec_string(), "{what}: dec");
    assert_eq!(format!("{new}"), format!("{old}"), "{what}: Display");
    assert_eq!(format!("{new:?}"), format!("{old:?}"), "{what}: Debug");
    assert_eq!(new.is_zero(), old.is_zero(), "{what}: is_zero");
    assert_eq!(new.is_negative(), old.is_negative(), "{what}: is_negative");
    assert_eq!(new.is_positive(), old.is_positive(), "{what}: is_positive");
    assert_eq!(new.is_odd(), old.is_odd(), "{what}: is_odd");
    assert_eq!(new.is_even(), old.is_even(), "{what}: is_even");
    assert_eq!(new.bit_length(), old.bit_length(), "{what}: bit_length");
    assert_eq!(new.byte_length(), old.byte_length(), "{what}: byte_length");
    assert_eq!(new.to_i64(), old.to_i64(), "{what}: to_i64");
    assert_eq!(new.to_u64(), old.to_u64(), "{what}: to_u64");
    assert_eq!(
        new.to_bytes_be_min(),
        old.to_bytes_be_min(),
        "{what}: be_min"
    );
    assert_eq!(
        new.to_bytes_le_min(),
        old.to_bytes_le_min(),
        "{what}: le_min"
    );
    let len = new.byte_length() + 2;
    assert_eq!(new.to_bytes_be(len), old.to_bytes_be(len), "{what}: be");
    assert_eq!(new.to_bytes_le(len), old.to_bytes_le(len), "{what}: le");
    // The same value read back from its text is equal and hashes alike: a
    // result held in a non-canonical form would differ here.
    let again = BigNumber::from_hex(&new.to_hex()).expect("hex");
    assert_eq!(&again, new, "{what}: equal to its text's value");
    assert_eq!(hash_of(&again), hash_of(new), "{what}: hash");
}

/// Held while a test has the panic hook swapped, so two tests swapping it at
/// once cannot leave the process's hook silent.
static HOOK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A panic's message, or `None` where the call returned.
fn panic_of<T>(f: impl FnOnce() -> T) -> Option<String> {
    let _held = HOOK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let out = catch_unwind(AssertUnwindSafe(f));
    std::panic::set_hook(previous);
    match out {
        Ok(_) => None,
        Err(e) => Some(
            e.downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default(),
        ),
    }
}

// ---------------------------------------------------------------------------
// The operands
// ---------------------------------------------------------------------------

/// A seeded generator (SplitMix64): the cases are the same on every run.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A value of `bytes` bytes (its top byte not zero), either sign.
    fn value(&mut self, bytes: usize) -> String {
        if bytes == 0 {
            return "0".into();
        }
        let mut s = String::new();
        for i in 0..bytes {
            let mut b = (self.next() & 0xff) as u8;
            if i == 0 && b == 0 {
                b = 1;
            }
            s.push_str(&format!("{b:02x}"));
        }
        if self.next() & 1 == 1 {
            format!("-{s}")
        } else {
            s
        }
    }
}

/// `2^bits + delta` as hex, `delta` in -2..=2.
fn power(bits: u32, delta: i64) -> String {
    let p = Oracle::one().shl_bits(u64::from(bits));
    p.add(&Oracle::from_i64(delta)).to_hex()
}

fn both_signs(hex: String) -> [String; 2] {
    let neg = if hex == "0" {
        "-0".to_string()
    } else {
        format!("-{hex}")
    };
    [hex, neg]
}

/// The boundary matrix.
fn boundary() -> Vec<String> {
    boundary_at(&(1..=40).collect::<Vec<usize>>())
}

/// The boundary matrix of the binary cases: the widths where a form or a
/// limb changes, a debug build's time kept short.
fn boundary_binary() -> Vec<String> {
    boundary_at(&[1, 2, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 40])
}

/// The matrix with the given byte widths.
fn boundary_at(widths: &[usize]) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for x in [
        0i64,
        1,
        2,
        3,
        7,
        255,
        256,
        i64::from(i32::MAX),
        i64::MAX - 1,
        i64::MAX,
    ] {
        v.extend(both_signs(Oracle::from_i64(x).to_hex()));
    }
    v.push(Oracle::from_i64(i64::MIN).to_hex());
    v.extend(both_signs(Oracle::from_u64(u64::MAX).to_hex()));
    for bits in [63u32, 64, 65, 126, 127, 128, 129, 191, 192, 255, 256, 257] {
        for delta in -2..=2 {
            v.extend(both_signs(power(bits, delta)));
        }
    }
    // Each width, all ones and a top bit alone.
    for &bytes in widths {
        v.extend(both_signs("ff".repeat(bytes)));
        v.extend(both_signs(format!("80{}", "00".repeat(bytes - 1))));
    }
    v.extend(both_signs(Oracle::secp256k1_order().to_hex()));
    v.extend(both_signs(Oracle::secp256k1_prime().to_hex()));
    for bits in [512u32, 1024, 4096] {
        v.extend(both_signs(power(bits, -1)));
        v.extend(both_signs(power(bits, 0)));
    }
    v
}

/// Whether a value is in the small form's range.
fn small(o: &Oracle) -> bool {
    o.bit_length() <= 127
}

// ---------------------------------------------------------------------------
// The reach of the binary cases
// ---------------------------------------------------------------------------

#[derive(Default, Debug)]
struct Reach {
    both_small: usize,
    mixed: usize,
    both_large: usize,
    small_from_large: usize,
    large_from_small: usize,
}

impl Reach {
    fn note(&mut self, a: &Oracle, b: &Oracle, result: &Oracle) {
        match (small(a), small(b)) {
            (true, true) => self.both_small += 1,
            (false, false) => self.both_large += 1,
            _ => self.mixed += 1,
        }
        if !small(a) && !small(b) && small(result) {
            self.small_from_large += 1;
        }
        if small(a) && small(b) && !small(result) {
            self.large_from_small += 1;
        }
    }
}

/// Every binary operation on one pair.
fn binary_case(a: &Pair, b: &Pair, reach: &mut Reach, heavy: bool) {
    let w = |op: &str| format!("{op}({}, {})", a.text, b.text);
    let add = a.new.add(&b.new);
    let old_add = a.old.add(&b.old);
    same(&w("add"), &add, &old_add);
    reach.note(&a.old, &b.old, &old_add);
    let sub = a.new.sub(&b.new);
    let old_sub = a.old.sub(&b.old);
    same(&w("sub"), &sub, &old_sub);
    reach.note(&a.old, &b.old, &old_sub);
    let mul = a.new.mul(&b.new);
    let old_mul = a.old.mul(&b.old);
    same(&w("mul"), &mul, &old_mul);
    reach.note(&a.old, &b.old, &old_mul);
    // A value computed two ways: equal and hashed alike on both sides.
    let round = add.sub(&b.new);
    assert_eq!(round, a.new, "{}", w("add then sub"));
    assert_eq!(hash_of(&round), hash_of(&a.new), "{}", w("hash"));
    assert_eq!(
        a.new.compare(&b.new),
        a.old.compare(&b.old),
        "{}",
        w("compare")
    );
    assert_eq!(a.new.cmp(&b.new), a.old.cmp(&b.old), "{}", w("cmp"));
    assert_eq!(
        a.new.partial_cmp(&b.new),
        a.old.partial_cmp(&b.old),
        "{}",
        w("partial_cmp")
    );
    assert_eq!(a.new == b.new, a.old == b.old, "{}", w("eq"));
    if b.old.is_zero() {
        assert_eq!(
            panic_of(|| a.new.div(&b.new)),
            panic_of(|| a.old.div(&b.old)),
            "{}",
            w("div by zero")
        );
        assert_eq!(
            panic_of(|| a.new.modulo(&b.new)),
            panic_of(|| a.old.modulo(&b.old)),
            "{}",
            w("modulo by zero")
        );
        assert_eq!(
            panic_of(|| a.new.mod_floor(&b.new)),
            panic_of(|| a.old.mod_floor(&b.old)),
            "{}",
            w("mod_floor by zero")
        );
    } else {
        let div = a.new.div(&b.new);
        let old_div = a.old.div(&b.old);
        same(&w("div"), &div, &old_div);
        reach.note(&a.old, &b.old, &old_div);
        same(&w("modulo"), &a.new.modulo(&b.new), &a.old.modulo(&b.old));
        same(
            &w("mod_floor"),
            &a.new.mod_floor(&b.new),
            &a.old.mod_floor(&b.old),
        );
    }
    if heavy {
        same(&w("gcd"), &a.new.gcd(&b.new), &a.old.gcd(&b.old));
        let inv = a.new.mod_inverse(&b.new);
        let old_inv = a.old.mod_inverse(&b.old);
        assert_eq!(inv.is_some(), old_inv.is_some(), "{}", w("mod_inverse"));
        if let (Some(x), Some(y)) = (&inv, &old_inv) {
            same(&w("mod_inverse"), x, y);
        }
        if !b.old.is_zero() {
            // The exponent: the first operand's magnitude cut to 64 bits.
            let exp_new = BigNumber::from_u64(
                a.new
                    .abs()
                    .to_bytes_le_min()
                    .iter()
                    .take(8)
                    .rev()
                    .fold(0u64, |acc, x| (acc << 8) | u64::from(*x)),
            );
            let exp_old = Oracle::from_hex(&exp_new.to_hex()).expect("hex");
            same(
                &w("mod_pow"),
                &b.new.mod_pow(&exp_new, &a.new.abs().add(&BigNumber::one())),
                &b.old.mod_pow(&exp_old, &a.old.abs().add(&Oracle::one())),
            );
            same(
                &w("mod_pow by the second"),
                &a.new.mod_pow(&exp_new, &b.new),
                &a.old.mod_pow(&exp_old, &b.old),
            );
        }
    }
}

/// Every unary operation on one value.
fn unary_case(a: &Pair) {
    let w = |op: &str| format!("{op}({})", a.text);
    same(&w("value"), &a.new, &a.old);
    same(&w("neg"), &a.new.neg(), &a.old.neg());
    same(&w("abs"), &a.new.abs(), &a.old.abs());
    same(&w("clone"), &a.new.clone(), &a.old.clone());
    for exp in [0u32, 1, 2, 3, 5] {
        same(&w(&format!("pow {exp}")), &a.new.pow(exp), &a.old.pow(exp));
    }
    for bits in [0u64, 1, 7, 8, 63, 64, 65, 126, 127, 128, 129, 200, 300] {
        same(
            &w(&format!("shl {bits}")),
            &a.new.shl_bits(bits),
            &a.old.shl_bits(bits),
        );
        same(
            &w(&format!("shr {bits}")),
            &a.new.shr_bits_toward_zero(bits),
            &a.old.shr_bits_toward_zero(bits),
        );
    }
    // The byte forms' refusal of a length too short, and the round trips.
    let n = a.old.byte_length();
    if n > 0 {
        assert_eq!(
            panic_of(|| a.new.to_bytes_be(n - 1)),
            panic_of(|| a.old.to_bytes_be(n - 1)),
            "{}",
            w("to_bytes_be too short")
        );
        assert_eq!(
            panic_of(|| a.new.to_bytes_le(n - 1)),
            panic_of(|| a.old.to_bytes_le(n - 1)),
            "{}",
            w("to_bytes_le too short")
        );
    }
    for len in [n, n + 1, 33] {
        if len >= n {
            assert_eq!(
                a.new.to_bytes_be(len),
                a.old.to_bytes_be(len),
                "{}",
                w("be")
            );
            assert_eq!(
                a.new.to_bytes_le(len),
                a.old.to_bytes_le(len),
                "{}",
                w("le")
            );
        }
    }
    let be = a.old.to_bytes_be_min();
    let le = a.old.to_bytes_le_min();
    same(
        &w("from_bytes_be"),
        &BigNumber::from_bytes_be(&be),
        &Oracle::from_bytes_be(&be),
    );
    same(
        &w("from_bytes_le"),
        &BigNumber::from_bytes_le(&le),
        &Oracle::from_bytes_le(&le),
    );
    // Two's complement, with and without a sign byte in front.
    for prefix in [&[][..], &[0x00][..], &[0xff][..], &[0x80][..]] {
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(&be);
        same(
            &w("from_signed_bytes_be"),
            &BigNumber::from_signed_bytes_be(&bytes),
            &Oracle::from_signed_bytes_be(&bytes),
        );
    }
    let dec = a.old.to_dec_string();
    same(
        &w("from_dec_str"),
        &BigNumber::from_dec_str(&dec).expect("dec"),
        &Oracle::from_dec_str(&dec).expect("dec"),
    );
    if let Some(x) = a.old.to_i64() {
        same(
            &w("from_i64"),
            &BigNumber::from_i64(x),
            &Oracle::from_i64(x),
        );
        same(&w("From<i64>"), &BigNumber::from(x), &Oracle::from(x));
        if let Ok(y) = i32::try_from(x) {
            same(&w("From<i32>"), &BigNumber::from(y), &Oracle::from(y));
        }
    }
    if let Some(x) = a.old.to_u64() {
        same(
            &w("from_u64"),
            &BigNumber::from_u64(x),
            &Oracle::from_u64(x),
        );
        same(&w("From<u64>"), &BigNumber::from(x), &Oracle::from(x));
        if let Ok(y) = u32::try_from(x) {
            same(&w("From<u32>"), &BigNumber::from(y), &Oracle::from(y));
        }
    }
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

#[test]
fn every_unary_operation_answers_as_the_first_engine_on_the_boundary_matrix_514() {
    let values = boundary();
    assert!(
        values.len() > 250,
        "the matrix holds {} values",
        values.len()
    );
    for hex in &values {
        unary_case(&pair(hex));
    }
}

#[test]
fn every_binary_operation_answers_as_the_first_engine_on_the_boundary_matrix_514() {
    let values: Vec<Pair> = boundary_binary().iter().map(|h| pair(h)).collect();
    let mut reach = Reach::default();
    for a in &values {
        for b in &values {
            // gcd, the inverse and the modular power on operands of at most
            // 520 bits: the same paths, a debug build's time kept short.
            let heavy = a.old.bit_length() <= 520 && b.old.bit_length() <= 520;
            binary_case(a, b, &mut reach, heavy);
        }
    }
    assert!(reach.both_small > 30_000, "{reach:?}");
    assert!(reach.mixed > 80_000, "{reach:?}");
    assert!(reach.both_large > 50_000, "{reach:?}");
    assert!(reach.small_from_large > 10_000, "{reach:?}");
    assert!(reach.large_from_small > 4_000, "{reach:?}");
}

/// The products of the small form's edges that leave it answer as the first
/// engine's, before the generated values: the inverse and the gcd loop until
/// a remainder shrinks, which only an exact product makes it do, so a wrong
/// product fails here first.
fn the_small_forms_edge_products_answer_first() {
    let edges = [
        "7fffffffffffffffffffffffffffffff",
        "-40000000000000000000000000000000",
        "10000000000000003",
        "3",
    ];
    for x in edges.map(pair) {
        for y in edges.map(pair) {
            let what = format!("{} * {}", x.text, y.text);
            same(&what, &x.new.mul(&y.new), &x.old.mul(&y.old));
        }
    }
}

#[test]
fn every_operation_answers_as_the_first_engine_on_generated_values_514() {
    the_small_forms_edge_products_answer_first();
    let mut g = Gen(0x0514_b16a_0000_0003);
    let mut reach = Reach::default();
    for _ in 0..6_000 {
        let width = g.below(49) as usize;
        let a = pair(&g.value(width));
        // Half the second operands near the first one's width, where a
        // result crosses the small form's edge most often.
        let width = if g.next() & 1 == 0 {
            g.below(49) as usize
        } else {
            (a.old.byte_length() + g.below(3) as usize).saturating_sub(1)
        };
        let b = pair(&g.value(width));
        unary_case(&a);
        binary_case(&a, &b, &mut reach, true);
    }
    assert!(reach.both_small > 4_000, "{reach:?}");
    assert!(reach.mixed > 5_000, "{reach:?}");
    assert!(reach.both_large > 10_000, "{reach:?}");
    assert!(reach.small_from_large > 2_500, "{reach:?}");
    assert!(reach.large_from_small > 400, "{reach:?}");
}

#[test]
fn every_text_the_readers_take_is_read_as_the_first_engine_reads_it_514() {
    // Every spelling of zero, a negative zero among them, and the texts the
    // two readers refuse.
    let texts = [
        "",
        " ",
        "0",
        "-0",
        "-",
        "0x",
        "-0x",
        "-0x0",
        "-0X00",
        "-000",
        " -0 ",
        "00",
        "0x0",
        "+0",
        "+1",
        "-+1",
        "--1",
        "0x-1",
        "-0x-1",
        "g",
        "0xg",
        " ff ",
        "FF",
        "-FF",
        "0XfF",
        "-7fffffffffffffffffffffffffffffff",
        "7fffffffffffffffffffffffffffffff",
        "80000000000000000000000000000000",
        "-80000000000000000000000000000000",
        "000000000000000000000000000000000000000000000001",
        "-00000000000000000000000000000000000000000000000000000000000000000000000000",
        "1 2",
        "\t-1\n",
        "0x0x1",
        "1_000",
        "_1",
        "1_",
        "1__0",
        "+",
        "++1",
        "+-1",
        "+_1",
        "-_1",
        "0x+1",
        "0x_1",
        "1é",
        "123456789012345678901234567890123456789012345678901234567890",
        "-123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ];
    for t in texts {
        let new = BigNumber::from_hex(t);
        let old = Oracle::from_hex(t);
        assert_eq!(new.is_ok(), old.is_ok(), "from_hex({t:?})");
        match (&new, &old) {
            (Ok(n), Ok(o)) => same(&format!("from_hex({t:?})"), n, o),
            (Err(n), Err(o)) => assert_eq!(n, o, "from_hex({t:?}) refusal"),
            _ => {}
        }
        let new = BigNumber::from_dec_str(t);
        let old = Oracle::from_dec_str(t);
        assert_eq!(new.is_ok(), old.is_ok(), "from_dec_str({t:?})");
        match (&new, &old) {
            (Ok(n), Ok(o)) => same(&format!("from_dec_str({t:?})"), n, o),
            (Err(n), Err(o)) => assert_eq!(n, o, "from_dec_str({t:?}) refusal"),
            _ => {}
        }
    }
    // Every byte form of zero, and the negative zero two's complement cannot
    // write.
    for bytes in [&[][..], &[0][..], &[0, 0][..], &[0; 40][..]] {
        same(
            "from_bytes_be zero",
            &BigNumber::from_bytes_be(bytes),
            &Oracle::from_bytes_be(bytes),
        );
        same(
            "from_bytes_le zero",
            &BigNumber::from_bytes_le(bytes),
            &Oracle::from_bytes_le(bytes),
        );
        same(
            "from_signed_bytes_be zero",
            &BigNumber::from_signed_bytes_be(bytes),
            &Oracle::from_signed_bytes_be(bytes),
        );
    }
    // A negative zero computed, then compared with the zero read.
    let computed = BigNumber::from_i64(5).sub(&BigNumber::from_i64(5)).neg();
    assert_eq!(computed, BigNumber::zero());
    assert_eq!(
        hash_of(&computed),
        hash_of(&BigNumber::from_hex("-0").expect("hex"))
    );
    assert_eq!(BigNumber::default(), BigNumber::zero());
    same("default", &BigNumber::default(), &Oracle::default());
    same("zero", &BigNumber::zero(), &Oracle::zero());
    same("one", &BigNumber::one(), &Oracle::one());
    same(
        "order",
        &BigNumber::secp256k1_order(),
        &Oracle::secp256k1_order(),
    );
    same(
        "prime",
        &BigNumber::secp256k1_prime(),
        &Oracle::secp256k1_prime(),
    );
}

#[test]
fn the_panics_of_the_documented_contracts_are_the_first_engines_514() {
    let zero = (BigNumber::zero(), Oracle::zero());
    let five = (BigNumber::from_i64(5), Oracle::from_i64(5));
    let neg = (BigNumber::from_i64(-1), Oracle::from_i64(-1));
    assert_eq!(
        panic_of(|| five.0.mod_pow(&five.0, &zero.0)),
        panic_of(|| five.1.mod_pow(&five.1, &zero.1))
    );
    assert_eq!(
        panic_of(|| five.0.mod_pow(&neg.0, &five.0)),
        panic_of(|| five.1.mod_pow(&neg.1, &five.1))
    );
    assert_eq!(five.0.mod_inverse(&zero.0), None);
    assert!(five.1.mod_inverse(&zero.1).is_none());
    same(
        "mod_pow exp 0",
        &five.0.mod_pow(&zero.0, &five.0),
        &five.1.mod_pow(&zero.1, &five.1),
    );
    assert!(panic_of(|| five.0.div(&zero.0)).is_some());
    assert_eq!(
        panic_of(|| five.0.to_bytes_be(0)),
        panic_of(|| five.1.to_bytes_be(0))
    );
    assert!(panic_of(|| five.0.to_bytes_be(0)).is_some());
    assert_eq!(Ordering::Less, neg.0.compare(&zero.0));
}

/// The values the hash and form tests read: both signs of every byte width to
/// 40 at two shapes (a one followed by zeros, every bit set), and the small
/// form's edges.
fn widths_both_signs() -> Vec<BigNumber> {
    let mut texts = vec!["0".to_string()];
    for width in 1..=40usize {
        texts.push(format!("1{}", "0".repeat(2 * width - 1)));
        texts.push("ff".repeat(width));
    }
    texts.push(format!("7{}", "f".repeat(31)));
    texts.push(format!("8{}", "0".repeat(31)));
    let mut values = Vec::new();
    for t in texts {
        let n = BigNumber::from_hex(&t).expect("hex");
        values.push(n.neg());
        values.push(n);
    }
    values.sort();
    values.dedup();
    values
}

#[test]
fn distinct_values_hash_apart_and_equal_values_built_two_ways_hash_alike_514() {
    let values = widths_both_signs();
    let hashes: std::collections::HashSet<u64> = values.iter().map(hash_of).collect();
    assert_eq!(hashes.len(), values.len(), "two distinct values hash alike");
    let mut map = std::collections::HashMap::new();
    for (i, v) in values.iter().enumerate() {
        map.insert(v.clone(), i);
    }
    for (i, v) in values.iter().enumerate() {
        // the same value by its decimal text, and computed through the large form
        let by_text = BigNumber::from_dec_str(&v.to_dec_string()).expect("dec");
        let big = BigNumber::from_hex(&format!("1{}", "0".repeat(64))).expect("hex");
        let computed = v.add(&big).sub(&big);
        for again in [by_text, computed] {
            assert_eq!(&again, v);
            assert_eq!(hash_of(&again), hash_of(v), "{}", v.to_hex());
            assert_eq!(map.get(&again), Some(&i), "{}", v.to_hex());
        }
    }
    assert_eq!(map.len(), values.len());
}

/// A binary operation of `BigNumber`'s, by its method.
type BinaryOp = fn(&BigNumber, &BigNumber) -> BigNumber;

/// How many large-engine values `f` built from values held in the small form.
fn large_built_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
    use crate::primitives::number::BIG_FROM_SMALL;
    BIG_FROM_SMALL.with(|n| n.set(0));
    let out = f();
    (out, BIG_FROM_SMALL.with(std::cell::Cell::get))
}

#[test]
fn an_operation_on_small_operands_is_computed_in_the_small_form_at_every_width_514() {
    let small = |n: &BigNumber| n.bit_length() <= 127;
    let three = BigNumber::from_i64(3);
    let (mut inline, mut promoted) = (0u32, 0u32);
    for a in widths_both_signs() {
        let ops: [(&str, BinaryOp); 6] = [
            ("add", |a, b| a.add(b)),
            ("sub", |a, b| a.sub(b)),
            ("mul", |a, b| a.mul(b)),
            ("div", |a, b| a.div(b)),
            ("mod_floor", |a, b| a.mod_floor(b)),
            ("modulo", |a, b| a.modulo(b)),
        ];
        for (name, op) in ops {
            let (result, built) = large_built_by(|| op(&a, &three));
            let stays_small = small(&a) && small(&result);
            // in each of these operations a small operand is never widened
            // into a buffer of its own, beside a small one (the result's own
            // form built at once where it leaves the small range) or beside
            // a large one (read from the stack)
            assert_eq!(
                built,
                0,
                "{name} of {} and 3 built {built} large values",
                a.to_hex()
            );
            if stays_small {
                inline += 1;
            } else {
                promoted += 1;
            }
        }
        // a large value is read where it is held, a small one in the small form
        let (_, built) = large_built_by(|| a.is_even());
        assert_eq!(built, 0, "is_even of {}", a.to_hex());
    }
    // both kinds are reached, so the count is read on each side
    assert!(
        inline >= 100 && promoted >= 100,
        "{inline} inline, {promoted} promoted"
    );
}

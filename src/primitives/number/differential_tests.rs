//! #514: the interpreter's two number engines against each other and against
//! a plain oracle. Each case runs one operation on two script numbers through
//! the differential door (`script::number_engine_agree_for_test`: today's
//! `ScriptNum`'s refusal and `num-bigint`'s own arithmetic, each value read
//! and answered as a `BigInt` alone) against the small-form `Int` of the UNSTABLE
//! `a8-numbers` feature, every answer compared, the canonical form included),
//! then compares the agreed result with an ORACLE written here in the plainest
//! form: sign and magnitude over byte vectors, schoolbook addition,
//! subtraction and multiplication, long division bit by bit. The oracle shares
//! no code with either engine. The operands are generated from a seed over
//! every length from 0 to 17 bytes, the limb and form boundaries around them
//! and the edges the node's rules turn on, the reach of each operation and
//! each length class counted with a floor.

// The door is built with `internal-test-doors` alone.
#[cfg(feature = "internal-test-doors")]
mod cases {
    use crate::script::number_engine_agree_for_test as agree;

    // ---------------------------------------------------------------------------
    // The oracle: a number is a sign and a magnitude, little-endian, no zero tail.
    // ---------------------------------------------------------------------------

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Plain {
        negative: bool,
        magnitude: Vec<u8>,
    }

    impl Plain {
        fn zero() -> Self {
            Plain {
                negative: false,
                magnitude: Vec::new(),
            }
        }

        fn new(negative: bool, mut magnitude: Vec<u8>) -> Self {
            while magnitude.last() == Some(&0) {
                magnitude.pop();
            }
            let negative = negative && !magnitude.is_empty();
            Plain {
                negative,
                magnitude,
            }
        }

        /// A script number's bytes: the sign the top bit of the last byte.
        fn read(bytes: &[u8]) -> Self {
            let Some(&last) = bytes.last() else {
                return Self::zero();
            };
            let mut magnitude = bytes.to_vec();
            if let Some(top) = magnitude.last_mut() {
                *top &= 0x7f;
            }
            Self::new(last & 0x80 != 0, magnitude)
        }

        /// The minimal script encoding.
        fn write(&self) -> Vec<u8> {
            let mut bytes = self.magnitude.clone();
            match bytes.last() {
                None => {}
                Some(&top) if top & 0x80 != 0 => bytes.push(if self.negative { 0x80 } else { 0 }),
                Some(_) if self.negative => {
                    if let Some(top) = bytes.last_mut() {
                        *top |= 0x80;
                    }
                }
                Some(_) => {}
            }
            bytes
        }
    }

    fn mag_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.iter().rev().cmp(b.iter().rev()))
    }

    fn mag_add(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut carry = 0u16;
        for i in 0..a.len().max(b.len()) {
            let s = u16::from(*a.get(i).unwrap_or(&0)) + u16::from(*b.get(i).unwrap_or(&0)) + carry;
            out.push((s & 0xff) as u8);
            carry = s >> 8;
        }
        if carry != 0 {
            out.push(carry as u8);
        }
        out
    }

    /// `a - b` where `a >= b`.
    fn mag_sub(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut borrow = 0i16;
        for (i, &x) in a.iter().enumerate() {
            let mut d = i16::from(x) - i16::from(*b.get(i).unwrap_or(&0)) - borrow;
            borrow = 0;
            if d < 0 {
                d += 256;
                borrow = 1;
            }
            out.push(d as u8);
        }
        out
    }

    fn mag_mul(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut out = vec![0u32; a.len() + b.len() + 1];
        for (i, &x) in a.iter().enumerate() {
            let mut carry = 0u32;
            for (j, &y) in b.iter().enumerate() {
                let t = out[i + j] + u32::from(x) * u32::from(y) + carry;
                out[i + j] = t & 0xff;
                carry = t >> 8;
            }
            let mut k = i + b.len();
            while carry != 0 {
                let t = out[k] + carry;
                out[k] = t & 0xff;
                carry = t >> 8;
                k += 1;
            }
        }
        out.into_iter().map(|d| d as u8).collect()
    }

    fn mag_shl(a: &[u8], bits: usize) -> Vec<u8> {
        let mut out = vec![0u8; bits / 8];
        let shift = bits % 8;
        let mut carry = 0u8;
        for &x in a {
            out.push((x << shift) | carry);
            carry = if shift == 0 { 0 } else { x >> (8 - shift) };
        }
        out.push(carry);
        out
    }

    fn mag_shr(a: &[u8], bits: usize) -> Vec<u8> {
        let bytes = bits / 8;
        if bytes >= a.len() {
            return Vec::new();
        }
        let shift = bits % 8;
        let rest = &a[bytes..];
        (0..rest.len())
            .map(|i| {
                let high = if shift == 0 {
                    0
                } else {
                    rest.get(i + 1).map_or(0, |n| n << (8 - shift))
                };
                (rest[i] >> shift) | high
            })
            .collect()
    }

    fn bit(a: &[u8], i: usize) -> bool {
        a[i / 8] >> (i % 8) & 1 == 1
    }

    /// Long division of the magnitudes, one bit at a time: quotient and remainder.
    fn mag_divrem(a: &[u8], b: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut q = vec![0u8; a.len()];
        let mut r: Vec<u8> = Vec::new();
        for i in (0..a.len() * 8).rev() {
            r = Plain::new(false, mag_shl(&r, 1)).magnitude;
            if bit(a, i) {
                r = mag_add(&r, &[1]);
            }
            r = Plain::new(false, r).magnitude;
            if mag_cmp(&r, b) != std::cmp::Ordering::Less {
                r = Plain::new(false, mag_sub(&r, b)).magnitude;
                q[i / 8] |= 1 << (i % 8);
            }
        }
        (q, r)
    }

    fn plain_add(a: &Plain, b: &Plain) -> Plain {
        if a.negative == b.negative {
            return Plain::new(a.negative, mag_add(&a.magnitude, &b.magnitude));
        }
        match mag_cmp(&a.magnitude, &b.magnitude) {
            std::cmp::Ordering::Less => Plain::new(b.negative, mag_sub(&b.magnitude, &a.magnitude)),
            _ => Plain::new(a.negative, mag_sub(&a.magnitude, &b.magnitude)),
        }
    }

    fn plain_neg(a: &Plain) -> Plain {
        Plain::new(!a.negative, a.magnitude.clone())
    }

    fn plain_cmp(a: &Plain, b: &Plain) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        match (a.negative, b.negative) {
            (false, true) => Greater,
            (true, false) => Less,
            (false, false) => mag_cmp(&a.magnitude, &b.magnitude),
            (true, true) => mag_cmp(&b.magnitude, &a.magnitude),
        }
    }

    /// The oracle's answer to the door's operation `op`, `None` where the door
    /// runs nothing (a zero divisor).
    fn oracle(op: u8, a: &Plain, b: &Plain) -> Option<Plain> {
        let count = if b.negative || b.magnitude.len() > 3 {
            1 << 16
        } else {
            b.magnitude
                .iter()
                .rev()
                .fold(0usize, |n, d| n * 256 + usize::from(*d))
                .min(1 << 16)
        };
        Some(match op % 11 {
            0 => plain_add(a, b),
            1 => plain_add(a, &plain_neg(b)),
            2 => Plain::new(
                a.negative != b.negative,
                mag_mul(&a.magnitude, &b.magnitude),
            ),
            3 | 4 if b.magnitude.is_empty() => return None,
            3 => Plain::new(
                a.negative != b.negative,
                mag_divrem(&a.magnitude, &b.magnitude).0,
            ),
            4 => Plain::new(a.negative, mag_divrem(&a.magnitude, &b.magnitude).1),
            5 => plain_neg(a),
            6 => Plain::new(false, a.magnitude.clone()),
            7 => Plain::new(a.negative, mag_shl(&a.magnitude, count)),
            8 => Plain::new(a.negative, mag_shr(&a.magnitude, count)),
            9 => match plain_cmp(a, b) {
                std::cmp::Ordering::Less => Plain::new(true, vec![1]),
                std::cmp::Ordering::Equal => Plain::zero(),
                std::cmp::Ordering::Greater => Plain::new(false, vec![1]),
            },
            _ => a.clone(),
        })
    }

    fn is_minimal(bytes: &[u8]) -> bool {
        match bytes {
            [] => true,
            [.., last] if last & 0x7f != 0 => true,
            [.., before, _] => before & 0x80 != 0,
            _ => false,
        }
    }

    // ---------------------------------------------------------------------------
    // The generator
    // ---------------------------------------------------------------------------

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

    /// The lengths: every one from 0 to 17 bytes, and the limb and form
    /// boundaries above (31 to 33, 63 to 65, 127 to 129 bytes).
    const LENGTHS: &[usize] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127,
        128, 129,
    ];

    /// One operand of `len` bytes in one of the edge patterns.
    fn operand(rng: &mut Rng, len: usize) -> Vec<u8> {
        if len == 0 {
            return Vec::new();
        }
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        match rng.below(10) {
            // the largest magnitude of the length, either sign
            0 => {
                bytes.iter_mut().for_each(|b| *b = 0xff);
                bytes[len - 1] = if rng.below(2) == 0 { 0x7f } else { 0xff };
            }
            // a single high bit of the magnitude
            1 => {
                bytes.iter_mut().for_each(|b| *b = 0);
                bytes[len - 1] = 0x40 | (rng.below(2) as u8) << 7;
            }
            // negative zero and zero in this length (non-minimal)
            2 => {
                bytes.iter_mut().for_each(|b| *b = 0);
                bytes[len - 1] = if rng.below(2) == 0 { 0x80 } else { 0 };
            }
            // a sign byte of its own (minimal where the byte under it is high)
            3 => {
                bytes[len - 1] = if rng.below(2) == 0 { 0x80 } else { 0 };
            }
            // a short value padded (non-minimal)
            4 if len > 1 => {
                bytes[len - 1] = 0;
                bytes[len - 2] &= 0x7f;
            }
            // one and minus one
            5 => {
                bytes = vec![if rng.below(2) == 0 { 0x01 } else { 0x81 }];
            }
            _ => {}
        }
        bytes
    }

    /// A shift count: small mostly, near a byte or form boundary sometimes.
    fn shift_count(rng: &mut Rng) -> Vec<u8> {
        let n: u64 = match rng.below(4) {
            0 => rng.below(8),
            1 => [63, 64, 65, 120, 126, 127, 128, 129, 255, 256][rng.below(10) as usize],
            _ => rng.below(300),
        };
        Plain::new(false, n.to_le_bytes().to_vec()).write()
    }

    // ---------------------------------------------------------------------------
    // The property
    // ---------------------------------------------------------------------------

    const OPS: [&str; 11] = [
        "add", "sub", "mul", "div", "rem", "neg", "abs", "shl", "shr", "cmp", "read",
    ];

    #[test]
    fn both_engines_answer_as_the_plain_oracle_on_generated_operands_514() {
        let mut per_op = [0usize; 11];
        let mut per_len = vec![0usize; LENGTHS.len()];
        let (mut small_results, mut large_results, mut refusals) = (0usize, 0usize, 0usize);
        for seed in [
            0x9e37_79b9_7f4a_7c15u64,
            0xdead_beef_cafe_f00d,
            0x0123_4567_89ab_cdef,
        ] {
            let mut rng = Rng(seed);
            for _ in 0..6_000 {
                let op = rng.below(11) as u8;
                let (ia, ib) = (
                    rng.below(LENGTHS.len() as u64) as usize,
                    rng.below(LENGTHS.len() as u64) as usize,
                );
                let a = operand(&mut rng, LENGTHS[ia]);
                let b = if op == 7 || op == 8 {
                    shift_count(&mut rng)
                } else {
                    operand(&mut rng, LENGTHS[ib])
                };
                let require_minimal = rng.below(3) != 0;
                let answer = agree(op, &a, &b, require_minimal).unwrap_or_else(|diff| {
                    panic!("the engines differ on op {op} {a:02x?} {b:02x?}: {diff}")
                });
                let refused = require_minimal && !(is_minimal(&a) && is_minimal(&b));
                match answer {
                    Err(words) => {
                        assert!(refused, "a refusal of minimal operands: {words}");
                        assert_eq!(
                            words,
                            "script execution error: Non-minimally encoded script number"
                        );
                        refusals += 1;
                    }
                    Ok(bytes) => {
                        assert!(
                            !refused,
                            "a non-minimal operand read under the minimal rule"
                        );
                        let want = oracle(op, &Plain::read(&a), &Plain::read(&b))
                            .map_or_else(Vec::new, |p| p.write());
                        assert_eq!(
                            bytes, want,
                            "op {} on {a:02x?} and {b:02x?}",
                            OPS[op as usize]
                        );
                        if bytes.len() <= 16 {
                            small_results += 1;
                        } else {
                            large_results += 1;
                        }
                        per_op[op as usize] += 1;
                        per_len[ia] += 1;
                    }
                }
            }
        }
        for (name, n) in OPS.iter().zip(per_op) {
            assert!(n >= 800, "op {name} reached {n} times");
        }
        for (len, n) in LENGTHS.iter().zip(&per_len) {
            assert!(*n >= 150, "length {len} reached {n} times");
        }
        assert!(
            small_results >= 5_000 && large_results >= 2_000,
            "{small_results} / {large_results}"
        );
        assert!(refusals >= 1_000, "{refusals} refusals");
    }

    /// The multiply's rungs above the basecase through the door: products and
    /// squares at the byte lengths of the Karatsuba and square thresholds at
    /// 64-bit limbs and one byte either side (287 to 289, 415 to 417), the
    /// unbalanced form at two blocks, both whole (576 over 288) and the last
    /// one short (580 over 289), and at three and four blocks (1000), both
    /// signs, each against the oracle's schoolbook; the block counts held at
    /// both limb widths below. A square is the one operand twice, as
    /// `OP_DUP OP_MUL` gives it.
    #[test]
    fn the_multiply_rungs_answer_as_the_plain_oracle_514() {
        const RUNGS: [usize; 9] = [287, 288, 289, 415, 416, 417, 576, 580, 1000];
        // the unbalanced form's blocks of a `long` by `short` byte product at
        // `width`-byte limbs (the shorter at the Karatsuba threshold, 36 limbs
        // of 8 bytes and 72 of 4, or past it, and at most half the longer, as
        // `mul_slices` takes the form), else 0
        const fn blocks(long: usize, short: usize, width: usize) -> usize {
            let (n, k) = (long.div_ceil(width), short.div_ceil(width));
            if k >= 36 * 8 / width && k <= n.div_ceil(2) {
                n.div_ceil(k)
            } else {
                0
            }
        }
        const _: () = {
            let mut width = 4;
            while width <= 8 {
                assert!(
                    blocks(576, 288, width) == 2
                        && 576usize.div_ceil(width) % 288usize.div_ceil(width) == 0
                );
                assert!(
                    blocks(580, 289, width) == 2
                        && 580usize.div_ceil(width) % 289usize.div_ceil(width) != 0
                );
                assert!(blocks(1000, 416, width) == 3);
                assert!(blocks(1000, 288, width) == 4);
                width += 4;
            }
        };
        let mut rng = Rng(0x5eed_0514_0002_0001);
        let long = |len: usize, rng: &mut Rng| {
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // a top byte under the sign bit and not zero: minimal at its length
            bytes[len - 1] = (bytes[len - 1] & 0x7f) | 0x01;
            if rng.below(2) == 0 {
                bytes[len - 1] |= 0x80;
            }
            bytes
        };
        let mut products = 0;
        for &la in &RUNGS {
            for &lb in &RUNGS {
                let a = long(la, &mut rng);
                let b = if la == lb && rng.below(2) == 0 {
                    a.clone()
                } else {
                    long(lb, &mut rng)
                };
                let answer = agree(2, &a, &b, true)
                    .unwrap_or_else(|diff| panic!("the engines differ at {la} x {lb}: {diff}"))
                    .unwrap_or_else(|words| panic!("refused at {la} x {lb}: {words}"));
                let want = oracle(2, &Plain::read(&a), &Plain::read(&b))
                    .map_or_else(Vec::new, |p| p.write());
                assert_eq!(answer, want, "{la} x {lb}");
                products += 1;
            }
            let a = long(la, &mut rng);
            let answer = agree(2, &a, &a, true)
                .unwrap_or_else(|diff| panic!("the engines differ at the square of {la}: {diff}"))
                .unwrap_or_else(|words| panic!("refused at the square of {la}: {words}"));
            let want =
                oracle(2, &Plain::read(&a), &Plain::read(&a)).map_or_else(Vec::new, |p| p.write());
            assert_eq!(answer, want, "square of {la}");
            products += 1;
        }
        assert_eq!(products, RUNGS.len() * (RUNGS.len() + 1));
    }

    /// The transform's lengths through the interpreter's door (#514, the
    /// design's steps L3 and L4): the shorter operand one limb under the
    /// product's transform threshold (the rungs), at it and one limb past it,
    /// 1.3 times it (a length no power of two holds, so packing or the peel
    /// answers), the longer six times the shorter (the block form), and the
    /// squares one limb either side of the square's threshold and at 1.3
    /// times it, both signs, each against the oracle's schoolbook. The lengths
    /// are the target's limb width's, chosen when the test is built; the
    /// thresholds' bytes they are written for are held by `const` assertions
    /// beside the thresholds in `large/mul.rs`.
    #[test]
    fn the_transforms_lengths_answer_as_the_plain_oracle_514() {
        // (under the threshold, at it, past it, 1.3 times it, the square's
        // threshold) in bytes
        #[cfg(target_pointer_width = "64")]
        const AT: (usize, usize, usize, usize, usize) = (4088, 4096, 4104, 5325, 5120);
        #[cfg(target_pointer_width = "32")]
        const AT: (usize, usize, usize, usize, usize) = (2044, 2048, 2052, 2663, 2048);
        #[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
        compile_error!("the transform's lengths are written for 32- and 64-bit limbs alone");
        let (under, at, past, odd, square) = AT;
        let limb = std::mem::size_of::<usize>();
        let products = [
            (at, at),
            (past, at),
            (past, under),
            (odd, at),
            (odd, odd),
            (6 * at, at),
        ];
        let squares = [square - limb, square, odd];
        let mut rng = Rng(0x5eed_0514_0003_0004);
        let long = |len: usize, rng: &mut Rng| {
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // a top byte under the sign bit and not zero: minimal at its length
            bytes[len - 1] = (bytes[len - 1] & 0x7f) | 0x01;
            if rng.below(2) == 0 {
                bytes[len - 1] |= 0x80;
            }
            bytes
        };
        for (la, lb) in products {
            let (a, b) = (long(la, &mut rng), long(lb, &mut rng));
            let answer = agree(2, &a, &b, true)
                .unwrap_or_else(|diff| panic!("the engines differ at {la} x {lb}: {diff}"))
                .unwrap_or_else(|words| panic!("refused at {la} x {lb}: {words}"));
            let want =
                oracle(2, &Plain::read(&a), &Plain::read(&b)).map_or_else(Vec::new, |p| p.write());
            assert_eq!(answer, want, "{la} x {lb}");
        }
        for la in squares {
            let a = long(la, &mut rng);
            let answer = agree(2, &a, &a, true)
                .unwrap_or_else(|diff| panic!("the engines differ at the square of {la}: {diff}"))
                .unwrap_or_else(|words| panic!("refused at the square of {la}: {words}"));
            let want =
                oracle(2, &Plain::read(&a), &Plain::read(&a)).map_or_else(Vec::new, |p| p.write());
            assert_eq!(answer, want, "square of {la}");
        }
    }

    /// The edges the canonical rule and the node's rules turn on, each against
    /// the oracle: the small range's bounds and one past them, the `int64` edges
    /// and their 9-byte forms, and the products and sums that leave the small form.
    #[test]
    fn the_small_forms_edges_answer_as_the_plain_oracle_514() {
        let max127 = {
            let mut v = vec![0xffu8; 16];
            v[15] = 0x7f;
            v
        };
        let min127 = {
            let mut v = vec![0xffu8; 16];
            v[15] = 0xff;
            v
        };
        let two127 = {
            let mut v = vec![0u8; 16];
            v.push(0x80);
            v.push(0);
            v
        };
        let edges: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x01],
            vec![0x81],
            vec![0xff, 0xff, 0xff, 0x7f],
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            vec![0, 0, 0, 0, 0, 0, 0, 0x80, 0x80],
            vec![0, 0, 0, 0, 0, 0, 0, 0x80, 0x00],
            max127.clone(),
            min127.clone(),
            two127.clone(),
            {
                let mut v = two127.clone();
                if let Some(top) = v.last_mut() {
                    *top = 0x80;
                }
                v
            },
        ];
        for a in &edges {
            for b in &edges {
                for op in 0..11u8 {
                    let b = if op == 7 || op == 8 {
                        vec![0x01]
                    } else {
                        b.clone()
                    };
                    let bytes = agree(op, a, &b, true)
                        .unwrap_or_else(|diff| panic!("op {op} {a:02x?} {b:02x?}: {diff}"))
                        .unwrap_or_else(|words| panic!("minimal edges refused: {words}"));
                    let want = oracle(op, &Plain::read(a), &Plain::read(&b))
                        .map_or_else(Vec::new, |p| p.write());
                    assert_eq!(
                        bytes, want,
                        "op {} on {a:02x?} and {b:02x?}",
                        OPS[op as usize]
                    );
                }
            }
        }
    }
}

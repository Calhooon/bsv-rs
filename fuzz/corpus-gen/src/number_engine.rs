//! `fuzz_number_engine`'s seeds (#514, the design's section 3.3): the
//! all-ones operands for the multiply and the square at the transform's
//! threshold and one limb either side, at each transform length the door
//! reaches (a product of 2^10 to 2^12 limbs, under its 4,096-limb cap) and
//! one limb either side, the split above a short longest length, #378's
//! witness beside them, and one all-ones operand beside a random one; and the
//! 32-bit transform's lengths, product and square, its peel, its blocks and
//! its split, through the door's bit for that form; and the divide and
//! remainder (the same bit on the multiply's and the square's codes) at each
//! of its rungs: the basecase, the recursion at its threshold and one limb
//! either side, a block past it, a quotient under the divisor, Newton's
//! threshold one limb short and at it, the top rung past it (the divisor one
//! limb either side, by the divisor's top, over several blocks), and the
//! dividends whose remainder is the largest and that leave none. Each seed
//! is the door's input: the operation and signs, the two lengths in limbs,
//! the two kinds, a seed.
use super::Corpus;
use std::path::Path;

/// The transform's threshold in limbs on a 64-bit target.
const THRESHOLD: u16 = 512;

/// The divide's recursive threshold in limbs on a 64-bit target.
const DIV_RECURSIVE: u16 = 40;

/// Newton's threshold in limbs on a 64-bit target, where a divide whose
/// quotient and divisor both reach it takes the top rung.
const NEWTON: u16 = 4096;

/// One input: the operation, the two lengths, the kinds (the low nibble the
/// left operand's), the seed.
fn input(op: u8, la: u16, lb: u16, kinds: u8, seed: u8) -> Vec<u8> {
    let mut v = vec![op];
    v.extend_from_slice(&la.to_le_bytes());
    v.extend_from_slice(&lb.to_le_bytes());
    v.extend_from_slice(&[kinds, seed]);
    v
}

pub(crate) fn number_engine_corpus(base: &Path) {
    const ALL_ONES: u8 = 0x11;
    let mut corpus = Corpus::new(base, "fuzz_number_engine");
    for d in [-1i32, 0, 1] {
        let t = (i32::from(THRESHOLD) + d) as u16;
        corpus.add(
            &format!("mul-all-ones-threshold{d:+}"),
            &input(0, t, t, ALL_ONES, 1),
        );
        corpus.add(
            &format!("sqr-all-ones-threshold{d:+}"),
            &input(1, t, t, ALL_ONES, 1),
        );
    }
    for log in 10..=12u32 {
        for d in [-1i32, 0, 1] {
            let half = ((1i32 << (log - 1)) + d) as u16;
            corpus.add(
                &format!("mul-all-ones-2^{log}{d:+}"),
                &input(2, half, half, ALL_ONES, 2),
            );
            corpus.add(
                &format!("sqr-all-ones-2^{log}{d:+}"),
                &input(1, half, half, ALL_ONES, 2),
            );
        }
    }
    // the split above a longest length of 2^6, the operands far past it
    corpus.add(
        "split-all-ones",
        &input(3 | (2 << 4), 300, 200, ALL_ONES, 3),
    );
    corpus.add("witness-at-the-threshold", &input(0, 512, 700, 0x22, 4));
    corpus.add("all-ones-beside-random", &input(4, 1024, 600, 0x01, 5));
    corpus.add("unbalanced-blocks", &input(2, 4000, 520, 0x31, 6));
    // the 32-bit transform (bit 7 of the operation), its lengths in this
    // host's limbs: on a 64-bit host two words a limb, so an operand of
    // 2^(log - 2) limbs makes a product of 2^log words. Each length and one
    // limb either side, a random operand beside an all-ones one (the whole
    // product) and two all-ones operands of one length (the square); then
    // a product past a length by less than the peel's limit, one the block
    // form takes, and the split above a short longest length.
    for log in 10..=12u32 {
        for d in [-1i32, 0, 1] {
            let q = ((1i32 << (log - 2)) + d) as u16;
            corpus.add(
                &format!("t32-mul-2^{log}{d:+}"),
                &input(0x82, q, q, 0x10, 7),
            );
            corpus.add(
                &format!("t32-sqr-all-ones-2^{log}{d:+}"),
                &input(0x82, q, q, ALL_ONES, 7),
            );
        }
    }
    corpus.add("t32-peel", &input(0x82, 333, 256, 0x10, 8));
    corpus.add("t32-blocks-balanced", &input(0x82, 333, 333, 0x10, 8));
    corpus.add("t32-blocks", &input(0x82, 4000, 260, 0x31, 9));
    corpus.add("t32-split", &input(0x83 | (2 << 4), 300, 200, ALL_ONES, 10));
    // the divide and remainder (bit 7 on code 0; on code 1 the dividend
    // `x y + |y| - 1`): the recursive threshold and one limb either side in
    // the quotient and the divisor, a block past it, each sign pair, Newton's
    // threshold one limb short of the top rung and at it
    let t = DIV_RECURSIVE;
    for d in [-1i32, 0, 1] {
        let n = (i32::from(t) + d) as u16;
        corpus.add(
            &format!("div-recursive{d:+}"),
            &input(0x80, 2 * t + n, n, ALL_ONES, 11),
        );
        corpus.add(
            &format!("div-full-recursive{d:+}"),
            &input(0x81, n, t, 0x12, 11),
        );
    }
    corpus.add("div-blocks-signs", &input(0x8c, 5 * t + 3, 2 * t, 0x20, 12));
    corpus.add("div-full-signs", &input(0x85, 3 * t, 2 * t + 1, 0x33, 12));
    corpus.add(
        "div-newton-1",
        &input(0x80, 2 * NEWTON - 2, NEWTON, 0x11, 13),
    );
    corpus.add("div-newton", &input(0x80, 2 * NEWTON - 1, NEWTON, 0x11, 13));
    corpus.add("div-full-newton", &input(0x81, NEWTON, NEWTON, 0x10, 14));
    // the basecase, a quotient under the divisor (a step by the divisor's
    // top) and a dividend that leaves no remainder (bit 6 on code 1)
    corpus.add("div-basecase", &input(0x80, 50, 20, 0x00, 7));
    corpus.add("div-by-the-top", &input(0x88, 360, 300, 0x02, 11));
    corpus.add("div-exact", &input(0xc1, 200, 100, 0x12, 15));
    // the top rung: all ones over all ones with the divisor one limb either
    // side of Newton's threshold, a quotient under the divisor, several
    // blocks from one reciprocal, and no remainder (its one correction)
    for d in [-1i32, 1] {
        let n = (i32::from(NEWTON) + d) as u16;
        corpus.add(
            &format!("div-top-rung{d:+}"),
            &input(0x80, 2 * n, n, ALL_ONES, 9),
        );
    }
    corpus.add(
        "div-top-rung-by-the-top",
        &input(0x80, 3 * NEWTON + 1, 2 * NEWTON + 1, 0x10, 12),
    );
    corpus.add(
        "div-top-rung-blocks",
        &input(0x8c, 3 * NEWTON + 1, NEWTON, 0x01, 13),
    );
    corpus.add(
        "div-top-rung-exact",
        &input(0xc1, NEWTON + 3, NEWTON + 1, 0x00, 14),
    );
    corpus.report("fuzz_number_engine");
}

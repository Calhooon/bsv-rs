//! `fuzz_pushdrop_unlock_owned_wallet`'s seeds (#816): the target's layout
//! (byte 0 the mode: bits 0 and 1 the outputs signed, bit 2 `anyone_can_pay`,
//! bit 3 the wallet's own signature, bit 4 the second input; then the bytes
//! the wallet answers as its signature) over the answers the door reads (a
//! DER signature with a low S, with a high S, with an S at or past the order,
//! with a high S beside an R with its top bit set, of one-byte integers) and
//! refuses (no byte, bytes that are no DER, a
//! signature cut short, a byte after the sequence, an R past 32 bytes), each
//! under two modes, and the wallet's own signature under six.
use super::Corpus;
use std::path::Path;

/// A DER signature of the two integers, each given as its content bytes.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = vec![0x02, r.len() as u8];
    body.extend_from_slice(r);
    body.extend_from_slice(&[0x02, s.len() as u8]);
    body.extend_from_slice(s);
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

fn seed(mode: u8, answer: &[u8]) -> Vec<u8> {
    let mut out = vec![mode];
    out.extend_from_slice(answer);
    out
}

pub(crate) fn pushdrop_unlock_owned_wallet_corpus(base: &Path) {
    let mut corpus = Corpus::new(base, "fuzz_pushdrop_unlock_owned_wallet");
    // The wallet's own signature (bit 3): all, none, single; `anyone_can_pay`;
    // the second input.
    for (name, mode) in [
        ("honest-all", 0b0_1000),
        ("honest-none", 0b0_1001),
        ("honest-single", 0b0_1010),
        ("honest-all-anyone-can-pay", 0b0_1100),
        ("honest-all-second-input", 0b1_1000),
        ("honest-single-anyone-can-pay-second-input", 0b1_1110),
    ] {
        corpus.add(name, &[mode]);
    }
    let low = der(&[0x11; 32], &[0x22; 32]);
    // An S in the upper half of the order, its sign byte ahead of it.
    let mut high_s = vec![0x00];
    high_s.extend_from_slice(&[0xee; 32]);
    let high = der(&[0x11; 32], &high_s);
    // An S at or past the order, not a field scalar: the low-S writer leaves it,
    // so both integers keep a sign byte and the pushed script is a byte past the
    // door's estimate.
    let mut out_of_range_s = vec![0x00];
    out_of_range_s.extend_from_slice(&[0xff; 32]);
    let out_of_range = der(&[0xff; 32], &out_of_range_s);
    // A high S beside an R with its top bit set: written low, inside the
    // estimate; pushed as answered it would be a byte past it.
    let mut high_r = vec![0x00];
    high_r.extend_from_slice(&[0x91; 32]);
    let high_r_high_s = der(&high_r, &high_s);
    let short = der(&[0x01], &[0x01]);
    let mut trailing = low.clone();
    trailing.push(0x00);
    let cut = &low[..low.len() - 1];
    let long_r = der(&[0x11; 34], &[0x22; 32]);
    for (name, answer) in [
        ("answer-low-s", low.as_slice()),
        ("answer-high-s", high.as_slice()),
        ("answer-out-of-range-s", out_of_range.as_slice()),
        ("answer-high-r-high-s", high_r_high_s.as_slice()),
        ("answer-one-byte-integers", short.as_slice()),
        ("answer-empty", &[][..]),
        ("answer-not-der", b"zz".as_slice()),
        ("answer-cut-short", cut),
        ("answer-trailing-byte", trailing.as_slice()),
        ("answer-r-past-32-bytes", long_r.as_slice()),
    ] {
        corpus.add(&format!("{name}-all"), &seed(0b0_0000, answer));
        corpus.add(
            &format!("{name}-single-anyone-can-pay-second-input"),
            &seed(0b1_0110, answer),
        );
    }
    corpus.report("fuzz_pushdrop_unlock_owned_wallet");
}

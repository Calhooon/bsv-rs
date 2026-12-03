//! `fuzz_pushdrop_lock_with_wallet`'s seeds (#816): the target's layout (byte
//! 0 the mode: bit 0 the signature asked, bit 1 `for_self`, bit 2 locked
//! after the fields, bit 3 the wallet's own key; then the key text) over the
//! key texts the door reads (compressed, uncompressed, hybrid, odd-length)
//! and refuses (not hex, empty, a `05` tag), each at both positions.
use super::Corpus;
use bsv_rs::primitives::PrivateKey;
use std::path::Path;

fn seed(mode: u8, text: &str) -> Vec<u8> {
    let mut out = vec![mode];
    out.extend_from_slice(text.as_bytes());
    out
}

pub(crate) fn pushdrop_lock_with_wallet_corpus(base: &Path) {
    let mut corpus = Corpus::new(base, "fuzz_pushdrop_lock_with_wallet");
    let key = PrivateKey::from_bytes(&[9u8; 32]).unwrap().public_key();
    let compressed = key.to_hex();
    let uncompressed = key.to_hex_uncompressed();
    let x = &compressed[2..];
    let parity = if compressed.starts_with("02") {
        "06"
    } else {
        "07"
    };
    let hybrid = format!("{parity}{}", &uncompressed[2..]);
    let odd = format!("{}{x}", &compressed[1..2]);
    corpus.add("honest-before", &[0b1001]);
    corpus.add("honest-after", &[0b1101]);
    corpus.add("honest-no-signature", &[0b1000]);
    corpus.add("honest-for-self", &[0b1011]);
    for (name, text) in [
        ("compressed", compressed.as_str()),
        ("uncompressed", uncompressed.as_str()),
        ("hybrid", hybrid.as_str()),
        ("odd-length", odd.as_str()),
        ("not-hex", "zz"),
        ("empty", ""),
        ("tag-05", &format!("05{x}")),
    ] {
        corpus.add(&format!("key-{name}-before"), &seed(0b0001, text));
        corpus.add(&format!("key-{name}-after"), &seed(0b0101, text));
    }
    corpus.add("key-compressed-no-signature", &seed(0b0000, &compressed));
    corpus.report("fuzz_pushdrop_lock_with_wallet");
}

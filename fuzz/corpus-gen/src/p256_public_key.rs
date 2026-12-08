//! `fuzz_p256_public_key`'s seeds: the compressed and the uncompressed form of
//! three keys this crate derives from fixed scalars, one negated point, and the
//! forms the reader refuses (the tags `00`, `05`, `06` and `07`, an
//! uncompressed y off the curve, a coordinate at the field prime, a key one
//! byte short and one byte long).
use super::Corpus;
use bsv_rs::primitives::p256::P256PrivateKey;
use std::path::Path;

/// The P-256 field prime.
const P: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

pub(crate) fn p256_public_key_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_p256_public_key");
    let mut held = None;
    for scalar in [1u8, 2, 0x7f] {
        let mut bytes = [0u8; 32];
        bytes[31] = scalar;
        let key = P256PrivateKey::from_bytes(&bytes).unwrap().public_key();
        seeds.add(&format!("compressed-{scalar}"), &key.to_compressed());
        seeds.add(&format!("uncompressed-{scalar}"), &key.to_uncompressed());
        held.get_or_insert(key);
    }
    let key = held.unwrap();
    let compressed = key.to_compressed();
    let uncompressed = key.to_uncompressed();
    // The other parity of the same x: the negated point, a key.
    let mut negated = compressed;
    negated[0] ^= 1;
    seeds.add("compressed-negated", &negated);
    for tag in [0x00u8, 0x05, 0x06, 0x07] {
        let mut short = compressed;
        short[0] = tag;
        seeds.add(&format!("tag-{tag:02x}-33"), &short);
        let mut long = uncompressed;
        long[0] = tag;
        seeds.add(&format!("tag-{tag:02x}-65"), &long);
    }
    seeds.add("infinity", &[0x00]);
    // The last bit of y flipped: a pair off the curve.
    let mut off = uncompressed;
    off[64] ^= 1;
    seeds.add("uncompressed-off-curve", &off);
    let mut at_prime = vec![0x02];
    at_prime.extend_from_slice(&P);
    seeds.add("compressed-x-at-prime", &at_prime);
    let mut wide_at_prime = vec![0x04];
    wide_at_prime.extend_from_slice(&key.x());
    wide_at_prime.extend_from_slice(&P);
    seeds.add("uncompressed-y-at-prime", &wide_at_prime);
    seeds.add("compressed-short", &compressed[..32]);
    let mut long = compressed.to_vec();
    long.push(0);
    seeds.add("compressed-long", &long);
    seeds.add("uncompressed-short", &uncompressed[..64]);
    seeds.report("fuzz_p256_public_key");
}

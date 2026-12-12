//! `is_canonical_der_signature` against a plain oracle on generated shapes.
//!
//! The oracle is the check as it was written before the reader took its bytes
//! through `get` and slice patterns: direct indexing, BIP-66's strict DER rules
//! and each scalar in `1..n`, with its own copy of the group order. It shares
//! no code with the function under test, so a rewrite that moves an answer on
//! any shape below fails here.
#![cfg(test)]

use super::is_canonical_der_signature;
use crate::primitives::{sha256, PrivateKey};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// The group order n of secp256k1, big-endian.
const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

fn order() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&ORDER_HEX[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The check written by direct indexing, as it stood before the rewrite.
fn oracle(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || bytes.len() > 72 || bytes[0] != 0x30 {
        return false;
    }
    if usize::from(bytes[1]) != bytes.len() - 2 {
        return false;
    }
    let mut offset = 2;
    for _ in 0..2 {
        if offset >= bytes.len() || bytes[offset] != 0x02 {
            return false;
        }
        if offset + 1 >= bytes.len() {
            return false;
        }
        let length = usize::from(bytes[offset + 1]);
        offset += 2;
        if !(1..=33).contains(&length) || offset + length > bytes.len() {
            return false;
        }
        let scalar = &bytes[offset..offset + length];
        if scalar[0] & 0x80 != 0 || (length > 1 && scalar[0] == 0 && scalar[1] & 0x80 == 0) {
            return false;
        }
        if !oracle_in_range(scalar) {
            return false;
        }
        offset += length;
    }
    offset == bytes.len()
}

fn oracle_in_range(scalar: &[u8]) -> bool {
    let mut leading = 0;
    while leading < scalar.len() && scalar[leading] == 0 {
        leading += 1;
    }
    if leading == scalar.len() {
        return false;
    }
    let digits = &scalar[leading..];
    if digits.len() > 32 {
        return false;
    }
    let mut padded = [0u8; 32];
    padded[32 - digits.len()..].copy_from_slice(digits);
    padded < order()
}

/// A DER integer's body for a magnitude: the minimal bytes, padded by a zero
/// byte when the high bit is set.
fn integer_body(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or_else(|| magnitude.len().saturating_sub(1));
    let mut body = magnitude[start..].to_vec();
    if body.is_empty() {
        body.push(0);
    }
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    body
}

fn frame(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30, 0];
    for body in [r, s] {
        out.push(0x02);
        out.push(u8::try_from(body.len()).unwrap());
        out.extend_from_slice(body);
    }
    out[1] = u8::try_from(out.len() - 2).unwrap_or(0xff);
    out
}

/// One scalar body of a shape the generator picks: a minimal integer, the
/// order and its neighbours, zero, an unneeded pad, a negative one, or raw
/// bytes of a length from 0 to 34.
fn scalar_body(rng: &mut StdRng) -> Vec<u8> {
    let n = order();
    match rng.random_range(0..10u8) {
        0 => integer_body(&n),
        1 => {
            let mut m = n;
            m[31] -= 1;
            integer_body(&m)
        }
        2 => {
            let mut m = n;
            m[31] += 1;
            integer_body(&m)
        }
        3 => vec![0],
        4 => {
            let mut body = integer_body(&[rng.random_range(1..0x80u8)]);
            body.insert(0, 0);
            body
        }
        5 => vec![rng.random_range(0x80..=0xffu8), rng.random()],
        6 => {
            let len = rng.random_range(0..=34usize);
            (0..len).map(|_| rng.random()).collect()
        }
        _ => {
            let len = rng.random_range(1..=32usize);
            let magnitude: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            integer_body(&magnitude)
        }
    }
}

/// The frame after one edit the generator picks, or as built.
fn edited(rng: &mut StdRng, mut bytes: Vec<u8>) -> Vec<u8> {
    match rng.random_range(0..8u8) {
        0 if !bytes.is_empty() => {
            let cut = rng.random_range(0..bytes.len());
            bytes.truncate(cut);
        }
        1 => bytes.push(rng.random()),
        2 if bytes.len() > 1 => {
            bytes[1] = bytes[1].wrapping_add(if rng.random() { 1 } else { 0xff });
        }
        3 if !bytes.is_empty() => {
            let at = rng.random_range(0..bytes.len());
            bytes[at] = rng.random();
        }
        4 if bytes.len() > 3 => {
            bytes[3] = bytes[3].wrapping_add(if rng.random() { 1 } else { 0xff });
        }
        _ => {}
    }
    bytes
}

#[test]
fn canonical_der_agrees_with_a_plain_oracle_on_generated_shapes() {
    let mut rng = StdRng::seed_from_u64(0x1335_0de7);
    let (mut accepted, mut refused) = (0u32, 0u32);
    let mut check = |bytes: &[u8]| {
        let answer = is_canonical_der_signature(bytes);
        assert_eq!(answer, oracle(bytes), "bytes {bytes:02x?}");
        if answer {
            accepted += 1;
        } else {
            refused += 1;
        }
    };

    // Every length from 0 to 80 of raw bytes, and of a frame's prefix.
    for len in 0..=80usize {
        for _ in 0..50 {
            let raw: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            check(&raw);
        }
    }

    // The crate's own signer's frames, each cut at every byte.
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    for i in 0..64u32 {
        let der = key.sign(&sha256(&i.to_le_bytes())).unwrap().to_der();
        check(&der);
        for cut in 0..der.len() {
            check(&der[..cut]);
        }
        let mut longer = der.clone();
        longer.push(0);
        check(&longer);
    }

    // Generated frames of every shape, edited or not.
    for _ in 0..200_000 {
        let r = scalar_body(&mut rng);
        let s = scalar_body(&mut rng);
        let bytes = edited(&mut rng, frame(&r, &s));
        check(&bytes);
    }

    assert!(accepted >= 20_000, "accepted {accepted}");
    assert!(refused >= 20_000, "refused {refused}");
}

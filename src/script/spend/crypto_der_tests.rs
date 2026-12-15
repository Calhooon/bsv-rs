#![cfg(test)]

//! The four integer checks of the BIP 66 check (`der_integers_are_minimal`),
//! each pinned by a signature whose frame passes and whose one integer breaks
//! that check alone: removing any one of the four answers `true` for its
//! shape. Each signature is `30 len 02 rlen R 02 slen S`, then its hash type.

use super::{der_integers_are_minimal, is_valid_signature_encoding};

/// R = 1 and S = 1, each one byte, hash type 1: a frame and integers the
/// check accepts.
const CANONICAL: [u8; 9] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];

#[test]
fn the_canonical_shape_is_accepted_1323() {
    assert!(is_valid_signature_encoding(&CANONICAL));
}

#[test]
fn a_negative_r_is_refused_1323() {
    let mut sig = CANONICAL;
    sig[4] = 0x81;
    assert!(!is_valid_signature_encoding(&sig), "R's high bit set");
}

#[test]
fn an_excessively_padded_r_is_refused_1323() {
    let sig = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01, 0x01];
    assert!(!is_valid_signature_encoding(&sig), "R = 00 01");
}

#[test]
fn a_negative_s_is_refused_1323() {
    let mut sig = CANONICAL;
    sig[7] = 0x81;
    assert!(!is_valid_signature_encoding(&sig), "S's high bit set");
}

#[test]
fn an_excessively_padded_s_is_refused_1323() {
    let sig = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x00, 0x01, 0x01];
    assert!(!is_valid_signature_encoding(&sig), "S = 00 01");
}

#[test]
fn a_zero_byte_before_a_high_bit_is_no_padding_1323() {
    // R = 00 81 and S = 00 81: the zero byte is needed, the integers positive.
    let sig = [
        0x30, 0x08, 0x02, 0x02, 0x00, 0x81, 0x02, 0x02, 0x00, 0x81, 0x01,
    ];
    assert!(is_valid_signature_encoding(&sig));
}

#[test]
fn an_empty_integer_is_refused_1335() {
    // The frame check refuses a zero R or S length before this helper runs,
    // so only this door hands it an empty integer: R empty, then S empty.
    assert!(!der_integers_are_minimal(&CANONICAL, 0, 4, 1), "R empty");
    assert!(!der_integers_are_minimal(&CANONICAL, 1, 5, 0), "S empty");
}

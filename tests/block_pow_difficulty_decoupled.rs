//! Integration pins for the separation of proof-of-work and chain difficulty:
//! `check_proof_of_work` validates a hash against the header's own compact
//! `bits` and network `pow_limit`, decoupled from whether `bits` matches the
//! chain difficulty computed by `next_work_required`.
#![cfg(feature = "block")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bsv_rs::block::{
    check_proof_of_work, next_work_required, BlockHeader, ChainParams, HeaderLink, PowError,
    POW_LIMIT_MAIN, POW_LIMIT_REGTEST,
};

#[test]
fn check_proof_of_work_uses_header_bits_not_chain_difficulty() {
    // A header with regtest-easy bits (0x207fffff) whose double-SHA256 hash
    // satisfies its own bits while failing mainnet's 0x1d00ffff target.
    let easy_bits = POW_LIMIT_REGTEST.to_compact();
    let hard_bits = POW_LIMIT_MAIN.to_compact();
    let mut header = BlockHeader {
        version: 1,
        prev_hash: [0u8; 32],
        merkle_root: [0x11u8; 32],
        time: 1_700_000_000,
        bits: easy_bits,
        nonce: 0,
    };

    // Find a small nonce whose hash satisfies easy_bits but fails hard_bits.
    let mut found = None;
    for nonce in 0u32..10_000 {
        header.nonce = nonce;
        let hash = header.hash();
        if check_proof_of_work(&hash, easy_bits, &POW_LIMIT_REGTEST).is_ok()
            && matches!(
                check_proof_of_work(&hash, hard_bits, &POW_LIMIT_REGTEST),
                Err(PowError::HighHash { bits }) if bits == hard_bits
            )
        {
            found = Some(hash);
            break;
        }
    }
    let hash = found.expect("a nonce satisfies regtest bits without meeting mainnet bits");

    // check_proof_of_work accepts the header against its own bits and limit.
    assert!(check_proof_of_work(&hash, header.bits, &POW_LIMIT_REGTEST).is_ok());

    // Meanwhile, next_work_required on a mainnet-difficulty tip demands
    // hard_bits, which differs from header.bits; callers compare the two.
    let params = ChainParams::regtest();
    let chain = [HeaderLink {
        height: 10,
        time: 1_699_999_400,
        bits: hard_bits,
    }];
    let required_bits = next_work_required(&params, &chain[..], 10, header.time)
        .expect("regtest keeps parent bits");
    assert_eq!(required_bits, hard_bits);
    assert_ne!(required_bits, header.bits);

    // Checking the same hash against the chain-required bits refuses HighHash.
    assert_eq!(
        check_proof_of_work(&hash, required_bits, &POW_LIMIT_REGTEST),
        Err(PowError::HighHash {
            bits: required_bits
        })
    );
}

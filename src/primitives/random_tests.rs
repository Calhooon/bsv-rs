//! The random source's unit tests: the digit's rejection over every byte, its
//! spread over real draws, and the forms of a draw.
#![cfg(test)]

use super::seam::refuse_after;
#[cfg(feature = "messages")]
use super::try_bytes32;
#[cfg(feature = "transaction")]
use super::{digit_from, try_digit_1_to_9, DIGIT_BOUND};
use super::{fill_or_panic, try_fill, SOURCE_FAILED};

#[cfg(feature = "transaction")]
#[test]
fn every_byte_below_the_bound_maps_onto_each_digit_equally_and_the_rest_is_drawn_again() {
    // Each of the 256 bytes once, then a byte below the bound for each rejected one.
    let mut counts = [0u32; 10];
    for first in 0..=255u8 {
        let mut feed = [first, 0].into_iter();
        let digit = digit_from(|b: &mut [u8]| {
            b[0] = feed.next().unwrap_or(0);
            Ok::<(), ()>(())
        })
        .unwrap();
        if first < DIGIT_BOUND {
            assert_eq!(digit, first % 9 + 1);
            counts[usize::from(digit)] += 1;
        } else {
            // the byte 0 that follows a rejected byte gives 1
            assert_eq!(digit, 1);
        }
    }
    assert_eq!(counts[0], 0);
    assert!(counts[1..].iter().all(|&c| c == 28), "{counts:?}");
}

#[cfg(feature = "transaction")]
#[test]
fn a_failed_draw_inside_the_digit_is_its_error() {
    let mut calls = 0;
    let answer = digit_from(|b: &mut [u8]| {
        calls += 1;
        if calls == 1 {
            b[0] = 255; // rejected, so a second byte is drawn
            Ok(())
        } else {
            Err("refused")
        }
    });
    assert_eq!(answer, Err("refused"));
    assert_eq!(calls, 2);
}

#[cfg(feature = "transaction")]
#[test]
fn the_digit_is_uniform_over_one_to_nine_on_the_platform_source() {
    // 90,000 draws, 10,000 expected per digit; the standard deviation of one
    // count is sqrt(90000 * 1/9 * 8/9), about 94.3, so a bound of 600 is more
    // than six of them on each side.
    const DRAWS: u32 = 90_000;
    const BOUND: u32 = 600;
    let mut counts = [0u32; 10];
    for _ in 0..DRAWS {
        let d = try_digit_1_to_9().unwrap();
        assert!((1..=9).contains(&d));
        counts[usize::from(d)] += 1;
    }
    for (digit, &c) in counts.iter().enumerate().skip(1) {
        assert!(
            c.abs_diff(DRAWS / 9) <= BOUND,
            "digit {digit} drawn {c} times of {DRAWS}: {counts:?}"
        );
    }
}

#[test]
fn every_form_of_a_draw_fills_its_bytes() {
    let mut a = [0u8; 64];
    let mut b = [0u8; 64];
    try_fill(&mut a).unwrap();
    fill_or_panic(&mut b, "a test's draw");
    assert_ne!(a, [0u8; 64]);
    assert_ne!(b, [0u8; 64]);
    assert_ne!(a, b);
    #[cfg(feature = "messages")]
    assert_ne!(try_bytes32().unwrap(), try_bytes32().unwrap());
    let mut empty: [u8; 0] = [];
    try_fill(&mut empty).unwrap();
}

#[test]
fn a_failed_draw_reads_as_a_crypto_error_in_the_one_message() {
    assert_eq!(SOURCE_FAILED, "the platform random source failed");
    match super::failed(getrandom::Error::UNSUPPORTED) {
        crate::Error::CryptoError(text) => assert!(text.starts_with(SOURCE_FAILED), "{text}"),
        other => panic!("{other:?}"),
    }
}

/// The text a `CryptoError` carries, or the test fails naming what came.
fn crypto_text<T: std::fmt::Debug>(answer: crate::Result<T>) -> String {
    match answer {
        Err(crate::Error::CryptoError(text)) => text,
        other => panic!("a CryptoError was expected: {other:?}"),
    }
}

/// The message of a panic `f` raises, or the test fails.
fn panic_text(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let payload = std::panic::catch_unwind(f).expect_err("a panic was expected");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
        .unwrap_or_default()
}

#[test]
fn the_seam_refuses_after_its_count_and_ends_with_its_guard() {
    let mut b = [0u8; 4];
    {
        let _refused = refuse_after(1);
        try_fill(&mut b).unwrap();
        assert!(try_fill(&mut b).is_err());
        assert!(try_fill(&mut b).is_err());
    }
    try_fill(&mut b).unwrap();
}

#[test]
fn a_private_key_drawn_fallibly_answers_a_failed_draw_as_its_error() {
    let _refused = refuse_after(0);
    let text = crypto_text(super::try_key_by_rejection(|bytes| Some(bytes.to_vec())));
    assert!(text.starts_with(SOURCE_FAILED), "{text}");
}

#[test]
fn the_panicking_doors_panic_in_the_words_they_panicked_in_before() {
    let key = panic_text(|| {
        let _refused = refuse_after(0);
        let _ = crate::primitives::PrivateKey::random();
    });
    assert!(key.starts_with("Error: "), "{key}");
    let p256 = panic_text(|| {
        let _refused = refuse_after(0);
        let _ = crate::primitives::p256::P256PrivateKey::random();
    });
    assert!(p256.starts_with("Error: "), "{p256}");
    let symmetric = panic_text(|| {
        let _refused = refuse_after(0);
        let _ = crate::primitives::SymmetricKey::random();
    });
    assert!(
        symmetric.starts_with("Failed to generate random bytes: "),
        "{symmetric}"
    );
}

#[test]
fn the_iv_draw_answers_in_the_words_it_answered_in_before() {
    let key = crate::primitives::SymmetricKey::from_bytes(&[7u8; 32]).unwrap();
    let _refused = refuse_after(0);
    let text = crypto_text(key.encrypt(b"plain"));
    assert!(text.starts_with("Failed to generate IV: "), "{text}");
}

#[cfg(feature = "compat")]
#[test]
fn the_entropy_and_seed_draws_answer_in_the_words_they_answered_in_before() {
    let _refused = refuse_after(0);
    let text = crypto_text(crate::compat::bip39::Mnemonic::new(
        crate::compat::bip39::WordCount::Words12,
    ));
    assert!(text.starts_with("failed to generate entropy: "), "{text}");
    let text = crypto_text(crate::compat::bip32::generate_hd_key(
        32,
        crate::compat::bip32::Network::Mainnet,
    ));
    assert!(
        text.starts_with("Failed to generate random seed: "),
        "{text}"
    );
}

#[test]
fn a_shamir_split_whose_coefficient_draw_fails_answers_the_error() {
    let key = crate::primitives::PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    let _refused = refuse_after(0);
    let text = crypto_text(crate::primitives::bsv::shamir::split_private_key(
        &key, 3, 5,
    ));
    assert!(text.starts_with(SOURCE_FAILED), "{text}");
}

#[test]
fn a_shamir_split_whose_coordinate_draw_fails_answers_the_source_not_exhaustion() {
    let key = crate::primitives::PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    // threshold 2: one coefficient, the seed, then the coordinates' draws
    let _refused = refuse_after(2);
    let text = crypto_text(crate::primitives::bsv::shamir::split_private_key(
        &key, 2, 3,
    ));
    assert!(text.starts_with(SOURCE_FAILED), "{text}");
}

#[test]
fn a_schnorr_proof_whose_nonce_draw_fails_answers_the_error() {
    use crate::primitives::bsv::schnorr::Schnorr;
    let a = crate::primitives::PrivateKey::from_bytes(&[3u8; 32]).unwrap();
    let b = crate::primitives::PrivateKey::from_bytes(&[4u8; 32]).unwrap();
    let big_s = b.public_key().mul_scalar(&a.to_bytes()).unwrap();
    let _refused = refuse_after(0);
    let text = crypto_text(Schnorr::generate_proof(
        &a,
        &a.public_key(),
        &b.public_key(),
        &big_s,
    ));
    assert!(text.starts_with(SOURCE_FAILED), "{text}");
}

#[cfg(feature = "auth")]
#[test]
fn certificate_fields_whose_key_draw_fails_answer_the_error() {
    use crate::auth::certificates::MasterCertificate;
    let wallet = crate::wallet::ProtoWallet::new(Some(
        crate::primitives::PrivateKey::from_bytes(&[5u8; 32]).unwrap(),
    ));
    let subject = crate::primitives::PrivateKey::from_bytes(&[6u8; 32])
        .unwrap()
        .public_key();
    let _refused = refuse_after(0);
    let answer = futures::executor::block_on(MasterCertificate::create_certificate_fields(
        &wallet,
        &subject,
        [("name".to_string(), "Alice".to_string())],
        None,
        None,
        None,
    ));
    let text = crypto_text(answer);
    assert!(text.starts_with(SOURCE_FAILED), "{text}");
}

#[cfg(feature = "transaction")]
#[test]
fn a_random_change_whose_second_digit_fails_leaves_every_output_unwritten() {
    use crate::script::LockingScript;
    use crate::transaction::{
        ChangeDistribution, Transaction, TransactionInput, TransactionOutput,
    };
    let script = || LockingScript::from_hex("51").unwrap();
    let mut source = Transaction::new();
    source
        .add_output(TransactionOutput::new(100_000, script()))
        .unwrap();
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::with_source_transaction(source, 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1_000, script()))
        .unwrap();
    for _ in 0..4 {
        tx.add_output(TransactionOutput::new_change(script()))
            .unwrap();
    }
    let before: Vec<Option<u64>> = tx.outputs().iter().map(|o| o.satoshis).collect();
    let answer = {
        let _refused = refuse_after(1);
        futures::executor::block_on(tx.fee(Some(100), ChangeDistribution::Random))
    };
    let text = crypto_text(answer);
    assert!(text.starts_with(SOURCE_FAILED), "{text}");
    let after: Vec<Option<u64>> = tx.outputs().iter().map(|o| o.satoshis).collect();
    assert_eq!(before, after);
}

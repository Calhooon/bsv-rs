//! The refusals of the BRC-78 and BRC-77 message readers and of the nonce
//! readers, each held in its whole words at its edge (#1335). These readers
//! take their fixed fields by fixed-width patterns since the indexing lint is
//! denied in their files; the edges below are the lengths where a pattern
//! takes over from a length check, so a refusal that moved in its words, its
//! length or its order is red here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.
#![cfg(feature = "auth")]

use bsv_rs::auth::utils::get_nonce_random;
use bsv_rs::auth::verify_nonce;
use bsv_rs::messages::{decrypt, encrypt, sign, verify};
use bsv_rs::primitives::{to_base64, PrivateKey};
use bsv_rs::wallet::ProtoWallet;
use bsv_rs::Error;

fn key(byte: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[byte; 32]).unwrap()
}

#[test]
fn an_encrypted_message_one_byte_short_is_refused_in_its_words_then_the_version_is_read() {
    let recipient = key(2);
    let message = encrypt(b"", &key(1), &recipient.public_key()).unwrap();
    assert_eq!(
        message.len(),
        150,
        "the shortest message, an empty plaintext"
    );
    assert_eq!(decrypt(&message, &recipient).unwrap(), b"");

    for len in [0, 4, 70, 149] {
        match decrypt(&message[..len], &recipient) {
            Err(Error::MessageError(words)) => assert_eq!(
                words,
                format!("message too short: expected at least 150 bytes, got {len} bytes")
            ),
            other => panic!("{len} bytes: expected the length refusal, got {other:?}"),
        }
    }

    // At 150 bytes the length passes and the version is the first field judged.
    let mut wrong_version = message;
    wrong_version[0] ^= 0xff;
    assert!(matches!(
        decrypt(&wrong_version, &recipient),
        Err(Error::MessageVersionMismatch { .. })
    ));
}

#[test]
fn a_named_signature_read_without_its_key_names_the_whole_recipient_key() {
    let recipient = key(3);
    let signature = sign(b"m", &key(1), Some(&recipient.public_key())).unwrap();
    match verify(b"m", &signature, None) {
        Err(Error::MessageError(words)) => assert_eq!(
            words,
            format!(
                "this signature can only be verified with knowledge of a specific private key. The associated public key is: {}",
                hex::encode(recipient.public_key().to_compressed())
            )
        ),
        other => panic!("expected the missing key refusal, got {other:?}"),
    }
}

#[test]
fn a_nonce_of_any_length_but_forty_eight_bytes_is_refused_in_its_words() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let wallet = ProtoWallet::new(Some(key(4)));
    for len in [0, 16, 47, 49, 64] {
        let nonce = to_base64(&vec![7u8; len]);
        match runtime.block_on(verify_nonce(&nonce, &wallet, None, None)) {
            Err(Error::InvalidNonce(words)) => assert_eq!(
                words,
                format!("Nonce size invalid: expected 48 bytes, got {len}")
            ),
            other => panic!("{len} bytes: expected the size refusal, got {other:?}"),
        }
    }
    // Forty-eight bytes pass the size check and are judged by their tag.
    let nonce = to_base64(&[7u8; 48]);
    assert!(!runtime
        .block_on(verify_nonce(&nonce, &wallet, None, None))
        .unwrap());
}

#[test]
fn a_nonce_shorter_than_its_random_part_is_refused_and_one_of_sixteen_is_its_own_random() {
    for len in [0, 1, 15] {
        let nonce = to_base64(&vec![9u8; len]);
        match get_nonce_random(&nonce) {
            Err(Error::InvalidNonce(words)) => assert_eq!(
                words,
                format!("Nonce too short: expected at least 16 bytes, got {len}")
            ),
            other => panic!("{len} bytes: expected the length refusal, got {other:?}"),
        }
    }
    let bytes: Vec<u8> = (0..48).collect();
    assert_eq!(
        get_nonce_random(&to_base64(&bytes[..16])).unwrap(),
        &bytes[..16]
    );
    assert_eq!(get_nonce_random(&to_base64(&bytes)).unwrap(), &bytes[..16]);
}

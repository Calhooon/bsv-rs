//! #1069: `messages::sign_with_wallet`, the reference's `signWithWallet`
//! (`ts-stack@57c5f13` `packages/sdk/src/messages/SignedMessage.ts:74-121`),
//! through the public door: a wallet's BRC-77 signature reads with `verify`
//! as a key-signed one does, names the wallet's identity key as its signer,
//! and is `sign_with`'s bytes for the same key and key ID (the wallet derives
//! the key `sign` derives). The recorded reference bytes and calls are the unit
//! module `src/messages/signed_wallet_1069_tests.rs`.
#![cfg(feature = "messages")]

use std::sync::Arc;

use bsv_rs::messages::{sign_with, sign_with_wallet, verify};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::wallet::{ProtoWallet, WalletInterface};

fn scalar(n: u8) -> PrivateKey {
    let mut s = [0u8; 32];
    s[31] = n;
    PrivateKey::from_bytes(&s).unwrap()
}

fn key_id_of(signed: &[u8], anyone: bool) -> [u8; 32] {
    let at = if anyone { 38 } else { 70 };
    signed[at..at + 32].try_into().unwrap()
}

#[tokio::test]
async fn a_wallet_signature_for_anyone_is_the_bytes_of_sign_with_and_verifies_1069() {
    let sender = scalar(15);
    let wallet = ProtoWallet::new(Some(sender.clone()));
    let message = [1u8, 2, 4, 8, 16, 32];
    let signed = sign_with_wallet(&message, &wallet, None, None)
        .await
        .unwrap();
    assert_eq!(&signed[..4], &[0x42, 0x42, 0x33, 0x01]);
    assert_eq!(&signed[4..37], &sender.public_key().to_compressed()[..]);
    assert_eq!(signed[37], 0);
    assert!(verify(&message, &signed, None).unwrap());
    assert!(!verify(&[1, 2, 4, 8, 16, 32, 0], &signed, None).unwrap());
    assert_eq!(
        signed,
        sign_with(&message, &sender, None, key_id_of(&signed, true)).unwrap()
    );
}

#[tokio::test]
async fn a_wallet_signature_for_a_named_verifier_is_the_bytes_of_sign_with_1069() {
    let sender = scalar(15);
    let recipient = scalar(21);
    let wallet = ProtoWallet::new(Some(sender.clone()));
    let message = b"BRC-77 through a wallet";
    let signed = sign_with_wallet(
        message,
        &wallet,
        Some(&recipient.public_key()),
        Some("app.example"),
    )
    .await
    .unwrap();
    assert!(verify(message, &signed, Some(&recipient)).unwrap());
    assert!(verify(message, &signed, None).is_err());
    assert!(verify(message, &signed, Some(&scalar(22))).is_err());
    assert_eq!(
        signed,
        sign_with(
            message,
            &sender,
            Some(&recipient.public_key()),
            key_id_of(&signed, false)
        )
        .unwrap()
    );
}

#[tokio::test]
async fn the_door_takes_a_shared_wallet_object_and_its_future_is_send_1069() {
    let wallet: Arc<dyn WalletInterface> = Arc::new(ProtoWallet::new(Some(scalar(9))));
    let task = {
        let wallet = Arc::clone(&wallet);
        tokio::spawn(async move { sign_with_wallet(b"sent", wallet.as_ref(), None, None).await })
    };
    let signed = task.await.unwrap().unwrap();
    assert!(verify(b"sent", &signed, None).unwrap());
}

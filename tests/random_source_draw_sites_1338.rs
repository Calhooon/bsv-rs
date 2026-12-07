//! Every public door that draws from the library's one random source, drawn twice (#1338).
//!
//! The library reads its randomness through one crate-private module (`primitives::random`,
//! `getrandom` 0.4), which `tests/arch_one_random_source.rs` holds by the text. This file holds
//! the run: each door that draws is called twice on the platform's source and its two draws
//! differ (a draw replaced by a constant, or a source that answers the same bytes, fails here),
//! and each draw's output is still what its door promises (a key that signs, a ciphertext that
//! decrypts, shares that recover, a nonce that verifies, a proof that verifies). The random
//! change digits are drawn twice by `transaction_fee_random_change_868.rs`. The peer's three
//! message nonces, the authenticated request's id and the contacts manager's key id are drawn
//! by doors whose suites run them through a peer or a wallet basket
//! (`auth_peer_e2e_tests.rs`, `auth_fetch_423*.rs`, the contacts suites); they go through the
//! same module.

#![cfg(feature = "full")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::auth::utils::{create_nonce, verify_nonce};
use bsv_rs::auth::MasterCertificate;
use bsv_rs::compat::{generate_hd_key, Mnemonic, Network, WordCount};
use bsv_rs::primitives::bsv::schnorr::Schnorr;
use bsv_rs::primitives::bsv::shamir::{split_private_key, KeyShares};
use bsv_rs::primitives::from_base64;
use bsv_rs::primitives::p256::P256PrivateKey;
use bsv_rs::primitives::{sha256, PrivateKey, SymmetricKey};
use bsv_rs::wallet::{
    Counterparty, DecryptArgs, ProtoWallet, Protocol, SecurityLevel, WalletInterface,
};
use indexmap::IndexMap;
use std::hash::BuildHasher;

#[test]
fn key_generation_draws_a_fresh_key_that_signs_1338() {
    let (a, b) = (PrivateKey::random(), PrivateKey::random());
    assert_ne!(a.to_bytes(), b.to_bytes());
    let digest = sha256(b"draw");
    assert!(a.public_key().verify(&digest, &a.sign(&digest).unwrap()));

    let (p, q) = (P256PrivateKey::random(), P256PrivateKey::random());
    assert_ne!(p.to_bytes(), q.to_bytes());
    assert!(p.public_key().verify(b"draw", &p.sign(b"draw")));
}

#[test]
fn the_symmetric_key_and_its_iv_are_drawn_1338() {
    let (k, l) = (SymmetricKey::random(), SymmetricKey::random());
    assert_ne!(k.as_bytes(), l.as_bytes());
    let (c1, c2) = (k.encrypt(b"draw").unwrap(), k.encrypt(b"draw").unwrap());
    assert_ne!(c1[..32], c2[..32], "the IV is drawn for each encryption");
    assert_eq!(k.decrypt(&c1).unwrap(), b"draw");
}

#[test]
fn shamir_draws_its_seed_and_coordinates_and_recovers_1338() {
    let key = PrivateKey::random();
    let (s1, s2) = (
        split_private_key(&key, 3, 5).unwrap(),
        split_private_key(&key, 3, 5).unwrap(),
    );
    assert_ne!(
        s1.to_backup_format().unwrap(),
        s2.to_backup_format().unwrap()
    );
    let backup = s1.to_backup_format().unwrap();
    let recovered = KeyShares::from_backup_format(&backup[1..4])
        .unwrap()
        .recover_private_key()
        .unwrap();
    assert_eq!(recovered.to_bytes(), key.to_bytes());
}

#[test]
fn the_messages_draw_their_key_ids_and_iv_1338() {
    let (sender, recipient) = (PrivateKey::random(), PrivateKey::random());
    let e1 = bsv_rs::messages::encrypt(b"draw", &sender, &recipient.public_key()).unwrap();
    let e2 = bsv_rs::messages::encrypt(b"draw", &sender, &recipient.public_key()).unwrap();
    assert_ne!(e1, e2);
    assert_eq!(bsv_rs::messages::decrypt(&e1, &recipient).unwrap(), b"draw");

    let s1 = bsv_rs::messages::sign(b"draw", &sender, None).unwrap();
    let s2 = bsv_rs::messages::sign(b"draw", &sender, None).unwrap();
    assert_ne!(s1, s2);
    assert!(bsv_rs::messages::verify(b"draw", &s1, None).unwrap());
}

#[tokio::test]
async fn the_wallet_signed_message_draws_its_key_id_1338() {
    let wallet = ProtoWallet::new(Some(PrivateKey::random()));
    let s1 = bsv_rs::messages::sign_with_wallet(b"draw", &wallet, None, None)
        .await
        .unwrap();
    let s2 = bsv_rs::messages::sign_with_wallet(b"draw", &wallet, None, None)
        .await
        .unwrap();
    assert_ne!(s1, s2);
    assert!(bsv_rs::messages::verify(b"draw", &s1, None).unwrap());
}

#[tokio::test]
async fn the_nonce_draws_its_bytes_and_verifies_1338() {
    let wallet = ProtoWallet::new(Some(PrivateKey::random()));
    let n1 = create_nonce(&wallet, None, None).await.unwrap();
    let n2 = create_nonce(&wallet, None, None).await.unwrap();
    assert_ne!(n1, n2);
    assert!(verify_nonce(&n1, &wallet, None, None).await.unwrap());
}

#[tokio::test]
async fn the_master_certificate_draws_its_serial_number_1338() {
    let (certifier, subject) = (PrivateKey::random(), PrivateKey::random());
    let wallet = ProtoWallet::new(Some(certifier.clone()));
    let issue = || {
        MasterCertificate::issue_for_subject(
            &wallet,
            &certifier,
            subject.public_key(),
            IndexMap::from([("name".to_string(), "Alice".to_string())]),
            [8u8; 32],
            None,
            None,
        )
    };
    let (m1, m2) = (issue().await.unwrap(), issue().await.unwrap());
    assert_ne!(m1.serial_number, m2.serial_number);
}

#[test]
fn the_mnemonic_and_hd_seed_are_drawn_1338() {
    let (a, b) = (
        Mnemonic::new(WordCount::Words12).unwrap(),
        Mnemonic::new(WordCount::Words12).unwrap(),
    );
    assert_ne!(a.phrase(), b.phrase());
    let (x, y) = (
        generate_hd_key(32, Network::Mainnet).unwrap(),
        generate_hd_key(32, Network::Mainnet).unwrap(),
    );
    assert_ne!(x.to_string(), y.to_string());
}

#[test]
fn the_seeded_hasher_takes_a_drawn_key_1338() {
    // One process key: two states hash alike within this process; the key itself is held
    // by `seeded_state_per_process_1166.rs`, which runs two processes and sees them differ.
    let (a, b) = (
        bsv_rs::SeededState::default(),
        bsv_rs::SeededState::default(),
    );
    assert_eq!(a.hash_one("draw"), b.hash_one("draw"));
}

#[test]
fn the_schnorr_proof_draws_its_nonce_and_verifies_1338() {
    let (a, b) = (PrivateKey::random(), PrivateKey::random());
    let big_s = b.public_key().mul_scalar(&a.to_bytes()).unwrap();
    let proof = || Schnorr::generate_proof(&a, &a.public_key(), &b.public_key(), &big_s).unwrap();
    let (p1, p2) = (proof(), proof());
    assert_ne!(p1.r.to_compressed(), p2.r.to_compressed());
    for p in [&p1, &p2] {
        assert!(Schnorr::verify_proof(
            &a.public_key(),
            &b.public_key(),
            &big_s,
            p
        ));
    }
}

#[tokio::test]
async fn the_certificate_fields_draw_a_key_each_and_decrypt_1338() {
    let (certifier, subject) = (PrivateKey::random(), PrivateKey::random());
    let certifier_wallet = ProtoWallet::new(Some(certifier.clone()));
    let subject_wallet = ProtoWallet::new(Some(subject.clone()));
    let subject_key = subject.public_key();
    let create = || {
        MasterCertificate::create_certificate_fields(
            &certifier_wallet,
            &subject_key,
            [("name".to_string(), "Alice".to_string())],
            None,
            None,
            None,
        )
    };
    let (f1, f2) = (create().await.unwrap(), create().await.unwrap());
    assert_ne!(f1.0["name"], f2.0["name"]);
    assert_ne!(f1.1["name"], f2.1["name"]);
    for (fields, keyring) in [&f1, &f2] {
        let key = WalletInterface::decrypt(
            &subject_wallet,
            DecryptArgs {
                ciphertext: from_base64(&keyring["name"]).unwrap(),
                protocol_id: Protocol::new(
                    SecurityLevel::Counterparty,
                    bsv_rs::auth::certificates::CERTIFICATE_FIELD_ENCRYPTION_PROTOCOL,
                ),
                key_id: "name".to_string(),
                counterparty: Some(Counterparty::Other(certifier.public_key())),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .plaintext;
        let value = SymmetricKey::from_bytes(&key)
            .unwrap()
            .decrypt(&from_base64(&fields["name"]).unwrap())
            .unwrap();
        assert_eq!(value, b"Alice");
    }
}

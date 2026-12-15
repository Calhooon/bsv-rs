//! The unit tests of `ecies.rs`: the Electrum and Bitcore round trips and refusals, the base64 forms, the AES-CBC helpers and the cross-SDK vectors.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_electrum_encrypt_decrypt() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Hello, ECIES!";

        let encrypted = electrum_encrypt(message, &recipient.public_key(), &sender, false).unwrap();

        // Decrypt with sender's public key
        let decrypted =
            electrum_decrypt(&encrypted, &recipient, Some(&sender.public_key())).unwrap();
        assert_eq!(decrypted, message);

        // Decrypt without sender's public key (extracts from encrypted data)
        let decrypted2 = electrum_decrypt(&encrypted, &recipient, None).unwrap();
        assert_eq!(decrypted2, message);
    }

    #[test]
    fn test_electrum_no_key_mode() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Hello, ECIES!";

        // Encrypt with noKey=true (omit ephemeral public key)
        let encrypted = electrum_encrypt(message, &recipient.public_key(), &sender, true).unwrap();

        // Verify it's shorter (no 33-byte pubkey)
        assert!(encrypted.len() < 4 + 33 + 16 + 32);

        // Must provide sender's public key to decrypt
        let decrypted =
            electrum_decrypt(&encrypted, &recipient, Some(&sender.public_key())).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_bitcore_encrypt_decrypt() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Hello, Bitcore ECIES!";

        let encrypted = bitcore_encrypt(message, &recipient.public_key(), &sender, None).unwrap();

        let decrypted = bitcore_decrypt(&encrypted, &recipient).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_bitcore_with_fixed_iv() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Test message";
        let iv = [0u8; 16];

        let encrypted1 =
            bitcore_encrypt(message, &recipient.public_key(), &sender, Some(&iv)).unwrap();
        let encrypted2 =
            bitcore_encrypt(message, &recipient.public_key(), &sender, Some(&iv)).unwrap();

        // Same IV should produce same ciphertext (deterministic)
        assert_eq!(encrypted1, encrypted2);

        let decrypted = bitcore_decrypt(&encrypted1, &recipient).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_encrypt_single() {
        let key = PrivateKey::random();
        let message = b"Self-encrypted message";

        let encrypted = encrypt_single(message, &key).unwrap();
        let decrypted = decrypt_single(&encrypted, &key).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_electrum_empty_message() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"";

        let encrypted = electrum_encrypt(message, &recipient.public_key(), &sender, false).unwrap();
        let decrypted = electrum_decrypt(&encrypted, &recipient, None).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_bitcore_empty_message() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"";

        let encrypted = bitcore_encrypt(message, &recipient.public_key(), &sender, None).unwrap();
        let decrypted = bitcore_decrypt(&encrypted, &recipient).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_electrum_large_message() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = vec![0xab; 10000];

        let encrypted =
            electrum_encrypt(&message, &recipient.public_key(), &sender, false).unwrap();
        let decrypted = electrum_decrypt(&encrypted, &recipient, None).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_bitcore_large_message() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = vec![0xcd; 10000];

        let encrypted = bitcore_encrypt(&message, &recipient.public_key(), &sender, None).unwrap();
        let decrypted = bitcore_decrypt(&encrypted, &recipient).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_electrum_wrong_recipient() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let wrong_recipient = PrivateKey::random();
        let message = b"Secret message";

        let encrypted = electrum_encrypt(message, &recipient.public_key(), &sender, false).unwrap();

        // Wrong recipient should fail HMAC verification
        let result = electrum_decrypt(&encrypted, &wrong_recipient, None);
        assert!(matches!(result, Err(Error::EciesHmacMismatch)));
    }

    #[test]
    fn test_bitcore_wrong_recipient() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let wrong_recipient = PrivateKey::random();
        let message = b"Secret message";

        let encrypted = bitcore_encrypt(message, &recipient.public_key(), &sender, None).unwrap();

        // Wrong recipient should fail HMAC verification
        let result = bitcore_decrypt(&encrypted, &wrong_recipient);
        assert!(matches!(result, Err(Error::EciesHmacMismatch)));
    }

    #[test]
    fn test_electrum_tampered_data() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Original message";

        let mut encrypted =
            electrum_encrypt(message, &recipient.public_key(), &sender, false).unwrap();

        // Tamper with ciphertext
        let tamper_idx = 40; // Somewhere in ciphertext
        encrypted[tamper_idx] ^= 0xff;

        // Should fail HMAC verification
        let result = electrum_decrypt(&encrypted, &recipient, None);
        assert!(matches!(result, Err(Error::EciesHmacMismatch)));
    }

    #[test]
    fn test_bitcore_tampered_data() {
        let sender = PrivateKey::random();
        let recipient = PrivateKey::random();
        let message = b"Original message";

        let mut encrypted =
            bitcore_encrypt(message, &recipient.public_key(), &sender, None).unwrap();

        // Tamper with ciphertext
        let tamper_idx = 50; // Somewhere in ciphertext
        encrypted[tamper_idx] ^= 0xff;

        // Should fail HMAC verification
        let result = bitcore_decrypt(&encrypted, &recipient);
        assert!(matches!(result, Err(Error::EciesHmacMismatch)));
    }

    #[test]
    fn test_electrum_invalid_magic() {
        let mut data = vec![0u8; 100];
        data[0..4].copy_from_slice(b"BAD!");

        let recipient = PrivateKey::random();
        let result = electrum_decrypt(&data, &recipient, None);
        assert!(matches!(result, Err(Error::EciesDecryptionFailed(_))));
    }

    #[test]
    fn test_electrum_too_short() {
        let recipient = PrivateKey::random();

        // Too short
        let result = electrum_decrypt(&[0u8; 20], &recipient, None);
        assert!(matches!(result, Err(Error::EciesDecryptionFailed(_))));
    }

    #[test]
    fn test_bitcore_too_short() {
        let recipient = PrivateKey::random();

        // Too short
        let result = bitcore_decrypt(&[0u8; 50], &recipient);
        assert!(matches!(result, Err(Error::EciesDecryptionFailed(_))));
    }

    #[test]
    fn test_aes_128_cbc_roundtrip() {
        let key = [0x01u8; 16];
        let iv = [0x02u8; 16];
        let plaintext = b"Test AES-128-CBC";

        let ciphertext = aes_128_cbc_encrypt(plaintext, &key, &iv).unwrap();
        let decrypted = aes_128_cbc_decrypt(&ciphertext, &key, &iv).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_256_cbc_roundtrip() {
        let key = [0x03u8; 32];
        let iv = [0x04u8; 16];
        let plaintext = b"Test AES-256-CBC";

        let ciphertext = aes_256_cbc_encrypt(plaintext, &key, &iv).unwrap();
        let decrypted = aes_256_cbc_decrypt(&ciphertext, &key, &iv).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes_padding() {
        // Test various message lengths to verify PKCS7 padding
        let key = [0x05u8; 16];
        let iv = [0x06u8; 16];

        for len in 0..50 {
            let plaintext = vec![0x42u8; len];
            let ciphertext = aes_128_cbc_encrypt(&plaintext, &key, &iv).unwrap();
            let decrypted = aes_128_cbc_decrypt(&ciphertext, &key, &iv).unwrap();
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn test_known_electrum_vector() {
        // Test with known keys and verify the structure
        let sender = PrivateKey::from_hex(
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35",
        )
        .unwrap();
        let recipient = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let message = b"Hello, BSV!";

        let encrypted = electrum_encrypt(message, &recipient.public_key(), &sender, false).unwrap();

        // Verify magic bytes
        assert_eq!(&encrypted[0..4], b"BIE1");

        // Verify we can decrypt
        let decrypted = electrum_decrypt(&encrypted, &recipient, None).unwrap();
        assert_eq!(decrypted, message);
    }

    // =========================================================================
    // Base64 Wrapper Tests
    // =========================================================================

    #[test]
    fn test_encrypt_single_base64_roundtrip() {
        let key = PrivateKey::random();
        let message = b"Hello, self-encryption!";

        let encrypted = encrypt_single_base64(message, &key).unwrap();
        let decrypted = decrypt_single_base64(&encrypted, &key).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_encrypt_single_base64_is_valid_base64() {
        let key = PrivateKey::random();
        let message = b"Test message";

        let encrypted = encrypt_single_base64(message, &key).unwrap();

        // Should be valid base64
        let decoded = BASE64.decode(&encrypted);
        assert!(decoded.is_ok());

        // Decoded should start with BIE1 magic bytes
        let bytes = decoded.unwrap();
        assert_eq!(&bytes[0..4], b"BIE1");
    }

    #[test]
    fn test_decrypt_single_base64_invalid_base64() {
        let key = PrivateKey::random();
        let invalid_base64 = "not valid base64!!!";

        let result = decrypt_single_base64(invalid_base64, &key);
        assert!(matches!(result, Err(Error::EciesDecryptionFailed(_))));
    }

    #[test]
    fn test_encrypt_shared_base64_roundtrip() {
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();
        let message = b"Hello Bob, from Alice!";

        let encrypted = encrypt_shared_base64(message, &bob.public_key(), &alice).unwrap();
        let decrypted = decrypt_shared_base64(&encrypted, &bob, &alice.public_key()).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_encrypt_shared_base64_is_valid_base64() {
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();
        let message = b"Test shared message";

        let encrypted = encrypt_shared_base64(message, &bob.public_key(), &alice).unwrap();

        // Should be valid base64
        let decoded = BASE64.decode(&encrypted);
        assert!(decoded.is_ok());

        // Decoded should start with BIE1 magic bytes
        let bytes = decoded.unwrap();
        assert_eq!(&bytes[0..4], b"BIE1");
    }

    #[test]
    fn test_decrypt_shared_base64_invalid_base64() {
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();
        let invalid_base64 = "!!!invalid!!!";

        let result = decrypt_shared_base64(invalid_base64, &bob, &alice.public_key());
        assert!(matches!(result, Err(Error::EciesDecryptionFailed(_))));
    }

    #[test]
    fn test_base64_wrappers_empty_message() {
        let key = PrivateKey::random();
        let message = b"";

        // Single encryption
        let encrypted = encrypt_single_base64(message, &key).unwrap();
        let decrypted = decrypt_single_base64(&encrypted, &key).unwrap();
        assert_eq!(decrypted, message);

        // Shared encryption
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();
        let encrypted = encrypt_shared_base64(message, &bob.public_key(), &alice).unwrap();
        let decrypted = decrypt_shared_base64(&encrypted, &bob, &alice.public_key()).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_base64_wrappers_large_message() {
        let key = PrivateKey::random();
        let message = vec![0xab; 10000];

        // Single encryption
        let encrypted = encrypt_single_base64(&message, &key).unwrap();
        let decrypted = decrypt_single_base64(&encrypted, &key).unwrap();
        assert_eq!(decrypted, message);

        // Shared encryption
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();
        let encrypted = encrypt_shared_base64(&message, &bob.public_key(), &alice).unwrap();
        let decrypted = decrypt_shared_base64(&encrypted, &bob, &alice.public_key()).unwrap();
        assert_eq!(decrypted, message);
    }

    #[test]
    fn test_base64_wrapper_wrong_key() {
        let key1 = PrivateKey::random();
        let key2 = PrivateKey::random();
        let message = b"Secret message";

        // Encrypt with key1, try to decrypt with key2
        let encrypted = encrypt_single_base64(message, &key1).unwrap();
        let result = decrypt_single_base64(&encrypted, &key2);
        assert!(matches!(result, Err(Error::EciesHmacMismatch)));
    }

    // =========================================================================
    // P0-CRYPTO-7: Cross-SDK ECIES ciphertext vectors
    // Ported from TS SDK: compat/__tests/ECIES.test.ts
    // =========================================================================

    #[test]
    fn test_cross_sdk_electrum_decrypt_known_ciphertext_alice() {
        // TS SDK test vector: electrumDecrypt with alicePrivateKey
        // alicePrivateKey = PrivateKey.fromString('77e06abc52bf065cb5164c5deca839d0276911991a2730be4d8d0a0307de7ceb', 16)
        // Ciphertext was encrypted to alice by bob.
        let alice_key = PrivateKey::from_hex(
            "77e06abc52bf065cb5164c5deca839d0276911991a2730be4d8d0a0307de7ceb",
        )
        .unwrap();

        let ciphertext_base64 = "QklFMQOGFyMXLo9Qv047K3BYJhmnJgt58EC8skYP/R2QU/U0yXXHOt6L3tKmrXho6yj6phfoiMkBOhUldRPnEI4fSZXbiaH4FsxKIOOvzolIFVAS0FplUmib2HnlAM1yP/iiPsU=";
        let ciphertext = BASE64.decode(ciphertext_base64).unwrap();

        let plaintext = electrum_decrypt(&ciphertext, &alice_key, None).unwrap();
        assert_eq!(
            plaintext, b"this is my test message",
            "Cross-SDK Electrum ECIES decrypt (alice) plaintext mismatch"
        );
    }

    #[test]
    fn test_cross_sdk_electrum_decrypt_known_ciphertext_bob() {
        // TS SDK test vector: electrumDecrypt with bobPrivateKey
        // bobPrivateKey = PrivateKey.fromString('2b57c7c5e408ce927eef5e2efb49cfdadde77961d342daa72284bb3d6590862d', 16)
        let bob_key = PrivateKey::from_hex(
            "2b57c7c5e408ce927eef5e2efb49cfdadde77961d342daa72284bb3d6590862d",
        )
        .unwrap();

        let ciphertext_base64 = "QklFMQM55QTWSSsILaluEejwOXlrBs1IVcEB4kkqbxDz4Fap53XHOt6L3tKmrXho6yj6phfoiMkBOhUldRPnEI4fSZXbvZJHgyAzxA6SoujduvJXv+A9ri3po9veilrmc8p6dwo=";
        let ciphertext = BASE64.decode(ciphertext_base64).unwrap();

        let plaintext = electrum_decrypt(&ciphertext, &bob_key, None).unwrap();
        assert_eq!(
            plaintext, b"this is my test message",
            "Cross-SDK Electrum ECIES decrypt (bob) plaintext mismatch"
        );
    }

    #[test]
    fn test_cross_sdk_electrum_encrypt_deterministic_alice_to_bob() {
        // TS SDK: electrumEncrypt(message, bobPublicKey, alicePrivateKey) produces exact ciphertext
        let alice_key = PrivateKey::from_hex(
            "77e06abc52bf065cb5164c5deca839d0276911991a2730be4d8d0a0307de7ceb",
        )
        .unwrap();
        let bob_key = PrivateKey::from_hex(
            "2b57c7c5e408ce927eef5e2efb49cfdadde77961d342daa72284bb3d6590862d",
        )
        .unwrap();
        let message = b"this is my test message";

        let encrypted =
            electrum_encrypt(message, &bob_key.public_key(), &alice_key, false).unwrap();
        let encrypted_base64 = BASE64.encode(&encrypted);

        assert_eq!(
            encrypted_base64,
            "QklFMQM55QTWSSsILaluEejwOXlrBs1IVcEB4kkqbxDz4Fap53XHOt6L3tKmrXho6yj6phfoiMkBOhUldRPnEI4fSZXbvZJHgyAzxA6SoujduvJXv+A9ri3po9veilrmc8p6dwo=",
            "Cross-SDK Electrum ECIES encrypt (alice->bob) ciphertext mismatch"
        );
    }

    #[test]
    fn test_cross_sdk_electrum_encrypt_deterministic_bob_to_alice() {
        // TS SDK: electrumEncrypt(message, alicePublicKey, bobPrivateKey) produces exact ciphertext
        let alice_key = PrivateKey::from_hex(
            "77e06abc52bf065cb5164c5deca839d0276911991a2730be4d8d0a0307de7ceb",
        )
        .unwrap();
        let bob_key = PrivateKey::from_hex(
            "2b57c7c5e408ce927eef5e2efb49cfdadde77961d342daa72284bb3d6590862d",
        )
        .unwrap();
        let message = b"this is my test message";

        let encrypted =
            electrum_encrypt(message, &alice_key.public_key(), &bob_key, false).unwrap();
        let encrypted_base64 = BASE64.encode(&encrypted);

        assert_eq!(
            encrypted_base64,
            "QklFMQOGFyMXLo9Qv047K3BYJhmnJgt58EC8skYP/R2QU/U0yXXHOt6L3tKmrXho6yj6phfoiMkBOhUldRPnEI4fSZXbiaH4FsxKIOOvzolIFVAS0FplUmib2HnlAM1yP/iiPsU=",
            "Cross-SDK Electrum ECIES encrypt (bob->alice) ciphertext mismatch"
        );
    }

    #[test]
    fn test_cross_sdk_electrum_ecdh_no_key_symmetry() {
        // TS SDK: ECDH noKey mode produces identical ciphertext regardless of direction
        // electrumEncrypt(message, bobPub, alicePriv, noKey=true) ==
        // electrumEncrypt(message, alicePub, bobPriv, noKey=true)
        let alice_key = PrivateKey::from_hex(
            "77e06abc52bf065cb5164c5deca839d0276911991a2730be4d8d0a0307de7ceb",
        )
        .unwrap();
        let bob_key = PrivateKey::from_hex(
            "2b57c7c5e408ce927eef5e2efb49cfdadde77961d342daa72284bb3d6590862d",
        )
        .unwrap();
        let message = b"this is my ECDH test message";

        let encrypted_bob =
            electrum_encrypt(message, &bob_key.public_key(), &alice_key, true).unwrap();
        let encrypted_alice =
            electrum_encrypt(message, &alice_key.public_key(), &bob_key, true).unwrap();

        // Both directions should produce identical ciphertext
        assert_eq!(
            encrypted_bob, encrypted_alice,
            "ECDH noKey mode should produce identical ciphertext in both directions"
        );

        // Both should decrypt to the original message
        let decrypted_1 =
            electrum_decrypt(&encrypted_alice, &bob_key, Some(&alice_key.public_key())).unwrap();
        assert_eq!(decrypted_1, message);

        let decrypted_2 =
            electrum_decrypt(&encrypted_bob, &alice_key, Some(&bob_key.public_key())).unwrap();
        assert_eq!(decrypted_2, message);
    }

    #[test]
    fn test_cross_sdk_electrum_roundtrip_with_known_keys() {
        // Verify encrypt/decrypt roundtrip with known TS SDK keys
        let alice_key = PrivateKey::from_hex(
            "77e06abc52bf065cb5164c5deca839d0276911991a2730be4d8d0a0307de7ceb",
        )
        .unwrap();
        let bob_key = PrivateKey::from_hex(
            "2b57c7c5e408ce927eef5e2efb49cfdadde77961d342daa72284bb3d6590862d",
        )
        .unwrap();
        let message = b"this is my test message";

        // Encrypt alice -> bob
        let encrypted =
            electrum_encrypt(message, &bob_key.public_key(), &alice_key, false).unwrap();

        // Decrypt as bob, providing alice's pubkey as sender
        let decrypted =
            electrum_decrypt(&encrypted, &bob_key, Some(&alice_key.public_key())).unwrap();
        assert_eq!(decrypted, message);

        // Also decrypt without providing sender pubkey (ephemeral key in ciphertext)
        let decrypted2 = electrum_decrypt(&encrypted, &bob_key, None).unwrap();
        assert_eq!(decrypted2, message);
    }

    #[test]
    fn test_shared_base64_wrapper_wrong_recipient() {
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();
        let charlie = PrivateKey::random();
        let message = b"Secret for Bob";

        // Alice encrypts for Bob
        let encrypted = encrypt_shared_base64(message, &bob.public_key(), &alice).unwrap();

        // Charlie tries to decrypt (should fail)
        let result = decrypt_shared_base64(&encrypted, &charlie, &alice.public_key());
        assert!(matches!(result, Err(Error::EciesHmacMismatch)));
    }
}

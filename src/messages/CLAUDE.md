# Rules

Reference: ts-stack packages/sdk/src/messages/ SignedMessage.ts and EncryptedMessage.ts (BRC-77, BRC-78), then go-sdk message/.

1. `verify` asks for 78 bytes, then, once the recipient field is read, 110 for a named recipient (the key ID and 8 bytes of DER behind it), so a short signature is an error, never a panic (`tests/messages_tests.rs`).
2. `verify` answers `Ok(false)` for a tampered message, `Err` for a format error (a version mismatch, a missing recipient) and `Err(MessageRecipientMismatch)` for the wrong recipient (`tests/messages_tests.rs`).
3. `sign_with_wallet` refuses a message past 16 MiB before the wallet is asked and verifies an anyone result before it returns it; a named-verifier result is returned as signed (`src/messages/signed_wallet_1069_tests.rs`).
4. A caller of `encrypt_with` never reuses a `(key_id, iv)` pair (no test: a caller's duty the crate cannot see across calls).
5. `encrypt` draws its key ID and IV from the crate's one random source, so the same plaintext encrypted twice is different ciphertext (`tests/messages_tests.rs`, `tests/arch_one_random_source.rs`).
6. The wire forms are the other SDKs' byte for byte, the 32-byte AES-GCM IV included, and so are the words of a version or recipient mismatch (`tests/messages_tests.rs`).

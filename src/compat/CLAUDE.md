# Rules

Reference: ts-stack packages/sdk/src/compat/ ECIES.ts, HD.ts, Mnemonic.ts and BSM.ts, then go-sdk compat/; BIP-32 and BIP-39 for the HD keys and the phrases.

## ECIES

1. Both ECIES readers refuse an envelope below 52 bytes (Electrum) or 97 (Bitcore), or above 16,777,376 bytes, before parsing, ECDH, hashing or AES, and both writers a plaintext above 16,777,216 bytes before work, in the reference's words (`tests/compat_ecies_bounds_333.rs`, `tests/compat_ecies_short_envelope_463.rs`).
2. An Electrum envelope's embedded key is found the reference's way, by the byte after the magic and the bytes left over; a ciphertext empty or not 16-aligned is refused before the MAC, and an envelope `electrum_encrypt` writes is never misread (`tests/compat_ecies_envelope_109.rs`).
3. ECIES compares its MAC in constant time, through `subtle` (`tests/arch_constant_time_compare_1330.rs`).

## BIP-32

4. `ExtendedKey`'s `Debug` prints the depth, the child number and whether it is private; its `Display` is the serialization, documented as revealing a private key (`tests/secret_debug.rs`).
5. The child reduction `(IL + parent) mod n` and the key-order checks run on `k256::Scalar`, which reduces modulo the order in constant time, never on `BigNumber` (`tests/arch_secret_scalar_arithmetic_1457.rs`).
6. A hardened child's HMAC data writes the parent key as the full 32 bytes of `ser256` (`0x00 || ser256(k) || ser32(i)`) (`src/compat/bip32_vector4_tests.rs`).

# BSV SDK Compatibility Module
> Bitcoin compatibility standards for the BSV Rust SDK

## Overview

The `compat` module provides implementations of Bitcoin compatibility standards that are commonly used but not part of the core BSV protocol. These implementations ensure cross-SDK compatibility with the BSV TypeScript and Go SDKs.

**Status**: Complete

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module declaration and re-exports |
| `base58.rs` | Base58 encoding wrapper |
| `bip32.rs` | BIP-32 HD key derivation: the constants, `Network`, `ExtendedKey` and its impl, `generate_hd_key_from_mnemonic`; `from_string` and `derive_child` call private steps of the same file, each one stretch of their body lifted in place (the key bytes' check, the HMAC data, IL's read, the child keys, the parent fingerprint) |
| `bip32_format.rs` | `ExtendedKey`'s two formatters side by side (the secret Debug fold, 2026-11-10): `Debug` (depth, child number, private or not) and `Display` (the serialization, documented as revealing a private key); `#[path]` child of `bip32.rs` |
| `bip32_helpers.rs` | The four helpers `generate_hd_key`, `generate_key_pair_strings`, `derive_addresses_for_path` and `derive_public_keys_for_path`; `#[path]` child of `bip32.rs`, which re-exports them at `compat::bip32` (moved for the file-size ceiling, #1187) |
| `bip32_tests.rs` | The unit tests of `bip32.rs` (vectors 1 and 2, parsing, path forms, the helpers): the old `mod tests` whole under the `#[cfg(test)]` `#[path]` child `unit_tests` (moved for the file-size ceiling, #1187); it and `bip32_vector4_tests.rs` compile only while `bip32.rs` declares them, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `bip32_vector4_tests.rs` | BIP-32 test vector 4 (#1074): the master, `m/0H` (a parent key with a leading zero byte) and `m/0H/1H`; `#[path]` test child of `bip32.rs`, apart for the file-size ratchet |
| `bip39/` | BIP-39 mnemonic submodule (see `bip39/CLAUDE.md`) |
| `bsm.rs` | Bitcoin Signed Message |
| `ecies.rs` | ECIES encryption - Electrum + Bitcore: the public doors, the AES-CBC helpers and `constant_time_eq` |
| `ecies_bounds.rs` | The reference's ECIES bounds before work (#333, #463): 16 MiB plaintext; envelopes from 52 bytes for Electrum or 97 for Bitcore through 16 MiB plus 160 bytes. Refusals use the reference's words, with `EciesDecryptionFailed` for envelopes. |
| `ecies_envelope.rs` | The frame of an Electrum envelope read the reference's way (#109): the embedded key found by the byte after the magic and the bytes left over, the expected sender, the ciphertext's 16-byte framing |
| `ecies_tests.rs` | The unit tests of `ecies.rs`: the old `mod tests` whole under the `#[cfg(test)]` `#[path]` child `unit_tests` (moved for the file-size ceiling, #1187); it compiles only while `ecies.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |

## Submodules

| Submodule | Status | Description |
|-----------|--------|-------------|
| `base58` | Complete | Base58 encoding/decoding (Bitcoin alphabet) |
| `bip32` | Complete | BIP-32 HD key derivation (xprv/xpub) |
| `bip39` | Complete | BIP-39 mnemonic phrases, 9 languages, seed derivation |
| `bsm` | Complete | Bitcoin Signed Message signing/verification (compact + DER) |
| `ecies` | Complete | ECIES encryption (Electrum and Bitcore variants) |

## Re-exports

The module re-exports key types and functions for convenience:

```rust
pub use bip32::{
    derive_addresses_for_path, derive_public_keys_for_path, generate_hd_key,
    generate_hd_key_from_mnemonic, generate_key_pair_strings, ExtendedKey, Network,
    HARDENED_KEY_START,
};
pub use bip39::{Language, Mnemonic, WordCount};
```

## Base58 Encoding

Thin wrapper over existing `primitives::encoding` functions using the Bitcoin alphabet.

```rust
use bsv_rs::compat::base58;

// Encode bytes to Base58
let encoded = base58::encode(&[0x00, 0x00, 0x00, 0x28, 0x7f, 0xb4, 0xcd]);
assert_eq!(encoded, "111233QC4");

// Decode Base58 to bytes
let decoded = base58::decode("111233QC4").unwrap();
```

## BIP-32 (HD Key Derivation)

Implements [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) for hierarchical deterministic wallets.

### Constants

```rust
pub const HARDENED_KEY_START: u32 = 0x80000000;  // 2^31
pub const MIN_SEED_BYTES: usize = 16;            // 128 bits minimum
pub const MAX_SEED_BYTES: usize = 64;            // 512 bits maximum
pub const RECOMMENDED_SEED_LEN: usize = 32;      // 256 bits recommended
```

### Key Types

```rust
pub enum Network {
    Mainnet,  // xprv/xpub
    Testnet,  // tprv/tpub
}

pub struct ExtendedKey {
    // Construction
    pub fn new_master(seed: &[u8], network: Network) -> Result<Self>
    pub fn from_string(s: &str) -> Result<Self>

    // Derivation (the child reduction `(IL + parent) mod n` and the key-order
    // checks run on `k256::Scalar`, the curve library's scalar field, which
    // reduces modulo the order in constant time, not the general `BigNumber`;
    // #1457, `tests/arch_secret_scalar_arithmetic_1457.rs`)
    pub fn derive_child(&self, index: u32) -> Result<Self>
    pub fn derive_path(&self, path: &str) -> Result<Self>
    pub fn neuter(&self) -> Result<Self>  // Convert private to public

    // Key extraction
    pub fn private_key(&self) -> Result<PrivateKey>
    pub fn public_key(&self) -> Result<PublicKey>

    // Metadata
    pub fn is_private(&self) -> bool
    pub fn depth(&self) -> u8
    pub fn child_number(&self) -> u32
    pub fn parent_fingerprint(&self) -> [u8; 4]
    pub fn chain_code(&self) -> &[u8; 32]
    pub fn fingerprint(&self) -> Result<[u8; 4]>
    pub fn network(&self) -> Option<Network>

    // Address generation
    pub fn address(&self, mainnet: bool) -> Result<String>
}

// Helper functions
pub fn generate_hd_key(seed_length: usize, network: Network) -> Result<ExtendedKey>
pub fn generate_hd_key_from_mnemonic(mnemonic: &Mnemonic, passphrase: &str, network: Network) -> Result<ExtendedKey>
pub fn generate_key_pair_strings(seed_length: usize, network: Network) -> Result<(String, String)>
pub fn derive_addresses_for_path(key: &ExtendedKey, base_path: &str, start: u32, count: u32, mainnet: bool) -> Result<Vec<String>>
pub fn derive_public_keys_for_path(key: &ExtendedKey, base_path: &str, start: u32, count: u32) -> Result<Vec<PublicKey>>
```

### Test vectors

The unit tests pin BIP-32's test vectors by their serialized keys: 1 and 2 in `bip32_tests.rs`, 4 in `bip32_vector4_tests.rs`. Vector 4 (#1074) is the parent private key with a leading zero byte: the key at `m/0H` begins with `00`, so `m/0H/1H` is right only when the hardened data writes the parent key as the full 32 bytes of `ser256` (`0x00 || ser256(k) || ser32(i)`), as `derive_child` does from `self.key[1..33]` (through its private step `child_hmac_data`, which builds the data HMAC-SHA512 reads).

### Path Notation

Derivation paths support multiple formats:
- `m/44'/0'/0'/0/0` - Standard BIP-44 path
- `m/0h/1` or `m/0H/1` - Alternative hardened notation
- `0'/1` or `/0'/1` - Relative paths (without `m` prefix)

### Usage Example

```rust
use bsv_rs::compat::bip32::{ExtendedKey, Network, HARDENED_KEY_START};
use bsv_rs::compat::bip39::Mnemonic;

// From seed
let seed = [0u8; 32];
let master = ExtendedKey::new_master(&seed, Network::Mainnet)?;

// Derive using path notation
let derived = master.derive_path("m/44'/0'/0'/0/0")?;

// From mnemonic
let mnemonic = Mnemonic::from_phrase("abandon abandon...")?;
let master = generate_hd_key_from_mnemonic(&mnemonic, "", Network::Mainnet)?;

// Serialize/parse
let xprv = master.to_string();  // "xprv9s21ZrQH143K..."
let parsed = ExtendedKey::from_string(&xprv)?;

// Get public extended key
let xpub = master.neuter()?;
assert!(xpub.to_string().starts_with("xpub"));

// Generate Bitcoin address
let address = master.address(true)?;  // mainnet

// Generate xpriv/xpub pair directly
let (xpriv, xpub) = generate_key_pair_strings(32, Network::Mainnet)?;

// Batch derive addresses
let addresses = derive_addresses_for_path(&master, "m/44'/0'/0'/0", 0, 10, true)?;

// Batch derive public keys
let pubkeys = derive_public_keys_for_path(&master, "m/44'/0'/0'/0", 0, 10)?;
```

## BIP-39 (Mnemonic Phrases)

Implements [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) for mnemonic code generation.

### Key Types

```rust
pub enum WordCount {
    Words12,  // 128 bits entropy, 4 checksum bits
    Words15,  // 160 bits entropy, 5 checksum bits
    Words18,  // 192 bits entropy, 6 checksum bits
    Words21,  // 224 bits entropy, 7 checksum bits
    Words24,  // 256 bits entropy, 8 checksum bits

    // Methods
    pub fn entropy_bytes(self) -> usize
    pub fn word_count(self) -> usize
    pub fn checksum_bits(self) -> usize
}

// Implements Default (English)
pub enum Language {
    ChineseSimplified,
    ChineseTraditional,
    Czech,
    English,   // #[default]
    French,
    Italian,
    Japanese,  // Uses ideographic space (U+3000) as word separator
    Korean,
    Spanish,
}

pub struct Mnemonic {
    // Generation
    pub fn new(word_count: WordCount) -> Result<Self>
    pub fn from_entropy(entropy: &[u8]) -> Result<Self>
    pub fn from_entropy_with_language(entropy: &[u8], language: Language) -> Result<Self>
    pub fn from_phrase(phrase: &str) -> Result<Self>
    pub fn from_phrase_with_language(phrase: &str, language: Language) -> Result<Self>

    // Accessors
    pub fn phrase(&self) -> String
    pub fn words(&self) -> &[String]
    pub fn language(&self) -> Language

    // Seed derivation
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64]
    pub fn to_seed_normalized(&self) -> [u8; 64]  // Empty passphrase

    // Entropy extraction
    pub fn entropy(&self) -> Vec<u8>
    pub fn entropy_with_checksum(&self) -> Vec<u8>  // Matches Go SDK's MnemonicToByteArray

    // Serialization
    pub fn to_binary(&self) -> Vec<u8>              // UTF-8 encoded phrase
    pub fn from_binary(data: &[u8]) -> Result<Self>  // Parse from UTF-8 bytes

    // Validation
    pub fn is_valid(&self) -> bool

    // Also implements Display (outputs phrase()); Debug redacts the words:
    // Mnemonic(<redacted, 12 words, English>)
}

// Wordlist verification
pub fn verify_english_wordlist() -> bool
```

### Multilingual Support

9 languages are supported, each with a 2048-word wordlist per BIP-39 spec. Japanese uses ideographic space (U+3000) as word separator; all others use ASCII space.

**NFKD normalization**: The phrase is NFKD-normalized before its words are looked up (compared with the lists in NFKD), and the phrase and passphrase are NFKD for the seed, as BIP-39 says (#163; `unicode-normalization`, in the `compat` feature). The Go SDK normalizes nothing, so a non-NFKD passphrase seeds otherwise there.

### Usage Example

```rust
use bsv_rs::compat::bip39::{Mnemonic, WordCount, Language};

// Generate new mnemonic (English by default)
let mnemonic = Mnemonic::new(WordCount::Words12)?;

// From entropy (test vector)
let entropy = [0u8; 16];
let mnemonic = Mnemonic::from_entropy(&entropy)?;
assert_eq!(mnemonic.phrase(), "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about");

// Non-English mnemonic
let mnemonic = Mnemonic::from_entropy_with_language(&entropy, Language::Japanese)?;
let phrase = mnemonic.phrase(); // Words separated by U+3000

// Parse back a non-English phrase
let restored = Mnemonic::from_phrase_with_language(&phrase, Language::Japanese)?;

// Convert to seed
let seed = mnemonic.to_seed("TREZOR");

// Binary serialization roundtrip
let binary = mnemonic.to_binary();
let restored = Mnemonic::from_binary(&binary)?;

// Extract entropy with checksum
let with_checksum = mnemonic.entropy_with_checksum();
```

## BSM (Bitcoin Signed Message)

Implements Bitcoin Signed Message format for message signing and verification.

### Key Functions

```rust
pub fn sign_message(private_key: &PrivateKey, message: &[u8]) -> Result<Vec<u8>>
pub fn sign_message_with_compression(private_key: &PrivateKey, message: &[u8], compressed: bool) -> Result<Vec<u8>>
pub fn verify_message(address: &str, signature: &[u8], message: &[u8]) -> Result<bool>
pub fn verify_message_der(der_signature: &[u8], public_key: &PublicKey, message: &[u8]) -> Result<bool>
pub fn recover_public_key_from_signature(signature: &[u8], message: &[u8]) -> Result<(PublicKey, bool)>
pub fn magic_hash(message: &[u8]) -> [u8; 32]
```

### Message Format

```text
Hash = SHA256d(varint(len(magic)) || magic || varint(len(message)) || message)
where magic = "Bitcoin Signed Message:\n"
```

### Signature Format

```text
[recovery_flag (1)] [r (32)] [s (32)] = 65 bytes
recovery_flag = recovery_id + 27 + (compressed ? 4 : 0)
```

### Usage Example

```rust
use bsv_rs::compat::bsm;
use bsv_rs::primitives::ec::PrivateKey;

let key = PrivateKey::random();
let address = key.public_key().to_address();
let message = b"Hello, BSV!";

// Sign (compact 65-byte signature)
let signature = bsm::sign_message(&key, message)?;
assert_eq!(signature.len(), 65);

// Verify against address (recovers pubkey from compact signature)
assert!(bsm::verify_message(&address, &signature, message)?);

// Verify using DER signature + public key (TS SDK compatible)
let msg_hash = bsm::magic_hash(message);
let der_sig = key.sign(&msg_hash)?.to_der();
assert!(bsm::verify_message_der(&der_sig, &key.public_key(), message)?);

// Recover public key
let (recovered, compressed) = bsm::recover_public_key_from_signature(&signature, message)?;

// Compute magic hash directly
let hash = bsm::magic_hash(message);
```

## ECIES (Encryption)

Provides ECIES encryption with two variants commonly used in the Bitcoin ecosystem.

Both readers reject envelopes above 16,777,376 bytes before parsing, ECDH, hashing or AES (#333, `ts-stack@edf6e03` `ECIES.ts:12,589-594,704-709`); both writers reject plaintext above 16,777,216 bytes before work (`:551,673`, `CompatValidation.ts:1,8-15`). The words are `{Electrum|Bitcore} ECIES {envelope|plaintext} must be a bounded dense byte array`. A framed envelope over the bound was read and failed on its MAC; it is now refused in the reference's words before reading. Single/shared and base64 helpers inherit these bounds, with no independent helper or encoded-text bound in the reference. Byte slices are already dense bytes; Bitcore's IV is already 16 bytes by type. Go's `ElectrumDecrypt` has no upper bound (`go-sdk@2ca481c`, `compat/ecies/ecies.go:105-153`), nor do its Bitcore reader or writers. At the exact cap the existing framing/MAC behavior stays, including Rust's Bitcore MAC check where TypeScript rejects framing. Pinned by the eight tests in `tests/compat_ecies_bounds_333.rs`.

The same guard rejects envelopes below 52 bytes for Electrum (`4 + 16 + 32`) or 97 for Bitcore (`33 + 16 + 16 + 32`), in the reference's bounded-envelope words (#463, `ECIES.ts:589-594,704-709`, `CompatValidation.ts:10-15`). These replace `Data too short` within the same `EciesDecryptionFailed` variant and its existing Display prefix. The four tests in `tests/compat_ecies_short_envelope_463.rs` pin each minimum minus one, the variant and exact Display, and each exact minimum reaching the MAC. Go's `ElectrumDecrypt` at `go-sdk@2ca481c` `compat/ecies/ecies.go:105-108` uses `invalid encrypted text: length` below 52 bytes.

### Electrum ECIES

```rust
pub fn electrum_encrypt(message: &[u8], to: &PublicKey, from: &PrivateKey, no_key: bool) -> Result<Vec<u8>>
pub fn electrum_decrypt(data: &[u8], to: &PrivateKey, from: Option<&PublicKey>) -> Result<Vec<u8>>
```

**Format**: `"BIE1" || [ephemeral_pubkey (33)] || ciphertext || mac (32)`

**Reading** (#109, `ts-stack@edf6e03` `ECIES.ts:607-656`): with `available = len - 36`, a compressed key when the byte at 4 is `02`/`03`, `available >= 49` and `(available - 33) % 16 == 0`; an uncompressed one when it is `04`, `available >= 81` and `(available - 65) % 16 == 0`; else none. No key and no sender: `Sender public key is required`; an embedded key that is not the expected sender: `Embedded sender public key does not match the expected sender`; a ciphertext empty or not 16-aligned: `Invalid Electrum ECIES ciphertext framing`, before the MAC (`EciesHmacMismatch`). An envelope `electrum_encrypt` writes is never misread: a ciphertext is 0 and a key 1 modulo 16. Pinned by `tests/compat_ecies_envelope_109.rs`.

**Algorithm**:
1. ECDH: `shared = from_privkey * to_pubkey`
2. Key derivation: `SHA512(compressed_shared)` → iv[0:16], aes_key[16:32], hmac_key[32:64]
3. Encrypt: `AES-128-CBC(message, aes_key, iv)` with PKCS7 padding
4. MAC: `HMAC-SHA256(hmac_key, "BIE1" || [pubkey] || ciphertext)`

### Bitcore ECIES

```rust
pub fn bitcore_encrypt(message: &[u8], to: &PublicKey, from: &PrivateKey, iv: Option<&[u8; 16]>) -> Result<Vec<u8>>
pub fn bitcore_decrypt(data: &[u8], to: &PrivateKey) -> Result<Vec<u8>>
```

**Format**: `pubkey (33) || iv (16) || ciphertext || mac (32)`

**Algorithm**:
1. ECDH: `shared = from_privkey * to_pubkey`
2. Key derivation: `SHA512(shared.x)` → key_e[0:32], key_m[32:64]
3. Encrypt: `AES-256-CBC(message, key_e, iv)` with PKCS7 padding (key_e used directly, not hashed)
4. MAC: `HMAC-SHA256(key_m, iv || ciphertext)`

### Convenience Functions

```rust
// Binary format
pub fn encrypt_single(message: &[u8], key: &PrivateKey) -> Result<Vec<u8>>
pub fn decrypt_single(data: &[u8], key: &PrivateKey) -> Result<Vec<u8>>

// Base64 format (matches Go SDK API)
pub fn encrypt_single_base64(message: &[u8], key: &PrivateKey) -> Result<String>
pub fn decrypt_single_base64(data: &str, key: &PrivateKey) -> Result<Vec<u8>>
pub fn encrypt_shared_base64(message: &[u8], to: &PublicKey, from: &PrivateKey) -> Result<String>
pub fn decrypt_shared_base64(data: &str, to: &PrivateKey, from: &PublicKey) -> Result<Vec<u8>>
```

### Usage Example

```rust
use bsv_rs::compat::ecies;
use bsv_rs::primitives::ec::PrivateKey;

let alice = PrivateKey::random();
let bob = PrivateKey::random();
let message = b"Hello, BSV!";

// Electrum ECIES
let encrypted = ecies::electrum_encrypt(message, &bob.public_key(), &alice, false)?;
let decrypted = ecies::electrum_decrypt(&encrypted, &bob, Some(&alice.public_key()))?;
assert_eq!(decrypted, message);

// Bitcore ECIES
let encrypted = ecies::bitcore_encrypt(message, &bob.public_key(), &alice, None)?;
let decrypted = ecies::bitcore_decrypt(&encrypted, &bob)?;
assert_eq!(decrypted, message);

// Self-encryption
let encrypted = ecies::encrypt_single(message, &alice)?;
let decrypted = ecies::decrypt_single(&encrypted, &alice)?;

// Base64 format (Go SDK compatible)
let encrypted_b64 = ecies::encrypt_single_base64(message, &alice)?;
let decrypted = ecies::decrypt_single_base64(&encrypted_b64, &alice)?;

// Shared encryption with base64
let encrypted_b64 = ecies::encrypt_shared_base64(message, &bob.public_key(), &alice)?;
let decrypted = ecies::decrypt_shared_base64(&encrypted_b64, &bob, &alice.public_key())?;
```

## Error Types

```rust
// BIP-39 errors
Error::InvalidMnemonic(String)
Error::InvalidEntropyLength { expected: String, actual: usize }
Error::InvalidMnemonicWord(String)  // the word's position, never the word

// BIP-32 errors
Error::InvalidExtendedKey(String)
Error::HardenedFromPublic
Error::InvalidDerivationPath(String)
Error::InvalidChecksum  // Base58Check checksum mismatch

// BSM errors
Error::InvalidSignature(String)

// ECIES errors
Error::EciesInvalidPlaintext(String)  // Plaintext bound; Display is the words alone (#333)
Error::EciesDecryptionFailed(String)
Error::EciesHmacMismatch

// Shared (BIP-32, BIP-39)
Error::CryptoError(String)  // Random entropy generation failures
```

## Feature Flag

Enable the compat module with the `compat` feature:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["compat"] }
```

Or use `full` to enable all features:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["full"] }
```

## Cross-SDK Compatibility

All implementations produce identical results to:
- [BSV Go SDK](https://github.com/bitcoin-sv/go-sdk/tree/master/compat)
- [BSV TypeScript SDK](https://github.com/bitcoin-sv/ts-sdk)

Verified using official BIP-32/BIP-39 test vectors and cross-SDK encryption/signing tests.

## Testing

```bash
# Run all compat module tests
cargo test --features compat

# Run specific submodule tests
cargo test --features compat base58
cargo test --features compat bip32
cargo test --features compat bip39
cargo test --features compat bsm
cargo test --features compat ecies
```

## Dependencies

Uses existing SDK primitives:
- `primitives::hash::sha256`, `sha256d`, `sha512` - Hashing
- `primitives::hash::sha256_hmac`, `sha512_hmac` - HMAC
- `primitives::hash::hash160` - Address generation
- `primitives::hash::pbkdf2_sha512` - Seed derivation (BIP-39)
- `primitives::encoding::to_base58`, `from_base58`, `to_base58_check` - Base58 encoding
- `primitives::encoding::Writer` - Varint encoding (BSM)
- `primitives::ec::PrivateKey`, `PublicKey`, `Signature` - EC operations
- `primitives::ec::calculate_recovery_id`, `recover_public_key` - ECDSA recovery (BSM)
- `primitives::BigNumber` - Modular arithmetic (BIP-32)
- `primitives::random` - the crate's one random source (entropy, seeds)
- `aes`, `cbc` - AES-CBC encryption (ECIES)
- `subtle` - Constant-time comparison (ECIES)
- `base64` - Base64 encoding/decoding (ECIES convenience functions)

## Related Documentation

- `../primitives/CLAUDE.md` - Cryptographic primitives
- `../primitives/ec/CLAUDE.md` - EC operations
- `bip39/CLAUDE.md` - BIP-39 mnemonic submodule details
- `bip39/wordlists/CLAUDE.md` - BIP-39 wordlists documentation

## Open enums (#843d9)

`Language`: `#[non_exhaustive]` since #843d9 (#843's row 9), each defined inside `crate::util::non_exhaustive::non_exhaustive_enum!` under its public path, which writes into its doc the every-variant `compile_fail` match and its wildcard twin from the definition (`tests/arch_non_exhaustive_pins_819.rs` holds the pin, `tests/arch_non_exhaustive_843d.rs` that every `pub enum` is open or a row of `CLOSED_ENUMS`). A later variant is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips. Inside the crate the attribute binds nothing: every match under `src/` stays exhaustive, and no wildcard arm is added for it. Building a variant and serde are unchanged. `WordCount` stays closed (BIP-39's five sizes) and bip32's `Network` is closed since #843's wallet shapes change (BIP-32's two version-byte pairs; its row of `CLOSED_ENUMS` carries the reference's lines), declared beside `wallet::Network` on purpose (a row of `KEPT` in `tests/arch_one_public_name_843.rs`).

# Elliptic Curve Cryptography (secp256k1)
> ECDSA signing, verification, key derivation, and BRC-42 for Bitcoin SV

## Overview

This module provides secp256k1 elliptic curve operations for Bitcoin SV, including ECDSA digital signatures with BIP 62 low-S compliance, WIF (Wallet Import Format) encoding, P2PKH address generation, ECDH shared secret computation, and BRC-42 hierarchical key derivation. All cryptographic operations use the `k256` crate with RFC 6979 deterministic nonce generation.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; re-exports `PrivateKey`, `PublicKey`, `SharedSecret`, `Signature`, `sign`, `verify`, `recover_public_key`, `calculate_recovery_id` |
| `private_key.rs` | secp256k1 private key: generation, WIF encoding, signing, ECDH, BRC-42 child derivation |
| `public_key.rs` | secp256k1 public key: serialization, address generation, verification, point arithmetic, BRC-42 child derivation; the module's `#[path]` test child follows |
| `public_key_tests.rs` | `public_key.rs`'s unit tests: parsing, compression and coordinates, addresses, point arithmetic, validity and off-curve keys; a `#[path]` test child of `public_key.rs`, moved from it for the file-size ratchet (#1187, #1319); compiled only while `public_key.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `shared_secret.rs` | `SharedSecret`, the ECDH result (#843d6): one private field holding the point; `to_compressed`, `x` and `to_point` the three doors, each a reveal; a hand-written `Debug` (`SharedSecret { .. }`), `Clone`, constant-time `PartialEq`/`Eq`; no `Display`, `Hash`, serde, `Deref`, `AsRef`, `Default` or conversion into a `PublicKey`, no public constructor (`from_point` crate-only), the point not wiped on drop; five `compile_fail` doc tests (the fifth a struct expression from outside the crate, the field private, with its compiling twin); `tests/arch_shared_secret_843d6.rs` holds the surface |
| `public_key_forms.rs` | `PublicKey::from_hex`'s reading: the reference's `PublicKey.fromString` forms (odd length, hybrid, coordinates at or above p reduced; #498); a `05` tag is `Unknown point format` here and, since #550, in `from_bytes` too |
| `signature.rs` | ECDSA signature: DER/compact encoding, low-S normalization (BIP 62) |
| `signature_der.rs` | The reference's `Signature.fromDER` reading (`ts-stack@edf6e03` `Signature.ts:44-97`), crate-visible, the one copy of its checks (#842): `read` answers R and S without the sign byte or the reference's words; `Signature::from_der` and `wallet::wire::reference_der` (#305's re-encoding) read through it; unit cells in `signature_der_tests.rs` |
| `ecdsa.rs` | Standalone ECDSA functions: `sign`, `verify`, `recover_public_key`, `calculate_recovery_id` |

## Key Exports

### PrivateKey

A 32-byte secp256k1 scalar in range [1, n-1]. Automatically zeros memory on drop.

```rust
pub struct PrivateKey {
    // Construction
    pub fn random() -> Self                           // OS source via primitives::random
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>   // 32 bytes exactly
    pub fn from_hex(hex: &str) -> Result<Self>        // 64 hex chars
    pub fn from_wif(wif: &str) -> Result<Self>        // Base58Check (0x80 or 0xef prefix)

    // Export
    pub fn to_bytes(&self) -> [u8; 32]
    pub fn to_hex(&self) -> String
    pub fn to_wif(&self) -> String                    // Mainnet (0x80), compressed
    pub fn to_wif_with_prefix(&self, prefix: u8) -> String  // Custom version byte

    // Operations
    pub fn public_key(&self) -> PublicKey             // G * self
    pub fn sign(&self, msg_hash: &[u8; 32]) -> Result<Signature>  // RFC 6979, low-S
    pub fn derive_shared_secret(&self, other_pubkey: &PublicKey) -> Result<SharedSecret>  // ECDH (#843d6)
    pub fn derive_child(&self, other_pubkey: &PublicKey, invoice_number: &str) -> Result<PrivateKey>  // BRC-42
}
// Implements: Clone, Debug (shows public key only), PartialEq, Eq, Drop (zeros memory)
```

### PublicKey

A point on the secp256k1 curve. Supports compressed (33 bytes) and uncompressed (65 bytes) formats.

```rust
pub struct PublicKey {
    // Construction
    pub fn from_bytes(bytes: &[u8]) -> Result<Self>   // 33 or 65 bytes; a SEC 1 tag 05 (k256's compact form) refused (#550)
    pub fn from_hex(hex: &str) -> Result<Self>        // The reference's forms: also odd length, hybrid, x/y >= p reduced (#498)
    pub fn from_private_key(private_key: &PrivateKey) -> Self
    pub fn from_scalar_mul_generator(scalar: &[u8; 32]) -> Result<Self>  // G * scalar

    // Serialization
    pub fn to_compressed(&self) -> [u8; 33]           // 02/03 || X
    pub fn to_uncompressed(&self) -> [u8; 65]         // 04 || X || Y
    pub fn to_hex(&self) -> String                    // Compressed hex
    pub fn to_hex_uncompressed(&self) -> String

    // Coordinates
    pub fn x(&self) -> [u8; 32]                       // Big-endian X coordinate
    pub fn y(&self) -> [u8; 32]                       // Big-endian Y coordinate
    pub fn y_is_even(&self) -> bool                   // Determines 02 vs 03 prefix

    // Address generation
    pub fn hash160(&self) -> [u8; 20]                 // RIPEMD160(SHA256(compressed))
    pub fn to_address(&self) -> String               // P2PKH mainnet (version 0x00)
    pub fn to_address_with_prefix(&self, version: u8) -> String  // Custom version

    // Verification
    pub fn verify(&self, msg_hash: &[u8; 32], signature: &Signature) -> bool

    // Validation
    pub fn is_valid(&self) -> bool                                    // Always true for parsed keys (Go/TS compat)

    // Point arithmetic
    pub fn mul_scalar(&self, scalar: &[u8; 32]) -> Result<PublicKey>  // Point * scalar; with a private scalar, the ECDH secret as a PublicKey (stated)
    pub fn add(&self, other: &PublicKey) -> Result<PublicKey>         // Point addition

    // ECDH and key derivation
    pub fn derive_shared_secret(&self, other_privkey: &PrivateKey) -> Result<SharedSecret>  // ECDH (#843d6)
    pub fn derive_child(&self, other_privkey: &PrivateKey, invoice_number: &str) -> Result<PublicKey>  // BRC-42
}
// Implements: Clone, Debug, Display, PartialEq, Eq, Hash, Serialize, Deserialize
```

### Signature

ECDSA signature with R and S components (32 bytes each).

```rust
pub struct Signature {
    // Construction
    pub fn new(r: [u8; 32], s: [u8; 32]) -> Self
    pub fn from_der(der: &[u8]) -> Result<Self>       // The reference's fromDER (#842): exact length, short-form lengths, no unneeded zero; R or S past 32 bytes refused (stated)
    pub fn from_compact(data: &[u8; 64]) -> Result<Self>  // Fixed 64 bytes
    pub fn from_compact_slice(data: &[u8]) -> Result<Self>

    // Access
    pub fn r(&self) -> &[u8; 32]
    pub fn s(&self) -> &[u8; 32]

    // Serialization
    pub fn to_der(&self) -> Vec<u8>                   // Always outputs low-S; a zero S as `02 00`, the reference's toDER (#842's fold)
    pub fn to_compact(&self) -> [u8; 64]              // R || S

    // BIP 62 compliance
    pub fn is_low_s(&self) -> bool                    // S <= n/2
    pub fn to_low_s(&self) -> Signature               // Convert if needed

    // Verification
    pub fn verify(&self, msg_hash: &[u8; 32], public_key: &PublicKey) -> bool
}
// Implements: Clone, Debug, Display (DER hex), PartialEq, Eq
```

### ECDSA Functions

```rust
pub fn sign(msg_hash: &[u8; 32], private_key: &PrivateKey) -> Result<Signature>
pub fn verify(msg_hash: &[u8; 32], signature: &Signature, public_key: &PublicKey) -> bool
pub fn recover_public_key(msg_hash: &[u8; 32], signature: &Signature, recovery_id: u8) -> Result<PublicKey>
pub fn calculate_recovery_id(msg_hash: &[u8; 32], signature: &Signature, public_key: &PublicKey) -> Result<u8>
```

## Usage

### Key Generation and Signing

```rust
use bsv_rs::primitives::ec::{PrivateKey, sign, verify};
use bsv_rs::primitives::hash::sha256;

// Generate random key pair
let private_key = PrivateKey::random();
let public_key = private_key.public_key();

// Sign a message
let msg_hash = sha256(b"Hello, BSV!");
let signature = private_key.sign(&msg_hash).unwrap();

// Signature is always low-S (BIP 62)
assert!(signature.is_low_s());

// Verify
assert!(public_key.verify(&msg_hash, &signature));
```

### WIF Encoding (Wallet Import/Export)

```rust
use bsv_rs::primitives::ec::PrivateKey;

// Parse WIF
let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
let key = PrivateKey::from_wif(wif).unwrap();

// Export to WIF
assert_eq!(key.to_wif(), wif);  // Mainnet (0x80)
let testnet_wif = key.to_wif_with_prefix(0xef);  // Testnet
```

### Address Generation

```rust
use bsv_rs::primitives::ec::PrivateKey;

let key = PrivateKey::from_hex(
    "0000000000000000000000000000000000000000000000000000000000000001"
).unwrap();
let pubkey = key.public_key();

// P2PKH address (mainnet)
let address = pubkey.to_address();
assert_eq!(address, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");

// Testnet address
let testnet_addr = pubkey.to_address_with_prefix(0x6f);
```

### ECDH Shared Secret

```rust
use bsv_rs::primitives::ec::PrivateKey;

let alice = PrivateKey::random();
let bob = PrivateKey::random();

// Both parties compute the same shared secret
let alice_shared = alice.derive_shared_secret(&bob.public_key()).unwrap();
let bob_shared = bob.derive_shared_secret(&alice.public_key()).unwrap();

assert_eq!(alice_shared.to_compressed(), bob_shared.to_compressed());
```

### BRC-42 Key Derivation

```rust
use bsv_rs::primitives::ec::PrivateKey;

let alice_priv = PrivateKey::random();
let bob_priv = PrivateKey::random();
let invoice = "payment-12345";

// Bob derives child private key using Alice's public key
let bob_child_priv = bob_priv.derive_child(&alice_priv.public_key(), invoice).unwrap();

// Alice derives corresponding child public key using Bob's public key
let bob_child_pub = bob_priv.public_key().derive_child(&alice_priv, invoice).unwrap();

// They arrive at the same public key
assert_eq!(bob_child_priv.public_key().to_compressed(), bob_child_pub.to_compressed());
```

### Public Key Recovery

```rust
use bsv_rs::primitives::ec::{PrivateKey, sign, recover_public_key};
use bsv_rs::primitives::hash::sha256;

let key = PrivateKey::random();
let pubkey = key.public_key();
let msg_hash = sha256(b"Hello!");
let signature = sign(&msg_hash, &key).unwrap();

// Try both recovery IDs (0 or 1)
for recovery_id in 0..2 {
    if let Ok(recovered) = recover_public_key(&msg_hash, &signature, recovery_id) {
        if recovered.to_compressed() == pubkey.to_compressed() {
            // Found the correct recovery ID
            break;
        }
    }
}
```

### Point Arithmetic

```rust
use bsv_rs::primitives::ec::{PrivateKey, PublicKey};

// Generator point multiplication
let mut scalar = [0u8; 32];
scalar[31] = 2;
let two_g = PublicKey::from_scalar_mul_generator(&scalar).unwrap();

// Point addition
let a = PrivateKey::random().public_key();
let b = PrivateKey::random().public_key();
let sum = a.add(&b).unwrap();  // a + b

// Scalar multiplication
let result = a.mul_scalar(&scalar).unwrap();  // a * 2
```

## BRC-42 Key Derivation Algorithm

The BRC-42 key derivation enables hierarchical deterministic key generation between two parties:

**Private Key Derivation:**
1. Compute ECDH shared secret: `shared = other_pubkey * self`
2. Compute HMAC: `hmac = HMAC-SHA256(key=compressed_shared_secret, data=invoice_number)`
3. Derive new key: `new_key = (self + hmac) mod n`

**Public Key Derivation:**
1. Compute ECDH shared secret: `shared = self * other_privkey`
2. Compute HMAC: `hmac = HMAC-SHA256(key=compressed_shared_secret, data=invoice_number)`
3. Compute offset point: `offset = G * hmac`
4. Derive new key: `new_pubkey = self + offset`

The HMAC uses compressed shared secret as the key and invoice number bytes as the data. This matches the Go SDK's `Sha256HMAC(invoiceNumberBin, sharedSecret.Compressed())` where parameters are (data, key).

`derive_child` takes no shared-secret cache callbacks (#912's third line, stated by the captain's ruling: a row of `docs/DIVERGENCES.md`, no new public door): both doors (`private_key.rs:339`, `public_key.rs:247`) derive the ECDH point on every call, where `ts-stack@edf6e03` `deriveChild` takes two further optional parameters, `cacheSharedSecret` and `retrieveCachedSharedSecret` (`PrivateKey.ts:439-444`, `PublicKey.ts:205-210`), which at the pin `KeyDeriver` alone passes: its constructor's two, which the reference's own `CachedKeyDeriver` alone supplies (`wallet/CachedKeyDeriver.ts:50-58`), and in `derivePrivateKeys` closures of its own that reuse one point within a counterparty's group (`wallet/KeyDeriver.ts:226-241`). This crate's `CachedKeyDeriver` keeps its own caches, of the derived keys (`src/wallet/cached_key_deriver.rs:142-147`). A port of reference code that passes its own cache drops the two arguments, and no derived key differs wherever the retrieve callback answers the ECDH point of the two keys. go-sdk@2ca481c's `DeriveChild` takes no such parameter (`primitives/ec/privatekey.go:208`, `publickey.go:305`).

## DER Signature Format

```
0x30 <total_len>
  0x02 <r_len> <r_bytes>
  0x02 <s_len> <s_bytes>
```

- R and S are minimal DER integers (no leading zeros unless high bit is set)
- Leading 0x00 added when high bit is set (to indicate positive number)
- `to_der()` always produces low-S form

## Serialization

`PublicKey` implements serde `Serialize` and `Deserialize`:
- Serializes as a compressed hex string (66 characters)
- Deserializes strictly (`from_strict_hex`: the hex decoded, then `from_bytes`), not through the lenient `from_hex` (#498's fold: the reference's argument validators are strict)

```rust
use bsv_rs::primitives::ec::{PrivateKey, PublicKey};

// Serializes to JSON as a hex string
let pubkey = PrivateKey::random().public_key();
let json = serde_json::to_string(&pubkey).unwrap();
// -> "\"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\""

// Deserializes from hex string
let recovered: PublicKey = serde_json::from_str(&json).unwrap();
```

## Security Notes

- **Private Key Zeroization**: `k256::SecretKey` automatically zeros memory on drop
- **Debug Output**: PrivateKey debug shows only the public key, not the secret
- **Constant-Time Comparison**: PrivateKey, SharedSecret and (since #912) PublicKey equality use `subtle::ConstantTimeEq`
- **The scalar in a multiplication** (#912): a point is multiplied by a private key through the crate-private `PublicKey::mul_secret`, which reads `PrivateKey::secret_scalar()` (`Zeroizing<NonZeroScalar>`); no internal site passes `to_bytes()` to `mul_scalar`, and `Schnorr::generate_proof`'s `z = r + e*a` and the RPuzzle signer read their scalars through `secret_scalar` too (`tests/arch_ecdh_secret_hygiene_912.rs`). `SharedSecret`'s point is not wiped on drop
- **ECDH result**: `SharedSecret`'s `Debug` writes `SharedSecret { .. }`; the secret leaves only through `to_compressed`, `x` and `to_point` (#843d6)
- **Key-derivation scalar arithmetic** (#1457): BRC-42's `(self + hmac) mod n` (`private_key.rs`, `public_key.rs`) runs on `k256::Scalar`, the curve library's scalar field, which reduces modulo the order in constant time, not on the general `BigNumber`; `self`'s scalar is lent through `secret_scalar` (wiped on drop) and the HMAC is reduced into the field. `tests/arch_secret_scalar_arithmetic_1457.rs` holds that the key-derivation files name no `BigNumber`, and inline differentials pin that the move preserves every answer
- **The raw-bytes scalar doors** (#1627): `PublicKey::mul_scalar` and `PublicKey::from_scalar_mul_generator` read their 32-byte scalar through one helper (`bytes_to_scalar`), which reduces the value modulo the order `n` on the curve library's scalar field, so the scalar is canonical for the point arithmetic; every in-crate caller that reaches these doors with raw bytes shares that helper. `src/primitives/ec/public_key_tests.rs` pins each door against an independent reduce-modulo-the-order oracle
- **RFC 6979**: Deterministic nonce prevents k-reuse vulnerabilities
- **BIP 62 Low-S** (#1457): Prevents transaction malleability; `is_low_s`/`to_low_s` (used by `to_der`, `Display` and `TransactionSignature`) read S on the curve library's scalar field (`k256::Scalar`), so a canonical high-S (`n/2 < S < n`) folds to `n - S` and an S at or past the order is written as given, as the reference's `toDER` does (`ts-stack@edf6e03` `Signature.ts:201-250`); `tests/signature_low_s_1457.rs` pins this against a `BigNumber` oracle. `p256.rs` wraps the curve library's signature type, which holds only a canonical S

## Dependencies

- `k256` - secp256k1 elliptic curve operations (RustCrypto)
- `subtle` - Constant-time operations
- Internal: `k256::Scalar` (the curve library's scalar field, which reduces modulo the order `n`) for BRC-42 scalar arithmetic, `hash::sha256_hmac` for HMAC

## Trait Implementations

### PrivateKey
- `Clone` - Deep copy
- `Debug` - Shows public key only (security)
- `PartialEq`, `Eq` - Constant-time comparison via `subtle::ConstantTimeEq`
- `Drop` - k256::SecretKey auto-zeros on drop

### PublicKey
- `Clone` - Deep copy
- `Debug` - Shows compressed hex
- `Display` - Outputs compressed hex
- `PartialEq`, `Eq` - Compares compressed bytes in constant time via `subtle::ConstantTimeEq` (#912)
- `Hash` - Hash of compressed bytes
- `Serialize`, `Deserialize` - Hex string format

### Signature
- `Clone` - Deep copy
- `Debug` - Shows r and s as hex
- `Display` - Outputs DER hex
- `PartialEq`, `Eq` - Compares r and s

## Related

- [../CLAUDE.md](../CLAUDE.md) - Parent module overview, hash functions, encoding utilities
- `BigNumber` in `../bignum.rs` - Arbitrary-precision integers for EC scalars
- `hash::sha256_hmac` in `../hash.rs` - HMAC-SHA256 for BRC-42 derivation

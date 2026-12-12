# BSV Module
> BSV-specific cryptographic operations for transaction signing and key management

## Overview

This module provides BSV blockchain-specific operations including transaction signature hash computation (BIP-143 style), transaction signatures with sighash scope, Schnorr zero-knowledge proofs for ECDH verification, and Shamir Secret Sharing for private key backup and recovery. All implementations maintain byte-for-byte compatibility with the TypeScript and Go BSV SDKs.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module declarations and re-exports |
| `sighash.rs` | BIP-143 style sighash computation for transaction signing: the constants, the parsed types, `parse_transaction`, `SighashParams`, the three midstate functions, the free digest functions; the module's public paths (it re-exports what its files below hold) |
| `sighash/cache.rs` | `SighashCache` (the midstates over a borrowed transaction) and `bip143_preimage`, the one writer of the BIP-143 preimage |
| `sighash/dispatch.rs` | `TxSighashCache` (the owned midstates the interpreter shares, `hashing_work`), the dispatch to the digest the node checks, the original (pre-fork) digest and its scriptCode walk, `after_last_code_separator` |
| `sighash/midstate_tests.rs` | Unit tests: parsing, the constants, the three midstate functions |
| `sighash/cache_tests.rs` | Unit tests of both caches against the free functions, the work reservation, and the original digest's scriptCode walk |
| `tx_signature.rs` | Transaction signatures with sighash scope (checksig format) |
| `schnorr.rs` | Schnorr ZK proofs for ECDH shared secret verification; `verify_proof` refuses a `z` past 32 bytes through `BigNumber::to_bytes_be_checked` (#1605) |
| `polynomial.rs` | Polynomial operations for Lagrange interpolation, `value_at` with one modular inverse for the whole call (#880); `PointInFiniteField::from_string` the reference's bounded canonical reading (#854) |
| `shamir.rs` | BRC-140 Shamir backup, the reference's writer and reader (#854); `split_private_key_with` (bsv-rs#180); `refuse_degenerate_xs` reads the whole set's x values (no zero, no repeat, #854's security fix) |
| `shamir_legacy.rs` | `recover_private_key_from_legacy_backup`: a backup bsv-rs 0.8.5 or earlier wrote, read by a deliberate call, each share bounded at the 65 bytes the old writer could write (#854) |
| `shamir_tests.rs` | `shamir.rs`'s unit tests (moved for the file-size ratchet, bsv-rs#180) |

## Key Exports

### Sighash Constants

```rust
pub const SIGHASH_ALL: u32 = 0x01;          // Sign all inputs and outputs
pub const SIGHASH_NONE: u32 = 0x02;         // Sign all inputs, no outputs
pub const SIGHASH_SINGLE: u32 = 0x03;       // Sign all inputs, matching output only
pub const SIGHASH_FORKID: u32 = 0x40;       // BSV-specific BIP-143 flag
pub const SIGHASH_ANYONECANPAY: u32 = 0x80; // Sign only this input
```

### Sighash Computation

```rust
/// Parameters for computing a sighash (derives Debug)
pub struct SighashParams<'a> {
    pub version: i32,
    pub inputs: &'a [TxInput],
    pub outputs: &'a [TxOutput],
    pub locktime: u32,
    pub input_index: usize,
    pub subscript: &'a [u8],
    pub satoshis: u64,
    pub scope: u32,
}

/// Compute sighash (returns display order, big-endian)
pub fn compute_sighash(params: &SighashParams) -> [u8; 32]

/// Compute sighash for ECDSA signing (returns internal order, little-endian)
pub fn compute_sighash_for_signing(params: &SighashParams) -> [u8; 32]

/// Build the BIP-143 preimage (the message to be hashed)
pub fn build_sighash_preimage(params: &SighashParams) -> Vec<u8>

/// Convenience: parse raw tx and compute sighash in one call
pub fn compute_sighash_from_raw(
    raw_tx: &[u8],
    input_index: usize,
    subscript: &[u8],
    satoshis: u64,
    scope: u32,
) -> Result<[u8; 32]>
```

### SighashCache (midstate reuse)

```rust
/// BIP-143 midstate cache over one transaction (rust-bitcoin pattern).
/// hashPrevouts/hashSequence/hashOutputs computed lazily ONCE per scope class
/// and reused across inputs — the free functions recompute all three per call
/// (O(n²) hashing when signing n inputs; ~9× measured at n=50).
/// Safe to serve mixed sighash scopes from one instance.
pub struct SighashCache<'t> { /* private */ }

impl<'t> SighashCache<'t> {
    pub fn new(tx: &'t RawTransaction) -> Self
    pub fn from_parts(version: i32, inputs: &'t [TxInput], outputs: &'t [TxOutput], locktime: u32) -> Self
    pub fn hash_prevouts(&mut self, scope: u32) -> [u8; 32]
    pub fn hash_sequence(&mut self, scope: u32) -> [u8; 32]
    pub fn hash_outputs(&mut self, input_index: usize, scope: u32) -> [u8; 32]
    pub fn preimage(&mut self, input_index: usize, subscript: &[u8], satoshis: u64, scope: u32) -> Result<Vec<u8>>
    pub fn sighash(&mut self, ...) -> Result<[u8; 32]>              // display order
    pub fn sighash_for_signing(&mut self, ...) -> Result<[u8; 32]>  // signing order (ECDSA)
}
```

`build_sighash_preimage` / `compute_sighash` / `compute_sighash_for_signing`
are thin wrappers over a fresh single-use cache — there is exactly one
preimage implementation. Out-of-range `input_index` is an `Err` on the cache
API (the free functions keep their historical panic).

### Transaction Structures

```rust
/// A transaction input (derives Debug, Clone)
pub struct TxInput {
    pub txid: [u8; 32],      // Previous tx ID (internal byte order)
    pub output_index: u32,
    pub script: Vec<u8>,      // scriptSig
    pub sequence: u32,
}

/// A transaction output (derives Debug, Clone)
pub struct TxOutput {
    pub satoshis: u64,
    pub script: Vec<u8>,      // scriptPubKey
}

/// A parsed raw transaction (derives Debug, Clone)
pub struct RawTransaction {
    pub version: i32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub locktime: u32,
}

/// Parse a serialized transaction
pub fn parse_transaction(raw: &[u8]) -> Result<RawTransaction>
```

### Transaction Signature

```rust
/// ECDSA signature with sighash scope for OP_CHECKSIG
/// Derives Clone, PartialEq, Eq. Implements Debug (hex-formatted) and Display.
pub struct TransactionSignature {
    // Private fields: signature (Signature), scope (u32)
}

impl TransactionSignature {
    pub fn new(signature: Signature, scope: u32) -> Self
    pub fn from_components(r: [u8; 32], s: [u8; 32], scope: u32) -> Self
    pub fn from_checksig_format(data: &[u8]) -> Result<Self>  // Empty data → blank sig

    pub fn signature(&self) -> &Signature
    pub fn scope(&self) -> u32
    pub fn r(&self) -> &[u8; 32]
    pub fn s(&self) -> &[u8; 32]

    pub fn has_low_s(&self) -> bool           // BIP-62 check
    pub fn to_low_s(&self) -> Self            // Convert to low-S form

    pub fn to_checksig_format(&self) -> Vec<u8>  // DER || sighash_byte
    pub fn to_der(&self) -> Vec<u8>
    pub fn to_compact(&self) -> [u8; 64]         // R || S
}

// Display outputs hex-encoded checksig format
impl Display for TransactionSignature { ... }

// Debug outputs struct with hex-encoded R, S, and scope
impl Debug for TransactionSignature { ... }
```

**Blank signature handling**: `from_checksig_format(&[])` creates a placeholder signature with R=1, S=1, scope=1. This is used for unsigned inputs during transaction construction.

**The DER before the scope byte (#842)**: `from_checksig_format` takes the last byte as the scope and reads the rest through `Signature::from_der`, the reference's `fromDER` (`TransactionSignature.ts:460-472` at `ts-stack@edf6e03`): a DER with other bytes before the scope byte is refused in its words; one byte alone is an empty DER, `Signature DER must start with 0x30` (`Checksig format too short` until #842). Pinned by `tests/signature_der_842.rs`.

### Schnorr ZK Proofs

```rust
/// A Schnorr zero-knowledge proof (derives Clone, Debug)
pub struct SchnorrProof {
    pub r: PublicKey,       // R = r*G (nonce commitment)
    pub s_prime: PublicKey, // S' = r*B (blinded shared secret)
    pub z: BigNumber,       // z = r + e*a mod n (response)
}

/// Schnorr ZK proof generation and verification
pub struct Schnorr;

impl Schnorr {
    /// Generate proof of private key knowledge and ECDH computation
    pub fn generate_proof(
        a: &PrivateKey,      // Prover's private key
        big_a: &PublicKey,   // Prover's public key (a*G)
        big_b: &PublicKey,   // Other party's public key
        big_s: &PublicKey,   // Shared secret (a*B)
    ) -> Result<SchnorrProof>

    /// Verify a Schnorr proof
    pub fn verify_proof(
        big_a: &PublicKey,
        big_b: &PublicKey,
        big_s: &PublicKey,
        proof: &SchnorrProof,
    ) -> bool
}
```

**Verification algorithm**:
1. Recompute challenge `e = SHA256(A || B || S || S' || R) mod n` (Fiat-Shamir)
2. Check `z*G == R + e*A`
3. Check `z*B == S' + e*S`

All points serialized in 33-byte compressed format for the challenge hash.

### Shamir Secret Sharing

BRC-140 (`key-derivation/0140.md` at `BRCs@f7f1520`), written and read as the reference does (`ts-stack@edf6e03` `PrivateKey.ts:12-118,478-623`, `Polynomial.ts:32-49`; #854).

```rust
/// A collection of key shares for recovery (derives Clone; Debug shows the
/// share count, threshold and integrity, never a share)
pub struct KeyShares {
    pub points: Vec<PointInFiniteField>,
    pub threshold: usize,
    pub integrity: String,  // hex(HASH160(compressed public key))[0:8]
}

impl KeyShares {
    pub fn new(points: Vec<PointInFiniteField>, threshold: usize, integrity: String) -> Self
    pub fn from_backup_format(shares: &[String]) -> Result<Self>   // fromBackupFormat, cell for cell
    pub fn to_backup_format(&self) -> Result<Vec<String>>          // toBackupFormat: refuses what the reader refuses
    pub fn recover_private_key(&self) -> Result<PrivateKey>        // fromKeyShares
}

/// Split a private key into shares (toKeyShares)
pub fn split_private_key(
    key: &PrivateKey,
    threshold: usize,  // 2..=255
    total: usize,      // threshold..=255
) -> Result<KeyShares>

/// The same split with its draws given (`split_private_key` draws them and
/// calls the same code; bsv-rs#180, #854): the coefficients a_1..a_{t-1}
/// (32 bytes big-endian, reduced mod p; a count other than threshold - 1 is
/// InvalidDataLength, a coefficient 0 mod p CryptoError), the split's HMAC
/// seed and one 32-byte draw per coordinate attempt (running out is
/// `Shamir coordinate draws exhausted`)
pub fn split_private_key_with(
    key: &PrivateKey,
    threshold: usize,
    total: usize,
    coefficients: &[[u8; 32]],
    seed: &[u8; 64],
    draws: &[[u8; 32]],
) -> Result<KeyShares>

/// A backup bsv-rs 0.8.5 or earlier wrote (a 4-base58-character tag): the
/// key, never a KeyShares, so the old form is never written again. This
/// crate's addition, kept, not deprecated.
pub fn recover_private_key_from_legacy_backup(shares: &[String]) -> Result<PrivateKey>
```

**The writer** (`toKeyShares`, `PrivateKey.ts:478-538`): the secret the constant term of a polynomial of random coefficients; each share's x by BRC-140's procedure, `HMAC-SHA-512(seed, [i, attempt, 32 fresh bytes]) mod p` over a 64-byte seed per split, drawn again when 0 or already used, the attempt after the fifth refused (`Failed to generate unique x coordinate after 5 attempts`); the tag `hex(HASH160(compressed public key))[0:8]`. The parameters refused in the reference's words and order: `threshold must be at least 2`, `totalShares must be at least 2`, `threshold should be less than or equal to totalShares`, `threshold and totalShares cannot exceed 255`.

**The reader** (`fromBackupFormat`, `PrivateKey.ts:55-102`), each refusal naming the share by its index, never its text: 1 to 255 shares (`shares must contain from 1 to 255 entries`); a share over 256 UTF-16 code units (`Invalid share format in share N`); four fields (`Invalid share format in share N. Expected format: "x.y.t.i"`); x and y 1 to 64 base58 characters, the threshold 2 to 255 with no sign or leading zero, the tag 8 lowercase hex digits (`Invalid canonical share data in share N`); `Threshold mismatch in share N`, then `Integrity mismatch in share N`; the point through `PointInFiniteField::from_string` (129 characters at most, its own text again: a leading `1` or a coordinate at or above p refused, `Finite-field point must use a bounded canonical Base58 representation`). Recovery (`fromKeyShares`, `:575-623`): the collection checked as the writer checks it, `At least T shares are required to reconstruct the private key`, the leading T points' coordinates in `[0, p)` (`share coordinates must be canonical field elements`), every share's x non-zero and distinct in the whole set, past the threshold window (#854's security fix: `Zero x coordinate in share N`, `Duplicate share detected, each must be unique.`, one scan `refuse_degenerate_xs` shared with the reader and the legacy door), `f(0)` read modulo n, `Integrity hash mismatch` (a secret of 0 modulo n refused in those words, never returned, #854's fold). Shares past the threshold are not interpolated, but their x values are read. Refused at the door besides: the reader reads the same scan after every share parses.

**The legacy reader** (`shamir_legacy.rs`): only what the old writer wrote: 1 to 255 shares, each at most 65 bytes (refused on its length before it is split: `Share N is longer than any legacy share (65 bytes): check it for spaces or a line break around or inside it; a share with an 8-hex-digit tag is BRC-140's, read with KeyShares::from_backup_format`) and of four fields, canonical base58 x and y, a threshold of 2 to 255, a tag of exactly 4 base58 characters (`base58(sha256(key bytes))[..4]`) the same on every share; refuses a BRC-140 share in words naming `KeyShares::from_backup_format`, a zero x (`Zero x coordinate in legacy share N`) and duplicates in the whole set (`Duplicate legacy share detected, each must be unique.`, #854's security fix) and too few shares, and checks the old tag. Pinned by `tests/shamir_backup_854.rs` (16 tests) on six share sets the published 0.8.5 wrote; the writer's coordinates by the reference's `toKeyShares` fed the same draws (the vector's `fold_854.coordinates` and, of counting bytes, `fold2_854.coordinates`); `coordinate`'s retry arms at its seam (`shamir_tests.rs`). A secret of 0 modulo n is refused in the legacy reader's own words, `Legacy integrity check failed`. Whitespace that keeps an old share within 65 bytes is refused as `Invalid legacy share data in share N`.

### Polynomial Operations

```rust
/// A point in a finite field (for Shamir shares)
/// Derives Clone, PartialEq, Eq. Implements Display (same as to_point_string, the
/// share's text) and a Debug showing x and `y: <redacted>`.
pub struct PointInFiniteField {
    pub x: BigNumber,
    pub y: BigNumber,
}

impl PointInFiniteField {
    pub fn new(x: BigNumber, y: BigNumber) -> Self   // Reduces mod secp256k1 prime
    pub fn from_string(s: &str) -> Result<Self>       // "base58(x).base58(y)", the reference's bounded canonical reading (#854)
    pub fn to_point_string(&self) -> String
}

/// Polynomial for Lagrange interpolation (derives Clone; Debug shows the point
/// count and threshold, never a point)
pub struct Polynomial {
    pub points: Vec<PointInFiniteField>,
    pub threshold: usize,
}

impl Polynomial {
    pub fn new(points: Vec<PointInFiniteField>, threshold: usize) -> Self
    pub fn value_at(&self, x: &BigNumber) -> BigNumber  // Lagrange interpolation
}
```

**Lagrange interpolation formula**: `y = Σ(i=0..t-1) y_i * Π(j≠i) (x - x_j) / (x_i - x_j)`, all arithmetic mod secp256k1 prime, over the leading `min(points.len(), threshold)` points. Since #880 `value_at` takes ONE modular inverse per call where the reference's `valueAt` (`ts-stack@edf6e03` `Polynomial.ts:120-136`) and go-sdk (`primitives/keyshares/polynomial.go:82-106` at `2ca481c`) take one per ordered pair: `N_i = Π(j≠i) (x - x_j)` by prefix and suffix products, `D_i = Π(j≠i) (x_i - x_j)`, the non-zero `D_i` inverted together (Montgomery's batch inversion), `term_i = y_i * N_i * D_i^-1`. The value is the pairwise loop's on every input: a point whose x repeats another used point's (`D_i` = 0, never fed to the batch) contributes 0, as the per-pair zero inverse did; no points answers 0, one its `y mod p`; unreduced or negative coordinates and any `x` reduced as before. Not constant time (it never was: `num-bigint`); every inverse's input and the one data branch (`D_i == 0`) are functions of the x coordinates alone, a `y` entering only as a factor. Pinned by `tests/shamir_interpolation_880.rs` (the pairwise loop kept there as the oracle).

## Internal Functions

These are not publicly exported but are key to understanding the implementation:

| Function | File | Purpose |
|----------|------|---------|
| `compute_hash_prevouts()` | sighash.rs | SHA256d of all input outpoints (zeros if ANYONECANPAY) |
| `compute_hash_sequence()` | sighash.rs | SHA256d of all input sequences (zeros if ANYONECANPAY/SINGLE/NONE) |
| `compute_hash_outputs()` | sighash.rs | SHA256d of outputs (all, single, or zeros depending on scope) |
| `compute_challenge()` | schnorr.rs | Fiat-Shamir challenge: `SHA256(A\|\|B\|\|S\|\|S'\|\|R) mod n` |
| `evaluate_polynomial()` | shamir.rs | Horner's method polynomial evaluation mod prime |
| `integrity_of()` | shamir.rs | BRC-140's tag: `hex(HASH160(compressed public key))[0:8]` |
| `coordinate()` | shamir.rs | BRC-140's x: `HMAC-SHA-512(seed, [i, attempt, draw]) mod p`, at most 5 attempts |
| `interpolate()` | shamir.rs | `fromKeyShares`' checks and `f(0) mod n`, `None` for 0, shared with the legacy reader |
| `refuse_degenerate_xs()` | shamir.rs | #854's security fix: the whole set's x values, no zero and no repeat, at the reader and both recovery doors |
| `legacy_integrity()` | shamir_legacy.rs | The old tag: leading 4 chars of `base58(sha256(key_bytes))` |

## Usage

### Computing a Sighash

```rust
use bsv_rs::primitives::bsv::sighash::{
    compute_sighash, parse_transaction, SighashParams,
    SIGHASH_ALL, SIGHASH_FORKID,
};

// Parse raw transaction bytes
let raw_tx = hex::decode("0100000001...").unwrap();
let tx = parse_transaction(&raw_tx).unwrap();

// The subscript is typically the scriptPubKey of the UTXO being spent
let subscript = hex::decode("76a914...88ac").unwrap();

// Compute sighash for input 0
let sighash = compute_sighash(&SighashParams {
    version: tx.version,
    inputs: &tx.inputs,
    outputs: &tx.outputs,
    locktime: tx.locktime,
    input_index: 0,
    subscript: &subscript,
    satoshis: 100_000,  // Value of the UTXO being spent
    scope: SIGHASH_ALL | SIGHASH_FORKID,
});
```

### Creating and Parsing Transaction Signatures

```rust
use bsv_rs::primitives::bsv::tx_signature::TransactionSignature;
use bsv_rs::primitives::bsv::sighash::{SIGHASH_ALL, SIGHASH_FORKID};

// Parse from checksig format (DER || sighash_byte)
let checksig_bytes = hex::decode("3044...41").unwrap();
let tx_sig = TransactionSignature::from_checksig_format(&checksig_bytes).unwrap();

// Check sighash type
let scope = tx_sig.scope();
if scope & 0xff == SIGHASH_ALL | SIGHASH_FORKID {
    println!("Standard BSV signature");
}

// Ensure low-S form (BIP-62 compliance)
let normalized = tx_sig.to_low_s();

// Encode back to checksig format for use in scripts
let encoded = normalized.to_checksig_format();

// Display as hex string
println!("{}", tx_sig);  // Outputs hex-encoded checksig format
```

### Proving ECDH Computation with Schnorr

```rust
use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::bsv::schnorr::Schnorr;

// Alice and Bob have key pairs
let alice = PrivateKey::random();
let bob = PrivateKey::random();

// Alice computes shared secret
let shared = alice.derive_shared_secret(&bob.public_key()).unwrap().to_point(); // SharedSecret to PublicKey (#843d6)

// Alice generates a proof she knows her private key and computed S correctly
let proof = Schnorr::generate_proof(
    &alice,
    &alice.public_key(),
    &bob.public_key(),
    &shared,
).unwrap();

// Anyone can verify without learning Alice's private key
let valid = Schnorr::verify_proof(
    &alice.public_key(),
    &bob.public_key(),
    &shared,
    &proof,
);
assert!(valid);
```

### Splitting and Recovering Private Keys

```rust
use bsv_rs::primitives::bsv::shamir::{split_private_key, KeyShares};
use bsv_rs::primitives::ec::PrivateKey;

// Generate a key to protect
let key = PrivateKey::random();

// Split into 5 shares with threshold of 3
let shares = split_private_key(&key, 3, 5).unwrap();

// Export to backup format for storage
let backup: Vec<String> = shares.to_backup_format().unwrap();
// Each string: "base58(x).base58(y).threshold.integrity"

// Later, recover from any 3 shares
let subset = KeyShares::from_backup_format(&backup[0..3]).unwrap();
let recovered = subset.recover_private_key().unwrap();

assert_eq!(key.to_bytes(), recovered.to_bytes());
```

## BIP-143 Preimage Format

The sighash preimage follows this exact layout (used by `build_sighash_preimage`):

| Field | Size | Description |
|-------|------|-------------|
| nVersion | 4 bytes LE | Transaction version |
| hashPrevouts | 32 bytes | SHA256d of all outpoints (or zeros) |
| hashSequence | 32 bytes | SHA256d of all sequences (or zeros) |
| outpoint | 36 bytes | txid (32) + output index (4) of the input being signed |
| scriptCode | varint + N bytes | The subscript for signing |
| value | 8 bytes LE | Satoshi value of the input being spent |
| nSequence | 4 bytes LE | Sequence of the input being signed |
| hashOutputs | 32 bytes | SHA256d of outputs (all, single, or zeros) |
| nLocktime | 4 bytes LE | Transaction locktime |
| sighash type | 4 bytes LE | Sighash scope flags |

## Sighash Types Explained

| Type | Value | Description |
|------|-------|-------------|
| `SIGHASH_ALL` | 0x01 | Sign all inputs and all outputs (most common) |
| `SIGHASH_NONE` | 0x02 | Sign all inputs, allow anyone to modify outputs |
| `SIGHASH_SINGLE` | 0x03 | Sign all inputs, only the output at same index |
| `SIGHASH_FORKID` | 0x40 | BSV flag for BIP-143 style hashing (required) |
| `SIGHASH_ANYONECANPAY` | 0x80 | Sign only this input, allow others to add inputs |

Common combinations:
- `SIGHASH_ALL | SIGHASH_FORKID` (0x41) - Standard BSV signature
- `SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_ANYONECANPAY` (0xC1) - Crowdfunding

Base type extraction uses `SIGHASH_BASE_MASK` (0x1F) internally.

## Backup Format

Shamir shares use BRC-140's text for storage:

```
base58(x).base58(y).threshold.integrity
```

Example (BRC-140's, threshold 3): `45s4vLL2hFvqmxrarvbRT2vZoQYGZGocsmaEksZ64o5M.A7nZrGux15nEsQGNZ1mbfnMKugNnS6SYYEQwfhfbDZG8.3.2f804d43`

- `45s4vL...`: the x-coordinate, drawn by BRC-140's HMAC procedure (never 1..n)
- `A7nZrG...`: the y-coordinate (the share's value)
- `3`: threshold (minimum shares needed), 2 to 255
- `2f804d43`: the integrity tag, the leading 8 hex digits of HASH160 of the compressed public key

A share whose tag is 4 base58 characters (`...2.GuMr`) was written by bsv-rs 0.8.5 or earlier; `from_backup_format` refuses it and `recover_private_key_from_legacy_backup` recovers its key.

## Security Notes

### Sighash
- Always include `SIGHASH_FORKID` for BSV transactions
- `compute_sighash` returns display order (reversed); use `compute_sighash_for_signing` for ECDSA
- `compute_sighash_from_raw` validates input_index is within range

### Transaction Signatures
- Always normalize to low-S form for BIP-62 compliance using `to_low_s()`
- Check with `has_low_s()` before broadcasting
- `from_checksig_format` re-exports sighash constants for convenience

### Schnorr Proofs
- Proofs are non-transferable (bound to specific public keys A and B)
- Uses Fiat-Shamir heuristic for non-interactive verification
- Challenge hash: `SHA256(A || B || S || S' || R) mod n` (5 compressed points, 165 bytes)
- Both parties can independently generate and verify proofs for the same shared secret

### Shamir Secret Sharing
- Threshold must be >= 2 and <= 255 (1-of-N is just copying)
- All arithmetic is modulo the secp256k1 field prime
- Polynomial coefficients, the coordinates' seed and their draws from the crate's one random source (`primitives::random`; the coefficients by its fallible key rejection loop), a failed draw the source's error
- Store shares in separate secure locations
- Never store more than (threshold - 1) shares together
- No share is printed by `Debug` (`KeyShares`, `PointInFiniteField`, `Polynomial`; `tests/secret_debug.rs`, the secret Debug lane of 2026-11-10); `to_backup_format` and `Display` are the explicit conversions
- No share is printed by an error: every refusal of either reader names the share by its index, in the reference's words (the legacy reader's in this crate's); `tests/secret_debug.rs`' door table runs both readers on malformed forms of a real share
- Duplicate shares among the leading `threshold` are refused (`Duplicate share detected, each must be unique.`)
- Providing more shares than threshold works (only first `threshold` points are used)

## Testing

| File | Tests | Coverage |
|------|-------|----------|
| `sighash/midstate_tests.rs` | 8 unit tests | Parsing, constants, hash component conditions, output modes |
| `sighash/cache_tests.rs` | 10 unit tests | Both caches equal to the free functions for every scope, the work reservation, a push ending the scriptCode written whole |
| `tx_signature.rs` | 6 unit tests | Roundtrip, blank sig, scope values, low-S |
| `schnorr.rs` | 7 unit tests | Roundtrip, wrong inputs, mutual verification, deterministic challenge |
| `polynomial.rs` | 8 unit tests | Linear/quadratic/constant polys, large numbers, string roundtrip, invalid format |
| `shamir_tests.rs` | 34 unit tests | Split/recover, backup format, edge cases, parameter validation, the share fields' grammars and the BRC-140 tag, `coordinate`'s retry arms at its seam (#854) |

Cross-SDK sighash test vectors (500 vectors) are in `tests/vectors/` and exercised by integration tests.

## Related Documentation

- `../CLAUDE.md` - Primitives module documentation
- `../ec/CLAUDE.md` - Elliptic curve operations (PrivateKey, PublicKey, Signature)
- `/CLAUDE.md` - Root SDK documentation

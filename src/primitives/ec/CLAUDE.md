# Elliptic Curve Cryptography (secp256k1)
> Private and public keys, ECDSA signatures, ECDH and BRC-42 key derivation

## What it does

This module holds the secp256k1 keys every other part of the crate signs and derives with. A `PrivateKey` signs a 32-byte hash (RFC 6979 nonces, low-S output), exports itself as WIF, and computes ECDH shared secrets and BRC-42 child keys. A `PublicKey` verifies signatures, makes P2PKH addresses, and does the point arithmetic BRC-42 needs. A `Signature` reads and writes DER and the compact form (r then s, 32 bytes each). The curve math is the `k256` crate's; this module adds the reference's encodings, its checks and the rules that keep secrets out of logs and out of timing.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; re-exports `PrivateKey`, `PublicKey`, `SharedSecret`, `Signature`, `sign`, `verify`, `recover_public_key`, `calculate_recovery_id` |
| `private_key.rs` | `PrivateKey`: generation, WIF, signing, ECDH, BRC-42 child derivation, and the crate-private `secret_scalar` |
| `public_key.rs` | `PublicKey`: the strict byte reader, serialization, addresses, verification, point arithmetic, BRC-42 child derivation; its unit tests are `public_key_tests.rs` |
| `public_key_tests.rs` | `public_key.rs`'s unit tests: parsing, compression and coordinates, addresses, point arithmetic, validity and off-curve keys |
| `public_key_forms.rs` | How `PublicKey::from_hex` reads a key string: the reference's lenient forms (see "Reading a public key" below) |
| `shared_secret.rs` | `SharedSecret`, the ECDH result (see "Secrets" below) |
| `signature.rs` | `Signature`: DER and compact forms, low-S |
| `signature_der.rs` | The one copy of the reference's DER signature reading (`Signature.fromDER`), crate-visible: `read` answers R and S. `Signature::from_der`, the script interpreter's signature reading (`script/spend/signature_read.rs`) and the wallet wire's re-encoding of a reference signature read through it |
| `signature_der_tests.rs` | `signature_der.rs`'s unit tests, one per branch of the reader; the recorded cells are `tests/vectors/signature_der_842.json`, asserted by `tests/signature_der_842.rs` |
| `ecdsa.rs` | The free functions `sign`, `verify`, `recover_public_key`, `calculate_recovery_id` |

## The types

| Type | What it is | Traits |
|------|------------|--------|
| `PrivateKey` | A scalar in `[1, n-1]`. Built by `random`, `from_bytes` (exactly 32 bytes), `from_hex` (64 hex characters) or `from_wif` (Base58Check, prefix `0x80` or `0xef`); written by `to_bytes`, `to_hex`, `to_wif` (mainnet, compressed) and `to_wif_with_prefix` | `Clone`; `Debug` shows the public key only; `PartialEq`/`Eq` in constant time; the secret is wiped on drop |
| `PublicKey` | A curve point. Read by `from_bytes` (33 or 65 bytes, strict) or `from_hex` (lenient); written by `to_compressed`, `to_uncompressed`, `to_hex` (compressed), `to_hex_uncompressed`; `x`, `y`, `y_is_even`; `hash160`, `to_address` (P2PKH mainnet), `to_address_with_prefix`; `mul_scalar`, `add`, `from_scalar_mul_generator`; `is_valid` is always `true`, since a key that is not on the curve is refused when it is read, as Go's `Validate` and the reference's `validate` answer | `Clone`, `Debug` and `Display` (compressed hex), `PartialEq`/`Eq` in constant time over the compressed bytes, `Hash`, `Serialize`/`Deserialize` |
| `Signature` | R and S, 32 bytes each. `new`, `from_der`, `from_compact`, `from_compact_slice`; `r`, `s`; `to_der` (always low-S), `to_compact`; `is_low_s`, `to_low_s`; `verify` | `Clone`, `Debug` (R and S in hex), `Display` (DER hex), `PartialEq`/`Eq` |
| `SharedSecret` | The ECDH point both `derive_shared_secret` functions return | see "Secrets" |

`recover_public_key` takes a recovery id of 0 or 1; `calculate_recovery_id` finds the one that gives a known key.

## Formats

- **DER.** `30 <len> 02 <r_len> <r> 02 <s_len> <s>`. `from_der` is the reference's `fromDER`: the length must be exact, lengths are short-form, an integer carries no unneeded leading zero, and an R or S longer than 32 bytes is refused (a stated difference, `docs/DIVERGENCES.md`). `to_der` writes minimal integers, adds a `00` where the high bit is set, always writes the low-S form, and writes a zero S as `02 00`, as the reference's `toDER` does.
- **Low S.** `is_low_s` and `to_low_s` (used by `to_der`, `Display` and `TransactionSignature`) read S on the curve library's scalar field (`k256::Scalar`): an S with `n/2 < S < n` becomes `n - S`, and an S at or past the order is written as given, as the reference does. `tests/signature_low_s_1457.rs` pins this against a `BigNumber` oracle.
- **serde.** A `PublicKey` serializes as its compressed hex (66 characters) and deserializes strictly (`from_strict_hex`: the hex decoded, then `from_bytes`), never through the lenient `from_hex`, since the reference's argument validators are strict.

## Reading a public key

There are two readers and they differ on purpose.

- `from_bytes` is strict: compressed or uncompressed, coordinates below p. It refuses a SEC 1 tag `05` (which `k256` would read as a compact point) before `k256` sees it, in the lenient reader's words, `Invalid public key encoding: unknown point format`. Pinned by `tests/primitives_sec1_tag_05_550.rs` (the vector `sec1_tag_05_550.json`, recorded from the reference under Node 22 at every site that reads a key through it).
- `from_hex` reads a key string as the reference's `PublicKey.fromString` does: an odd-length string read with a leading `0`, a hybrid key (`06`/`07`) whose prefix names y's parity, and a coordinate at or above p reduced. The point kept is the reduced one, and `to_hex` writes the strict form back. The code is `public_key_forms.rs` alone: `from_reference_der` (crate-visible under `overlay` or `script`) is its byte half, and the six PushDrop token readers read their point words through it (`script::templates::pushdrop_position::point_message`). Pinned by `tests/primitives_public_key_forms_498.rs` (the vector `public_key_forms_498.json`, recorded from the reference under Node 22).

## BRC-42 key derivation

Two parties who know each other's public keys derive matching child keys for an invoice number.

- **Private child:** `shared = other_pubkey * self`; `hmac = HMAC-SHA256(key = shared compressed, data = invoice_number)`; `child = (self + hmac) mod n`.
- **Public child:** `shared = self * other_privkey`; the same HMAC; `child = self + G * hmac`.

The HMAC's key is the compressed shared secret and its data the invoice number's bytes (Go's `Sha256HMAC(invoiceNumberBin, sharedSecret.Compressed())` takes them as data, key). `derive_child` takes no shared-secret cache callbacks, where the reference's `deriveChild` takes two optional ones; the row in `docs/DIVERGENCES.md` says why no derived key differs.

## Secrets

These are the module's safety rules; each is held by the test named.

- **A private key never prints.** `PrivateKey`'s `Debug` shows only the public key. `SharedSecret`'s `Debug` writes `SharedSecret { .. }`, and the secret leaves only through `to_compressed`, `x` and `to_point`, each a deliberate reveal. `SharedSecret` has no `Display`, `Hash`, serde, `Deref`, `AsRef`, `Default`, conversion into a `PublicKey` or public constructor (`from_point` is crate-only); five `compile_fail` doc tests and `tests/arch_shared_secret_843d6.rs` hold that surface. Its point is not wiped on drop.
- **Comparisons are constant time.** `PrivateKey`, `PublicKey` and `SharedSecret` equality go through `subtle::ConstantTimeEq`.
- **A secret scalar is lent, never copied out.** A point is multiplied by a private key through the crate-private `PublicKey::mul_secret`, which reads `PrivateKey::secret_scalar()` (a `Zeroizing<NonZeroScalar>`, wiped on drop). No library code in the crate passes `to_bytes()` to `mul_scalar`, and the Schnorr proof's `z = r + e*a` and the RPuzzle signer read their scalars through `secret_scalar` too (`tests/arch_ecdh_secret_hygiene_912.rs`). `mul_scalar` with a private key's bytes is still public, and gives the ECDH secret as a `PublicKey`: that is stated in its docs.
- **Key arithmetic stays on the scalar field.** BRC-42's `(self + hmac) mod n` (`private_key.rs`, `public_key.rs`) runs on `k256::Scalar`, which reduces modulo the order in constant time, never on the general `BigNumber`. `tests/arch_secret_scalar_arithmetic_1457.rs` holds that the key-derivation files name no `BigNumber`.
- **Signing is deterministic.** `PrivateKey::sign` takes its nonce by RFC 6979 through `k256`'s `SigningKey::sign_prehash`, which rules out a reused nonce, and returns the low-S form.

## How to change it safely

1. Read the reference first (`ts-stack` `primitives/PrivateKey.ts`, `PublicKey.ts`, `Signature.ts`, `Point.ts`), then Go's `primitives/ec/`. A reading or an error text that differs is a row of `docs/DIVERGENCES.md`.
2. A new way to read a key or a signature goes through `public_key_forms.rs` or `signature_der.rs`, the one copy of each check; never write a second reader.
3. A new function that touches a private scalar reads it through `secret_scalar` and computes on `k256::Scalar`; the two architecture tests above fail otherwise.
4. Nothing here panics on input and nothing indexes without `get` (the rule and its test are in `../CLAUDE.md`, "Rules", rule 1).
5. The fuzz targets that reach these readers are listed in `fuzz/fuzz_targets/CLAUDE.md`; run them when you change a reader.

## Related

- `../CLAUDE.md`: the primitives module, its hashes and encodings, and the rules every file here keeps.
- `../hash.rs`: `sha256_hmac`, the HMAC of BRC-42.

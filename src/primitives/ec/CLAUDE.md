# Rules

Reference: ts-stack packages/sdk/src/primitives/ PrivateKey.ts, PublicKey.ts, Signature.ts and Point.ts, then go-sdk primitives/ec/.

## Secrets

1. A private key never prints. `PrivateKey`'s `Debug` shows only the public key; `SharedSecret`'s writes `SharedSecret { .. }`, and it has no `Display`, `Hash`, serde, `Deref`, `AsRef`, `Default`, conversion into a `PublicKey` or public constructor (`tests/secret_debug.rs`, `tests/arch_secret_debug.rs`, `tests/arch_shared_secret_843d6.rs`).
2. `PrivateKey`, `PublicKey` and `SharedSecret` equality goes through `subtle::ConstantTimeEq` (`PrivateKey` and `SharedSecret`: `tests/arch_constant_time_compare_1330.rs`; `PublicKey`: `tests/arch_ecdh_secret_hygiene_912.rs`; `SharedSecret` also: `tests/arch_shared_secret_843d6.rs`).
3. A secret scalar is lent, never copied out: a point is multiplied by a private key through `PublicKey::mul_secret`, which reads `PrivateKey::secret_scalar()`, and no library code passes `to_bytes()` to `mul_scalar` (`tests/arch_ecdh_secret_hygiene_912.rs`).
4. Key arithmetic stays on `k256::Scalar`, never on `BigNumber` (`tests/arch_secret_scalar_arithmetic_1457.rs`). A BRC-42 child's arithmetic is in `derive_child_from_secret` alone (`PrivateKey`'s and `PublicKey`'s), over the 33 bytes `PublicKey::write_shared_secret` writes where its caller holds them, every temporary in `Zeroizing`; a secret held in place is cleared by `primitives::wipe::wipe`, never by a plain store (`src/wallet/cached_key_deriver_secret_tests.rs`, `tests/wallet_cached_secret_92.rs`).
5. `PrivateKey::sign` takes its nonce by RFC 6979 through `ecdsa::hazmat::sign_prehashed_rfc6979` over the lent secret scalar, the call `k256`'s `sign_prehash` makes, with no signing key built, and returns the low-S form (`tests/ec_tests.rs`, `tests/signature_low_s_1457.rs`, `tests/primitives_sign_scalar_92.rs`).

## Reading keys and signatures

6. `PublicKey::from_bytes` is strict and refuses a SEC 1 tag `05` before `k256` sees it (`tests/primitives_sec1_tag_05_550.rs`); `from_hex` reads as the reference's `PublicKey.fromString`, in `public_key_forms.rs` alone (`tests/primitives_public_key_forms_498.rs`). A new way to read a key or a signature goes through `public_key_forms.rs` or `signature_der.rs`; never write a second reader.
7. A `PublicKey` deserializes strictly, never through the lenient `from_hex`, since the reference's argument validators are strict (`tests/auth_serde_key_strictness_498.rs`).
8. `from_der` refuses an R or S longer than 32 bytes, a stated difference in `docs/DIVERGENCES.md` (`tests/signature_der_842.rs`).
9. Low S is read on `k256::Scalar`; an S at or past the order is written as given, as the reference does (`tests/signature_low_s_1457.rs`).
10. A scalar given as raw bytes is read through the one helper `bytes_to_scalar`, which reduces it modulo the order: `PublicKey::mul_scalar`, `PublicKey::from_scalar_mul_generator` and any new door of that shape (`src/primitives/ec/public_key_tests.rs`).

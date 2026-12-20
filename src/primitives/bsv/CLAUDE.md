# Rules

Reference: ts-stack packages/sdk/src/primitives/ TransactionSignature.ts, PrivateKey.ts and Polynomial.ts; BRC-140 (key-derivation/0140.md) for the Shamir backup; then go-sdk primitives/.

## Sighash and signatures

1. `bip143_preimage` is the one writer of the BIP-143 preimage: the free sighash functions are thin wrappers over a fresh single-use cache, and one cache is safe to serve mixed sighash scopes (`src/primitives/bsv/sighash/cache_tests.rs`).
2. `from_checksig_format` takes the last byte as the scope and reads the rest through `Signature::from_der`, the reference's `fromDER`: a DER with other bytes before the scope byte is refused in its words (`tests/signature_der_842.rs`).

## Schnorr

3. `Schnorr::verify_proof` refuses a `z` past 32 bytes through `BigNumber::to_bytes_be_checked` (`tests/push_framing_and_checked_bytes_1605.rs`).
4. A Schnorr proof is non-transferable: bound to the public keys A and B (no test: only the unit tests inside `schnorr.rs` hold it, a file the guides check does not read as a test file).

## Shamir

5. The backup is BRC-140, written and read as the reference does, its parameters refused in the reference's words and order (`tests/shamir_backup_854.rs`).
6. Every share's x is non-zero and distinct in the whole set, past the threshold window, checked by the one scan `refuse_degenerate_xs` at the reader and both recovery doors (`tests/shamir_backup_854.rs`, `tests/shamir_interpolation_880.rs`).
7. A secret of 0 modulo n is refused, never returned, and in the legacy reader in its own words, `Legacy integrity check failed` (`tests/shamir_backup_854.rs`).
8. No share is printed by `Debug` (`KeyShares`, `PointInFiniteField`, `Polynomial`) or by an error: every refusal of either reader names the share by its index; `to_backup_format` and `Display` are the explicit conversions (`tests/secret_debug.rs`).
9. `Polynomial::value_at` answers the pairwise loop's value on every input (`tests/shamir_interpolation_880.rs`).
10. `PointInFiniteField`'s equality compares its coordinates, and the legacy reader its integrity tag, through `subtle::ConstantTimeEq`, as the crate's other comparisons of secret values are; the point's verdict is unchanged, two points equal exactly when both coordinates are (`tests/arch_constant_time_compare_1330.rs`).

## The node's verdict

11. A change to what the signature hash's writers answer follows rule 16 of `src/script/CLAUDE.md` (no test: that rule is a duty of whoever changes them, and no machine reads it).

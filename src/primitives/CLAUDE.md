# BSV Primitives Module
> Hashes, keys, signatures, encodings, big numbers and the symmetric cipher

## What it does

Every other module stands on this one. It holds:

- the hashes (SHA-1, SHA-256, SHA-512, RIPEMD-160, `sha256d`, `hash160`), HMAC, PBKDF2 and HKDF;
- the secp256k1 keys and signatures, ECDH and BRC-42 key derivation (`ec/`, its own guide);
- the BSV-specific pieces built on them: sighash digests, transaction signatures, Schnorr proofs, Shamir backups (`bsv/`, its own guide);
- P-256 keys and signatures (`p256.rs`);
- AES-256-GCM in the reference's form (`SymmetricKey`);
- the text encodings (hex, Base58, Base58Check, Base64, UTF-8) and the binary `Reader` and `Writer` with Bitcoin's varints;
- `BigNumber`, `U256`, HMAC-DRBG, the crate's one random source and its seeded hasher.

Each answer is byte for byte the reference's (`ts-stack`'s `primitives/`, then go-sdk's) on the shared vectors. The public items and their signatures are listed in `docs/public-surface.txt`, and each carries its own doc example; `mod.rs` re-exports the common ones.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module declarations and re-exports |
| `hash.rs` | The hashes, HMAC, PBKDF2 and HKDF (RFC 5869). Every HMAC and HKDF is keyed through one private helper, `keyed_mac`, which holds the module's one `expect` with its reason written beside it (an HMAC takes a key of any length) |
| `hash_tests.rs`, `hash_hmac_kdf_tests.rs` | `hash.rs`'s unit tests: the single and incremental hashes, hash160, HMAC and PBKDF2, HKDF, `keyed_mac` against a hand-keyed HMAC for every key length past both block sizes, and RFC 4231's vectors |
| `hash_state.rs` | `SeededState`, the hasher every hashed collection in the library uses, and the `SeededHashMap`, `SeededHashSet` and `SeededIndexMap` aliases (see "Rules" below) |
| `hash_state_short_write_tests.rs` | `hash_state.rs`'s unit tests of the integer writes, compared with the standard hasher, and the check that the hasher is SipHash-1-3 |
| `random.rs` | The library's one source of randomness (see "Rules" below) |
| `random_tests.rs` | `random.rs`'s unit tests: the change digit's spread, and each caller's answer to a failed draw |
| `symmetric.rs` | `SymmetricKey`: AES-256-GCM in the reference's form |
| `symmetric_tests.rs`, `symmetric_aesgcm_tests.rs` | `SymmetricKey`'s unit tests: constructors, round trips and refusals, the cross-SDK vectors, tampering |
| `encoding.rs` | Hex, Base58, Base58Check, Base64 and UTF-8, and the public paths of `encoding/` |
| `encoding/reader.rs` | `Reader` (the varint readers among its methods), `bounded_capacity`, the crate-private `fixed_bytes` |
| `encoding/writer.rs` | `Writer`, `MAX_COMPACT_SIZE`, `var_int_len`, `to_var_int`, `from_var_int` |
| `encoding/text_tests.rs`, `encoding/binary_tests.rs` | The encodings' unit tests: the text forms; `Reader`, `Writer`, the varints and the reference's cases |
| `narrow.rs` | `saturating_usize` and `saturating_byte_count`, the one way a full-width count is narrowed to an index (see "Rules") |
| `u256.rs` | `U256`, the fixed-width number of block targets and chain work, as the node's `arith_uint256` computes |
| `bignum.rs` | `BigNumber`: construction, byte and text forms, traits. Its value lives in an engine reached only through `engine::E`. `to_bytes_be_checked` writes a value in a given length or answers `None` where `to_bytes_be` would panic |
| `bignum_arith.rs` | `BigNumber`'s arithmetic, comparisons, modular arithmetic, curve constants and conversions |
| `bignum_inner.rs` | `BigNumber`'s inner value, lent inside the crate alone, under `script` |
| `bignum_engine.rs` | The default engine: `num-bigint`'s `BigInt`, one function per operation `BigNumber` asks for. Where an operand is owned, the answer is written into its buffer, so it allocates no more than the code did before the engine was split out (`tests/bignumber_owned_arithmetic_heap.rs`) |
| `bignum_engine_int.rs` | The engine under the unstable `a8-numbers` feature: the same functions on the crate-private `Int` of `number/`, with the same answers |
| `bignum_oracle.rs` | Unit tests with `a8-numbers` alone: `bignum.rs` built a second time on the default engine, as the oracle of the differential below |
| `bignum_differential_tests.rs` | Unit tests with `a8-numbers` alone: every public `BigNumber` operation on the two engines, compared on boundary values and generated ones |
| `bignum_tests.rs`, `bignum_extended_tests.rs` | `BigNumber`'s unit tests, base cases and edge cases |
| `drbg.rs` | `HmacDrbg`, NIST SP 800-90A's HMAC-DRBG, public for callers; no signer of the crate uses it (`PrivateKey::sign` takes its RFC 6979 nonce from `k256`); not a general random source |
| `p256.rs` | P-256 (secp256r1): `P256PrivateKey`, `P256PublicKey`, `P256Signature` and four convenience functions. `sign_hash` keeps one `expect` with its reason and a `# Panics` section |
| `p256_tests.rs` | `p256.rs`'s unit tests: keys, signing, DER and compact forms, low-S against a hand-written `n - S` |
| `ec/` | secp256k1 keys, ECDSA, ECDH, BRC-42: `ec/CLAUDE.md` |
| `bsv/` | Sighash, transaction signatures, Schnorr proofs, Shamir backups: `bsv/CLAUDE.md` |

### number/ (the unstable number engine)

`number/` is built only with the unstable `a8-numbers` feature, off by default and not in `full` (the root guide's "Features"). It holds `Int`, the script interpreter's integer under that feature: an `i128` held inline for every script number of up to 16 bytes, and a large form for every other value. Nothing in it is part of the public API (its one `pub` item, `number_engine_mul_agree_for_test`, exists only under `internal-test-doors`); nothing panics or asserts at run time (`tests/arch_number_engine_no_panic_514.rs`); every buffer is asked of the allocator first, and a refusal is an `Err`. The design and the thresholds' sweeps are `docs/a8/`.

| File | Purpose |
|------|---------|
| `mod.rs` | `Int`: the small and large forms, owned arithmetic that moves to the large form when a result leaves the small range, the shifts, the conversions, the script encoding |
| `large.rs` | `Large`, a sign and a magnitude of limbs (`u64` on 64-bit targets, `u32` on 32-bit); add, subtract, compare, negate, shifts; `reserve`, and in the unit tests an allocator that refuses past a size or after a count |
| `large/bytes.rs` | The byte forms: script numbers, unsigned bytes in either order, two's complement |
| `large/text.rs` | Decimal and hexadecimal text |
| `large/mul.rs` | Multiplication below the transform: schoolbook, Karatsuba, the unbalanced form and squares, with thresholds set by `docs/a8/sweep-514-l2.md`; the product and one scratch buffer reserved once |
| `large/div.rs` | Division below Newton's reciprocal: schoolbook (Knuth's Algorithm D) and Burnikel and Ziegler's recursion, with its corrections bounded; threshold set by `docs/a8/sweep-514-l5.md` |
| `large/ntt.rs`, `large/ntt/field.rs` | The number-theoretic transform multiply on 64-bit targets, and its three primes with the compile-time checks that hold them |
| `large/ntt32.rs`, `large/ntt32/field.rs` | The same on 32-bit targets, over primes below 2^30; built on 64-bit targets too for the unit tests and the test door |
| `large/plan.rs` | `Plan`: whether a product is computed whole, in blocks or split, and the buffer it holds |
| `large/bridge.rs` | Conversion to and from `num-bigint`, for the operations with no engine code of their own |
| `large/door.rs` | Built only with `internal-test-doors`: `number_engine_mul_agree_for_test`, the fuzz target's way in; no part of the API |
| `bigint_script.rs` | In the unit tests and with `internal-test-doors`: a script number read into and written from a `BigInt`, with neither engine between, for the comparisons |
| `large_tests.rs`, `number_tests.rs`, `differential_tests.rs` | The engine's, `Int`'s and the two engines' tests against `num-bigint` and oracles written in the files |
| `large/mul_tests.rs`, `large/mul_threshold_tests.rs`, `large/div_tests.rs`, `large/door_tests.rs`, `large/ntt_tests.rs`, `large/ntt_grants_tests.rs`, `large/ntt32_tests.rs`, `large/ntt32_grants_tests.rs`, `large/ntt32_growth_tests.rs` | Each file's unit tests: every rung at and around its thresholds, every reservation refused in turn, and the speed sweeps as ignored tests run by hand |

## Formats the other SDKs share

- **AES-256-GCM.** A 32-byte IV, not the usual 12. The output is `IV (32) || ciphertext || tag (16)`. A key shorter than 32 bytes is padded with leading zeros, which matters for an EC X coordinate that happens to be 31 bytes.
- **Base58Check.** Bitcoin's alphabet (no 0, O, I or l); the checksum is the first 4 bytes of `sha256d(version || payload)`. Addresses use version `0x00`, WIF keys `0x80`. `from_base58_check_with_prefix_length` reads a longer version prefix.
- **Varints.** `0x00`-`0xFC` in 1 byte; up to `0xFFFF` as `0xFD` and 2 bytes little-endian; up to `0xFFFFFFFF` as `0xFE` and 4 bytes; above as `0xFF` and 8 bytes. `Reader::read_var_int` and `from_var_int`, and the transaction, BEEF, BUMP and stream parsers through them, refuse a varint not written in its shortest form (`tests/canonical_varint.rs`); `Reader::read_var_int_lenient` reads one on purpose, for a caller's own legacy byte format, and no library code calls it.
- **Public keys** are read two ways, strict and lenient: `ec/CLAUDE.md`, "Reading a public key". `P256PublicKey::from_bytes` refuses a SEC 1 tag `05` (which the `p256` crate would read as a compressed point) before it reads, as the reference's `Secp256r1.pointFromHex` reads only `02`, `03` and `04` (`tests/primitives_p256_tag05_witness.rs`).

## Rules

These hold for every file of the module. Each names the test or lint that fails when it is broken.

1. **No index or slice that can panic.** Every library file here (and `src/public_address.rs`) carries `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` after its `//!` docs, so the required Clippy step refuses a new index. A reader takes bytes with `get`, `first_chunk`, `split_at_checked`, `split_last_chunk` or `as_chunks`, and `Reader`'s fixed-width reads go through one `read_array`. Where an index stays, it is an allowance on its one item with its reason: a public function's documented panic on a caller's index (`Reader::consumed_since`, `build_sighash_preimage_original`), or a `const fn` that only `const` assertions run (the number engine's prime fields). `tests/arch_primitives_indexing_denied_1335.rs` holds the attribute in every library file; `python3 -B .github/scripts/indexing_allowed.py --check`, a step of the required Clippy job, holds every site indexed under an allowance to its entry, with its reason, in `tests/indexing_allowed/primitives.txt`.
2. **A count read from outside is judged at full width.** A count, length or index read from bytes is a `u64` on every platform. It is checked against its bound as a `u64`, then narrowed with `saturating_usize`, never cast down, so a 32-bit target cannot fold a huge value into a small one. The crate denies `clippy::cast_possible_truncation` outside the unit tests (`tests/arch_narrowing_guard_1197.rs`). A parser sizes a buffer with `bounded_capacity`, which reserves no more elements than the bytes left could hold.
3. **One random source.** Every draw in the library (private keys, nonces, key IDs, IVs, seeds, serial numbers, the change digit, the hasher's key) goes through `random.rs`, which reads the platform's source through `getrandom` (on wasm32, `globalThis.crypto.getRandomValues`). A function that returns a `Result` answers a failed draw with an `Err` (`try_fill`, `try_bytes32`, `try_key_by_rejection`, `try_fill_worded`), never a panic; the few public functions that cannot fail by signature (`PrivateKey::random`, `P256PrivateKey::random`, `SymmetricKey::random`) panic with the reason. No other file under `src/` names a random crate, and no `Result` function calls a panicking draw (`tests/arch_one_random_source.rs`). In the unit tests, `seam::refuse_after` makes the draws fail so each caller's answer can be tested.
4. **Hashed collections use the seeded hasher.** `SeededState` (SipHash-1-3) takes its key from `random.rs` once per process, at its first hash; where the platform refuses the draw then, it uses a key derived from the standard hasher's and never panics. Its `Debug` shows no key. `clippy.toml`'s `disallowed-types` refuses the standard `HashMap`, `HashSet` and `IndexMap` in the library unless the site carries a reason listed in `tests/arch_seeded_collection_hashers.rs`.
5. **`BigNumber` allocates without a fallback.** `num-bigint` has no fallible form: a product is as long as its operands together, and an allocator's refusal aborts. Code that multiplies numbers it did not choose bounds them first; the script interpreter judges each result's length from its operands before it computes (`src/script/spend/arithmetic_room.rs`). Secret-key arithmetic does not use `BigNumber` at all: `ec/CLAUDE.md`, "Secrets".
6. **The reference decides each byte.** A change to a hash's keying, an encoding, a key or signature reading, or an error's words reads the reference first (root guide, rule 1); a difference that stays is a row of `docs/DIVERGENCES.md`.

## Errors

The variants this module returns, in `src/error.rs`: `InvalidKeyLength { expected, actual }`; `InvalidHex`, `InvalidBase58`, `InvalidBase64`; `InvalidChecksum` (Base58Check); `InvalidSignature`, `InvalidPublicKey`, `InvalidPrivateKey`; `DecryptionFailed` (AES-GCM authentication); `ReaderUnderflow { needed, available }`; `NonCanonicalVarInt`, `CompactSizeTooLarge`; `InvalidUtf8`; `InvalidDataLength { expected, actual }` (an HKDF output past its maximum, an AES-GCM input too short to hold its IV and tag, a fixed-width field of the wrong length, a Shamir share's coefficient count); `PointAtInfinity` (a public-key product or sum, an ECDH secret or a derived child at the identity); `CryptoError` (other failures, a failed random draw among them).

## Dependencies

`sha1`, `sha2`, `ripemd` (hashes); `hmac`, `pbkdf2` (keyed hashes); `aes-gcm`; `k256` (secp256k1); `p256`; `num-bigint`, `num-integer`, `num-traits` (`BigNumber`'s default engine); `hex`, `bs58`, `base64`; `indexmap` (`SeededIndexMap`, under `wallet`); `getrandom`, read by `random.rs` alone (`rand` is a development dependency, for seeded tests); `subtle` (constant-time comparison).

## Testing

```bash
cargo test --lib primitives
```

Beside the unit tests, the integration tests that pin this module include `tests/hkdf_wycheproof.rs` (RFC 5869 and Wycheproof HKDF), `tests/chain_encoding.rs` (the node's base58 vectors), `tests/canonical_varint.rs`, `tests/hash_stream.rs`, `tests/primitives_public_key_forms_498.rs`, `tests/primitives_sec1_tag_05_550.rs`, `tests/primitives_p256_tag05_witness.rs`, `tests/signature_der_842.rs` and `tests/signature_low_s_1457.rs`; the AES-GCM cross-SDK vectors are `tests/vectors/symmetric_key.json`. The fuzz targets that read encodings and keys are listed in `fuzz/fuzz_targets/CLAUDE.md`.

## How to change it safely

1. Find the reference's code for what you change and read it first; then Go's.
2. Keep each rule above. The architecture tests named there fail on a new index, a cast, a second random source or a standard hasher.
3. Add a test that fails before your change (root guide, rule 2), and run the fuzz target of any reader you touch.
4. A new file is declared by its parent (`tests/arch_src_files_declared_1187.rs`) and gets a row in the table above; `python3 -B .github/scripts/guides_check.py --check` refuses a row naming a file that does not exist.
5. A change to anything `block` reads (`Reader`, `sha256d`, `U256`) is built under `block` alone too (`src/block/CLAUDE.md`, "wasm32").

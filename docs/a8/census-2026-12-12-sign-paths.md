# The signing and verification paths at the tip, 2026-12-12

The opening step of [#92](https://github.com/Calhooon/bsv-rs/issues/92), S0 of
[design/92-sign-verify-throughput.md](../design/92-sign-verify-throughput.md):
`transaction_sign_verify` at the tip, a profile of `verify_100_p2pkh`, and the rows of the
new bench target `sign_paths` (`benches/sign_paths.rs`) that the later steps of the issue
claim. No line under `src/` changes with it, and it decides nothing: each candidate below gets
a line that says what the figures give it at most.

## The commit, the machine, the tools

- **The library.** `5db36ebe20edb629435058ca119035e00d603a32`. The pull request that adds
  `sign_paths` changes no line under `src/`, so its rows ran over that library.
- **The machine.** An Apple M1 Max, 10 cores, 32 GB, NOT the quiet host: its one-minute load
  read 6 to 8 during the timings and 15 to 16 during the profile. By
  [SPEED-LOOP.md](../SPEED-LOOP.md), "A timing, when one is taken", item (a), a timing taken
  at load is not a timing: the figures below are a census and fill no cell of a comparison.
  The judge of every later entry is the counts of `speed-stage1.yml`, A against B.
- **The toolchain.** `rustc 1.100.1 (20ddd0171 2026-11-25)`, the bench profile as the manifest
  sets it.
- **Timings.** Criterion's estimate of the mean with its interval, by
  `cargo +1.100.1 bench --features wallet --bench <target> -- --warm-up-time 2 --measurement-time 8`.
- **The profile.** `samply record --save-only --unstable-presymbolicate -r 4000 -- <the
  transaction_sign_verify bench binary> --bench --profile-time 6
  '^transaction_sign_verify/verify_100_p2pkh$'`: 20,916 samples, 20,835 of them with
  `Transaction::verify` on the stack. A share is the samples whose stack holds the named frame
  over those 20,835 (inclusive: the frames below it are counted in it).

## `transaction_sign_verify` at the tip

One key for every input (`benches/transaction_sign_verify.rs`).

| row | time of the row | an input |
|---|---|---|
| `transaction_sign_verify/sign_100_p2pkh` | 8.194 ms [8.053, 8.349] | 81.9 microseconds |
| `transaction_sign_verify/verify_100_p2pkh` | 6.629 ms [6.457, 6.850] | 66.3 microseconds |

## The rows of `sign_paths`

Every key is read from fixed bytes, so each row's input is the same in every run.

| row | what one routine does | time |
|---|---|---|
| `sign_paths/sign_100_p2pkh_distinct_keys` | `Transaction::sign` of 100 P2PKH inputs, each under a key of its own | 7.819 ms [7.751, 7.897], 78.2 microseconds an input |
| `sign_paths/verify_100_p2pkh_distinct_keys` | `Transaction::verify` of that transaction | 6.328 ms [6.316, 6.340], 63.3 microseconds an input |
| `sign_paths/public_key_of_a_fresh_key` | `public_key()` of a key read from bytes in the set-up | 21.42 microseconds [21.37, 21.47] |
| `sign_paths/cached_deriver_hit` | `CachedKeyDeriver::derive_private_key` asked again for one derivation | 520 ns [519, 521] |
| `sign_paths/cached_deriver_new_key_id_known_counterparty` | the same deriver, a key ID not asked before, for a counterparty it has derived for | 48.18 microseconds [48.03, 48.32] |
| `sign_paths/wallet_create_signature_new_key_id` | `ProtoWallet::create_signature` of a given digest, a key ID not asked before, a counterparty the wallet has signed for | 108.9 microseconds [105.9, 112.5] |
| `sign_paths/derive_private_key_100_key_ids_one_counterparty` | 100 calls of `KeyDeriver::derive_private_key`, one counterparty | 4.828 ms [4.720, 4.940], 48.3 microseconds a key ID |

What the rows read together:

- A cache miss of the cached deriver for a counterparty it has met (48.18 microseconds) costs
  what a derivation by the uncached deriver costs (48.3 microseconds a key ID): the deriver
  keeps no part of the counterparty's work between two key IDs, so the shared secret is
  computed again for each.
- The wallet's signature with a new key ID (108.9 microseconds) is that miss and one signature
  over a fixed digest, with the arguments' validation between them.
- Distinct keys sign and verify within 5% of one key (78.2 against 81.9 microseconds an input
  to sign, 63.3 against 66.3 to verify, at the same load): the signer computes each key's public
  key per input whether or not the key repeats.

## The profile of `verify_100_p2pkh`

| frame on the stack | share |
|---|---|
| `primitives::ec::ecdsa::verify` | 86.47% |
| the two-point multiplication (`wnaf_multi_exp`, the `lincomb` frames) | 52.85% |
| modular inversion (`safegcd`) | 12.69% |
| point decompression, all (`decompress`, `from_sec1`, `FieldElement::sqrt`, `from_encoded_point`) | 15.95% |
| of it, outside `ecdsa::verify` (the interpreter's read of the key, `signature_key`) | 8.05% |
| of it, inside `ecdsa::verify` (a second read of the same key, `VerifyingKey::from_sec1_bytes(&public_key.to_compressed())`) | 7.90% |
| the allocator, in the three innermost frames | 1.84% |
| `hash160` | 0.47% |
| the sighash | 0.52% |
| the script parse | 0.31% |

## What each candidate could remove at most

By the figures above, and decided by none of them: each is built and read by its own entry,
A against B by the counts.

- **S1** (a signature from the secret scalar, no signing key built): the public key's
  multiplication each signature computes, about 21 microseconds (`public_key_of_a_fresh_key`)
  of 78 to 82 an input to sign and of 109 a wallet signature.
- **S2** (the public key computed once a key): the signer's second public key per input, about
  21 microseconds an input to sign; nothing on `public_key_of_a_fresh_key`, which a memo does
  not reach. Every value that holds a key grows, which the heap counts read.
- **S3** (one sighash cache for a transaction's signing): a parse of the transaction an input;
  the sighash is 0.52% of verification, and signing's share is the subject of its own entry.
- **D1** (the counterparty's shared secret kept by the cached deriver): the computation of the
  shared secret on each new key ID, most of the 48 microseconds of
  `cached_deriver_new_key_id_known_counterparty` and of the 109 of
  `wallet_create_signature_new_key_id`.
- **D2** (`derive_private_keys`, one shared secret for each counterparty of a batch): the same
  work on `derive_private_key_100_key_ids_one_counterparty`, 99 of its 100 shared secrets.
- **V1**, beyond the issue's list: the second read of the key inside `ecdsa::verify`, 7.90% of
  verification's samples.

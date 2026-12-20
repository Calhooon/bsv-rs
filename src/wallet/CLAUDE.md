# Rules

Reference: the TypeScript SDK's wallet folder at the pin (`ProtoWallet.ts`, `validationHelpers.ts`, `WalletClient.ts`, `WalletError.ts`) and BRC-100 decide; Go second.

## Secrets

1. Both HMAC tags are computed and compared in constant time (`tests/arch_constant_time_compare_1330.rs`).
2. Issuance always uses the minimal-length key; a legacy tag is accepted by default as
   `HmacKeyEncoding::Legacy` and counted, and refused under `HmacVerifyPolicy::MinimalLengthOnly`
   (`tests/wallet_hmac_issuance_379.rs`, `tests/wallet_brc56_hmac_tests.rs`).
3. Secrets (`reveal_specific_secret`, `reveal_counterparty_secret`) are never answered from a
   cache (`tests/wallet_tests.rs`). Each key `CachedKeyDeriver` keeps lies in an allocation of its own
   that a table's growth never moves; a cached private or symmetric key is wiped there on eviction
   and on drop, and a public key, no secret, is not wiped. It keeps each counterparty's shared
   secret the same way, at most `max_size`, filed under its public key, lent where it lies, wiped
   there on eviction, on drop and when its key exchange is refused, never returned or printed; so a
   counterparty seen before answers faster than a new one, and a caller that must not show which it
   met uses a deriver of its own; a derivation's own temporaries are held in `Zeroizing`
   (`src/wallet/cached_key_deriver_secret_tests.rs`, `tests/wallet_cached_secret_92.rs`).
4. `ProtoWallet`'s and `KeyDeriver`'s `Debug` show the identity key alone, never the private key, and
   `AcquireCertificateArgs`' redacts its certifier URL and its field values; a certificate's
   encrypted fields, a keyring, an attribute's value, an encrypted linkage and an output's
   `custom_instructions` print as each name beside `<redacted>` or as `<N bytes>` (`tests/secret_debug.rs`,
   `tests/secret_debug_content_1671.rs`, `tests/arch_secret_debug.rs`).

## Arguments and refusals

5. Every argument is judged by the shared validator before any cryptography; each refusal is `WalletRefusal` of
   class `InvalidParameter`, code 6, in the reference's words (`tests/wallet_proto_args_420.rs`).
6. A method an implementation does not serve returns `WalletRefusal` of class `NotImplemented`; a caller reads
   the class, never the text (`tests/proto_wallet_stub_refusals_843.rs`).
7. `create_signature` defaults its counterparty to `Anyone`, every other operation to `Self_`
   (`tests/wallet_tests.rs`).
8. `validate_internalize_action_args` is called by `ProtoWallet`, `WalletClient`, `HttpWalletJson` and
   `WalletWireTransceiver` before they act or send (`tests/wallet_internalize_one_remittance_384.rs`,
   `tests/wallet_internalize_remittance_393.rs`, `tests/wallet_internalize_validation_tests.rs`,
   `tests/wallet_client_interface_404.rs`).
9. `WalletBusy` is read from the body's code, never from the HTTP status
   (`tests/wallet_http_json_busy_tests.rs`, `tests/transport_fault_wallet.rs`).

## Shapes

10. Every byte member of a serde struct under `src/wallet/` is a row of `MEMBERS` in
    `tests/wallet_json_byte_members.rs`, with its helper and the reference's form.
11. `QueryMode` is declared once, in `types/modes.rs`; `validation::QueryMode` is a re-export, never a
    second enum (`tests/wallet_query_mode_one_type_843.rs`).
12. A later variant of an open enum is additive: outside the crate a door's wildcard arm refuses, it never
    skips; every match under `src/` stays exhaustive (`tests/arch_non_exhaustive_843d.rs`,
    `tests/arch_non_exhaustive_pins_819.rs`).

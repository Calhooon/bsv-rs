# Rules

## Nonces

1. `verify_nonce` and Peer intake read a session nonce in the 48-byte form alone, as the
   reference's `verifyNonce` reads it; `validate_nonce_format` refuses one shorter and reads a
   longer one; held by `tests/auth_nonce_legacy_window_1244.rs` and
   `tests/auth_peer_certificate_paths_445.rs`.
2. A nonce's text is the one canonical base64 spelling, any other the `InvalidNonce` verdict;
   held by `tests/auth_nonce_canonical_spelling_1288.rs`.
3. A nonce is issued under the reference's HMAC inputs and verified under those or the older
   ones through the whole 0.9 line; held by `tests/auth_nonce_hmac_inputs_1098.rs`.
4. The default verification takes the current minimal-length HMAC key encoding alone; the
   superseded encoding only through `NonceVerifyOptions`; held by
   `tests/auth_nonce_legacy_hmac_key_1503.rs`.
5. The recomputed tag is compared in constant time; held by
   `tests/arch_constant_time_compare_1330.rs`.

## Certificates

6. `get_verifiable_certificates` refuses the whole call when the wallet returns a certificate
   outside the requested certifier and type set, before it proves one; held by
   `tests/auth_verifiable_certificates_membership_587.rs`.
7. `Peer` reads a requested set through `assert_requested_certificate_set`, the reference's
   reading in its words, an empty set valid; held by
   `tests/auth_requested_set_validation_294.rs`. `validate_requested_certificate_set`, which
   `Peer` never calls, also refuses a set naming no type; held by `validation_tests.rs`.

Reference: `~/bsv/ts-stack` at the pin, its sdk's `createNonce.ts` and `verifyNonce.ts`; then Go.

# Rules

Reference: the TypeScript SDK's `LocalKVStore.ts`, `GlobalKVStore.ts`, `kvStoreInterpreter.ts` and `kvStoreTokenValidation.ts` at the pin decide this module's behavior; Go's store differs and is not followed.

## Both stores

1. Both stores hold a per-key lock: two mutations of one key run in turn, mutations of different keys do not
   wait on each other, and a refusal releases the lock (`tests/kvstore_per_key_lock_1330.rs`,
   `tests/kvstore_local_empty_page_479.rs`, the local store's; no test: the global store's lock, whose
   test would need an overlay double beside the wallet's).
2. `set` refuses an empty value before the wallet is asked (`tests/kvstore_empty_value.rs`, the global
   store's; `src/kvstore/local_tests.rs`, `test_set_empty_value`, the local store's); the global store's `set`
   also refuses a key, value or tags its reader would refuse, before the wallet is asked
   (`tests/kvstore_key_bound_signature.rs`).
3. A token is read through the reference's `decodeAndVerifyKVStoreToken` whole, a refused token no value, and
   a value is answered only for a token whose key, protocol and controller are the context's
   (`tests/kvstore_interpreter_envelope_544.rs`, `tests/kvstore_context_controller_843.rs`).
4. A token's signature is judged under one derivation at every door: the protocol field names the protocol
   asked, and the older raw protocol form authenticates nowhere (`tests/kvstore_key_bound_signature.rs`).
5. Both stores complete a mutation through one bound action: the signed transaction preserves the template
   and the authorized scripts and agrees with any returned txid, wallet funding inputs get no token signer,
   and a failure after a reference is accepted aborts it (`tests/kvstore_bound_action_341_342.rs`,
   `tests/kvstore_signaction_326.rs`, `tests/kvstore_tokens_343.rs`).
6. The token is locked through `PushDrop::lock_with_wallet`, the key asked and judged before the signature
   (`tests/pushdrop_lock_key_order_816.rs`).
7. The global store retries a wallet double spend at most five times; the local store does not retry, as the
   reference's does not (`tests/kvstore_double_spend_retry_340.rs`).

## The local store

8. Every listed output is authenticated against its exact BEEF and the wallet's key; a read refuses more than
   one output, a second one beyond the returned page among them, and duplicate outpoints fail
   (`tests/kvstore_local_454.rs`).
9. A wallet's error text is kept, never stripped by matching a prefix
   (`tests/kvstore_local_original_error_477.rs`).
10. Removal refuses an empty page under a positive total and stops at two rounds, the second listing's total
    below the first; earlier rounds stay spent and are never reported as success. Change this policy by a
    measurement, never silently (`tests/kvstore_local_empty_page_479.rs`, `tests/kvstore_local_rounds_483.rs`).
11. A wallet total the target's `usize` cannot hold is `Error::KvStoreLocalError`, never a truncation; no `as`
    cast of the total (`tests/kvstore_local_total64_843.rs`).
12. A listing holds each value to the single-key read's validity rule, and a parse-budget decline reading its
    BEEF is the listing's error, never a listing with outputs missing
    (`tests/kvstore_list_value_validity_1601.rs`).

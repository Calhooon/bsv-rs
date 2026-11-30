# Lane p-sign69: `messages::sign_with_wallet` (#1069)

Base: `beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. On `beta` alone: the stable line takes emergency fixes only.

## What was wrong

`sign` and `sign_with` (`src/messages/signed.rs`) sign a BRC-77 message from a `PrivateKey` alone. The reference's head adds `signWithWallet` (`ts-stack@57c5f13` `packages/sdk/src/messages/SignedMessage.ts:74-121`), which signs through a `WalletInterface`, its identity key the signer. Nothing here did.

## What changed

- `src/messages/signed_wallet.rs`: `sign_with_wallet(message, wallet, verifier, originator)`, generic over `W: WalletInterface + ?Sized`; the crate-private `sign_with_wallet_key_id` takes the key ID for the recorded vector. Re-exported at `messages::sign_with_wallet`. Additive.
- The order and words are the reference's: the 16 MiB bound, then `getPublicKey { identityKey: true }`, then `createSignature` (data the message, `[2, "message signing"]`, the key ID's base64, the verifier's key or `anyone`), the originator on both, an anyone result verified before return.

## Tests and RED

- `src/messages/signed_wallet_1069_tests.rs`, 3 tests, against `tests/vectors/signed_message_wallet_1069.json` (12 signatures, 5 refusals; recorder `tests/support/signed_message_wallet_1069.mjs`, the reference bundled at `57c5f13` by bun and run under Node v22.18.0 with `crypto.getRandomValues` fixed before the import, two runs byte-identical).
- `tests/messages_sign_with_wallet_1069.rs`, 3 tests through the public door.
- The reads' fold: three more unit tests (a message of exactly 16 MiB, an identity text that is no key, an uncompressed identity text), each RED on its planted fault (`>=`, the key read after the signature, the text written as answered); the fuzz target `fuzz_messages_sign_with_wallet` (300 s clean; the verification skipped crashes it from its seeds).
- RED: on `1cff1a8a` the integration file fails to compile (E0432). Five faults planted one at a time in a scratch copy of the change: the verifier ignored (2 of 3 RED), verification skipped (1), protocol level 1 (3), the 16 MiB bound removed (1), the originator dropped from `createSignature` (2).

## Stated

- The refusal is `Error::MessageError`, its display prefixed `message error: ` before the reference's words.
- `sign` and `verify` keep no 16 MiB bound, where the reference's have one (older than this lane, not changed).
- The reference's `verify(..., { expectedSigner })` option is not added here.
- go-sdk@2ca481c has no wallet-based sign.

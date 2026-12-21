# Rules

## The error enum

1. `Error` grows by typed payloads: a new variant raises `ERROR_VARIANTS` in the same commit,
   and `STRING_VARIANTS`, the variants whose payload is an untyped `String`, only falls; held by
   `tests/arch_error_variants_1331.rs`.
2. Every variant is classed in `Error::is_decline`'s one match, decline or not; held by
   `tests/error_is_decline.rs`.
3. A door's own refusal, where the error may be a bundle read's, keeps every decline as it
   came, by one of the forms `tests/arch_bundle_decline_kept_1390.rs` reads as keeping it
   (`Error::decline_or`, a test of `Error::is_decline`, `Error::read_or_skip`,
   `Error::surface_decline`); held by that test.
4. A public enum is open (`#[non_exhaustive]`) or a row of `CLOSED_ENUMS`; held by
   `tests/arch_non_exhaustive_843d.rs` and `tests/arch_non_exhaustive_pins_819.rs`.
5. At a door, the wildcard arm a later variant reaches refuses, never skips; inside the crate
   no wildcard arm is added for the attribute's sake: each top-level catch-all arm over one of
   the crate's own open enums is a row with its reason, where whether it refuses is read; held
   by `tests/arch_no_internal_non_exhaustive_wildcard.rs` (a catch-all nested in another
   pattern, `Err(e)` beside `Err(Error::X(..))`, is read by a person).

## The Send rule

6. Every method of a public async trait and every `pub async fn` has its witness under
   `send_rule/`; held by `tests/arch_send_rule_843.rs`.

## Outward requests

7. The broadcasters, the chain trackers, the live fee policy, the overlay facilitators and the
   storage doors build their client by one of the two shapes of `outward_client.rs`, following
   no redirect, the overlay and storage doors with the public-address check unless the caller
   sets `allow_http`; held by `tests/arch_network_sites.rs`. The auth transport and the wallet
   substrates build their own, following none; held by `tests/transport_client_hook_320.rs` and
   `tests/wallet_http_originator_323.rs`.
8. `UnresolvedPayment`'s and `PresentedPayment`'s `Debug` redact; held by `tests/secret_debug.rs`.

## Text forms

9. `ExtendedKey`, `Mnemonic` and `PointInFiniteField` write their value through `Display`, a
   conversion the caller names; no format macro under `src/` writes one by `{}` into an error
   text or a log line. no test: a value's type is not read lexically; a read of every format
   macro in the files that name the three types shows it.

Reference: the reference's `PublicHTTPSFetch.ts` decides the public-address table.

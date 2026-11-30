# The overlay name grammar of the reference's head (#1077)

Base: `beta` at `ba560971`. Issue: Calhooon/bsv-rs#1077 (no comments when read).

## What was wrong

`canonical_topic` (`src/overlay/topic_broadcaster/requirements.rs`) and the
admin token's `canonical_name` (`src/overlay/admin_token_validation.rs`) each
held the pin's pattern, `^(?=.{1,50}$)tm_[a-z]+(?:_[a-z]+)*$` and its `ls_`
twin (`ts-stack@edf6e03` `SHIPBroadcaster.ts:171`,
`OverlayAdminTokenTemplate.ts:32-33`): no digit, at most 50 bytes. A BRC-207
per-asset name (`tm_color_<txid>_<vout>`) was refused at both doors.

## The reference read

- `ts-stack@57c5f13` `packages/sdk/src/overlay-tools/OverlayNames.ts:13-19`:
  `MAX_OVERLAY_NAME_BYTES = 256`, `OVERLAY_TOPIC_NAME_PATTERN =
  /^(?=.{1,256}$)tm_[a-z0-9]+(?:_[a-z0-9]+)*$/`, the `ls_` twin.
- Read at `SHIPBroadcaster.ts:172` (`canonicalTopics`) and
  `OverlayAdminTokenTemplate.ts:32-34` (`canonicalNamePattern`).
- go-sdk@2ca481c: the `tm_` prefix alone (`overlay/topic/broadcaster.go:70-71`).

## The change (the class, rule 11)

One function, `src/overlay/names.rs` (`canonical_overlay_name`,
`is_overlay_topic_name`, `is_overlay_lookup_service_name`), read by both doors.
No other door of the tree reads this grammar: the advertisement writers
check no name (the reference's `lock` does, `OverlayAdminTokenTemplate.ts:278-280`
at the head, a stated residue older than #1077), and `LookupResolver::new`'s
host-override check (`starts_with("ls_")`) is another rule of the
reference's (`LookupResolver.ts:611` at the head, `^ls_[A-Za-z0-9_-]{1,124}$`), not this
one.

## Tests

- `tests/overlay_topic_names_1077.rs`, 7: 5 RED on `ba560971` (the per-asset
  name and digits refused; 51 and 256 bytes refused; the advertisement refused;
  a requirement list naming a per-asset topic refused; a SHIP discovery of a
  per-asset advertisement refused at `new`), the two refusal tests green on
  both; with the decoder's change alone removed, the advertisement and the
  discovery RED (no host admitted).
- `fuzz/fuzz_targets/fuzz_overlay_admin_token.rs`: the two advertisement
  readers on arbitrary script bytes; 14 seeds by
  `fuzz/corpus-gen` (`src/overlay_admin_token.rs`); 630,771 runs in 300 s, no
  failure.
- `src/overlay/names.rs` units; `requirements.rs`' unit test widened.
- `tests/overlay_ship_requirements_tb.rs`: the two recorded cells that moved
  (`not_canonical_digit`, `fifty_one_characters`) listed in `HEAD_ADMITS_1077`,
  which fails by name if either is recorded as taken; the digit cell in a test
  of its own; the vector unchanged.
- `tests/overlay_integration_tests.rs`: `tm_topic1` taken, `tm_Topic1` refused.

## Records

CHANGELOG `[Unreleased]` entry with the parity note; a row in the root
`CLAUDE.md` divergence list (the head against the pin); `tests/CLAUDE.md` rows;
`src/overlay/CLAUDE.md`.

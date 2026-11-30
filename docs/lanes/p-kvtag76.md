# Lane p-kvtag76: KVStore tag arrays have no count cap (#1076)

Base: `origin/beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. The issue had no comments.

## What was wrong

`validate_tags` (`src/kvstore/interpreter.rs`) refused a tag array of more than 32 entries. It is the one tag rule of the interpreter, the store's reads and `GlobalKVStore::set`'s writer check, so a token signed with 33 or more tags was no entry, and `set` refused to write one before the wallet was asked. The reference had the cap at the pin `ts-stack@edf6e03` (`kvStoreTokenValidation.ts:12,60-61`) and dropped it in `c0453b584`; at its head `57c5f13`, `validateKVStoreTags` (`:57-72`) refuses a value that is no array and judges each element alone: a string of 1 to 256 UTF-8 bytes, then unique.

## What changed

- `validate_tags` drops the count check. The order and words stay: no array `KVStore tags must be a bounded array` (the head's words, kept there by `a763e19ea`), an element that is no string or outside 1 to 256 bytes `KVStore tag has an invalid length`, a repeat `KVStore tags must be unique`. Uniqueness is judged by an ordered set, as the reference's `seen` judges it, so the check's cost grows as n log n in the tags.
- The interpreter's unit replay of `tests/vectors/kvstore_tags_344.json` keeps its nine refusals. The vector's `33_tags_before_bad_element` (`[null, "tag0", ..]`) was recorded at the pin, where the cap refused it ahead of its elements; it is now refused at its leading `null` in `KVStore tag has an invalid length`, the head's reading. The vector is not edited; the test names that case.

## Tests and RED

`tests/kvstore_tag_count_1076.rs`, 4 tests:

- `a_tag_array_of_more_than_32_unique_bounded_tags_is_read_1076`: tokens of 33, 60, 240 and 1024 unique tags (a 256-byte tag among them), built by this crate's `ProtoWallet` and `PushDrop`, read with every tag in order through `interpret_script` and `extract_fields`. RED on the base: `33 tags are read`.
- `set_with_more_than_32_tags_asks_the_wallet_1076`: `GlobalKVStore::set` with 60 tags, over an injected `.invalid` resolver, asks the wallet. RED on the base: `KVStore tags must be a bounded array`, no wallet call.
- `past_32_tags_a_bad_tag_still_refuses_the_token_1076`: a repeated, an empty, a 257-byte (`é` written 128 times and one `a`) and a non-string tag after 33 good ones refuse the token. Green on both: an agreement pin.
- `a_field_of_120000_unique_tags_is_judged_at_once_1076`: 120,000 unique tags read under 10 s by `extract_fields` and the verifying `interpret_script` (RED with a scan of the tags held so far per tag: 88 s in the debug profile).

- `set_with_tags_past_the_readers_bounds_is_refused_before_the_wallet_1076` (the reads' fold): without the count cap a tags field can pass the reader's field bound (1 MiB) or, beside a 1 MiB value, its payload bound (1 MiB and 64 KiB), so `writable` judges both over the fields `set` writes (the protocol text, key, value, controller, tags and the longest DER signature, 72 bytes) and `set` refuses 5,000 tags of 256 bytes in `PushDrop token contains an oversized field` and a 1 MiB value with 300 such tags in `PushDrop token payload is too large`, before any wallet call. RED without the writer check: the wallet was asked, and the call failed later in `Wallet signable transaction must be a plain data object`.

The `set` test also reads the token handed to createAction back and finds all sixty tags in order. The unit `tag_refusals_past_32_keep_the_reference_words_1076` pins each refusal's words past 32 tags. `fuzz_script_parser` calls `extract_fields` and `interpret_script` on every locking script it reads.

The RED runs are the ones named above, on the base `1cff1a8a`; the writer-bound test's RED on this branch's tip with the writer check removed. The 257-byte fixture (`é` written 128 times and one `a`) fails both refusal tests when the bound is loosened to 257, which the earlier 258-byte fixture did not.

## Parity

The reader follows the reference's head, ahead of the pin the conformance corpus and the recorded vectors stand at. A row of the root `CLAUDE.md` divergence list and the CHANGELOG's parity note state it. No conformance total moves.

## Line

On `beta` alone: the stable line takes emergency fixes only.

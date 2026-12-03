# Lane p-stor68: the storage buckets #1068, #1072, #1073 (2026-11-29)

Started from `origin/beta` at `6af16a36e4d3e3839b56f76b10facf97cff0dcd7`. Nothing pushed,
nothing written to GitHub; reads by `gh` alone. Each of the three issues holds one line and no
comment.

## The references, read at their heads

- `ts-stack@57c5f13` `packages/sdk/src/storage/StorageUploader.ts:427-437` (`#putFile`): the
  headers are `{ ...requiredHeaders }` when `'content-type' in requiredHeaders`, else the
  file's `Content-Type` and then the required headers; the names are lowercased when the upload
  route's answer is read (`validateUploadHeaders`, `:265`).
- `ts-stack@57c5f13` `packages/sdk/src/storage/StorageUtils.ts:50-60` (`getHashFromURL`): the
  payload after the 2-byte prefix must be exactly 32 bytes (`Invalid length!`).
- go-sdk@2a6559f `storage/utils.go:49-63` (`NormalizeURL`): `web+uhrp:` or `uhrp:` removed in
  any case, then one leading `//`; `:99-113` (`GetHashFromURL`): exactly 38 decoded bytes.

## The table

| Line | Fate | Evidence |
|---|---|---|
| #1068: the uploader sends the file's content type beside a required `content-type` | BUILT | `src/storage/uploader.rs` (`upload_file`): the file's type is set only when no required header is named `content-type` (ASCII case ignored, as the reference lowercases the names before its check). `tests/storage_upload_content_type_1068.rs`, 3 tests; RED before the fix 2 of 3, the PUT carrying `["text/plain", "application/octet-stream"]` (`red-1068.log`) |
| #1072: `normalize_url` keeps a bare `//` and a slashless `web+uhrp:` | BUILT | `src/storage/utils.rs` (`normalize_url`, `strip_scheme`): one scheme of the two removed by an ASCII case-insensitive byte compare, then one `//`. `tests/storage_url_forms_1072_1073.rs`: the two forms, fifteen forms against the Go rule, non-ASCII text beside the scheme; RED before the fix 3 of 4 of those tests (`red-1072-1073.log`) |
| #1073: `get_hash_from_url` reads an over-long URL by its leading 38 bytes | BUILT | `src/storage/utils.rs` (`get_hash_from_url`): `decoded.len() != 38` is `Error::InvalidDataLength { expected: 38, actual }`, the short URL's existing refusal. `tests/storage_url_forms_1072_1073.rs` `an_over_long_uhrp_url_is_refused_1073`; RED before the fix, `Ok` of the leading hash for 39 bytes |

Counts: built 3, already true 0, needs a decision 0, not a defect 0.

## What moves for a caller

No public signature. `normalize_url("//x")` and `normalize_url("web+uhrp:x")` answer `"x"`;
`get_hash_from_url` and `is_valid_url` refuse a URL with bytes after its checksum (no writer of
this crate writes one); an upload to a route that requires a `content-type` sends that one
value. On `beta` alone: the stable line takes emergency fixes only.

## The fold of the pull request's reads

- The uploader validates the route's required headers as the reference does
  (`src/storage/upload_headers.rs`, `StorageUploader.ts:245-300` at `57c5f13`);
  `tests/storage_upload_required_headers.rs`, 12 tests, 10 RED before; the
  reader's names kept in linear work and bounded at 1 MiB before that work
  (`the_names_are_kept_one_a_name_in_linear_work`, a count pin, no clock).
- The downloader asks `ls_uhrp` the normalized URL (`StorageDownloader.ts:132`);
  `resolve_sends_the_normalized_url_1072`, RED before (`uhrp://<base58>` sent).
- The TypeScript reader's refusal of the `web+uhrp:` forms is stated (the
  changelog's parity note and a row of the root `CLAUDE.md`), and its words for
  an over-long URL corrected (`Invalid checksum`, `Invalid length!` only where
  the checksum holds).
- `fuzz_uhrp_url`: the URL reader on any text, nine seeds written by
  `fuzz/corpus-gen`.

## The last fix-up (2026-11-30)

- `resolve_refuses_an_over_long_url_before_any_lookup_1073`: the 39-byte URL
  refused by `StorageDownloader::resolve` with no question asked; RED with
  beta's `utils.rs` (`left: Ok([])`).
- `a_required_header_value_with_another_control_character_sends_no_put`: NUL,
  0x01 and 0x7f refused by the HTTP client with no PUT sent, a tab sent as
  given; an agreement pin, green with beta's storage module too.
- Stated in the changelog's parity note: the header bytes at the send, the
  upload route's other checks not ported, the `ls_uhrp` question's absent
  `limit` and `offset` (and in the root `CLAUDE.md`'s row).

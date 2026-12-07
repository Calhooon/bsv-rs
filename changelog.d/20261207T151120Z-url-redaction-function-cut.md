### Code health: the URL redaction's function is cut by extraction in place (#1326)

- **What changed.** `redacted_url` in `src/util/debug_redact.rs`, the reading behind every redacted URL a `Debug` prints, is cut under the ratchet's 60-line function bound: its last part, from the port's check to the redacted text it writes, becomes the private function `redacted_form` in the same file, called once as the tail of `redacted_url`. No statement is reordered, no visibility is widened and no item is public. The ratchet's record (`docs/ratchets.json`) is lowered for the function cut.
- **What moves.** Nothing a caller sees: every URL is printed as before, every text that is not such a URL is `<unparsed url>` as before.
- **Pinned by.** The extraction check of `tools/extract-check`, which puts `redacted_form` back at its call and finds the base's body token for token; the unit tests of `src/util/debug_redact.rs` and `tests/secret_debug.rs`, green.

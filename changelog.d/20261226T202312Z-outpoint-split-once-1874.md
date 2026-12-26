### Fixed: an outpoint text's readers split once and collect nothing (#1874)

- **The readers.** `Outpoint::from_string` (and through it the type's serde text reader), `wallet::validation::parse_wallet_outpoint` and the local key-value store's token lookup read a `txid.vout` text. Each collected every part between dots before it tested that there were two, so a long text of dots allocated about 32 times its length for a moment before it was refused. Each now splits at the first dot and refuses a second one, or skips it in the token lookup, where the count was tested: nothing is collected. On 1 MiB of dots the three readings held 33,554,596 bytes each; they hold 267 (`from_string`), 267 (`parse_wallet_outpoint`) and 349 (the serde text reader), the refusal's own words.
- **No answer and no error text changes.** The order of the checks is the one it was.

Which tests pin it: `tests/outpoint_text_peak_1874.rs` (each of the three on 1 MiB of dots holds less than the text's own length beside it); `src/wallet/outpoint_old_readers_tests.rs` (the two public readers against the bodies that collected, on 250,000 generated texts, and the serde text reader on seven: verdicts, values and whole error texts equal); `get_entry_answers_the_token_of_the_outpoint_set_returned_1874` in `tests/kvstore_integration_tests.rs`.

Migration: none.

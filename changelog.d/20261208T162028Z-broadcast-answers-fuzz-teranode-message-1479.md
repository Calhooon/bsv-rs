### Tests: the broadcast-answer fuzz target models the Teranode success message as the reader reads it (#1479)

- **What changed.** The `fuzz_broadcast_answers` target's assertion on a Teranode success message is the reader's contract: the message is the body as answered, every byte of the body kept, and `Success` stands only for an empty body. The target compares the message against the body as it arrived, with no transform of its own. No line of the library moves.
- **Pinned by.** `tests/broadcaster_http_tests.rs`: a table of 2xx body shapes served through the real broadcaster over wiremock, each message compared with a plain oracle that keeps a non-empty body whole and reads an empty body as `Success`.

### Documentation: two divergence rows brought to the references' heads

- **What was wrong, the stale rows.** The ASM row still said the reference reads the empty text as a push, which it stopped doing at `ts-stack@1788cc812`; and the multipart content-type row did not say that BRC-104 differs from the reference this crate follows.
- **What changed.** No code, verdict, byte or error text changes.
- **What changed, the rewritten rows.** The ASM row now says the empty text agrees, while the blank token is read three ways (the reference refuses it, go-sdk pushes `00`, this crate skips it); the multipart row adds BRC-104's line. Every citation of the two rows names the commit its lines are read at: the base type predicates and `setChunkOpCode` at `9bb8cd069` beside `edf6e03`, the empty text's line, the node model's lines, and the client's and its server's content-type lines.
- **Pinned by.** The tests each row names, unchanged; `tests/arch_divergence_rows_once_375.rs` and `tests/arch_divergence_filing_form_375.rs` hold the form of the rows.
- **Migration.** None.

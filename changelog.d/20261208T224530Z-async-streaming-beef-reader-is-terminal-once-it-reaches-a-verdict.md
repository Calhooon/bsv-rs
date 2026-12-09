### Changed: the asynchronous streaming BEEF verifier is terminal once it reaches a verdict (#1512)

The asynchronous `AsyncStreamVerifier` keeps the verdict it reaches, a refusal
and the concluding verdict alike, and answers that same verdict to every later
`run`, reading no more, as the synchronous `StreamVerifier` already latches its
verdict; so a caller that holds one verifier and drives it again after it has
answered gets a stable result. A header-lookup or source error, which says
nothing about the bytes, stays retryable: `run` may be driven again on the same
verifier and source, and the reading resumes at the byte it paused on, the
element it was folding re-asked of the tracker rather than dropped, so a retry
after a transient header lookup reaches the same verdict a single pass does. A
cursor taken from the verifier is faithful whether it has reached a verdict or
paused on a retryable error: at a pause mid-element it stands before the element
in hand and names the input it reached, as the synchronous reader's cursor does
at its own pause, so a reading checkpointed and resumed from its cursor re-reads
that element rather than skipping it. The default door `verify_stream_async`
builds a fresh verifier and takes one pass, and is unchanged.
`tests/beef_stream_async_terminal_1512.rs` pins the contract: focused cases that
drive a held verifier to each terminal (a spend refusal, a subject mismatch, the
concluding verdict, a transient root lookup, a transient mining-tip lookup) and
re-drive it; cases that take a cursor at a transient-error pause (on a BUMP root
lookup, on an unproven transaction's mining-tip lookup, and through the cursor's
serialized form) and resume from it; a case that holds a transaction for its
parent and retries the release's tracker lookup; and a generated test that
drives BEEFs this crate's own writers produce through the synchronous reader,
the asynchronous reader in one pass, the asynchronous reader re-driven across a
transient header lookup and small chunks, and a cursor taken at the pause and
resumed, checking that all answer the same verdict, that the verdict agrees with
the label the generator stamps on each BEEF, and that every later drive is
terminal.

### Notes: cross-SDK parity

The streaming reader is this crate's own (bsv-rs#86); the reference's
`Beef.fromBinary` (`ts-stack@edf6e03` `packages/sdk/src/transaction/Beef.ts:1286-1309`)
is a whole-buffer reader with no streaming, asynchronous or re-drive surface, so
there is no reference twin for this contract and no reference behaviour changes.

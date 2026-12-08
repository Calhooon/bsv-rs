### Changed: a streaming BEEF reader is terminal once it refuses (#1483)

The streaming `BeefDecoder` keeps the refusal of a decode call, `finish` included,
and answers that same refusal to every later `next` or `finish`, reading no
more, so a caller that drives the decoder again after it has refused gets a
stable terminal result; a call of `finish` before the source's end that refuses
ends the decoder as well. The `BeefStream` iterator on it is a `FusedIterator`,
returning `None` after it yields a refusal or reaches the source's end, so a
loop that does not break on `Some(Err(StreamError::Refused(..)))` cannot drive
the decoder again; a transport `Io` error is not terminal and the read may be
retried. The crate's own readers (`Beef::from_binary`, `verify_stream`, the
asynchronous verifier) take one pass and are unchanged.
`tests/beef_stream_terminal_1483.rs` pins the contract: focused decoder and
stream cases over a BUMP whose root does not compute and over a BUMP with two
leaves at one offset, a case that a transport error does not end the stream,
and a generated test that drives BEEFs this crate's own writers produce,
truncated and corrupted into refusals, through both the raw decoder and the
stream and checks each path against an independent walk of the bytes and that
every later drive is terminal. `Step` moves beside the elements it accompanies
in `beef_stream/element.rs`; no public path changes.

### Notes: cross-SDK parity

The streaming reader is this crate's own (bsv-rs#86); the reference's
`Beef.fromBinary` (`ts-stack@edf6e03` `packages/sdk/src/transaction/Beef.ts:1286-1309`)
is a whole-buffer reader with no streaming or re-drive surface, so there is no
reference twin for this contract and no reference behaviour changes.

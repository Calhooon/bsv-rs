### Fixed: the two BEEF streaming readers reach one verdict on one input (#1512)

- **What changed.** The asynchronous BEEF streaming verifier (`verify_stream_async`) reads the mining tip whenever it checks spends, as the synchronous verifier (`verify_stream`) and its own deferred-release path already do, so the two readers reach the same verdict on the same bytes.
- **Why.** The two readers are a streaming pair over one format and are meant to give one verdict. They now read the mining tip under the same condition, so they agree whatever shape an entry carries on the wire.
- **The proof.** `tests/beef_stream_async_tip_read_1512.rs` builds a regression witness and a generated property test over a small alphabet of shapes, comparing each shape's verdict between the two readers and against a plain oracle of the finality rule that shares no code with them; it fails on the code before this change.
- **Migration.** None. Parity: none. The asynchronous streaming verifier is this crate's own addition with no reference twin, so the invariant is internal: the two readers agree.

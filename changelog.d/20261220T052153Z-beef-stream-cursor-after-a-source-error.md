### Fixed: a streaming BEEF reader's cursor taken after a source error stands at the last element boundary, so a resume re-reads the interrupted element whole (#1793)

- **What changed.** The streaming BEEF readers (`StreamVerifier`, its two-pass
  retaining form, and `AsyncStreamVerifier`) keep the frame after the last
  element they folded (their boundary) and the index up to it. A byte source
  that fails partway through an element (a transport that cuts mid-stream)
  leaves the decoder with its byte offset advanced into that element. A cursor
  taken then stood at that mid-element offset rather than at the boundary, so a
  resume from it did not re-read the interrupted element from its start. A
  cursor taken while the reading is short of a verdict now stands at the last
  element boundary, as it already did between two elements and at a budget
  pause; a resume re-reads the interrupted element from the boundary and reaches
  the verdict a straight read of the whole reaches, valid or a refusal. A
  reading that has reached a verdict is terminal and keeps the decoder's own
  frame, unchanged.
- **Why.** The streaming cursor and resume are this crate's own mechanism, so no
  reference governs it; the only faithful resume point is a completed element
  boundary, which the reader already tracks, and the mid-element frame a source
  error leaves behind is not a point `BeefDecoder::at` can reconstruct. The
  cursor's bytes stay opaque and its typed words (`Cursor::offset`,
  `Cursor::input_reached`, `Cursor::tip`) and the resume contract are unchanged;
  the one observable difference is the resume offset of a cursor taken after a
  source error, which now names an element boundary.
- **Pinned by.** `tests/beef_stream_cursor_after_source_error_1793.rs` (the
  synchronous, two-pass retaining and asynchronous readers, the cursor taken
  after a cut inside a transaction standing before that transaction and the
  resume reaching the verdict a straight read of the whole reaches, for a whole
  that is valid and for a whole a trailing transaction refuses), red before this
  change on each reader, with the edges of the rule pinned too (a cut before the
  opening element folds, whose cursor stands at the stream start, and a cut at an
  exact element boundary); and the invariant added to
  `fuzz/fuzz_targets/fuzz_cursor_resume.rs` (a source cut at any offset never
  changes the verdict), the target the `fuzz` matrix of `.github/workflows/nightly.yml`
  builds and runs before a tag.
- **Migration.** None: no public item is added, removed or retyped, and no
  verdict, error text or wire byte changes. Parity: none (this crate's own
  streaming mechanism).

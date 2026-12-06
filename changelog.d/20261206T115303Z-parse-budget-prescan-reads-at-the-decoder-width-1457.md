### Fixed: the parse budget's pre-scan reads every count, length and leaf offset at the decoder's full varint width (#1457)

- **The change.** The opt-in parse budget's count-only pre-scan
  (`src/transaction/beef/parse_budget.rs`, bsv-rs #1244) reads every count,
  length, leaf count, block height and leaf offset with the full-width varint
  reader (`Reader::read_var_int`, `u64`), the width the in-memory decoder it
  mirrors and the reference both read them at, and narrows to the platform index
  (`crate::primitives::saturating_usize`) only where a byte read needs one (a
  script's length skipped over, where a length past the index can address no
  bytes and the decoder refuses it the same way). A BUMP leaf offset is a `u64`
  (`MerklePathLeaf::offset`), and the decoder reads a block height and a leaf
  count as a `u64` too, so the pre-scan reaches every frame the decoder reaches
  and charges a frame the decoder admits. The charge arithmetic is `u64` and
  saturating.
- **What did not change.** A genuinely malformed frame (a short varint, a bad
  leaf flag) is still left to the decoder's own refusal, so a resource decline
  is never returned for a frame that is malformed rather than over a caller's
  budget. No public item is added, removed or retyped; the pre-scan functions
  are private, and the budget stays off by default and opt-in. An honest block's
  counts and offsets are far below the platform index on every build, so an
  honest parse's answer is the same on every target.
- **Pinned by.** `src/transaction/beef/parse_budget/tests.rs`: the pre-scan
  counts a BUMP leaf whose offset sits at the full varint width, counts a leaf
  at a sweep of offset widths up to `u64::MAX` (the oracle the path's own leaf
  count), charges a wide-offset BUMP through a shared pool's reservation, reads
  every value through the full-width varint reader (a lexical hold over the
  module's text), and the existing corpus test still holds the pre-scan's
  per-element overhead equal to the decoder's. `tests/beef_parse_budget_1244.rs`:
  the standalone BUMP door and the BEEF and `from_beef` doors decline a BUMP
  with a wide leaf offset under a zero cap and read it as the plain reader does
  unbounded. The chosen offset's position past a 32-bit index is a `const`
  assertion proved by a target check, and the 32-bit test job runs the
  behaviour.
- **Migration.** None needed. No public item, default, verdict, wire form or
  error text moves.

### Notes: cross-SDK parity

The budget is this crate's own addition over the reference, which meters no
reader memory; this change keeps the pre-scan reading its counts and offsets at
the same width the reference and this crate's decoder read them. The reference
reads a BUMP block height, per-level leaf count and leaf offset as a number
(`ts-stack@edf6e03` `packages/sdk/src/transaction/MerklePath.ts:113,124,125`,
`readVarIntNumStrict`), not a platform index; go-sdk reads them as a `uint64`.
The divergence list's parse-budget row carries the budget as this crate's
addition.

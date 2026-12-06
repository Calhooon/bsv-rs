### Added: a proportional per-element form of the opt-in BEEF parse budget, and its own error variant (#1293)

`BeefParseBudget::per_element_overhead_multiple(k)` is a new form of the opt-in
parse budget (bsv-rs #1244): it admits each element (each BUMP, each transaction
entry) whose own per-element struct overhead is at most `k` times that element's
own wire bytes, and refuses an element whose per-element struct overhead is large
against its own wire bytes before it is built. It bounds no total, so a bundle of
many well-proportioned elements is admitted whatever its sum, and no valid input
is refused for its size or count; a caller that needs an absolute ceiling composes
it with a door's input byte cap or passes the fixed `per_parse_bytes` / `shared`
forms. It is off by default, like the other forms. The least multiple that
admits an element is its overhead over its wire bytes, rounded up. At the worst
valid shape of each kind it is, on a 64-bit target (run: the doors tested
there), on `wasm32` and on 32-bit x86 (both proved at compile time: every figure
is a `const` assertion of the library over that target's struct sizes, and a
build for a target holds its table to its own `size_of`; a `u64` aligns to 8 on
`wasm32` and to 4 on 32-bit x86): a txid-only entry 8, 5 and 5; a raw
transaction of many outputs of an empty locking script 14, 8 and 8; a BUMP
proving a block's last transaction with every sibling below the top a duplicate
4 at one level, 18 or more at 16 to 35 levels and 19 at 30 to 32, falling to 15
at 64 (the same on `wasm32`), and on 32-bit x86 4 at one level, 17 or more at
16 to 35 levels and 18 at 32, falling to 14 at 64. So 19, the greatest figure
over the three targets, is the multiple at or above which every valid element
of these kinds is admitted on any of them, and a smaller multiple refuses valid
input of the kinds whose figure it is under (at 16, on every target, a BUMP of
20 levels at block height 0). The assertions live in `src/transaction/parse_budget_sizes.rs`, and the
module's tests (`src/transaction/beef/parse_budget/ratio_tests.rs`) hold each shape's layout to the bytes
this crate's writers write and each figure at its door.

The proportional form refuses with a new `Error` variant,
`Error::BeefElementResourceLimit`, so a caller tells a proportional parse refusal
from a link or absolute-budget refusal by the variant. The fixed and shared
forms, and the BEEF link bound, keep `Error::BeefResourceLimit`, as they have
since they shipped. `Error::is_decline` answers `true` for both, so a caller that
reads the decline class by `is_decline` sees no change, and `Error` is
`#[non_exhaustive]`, so a caller that matches it by variant adds no arm to build.

Migration: a caller that adopts `per_element_overhead_multiple` reads its budget
refusal as `Error::BeefElementResourceLimit` (a decline); the fixed and shared forms
and the link bound keep `Error::BeefResourceLimit`.

### Notes: cross-SDK parity

The TypeScript (`ts-stack`) and Go (`go-sdk`) in-memory BEEF and BUMP readers
bound no per-element struct overhead at all; the parse budget and its proportional
form are this crate's own additions over the reference, a resource decline of
local policy that is never read as an invalid or an absent BEEF and never moves a
wire byte or a verdict. A reader of a source it trusts passes
`BeefParseBudget::unbounded`. A row in the root guide's list of known cross-SDK
divergences records the parse budget.

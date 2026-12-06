### Added: a proportional per-element form of the opt-in BEEF parse budget, and its own error variant (#1293)

`BeefParseBudget::per_element_overhead_multiple(k)` is a new form of the opt-in
parse budget (bsv-rs #1244): it admits each element (each BUMP, each transaction
entry) whose own per-element struct overhead is at most `k` times that element's
own wire bytes, and refuses an element whose per-element struct overhead is large
against its own wire bytes before it is built. It bounds no total, so a bundle of
many well-proportioned elements is admitted whatever its sum, and no valid input
is refused for its size or count; a caller that needs an absolute ceiling composes
it with a door's input byte cap or passes the fixed `per_parse_bytes` / `shared`
forms. It is off by default, like the other forms. The ratio to clear is highest
for an element of a fixed struct and few wire bytes (a txid-only entry is a
transaction struct for a one-byte marker and a 32-byte txid), which this module's
struct-size assertions bound, so a caller sizes the multiple above that ratio, a
few tens rather than the single digits, and every honest element is admitted.

The proportional form refuses with a new `Error` variant,
`Error::BeefParseResourceLimit`, so a caller tells a proportional parse refusal
from a link or absolute-budget refusal by the variant. The fixed and shared
forms, and the BEEF link bound, keep `Error::BeefResourceLimit`, as they have
since they shipped. `Error::is_decline` answers `true` for both, so a caller that
reads the decline class by `is_decline` sees no change, and `Error` is
`#[non_exhaustive]`, so a caller that matches it by variant adds no arm to build.

Migration: a caller that adopts `per_element_overhead_multiple` reads its budget
refusal as `Error::BeefParseResourceLimit` (a decline); the fixed and shared forms
and the link bound keep `Error::BeefResourceLimit`.

### Notes: cross-SDK parity

The TypeScript (`ts-stack`) and Go (`go-sdk`) in-memory BEEF and BUMP readers
bound no per-element struct overhead at all; the parse budget and its proportional
form are this crate's own additions over the reference, a resource decline of
local policy that is never read as an invalid or an absent BEEF and never moves a
wire byte or a verdict. A reader of a source it trusts passes
`BeefParseBudget::unbounded`. A row in the root guide's list of known cross-SDK
divergences records the parse budget.

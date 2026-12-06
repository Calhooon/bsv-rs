### Docs: the script evaluation contract line and the cross-SDK parity notes on the atomic BEEF rule and the wallet HTTP connect bound are reworded in the guides (#1373)

- **What changed.** Wording in the guides, in two source comments and in a test file's comments is trimmed, with no change to code, public items or test verdicts: the script evaluation contract line and three rows of the "Known cross-SDK divergences" list in the root guide, the atomic BEEF rule row of the transaction module guide, the atomic BEEF rule comment in `src/transaction/beef_stream/atomic.rs`, the wallet HTTP substrate's connect-bound doc in `src/wallet/substrates/origin.rs`, and the comments in `tests/beef_atomic_graph.rs`. Each divergence row keeps its opening, its title and its filing clause.
- **Why.** Each line states what the code does now; the dated history stays in the 0.8.1 and 0.9.0 entries.
- **Parity.** None: each row's statement of the reference and of go-sdk stands; no wire byte, verdict or error text moves.
- **Pinned by.** `tests/front_page.rs` (F3), `tests/arch_divergence_rows_once_375.rs` and `tests/arch_divergence_filing_form_375.rs`, which read the divergence list and hold its form, green under the same names.

**Migration.** None: no public item and no answer changes.

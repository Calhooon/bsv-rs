### Tests: the specification's wire, merkle and chain corpora run in the gate (#1840)

- **What is judged.** `tests/spec_corpora.rs` reads three more corpus families of the specification at the commit `tests/sibling/PIN` names, from the checkout `BSV_SPEC_DIR` names, and judges 4,705 rows by this crate's public functions. They are 150 wire files (extended format, BUMP, BEEF, Atomic BEEF, TSC), 153 merkle lists, 11 whole mainnet blocks, 4,233 mainnet headers, 26 proof-of-work and difficulty rows, 7 medians of header times, 10 headers in their context, 5 block subsidies, 35 finality and chain-tip rows, 64 rows of transactions against the unspent set and 11 header versions. Each of the 71 wire files this crate answers differently is named with its reason.
- **What waits.** 169 rows ask, in whole or in part, for a function this crate does not have yet. They are listed by file and kind with what is missing, so a row that disappears or a kind on neither list is red.
- **Where.** The `vectors` step of `ci.yml` and the gate of that name run it, and refuse a run without the checkout.

Migration: none. No shipped code, public item, wire form, verdict, derivation or error text moves.

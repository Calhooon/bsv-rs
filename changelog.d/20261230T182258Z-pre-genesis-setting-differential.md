### Tests: the setting for coins made before Genesis, compared across the two verifying paths (#1910)

- `tests/pre_genesis_coins_not_judged_1910.rs` compares the streaming readers and the in-memory path over 3,000 generated bundles, with `ChainParams::with_pre_genesis_coins_not_judged` off and on, against what each path should run as read from the bundle's plan. No difference is met that `docs/CONTRACTS.md` does not state. Two more tests hold a parent written by its txid alone. No code of the library changes.
- `docs/CONTRACTS.md` states one more difference, there with the setting off too: a parent a bundle writes both by its txid alone and in full can be refused by the path that reads the txid alone, where the other judges it.

Migration: none.

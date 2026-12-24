### Tests: a BEEF entry that names no proof is judged as unmined beside a proven spender (#1833)

- **What is stated.** The streaming reader judges an entry that names no proof as an unmined transaction, whoever spends it: a spender proven in the same bytes changes no verdict, in either order of the entries. So a bundle can be refused for a script the chain itself took. The remedy is the sender's: that entry's own proof exists whenever its spender's does, and the bundle that carries it is valid. `docs/CONTRACTS.md` says so, and `tests/beef_unproven_entry_proven_spender_1833.rs` pins the answers of `verify_stream`, by default and under chain parameters, `Beef::verify_valid` and `Transaction::verify`.

Migration: none. No shipped code, public item, wire form, verdict, derivation or error text moves.

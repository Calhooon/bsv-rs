### Added: a setting that leaves a coin made before Genesis not judged (#1910)

- `ChainParams::with_pre_genesis_coins_not_judged(true)` (the field `pre_genesis_coins_not_judged`), off by default: `ChainParams::word_for_input` answers `NotJudgedCause::PreGenesisCoin { height, genesis_height }` for a coin proven below the Genesis height, and with it every door that takes its word from chain parameters: the streaming readers, `Transaction::verify_with_chain_params` and its budgeted forms, and `SpendingTransaction::judge_against_coins`. The height is the one the verifier itself proves the coin at, so a caller that keeps such coins back walks no bundle of its own. An unproven coin is judged as before. With the setting off no answer moves. `docs/CONTRACTS.md` says what a door still owes.
- Parity: an addition of this crate; the reference SDKs have no such setting.

Migration: none.

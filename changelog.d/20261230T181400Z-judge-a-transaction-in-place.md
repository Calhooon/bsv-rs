### Added: a transaction judged from the bytes its caller holds (#1851)

- `transaction::SpendingTransactionRef` judges a transaction where its bytes lie: `from_bytes`, `input_count`, `verify_input` and `judge_against_coins` give the answers, error texts and `work_spent` of `SpendingTransaction`'s, and no script is copied. Beside the caller's bytes it holds 24 bytes for each input and each output on a 64-bit target. The bytes stay lent for as long as inputs are judged.

Migration: none.

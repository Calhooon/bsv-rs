### Added: a transaction judged from the bytes its caller holds (#1851)

- `transaction::SpendingTransactionRef<'t>` reads one transaction where its bytes lie and copies no script. `from_bytes`, `input_count`, `verify_input` and `judge_against_coins` take what `SpendingTransaction`'s take and give the same answers, error texts and `work_spent`. For a caller that holds the bytes anyway, a block's say, for as long as it judges; `SpendingTransaction` stays the type for one that lets them go.
- Beside the caller's bytes it holds 24 bytes for each input and each output on a 64-bit target: 2,400,024 bytes for a transaction of 100,000 outputs, where `SpendingTransaction` holds tens of megabytes. A signature's digest is hashed from the bytes where they lie, so judging an input allocates no more than its memory budget counts.
- It reads the bytes a block holds. Extended bytes (BRC-30) are read by `SpendingTransaction::from_plain_or_extended` alone.
- No existing item changes its shape, and no existing answer, error text or charge moves.

Migration: none.

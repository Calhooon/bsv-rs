# Rules

Reference: `~/bsv/ts-stack/packages/sdk/src/transaction/` (Transaction.ts, Beef.ts, MerklePath.ts), then `~/bsv/go-sdk/transaction/`; the BEEF forms are BRC-62, BRC-95 and BRC-96.

## BEEF

1. A valid BEEF is never refused for its size or its counts by default: a bound on a parse is the caller's (`BeefParseBudget`). Held by `tests/beef_deep_chain.rs` and `tests/beef_parse_budget_1244.rs`. The streaming readers' is `StreamMemoryBudget`'s element bound: its decline (`ReaderDecline`) is never invalid nor valid, judged before the allocation, absent from a cursor. Held by `tests/beef_stream_memory_bound_91.rs`.
2. No walk over `source_transaction` recurses: link, sort, serializers, `verify`, `Clone`, `Drop` and `Debug` run on an explicit stack or queue, and a linked source prints as its txid, never its ancestry. Held by `tests/beef_deep_chain.rs` (1 MiB stacks) and `tests/merkle_path_cost.rs`.
3. One reader: the whole-BEEF reader is a mode of the streaming reader, and the two give one verdict on every input. Held by `tests/beef_two_readers_agree.rs` and `fuzz/fuzz_targets/fuzz_beef_parser.rs`.
4. A BEEF is valid whatever its entry order on the wire: the whole path sorts before judging, as the reference's `verifyValid` does, and the stream holds a child until the parents it names are read. Held by `tests/beef_order_held.rs`.
5. A raw transaction with no input, or with an input and no output, is invalid bytes on every path, proven or not. Held by `tests/beef_stream.rs`.
6. The atomic rule: every entry is reached from the subject through the inputs of raw entries, proven or not; a refusal names the earliest unreached entry by the trie order, never by a `HashMap`'s order. Held by `tests/beef_atomic_graph.rs`.
7. The transaction doors (`to_beef`, `to_beef_v1`, `to_atomic_beef`) write each entry's sources above it and the subject last, BRC-62's rule; the Beef-level writers keep their dependency sort. Held by `tests/beef_tx_order.rs`.
8. Where two BUMPs hold one txid at level 0, the last answers, read live from the BUMPs alone, as the reference's rebuilt index answers; its kept map after a combine and go-sdk answer otherwise, a row of `docs/DIVERGENCES.md`. Held by `tests/beef_bump_lookup_732.rs` and `tests/beef_door_sync_817.rs`.
9. The linker meters what repeat inputs re-materialize in bytes and refuses before the clone that would cross the bound, with `Error::BeefResourceLimit`, a class of its own never read as invalid or absent. Held by `tests/beef_link_bound.rs`.
10. A 64-byte transaction the ambiguous-length rule sets aside (CVE-2017-12842) does not vouch by its path: every proof door judges the claim before the rule sets it aside, and the walk descends it. Held by `tests/arch_proof_doors_classify.rs` and `tests/proof_sixty_four_byte_link_witness.rs`.
11. A stored cursor is refused for any value its writer never produces, and short of a verdict stands at the last element boundary. Held by `tests/beef_stream_603_s1.rs` and `tests/beef_stream_cursor_after_source_error_1793.rs`.

## Verification

12. A script's work and memory budgets are a door's policy, never a consensus rule: `None` keeps the reference's unbounded behavior, work exhaustion is not judged and never a verdict, and a budget is absent from a cursor and set again after every resume, while the work charged is cursor state. Held by `tests/transaction_work_budget_378.rs`, `tests/transaction_work_budget_519.rs` and `tests/beef_stream_memory_budget_373.rs`.
13. A default door that proves a coin's height (`Transaction::verify` and its budgeted forms, the streaming reader's three modes) re-judges a coin it proves below the chain's Genesis height by the pre-Genesis rules (`src/script/spend/pre_genesis.rs`), so only refusals are added; a coin whose creating transaction is unproven is judged by the post-Genesis rules, and so is every coin at the one-input door (`verify_input`) and at `Spend` beneath it, given no height. Held by `tests/pre_genesis_coin_rules.rs`. Under supplied `ChainParams`, a fact outside the verifier's scope is not judged, naming the transaction and the input, never a claim of script failure. Held by `tests/beef_not_judged_452.rs`. A script decline is `Error::ScriptEvaluationDeclined`, never `TransactionError`. Held by `tests/error_is_decline.rs`.
14. Supplied `ChainParams` alone decide Genesis; without them the tip's `genesis_height` decides, mainnet's with no tip. Held by `tests/pre_genesis_coin_rules.rs`. The streaming readers judge an unproven transaction in the era of the tip's height + 1; with no tip, of the caller's `StreamVerifier::with_spend_height` where given, else the latest era the parameters know; the height answers no finality or maturity check. Held by `tests/beef_stream_word_440.rs`.
15. What one verification keeps across its proofs (`ProofRead`) changes no proof's root, refusal or verdict: a held parent is taken only where both its nodes are the proof's own, only a root answered valid at its height is kept, and nothing outlives the verification or lives on the heap. Held by `src/transaction/merkle_path_shared_tests.rs` and `tests/transaction_verify_one_block_93.rs`.
16. The reader answers a parent's earliest held spender; the end refuses a held transaction naming an uncarried parent. Held by `src/transaction/beef_stream/deferred_spender_probe_1793_tests.rs`, `tests/beef_stream_held_orphan_1807.rs`.

## Transactions

17. A transaction's id is the hash of its current fields: every write goes through `Fields::write`, and a read never goes through a `_mut` door. Held by `tests/transaction_identity_843.rs` and `tests/arch_field_writes_843.rs`.
18. `fee` and `get_fee` refuse what the reference refuses, in its words and its order of checks, and leave the transaction unchanged on `Err`; the default rate and `get_fee`'s answer where the outputs exceed the inputs part from it, a row of `docs/DIVERGENCES.md`. Held by `tests/transaction_fee_refusals_871.rs`.

## The node's verdict

19. A change to what `judge_input` answers follows rule 16 of `src/script/CLAUDE.md` (no test: that rule is a duty of whoever changes it, and no machine reads it).

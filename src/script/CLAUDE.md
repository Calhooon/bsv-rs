# Rules

Reference: ts-stack packages/sdk/src/script/ Spend.ts, Script.ts and OP.ts for the default mode; under a word, the node, bitcoin-sv v1.2.2, at the sites the table on `ScriptFlags` in `flags.rs` names.

## Who judges a spend

1. Outside this module a `Spend` is built for an input in one place alone, `judge_input` in `src/transaction/spending.rs`; the one-input door, `Transaction::verify` and the streaming reader all call it (`tests/arch_one_input_core.rs`).
2. Every default-mode door (the whole-transaction verifier, the streaming reader and the one-input door) runs the pay-to-script-hash redeem step on a coin of that shape, and under a word none does (`tests/p2sh_redeem_step.rs`).

## Modes and words

3. Without a word the interpreter is ts-sdk's default: strict at version 1 or below (MINIMALDATA, LOW_S, CLEANSTACK, NULLDUMMY, push-only unlocking scripts), relaxed above 1, no NULLFAIL, the version read unsigned so 0x80000000 and above are relaxed. Under a word the version is the node's `int32_t` (`tests/script_transaction_version_sign_418.rs`, `tests/script_push_only_default_816.rs`).
4. `ScriptFlags::block(era)` is what a mining node applies and `ScriptFlags::standard(era)` what a relaying node with default policy applies; NULLFAIL, MINIMALIF, DISCOURAGE_UPGRADABLE_NOPS and COMPRESSED_PUBKEYTYPE exist only under a word. A consensus oracle selects the block word (`tests/script_flags_witnesses.rs`).
5. A public key at a signature site is checked by its length and prefix alone, in every mode, as the node's `CheckPubKeyEncoding` under STRICTENC; a key off the curve or with a coordinate at or past p passes that check and the signature check answers false (`tests/pubkey_encoding_660.rs`).
6. An undefined opcode (`0xba` to `0xff`) executed, a truncated push reached and a second `OP_ELSE` are failures in every mode (`tests/script_residual_witnesses.rs`).
7. A signature check's scriptCode is built from the script's bytes as the node builds it, never through `Script::to_binary`'s chunk serializer, which stops at a data-carrying `OP_RETURN` (`tests/sighash_scriptcode_654.rs`).

## Budgets

8. `memory_limit` is local: exhausting it is a `ScriptResourceLimit`, never a verdict, and `Some(n)` wins in every mode. A decline is an `Err` whose `resource_limit` is `Some`: never read it as invalid (`tests/script_stack_memory_witness.rs`).
9. As the reference's `verify` has no work bound, every entry point's work budget defaults to `None`; there is no consensus work rule (`tests/transaction_work_budget_378.rs`).
10. Every site of the interpreter that makes, reads or pushes a script number goes through `Num` (`tests/arch_script_numbers_through_num_514.rs`).

## Scripts as values

11. An unedited script read from bytes or hex answers the bytes given. Its bytes and hex are emptied only by `Cache::write`, the one door every editing method goes through: it parses, then empties both, then lends the chunks (`tests/script_cache_agreement_843d1.rs`, `tests/script_mutators_keep_parsed_chunks.rs`).
12. `ScriptChunk::new` and `Script::from_chunks`, and the locking and unlocking forms, hold any `{ op, data }` as the reference's `new Script(chunks)` does, and refuse none (`tests/script_chunk_asm_661.rs`).
13. `is_p2pkh`, `is_p2pk`, `is_p2sh` and `is_multisig` answer by the template's bytes: each push made by the opcode that is its length, so OP_PUSHDATA1/2/4 framing the same data is no template (`tests/script_template_bytes.rs`).
14. A later variant of an open enum is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips; inside the crate every match stays exhaustive (no test: `tests/arch_non_exhaustive_843d.rs` holds which enums are open, and no machine reads what a wildcard arm does).

## Input

15. No index or slice that can panic. Every library file carries `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` after its docs, but the files of the test's `WAITING` list, each with its reason; a reader matches by slice patterns or takes through `get` and keeps its refusal's words, with no allowance of the lint (`tests/arch_indexing_denied_every_file_1335.rs`).

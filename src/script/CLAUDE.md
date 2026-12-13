# BSV Script Module
> Bitcoin Script construction, parsing, execution, validation, and templates for BSV transactions

The work budget is the same per-input counter on `SpendParams::work_limit`,
`Transaction::verify_with_work_budget` (also the chain-parameter variant), and
`StreamVerifier::set_work_limit` / `with_work_budget` (async too). The reference's
`verify` has no work bound; all existing entry points default to `None`.
`Spend::charge_work` reserves each reached opcode and hash-byte charge before
execution. The verifier maps its `ScriptResource::Work` decline to
`NotJudgedCause::WorkBudgetExceeded { input, budget, work_done }`; `work_done` is
`Spend::work_spent()`, excluding the refused charge. The transaction verifier
adds each input's charged work to a running total in input order (#519), under
the `#[non_exhaustive] WorkBudget` with readable public `per_input` and
`per_transaction` fields, both `Option<u64>`. Its `new()` and derived `Default`
leave both unbounded; const `with_per_input` / `with_per_transaction` setters
configure them, and external destructures use `..` (#527). Crossing the
transaction bound is `TransactionWorkBudgetExceeded { input, limit, total }`,
including the crossing input's work. The per-input refusal stays unchanged;
there is no consensus work rule. Each live door chooses and documents its
policy value beside the memory row; an arithmetic opcode still needs an
external elapsed-time bound.
## Overview

This module provides complete Bitcoin Script functionality for the BSV SDK:
- Opcode definitions and lookup utilities
- Script parsing, serialization, and construction
- Specialized types for locking (output) and unlocking (input) scripts
- Script number encoding for stack operations
- Full script interpreter with spend validation
- Script templates for common transaction types (P2PKH, P2PK, Multisig, R-Puzzle, PushDrop)
- Script type detection (P2PKH, P2PK, P2SH, multisig, data, safe data carrier)
- Bitcoin P2PKH address encoding/decoding (Base58Check)
- BIP-276 typed script encoding
- Transaction interface traits for Script/Transaction module integration

Compatible with the TypeScript and Go SDKs through shared opcode values, serialization formats, and execution semantics.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; submodule declarations and public re-exports |
| `op.rs` | Opcode constants (u8); declares `op/names.rs` and re-exports its two readers, so `op::name_to_opcode` and `op::opcode_to_name` keep their paths (#1187) |
| `op/names.rs` | The name-to-value and value-to-name tables (`LazyLock` maps) and the two readers over them, `name_to_opcode` and `opcode_to_name`; moved out of `op.rs` as they stood (#1187) |
| `chunk.rs` | `ScriptChunk` type representing individual script elements |
| `script.rs` | Core `Script` class with parsing, serialization, builder methods, and type detection. `parse_chunks` here and `truncated_push_index` in `script_bytes.rs` hold no walk of their own since #601 step 6: both read the instructions the cursor yields (`cursor.rs`, the crate's one walk over a script's bytes, its push arithmetic `push_bounds`'), `truncated_push_index` naming the instruction the cursor flags; every editing method goes through the cache's write door (#843d1). `into_source_bytes` (crate-private, behind the UNSTABLE `a8-read-in-place` feature, #601 step 2) is the selector primitive for the in-place interpreter: a `from_binary`/`from_hex` script never parsed yields its own bytes moved out with no copy (`Ok`), delegating to `Cache::into_source_bytes`; any other script keeps the chunk path and is handed back whole (`Err`), since a held chunk list need not be its bytes' parse (#661). Read by the interpreter's selector since #601 step 3, which routes its `Ok` arm to the `Bytes` program. `into_source_bytes_tests.rs` (test-only, `#![cfg(test)]`, built with the feature) is its agreement, no-copy (pointer identity) and hand-back property (an empty `Script::new()` and a hand-built script whose bytes were read handed back, a script whose bounded read was declined still given its bytes); `source_bytes_of_binary_for_test`, re-exported as `script::source_bytes_of_binary_for_test` (`#[doc(hidden)]`, built only with `internal-test-doors` beside the flag, no part of the API), is the door of the fuzz target `fuzz_script_into_source_bytes` |
| `push_bounds.rs` | The cursor's index arithmetic (the two chunk walkers' until #601 step 6 rebuilt them on the cursor): `push_end`/`push_overflows` (`pub(crate)`, generic over the index width) bound a push's length by the bytes remaining and never form `pos + declared` (`push_overflows` by a plain subtraction, the push's start being inside the script at both of the cursor's calls, so a whole push pays no clamp; `push_end`, the cut pushes', a clamp), which wraps a 32-bit `usize` for an `OP_PUSHDATA4` length near `u32::MAX` (a reversed slice that aborts the process on the wasm32 production target). Its unit tests drive the helpers at `u32` on a 64-bit host (a near-`u32::MAX` length clamps and reads as truncated, equals the plain clamp for every in-range push) and pin the public door (a crafted five-byte `OP_PUSHDATA4` parses to one empty-data chunk with `truncated_push() == Some(0)`, as 64-bit native does) |
| `chunk_budget.rs` | The chunk parse under a chunk-header budget (`parse_chunks_within`, `pub(crate)`, which chooses the fold once and runs `parse_walk::<FOLD>`, one walk for each setting, so no instruction tests it), over the cursor's walk since #601 step 6 (`cursor::next_op`, or `next_op_unfolded` with the fold off; the function decides no instruction boundary): for each instruction the cursor yields, one `ScriptChunk` header charged and its slot reserved, refused before the push that would cross the budget, then the push data copied through `try_reserve_exact` and not charged; an instruction that carries no data has an arm of its own that writes its opcode's chunk directly, the charge and the reservation made inside each arm, so a script of many opcodes builds no data vector for them and the list's length stays out of memory between two instructions (the shape the parse had before step 6, kept for its speed: `Script Parsing/Script::chunks (10,000 one-byte opcodes)` of `benches/script_bench.rs` is the row that reads it); `DEFAULT_CHUNK_HEADER_LIMIT` (32,000,000 bytes), the decoders' default ceiling and the floor of a `Spend`'s chunk budget. `Script::parse_chunks` calls it with no ceiling, the bounded doors (`chunks_within`, `chunks_checked`, `chunks_bounded`) with one. A walk ends (#601): a read ends past the byte it began at, so a walk takes one read at most for each byte of its script, and `parse_chunks_within` runs the walk, the code it was, under `walk_ceiling` (a figure the walk reaches where the budget `usize::MAX` was one no charge passes: about one instruction a read of a script of one-byte opcodes, the cost the changelog states) (the budget, or the charge of that many reads where it is less, counted in `u64` with the budget `usize::MAX` none, so on a 32-bit target a script of 2^28 bytes does not saturate the figure into no bound: `ceiling_at` and `bound_at`, the same arithmetic at a width named by its `usize::MAX`) and reads a refusal back through `walk_stop` as the decline it was or as `WalkStop::Stalled`, a walk past that many reads, which no script can cause: a parse error in its own words at the fallible doors (`WalkStop::into_error`), never a decline, and the stop the allocator's refusal is at the accessors |
| `script_bytes.rs` | A child module of `script.rs` declared by `#[path]` (#1187, moved whole from it): `serialize_chunks`, the chunk writer the cache's byte fill and `find_and_delete` call, written as the reference's `#writeChunkData` (`Script.ts:539-562`), and `truncated_push_index`, the index of the earliest truncated push, the instruction the cursor flags (`cursor::next_op`, the walk `parse_chunks` stands on too since #601 step 6; read through `Script::truncated_push`); both `pub(super)` |
| `script_tests.rs` | `script.rs`'s unit tests (`mod tests` and `mod script_type_tests`, moved whole, #1187), the `#[cfg(test)]` child `unit_tests`, so a test's path is `script::script::unit_tests::tests::..` |
| `script_cache.rs` | #843d1: `Cache`, a child module of `script.rs` declared by `#[path]`, which holds a script's chunks, bytes and hex as three `OnceLock`s whose fields only it can name: built from chunks or from bytes (with their hex), so one of chunks and bytes is always set; `chunks()`, `bytes()` and `hex()` fill through `&self`, and so does `chunks_within(budget)`, the budgeted fill under `chunk_budget.rs`'s walk that `Script::chunks_within` reads through (held chunks as held, a declined walk filling nothing, a whole walk filling what `chunks()` would have parsed); `write`, the one exclusive door, parses, then empties both serializations, then lends the chunks to its closure; `into_source_bytes` (behind `a8-read-in-place`, #601 step 2) moves the `raw` bytes out of a never-parsed from-bytes cache with no copy (`Ok`) and hands any other cache back whole (`Err`); `Clone` and `Debug` hand-written (nothing expands inside). The compiler holds that nothing reaches the chunks mutably without the serializations emptied; that a cache is filled with the right value is `tests/script_cache_agreement_843d1.rs`' and `fuzz_script_parser`'s claim; `tests/script_sync_843d1.rs` holds the ten types it makes `Send` and `Sync` and the seven more that gained `Sync` with them (eight until the 0.9.0 cut removed `SimpleUtxo`) (`Spend`, `SpendParams`, `TxSpendParams`, `SigningContext`, proven in `mod.rs` (`SimpleUtxo` too until the 0.9.0 cut removed it, #843); `TransactionParts`, `TransactionPartsMut`, `Utxo` in `src/transaction/mod.rs`) |
| `script_length_603_tests.rs` | #603, shard C: the crate-visible `compute_serialized_length` (`pub(crate)` for this module, declared in `mod.rs`) by the two-path rule (the sum of the chunks = the length `to_binary` writes = the reference's `toBinary` length) on `tests/vectors/script_writers_603_c.json`'s eleven corpus scripts and twelve pushes; no allocator assumption. Of the writers' 28 survivors: killed 21, declared equivalent 6 in `.cargo/mutants.toml` on three reads (`276:23`, `307:29`, `309:27` ×3, `327:28`), remaining 1 then (`282:32`, the 4 GiB bound, at `288:32` since), killed by hand since by `write_bin_of_two_to_the_32_bytes_panics_705` (`tests/script_kill_705.rs`, `--ignored`, #705) |
| `locking_script.rs` | `LockingScript` newtype wrapper for output scripts (scriptPubKey) with `to_address()`; `chunks()` lends the script's slice (#843d1) |
| `unlocking_script.rs` | `UnlockingScript` newtype wrapper for input scripts (scriptSig); `chunks()` lends the script's slice (#843d1) |
| `cursor.rs` | The instruction cursor (#601 step 1), the crate's one walk over a script's bytes, compiled in every build since step 6 put the chunk parse on it (`parse_chunks_within`, `truncated_push_index`); `count_from` and `push_only` are built only with the UNSTABLE `a8-read-in-place` feature (off by default, not in `full`), for the unit tests or beside the test doors: `next_op` (the node's `GetOp` with this crate's two readings, the lexical IF depth with no floor and the top-level `OP_RETURN` fold, #634), `next_op_unfolded` (the same read with no fold, for `script_asm.rs`'s read of the rest after a fold), and `count_from` and `push_only` driving that one walk; the push arithmetic is `push_bounds`', a whole push's next position formed by additions (a direct push's the body plus the declared length, an `OP_PUSHDATA1/2/4`'s the body plus its length bytes plus the declared length, the length read at its own width, each sum held inside the script by the check before it) and the clamps the cut pushes' alone, in the cold arms `cut_push_end` and `cut_pushdata`, so a walk over pushes of any form does not wait on a clamp at each, and the top-level `OP_RETURN` fold is a cold arm too (`fold_return`), so an `OP_RETURN` below the top level waits on no select between the fold's next position and its own, and the six conditional opcodes are one range test ahead of `OP_RETURN`'s, whose arm moves the depth with no branch (two-bit fields of one 32-bit word, built in one move at a walk's entry) and writes their chunk, so no conditional waits on a chain of taken branches before its chunk (`the_conditionals_are_one_range_test_601` pins the layout) (`Script Parsing/Script::truncated_push (1,000 pushes of 32 bytes)` and the three `Script::truncated_push (1,000 OP_PUSHDATA<n> pushes of 100 bytes)` rows of `benches/script_bench.rs` read it). Read by the interpreter's `Bytes` program since #601 step 3 (`spend/program.rs`). `spend/script_code.rs` keeps a walk of its own for `FindAndDelete`, the node's `GetOp2`, whose rules are others (a cut push refused, the bytes after a failed read kept). `cursor_tests.rs` (test-only, `#![cfg(test)]`, run in every build since step 6) is the walker-equivalence property against the chunk parse (`Script::chunks`, `truncated_push`, `is_push_only`), which stands on the walker since step 6, so the parse as it stood before is held from outside by `tests/script_parse_on_cursor_601.rs` and, on any bytes, by the fuzz target `fuzz_script_parse_before` (built as it ships, with no feature), both reading the two old walks kept as the oracle in `fuzz/fuzz_targets/support/chunk_walk_before_601.rs`, which shares no code with the cursor; the unfolded parse is held to the folded one under open conditionals; with `count_from` checked from every instruction boundary at the depth the walk carried there; `push_bounds`' tests hold the declaration in `mod.rs`. `walk_for_test` and `push_only_for_test`, re-exported as `script::cursor_walk_for_test` and `cursor_push_only_for_test` (`#[doc(hidden)]`, built only with `internal-test-doors` beside the flag, no part of the API), are the door of the fuzz target `fuzz_script_cursor`, which holds the same property on any bytes. Under `cfg(test)` alone, `STALL_FROM` (a thread-local, `usize::MAX` by default) makes a read at or past that byte end where it began, the unit tests' cursor that does not advance, so `step_bound_tests.rs` watches each walk stopped by its own bound (#601). The nightly's script surface builds the feature (`SURFACE_FEATURES`, #601), so its mutants are measured: 49 before the fuzz doors, 47 caught, 1 timeout, 1 unviable, 0 missed |
| `address.rs` | `Address` type for P2PKH address parsing, creation, and Base58Check encoding |
| `bip276.rs` | BIP-276 typed script encoding (`encode_bip276` / `decode_bip276`); every cut taken with `str::get`, a string not ASCII at a cut refused (`tests/text_doors_any_string.rs`) |
| `script_num.rs` | `ScriptNum` utilities for Bitcoin script number encoding (one buffer per encoding, exactly one byte reserved for the sign; fixed chunks written without per-limb Vec growth checks, #378; the decode reads the sign with the magnitude, no negated copy: #348; `from_bytes`, the encoded length and the write one body each in every build, `BigNumber::from_script_bytes`, `script_len` and `write_script`, the engine's (`num-bigint`'s, or with the UNSTABLE `a8-numbers` the number type's own, no value carried to `num-bigint`): #514, step L7) |
| `evaluation_error.rs` | `ScriptEvaluationError` with full execution context for debugging; `ScriptResource`, `ScriptResourceLimit` and its `Display`, the one place the resource sentences live (#228) |
| `spend/` | `Spend` interpreter for validating transaction spends, one module per opcode group (the map: "The interpreter's layout" below) |
| `not_judged.rs` | `NotJudgedCause` under `block`: typed height/activation facts, `WorkBudgetExceeded { input: u32, budget: u64, work_done: u64 }` and `TransactionWorkBudgetExceeded { input: u32, limit: u64, total: u64 }`, shared by verifier refusals; one sentence per cause (#452, #378, #519). The latter prints `exceeded transaction work budget {limit} units after {total} units of work.` The non-exhaustive cause stays 24 bytes and `Error` 56 on 64-bit targets. |
| `flags.rs` | `ScriptFlags` (the node's 32-bit verification flag word, bitcoin-sv v1.2.2's bit values and names; `block(era)` the consensus word, `standard(era)` the mempool word), `ProtocolEra`, `ScriptFlagsError`; `check` names the missing flag, explains that a word without it is not implemented and lists all three required flags: SIGHASH_FORKID, GENESIS and UTXO_AFTER_GENESIS (#453). A word's mandatory fork-ID and strict encoding checks would otherwise differ from the node; default mode can compute the original digest without FORKID (#429). |
| `p2sh_redeem.rs` | Crate-visible, compiled under `transaction` (every caller's feature; a slice without it would carry dead code): the node's pay-to-script-hash step for the default mode's input core (bitcoin-sv v1.2.2 `interpreter.cpp:2380-2420`; GHSA-fr33-7jw7-mwwh). `is_p2sh_shape` (`IsP2SH`: exactly `a9 14 <20 bytes> 87`); `Redeem::of` (the unlocking script's last push as the step's locking script and the pushes before it as its unlocking script, the script kept whole when it is not push-only or a push is cut short; `None` for another shape or under a word); `Redeem::judge` (the first `Spend` validated, then, on success, the step's `Spend` with the caller's overrides of the default mode, push-only at every version, the Chronicle opcodes off, within the work the first left (the redeem script judged by the default mode's post-Genesis rules here; a door that proves the coin below the chain's Genesis height judges it again by the rules of that era, `spend/pre_genesis.rs`); the verdict the step's, the work the two together). The shape stands for the era: the node refuses creating such an output once Genesis is active (`validation.cpp:611-622`). Called by `src/transaction/spending.rs`'s `judge_input` alone; `Spend` itself never runs the step. Pinned by `tests/p2sh_redeem_step.rs` and the unit tests beside it |
| `input_flags.rs` | Under `block`, `Word::{Standard, Block}` and `ChainParams::word_for_input` expose typed refusals and own the no-tip latest-era rule (#520); the private `checked_input_script_flags` composes spend-era flags plus source-era UTXO bits, shared with the unchanged `input_script_flags` API (#440) |
| `template.rs` | `ScriptTemplate` trait, `SigningContext`, and signing utilities |
| `template_push.rs` | `template_push`: the push a standard template holds, by the opcode that is its length; the one check `is_p2pkh`, `is_p2pk`, `is_p2sh` and `is_multisig` ask (`pub(crate)`) |
| `templates/mod.rs` | Templates module declarations and re-exports |
| `templates/p2pkh.rs` | P2PKH (Pay-to-Public-Key-Hash) template |
| `templates/p2pk.rs` | P2PK (Pay-to-Public-Key) template |
| `templates/multisig.rs` | Multisig (M-of-N) template using OP_CHECKMULTISIG |
| `templates/rpuzzle.rs` | R-Puzzle template for knowledge-based locking |
| `templates/pushdrop.rs` | PushDrop template for data envelope scripts with P2PK lock; its unit tests are its `#[path]` test child `templates/pushdrop_tests.rs` (#1319) |
| `templates/pushdrop_key_bytes.rs` | the crate-visible `PushDrop::lock_with_key_bytes` (the key pushed as given; a port helper, not public: the reference has one `lock`; its vector tests in `pushdrop_key_bytes_545_tests.rs`); `read_wallet_key` and `WalletKey::lock`, under `wallet` since #782 (the key text read, then locked at a position), called by `PushDrop::lock_with_wallet` alone: the five wallet sites lock through that door since #816, the global key-value store the last to move, and the helper `wallet_key_lock` is removed (`tests/arch_pushdrop_wallet_key_order_816.rs` refuses the name, a second caller of the read, and a `create_signature` named under `src/identity/`, `src/registry/` or `src/kvstore/`) |
| `templates/pushdrop_wallet.rs` | Under `wallet`: the public `PushDrop::lock_with_wallet` (#782), the reference's wallet-aware `new PushDrop(wallet, originator).lock(fields, protocolID, keyID, counterparty, forSelf, includeSignature, lockPosition)` (`PushDrop.ts:130-202`): the wallet's key asked, then (when `include_signature`) its signature over the fields concatenated pushed last as returned, the key text read through `read_wallet_key` before the signature is asked (#782's fold, as the reference decodes it first) and pushed as returned; the raw `lock` unchanged. Witness `tests/script_pushdrop_wallet_lock_782.rs`, vector `tests/vectors/pushdrop_wallet_lock_782.json` |
| `templates/pushdrop_wallet_unlock.rs` | Under `wallet`: the public `PushDrop::unlock_with_wallet` (#803), the reference's wallet-aware `new PushDrop(wallet, originator).unlock(protocolID, keyID, counterparty, signOutputs, anyoneCanPay)` (`PushDrop.ts:205-262`), returning `PushDropWalletUnlock`, and since #816 `PushDrop::unlock_with_wallet_defaults`, the same with the reference's two defaults (`SignOutputs::All`, `anyone_can_pay` false, `PushDrop.ts:219-224` at `ts-stack@57c5f130`): a `sign(SigningContext)` (the context by value, its future `Send`; since #843d1 a `Script` is `Sync`, so a caller's own future stays `Send` with a borrowed locking script held across the await, `sign`'s rustdoc keeping the owned form) that asks the wallet one signature over SHA-256 of the BIP143 preimage under the reference's scope and pushes it with the scope byte, and `estimate_length` 73; not a `ScriptTemplateUnlock` (it borrows its wallet); and since #816 `PushDrop::unlock_with_owned_wallet` (the wallet behind an `Arc`, the originator owned), which returns a `ScriptTemplateUnlock` whose signature is awaited: an input carries it, the fee model sizes it at 73 and `Transaction::sign` awaits it, writing the borrowed form's bytes (`tests/transaction_sign_wallet_unlock_816.rs`) |
| `templates/pushdrop_position.rs` | Crate-visible, compiled under `overlay` (every caller's feature; a slice without it would carry dead code): `PushDrop::decode_before`, the reference's default lock position alone (`PushDrop.ts:63-78`), called by five of the six #537 sites (the contacts manager reads with the reference's decode since #718) and its words helpers (`point_message`, `canonical_refusal`, which since #616 checks the site's field and payload bounds before the envelope, `PushDropValidation.ts:63-73`; `lock_after_refusal` removed by #544, its one caller gone), shared by the local kvstore, the registry, the kvstore interpreter, the overlay admin token and the storage downloader; `PushDrop::decode` reads both positions, and since #618 a key alone and a key without `OP_CHECKSIG` second as the reference does (`templates/pushdrop_reference_read.rs`), which `decode_before` refuses |

## Key Exports

```rust
// Core script types
pub use chunk::ScriptChunk;
pub use script::Script;
pub use locking_script::LockingScript;
pub use unlocking_script::UnlockingScript;
pub use script_num::ScriptNum;

// Address and BIP-276
pub use address::Address;
pub use bip276::*;  // encode_bip276, decode_bip276, BIP276_PREFIX, NETWORK_MAINNET, NETWORK_TESTNET

// Evaluation types
pub use evaluation_error::{ExecutionContext, ScriptEvaluationError, ScriptResource, ScriptResourceLimit};
pub use flags::{ProtocolEra, ScriptFlags, ScriptFlagsError};
pub use spend::{Spend, SpendParams, TxSpendParams};

// Template types
pub use template::{chronicle_unlocking_script_code, ScriptTemplate, ScriptTemplateUnlock, SignOutputs, SigningContext};

// Templates (via templates module)
pub use templates::{P2PKH, P2PK, Multisig, RPuzzle, RPuzzleType, PushDrop, LockPosition};
```

## Core Types

### Opcodes (`op` module)

All Bitcoin Script opcodes defined as `u8` constants with `LazyLock` HashMaps for lookup:

```rust
// Push values: OP_0/OP_FALSE, OP_1..OP_16, OP_1NEGATE, OP_PUSHDATA1/2/4
// Direct push: OP_DATA_1..OP_DATA_75 (push exactly N bytes)
// Control: OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN
// Stack: OP_DUP, OP_DROP, OP_SWAP, OP_OVER, OP_NIP, OP_PICK, OP_ROLL, etc.
// BSV re-enabled: OP_CAT, OP_SPLIT, OP_NUM2BIN, OP_BIN2NUM, OP_MUL, OP_DIV, OP_MOD
// Bitwise: OP_INVERT, OP_AND, OP_OR, OP_XOR, OP_LSHIFT, OP_RSHIFT
// Crypto: OP_HASH160, OP_HASH256, OP_SHA256, OP_RIPEMD160, OP_SHA1
// Signature: OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY
// Expansion NOPs: OP_NOP1..OP_NOP77 (0xb0-0xfc range)
// Template matching: OP_SMALLDATA, OP_SMALLINTEGER, OP_PUBKEYS, OP_PUBKEYHASH, OP_PUBKEY

pub fn name_to_opcode(name: &str) -> Option<u8>        // "OP_DUP" -> Some(0x76)
pub fn opcode_to_name(op: u8) -> Option<&'static str>  // 0x76 -> Some("OP_DUP")
```

Note: `0x00` renders as `"OP_0"` in ASM output and `0x4f` as `"OP_1NEGATE"`, the reference's names (`OP.ts:6-7,11` at `ts-stack@edf6e03`: `OP_0` is listed before `OP_FALSE`, the name its `toASM` writes); `"0"` and `"-1"` until #723, which `from_asm` still reads (as the reference's `fromASM` reads them, `Script.ts:91-92`), so a text the old writer wrote reads back. The value-to-name map uses BSV names for dual-named opcodes (e.g., `OP_SPLIT` not `OP_SUBSTR`).

### ScriptChunk

Represents a single script element (opcode or data push):

```rust
pub struct ScriptChunk { pub op: u8, pub data: Option<Vec<u8>> }

impl ScriptChunk {
    pub fn new_opcode(op: u8) -> Self
    pub fn new_push(data: Vec<u8>) -> Self      // Auto-selects optimal push opcode
    pub fn new(op: u8, data: Option<Vec<u8>>) -> Self
    pub fn is_push_data(&self) -> bool          // True if op <= OP_16
    pub fn to_asm(&self) -> String
}
// Implements Default (OP_0), Debug, Clone, PartialEq, Eq
```

What the public constructors accept and what they write (#661): `ScriptChunk::new` and `Script::from_chunks` (and `LockingScript`'s, `UnlockingScript`'s) hold any `{ op, data }`, as the reference's `new Script(chunks)` does (`ts-stack@edf6e03` `ScriptChunk.ts`, no check). The bytes are the reference's `#writeChunkData` (`Script.ts:539-562`): the data after an opcode below `OP_PUSHDATA1` bare, after a PUSHDATA opcode with its length, after an `OP_RETURN` carrying data bare with nothing written after it, after any other opcode not at all. The ASM is the reference's `#_chunkToString` (`:668-677`): a chunk with data writes its data's hex alone whatever its opcode (`OP_1` with `Some(vec![])` writes `""` and the bytes `51`; `OP_DUP` with `[1, 2]` writes `0102` and the bytes `76`), save #634's `OP_RETURN` writer and `OP_UNKNOWN<n>` for a direct push without data (`OP_0`/`OP_1NEGATE` written by the reference's names since #723). A chunk whose opcode and data disagree does not read back as its script here or in the reference; this crate refuses none (the reference's answer, not a stricter one), and go-sdk normalizes them at its writer (`NewScriptFromScriptOps`). Pinned by `tests/script_chunk_asm_661.rs` against `tests/vectors/script_chunk_asm_661.json`.

### Script

Core script type with lazy parsing and serialization caching in three `OnceLock`s owned by `script_cache.rs` (#843d1; `RefCell`s until then, so `Script` and every type holding one was not `Sync`). `Send` and `Sync`:

```rust
impl Script {
    // Constructors
    pub fn new() -> Self
    pub fn from_chunks(chunks: Vec<ScriptChunk>) -> Self
    pub fn from_asm(asm: &str) -> Result<Self>      // "OP_DUP OP_HASH160 <hex>...", "OP_RETURN 0x<raw>"
    pub fn from_hex(hex: &str) -> Result<Self>
    pub fn from_binary(bin: &[u8]) -> Result<Self>

    // Serialization
    pub fn to_asm(&self) -> String
    pub fn to_hex(&self) -> String
    pub fn to_binary(&self) -> Vec<u8>

    // Builder methods (chainable)
    pub fn write_opcode(&mut self, op: u8) -> &mut Self
    pub fn write_bin(&mut self, bin: &[u8]) -> &mut Self
    pub fn write_number(&mut self, num: i64) -> &mut Self
    pub fn write_script(&mut self, script: &Script) -> &mut Self

    // Manipulation
    pub fn remove_codeseparators(&mut self) -> &mut Self
    pub fn find_and_delete(&mut self, script: &Script) -> &mut Self
    pub fn set_chunk_opcode(&mut self, index: usize, op: u8) -> &mut Self

    // Inspection
    pub fn chunks(&self) -> &[ScriptChunk]       // lent, as the reference's getter (#843d1); .to_vec() for an owned list
    pub fn truncated_push(&self) -> Option<usize>   // the first push cut short of its declared bytes (BAD_OPCODE when reached)
    pub fn len(&self) -> usize
    pub fn is_empty(&self) -> bool
    pub fn is_push_only(&self) -> bool
    pub fn is_locking_script(&self) -> bool   // Always false for base Script
    pub fn is_unlocking_script(&self) -> bool // Always false for base Script

    // Script Type Detection
    // The four classifiers below answer by the template's bytes: each push the
    // template holds made by the opcode that is its length (`template_push.rs`),
    // so OP_PUSHDATA1/2/4 framing the same data is no template
    // (`tests/script_template_bytes.rs`)
    pub fn is_p2pkh(&self) -> bool             // OP_DUP OP_HASH160 0x14<20> OP_EQUALVERIFY OP_CHECKSIG (25 bytes)
    pub fn is_p2pk(&self) -> bool              // 0x21<33>|0x41<65> OP_CHECKSIG
    pub fn is_p2sh(&self) -> bool              // OP_HASH160 0x14<20> OP_EQUAL (23 bytes)
    pub fn is_data(&self) -> bool              // OP_RETURN or OP_FALSE OP_RETURN
    pub fn is_safe_data_carrier(&self) -> bool // OP_FALSE OP_RETURN only (prunable, unspendable)
    pub fn is_multisig(&self) -> Option<(u8, u8)>  // Returns (M, N) if multisig, each key 0x21<33>|0x41<65>
    pub fn opcode_to_small_int(op: u8) -> Option<u8>  // OP_1..OP_16 -> 1..16
    pub fn extract_pubkey_hash(&self) -> Option<[u8; 20]>  // From P2PKH scripts
    pub fn get_public_key(&self) -> Option<Vec<u8>>        // From P2PK scripts (matches Go PubKey())
    pub fn get_public_key_hex(&self) -> Option<String>     // Hex-encoded (matches Go PubKeyHex())
}
// Implements Default, Debug, Clone, PartialEq (by binary), Eq; Send + Sync
```

### LockingScript / UnlockingScript

Newtype wrappers providing type safety for output scripts (scriptPubKey) and input scripts (scriptSig):

```rust
pub struct LockingScript(Script);   // is_locking_script() -> true
pub struct UnlockingScript(Script); // is_unlocking_script() -> true

// Both provide: new(), from_chunks(), from_asm(), from_hex(), from_binary(),
// from_script(), as_script(), into_script(), to_asm(), to_hex(), to_binary(),
// chunks() (-> &[ScriptChunk]), len(), is_empty(), is_push_only()
// Both implement: Default, Debug, Clone, PartialEq, Eq, From<Script>; Send + Sync

// LockingScript-specific:
impl LockingScript {
    pub fn to_address(&self) -> Option<Address>  // Extracts P2PKH address (mainnet), None for non-P2PKH
}
```

### Address

Bitcoin P2PKH address with Base58Check encoding (mainnet `0x00`, testnet `0x6f`):

```rust
impl Address {
    pub fn new_from_string(address: &str) -> Result<Self>
    pub fn new_from_public_key_hash(hash: &[u8], mainnet: bool) -> Result<Self>
    pub fn new_from_public_key(public_key: &PublicKey, mainnet: bool) -> Result<Self>
    pub fn public_key_hash(&self) -> &[u8]
    pub fn prefix(&self) -> u8
    pub fn is_mainnet(&self) -> bool
    pub fn is_valid_address(address: &str) -> bool
}
// Implements Display (Base58Check), FromStr, Debug, Clone, PartialEq, Eq
```

### BIP-276

Typed bitcoin script encoding (`bitcoin-script:<network><type><script><checksum>`):

```rust
pub const BIP276_PREFIX: &str = "bitcoin-script";
pub const NETWORK_MAINNET: u8 = 1;
pub const NETWORK_TESTNET: u8 = 2;

pub fn encode_bip276(network: u8, script_type: u8, script: &[u8]) -> String
pub fn decode_bip276(encoded: &str) -> Result<(u8, u8, Vec<u8>)>  // -> (network, type, data)
```

### ScriptNum

Utilities for Bitcoin Script number encoding (little-endian sign-magnitude):

```rust
impl ScriptNum {
    pub fn from_bytes(bytes: &[u8], require_minimal: bool) -> Result<BigNumber>
    pub fn to_bytes(value: &BigNumber) -> Vec<u8>
    pub fn is_minimally_encoded(bytes: &[u8]) -> bool
    pub fn cast_to_bool(bytes: &[u8]) -> bool
    pub fn minimally_encode(bytes: &[u8]) -> Vec<u8>
}
```

`from_bytes` reads the element in place (no copy of the operand, the sign bit cleared in the
digits) and `to_bytes` sizes its one allocation up front, the sign byte's room included;
`try_to_bytes` (crate-internal) is its fallible form, the interpreter's (#374).

### Spend

Full script interpreter for validating transaction spends:

```rust
pub struct SpendParams {
    pub source_txid: [u8; 32],
    pub source_output_index: u32,
    pub source_satoshis: u64,
    pub locking_script: LockingScript,
    pub transaction_version: i32,
    pub other_inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub input_index: usize,
    pub unlocking_script: UnlockingScript,
    pub input_sequence: u32,
    pub lock_time: u32,
    pub memory_limit: Option<usize>,  // the LOCAL budget: None = uncapped (default mode, the reference's Spend, #331) or 100 MB on the node's count (under a word); Some(n) the caller's
}

// 0.4.4: one transaction shared by the spends of all its inputs (bsv-low #591)
pub struct TxSpendParams {
    pub transaction: Arc<TxSighashCache>,  // inputs, outputs, version, lock time, the BIP-143 midstates once per transaction
    pub input_index: usize,
    pub source_satoshis: u64,
    pub locking_script: LockingScript,
    pub unlocking_script: UnlockingScript,
    pub memory_limit: Option<usize>,
}

impl Spend {
    pub fn new(params: SpendParams) -> Self          // the TypeScript SDK's default mode
    pub fn with_transaction(params: TxSpendParams) -> Result<Self>  // nothing copied per input; Err if the index names no input
    pub fn set_flags(&mut self, flags: ScriptFlags)  // the node's word: every rule re-derived at the reference's site under its version gate
    pub fn flags(&self) -> Option<ScriptFlags>
    pub fn set_require_minimal(&mut self, require: bool)    // overrides, also after set_flags
    pub fn set_require_push_only(&mut self, require: bool)  // overrides, also after set_flags
    pub fn set_utxo_after_chronicle(&mut self, after: bool)  // the coin's era: all ten opcodes and a word's number length; hash gate independent (#397)
    pub fn memory_limit(&self) -> usize                      // the local budget in force (0.3.30)
    pub fn stack_memory_policy(&self) -> Option<usize>       // the mempool path's verdict figure in force (0.3.30)
    pub fn set_stack_memory_policy(&mut self, bytes: usize)  // the node's -maxstackmemoryusagepolicy, 0 = none (0.3.30)
    pub fn stack_memory_consensus(&self) -> Option<usize>    // the block path's verdict figure in force (#38)
    pub fn set_stack_memory_consensus(&mut self, bytes: usize)  // the node's -maxstackmemoryusageconsensus, 0 = none (#38)
    pub fn reset(&mut self)
    pub fn validate(&mut self) -> Result<bool, ScriptEvaluationError>  // refuses a word `check` refuses first
    pub fn step(&mut self) -> Result<bool, ScriptEvaluationError>  // Single instruction
}
```

Outside this module a `Spend` is built for an input in one place alone,
`src/transaction/spending.rs`'s `judge_input` (#855): the one-input door
(`transaction::SpendingTransaction`, `transaction::verify_input`),
`Transaction::verify` and the streaming reader call it, and
`tests/arch_one_input_core.rs` refuses a third site. `Spend`, `SpendParams`,
`TxSpendParams` and `with_transaction` keep their shape; a caller judging an
input of a transaction it holds as bytes uses the door.

Two ways to run it. Without a word: strict for a version of 1 or below
(MINIMALDATA, LOW_S, CLEANSTACK, NULLDUMMY and push-only unlocking scripts),
relaxed above 1, no NULLFAIL, as ts-sdk's default (`isRelaxed()`;
`#shouldEnforceSigPushOnly()` is `!#isRelaxed()`, `Spend.ts:319-321,365-369` at
`ts-stack@edf6e03`), the version read unsigned as the reference's `readUInt32LE`
number, so 0x80000000 and above are relaxed (#418). The push-only rule held at
every version until #816 (the owner's word of 2026-11-09 23:5xZ);
`set_require_push_only(true)` gives that older refusal, pinned by
`tests/script_push_only_default_816.rs`. Under a word the version is the node's
`int32_t` (#418): the node under Chronicle relaxes the same rules from 2 to
0x7FFFFFFF alone and keeps them at 2^31 and above, where the default mode is
relaxed (`interpreter.cpp:34-44,2321-2334` at v1.2.2). With a word:
`ScriptFlags::block(era)` is what a mining node applies, `ScriptFlags::standard(era)` what a relaying node with
default policy applies; NULLFAIL, MINIMALIF, DISCOURAGE_UPGRADABLE_NOPS and
COMPRESSED_PUBKEYTYPE exist only under a word. A consensus oracle selects the block
word. The gates, their sites in bitcoin-sv v1.2.2 and what is not modeled are the
table on `ScriptFlags` in `flags.rs`; the seven witness transactions are
`tests/script_flags_witnesses.rs`.

A public key at a signature site (#660). The encoding check reads its length and
prefix alone, in every mode, as the node's `CheckPubKeyEncoding` does under STRICTENC
(bitcoin-sv v1.2.3 `interpreter.cpp:132-152,312-327`): `04` at 65 bytes, `02`/`03` at
33, anything else refused in this crate's words, unchanged. A key off the curve or with
a coordinate at or past p passes it, and the signature check answers false (`CheckSig`,
`:2133-2163`; `CPubKey::Verify`, `pubkey.cpp:183-194`), so `<key> OP_CHECKSIG OP_NOT`
with an empty signature is valid, as at the node and in the sibling's Lean. The
reference's default reads the point at its encoding check (`Spend.ts:687-718`) and
reduces an x past p: a stated divergence (`CHANGELOG.md`, #660), one switch away in
`key_point.rs`. The witness is `tests/pubkey_encoding_660.rs`.

The memory budget (0.3.30, bsv-rs#30). `memory_limit` is LOCAL: exhausting it is a
`ScriptResourceLimit`, never a verdict, and `Some(n)` wins in every mode. In the default
mode `None` is uncapped, as the reference's `Spend` is (`Spend.ts:295-296` at `edf6e03`;
#331, the keeper's ruling of 2026-10-27; 32 MB until then), and `Some(n)` is `n` bytes for
each stack apart, the bytes alone (`Transaction::verify` passes the caller's budget, its
third parameter). Uncapped, an element the allocator refuses is a decline, its limit the
bytes both stacks held and those the step holds off them (its popped operands), every element allocated fallibly; the 1 GiB element bound holds at
a push, `OP_CAT`, `OP_NUM2BIN` and the numeric left shift, and at an arithmetic result as a
decline (#374, `arithmetic_room.rs`): `BigNumber` allocates infallibly, so before an operand
is decoded a result whose least length passes the bound (only `OP_MUL`'s can pass its
operands by more than a byte) is declined from the operands' bytes, the others' exact length
judged after; in every mode the step's peak, when 64 KiB or more, is asked of the allocator
first (`try_reserve_exact`, released), its refusal a decline: 6 times the operands' bytes for
`OP_MUL`, 12 for `OP_DIV` and `OP_MOD`, 2 for the rest (measured at most 5.15, 10.0 and 1.0:
the decode reads the element without a copy, the arithmetic is owned, the encoding sized up
front); a number's read (1.5 times its bytes) and the numeric shifts' results are asked the
same way, and every encoded number is allocated fallibly. The default mode reads a number as
the reference does (`reference_read.rs`, the keeper's word of 2026-10-27): an operand whose
magnitude passes 536,870,888 bits, V8's longest string at `ts-stack@edf6e03` under Node 22
(`BigNumber.ts:450`), is invalid at its read, `Invalid string length`, a verdict, after the
minimal-encoding check, and a result past the figure is invalid at its push in the same words
where the reference builds it through `toString(2)`: `OP_ADD`, `OP_SUB`, `OP_1ADD`, `OP_1SUB`
(`BigNumber.ts:771-781`) and `OP_LSHIFTNUM` (`Spend.ts:1066`, judged before the shift
allocates; past 2^30 bits in the words of V8's `BigInt` cap, `Maximum BigInt size exceeded`,
the reference's shift throwing before its string), a caller's budget declining
the push first (the keeper's word of 21:5xZ;
`OP_MUL`'s and `OP_2MUL`'s pushed, as the reference's `mul` writes no string); under a word
the node's number length decides. A memory budget bounds memory; `work_limit`
bounds charged work, not elapsed time inside an arithmetic opcode. Under a word the count is the
node's (`LimitedStack`: one budget over both stacks, `STACK_ELEMENT_OVERHEAD` = 32
bytes per element, every growth charged before it happens, an unlocking script's alt
stack left charged) and `None` selects 100 MB (`WORD_MEMORY_LIMIT`, the node's policy
default); on the mempool path the node's stack memory policy is a verdict besides
(`Stack size limit exceeded: …`, `SCRIPT_ERR_STACK_SIZE`), and `OP_NUM2BIN`'s size is
bounded by `INT32_MAX` (`SCRIPT_ERR_PUSH_SIZE`). On the block path a node's budget
is its operator's mandatory `-maxstackmemoryusageconsensus` (bitcoin-sv v1.2.3 does not
start without it, `src/bitcoind.cpp:140-157`; 0 = `INT64_MAX`,
`src/configscriptpolicy.cpp:280-287`), no constant, so the local budget declines above
100 MB; `memory_limit: Some(X)` models a node set to `X` only as a decline above `X`,
`Some(usize::MAX)` a node run with 0. `set_stack_memory_consensus(X)` (#38) is that
node's verdict on the block path (`Stack size limit exceeded: N bytes, the stack memory
consensus limit is M bytes.`, `limitedstack.cpp:202-205` at v1.2.3), 0 none; the mempool
word and the default mode ignore it, and a policy above it is not clamped (the node
refuses that pair at start). A decline is an `Err`
whose `resource_limit` is `Some`: never read it as invalid. The witnesses are
`tests/script_stack_memory_witness.rs`.

### ScriptFlags / ProtocolEra (`flags.rs`)

```rust
pub enum ProtocolEra { PostGenesis, PostChronicle }   // mainnet 620,538 / 943,816; ProtocolEra::mainnet(height)
pub struct ScriptFlags(u32);                          // the reference's bit values (script_flags.h)
impl ScriptFlags {
    pub const P2SH, STRICTENC, DERSIG, LOW_S, NULLDUMMY, SIGPUSHONLY, MINIMALDATA, DISCOURAGE_UPGRADABLE_NOPS,
              CLEANSTACK, CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY, MINIMALIF, NULLFAIL, COMPRESSED_PUBKEYTYPE,
              SIGHASH_FORKID, GENESIS, UTXO_AFTER_GENESIS, CHRONICLE, UTXO_AFTER_CHRONICLE: Self;
    pub fn block(era: ProtocolEra) -> Self             // 0x3D462F post-Chronicle
    pub fn standard(era: ProtocolEra) -> Self          // 0x3D47FF post-Chronicle
    pub fn bits(self) -> u32
    pub fn from_bits(bits: u32) -> Result<Self, ScriptFlagsError>          // unknown bits refused
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<Self, ScriptFlagsError>
    pub fn names(self) -> Vec<&'static str>
    pub fn contains / union / without
    pub fn check(self) -> Result<(), ScriptFlagsError>  // what the interpreter cannot honor, what the reference refuses
    pub fn enforce_non_malleability(self, tx_version: i32) -> bool  // interpreter.cpp:40-44
    pub fn requires_push_only(self, tx_version: i32) -> bool        // interpreter.cpp:2321-2334
}
```

### Per-input live word (`input_flags.rs`, `block` feature, #440, #520)

`ChainParams::word_for_input(word: Word, spend_height: Option<u32>, source_height: Option<u32>) -> Result<ScriptFlags, NotJudgedCause>`
is the public typed door. `Word::Standard` is live-door policy; `Word::Block`
is the consensus word for a mined transaction. A `None` spend height uses the
latest era the parameters know, the maximum activation height; an activation
is held back only for a named spend height that has not reached it. A `None`
source is an unmined parent taking the spend's era. Transaction flags follow
the spend; only `UTXO_AFTER_GENESIS` / `UTXO_AFTER_CHRONICLE` follow the source.
The method cites the live-door code and `ProtocolEra::at_height`'s inclusive
table. The transaction and stream verifiers call it with `Word::Standard`.

`checked_input_script_flags` stays `pub(crate)`, the one composition shared by
the method and the retained
`input_script_flags(&ChainParams, spend_height, source_proven_height, mined)`.
The latter keeps `ScriptFlagsError::NotApplicable` and its exact texts;
`mined` selects block, otherwise standard. The typed check order is zero
Genesis, zero Chronicle, pre-Genesis spend, pre-Genesis coin. Tip and wide
source conversions precede composition at the adapters; the stream's existing
source-before-tip priority when both overflow is preserved.
The legacy selector refuses zero Genesis or Chronicle activation heights as
`ScriptFlagsError::NotApplicable` before era selection, in the node's words.
The shared check in `ChainParams`
also serves `with_activation_heights`, whose typed `ActivationHeightsError`
keeps `block` independent of `script`; public field mutations cannot bypass
the composition check. `configscriptpolicy.cpp:310-321,353-364` at `879fc8b`
pins the refusal, and the two `a_zero_*_activation_height_is_refused` tests
exercise both entry points. The toolbox migration is to call the method and
delete `refusal_cause`, its mirrored era order and its no-tip fallback.

The node sites are `bitcoin-sv@879fc8b policy.h:226-245` and
`validation.cpp:2973-2982`; sibling `docs/PARAMETERS.md:103,123,125,168`.
`tests/script_word_for_input_520.rs` pins 102 rows under both words, legacy
equivalence, 97 rows through both synchronous stream paths, conversion order
and independent spend/coin execution witnesses. Unit tests pin the numeric
same-era and mixed-era words and both boundaries;
`tests/beef_stream_word_440.rs` exercises them through the verifier. The
existing `flags.rs` words and the four interpreter witness files are unchanged.

### ScriptEvaluationError

Rich error type capturing full execution state at failure:

```rust
pub struct ScriptEvaluationError {
    pub message: String,
    pub source_txid: String,
    pub source_output_index: u32,
    pub context: ExecutionContext,  // UnlockingScript or LockingScript
    pub program_counter: usize,
    pub stack: Vec<Vec<u8>>,
    pub alt_stack: Vec<Vec<u8>>,
    pub if_stack: Vec<bool>,
    pub stack_mem: usize,
    pub alt_stack_mem: usize,
}
// Implements Display, Error, Debug, Clone
```

## Script Templates

### ScriptTemplate Trait & Types

```rust
pub trait ScriptTemplate {
    fn lock(&self, params: &[u8]) -> Result<LockingScript>;
}

pub enum SignOutputs { All, None, Single }

pub struct SigningContext<'a> { pub raw_tx, pub input_index, pub source_satoshis, pub locking_script, pub script_code: Option<&'a Script> }
impl<'a> SigningContext<'a> {
    pub fn new(...) -> Self                                        // script_code None: the locking script
    pub fn with_script_code(self, script_code: &'a Script) -> Self // the scriptCode where the CHECKSIG executes
    pub fn compute_sighash(&self, scope: u32) -> Result<[u8; 32]>  // the node's dispatch (0.7.0)
}

// a CHECKSIG inside a post-Chronicle unlocking script: the unlock after its last
// OP_CODESEPARATOR, then the lock (interpreter.cpp:1471-1481)
pub fn chronicle_unlocking_script_code(unlocking_script: &Script, locking_script: &Script) -> Script

// private: `sign` is one of two arms, a closure that answers the script, or (under
// `wallet`, #816) one that reads the context and answers a `'static + Send` future
// (`SignFuture`); `pub(crate) fn awaited(..)` builds the second, `pub(crate) fn
// begin(&self, &SigningContext) -> Signing` (under `transaction`) starts either and
// `Signing::finish().await` ends it, which is what `Transaction::sign` calls, the
// template left on its input
pub struct ScriptTemplateUnlock { sign, estimate_length_fn }
impl ScriptTemplateUnlock {
    pub fn new(sign_fn, estimate_length_fn) -> Self                          // the synchronous arm
    pub fn sign(&self, context: &SigningContext) -> Result<UnlockingScript>  // refuses the awaited arm (`CryptoError`, no verdict on a script) before the context is read, the wallet unasked
    pub fn estimate_length(&self) -> usize
}

pub fn compute_sighash_scope(sign_outputs: SignOutputs, anyone_can_pay: bool) -> u32
```

### P2PKH / P2PK / Multisig / RPuzzle / PushDrop

See `templates/CLAUDE.md` for detailed template documentation.

Summary: each template provides `lock()` (via `ScriptTemplate` trait or direct), `unlock()` (returns `ScriptTemplateUnlock`), and `sign_with_sighash()` (direct signing). PushDrop also provides `decode()` and `estimate_unlocking_length()`.

A template refuses a lock whose spend no word lets pass (#625): `P2PK::lock` a hybrid `06`/`07` key; `Multisig::lock` a 33-byte key not tagged `02`/`03` only where every spend reaches one, i.e. with `j` the highest bad index, when `n - 1 - j < m` (CHECKMULTISIG walks the keys from the last pushed, index n - 1, down and stops at the threshold's last match: bitcoin-sv v1.2.3 `interpreter.cpp:1538-1633`, this crate's `op_checkmultisig` popping them in that order). `Error::InvalidPublicKey` names the tag (and for Multisig the index, the count after it and the threshold) and the node's `IsCompressedOrUncompressedPubKey` (`interpreter.cpp:132-152`, under STRICTENC, which every word carries). The reference has no P2PK or Multisig template; its interpreter refuses what is refused and spends a Multisig lock whose bad keys a spend avoids, as this crate's does in every mode (`tests/p2pk_hybrid_625.rs`, the vector's 125-shape sweep; a stated divergence in `docs/DIVERGENCES.md`).

## Transaction Interface Traits (removed in 0.9.0)

`script::transaction` (`TransactionInputContext`, `TransactionOutputContext`, `TransactionContext`, `SpendValidation`, `UtxoProvider` and `SimpleUtxo`) is removed in the 0.9.0 cut (#843, the decision of 2026-11-17 recorded there): nothing in the crate or in a dependent implemented or consumed a trait, and `TransactionContext::version() -> i32` disagreed with `Transaction::version() -> u32`. A caller judging an input uses `transaction::verify_input` / `SpendingTransaction` (the one-input door) or `Transaction::verify`. `tests/arch_removed_names_843.rs` refuses the names and the module under `src/`.

## Implementation Notes

- **Lazy Parsing**: Scripts keep the bytes given; chunks are parsed once on demand (`Cache::chunks`, a `OnceLock`), and an unedited script read from bytes or hex answers the bytes given (`Script.ts:529`)
- **Caching**: The bytes and hex are `OnceLock`s filled through `&self` and emptied only by `Cache::write`, the one door every editing method goes through: it parses, then empties both, then lends the chunks (#843d1; the order `tests/script_mutators_keep_parsed_chunks.rs` pins). `chunks()` lends the held slice, no clone per call
- **PUSHDATA**: Uses smallest encoding (direct push 0x01-0x4b, PUSHDATA1/2/4)
- **BSV Opcodes**: All BSV re-enabled opcodes supported (CAT, SPLIT, MUL, DIV, MOD, etc.)
- **Default-mode gates (#397, #429)**: without a word all ten opcodes (`OP_2MUL`, `OP_2DIV`, `OP_VER`, `OP_VERIF`, `OP_VERNOTIF`, `0xb3`–`0xb7`) run at every version (`chronicle_opcodes`, `Spend.ts:792-803`, `:827-858`); there is no number-length bound (`:393-401`, the V8 read bound above still applies), while `SIGHASH_CHRONICLE` requires version > 1 (`:586-591`; every default-mode version gate reads the four bytes unsigned, as the reference's `readUInt32LE` number, so 0x80000000 and 0xFFFFFFFF are relaxed: `relaxed_by_default` in `hash_type.rs`, #418; a word keeps the node's `int32_t`, strict there), refused at version 1 in the reference's visible words, `The signature format is invalid.` (the DER wrapper's catch, `:622-625`). The fourth switch is the fork-ID gate: absent without a word, so `0x01` signatures at versions 1 and 2 verify over the original digest; under a word SIGHASH_FORKID is mandatory and implies STRICTENC. Under a word, `UTXO_AFTER_CHRONICLE` gates the opcodes and number length; `CHRONICLE` independently gates the hash type, with the existing refusals. `set_utxo_after_chronicle` overrides only the opcode and number-length gates. Undefined opcodes `0xba`–`0xff` executed, a truncated push reached, a second `OP_ELSE`: failures in every mode.
- **ASM Rendering (#723)**: `to_asm()` writes `0x00` as `"OP_0"` and `0x4f` as `"OP_1NEGATE"`, the reference's names (`OP.ts:6-7,11`); go-sdk's `NewFromASM` reads those names and refuses `"0"` and `"-1"`, which this crate wrote until #723 and `from_asm` still reads. Every script holding `OP_0` (`OP_0 OP_RETURN <data>` among them) reads differently in ASM since. Pinned by `tests/script_asm_names_723.rs` against `tests/vectors/script_asm_names_723.json`
- **The IF depth and the fold (#634)**: `parse_chunks` (and `truncated_push_index`), through the cursor since #601 step 6, count the IF depth as the reference's `#parseChunks` does (`Script.ts:599-631`): up on `OP_IF`/`OP_NOTIF`/`OP_VERIF`/`OP_VERNOTIF`, down on `OP_ENDIF` with no floor, the rest folded into an `OP_RETURN` read at depth 0 alone; `686a51` is three chunks, as in the reference (go-sdk's `DecodeScript` reads two). `to_asm` (`script_asm.rs`, a child module of `script.rs` with `from_asm`) writes a folded `OP_RETURN` as `OP_RETURN` and the rest's own ASM read with no fold, or as `OP_RETURN 0x<hex>` when that would not read back to the same bytes; `from_asm` reads a `0x<hex>` token as the raw rest only as the last token after an `OP_RETURN` (`asm_raw_rest`; a token that names no opcode is hex data pushed by the shortest push opcode, `asm_hex_push`). The rest after a fold reads back byte for byte on every script (a non-minimal push or an undefined opcode outside it does not, as before); the reference's `toASM` writes the rest's hex alone and its round trip fails on every folded `OP_RETURN` with data. `ScriptChunk::to_asm` is the reference's `_chunkToString` still
- **No index that can panic (#1335)**: every library file of the module carries `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` after its `//!` documentation, so the required Clippy step refuses a new index or slice that can panic there, but the interpreter's folder `spend/`, `cursor.rs` and the root `mod.rs`, which wait on the cut of the interpreter's long functions (#1323), and `templates/mod.rs`, whose first item is public (the public surface's writer would read the attribute as that item's). A reader matches chunks and bytes by slice patterns or takes them through `get` and keeps its refusal's words; the module needs no allowance of the lint. `tests/arch_indexing_denied_every_file_1335.rs` holds the attribute and its `WAITING` list

### The interpreter's layout (`spend/`, #85)

`spend.rs` was one file of 4,419 lines until #85; it is a directory now, split
by the node's opcode groups. A refactor: no verdict, error text, budget or flag
site moved, and every public path is the same (`bsv_rs::script::Spend`,
`bsv_rs::script::spend::{Spend, SpendParams, TxSpendParams}`); the sibling's
harness (`bsv-script-lean` `harness/run --impl bsv-rs --corpus all`) reads the
same before and after. Every handler is an `impl Spend` method in its group's
module, `pub(super)`; the dispatcher is one static `match` in `dispatch.rs` (in
`mod.rs` until #601 step 3 moved it unchanged, under the ratchet), each arm a
direct call (no trait object, no table of function pointers, no clone added).

| Module | What lives there |
|--------|------------------|
| `mod.rs` | The crate docs of the two modes and the budgets; `SpendParams`, `TxSpendParams`, the `Spend` struct (its two `Program`s per script since #601 step 3, the byte position/lexical depth/code-separator offset beside `program_counter` behind the flag) and its constructors (`new`, `with_transaction`, selecting each script's program); `reset`, `validate` (the word's `check`, push-only, the balance, CLEANSTACK, the truthy top); the default mode's `REQUIRE_*` switches |
| `step.rs` | `step` (the walk: the work charge, the fetch from the program in force, the truncated push, the disabled opcodes, the minimal push of an executed push, the era's checks before and after each operation, the end-of-step position commit); moved out of `mod.rs` to keep it under the ratchet ceiling (#1319). A run ends (#601): a script has no backward jump, so a run takes one step at most for each instruction of its two scripts, and `count_step`, the last line of a step that ran an instruction, counts it against `step_bound` (`program.rs`: a chunk list's length, an in-place script's length in bytes, the two scripts' summed) and refuses the step past it in its own words with no resource limit, a defect of the interpreter failed closed, which no script, mode or word reaches; the count is `step`'s, so `validate` and a caller stepping a `Spend` itself are held alike, and `reset` restores it. Unit tests `step_bound_tests.rs` (a child of this module: no generated script of any opcode class takes more steps than the bound in six modes from either program, the scripts closest to it take exactly their instructions, a hand-built chunk list longer than its bytes is bounded by its length, the step past the bound and a walk stalled at construction refused by `step` and by `validate`, no walk of a generated script stopped, each walk stopped by its own bound in the stall's words when the cursor does not advance (`cursor::STALL_FROM`) and the honest walk of the same script charged as before, the bound at a 32-bit width computed from the lengths alone) |
| `program.rs` | #601 step 3, behind the UNSTABLE `a8-read-in-place` feature: the `Program` a `Spend` runs per script, the parsed `Chunks` list (the only program a default build runs, and every feature-off build) or the script's bytes read in place by the cursor (`Bytes`); `select_program` (a source-bytes script to `Bytes` when the feature is on, every other to `Chunks`), `charge_program` (the chunk-header budget, parsing for `Chunks`, a count walk for `Bytes`, design row 23) and `store_parsed` (a `Chunks` program's list stored only once both scripts are charged, so a locking decline holds no unlocking list, as before #601), `charge_bytes_headers` (its walk under `walk_ceiling`, as the chunk parse's), `step_bound` (the most steps a run can take, #601), the fetch handle and the step helpers (`at_script_end`, `unlocking_is_push_only`, `active_script_code_base`, `active_source_bytes`), and the `internal-test-doors` differential doors `read_in_place_agree_for_test` and `read_in_place_run_for_test`. With the feature off the `Bytes` variant is not compiled and the step loop has one arm |
| `dispatch.rs` | `execute_opcode`, the one static `match` from an opcode to its handler, unchanged; split out of `mod.rs` to keep it under the 800-line ratchet (#601 step 3) |
| `differential.rs` | #601 step 3, built only beside the flag and the test doors: the in-process differential that runs one input through BOTH the `Bytes` and the `Chunks` program in fourteen modes under two memory budgets (the node's stack memory policy figure and one byte) and compares the verdict, the whole error field by field, `pc`, work, instruction count and scriptCode bytes (`agree`), and the single-path `run_once` for the peak-heap pin; each run is made once a twin of it has ended under `ends_within`, ahead of `validate`'s own count of its steps (`Spend::count_step`), the one helper that steps a `Spend` here (a script has no backward jump: every step leaves the position past the one before, and the steps number at most the bytes of the two scripts), a program that does not end refused by name with `the program did not end` at the step that breaks the law; the `Chunks` oracle's lists are made once a budget by the chunk path's construction and shared by that budget's runs (`Oracle`); the reader of `read_in_place_agree_for_test`/`read_in_place_run_for_test` |
| `word.rs` | `set_flags` (every switch re-derived from `ScriptFlags::gates`), `flags`, and the setters that override a derived rule (`set_require_minimal`, `set_require_push_only`, `set_utxo_after_chronicle`) |
| `push.rs` | The precomputed `OP_1NEGATE`/`OP_0`-`OP_16` encodings and their handlers, the data pushes, `is_minimal_push` (MINIMALDATA over `(op, data)`, the same rule for both programs since #601 step 3) |
| `flow.rs` | The NOPs and DISCOURAGE_UPGRADABLE_NOPS, all ten Chronicle opcodes under `chronicle_opcodes` (always on by default, the UTXO bit under a word), `OP_VER` (four raw little-endian bytes), the conditionals (VERIF/VERNOTIF compare exactly four bytes; the state kept in `conditional.rs`), MINIMALIF and the one-ELSE rule, `OP_VERIFY`, `OP_RETURN`, `is_opcode_disabled`. No CLTV/CSV module: they are NOPs for a post-Genesis UTXO |
| `conditional.rs` | `ConditionalStack`, the node's `conditional_tracker` (bitcoin-sv v1.2.3 `src/script/conditional_tracker.h`, `conditional_tracker.cpp:32-76`): the open conditionals, their seen-`OP_ELSE` flags and the false-branch count, kept current at `op_if`/`op_else`/`op_endif`; `is_active()` the test `false_count == 0` (the "am I executing" answer `step` and `execute_opcode` read), `has_else()` the one-ELSE grammar guard, `condition_snapshot()` the error's `if_stack`. The type owns the count and lends the conditionals only through methods that keep it current (the owning-type rule); a debug build re-derives the count from the conditions and asserts it. Unit tests `conditional_tests.rs` (a child of this module) hold the kept count against that derivation over a generated family of nested shapes |
| `stack_ops.rs` | The alt-stack moves and the stack opcodes (`OP_2DROP` to `OP_TUCK`, `OP_PICK`/`OP_ROLL`) |
| `splice.rs` | `OP_SIZE`, `OP_CAT`, `OP_SPLIT` (`split_position`, the `INT32_MAX` bound in every mode, the default mode's refusal in the reference head's sentence naming it, #1079), `OP_NUM2BIN` (`num2bin_size`, the bound before the allocation; `padded`; the value operand's decode charged first, `minimally_encode_within`), `OP_BIN2NUM` (its operand's decode charged the same), the Chronicle `OP_SUBSTR`/`OP_LEFT`/`OP_RIGHT`/`OP_LSHIFTNUM`/`OP_RSHIFTNUM` (`op_chronicle_splice`, the shift counts' two bounds under a word, the default mode's `INT_MAX` refusal in the reference's words before the value is read, #383; the left shift's size test reads the operand's minimal-encoding length from its magnitude's bits, `encoded_len_of`) and `read_splice_operand` (the `int64` operand under a word; in the default mode the reference head's `#readSpliceOperand`, an operand past `SPLICE_OPERAND_MAX_BYTES` (nine) or outside `int64` `script number overflow`, the `int` clamp, #1079; the pin's first-8-bytes reader of #382 until then) |
| `bitwise.rs` | `OP_INVERT`, `OP_AND`/`OP_OR`/`OP_XOR`, `OP_EQUAL`/`OP_EQUALVERIFY`, the width-preserving `OP_LSHIFT`/`OP_RSHIFT` (`shifted`) |
| `arithmetic.rs` | The unary and binary number opcodes (`truth` for a comparison's 1 or 0), `OP_WITHIN` |
| `arithmetic_room.rs` | The room an arithmetic result needs, judged before it is allocated (#374): `arithmetic_room` (fixed-size operand metadata on the stack, #378; the operands' encodings as the read judges them, then in the default mode the element bound on the result's least length from the operands' bytes, then in every mode `try_reserve_exact` of the step's peak when 64 KiB or more, `step_peak`'s multiple of the operands' bytes, `STEP_PEAK_*`; under `a8-numbers` `STEP_PEAK_MUL` is 7 and a product that can reach the transform is charged the twiddle tables' `NTT_TABLE_BYTES` beside it, by `num_int.rs`'s `transform_tables`, #514 steps L3 and L4, as is a divide that can take the top rung, judged on the operands' magnitudes by the engine's `can_take_top_rung`, step L5, `STEP_PEAK_DIV` unchanged at 12), `number_room` (the same probe for a number's read and a numeric shift), `push_arithmetic_result` (takes the result and frees it once encoded, #348; the encoding fallible, then the default mode's bound on the exact length); its unit tests, `arithmetic_room_tests.rs`, model the bound and the allocator's ceiling at a small scale |
| `crypto.rs` | The BIP 66 check `is_valid_signature_encoding` (the frame's lengths, then its last four checks, R and S neither negative nor padded, in `der_integers_are_minimal`, each pinned by a unit test of `crypto_der_tests.rs`), the hashes (each charged to the work budget before it runs), `OP_CODESEPARATOR`, `OP_CHECKSIG` and `OP_CHECKMULTISIG` with NULLFAIL and NULLDUMMY, the public key encoding (length and prefix alone, as the node's `IsCompressedOrUncompressedPubKey`, and COMPRESSED_PUBKEYTYPE; the point the signature check's, #660; both signature sites return the encoding checks' own words, the reference's, #657), the scriptCode (`script_code.rs` since #654, a FORKID signature's push kept; signatures without that bit deleted, including default-mode legacy signatures and empty signatures) and `verify_signature` (the signature as `read_signature` reads it, #842's fold; in either mode BIP143 for FORKID without CHRONICLE, the original digest otherwise, through `TxSighashCache`; comments corrected by #453) |
| `key_point.rs` | The key's point at the two signature sites (#660): the switch `reads_the_reference_point` (`false`: the node's reading in every mode, the point never refused at the encoding check, a key that is no point the signature check's false; a fold to the reference's default reading returns `self.flags.is_none()`), `check_public_key_point` (the encoding check's share) and `signature_key` (the key `verify_signature` verifies against); unit tests `key_point_tests.rs` (a non-point checks false in every mode, an x past p no signature key, a wrong length or prefix the script's error; #681); its `Ok(())` mutant declared equivalent in `.cargo/mutants.toml` while the switch is the literal `false` (#684) |
| `script_code.rs` | The scriptCode of a signature check from the bytes as the node builds it (#654; `interpreter.cpp:1470-1484`, `1566-1579`): `script_code` (the executing script's bytes from the last executed codeseparator, the chunk index's byte offset, to its end; inside the unlocking script the locking script's bytes under a word carrying `CHRONICLE` and in the default mode at every version; each non-FORKID signature's push deleted), `find_and_delete` (`CScript::FindAndDelete`, `script.h:201-224`, byte for byte: `GetOp2`'s walk, consecutive copies, the bytes after a failed read kept; both loops bounded by the script's length, which no walk that advances reaches, so a walker that does not advance ends instead of hanging, #681), `push_of` (`CScript() << vchSig`); called by `OP_CHECKSIG` and `OP_CHECKMULTISIG` in `crypto.rs`, never through `Script::to_binary`'s chunk serializer, which stops at a data-carrying `OP_RETURN` (the reference's writer, kept). Unit tests `script_code_tests.rs` (the node's `FindAndDelete` unit cases as the sibling's Lean states them; since #681 the writer's headers at 0, 75, 76, 255, 256, 65535 and 65536 bytes against `script.h:102-130`, the walk over each push form with the pattern in its data, a PUSHDATA2 of `0x0100` read as 256, a cut push at the last byte kept, and the walk's bound) |
| `signature_encoding.rs` | Signature encoding (DER, LOW_S, hash type delegated to `hash_type.rs`, FORKID): the strict BIP 66 check `is_valid_signature_encoding` runs in every mode, then the signature is read by the mode's judge (`read_signature`, `signature_read.rs`), the same reading the signature check verifies; each of #842's six shapes refused at BIP 66 in `The signature format is invalid.` in every mode, as the node refuses it under the STRICTENC its FORKID forces; the low-S rule reads the reading's predicate (#14's order exception subsumed under a word by the lax parse, kept in the default mode for 32-byte values); at version 1 without a word, hash type before low-S and the reference catch's `The signature format is invalid.` for either refusal (#417); under a word low-S before hash type with distinct node messages. Without a word, no fork-ID gate at either version: a signature lacking the bit uses the original digest and its verification result (#429); under a word the mandatory bit and refusal text are unchanged. DER-off requires an explicit word in TypeScript; this crate refuses that word for lacking SIGHASH_FORKID. Its unit test pins the order before wrapping |
| `signature_read.rs` | The interpreter's one reading of a signature (#842's fold, #847), used by the encoding check and `verify_signature` alike: `under_word`, the node's (`der_lax::parse`; an R or S that is a lone `00`, past 32 bytes or at or above the order a signature that verifies nothing and is low, so a failed check with NULLFAIL's words where NULLFAIL applies, valid under `OP_NOT` after Chronicle at version 2); `by_default`, the reference's `fromDER` (`signature_der::read`; a lone zero refused, a value past 32 bytes verifying false, an S past 32 bytes high), against `tests/vectors/script_signature_der_842.json`; the witness `tests/script_signature_der_842.rs` |
| `der_lax.rs` | A child of `signature_read.rs` (its one user, declared there by `#[path]`): `ecdsa_signature_parse_der_lax` ported whole (bitcoin-sv v1.2.2 `pubkey.cpp:32-175`, each branch cited, every byte by `get`): the sequence length skipped, long-form integer lengths read, leading zeros dropped, a value past 32 bytes or at or above the order the all-zero signature, bytes after S ignored; `None` where the node returns 0; crate-private, `Signature::from_der` staying the SDK's strict reader; unit tests `der_lax_tests.rs`; five mutants of `parse`'s two bounds (94:26 twice, 106:13 twice, 106:27) declared equivalent in `.cargo/mutants.toml` on three reads (#705), 106:13's `==` form where `usize` is 64 bits alone, its 32-bit input held by `an_r_length_past_the_input_is_refused_at_any_size_705` |
| `hash_type.rs` | `relaxed_by_default`, the default mode's version reading (`version as u32 > 1`, `Spend.ts:319-321`, #418), called at `Spend::new`'s five rules (push-only with them, #816) and coin era, the hash-type gate and `signature_encoding.rs`'s version-1 wrapper (version 0 strict, an undefined hash type above 2^31 in #23's version-2 words, and the word's push-only gate on the `int32_t` pinned by #418's fold); STRICTENC's defined base type and the Chronicle hash-type gate: version > 1 (unsigned) without a word, refused in the reference's visible words (the DER wrapper's `The signature format is invalid.`, `Spend.ts:622-625`, over the gate's at `:586-591`), `CHRONICLE` under a word (#22, #397); the version-1 default caller wraps undefined-type errors too (#417), while version-2 words stay as pinned by #23 |
| `stack.rs` | `error`, the one constructor of `ScriptEvaluationError` (moved from `mod.rs`, GHSA-h4m7-c6p8-725m); the main and alt stacks: push, pop, peek, `require_two_items` (the two-operand guard), and the memory each element is charged: per stack in the default mode, the node's one count with `STACK_ELEMENT_OVERHEAD` under a word (`charge`, `release`) |
| `pre_genesis.rs` | GHSA-h4m7-c6p8-725m: the rules of a coin created before Genesis as refusals over the default mode, every pre-Genesis site of bitcoin-sv v1.2.3 `interpreter.cpp` in its table (script size, push size, opcode count with `OP_CHECKMULTISIG`'s keys, `OP_2MUL`/`OP_2DIV` and `OP_VERIF`/`OP_VERNOTIF` in every branch, the two lock-time opcodes, an executed `OP_RETURN`, 4-byte operands, `OP_CAT`/`OP_NUM2BIN` sizes, 20 keys, 1,000 stack elements, the opcodes of a coin from before Chronicle), reached from `step`, `flow.rs` (`OP_NOP2`/`OP_NOP3`, `OP_RETURN`), `splice.rs`, `crypto.rs` and `num.rs` (4-byte operands and counts, results unbounded); `Spend::set_pre_genesis` (crate-visible, the default mode only: a word carries its own era); `Spend::pre_genesis_refusal` (under `transaction`): the second evaluation the doors that prove a coin's height run once `judge_input` finds the input valid, no work charged. Pinned by `tests/pre_genesis_coin_rules.rs` |
| `limits.rs` | The budgets and their declines: `LEGACY_DEFAULT_MEMORY_LIMIT` (public, 32,000,000: the 0.8 line's default per-stack figure by number, no default here; passed as a budget it also bounds a step's working memory, which the 0.8 line left to the allocator), `MAX_SCRIPT_ELEMENT_SIZE`, `WORD_MEMORY_LIMIT`, `MAX_MULTISIG_KEY_COUNT`; `memory_limit`, `stack_memory_policy` (the mempool path's verdict), `stack_memory_consensus` (the block path's, #38), `check_node_budget`, `resource_error` (every `ScriptResourceLimit` the memory budget raises), the work budget (`work_spent`, `charge_work`, `work_error`); both errors' messages are the limit's `Display`; the element doors (`element_with_capacity`, `copy_element`, `zeroed_element`) and `OP_CAT`'s growth ask the allocator through `reserve_element` (`try_reserve_exact`, its refusal `allocation_declined_holding`'s decline), one function in every build, whose request under `cfg(test)` is `modelled_request`'s, a model of an allocator that refuses an element past `ELEMENT_CEILING`, as `arithmetic_room.rs` models its room (#705); its unit tests, `limits_tests.rs`, hold each splice door's and the bitwise shifts' decline figures under that ceiling and, by hand (`--ignored`, 1 to 3.2 GB resident), `OP_NUM2BIN`, `OP_CAT` and a push in a branch not taken to exactly the 1 GiB element bound |
| `reference_read.rs` | The default mode's read limit, the reference's (#331, the keeper's word of 2026-10-27): `refusal` (`Invalid string length` for a magnitude past 536,870,888 bits, V8's longest string, `toString(2)` at `BigNumber.ts:450`), `result_refusal` (the same figure on a result's bits: `push_arithmetic_result`'s sum or difference), `shift_refusal` (the numeric left shift's: `Maximum BigInt size exceeded` past 2^30 bits, V8's `BigInt` cap, thrown by the reference's `value << bits` before its string, else `result_refusal`), `magnitude_bits` (the magnitude's bits from the bytes, padding none); `num.rs`'s `check_reference_read` applies it at every read in the default mode, after the minimal-encoding check |
| `num.rs` | The interpreter's number type (#514): `Num`, `BigNumber` in every build but one with the UNSTABLE `a8-numbers` feature, where it is the crate-private `Int` of `src/primitives/number/`; the trait `Number` (the script's wire form read and written, the unary and binary arithmetic opcodes' owned operations), whose `BigNumber` arm is the arithmetic code `arithmetic.rs` held before, the shipped arm (under the flag `BigNumber` is on `Int`, and `num_int_tests.rs` holds the `Int` arm against the same opcodes written over `num-bigint`'s `BigInt`); `minimally_encode` and `minimally_encode_within` (its working set charged against the step memory budget first, as a number read is), `OP_BIN2NUM`'s and `OP_NUM2BIN`'s minimal form through `Num`. Every site of the interpreter that makes, reads or pushes a script number goes through `Num` (`OP_DEPTH`, `OP_SIZE`, the small-integer pushes and the splice operands' refusal among them), held by `tests/arch_script_numbers_through_num_514.rs`. Beside them, script numbers under the length limit in force: `max_script_num_length`, `set_script_num_length_policy`, `read_number` (its digits asked of the allocator first, #374), `check_number` (the read's verdicts without the decode, #374), `read_count` (CHECKMULTISIG's 4-byte counts), `push_number` (takes the number and frees it before its bytes are pushed, #348) and `push_encoded_number`, the overflow error, `number_text` (a number in an error's text: decimal up to 64 bytes, `a N-byte number` above, #349). The encoding is `ScriptNum`'s (`script_num.rs`) with the feature off and `Int`'s (`src/primitives/number/mod.rs`) with it on, not repeated here |
| `num_int.rs` | Built only with the UNSTABLE `a8-numbers` (#514): `Number` for `Int` (the read in `ScriptNum::from_bytes`'s words, then `Int::from_script_bytes`; the two opcode tables), `transform_tables` (the twiddle tables' charge beside an `OP_MUL` step's multiple where its shorter operand can reach the transform, and beside an `OP_DIV` or `OP_MOD` step's that can take the top rung, by the engine's `can_take_top_rung` on the operands' magnitudes, so a zero-padded divisor is charged what its divide builds; the new tests in `arithmetic_room_tests_514.rs`), and, beside `internal-test-doors`, the module `agree` with `number_engine_agree_for_test`, re-exported as `script::number_engine_agree_for_test` (`#[doc(hidden)]`, no part of the API): one operation on two script numbers through today's `ScriptNum` refusal and `num-bigint`'s own arithmetic (each value read from its bytes and its answers read as a `BigInt` alone through `src/primitives/number/bigint_script.rs`, with no `BigNumber` and no `Int` between, since `BigNumber` is on `Int` under the flag) and through `Int`, every answer compared (the decimal text of a value to `DECIMAL_BITS_MAX`, 16 KiB, which every result of operands of at most 255 bytes is under; the bytes at every length), the door of the unit tests `src/primitives/number/differential_tests.rs` and the fuzz target `fuzz_script_numbers`; a file of its own so the nightly's number surface measures it under the feature and the script surface the shipped arm without it (`.github/scripts/nightly_mutants.py`, `SURFACE_EXCLUDES`). Its unit tests, `num_int_tests.rs`, hold every arm of `Int`'s opcode table against the same opcode written in the test over `num-bigint`'s `BigInt` (each operand read from its bytes and each answer written from the `BigInt` alone, `src/primitives/number/bigint_script.rs`; the `BigNumber` arm is on `Int` under the flag) on small, large and mixed operands, a large quotient demoted to the small form among them, and `OP_DEPTH`'s number made by `Int` |
| `tests.rs`, `flag_tests.rs`, `chronicle_tests.rs`, `low_s_order_tests.rs`, `script_num_length_tests.rs`, `fixed_width_operand_tests.rs` | The unit tests, one file per former inline module; their paths (`script::spend::flag_tests::...`) are unchanged; `tests.rs`, `arithmetic_room_tests.rs` and `differential_tests.rs` (the unit tests of `differential.rs`, a file of their own since the door's bound) carry, beside the other groups' `..._705` tests, the seventeen of the complete mutation run's survivors in nine files of this directory (nine, six and two; 32 killed, 7 stated in `.cargo/mutants.toml`, 3 open then; two of the three killed since by a test of `limits_tests.rs` run by hand, 1 open, `num.rs:259:39` (`num.rs:143:39` until #514 moved it); `docs/lanes/surv-1202-06.md`, `docs/lanes/surv-open-5.md`) |

A new opcode handler goes in its group's module as a `pub(super) fn` on `Spend`
and gets one arm in `execute_opcode`. A module stays under 800 lines and a
handler under 60 (`docs/RATCHETS.md`); a guard several handlers share is one
helper (`require_two_items`), not a copy per module.

### Script Interpreter Configuration (`spend/`)

```rust
// limits.rs
const MAX_SCRIPT_ELEMENT_SIZE: usize = 1024 * 1024 * 1024;  // 1GB (BSV unlimited)
const WORD_MEMORY_LIMIT: usize = DEFAULT_STACK_MEMORY_USAGE_POLICY;  // 100MB, under a word
const MAX_MULTISIG_KEY_COUNT: i64 = i32::MAX as i64;
// mod.rs
const REQUIRE_MINIMAL_PUSH: bool = true;        // the default mode, version <= 1 only
const REQUIRE_PUSH_ONLY_UNLOCKING: bool = true;  // the default mode, version <= 1 only (read unsigned), as ts-sdk's default (#816)
const REQUIRE_LOW_S_SIGNATURES: bool = true;     // the default mode, version <= 1 only
const REQUIRE_CLEAN_STACK: bool = true;          // the default mode, version <= 1 only
// NULLDUMMY: the default mode, version <= 1 only. NULLFAIL, MINIMALIF, DISCOURAGE_UPGRADABLE_NOPS,
// COMPRESSED_PUBKEYTYPE: only under a word (`set_flags`, word.rs), derived by `ScriptFlags::gates`.
```

## Related Documentation

- `../CLAUDE.md` - Root SDK documentation
- `../primitives/CLAUDE.md` - Primitives module (encoding, hashing)
- `../primitives/bsv/CLAUDE.md` - BSV primitives (sighash, transaction signatures)
- `templates/CLAUDE.md` - Templates module documentation

## Open enums (#843d9)

`ScriptResource`, `ProtocolEra`, `ScriptFlagsError`, `RPuzzleType`: `#[non_exhaustive]` since #843d9 (#843's row 9), each defined inside `crate::util::non_exhaustive::non_exhaustive_enum!` under its public path, which writes into its doc the every-variant `compile_fail` match and its wildcard twin from the definition (`tests/arch_non_exhaustive_pins_819.rs` holds the pin, `tests/arch_non_exhaustive_843d.rs` that every `pub enum` is open or a row of `CLOSED_ENUMS`). A later variant is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips. Inside the crate the attribute binds nothing: every match under `src/` stays exhaustive, and no wildcard arm is added for it. Building a variant and serde are unchanged. Closed, each by what it is: `ExecutionContext` (a spend runs two scripts), `Word` (the node's two flag words), `SignOutputs` (the three base hash types), `LockPosition` (before or after). `flags.rs`'s unit tests live in `flags_tests.rs` since #843d9 (the module is still `tests`), the room under the file's ratchet line.

## Open structs (#843's structs change)

`ScriptEvaluationError` (`new` and `with_resource_limit`, as before), `ScriptResourceLimit` (`ScriptResourceLimit::new(resource, limit, attempted)` and `with_work_spent`, both `const`) and `SigningContext` (`new` and `with_script_code`, as before; pinned at `SigningContext<'static>`) are `#[non_exhaustive]` since #843's structs change (the decisions of 2026-11-17 recorded on #843: each has grown a field once), each pinned by its `compile_fail` doc test and `assert_no_drop!`. A struct literal outside the crate no longer builds one and a pattern over one ends in `..`; `tests/verify_input_door_fold_855.rs` holds its per-field rows by two source reads since. Literal on purpose (rows of the census's `Literal` class): `Multisig` (the template is its threshold) and, in `primitives`, the sighash `TxInput`, `TxOutput` and `RawTransaction` and `SchnorrProof`. `SimpleUtxo` was one too (decided on #843 on 2026-11-30) until the 0.9.0 cut removed it with `script::transaction` (#843).

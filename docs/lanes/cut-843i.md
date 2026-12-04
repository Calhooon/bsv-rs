# Lane cut-843i: the input's three doors that carried a transaction id as text (#843)

Base: `beta` at `6de2929e`. Part of #843: the census rows 66, 67 and 69 of the 0.9.0 cut, the second item's sub-answers of the decision of 2026-11-17 recorded on #843. `beta` had not moved under these rows since the census read `cbff0363` (the three lines it named stood as named: `src/transaction/input.rs:31`, `transaction.rs:1084`, `input.rs:164`).

## What is built

| Row | Before | After |
|---|---|---|
| 66 | `transaction::Utxo::txid: String` | `Utxo::txid: Txid`; `Utxo` stays a struct a caller builds by a literal |
| 67 | `Transaction::add_input_from(prev_txid: &str, ..)`, parsed inside | `add_input_from(prev_txid: Txid, ..)`; `add_inputs_from_utxos` reads each `Utxo`'s `Txid` as held, no parse |
| 69 | `TransactionInput::get_source_txid(&self) -> Result<String>` | `-> Result<Txid>`: the named txid, else the linked source's `Transaction::txid()`, else the same refusal in the same words |

A text is parsed where the caller holds it, `Txid::from_hex(text)?`, and refused there in its words (`txid must be a 32-byte hexadecimal transaction ID.`), where the two builders refused it in their own until now (`Previous TXID must not be empty`, `Invalid TXID length: ..`, `UTXO TXID must not be empty`, `Invalid UTXO TXID length: ..`, `InvalidHex`). No wire byte moves.

## The class table

Every public parameter, field or return of `src/transaction/input.rs` and `src/transaction/transaction.rs` (its child modules included) and of the templates' and the wallet's input builders that carries a transaction id, found by `git grep` on the base (`pub fn` signatures read whole across lines, `pub` fields named `*txid*` or `outpoint`).

| Item | State |
|---|---|
| `Utxo::txid` | built here |
| `Transaction::add_input_from`, its `prev_txid` | built here |
| `Transaction::add_inputs_from_utxos` (reads `Utxo::txid`) | built here |
| `TransactionInput::get_source_txid` | built here |
| `TransactionInput::source_txid: Option<Txid>` | already so (#845) |
| `TransactionInput::new(Txid, u32)` | already so (#845) |
| `Transaction::txid() -> Txid` | already so (#845) |
| `Transaction::from_beef`, `from_beef_with_limits`, `from_beef_subject`, `from_beef_with_budget`, their `txid: Option<Txid>` | already so (#843b, #1009) |
| `TransactionParts::inputs`, `TransactionPartsMut::inputs` | already so (they hold `TransactionInput`s) |
| `TransactionInput::get_source_txid_bytes -> [u8; 32]` | not of this class: bytes in wire order, the serializer's, no text |
| `Transaction::hash() -> [u8; 32]` | not of this class: bytes, no text |
| `Transaction::id() -> String`, `hash_hex() -> String` | not of this class: the transaction's own id as text beside the typed `txid()`, kept by #845's decision (typing every `.id()` return rejected there) |
| `Transaction::to_json`, `to_json_pretty`, `from_json` | not of this class: a JSON document whose `txid` member is text on the wire (Go's format); its bytes do not move (pinned) and `from_json` already refuses a member that is not 64 hex digits (#845) |
| `TransactionInput::with_source_transaction`, `Transaction::add_input_from_tx`, `add_input` | not of this class: no id, a transaction or an input |
| `script::SigningContext` (the templates' signing input) | not of this class: raw transaction bytes, an index, an amount and scripts; no id |
| `PushDrop::unlock_with_wallet`, `P2PKH::unlock`, `RPuzzle::unlock` | not of this class: no id |
| `wallet::CreateActionInput::outpoint`, `ValidCreateActionInput::outpoint` (`Outpoint`) | already so (W1) |
| `wallet::SignActionSpend`, `ValidSignActionSpend` | not of this class: no id |
| `ScriptEvaluationError::source_txid: String`, `SpendParams::source_txid`, `sighash::TxInput::txid` | not of this class: the byte and record holders below `transaction`, kept as they stand by the same decision |

Counts: 4 built here, 6 already so, 9 not of this class (rows of the table above).

## The crate's readers of `get_source_txid`

| Reader | Now |
|---|---|
| `src/registry/unlock.rs` (the input bound to a registry record) | compares the `Txid` with the record's text, either case, as it compared the texts before |
| `src/transaction/tx_json.rs` (`to_tx_json`) | formats the `Txid` at its edge, the same 64 lower-case digits |
| `src/transaction/verify.rs` (`sources`, the walk by txid) | formats the `Txid` at its edge; the lower-casing it did is the `Txid`'s own text |
| `src/transaction/beef.rs` (a test module's legacy walk, its error text) | formats the `Txid` at its edge |

## The tests

`tests/transaction_typed_input_txid_843.rs`, five tests, compile-RED on a scratch copy of `6de2929e` (9 errors, E0308 and E0277): the byte pin (a transaction built through both builders, unsigned and signed, its hex, its JSON and the SHA-256 of its signed bytes and of its Extended Format, recorded on the base through the text doors by the same steps, green there in that form); a `Utxo` holding a `Txid`; `add_input_from` holding the `Txid` given; `get_source_txid`'s three answers; the migration line compiled and every refused text in `Txid::from_hex`'s words. Three `compile_fail,E0308` doc blocks hold what a caller can no longer do. The unit tests of `transaction.rs` that asserted the three text refusals are one test, `a_text_that_names_no_txid_is_refused_where_it_is_parsed_843`. `tests/transaction_source_txid_text_doors_845.rs` parses at the caller and its last test holds the new words (compile-RED on the base). `tests/arch_text_doors.rs`' list of doors that take text drops `add_input_from`, which takes none.

## The reference

No twin of the three doors in the TypeScript reference: its input holds `sourceTXID?: string` (`ts-stack@4d0ea63c8` `packages/sdk/src/transaction/TransactionInput.ts:55`) and it has no `addInputFrom` or UTXO record. go-sdk@2ca481c holds the input's id and its `UTXO` record's typed (`transaction/input.go:34`, `transaction/utxo.go:10`) and its `AddInputFrom` takes text (`transaction/txinput.go:81`). The CHANGELOG entry's parity note says so.

On `beta` alone: the stable line takes emergency fixes only.

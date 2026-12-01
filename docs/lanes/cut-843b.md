# cut-843b: the broadcast answer is one type, and a transaction id is never public text

Rows 45, 46 and 70 of the census of #843 (2026-12-01, every decided row of
that issue read against `beta`'s `cbff0363`): three decided rows no pull
request or issue held. BREAKING, in the 0.9.0 cut. Built from `cbff0363`
(`beta`'s head at the start and at the end of the work: nothing moved under
these rows). On `beta` alone: the stable line takes emergency fixes only.

## What was decided

- 2026-11-15, three design reads (the API, parity, the callers), 3 of 3: the
  broadcast answer is one type. `IdentityClient::publicly_reveal_attributes`
  and the registry client's three doors return
  `Result<transaction::BroadcastResult>`; identity's `BroadcastResult`,
  `BroadcastSuccess`, `BroadcastFailure`, the registry's `BroadcastSuccess`,
  `BroadcastFailure` and its three `*DefinitionResult` structs, and the
  crate-root re-exports are removed, not re-pointed. Rejected: a failure as a
  variant of `Error`.
- 2026-11-17: `BroadcastResponse.txid` and `BroadcastFailure.txid` become
  `Txid` (both are filled from the submitted transaction's own id, and a
  field's type cannot change after the freeze); `competing_txs` stays text as
  received.

## The seven doors of the reference and of go-sdk, as read

| Door | Returns | Lines |
|---|---|---|
| TS `IdentityClient.publiclyRevealAttributes` | `Promise<BroadcastResponse \| BroadcastFailure>`, `return await broadcaster.broadcast(Transaction.fromAtomicBEEF(tx))` | `identity/IdentityClient.ts:416-419,532-535` at `ts-stack@edf6e03` |
| TS `RegistryClient.registerDefinition` | the same union, `await broadcaster.broadcast(transaction)` | `registry/RegistryClient.ts:308,343-352` |
| TS `RegistryClient.revokeOwnRegistryEntry` | the same | `:521-523,570-579` |
| TS `RegistryClient.updateDefinition` | the same | `:589-592,669-677` |
| Go `Client.PubliclyRevealAttributes` | `(*transaction.BroadcastSuccess, *transaction.BroadcastFailure, error)` | `identity/client.go:68-72,212-213` at `go-sdk@2ca481c` |
| Go `RegistryClient.RegisterDefinition` | `*RegisterDefinitionResult` of the transaction package's two | `registry/methods.go:19,118-122`, `registry/interfaces.go:147-151` |
| Go `RegistryClient.RevokeOwnRegistryEntry` | `*RevokeDefinitionResult` of the same two | `registry/methods.go:344,486`, `registry/interfaces.go:153-157` |

The same lines hold at the reference's head read here (`57c5f130`). At all
seven a failure the overlay answers is a returned value. Bytes that are no
transaction throw at the reference (`Transaction.fromAtomicBEEF`) and are an
error in Go (`registry/methods.go:113-116,480-483`); a broadcaster that
cannot be built throws or errs (`registry/methods.go:103-111`). The
reference's registry passes its resolver to the broadcaster
(`RegistryClient.ts:346-349`).

## A host's `txid` that is not 64 hex digits, per broadcaster

What each did before the type, and does after it (no new refusal kind):

| Broadcaster | The answer | Before | After | The reference at `57c5f130` |
|---|---|---|---|---|
| WhatsOnChain | the 2xx body is text that is no id, or another id | `ERR_TXID_MISMATCH`, the submitted id | the same, the id a `Txid` | `WhatsOnChainBroadcaster.ts:59-76`: `ERR_TXID_MISMATCH` |
| WhatsOnChain | the body is the id in upper case | success, the body's text | success, the submitted `Txid` | `:76`: `txid: expectedTxid.toLowerCase()` |
| ARC | `txid` under an accepted word is no id, or another id | `ERR_TXID_MISMATCH`, the submitted id | the same | `ARC.ts:106-116` |
| ARC | `txid` in upper case | success, ARC's text | success, the submitted `Txid` | `:120`: `txid: expectedTxid` |
| ARC | no `txid` member | success, the submitted id | the same | refused (`:106-116`), older than this change, stated |
| Teranode | an echoed `txid` that is no id | success kept, the submitted id | the same | `Teranode.ts:107-115`: only a well-formed id names a mismatch |
| Teranode | a well-formed other id | `ERR_TXID_MISMATCH`, no id | the same | the same |
| overlay (`TopicBroadcaster`) | reads no id from a host | the transaction's own id | the same, a `Txid` | `SHIPBroadcaster.ts` |

Never a panic and never a zero id: the id is `tx.txid()` at every site, and
`fuzz_broadcast_answers` asserts it on every answer.

## The class: every public holder of a transaction id as text

Found by `git grep` on `cbff0363` (fields, parameters, returns; `txid` in
the name, and the doors whose documentation names a transaction id), then by
the machine the change adds (`tests/arch_txid_text_holders_843.rs`), which on
`cbff0363` named exactly the 19 sites marked `scan` below.

| Place | Item | Verdict |
|---|---|---|
| `src/transaction/broadcaster.rs` | `BroadcastResponse.txid` (scan) | built here: `Txid` |
| `src/transaction/broadcaster.rs` | `BroadcastFailure.txid` (scan) | built here: `Option<Txid>` |
| `src/transaction/broadcaster.rs` | `BroadcastResponse::success(txid)`, `success_with_competing(txid)`, `BroadcastFailure::with_txid(txid)` (scan, 3) | built here: `Txid` |
| `src/transaction/broadcaster.rs` | `BroadcastResponse.competing_txs` | not of this class: other transactions' ids, text as received, kept by the decision by name |
| `src/identity/types.rs` | `BroadcastSuccess.txid`, `BroadcastResult::txid()` (scan, 2) | built here: removed with their types |
| `src/identity/client.rs` | `publicly_reveal_attributes_simple -> Result<String>` | built here: `Result<Txid>` |
| `src/registry/types.rs` | `BroadcastSuccess.txid` (scan) | built here: removed with its type |
| `src/registry/types.rs` | `TokenData.txid`, `TokenData::new(txid)`, `with_beef(txid)`, `RegistryRecord::txid() -> &str` (scan, 4) | built here: `Txid`; the JSON unmoved |
| `src/kvstore/types.rs` | `KVStoreToken.txid`, `KVStoreToken::new(txid)`, `KVStoreLookupResult.txid`, `KVStoreLookupResult::new(txid)` (scan, 4) | built here: `Txid`; the JSON unmoved |
| `src/kvstore/local.rs` | `LocalKVStore::remove -> Result<Vec<String>>` | built here: `Result<Vec<Txid>>` |
| `src/kvstore/global.rs` | `GlobalKVStore::remove -> Result<String>` | built here: `Result<Txid>` |
| `src/kvstore/*.rs` | `set -> Result<String>` (both stores) | not of this class: an outpoint text `txid.vout`, the reference's `OutpointString` |
| `src/error/wallet_fault.rs` | `AbortAcceptance.txid: Option<Box<str>>` (scan) | built here: `Option<Txid>` |
| `src/auth/clients/payment.rs` | `parse_known_txids_header -> Option<Vec<String>>` (scan) | built here: `Option<Vec<Txid>>` |
| `src/wallet/validation.rs` | `ValidListOutputsArgs.known_txids: Vec<String>` (scan) | built here: `Vec<Txid>` |
| `src/error.rs` | `Error::TransactionNotJudged.txid: String` | built in the fix-up: `Box<Txid>`, the verifier's own `Transaction::txid()`, so `Error` keeps its 56 bytes (`a_work_budget_cause_keeps_the_unified_error_at_56_bytes_378` and its two siblings, `a_not_judged_error_names_its_transaction_by_a_txid_843`); its message the same text; the scan reads a `pub enum`'s variant fields and a `pub trait`'s `fn`s since, RED on the base's `error.rs` at `src/error.rs:588` |
| `src/overlay/types.rs` | `OutputListItem.txid`, `with_txid` | not of this class: a host's hint as it wrote it, untrusted, compared and counted (#735, #796), so it holds texts that are no id |
| `src/script/evaluation_error.rs` | `ScriptEvaluationError.source_txid`, `new(source_txid)` | kept text by the decision of 2026-11-17 by name (the holders below `transaction`) |
| `src/wallet/validation/raw.rs` | `CreateActionOptionsRaw.known_txids`, `with_known_txids` | not of this class: a validator's raw input; the validator is where text becomes a `Txid`, refused in the reference's words |
| `src/wallet/wire/encoding.rs` | `write_txid_hex(txid)`, `read_txid_hex -> String` | not of this class: the hidden wire codec, no part of the public contract |
| `src/wallet/substrates/result_values/beef.rs` | two `pub` fields of `pub(super)` records | not of this class: no public path |
| `src/wallet/types.rs`, `src/wallet/validation.rs` | every other wallet holder | already so (#843's W1) |
| `src/transaction/beef*.rs`, `beef_tx.rs` | the BEEF's txid doors | already so (#843b) |
| `src/transaction/input.rs` | `TransactionInput.source_txid`, `new` | already so (#845) |
| `src/transaction/input.rs` | `Utxo.txid`, `get_source_txid` | another change's rows of #843 |
| `src/transaction/transaction.rs` | `add_input_from(prev_txid)` | another change's rows of #843 |
| `src/transaction/merkle_path*.rs` | `from_coinbase_txid`, `compute_root`, `contains`, `contains_and_mark`, `txids`, `verify` | another change's rows of #843 |
| `src/transaction/transaction.rs`, `beef_tx.rs` | `Transaction::id()`, `hash_hex()`, `BeefTx::id()` | not of this class: the text form by name, beside the typed `txid()` |
| `src/transaction/beef_stream*.rs` | `Hash32` in `Verdict`, `StreamError`, `Element` | not of this class: bytes, not text (stated left by #843b) |

Counts: 22 public holders built here (the scan's 19, of which 16 are retyped
and 3 left with their types, and three doors the scan's rule does not read:
the two `remove` doors and the simple reveal door); 3 groups already so; 1
kept text and stated; 18 rows of the machine's list that stay text (19
sites), 10 of them another change's.

## What moved that a caller can observe

Stated in the CHANGELOG entry, each with its reference line: the case of a
success's id; the registry doors' failure code and words (the broadcaster's
own, where `BROADCAST_ERROR`); a transaction that is no BEEF an error at the
registry doors (where a success under the txid `signed`); the registry's
broadcaster over the client's resolver; the identity revelation's broadcast
through `with_broadcast_facilitator`; a record's JSON `txid` judged at the
read.

## The tests, and RED

On a scratch copy of `cbff0363` with the four new test files overlaid, in a
target directory of its own:

| File | On `cbff0363` | On the tip |
|---|---|---|
| `tests/broadcast_answer_one_type_843.rs` | does not compile: 21 errors (E0308 14, E0277 4, E0599 3) | 10 of 10 |
| `tests/txid_typed_holders_843.rs` | does not compile: 16 errors (E0308 12, E0277 4) | 5 of 5 |
| `tests/arch_txid_text_holders_843.rs` | 3 of 4 fail: the removed names where they stood, identity's two declarations and its re-export, exactly 19 sites | 4 of 4 |
| `tests/txid_json_bytes_843.rs` | 2 of 2 pass (the bytes that must not move) | 2 of 2 |
| `src/registry/client_tests.rs`, module `broadcast_843` | does not compile (no `broadcast_definition`) | 3 of 3 |

`tests/broadcaster_acknowledged_txid.rs` keeps its recorded digest of 20,000
honest answers, with the upper-case text a success carried until now written
back from the body: nothing but that case moved. No file under
`tests/vectors/` is edited.

## The call sites moved

Under `src/`: the three broadcasters, their shared verdict and fault helpers,
the overlay's broadcaster and wallet retry, identity's client, types and
module root, the registry's client, types, token authentication and unlock,
the key-value stores' types and removal paths, the payment header reader, the
abort record, one validated argument record, the crate root. Under `tests/`:
27 existing files (constructors and comparisons retyped; the tests of the
removed types deleted with them; three cells of
`registry_authenticate_record_1075.rs` restated, a record whose txid is no
txid being a state no record holds). Under `fuzz/`: `fuzz_broadcast_answers`
(the id invariant added) and `fuzz_registry_record` (a text that is no txid
names no record). The examples, the README blocks and the benches name none
of the changed items.

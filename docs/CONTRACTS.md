# Contracts

What the signing, proof, evaluator and mining doors answer, in detail. The
[README](../README.md) links here; every code path named is under `src/`, and
every test named is under `tests/`.

## Authenticated HTTP

With `auth` and native `http`, `auth::AuthFetch` wraps a `Peer` and the BRC-104
transport, correlates responses, exchanges certificates, and handles bounded
BRC-105 payments using the supplied wallet. `AuthFetchOptions` carries method,
headers, body bytes, retry limits, payment labels and an opt-in ceiling on the
wait a signed 503 may name; a paid request that gives up answers
`Error::PaymentUnresolved`, whose record hands back the payment's id and header;
the returned `Response` owns its status, headers and body. The wallet's
`create_action` policy authorizes payments. Wasm embedders use `auth` with
their own transport factory and `wasm`.
The [#423 entry in the changelog](../CHANGELOG.md) records the exact reference
behavior, including the certificate-request intake limitation.

## The signing digest

`SigningContext::compute_sighash`, the digest every template's `unlock` and
`Transaction::sign` sign, computes through
`compute_sighash_dispatched_for_signing`: the BIP143 digest for a hash type
that carries `SIGHASH_FORKID` and not `SIGHASH_CHRONICLE`, the original digest
for every other type, and under the original digest the constant `one` for
`SIGHASH_SINGLE` with the input index at or beyond the outputs. The scriptCode
is the locking script unless `SigningContext::with_script_code` names another;
`script::chronicle_unlocking_script_code` forms the one a CHECKSIG in a
post-Chronicle unlocking script signs. An input index the transaction does not
have is an `Err`. `SigningContext` gained the public field `script_code`, so a
struct literal of it adds `script_code: None` (or uses `SigningContext::new`).
The templates sign FORKID types without CHRONICLE, so their signatures are
unchanged from the releases before the dispatch. The identity paths
`IdentityClient::revoke_certificate_revelation` and the contact update and
removal of `ContactsManager` now sign the same dispatched digest.
[tests/sighash_tests.rs](../tests/sighash_tests.rs) and
[tests/identity_spend_witness.rs](../tests/identity_spend_witness.rs) pin these;
the CHANGELOG's entry for the dispatch names each test.

## Proof and evaluator contracts

A one-level merkle path with one hashed leaf is accepted only at offset 0,
representing a one-transaction block. A nonzero lone-leaf offset is refused
with `MissingSibling`, both when parsing and computing the root. Obtain a
valid proof; do not rewrite an offset on trust.
[tests/merkle_path_lone_leaf.rs](../tests/merkle_path_lone_leaf.rs) pins this rule.

`SpendParams` and `TxSpendParams` accept `work_limit: Option<u64>`.
`Transaction::verify_with_work_budget` adds the same per-input bound beside the
memory budget; live doors use `verify_with_chain_params_and_work_budget`.
The default `None` leaves work accounting off, matching the reference's
`verify`, which has no work bound. With a bound, reached opcodes and bytes fed
to hashes are charged before that work. The interpreter reports
`ScriptResource::Work`; transaction and stream verifiers carry
`NotJudgedCause::WorkBudgetExceeded { input, budget, work_done }` on their
`NotJudged` class. A spend inside the budget retains its verdict. Each door
names its policy value in its brief beside its memory budget. This is not a
wall-clock or total computation bound.
[tests/script_work_budget.rs](../tests/script_work_budget.rs) pins the accounting;
[tests/transaction_work_budget_378.rs](../tests/transaction_work_budget_378.rs)
pins the verification paths.

For a transaction-wide work bound, `transaction::WorkBudget` carries
readable `per_input` and `per_transaction` fields, both optional. It is
`#[non_exhaustive]`: start with `WorkBudget::new()` (both bounds `None`) and use
`with_per_input` and `with_per_transaction` to configure the policy passed to
`Transaction::verify_with_work_budgets` or the chain-parameter counterpart.
Stream verifiers add `with_transaction_work_budget` beside `with_work_budget`.
Inputs are charged in verification order; a total above the bound returns
`NotJudgedCause::TransactionWorkBudgetExceeded { input, limit, total }`.
The crossing input runs under its per-input bound alone: the work done is at
most the limit plus one input's charge, so a door passes both bounds.
`work_spent()` on either stream verifier reports the running transaction total;
on a transaction-budget refusal verdict it returns `Some(total)`.
A caller that sums its inputs' work itself can pass that limit directly.

The streaming BEEF reader verifies element by element, checks proof roots
through supplied headers and executes unproven inputs. A transaction of the
64-byte length whose txid collides with a merkle inner node (CVE-2017-12842) is
never taken as proven by its path: a claimed proof that does not carry the txid
at its lowest level is refused whatever the length, and a carrying 64-byte
proof is set aside: the transaction is judged as unproven. Ask
`BeefTx::proof_vouches` (not the raw proof words) to decide "proven": for a
set-aside entry `has_proof`, `bump_index`, `Beef::find_bump`,
`Beef::find_bump_index`, the decoder element all answer as for an entry
with no proof, while
`bump_index_as_written` keeps the index the writers write. The link door
(`Transaction::from_beef`, `from_atomic_beef` and their siblings) reads the same
rule: it attaches no path to a 64-byte entry and links its inputs as an unproven
entry's, so a linked transaction's `merkle_path` is set only where the proof
vouches. It holds an ancestry
index and needed outputs, so streaming does not mean constant memory.
`StreamVerifier::set_work_limit` / `with_work_budget` and their async equivalents
apply the local work bound per input. Reapply it after resuming a cursor.
Pausing is between elements or inputs; a work decline cannot resume within a
script. The implementation is [src/transaction/beef_stream.rs](../src/transaction/beef_stream.rs).

Script defaults follow SDK evaluation mode; callers modelling node validation
select explicit `ScriptFlags` and interpret resource limits separately from
validity. `Transaction::verify` keeps the two apart: an invalid script is
`TransactionError`, an input whose evaluation stopped at a memory budget is
`Error::ScriptEvaluationDeclined`. Work exhaustion through a budgeted verifier
is `Error::TransactionNotJudged`. Its third parameter is that budget, the
reference's `memoryLimit`: `None` runs uncapped, as the reference does, and
`Some(n)` is `n` bytes per stack, the figure a door judging untrusted
transactions passes. `SpendParams::memory_limit: None` is uncapped in the
default mode too (the reference's `Spend`); a memory budget bounds memory,
including the chunk headers both scripts materialise at `Spend` construction
(one `ScriptChunk` per opcode): with `Some(n)` they are charged together against
the larger of `n` and 32,000,000 bytes and refused before the allocation with a
`ScriptResource` decline; `None` leaves that materialisation uncapped, so a
caller that sets nothing reads what the reference's `Spend` reads. The `Script`
accessors and mutating doors take no ceiling and read the whole script. The template and token decoders (`PushDrop::decode`
and the overlay, kvstore, registry and storage answer-token doors) carry a 32 MB
default chunk ceiling, removable per call (`PushDrop::decode_within`,
`Script::chunks_bounded`), and decline past it with an
`Error::ScriptResourceLimit`. The budgeted transaction methods, `SpendParams::work_limit` and the
stream's `set_work_limit` share one counter for charged work. Neither can interrupt an arithmetic opcode or bound its elapsed time. On the block path
`Spend::set_stack_memory_consensus` is a node's
`-maxstackmemoryusageconsensus`, a verdict; `memory_limit` only declines. The flag and resource witnesses live in [tests](../tests).

`SpendingTransaction::from_bytes` reads a spending transaction once (exactly
one transaction, as the node's deserializer reads it: `Transaction::from_binary`'s
reader, an output amount any 64-bit value, #874) and `verify_input`
judges one of its inputs against the locking script and amount of the output
it spends, the node's consensus-library shape
(`bitcoinconsensus_verify_script_with_amount`); the one-shot
`transaction::verify_input(locking_script, amount, spending_tx, index, &rules)`
takes the node's argument order. `InputRules` is the reference SDK's default
mode (`reference_default()`, with `DefaultMode`'s overrides) or a node's word
(`InputRules::under(ScriptFlags)`, checked when the rules are built, an unknown
bit refused by `ScriptFlags::from_bits` first; `InputRules::under_with` with a
node operator's own `NodeFigures`); a word takes no override.
Bytes that are not one transaction, an index past the inputs and an
unhonorable word are refused before evaluation, and in the default mode a
transaction holding an amount of 2^53 or more, before the index, in
`from_binary`'s words. The door is the node's script check and never its
transaction check: a caller accepting a transaction on its answer still
applies the node's transaction rules (`CheckRegularTransaction`). The answer is
`InputVerified { work_spent }` (the work spent, always counted),
`InputRefusal::Invalid` (a verdict, in the
interpreter's words) or `InputRefusal::Declined` (a local memory or work
budget, never a verdict). `Transaction::verify` and the streaming reader judge
every input through the same core (#855;
[tests/verify_input_door.rs](../tests/verify_input_door.rs),
[tests/arch_one_input_core.rs](../tests/arch_one_input_core.rs)).

## The node's mining checks

The streaming reader refuses an unproven transaction that
bitcoin-sv refuses when mining it: an unproven coinbase, a null outpoint, a
repeated input, an output value or running total outside the money range, an
input total outside it, a P2SH-shaped output after Genesis, an immature
coinbase spend, and a time-locked transaction that is not final for the next
block. Each byte refusal names its offset and kind. A finality verdict needs a
tip: `Headers::mining_tip` and the async `ChainTracker::mining_tip` supply a
`ChainTip`, and without one the reader declines the transaction as
unverifiable instead of guessing. The new kinds and refusals extend public
exhaustive enums; [CHANGELOG.md](../CHANGELOG.md) carries the migration
notes and cites the node's rules through the pins of a separate repository,
bsv-script-lean ([Calhooon/bsv-script-lean](https://github.com/Calhooon/bsv-script-lean)), which measures this crate against
its specification of the node; the CI job that runs it is the one the
README's first screen names.

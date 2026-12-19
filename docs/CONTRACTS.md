# Contracts

What the signing, proof, evaluator and mining doors answer, in detail, and, in
its last section, every contract in short. The [README](../README.md) links
here; every code path named is under `src/`, and every test named is under
`tests/`.

## Authenticated HTTP

With `auth` and native `http`, `auth::AuthFetch` wraps a `Peer` and the BRC-104
transport, correlates responses, exchanges certificates, and handles bounded
BRC-105 payments using the supplied wallet. `AuthFetchOptions` carries method,
headers, body bytes, retry limits, payment labels and an opt-in ceiling on the
wait a signed 503 may name; a paid request that gives up answers
`Error::PaymentUnresolved`, whose record hands back the payment's id and header;
the returned `Response` owns its status, headers and body, and every answer
that followed a payment the client made, success or not, carries that payment's
id and the `x-bsv-payment` text as presented (`Response::payment`). The wallet's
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

For a bound on the whole verification, `WorkBudget` also carries
`per_stream` (`with_per_stream`; `None` by default) and both stream verifiers
`with_stream_work_budget` (#1724). Each input's charge is added to a stream
total that never starts again at a transaction; a total above the bound
returns `NotJudgedCause::StreamWorkBudgetExceeded { input, limit, total }` at
the crossing input, before the next input runs (the transaction's cause first
when both cross at one input). `stream_work_spent()` on either stream
verifier reads that total, the sum of each transaction's `work_spent()`; it is
cursor state and survives a pause, the bound is not. `Transaction::verify_with_work_budgets`
reads the same bound across its whole walk of unproven ancestry, in the walk's
order. `WorkBudget::charge_stream` is the rule both totals are charged by.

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

What the reader itself holds is bounded only when the caller says so (#91):
`with_stream_memory_budget(StreamMemoryBudget)` on `StreamVerifier`,
`AsyncStreamVerifier` and `BeefStream`. `element_bytes` bounds the one element in
hand and `index_bytes` the index, by `BeefIndex::held_bytes`: the bytes the
index's collections have asked for and still hold, each read from its room by
the size of what it stores in this build (a vector's capacity, a boxed slice's
length, a hashed table's buckets with their control bytes, an ordered table at
the most its length can take). Every collection of the index is a type of one
file, `src/transaction/beef_stream/door.rs`, whose storage is private there:
each growth, shrink, rebuild and copy is judged with its old and new room
together before it asks the allocator, a fold's growths (the wake of what
waits on its entry, the copy its scripts are judged on among them) judged as
one before any is made, and the work list of the atomic walk and the roots a
verdict answers are asked for the same way. So with
`index_bytes` at `L` the index never asks past `L`, at rest or at a step's
peak (`BeefIndex::held_peak_bytes`), and the heap it holds is at most 1.25
times `L` and 24 KiB (the stream's chunk of 16 KiB and the reader's few
boxes), measured by `dhat` after and inside every call over the fuzz corpora,
seeded shapes and the shapes
[tests/beef_stream_index_sweep_91.rs](../tests/beef_stream_index_sweep_91.rs)
and [tests/beef_stream_index_heap_91.rs](../tests/beef_stream_index_heap_91.rs)
name. Outside a step the index allocates nothing: setting a budget records it,
and a decline changes nothing. A cursor is a copy of the index its caller
owns, at the rooms the reader's tables keep, outside the budget; under a
bound each table ends a step at the least room that holds it, so one read
back from its bytes counts what the reader counted and, resumed under the same
budget, decides exactly as a fresh reader does.
The element in hand, and the work of
its fold (a BUMP's root, a script's run), is the element's: `element_bytes`
bounds it, so the two are set together. Both default to `None`, so no valid
BEEF is refused for its size by default. Past a bound the reader stops with
`ReaderDecline { offset, element, bound, limit, needed }`, carried as
`Verdict::ReaderDeclined`, `Stop::ReaderDeclined` and
`StreamError::ReaderDeclined`: a decline, never `Invalid` and never `Valid`.
So `is_valid()` false is not "invalid": a caller that sets a budget asks
`Verdict::is_decline()` first, and reads `Invalid` as the only verdict on the
bytes' fault. The script's resource limit is a decline too, but carried inside
a spend's refusal (`SpendRefused` with `SpendRefusal::Resource`) because it
belongs to one input; the reader's decline has no spend to carry it, so it is
an arm of its own.

The bounds hold at every moment, not only on a fresh reader. The element bound
is judged at each length the bytes state, before the bytes it promises are read
or kept (a BUMP's table of levels at its tree height); the index bound at each
ask of a fold (a BUMP, a txid-only entry, a transaction, a hold, a release),
before it is made, so a declined entry folds nothing and no reading that fits
is declined. A budget
set or tightened on a reader that holds something (after `resume`, between two
steps, inside an element) is judged by what the reader holds at its next step,
before anything more is read. A decline is answered again by every later call:
the verifiers latch it, and `BeefStream::next_element` keeps answering it,
never `Ok(None)` (as an iterator the stream yields it once and then ends). The
budget is absent from a cursor: set it again after `resume`. A cursor taken
after a decline stands before the element in hand (the element an element bound
declined, the entry an index bound declined before its fold, the element inside
which a budget first seen there declined): resumed with no budget it reads on
(the caller chose no bound), under a larger budget it reads to the answer a
fresh reader gives, under the same one it declines again at the same offset
with the same kind and figure, and under a tighter one it may decline sooner,
with the figure held at that moment. Read back from its bytes, its tables take
the room the reader's took, so under the same budget it decides as the reader
it came from, on every target. A decline names
the element where the reader stands when it is made.
[tests/beef_stream_memory_bound_91.rs](../tests/beef_stream_memory_bound_91.rs)
pins it, and
[tests/beef_stream_index_sweep_91.rs](../tests/beef_stream_index_sweep_91.rs)
holds the index's heap to its figure after and inside every public call.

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

## The contracts in short

The short form of every contract above and of the rest, as the root guide `CLAUDE.md` carried it under its heading `The contracts`, moved here unchanged.

- `Spend` = the TS default evaluation mode without a word (strict for version ≤ 1: MINIMALDATA, LOW_S, CLEANSTACK, NULLDUMMY; relaxed for version ≥ 2; no NULLFAIL), push-only unlocking scripts at a version of 1 or below alone, as the TS default (`#shouldEnforceSigPushOnly()` is `!#isRelaxed()`, `Spend.ts:319-321,365-369`, the version read unsigned as the reference's `readUInt32LE` number; the node under Chronicle relaxes the same rule above version 1 of its `int32_t` (`interpreter.cpp:34-44,2321-2334` at v1.2.2), so at 2^31 and above the default mode is relaxed where the node keeps the rule, and this crate under a word keeps it too; this crate required it at every version until #816, decided 2026-11-09 23:5xZ; `set_require_push_only(true)` gives the older refusal), or, with `set_flags`, the NODE's word: `ScriptFlags::block(era)` (consensus) / `ScriptFlags::standard(era)` (mempool policy), every rule at bitcoin-sv v1.2.2's site under its version gate (`src/script/flags.rs` carries the table and the citations; the reference clone is `~/bsv/bitcoin-sv` at `v1.2.2`, `879fc8b`). A consensus oracle selects the block word. Post-Genesis opcodes, plus the ten Chronicle ones at every version in the default mode, with four independent rules (#397, #429, its acceptance turned over): the opcode gate always on, no number-length bound (the V8 read bound below still applies), a signature without `SIGHASH_FORKID` refused at every version, without a word as under one, in the flag words' words, `The signature must use SIGHASH_FORKID.` (the reference's default since `ts-stack@21972f250`, `Spend.ts:604-614` at `ts-stack@9bb8cd069`: after the hash type, before low S; a `0x01` signature verified over the original digest from 0.9.0 to 0.9.13), and `SIGHASH_CHRONICLE` legal only at version > 1 (refused at version 1 in the DER wrapper's words, `The signature format is invalid.`, the reference's until `ts-stack@21972f250`; since then the reference rethrows its gate's own words, `The signature hash type is invalid before Chronicle.` (`Spend.ts:595-601`, rethrown at `:640-641` at `ts-stack@9bb8cd069`); at version 1 the undefined hash type and high-S refusals keep the same wrapper, where the reference now gives `The signature hash type is invalid.` and `The signature must have a low S value.` (`:592-594,636-638`), the verdicts the same, a stated row of `docs/DIVERGENCES.md`; hash type checked before low-S, #417; under a word the node's low-S-before-hash-type order and words stay unchanged; so `Transaction::verify` and the streaming reader refuse a version-1 transaction carrying one, as the reference's `Transaction.verify` does; `verify_valid` runs no script; DER is always enforced without a word, and this crate refuses a DER-off empty word before execution because it lacks SIGHASH_FORKID, GENESIS and UTXO_AFTER_GENESIS, where the node and the reference accept it, #417); under a word `UTXO_AFTER_CHRONICLE` selects the opcode and number-length gates and `CHRONICLE` the hash-type gate (`set_utxo_after_chronicle` overrides the first two only); an undefined opcode executed, a truncated push reached, a second OP_ELSE are failures in every mode; a FORKID signature's push stays in the scriptCode (0.3.27, bsv-rs#12); the public key encoding check reads a key's length and prefix alone in every mode, as the node's `IsCompressedOrUncompressedPubKey` does (`interpreter.cpp:132-152,312-327` at v1.2.3), the point the signature check's: a key off the curve or with a coordinate at or past p passes it and fails the signature check, never a refusal, so `<key> OP_CHECKSIG OP_NOT` is valid as at the node (#660; the reading one switch, `src/script/spend/key_point.rs`). The combined-script CHECKSIG subscript, built from the bytes as the node builds it in every mode (#654, `src/script/spend/script_code.rs`: the executing script's bytes from the last executed codeseparator to its end, then inside the unlocking script the locking script's bytes, under a word carrying `CHRONICLE` and in the default mode at every version, then `FindAndDelete` of each non-FORKID signature's push by the node's byte walk; never through the chunk serializer, which stops at a data-carrying `OP_RETURN` as the reference's writer does); in the default mode `memory_limit: None` uncapped, as the reference's `Spend` is (#331, decided 2026-10-27), a budget the caller's `Some(n)` per stack, an allocation the allocator refuses a decline, never an abort, the 1 GiB element bound at a push, `OP_CAT`, `OP_NUM2BIN` and `OP_LSHIFTNUM`, and at an arithmetic result a decline judged from the operands' bytes before the arithmetic, the step's peak charged against the step memory budget (`Spend::step_memory_budget`) and then asked of the allocator first in every mode (#374, #1520: 5 times the operands' bytes for `OP_MUL` and, for `OP_DIV` and `OP_MOD`, 6 on 64-bit pointers and 12 on 32-bit ones, 2 for the rest, a number's read and the numeric shifts the same; a step that can reach the transform takes it only where the budget holds its whole charge, 7 times a product's operands or a divide's own multiple, and the transform's tables beside them, and where the allocator refuses that whole room the rungs' smaller room is asked in its place; on those rungs a step takes, roughly measured, about 1.0 to 1.6 times the first engine's time for a divide and 1.0 to 2.2 times for a multiply at the same operands from 64 KiB to 16 MiB (wall time on a shared host: rough), growing about as n to the 1.6, a quadratic term entering a divide from a divisor of about 2.25 MiB (`DIV_DEPTH_LIMIT`; by count about 1 percent of its time at 16 MiB), and with no limit the transform is faster than the first engine), the budget the caller's `memory_limit` where set and `u64::MAX` uncapped when `None`, so a do-nothing caller's step follows the reference's unbounded `Spend` as element STORAGE does and a caller's `Some(n)` bounds a step's transient as it bounds storage (#1244); under a word the step's transient is not separately bounded (the node bounds the stack memory count, not a step's transient), the count charged where the node charges it (`check_node_budget`), so a consensus oracle's operands are held to the node's count and a step cannot outrun it, and `Some(usize::MAX)` is the reference's unbounded step in the default mode; in the default mode an operand whose magnitude passes 536,870,888 bits (a minimal encoding past 67,108,862 bytes) is invalid at its read in the reference's words, `Invalid string length`, a verdict (V8's longest string at the reference's pin, not a BRC rule; the node's number length after Chronicle is 32,000,000 bytes, so the reference reads numbers the node refuses and the default mode follows it; decided 2026-10-27, `src/script/spend/reference_read.rs`), and so is a result past the figure at its push where the reference builds it through `toString(2)` (`OP_ADD`, `OP_SUB`, `OP_1ADD`, `OP_1SUB`, `BigNumber.ts:771-781`; `OP_LSHIFTNUM`, `Spend.ts:1066`; there an uncaught `RangeError` out of its `verify`, here a verdict in its words after a caller's budget's decline, decided 2026-10-27 21:5xZ; `OP_MUL`'s and `OP_2MUL`'s pushed, as `mul` writes no string), and a left shift's result past 2^30 bits in the words of V8's `BigInt` cap, `Maximum BigInt size exceeded`, the shift thrown before its string, and a shift count above `INT_MAX` refused before the value is read in the reference's words, `OP_LSHIFTNUM shift count exceeds INT_MAX.` (`Spend.ts:1058-1060`, `1084-1086`; #383), a verdict never a decline; `Transaction::verify` takes the caller's budget as the reference's third parameter, `None` uncapped as the reference's default, and the streaming reader the same budget per input (`StreamVerifier::set_memory_limit` beside `set_work_limit`, local configuration absent from the cursor, a decline `SpendRefusal::Resource` naming the transaction and the input; its own bound per element the charter's, not a cap on a script; #373); under a word the node's count (one budget over both stacks, 32 bytes per element, 100 MB by default, the mempool path's policy a verdict, `OP_NUM2BIN`'s size bounded by `INT32_MAX`; 0.3.30, bsv-rs#30); on the block path a node's budget is its operator's mandatory `-maxstackmemoryusageconsensus` (0 = `INT64_MAX`), no constant: `Spend::set_stack_memory_consensus` is that node's verdict (#38), `memory_limit: Some(X)` only a decline above `X`, `Some(usize::MAX)` a node run with 0; `ScriptResourceLimit` as its own error class, a decline an embedder never reads as invalid, `Transaction::verify` included (`Error::ScriptEvaluationDeclined`, #38); every refusal of the budget before the allocation it would need. The budget also bounds the script-to-chunks materialisation (one `ScriptChunk` per opcode, several times an opcode's byte): at `Spend` construction (so `Transaction::verify` and the streaming reader) the chunk-HEADER memory of both scripts is charged together against the larger of the caller's `memory_limit` and 32,000,000 bytes where one is set and uncapped otherwise, declined before it allocates with a `ScriptResource::ElementSize` limit naming that budget and the headers charged when it was crossed, so a caller that sets nothing reads what the reference's `Spend` reads; at the primary template and token decoders (`PushDrop::decode`, `decode_before`, so the overlay, kvstore, registry and storage answer-token doors and the key-bound identity token) a 32 MB default chunk ceiling, removable per call, declines with `Error::ScriptResourceLimit`, and so do the contacts manager's and the local key-value store's reads of a token's chunks. The push data (a `try_reserve`d copy no larger than the input the caller already bounds) is uncharged, so a many-opcode script's chunk-header memory is bounded by the budget; the infallible `chunks`, `len`, `is_empty` and `to_asm` accessors, `Script::is_push_only` and every mutating door take no ceiling and read the whole script, as before; a bounded read never answers a shorter list, leaves no partial cache and answers a script's held chunks as held (a script built by hand as built); the verify path's push-only gate judges the unlocking script by the chunks materialised under the budget in force, not that accessor, so a caller that sets nothing reads every push-only script the reference's `Spend` reads and a caller's set budget declines before the allocation. Consensus and policy are different things and this crate says which is which: a rule that is policy is never enforced under the block word. Every live wallet, topic or tracker door uses `ChainParams::word_for_input(Word::Standard, ...)` via the additive chain-parameter verifier (#520): the public typed resolver owns the no-tip rule (the latest era the parameters know; an activation held back only for a named spend height that has not reached it; the streaming readers name it from the tip's height + 1, or, with no tip, from the caller's `with_spend_height`, which a tip overrides and which answers no finality or maturity check, #1720), combines spend-era transaction flags with the source coin's verified BUMP-era bits (the spend era when unproven), and accepts `Word::Block` for a mined spend; `input_script_flags` retains its API and shares the private composition; pre-Genesis is refused, and the SDK default remains parity mode (#440, decisions of 2026-10-28 16:5xZ/22:0xZ and 2026-10-29 10:5xZ/16:0xZ). The input core every default-mode door shares (`src/transaction/spending.rs`'s `judge_input`) adds the node's pay-to-script-hash step for a coin locked by exactly `a9 14 <20 bytes> 87` once the scripts succeed (bitcoin-sv v1.2.2 `interpreter.cpp:2380-2420`; the shape stands for a pre-Genesis coin, as the node refuses creating one after Genesis): the last push run as a script on the other pushes, with the caller's overrides of the default mode, push-only at every version, the Chronicle opcodes off, its work charged to the input's budget (`src/script/p2sh_redeem.rs`, GHSA-fr33-7jw7-mwwh); the redeem script judged by the default mode's post-Genesis rules; `Spend` alone never runs it, and a word (`UTXO_AFTER_GENESIS`) takes none. The default-mode doors that prove a coin's height (the whole-transaction verifier and its budgeted forms, the streaming reader) judge a coin they prove below the chain's Genesis height (the tip's `ChainTip::genesis_height`, mainnet's 620,538 without a tip) a second time, once the input core finds the input valid, by the rules of a coin created before Genesis, the step included: valid only when both are, so only refusals are added, no work charged (`src/script/spend/pre_genesis.rs`, every pre-Genesis site of bitcoin-sv v1.2.3 `interpreter.cpp` in its table; GHSA-h4m7-c6p8-725m); the one-input door and `Spend` alone, given no height, judge every coin by the post-Genesis rules; chain parameters decline such a coin, as before.
- BEEF: linear linking (one full link per distinct parent, stubs after), `verify` by txid (proven: tracker, not descended; unproven: every input script executed, outputs ≤ inputs), cycles terminate, the merkle path reattached on `from_beef`; a transaction of the 64-byte length that collides with a merkle inner node (CVE-2017-12842) is never taken as proven by its path: its claimed proof is refused when it does not carry the txid at its lowest level (`TxidNotInBump`/`BumpIndexNamesNoBump`, whatever the length, at every proof door through the shared `proof_ambiguity::classify_proof_claim`), and when it does carry it the entry is judged as an unproven transaction (its path unused); the predicate for "proven" is `BeefTx::proof_vouches` (the one word every door and a caller read), the public proof words of a set-aside entry (`has_proof`, `bump_index`, `Beef::find_bump`, the decoder's `Element::Tx { bump_index }`) answer as for an entry with no proof; the BEEF link door (`from_beef`, `from_atomic_beef`, `find_atomic_transaction` and their siblings) attaches no path to such an entry and links its inputs as an unproven entry's, so after linking `Transaction::merkle_path` is `Some` only where the proof vouches and the proven source is linked (a hand-built path a caller sets is left for the readers to set aside); and `BeefTx::bump_index_as_written` is the index the writers write, so a round trip of a bundle's bytes is identical; every writer's walk that drops a proven entry's ancestry (`Beef::to_binary_atomic`, `trim_known_proven`, `merge_transaction`, `Transaction::to_beef`, `to_beef_v1`, `to_atomic_beef`) asks the same rule and keeps a set-aside entry's sources; valid whatever its order on the wire (#240): the whole path sorts before judging, the stream defers a child by its index entry until its parent, under no bound, and folds a released one per step under the caller's budget; whether BRC-62's order is normative is upstream as BRCs #359. The writers (`to_binary`, `to_hex`, `to_writer`, `BeefTx::to_writer`, the atomic closure) return `Result` and refuse, before any byte, only a state they cannot write faithfully (#817, `beef_writable.rs`): a txid-only entry outside V2 and a non-hex txid or BUMP hash in the reference's words, a version word other than V1 or V2 in its reader's, a txid-only txid of other than 64 hex digits and a raw entry that is not one transaction in this crate's (stated rows), a BUMP in `MerklePath`'s; every other state written as the reference writes it; `merge_beef` returns `Result`, the verdict of the reference's snapshot (the source written and read back strictly, the target untouched on `Err`); `merge_raw_tx` and `BeefTx::from_raw_tx` refuse bytes that are not exactly one transaction (`beef_raw_frame.rs`, the reference scan's words).
- Work budgets are local policy, never consensus (#378, #519): `WorkBudget { per_input, per_transaction }` (`Option<u64>` each, `None` unbounded) on `Transaction::verify_with_work_budgets` and the streams' `with_work_budget` / `with_transaction_work_budget`; an input's charge is added after it runs, in verification order, and a total above the bound is `NotJudgedCause::TransactionWorkBudgetExceeded { input, limit, total }` at the crossing input, a per-input refusal keeping its own cause; `per_stream` (#1724) bounds the total across every unproven transaction of one verification, `NotJudgedCause::StreamWorkBudgetExceeded { input, limit, total }`, read by `stream_work_spent()`; the limits are absent from cursors, the charged totals are not (BSC5; the stream's behind bit 1 of BSC6's work presence byte).
- The streaming readers' memory budget is local policy, off by default (#91): `StreamMemoryBudget { element_bytes, index_bytes }` (`Option<u64>` each, `None` bounds nothing) on `StreamVerifier`, `AsyncStreamVerifier` and `BeefStream` by `with_stream_memory_budget`; past a bound the one decline is `ReaderDecline { offset, element, bound, limit, needed }` (`Verdict::ReaderDeclined`, `Stop::ReaderDeclined`, `StreamError::ReaderDeclined`), never invalid and never valid; `is_valid()` false is not invalid, so a caller with a budget asks `is_decline()` first; the element bound is judged at the length, before the allocation, the index bound by `BeefIndex::held_bytes` (the bytes the index's collections asked for and hold, each growth, shrink and copy judged with its old and new room before it is made; the heap at most 1.25 times it and 24 KiB; a fold's growths judged as one, so a decline changes nothing and a cursor read back decides as the reader it came from) at each ask of a fold, before it is made; a budget set or tightened mid-reading is judged by what the reader holds at its next step; a decline is answered at every later call; the budget is absent from cursors; `BeefStream` keeps no index, so `index_bytes` bounds nothing there.
- The one-input door (#855, `src/transaction/spending.rs`): `SpendingTransaction::from_bytes` reads exactly one transaction by `Transaction::from_binary`'s reader, once, as the node's deserializer reads it since #874 (an output amount any 64-bit value; every other refusal `from_binary`'s error; in the default mode a transaction holding an amount of 2^53 or more refused by `verify_input` before the index, in `from_binary`'s words; under a word no amount check; the door the node's script check, never its transaction check), and `verify_input(index, locking_script, source_satoshis, &InputRules)` judges one input, the node's consensus-library shape; the one-shot `transaction::verify_input(lock, amount, tx, index, &rules)` takes the node's argument order. `InputRules` is the default mode (`reference_default()`, `reference_default_with(DefaultMode)` for the push-only, minimal and Chronicle-opcode overrides) or a typed word (`under(ScriptFlags)`, `check`ed when built; an unknown bit refused by `from_bits`; `under_with(word, NodeFigures)` with a node operator's stack-memory policy, block-path consensus figure and number-length policy, which the default mode never takes, by type); a word takes no override (by type: the overrides live on `DefaultMode`, a `compile_fail` doc test); `with_memory_limit`/`with_work_limit` are local budgets, the setters commute; every public `Spend` setter and `SpendParams` field has its counterpart there or a stated allowance (`tests/arch_door_says_what_spend_says_855.rs`). The answer is `InputVerified { work_spent }` (always counted, the work budget's unit, with or without a limit) or `InputRefusal::{Invalid, Declined, InputIndex, Transaction}`, a verdict never a decline. `judge_input` is the one construction of a `Spend` for an input outside `src/script/`: `Transaction::verify` and the streaming reader call it, their public errors unchanged (`tests/arch_one_input_core.rs`, `tests/verify_input_door.rs`).
- Sighash lives in the templates; `SigningContext::compute_sighash` signs the digest the node's `SignatureHash` dispatches to (`compute_sighash_dispatched_for_signing`, the interpreter's; the SINGLE sentinel `one` kept), its scriptCode the locking script unless `with_script_code` names another (`chronicle_unlocking_script_code` for a CHECKSIG in a post-Chronicle unlocking script; 0.7.0); `SighashCache` for midstate reuse; RFC 6979 via k256 (k256 0.14 signs a digest at or above n with the bytes `@bsv/sdk` 2.0.16 and go-sdk produce, derived with both on 2026-10-24; k256 0.13 did not, and the pin of that regime moved with #125).
- Auth: BRC-103 (the code's older comments say BRC-31: the same protocol under its earlier name); a certificateRequest's `requestedCertificates` preimage is re-serialised from the parsed object with `JSON.stringify`'s order, escapes and numbers (#426), and certificateResponse re-serializes its parsed array too (#400; numeric field/keyring names in JS order); this one body is ordered at the signing site, with serde_json's default unchanged; session nonces are the canonical 48-byte form since 0.3.6. #445 deliberately closes the Peer legacy 32-byte acceptance window at intake (history and migration in CHANGELOG.md); message nonces are 32 bytes. Since #1244 the standalone nonce helpers read the canonical 48-byte form alone too, and since #1288 its canonical base64 spelling alone, as the reference's `verifyNonce` does (`verifyNonce.ts:45-58`), and compare the tag in constant time.
- Overlay: request coalescing (`tokio::sync::watch`) and host reputation are this crate's additions over the reference (documented, not divergences: the wire is the reference's).
- Wallet faults and abort acceptance (#439): `WalletFaultFamily`, `WalletFault` and `AbortAcceptance`, carried by `Error::WalletFault` and `Error::AbortAccepted`, are this crate's additions over the reference (documented, not divergences). The reference has no fault family or acceptance record; its string stays byte for byte. `WalletError(String)` and all existing emissions stay unchanged, save `ProtoWallet`'s fourteen unsupported-call stubs, which answer `WalletRefusal` of class `NotImplemented` in the same words since #843 (its row in the divergence list). The abort record preserves the guard's reference class and full message, its presence affirming that an abort guard refused the abort (stored acceptance, the chain or another guard, `kind` naming which since #604); `reference`, optional `txid`, `status`, `accepting_word` and the typed `kind` (`AbortKind`, `#[non_exhaustive]`: `OnChain` for a transaction mined or known to the chain, the toolbox's `StorageProvider.ts:878` predicate; `AcceptedInStore`; `Other`, the default `new()` leaves; #604) let hosts select the recovery hint without parsing; the kind moves no display text and no class, and no wire byte but one: kind `OnChain` answered to abortAction is the reference's `aborted: false` frame, code 8 (#819). `Error::AbortAccepted` carries `Box<AbortAcceptance>` (a host constructs `Error::AbortAccepted(Box::new(AbortAcceptance::new(reference, class, message)))`), so `Error` stays at 56 bytes; on the BRC-100 binary wire an accepted abort travels as its class's code and words, byte for byte as the `WalletRefusal` of the same class and message (an on-chain one on abortAction as code 8, #819), and a `WalletFault` as the `WalletError` of the same message: the typed record never goes on the wire. `tests/wallet_fault_439.rs` pins text, type, clone and equality for each family and the acceptance guards; `tests/wallet_fault_wire_439.rs` pins the frames for every refusal class and the error's size; `tests/abort_kind_604.rs` pins the kind (the default `Other`, the text unchanged by kind, the frame too but for `OnChain` on abortAction (`tests/wallet_abort_on_chain_819.rs`), equality and size); the shapes are held by the compiler (#819 and its fold): each of the three enums (`WalletFaultFamily`, `AbortKind`, `WalletRefusalClass`) is defined inside `non_exhaustive_enum!` (`src/util/non_exhaustive.rs`), which writes from the definition a `compile_fail` match of one arm per variant and its compiling twin with a wildcard, so the block names every variant whatever is added and fails when the `#[non_exhaustive]` goes; each of the two structs (`WalletFault`, `AbortAcceptance`) carries a `compile_fail` functional update that names no field, which fails when the attribute goes whatever the fields are; `tests/wallet_fault_shapes_819.rs` fails to build when an enum's `Hash` or a struct's `Error` goes; `WalletRefusalClass::ALL` is held against the definition by an in-crate test; and `tests/arch_non_exhaustive_pins_819.rs` requires one of the two forms, or an entry in its list with the reason, of every `#[non_exhaustive]` type under `src/` (102 pinned since #843's structs change, the 25 structs it opened with them, `SigningContext` at `'static`, the macro reading its name as a type; 77 since #843d9, #749's `BeefLinkLimits`, #1070's `LookupQueryOptions`, the cursor's `TipProof` and #843d8b's two overlay configs among them; #843d9 opened 31 enums, 30 of them by a generated pin, a variant's explicit discriminant passed through for `WalletCall`; 47 since #843d8c, the eighteen configuration structs of #843's row 8c with them, 29 since #843d8b, the two overlay configs with them, 27 before it, 24 since #843d8a's fold, the three auth option records with them, a generic struct at one instantiation, `assert_no_drop!(Name<A>, path)`; 7 listed: `Error`, `SubstrateType` (three of its four variants under `cfg(feature = "http")`, the one entry added, by the decision recorded on #843d9), `Stop`, `Verdict`, `AsyncVerifyError`, `InputVerified`, `InputRefusal`, the seven pinned by name; and since #843d9 every `pub enum` under `src/` carries the attribute or is a row of `CLOSED_ENUMS` in `tests/arch_non_exhaustive_843d.rs`, 19 closed with the reason, four of them ruled by #843's wallet shapes change (both `Network`s, `overlay::Protocol`, `wallet::QueryMode`), and 1 held for #843's row 4; and no public type name is declared twice but a row of `KEPT` in `tests/arch_one_public_name_843.rs`, 2 on purpose and 3 leaving), each pinned struct followed by `assert_no_drop!(Name, <pin's path>)`, so an `impl Drop` for it, in any file the build compiles, fails the build while that macro keeps its one general arm (a `Drop` type's functional update fails without the attribute too; an arm for one type's name ahead of it passed that type until #819's fourth fold, which pins the macro file whole by a digest of its text and each `macro_rules!` of it to one arm), and both macros make the compiler hold that the pin's path names the type (E0308 otherwise; #819's third fold), two types of one name read only when each pin's path begins with its file's top-level module, and the macro's file holding no `cfg_attr` and no inner attribute; since the third fold the evidence that every block exists, ran and passed is the doc suite's own lines (CI's doc step writes its log and the next step requires each pinned type's `compile fail ... ok` line by name, a pinned struct's at its functional update's line, `tests/arch_ci_runs_every_test.rs` pinning the two steps through the next step's opening line and refusing `continue-on-error` in their job), and the macros' doc tests `include!` the file and apply them to sample types; since the fifth fold every path in those macros' bodies is absolute (`::core::ops::Drop`, `::core::marker::Sized`, `::core::concat!`, `::core::stringify!`, `::core::primitive::str`), so no `use` at a call site changes them, `mod util` and `mod non_exhaustive` are each declared once with no attribute (as `mod sealed {` is held, rule 14), and the Test Suite job and its two doc-log steps carry only the keys of exact lists; the bound, as its header writes it: These machines keep a pinned type's attribute, fields and doc from going stale unnoticed by an ordinary change: one made to the type, its fields, its attribute or its doc for a reason of its own. They are not a defence against a change built to defeat them (a pinned text edited together with its pin, a digest with its constant, a doc attribute written to hide or stand in for a block, a doc suite that is not run): such a change is visible in its diff and is a reviewer's matter.

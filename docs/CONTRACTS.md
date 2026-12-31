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
`verify`, which has no work bound. With a bound, the work an operation does is
charged before that work, in proportion to it: reached opcodes, the bytes fed
to a hash, the scriptCode a signature check reads, the stack slots an `OP_ROLL`
shifts, and the bytes an `OP_IFDUP` scans. A signature check is charged at least
the larger of a fixed floor — the fixed bytes of a BIP-143 preimage and the
input to its second hash — and the length of the scriptCode it reads, so a
digest that serialises little is still charged for the verification it runs and
the scriptCode it walks. Where a door proves a coin from before the chain's
Genesis height, both evaluations of the input run under the one input budget,
not the first alone. The interpreter reports `ScriptResource::Work`; transaction
and stream verifiers carry
`NotJudgedCause::WorkBudgetExceeded { input, budget, work_done }` on their
`NotJudged` class. A spend inside the budget retains its verdict, and the
default (no budget) charges nothing. So, under a configured budget, no reached
operation does work out of all proportion to its charge and no evaluation of an
input runs outside the budget. This bounds a count of operations and the bytes
they read; it is not a wall-clock or total computation bound, and it is not a
memory bound: a single allocation (`OP_CAT`, `OP_NUM2BIN`, a left shift) is
bounded by the element size and any configured memory budget, not by the work
budget. Each door names its policy value in its brief beside its memory budget.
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
through supplied headers and executes unproven inputs. An entry that names no
proof is judged as unmined, even beside a proven spender, in any wire order: carry its
own proof ([tests](../tests/beef_unproven_entry_proven_spender_1833.rs)). A transaction of the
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

When a bundle carries two BUMPs that both prove one txid at level 0 — a
transaction re-mined after a reorganisation, say — a reader that resolves a
proof BY TXID takes the LAST, the BUMP of the greatest written position:
`Beef::find_bump`/`find_bump_index` (`rposition`), the link door (`from_beef`,
`from_atomic_beef`, `find_atomic_transaction`), the in-memory
`Transaction::verify` (the path the link door attaches) and the streaming
verifier's proven-source coin height all take that one, as the TypeScript SDK's
`findBump` does (`ts-stack@4d0ea63c8` `Beef.ts:570-586`). A reader that honours
an entry's OWN written BUMP index does not pick: `to_binary_atomic` writes the
index the entry names, and the streaming verifier reads a proven entry's own
maturity height from the index it claims.

The by-txid pick differs between the two SDKs — the TypeScript SDK's `findBump`
takes the last, go-sdk's `FindBump`/`FindBumpByHash` the first (`go-sdk@2ca481c`
`transaction/beef.go:620-630`) — and their proof-attachment doors differ too:
the TypeScript SDK's `findAtomicTransaction` resolves by txid through `findBump`
and ignores any written index (`Beef.ts:649-668`), as this crate's link door
does, while go-sdk's `FindAtomicTransactionByHash` honours a written index and
otherwise takes the first (`transaction/beef.go:703-711`). Both honour a written
index where one is written or validated (the TypeScript SDK's `toBinaryAtomic`,
`#mergeBumpEntry` and `#tryToValidateBumpIndex`, `Beef.ts:448-474`, `:774-784`,
`:1329-1340`), as this crate's `to_binary_atomic` and `matured` do;
`docs/DIVERGENCES.md` carries the full row.

The merge keeps both BUMPs when their height or root differs, as the reference's
`mergeBump` does (`ts-stack@4d0ea63c8` `Beef.ts:687-808`); so after a
reorganisation it is the caller's duty, before it
stores or hands on a bundle, to re-point each proven entry at the valid path
with `set_bump_index` and drop the superseded BUMP with `retain_bumps` (which
re-points every entry whose BUMP moved or was dropped). `link_proof`/`link_proofs`
index only an entry that names none and leave an already-indexed one as it is;
`trim_known_proven` drops a BUMP only when it trims an ancestor. Un-flagging a
superseded leaf does not stop any reader: `find_bump` and the root check read
every level-0 hash whether it is flagged a txid or left a sibling hash.

Every whole-body reader — the streaming verifier, `Beef::verify_valid` and
`verify_structure` — checks each BUMP's root against the supplied headers, so a
bundle still carrying a stale BUMP whose root the headers do not carry is refused
`RootNotCarried` whichever path the coin height reads.

What the reader itself holds is bounded only when the caller says so (#91):
`with_stream_memory_budget(StreamMemoryBudget)` on `StreamVerifier`,
`AsyncStreamVerifier` and `BeefStream`. What it bounds, in three parts, as the
rustdoc of `StreamMemoryBudget` states it:

1. `element_bytes` bounds the element the reader holds while it reads it.
2. `index_bytes` bounds the bytes the index's own collections have asked for
   and still hold (`BeefIndex::held_bytes`), judged before every growth; a
   refusal is a typed decline that names the element. Between two public
   calls those collections hold at most 1.25 times that figure and 24 KiB.
3. The memory of a spend check while it runs is not the index's: the scripts
   handed to a check are parsed and written by the interpreter and the sighash
   writer, bounded by the interpreter's own budgets (`set_memory_limit`; with
   no limit set, 32,000,000 bytes, the chunk headers among them), and gone when
   the step returns. While judging a spend under a memory budget of `B` bytes,
   the interpreter and every transaction-verification door hold at most
   `3 * B + 2 * S + 17 * T + 160 KiB` of heap on 64-bit targets (at most
   `11 * T` on `wasm32`), where `S` is the bytes of script and `T` the bytes of
   the transaction(s) handed in: at most three times the budget, two bytes of
   heap per byte of script (0 per chunk beyond the budget), and a fixed 160 KiB
   constant, with no refusal added for any input's size
   ([tests/script_memory_peak_bound.rs](../tests/script_memory_peak_bound.rs)).
   The bound is on what this crate allocates between a call that runs the
   interpreter and its return, whichever public call that is; memory the caller
   already holds when it calls is the caller's and is not counted.
   On a script-dominated payload the script is the transaction, so the `2 * S`
   term covers it; the `17 * T` term is reached only by a transaction that is
   almost all structure — many minimal 9-byte empty outputs, where one parsed
   `TransactionOutput` (120 bytes on 64-bit) is held per 9 wire bytes (13.33
   bytes of heap per byte of transaction, within the 17 ceiling) — and never by
   any script. No door rebuilds a sighash preimage as a second copy
   of the outputs it hashes: the preimage is read from the transaction's fields by
   reference.
   With them stand the two lists of the walk over an unproven coin's ancestors,
   made under chain parameters where the index keeps no floor (a cursor no
   straight reading writes): each at most one place for each parent the index's
   entries name, and one more. The lists that find the floors again belong to
   the reading of a cursor's bytes, before any budget is set, and are gone when
   it returns.

A caller sizing a small heap adds the three: the index's bound alone does not
bound a spend check's peak. Both bounds default to `None`, so no valid BEEF is
refused for its size by default. Past a bound the reader stops with
`ReaderDecline { offset, element, bound, limit, needed }`, carried as
`Verdict::ReaderDeclined`, `Stop::ReaderDeclined` and
`StreamError::ReaderDeclined`: a decline, never `Invalid` and never `Valid`.
So `is_valid()` false is not "invalid": a caller that sets a budget asks
`Verdict::is_decline()` before anything else. The script's resource limit is a decline too,
but carried inside a spend's refusal (`SpendRefusal::Resource`) because it
belongs to one input; the reader's decline has no spend to carry it, so it is
an arm of its own.

A budget set or tightened on a reader that holds something (after `resume`,
between two steps, inside an element, after a verdict) is judged at the next
call, before anything more is read. A declined call changes nothing: the
cursor's bytes stand as they stood before it, and every later call answers the
same decline (`BeefStream::next_element` keeps answering it, never `Ok(None)`;
as an iterator the stream yields it once and then ends). The budget is absent
from a cursor: set it again after `resume`. A cursor taken after a decline,
resumed with no budget, reads on; under the same budget it declines again at
the same offset with the same kind and figure, and under a tighter one it may
decline sooner. A cursor read back from its bytes and resumed under the same
budget decides as the reader it was written from, whatever budgets that reader
was stepped under before. A verdict is kept: a budget tightened after it below
what the answer's copy of the roots needs beside the index is answered by the
decline, and nothing sized by the input is made.
[tests/beef_stream_memory_bound_91.rs](../tests/beef_stream_memory_bound_91.rs)
pins the element bound and
[tests/beef_stream_index_bound_91.rs](../tests/beef_stream_index_bound_91.rs)
and [tests/beef_stream_door_shapes_91.rs](../tests/beef_stream_door_shapes_91.rs)
the index's, and
[tests/beef_stream_index_sweep_91.rs](../tests/beef_stream_index_sweep_91.rs)
holds the reader's heap to the figure at the return of every public call.

Script defaults follow SDK evaluation mode; callers modelling node validation
select explicit `ScriptFlags` and interpret resource limits separately from
validity. `Transaction::verify` keeps the two apart: an invalid script is
`TransactionError`, an input whose evaluation stopped at a memory budget is
`Error::ScriptEvaluationDeclined`. Work exhaustion through a budgeted verifier
is `Error::TransactionNotJudged`. Its third parameter is that budget: `None` is
32,000,000 bytes, `Some(usize::MAX)` no budget, and `Some(n)` is `n` bytes, the
figure a door judging untrusted transactions on a memory-tight host passes.
`SpendParams::memory_limit: None` is the same 32,000,000 bytes, in every mode.
It is one budget: the elements of both stacks (each its size and 32 bytes), the
chunk headers both scripts materialise at `Spend` construction (one
`ScriptChunk` per opcode), the element arriving, and a step's operands and
working memory count together, and what would pass the figure is refused before
it is allocated with a `ScriptResource` decline. Under a word the node's own
count and verdicts stand beside it. The `Script`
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

The streaming reader holds an unproven transaction to the node's mining checks
it can judge from the transaction's bytes and a chain tip, and to those alone:
an unproven coinbase, a null outpoint, a repeated input, an output value or
running total outside the money range, an input total outside it, a
P2SH-shaped output after Genesis, an immature coinbase spend, an immature spend
of a coin a proven in-bundle confiscation transaction made, a time-locked
transaction that is not final for the next block, and the confiscation form.
The P2SH output rule reads the next block's height even when every proven
ancestor of the transaction lies below the Genesis height. A transaction mined
below that height is presented with its proof.

A confiscation transaction — one whose first locking script begins with the
bytes `00 6a 04 63 66 74 78` (bitcoin-sv v1.2.3 `src/frozentxo_db.cpp:614-636`,
the head of `CheckTxInputs` at `src/validation.cpp:2562-2587`) — the node takes
only when it is on its confiscation whitelist. No library holds that list, so
the reader declines such a transaction (`NotJudgedCause::Confiscation`, a
decline, never an invalid verdict: a node that holds the list may take it)
rather than guess, with a tip or without one. Where an unproven confiscation
transaction in the same bundle makes a coin a later transaction spends, that
maker is itself declined when it is read, so the one decline answers for the
maturity its form would carry. Where the maker is proven in the bundle, its
coins carry the node's confiscation maturity — 1,000 blocks, as a coinbase's
carry 100 (bitcoin-sv v1.2.3 `src/consensus/consensus.h`) — read from the
maker's BUMP height and the tip: a spend of one before it matures is a
transaction verdict on the bytes and the tip (`SpendRefusal::PrematureConfiscation`,
the node's `bad-txns-premature-spend-of-confiscation`, REJECT_INVALID), judged
on the one reader call exactly as a premature coinbase spend is, and
unverifiable (a decline) when no tip is supplied.

A bundle that spends one non-coinbase coin by two inputs is refused by the
streaming reader, whatever proof its entries carry: the coin is consumed by the
first spender and gone for the second (`SpendRefusal::OutputNotAvailable`, the
node's `bad-txns-inputs-missingorspent`), whether its maker is a raw entry of
the bundle, an entry carried as a txid alone, or external to the bundle, and
whether the spenders are proven or unproven; a coin a parent carried as a txid
alone lends no output to spend at all (`SpendRefusal::ParentIsTxidOnly`); an
input that names no element of the bundle, or that reaches past a parent's
outputs, or whose parent is an unproven txid-only stub, is refused per spender
before any cross-transaction question, so no such bundle is read as valid. A
coinbase names no prior coin, and a repeated copy of one transaction is read
once. A resumed reading carries the coins the folded entries have spent on its
cursor, and the cursor reader refuses a spent set its writer never writes. The
default `Transaction::verify` and `Beef::verify_valid` apply none of the node's
mining checks and do not refuse a bundle that spends one non-coinbase coin by
two inputs; a caller that acts on either door's answer before a node's word
keeps that cross-transaction check itself (or judges the bundle through a
streaming reader).

Each byte refusal names its offset and kind, and each decline its cause; a
decline is never read as an invalid verdict. A finality verdict needs a tip:
`Headers::mining_tip` and the async `ChainTracker::mining_tip` supply a
`ChainTip`, and without one the reader declines the transaction as unverifiable
instead of guessing; the confiscation decline needs no tip.

Some of the node's checks turn on the node's own state, which no BEEF and no
tip carry, and the reader does not guess them. Whether a confiscation
transaction is on the node's whitelist, whether a spent coin is frozen
(`bad-txns-inputs-frozen`), and whether a coin made by a confiscation
transaction that is not in the bundle has reached its confiscation maturity
(`bad-txns-premature-spend-of-confiscation`, where that maker is proven
elsewhere) are facts of the node's state. A caller that holds them judges a
transaction's coins through `check_inputs` beside the reader: it refuses a
confiscation transaction as not judged (`CoinsRefusal::ConfiscationNotJudged`)
and reads the rest of a coin's facts from the caller.

The new decline extends a public exhaustive enum through `non_exhaustive_enum!`,
which names it; [CHANGELOG.md](../CHANGELOG.md) carries the migration
notes and cites the node's rules through the pins of a separate repository,
bsv-script-lean ([Calhooon/bsv-script-lean](https://github.com/Calhooon/bsv-script-lean)), which measures this crate against
its specification of the node; the CI job that runs it is the one the
README's first screen names.

## The contracts in short

The short form of every contract above and of the rest, as the root guide once carried it.

- `Spend` = the TS default evaluation mode without a word (strict for version ≤ 1: MINIMALDATA, LOW_S, CLEANSTACK, NULLDUMMY; relaxed for version ≥ 2; no NULLFAIL), push-only unlocking scripts at a version of 1 or below alone, as the TS default (`#shouldEnforceSigPushOnly()` is `!#isRelaxed()`, `Spend.ts:319-321,365-369`, the version read unsigned as the reference's `readUInt32LE` number; the node under Chronicle relaxes the same rule above version 1 of its `int32_t` (`interpreter.cpp:34-44,2321-2334` at v1.2.2), so at 2^31 and above the default mode is relaxed where the node keeps the rule, and this crate under a word keeps it too; this crate required it at every version until #816, decided 2026-11-09 23:5xZ; `set_require_push_only(true)` gives the older refusal), or, with `set_flags`, the NODE's word: `ScriptFlags::block(era)` (consensus) / `ScriptFlags::standard(era)` (mempool policy), every rule at bitcoin-sv v1.2.2's site under its version gate (`src/script/flags.rs` carries the table and the citations; the reference clone is `~/bsv/bitcoin-sv` at `v1.2.2`, `879fc8b`). A consensus oracle selects the block word. Post-Genesis opcodes, plus the ten Chronicle ones at every version in the default mode, with four independent rules (#397, #429, its acceptance turned over): the opcode gate always on, no number-length bound (the V8 read bound below still applies), a signature without `SIGHASH_FORKID` refused at every version, without a word as under one, in the flag words' words, `The signature must use SIGHASH_FORKID.` (the reference's default since `ts-stack@21972f250`, `Spend.ts:604-614` at `ts-stack@9bb8cd069`: after the hash type, before low S; a `0x01` signature verified over the original digest from 0.9.0 to 0.9.13), and `SIGHASH_CHRONICLE` legal only at version > 1 (refused at version 1 in the DER wrapper's words, `The signature format is invalid.`, the reference's until `ts-stack@21972f250`; since then the reference rethrows its gate's own words, `The signature hash type is invalid before Chronicle.` (`Spend.ts:595-601`, rethrown at `:640-641` at `ts-stack@9bb8cd069`); at version 1 the undefined hash type and high-S refusals keep the same wrapper, where the reference now gives `The signature hash type is invalid.` and `The signature must have a low S value.` (`:592-594,636-638`), the verdicts the same, a stated row of `docs/DIVERGENCES.md`; hash type checked before low-S, #417; under a word the node's low-S-before-hash-type order and words stay unchanged; so `Transaction::verify` and the streaming reader refuse a version-1 transaction carrying one, as the reference's `Transaction.verify` does; `verify_valid` runs no script; DER is always enforced without a word, and this crate refuses a DER-off empty word before execution because it lacks SIGHASH_FORKID and GENESIS, where the node and the reference accept it, #417); under a word `UTXO_AFTER_CHRONICLE` selects the opcode and number-length gates and `CHRONICLE` the hash-type gate (`set_utxo_after_chronicle` overrides those two alone); an undefined opcode executed and a truncated push reached are failures in every mode, and a second `OP_ELSE` for one `OP_IF` is refused in every mode but for a coin from before Genesis, which may hold any number — the coin's era, by a word without `UTXO_AFTER_GENESIS` or at the default doors that prove the coin's height, `Spend` without a word and `verify_input` taking a coin as after Genesis (the node's `utxo_after_genesis` gate, `interpreter.cpp:827-830`, `:411`); a FORKID signature's push stays in the scriptCode (0.3.27, bsv-rs#12); the public key encoding check reads a key's length and prefix alone in every mode, as the node's `IsCompressedOrUncompressedPubKey` does (`interpreter.cpp:132-152,312-327` at v1.2.3), the point the signature check's: a key off the curve or with a coordinate at or past p passes it and fails the signature check, never a refusal, so `<key> OP_CHECKSIG OP_NOT` is valid as at the node (#660; the reading one switch, `src/script/spend/key_point.rs`). The combined-script CHECKSIG subscript, built from the bytes as the node builds it in every mode (#654, `src/script/spend/script_code.rs`: the executing script's bytes from the last executed codeseparator to its end, then inside the unlocking script the locking script's bytes, under a word carrying `CHRONICLE` and in the default mode at every version, then `FindAndDelete` of each non-FORKID signature's push by the node's byte walk; never through the chunk serializer, which stops at a data-carrying `OP_RETURN` as the reference's writer does); `memory_limit: None` 32,000,000 bytes in every mode (GHSA-752g-c73c-cpq3), `Some(usize::MAX)` no budget, else the caller's `Some(n)`, one budget over both stacks (32 bytes beside each element), the chunk headers, the element arriving and a step's operands and working memory together, an allocation the allocator refuses a decline, never an abort, the 1 GiB element bound at a push, `OP_CAT`, `OP_NUM2BIN` and `OP_LSHIFTNUM`, and at an arithmetic result a decline judged from the operands' bytes before the arithmetic, the step's peak charged against that budget beside its operands and then asked of the allocator at the outset in every mode (#374, #1520: 5 times the operands' bytes for `OP_MUL` and, for `OP_DIV` and `OP_MOD`, 6 on 64-bit pointers and 12 on 32-bit ones, 2 for the rest, a number's read and the numeric shifts the same; a step that can reach the transform takes it only where the budget holds its whole charge, 7 times a product's operands or a divide's own multiple, and the transform's tables beside them, and where the allocator refuses that whole room the rungs' smaller room is asked in its place; on those rungs a step takes, roughly measured, about 1.0 to 1.6 times the earlier engine's time for a divide and 1.0 to 2.2 times for a multiply at the same operands from 64 KiB to 16 MiB (wall time on a shared host: rough), growing about as n to the 1.6, a quadratic term entering a divide from a divisor of about 2.25 MiB (`DIV_DEPTH_LIMIT`; by count about 1 percent of its time at 16 MiB), and with no limit the transform is faster than the earlier engine), a caller's figure bounding a step's transient as it bounds storage, in every mode (#1244); in the default mode an operand whose magnitude passes 536,870,888 bits (a minimal encoding past 67,108,862 bytes) is invalid at its read in the reference's words, `Invalid string length`, a verdict (V8's longest string at the reference's pin, not a BRC rule; the node's number length after Chronicle is 32,000,000 bytes, so the reference reads numbers the node refuses and the default mode follows it; decided 2026-10-27, `src/script/spend/reference_read.rs`), and so is a result past the figure at its push where the reference builds it through `toString(2)` (`OP_ADD`, `OP_SUB`, `OP_1ADD`, `OP_1SUB`, `BigNumber.ts:771-781`; `OP_LSHIFTNUM`, `Spend.ts:1066`; there an uncaught `RangeError` out of its `verify`, here a verdict in its words after a caller's budget's decline, decided 2026-10-27 21:5xZ; `OP_MUL`'s and `OP_2MUL`'s pushed, as `mul` writes no string), and a left shift's result past 2^30 bits in the words of V8's `BigInt` cap, `Maximum BigInt size exceeded`, the shift thrown before its string, and a shift count above `INT_MAX` refused before the value is read in the reference's words, `OP_LSHIFTNUM shift count exceeds INT_MAX.` (`Spend.ts:1058-1060`, `1084-1086`; #383), a verdict never a decline; `Transaction::verify` takes the caller's budget as its third parameter, `None` the default, and the streaming reader the same budget per input (`StreamVerifier::set_memory_limit` beside `set_work_limit`, local configuration absent from the cursor, a decline `SpendRefusal::Resource` naming the transaction and the input; its own bound per element the charter's, not a cap on a script; #373); under a word the node's count beside it (both stacks, 32 bytes per element, the mempool path's policy, 100 MB by default, a verdict, `OP_NUM2BIN`'s size bounded by `INT32_MAX`; 0.3.30, bsv-rs#30); on the block path a node's budget is its operator's mandatory `-maxstackmemoryusageconsensus` (0 = `INT64_MAX`), no constant: `Spend::set_stack_memory_consensus` is that node's verdict (#38), `memory_limit: Some(X)` only a decline above `X`, `Some(usize::MAX)` a node run with 0; `ScriptResourceLimit` as its own error class, a decline an embedder never reads as invalid, `Transaction::verify` included (`Error::ScriptEvaluationDeclined`, #38); every refusal of the budget before the allocation it would need. The script-to-chunks materialisation (one `ScriptChunk` per opcode, several times an opcode's byte) is under the same budget: at `Spend` construction (so `Transaction::verify` and the streaming reader) the chunk-HEADER memory of both scripts is charged together, declined before it allocates with a `ScriptResource::ElementSize` limit naming that budget and the headers charged when it was crossed; at the primary template and token decoders (`PushDrop::decode`, `decode_before`, so the overlay, kvstore, registry and storage answer-token doors and the key-bound identity token) a 32 MB default chunk ceiling, removable per call, declines with `Error::ScriptResourceLimit`, and so do the contacts manager's and the local key-value store's reads of a token's chunks. The push data (a `try_reserve`d copy no larger than the input the caller already bounds) is uncharged, so a many-opcode script's chunk-header memory is bounded by the budget; the infallible `chunks`, `len`, `is_empty` and `to_asm` accessors, `Script::is_push_only` and every mutating door take no ceiling and read the whole script, as before; a bounded read never answers a shorter list, leaves no partial cache and answers a script's held chunks as held (a script built by hand as built); the verify path's push-only gate judges the unlocking script by the chunks materialised under the budget in force, not that accessor, so a caller that sets nothing reads every push-only script the reference's `Spend` reads and a caller's set budget declines before the allocation. Consensus and policy are different things and this crate says which is which: a rule that is policy is never enforced under the block word. Every live wallet, topic or tracker door uses `ChainParams::word_for_input(Word::Standard, ...)` via the additive chain-parameter verifier (#520): the public typed resolver owns the no-tip rule (the latest era the parameters know; an activation held back only for a named spend height that has not reached it; the streaming readers name it from the tip's height + 1, or, with no tip, from the caller's `with_spend_height`, which a tip overrides and which answers no finality or maturity check, #1720), combines spend-era transaction flags with the source coin's verified BUMP-era bits (the spend era when unproven), and accepts `Word::Block` for a mined spend; `input_script_flags` retains its API and shares the private composition; a spend from before Genesis is not judged, a coin from before it has a word of its own (#1850), and the SDK default remains parity mode (#440, decisions of 2026-10-28 16:5xZ/22:0xZ and 2026-10-29 10:5xZ/16:0xZ); under supplied `ChainParams` an unproven source coin's input is judged under every protocol era its proven-floor interval touches (the highest proven ancestor height below the coin, else `ChainParams::genesis_height`), taken only when every era agrees it spends, `NotJudgedCause::CoinEraUnsettled` when they disagree, never a take, charging the sum of the era runs (#1793). The input core every default-mode door shares (`src/transaction/spending.rs`'s `judge_input`) adds the node's pay-to-script-hash step for a coin locked by exactly `a9 14 <20 bytes> 87` once the scripts succeed (bitcoin-sv v1.2.2 `interpreter.cpp:2380-2420`; the shape stands for a pre-Genesis coin, as the node refuses creating one after Genesis): the last push run as a script on the other pushes, with the caller's overrides of the default mode, push-only at every version, the Chronicle opcodes off, its work charged to the input's budget (`src/script/p2sh_redeem.rs`, GHSA-fr33-7jw7-mwwh); the redeem script judged by the default mode's post-Genesis rules; `Spend` without a word never runs it, and a word that carries `UTXO_AFTER_GENESIS` takes none. The default-mode doors that prove a coin's height (the whole-transaction verifier and its budgeted forms, the streaming reader) judge a coin they prove below the chain's Genesis height (the tip's `ChainTip::genesis_height`, mainnet's 620,538 without a tip) a second time, once the input core finds the input valid, by the rules of a coin created before Genesis, the step included: the input core's first evaluation judges the Genesis-gated conditional by the coin's era (a second `OP_ELSE` for one `OP_IF` allowed) and the second evaluation adds the other rules of a coin created before Genesis, valid only when both are, no work charged (`src/script/spend/pre_genesis.rs`, every pre-Genesis site of bitcoin-sv v1.2.3 `interpreter.cpp` in its table; GHSA-h4m7-c6p8-725m); the one-input door and `Spend` alone, given no height, judge every coin by the post-Genesis rules. A word without `UTXO_AFTER_GENESIS` is the word of a coin from before Genesis (#1850; the spend's word less `UTXO_AFTER_GENESIS` and `UTXO_AFTER_CHRONICLE`, `policy.h:225-243` at v1.2.3), given by chain parameters and taken by `Spend::set_flags` and `InputRules::under`: one evaluation by the word's rules and the same table, the redeem step inside it at `Spend::validate` and `verify_input` alike (`SpendRun::redeem_step`), the clean stack judged after the step, each lock-time opcode enforced when its flag is set, numbers of at most 4 bytes, and neither stack memory figure of a node's (`configscriptpolicy.cpp:139-147`).
- A coin from before Genesis left not judged (#1910): `ChainParams::with_pre_genesis_coins_not_judged(true)`, off by default and an addition of this crate over the reference SDKs, holds wherever these chain parameters decide a coin's word. For a coin proven below the Genesis height `ChainParams::word_for_input` answers `NotJudgedCause::PreGenesisCoin { height, genesis_height }`, `input_script_flags` refuses it in that cause's words (`ScriptFlagsError::NotApplicable`), and the streaming readers, `Transaction::verify_with_chain_params` and its budgeted forms, and `judge_against_coins` leave it not judged. An unproven coin is unchanged, judged from the Genesis height on whatever its ancestors' heights (an unproven transaction that itself spends a coin proven below Genesis is not judged at that input). The caller still owes its own answer to a coin not judged, which is neither valid nor invalid, and its own height test at a door given no chain parameters: the default mode, `verify_input` and a `Spend` whose word it builds.
- Where the streaming readers and the in-memory path differ under that setting (#1910; `tests/pre_genesis_coins_not_judged_1910.rs` holds both answers for each shape, and compares the two over generated bundles, where no other difference is met). The streaming readers judge every raw entry that names no BUMP index, parents before children, and ask the BUMPs' roots and a transaction's other rules before its coins' words; the in-memory path starts at the subject, goes from child to parent, stops at a transaction a BUMP proves and asks fewer rules, a BUMP's root only when it reaches the transaction it proves. So:
  - The stream does not judge and the in-memory path answers valid, where the spend of the old coin is one the in-memory path does not reach, and the payment does not rest on it: the spender has no index and is a leaf of a BUMP (a parent, or the subject itself), stands behind a proven entry, or is no ancestor of the subject.
  - The stream refuses or declines for another reason and the in-memory path does not judge: a parent of the spender fails its script or creates value; the spender fails one of the node's mining checks above (a P2SH output, not final, the confiscation form, a coinbase's or a confiscation's coin not mature or read with no tip) or spends a coin an earlier entry spent; the bundle lacks a parent, holds an entry outside the named subject's ancestry, or has a BUMP whose root the headers do not carry (the height the in-memory path then names is one it has not checked).
  - The stream does not judge a parent and the in-memory path refuses its child first: the child fails its script, creates value or lacks a parent.
  - Neither judges, and each names the spend it meets first: the stream the parent's, the in-memory path the child's.
  - A parent the bundle writes both by its txid alone and in full, the setting off or on: the stream judges a spend by what it has read once the parent's first entry is in, the in-memory path by the parent's last entry, and the path that then has the txid alone refuses the spend where the other judges it or leaves it not judged. A parent written by its txid alone gives neither path an output, and both refuse its spend.
  - No old coin is met, and the two differ as they do with the setting off: the stream refuses or declines a transaction by a check the in-memory path does not ask, or one the in-memory path does not reach, and the in-memory path answers valid.
  - The era of an unproven coin, which stands apart with the setting off too: a stream told no subject reads it from the Genesis height on, the in-memory path from its highest proven ancestor.
- BEEF: linear linking (one full link per distinct parent, stubs after), `verify` by txid (proven: tracker, not descended; unproven: every input script executed, outputs ≤ inputs), cycles terminate, the merkle path reattached on `from_beef`; a transaction of the 64-byte length that collides with a merkle inner node (CVE-2017-12842) is never taken as proven by its path: its claimed proof is refused when it does not carry the txid at its lowest level (`TxidNotInBump`/`BumpIndexNamesNoBump`, whatever the length, at every proof door through the shared `proof_ambiguity::classify_proof_claim`), and when it does carry it the entry is judged as an unproven transaction (its path unused); the predicate for "proven" is `BeefTx::proof_vouches` (the one word every door and a caller read), the public proof words of a set-aside entry (`has_proof`, `bump_index`, `Beef::find_bump`, the decoder's `Element::Tx { bump_index }`) answer as for an entry with no proof; the BEEF link door (`from_beef`, `from_atomic_beef`, `find_atomic_transaction` and their siblings) attaches no path to such an entry and links its inputs as an unproven entry's, so after linking `Transaction::merkle_path` is `Some` only where the proof vouches and the proven source is linked (a hand-built path a caller sets is left for the readers to set aside); and `BeefTx::bump_index_as_written` is the index the writers write, so a round trip of a bundle's bytes is identical; every writer's walk that drops a proven entry's ancestry (`Beef::to_binary_atomic`, `trim_known_proven`, `merge_transaction`, `Transaction::to_beef`, `to_beef_v1`, `to_atomic_beef`) asks the same rule and keeps a set-aside entry's sources; valid whatever its order on the wire (#240): the whole path sorts before judging, the stream defers a child by its index entry until its parent, under no bound, and folds a released one per step under the caller's budget; whether BRC-62's order is normative is upstream as BRCs #359. The writers (`to_binary`, `to_hex`, `to_writer`, `BeefTx::to_writer`, the atomic closure) return `Result` and refuse, before any byte, only a state they cannot write faithfully (#817, `beef_writable.rs`): a txid-only entry outside V2 and a non-hex txid or BUMP hash in the reference's words, a version word other than V1 or V2 in its reader's, a txid-only txid of other than 64 hex digits and a raw entry that is not one transaction in this crate's (stated rows), a BUMP in `MerklePath`'s; every other state written as the reference writes it; `merge_beef` returns `Result`, the verdict of the reference's snapshot (the source written and read back strictly, the target untouched on `Err`); `merge_raw_tx` and `BeefTx::from_raw_tx` refuse bytes that are not exactly one transaction (`beef_raw_frame.rs`, the reference scan's words).
- Work budgets are local policy, never consensus (#378, #519): `WorkBudget { per_input, per_transaction }` (`Option<u64>` each, `None` unbounded) on `Transaction::verify_with_work_budgets` and the streams' `with_work_budget` / `with_transaction_work_budget`; an input's charge is added after it runs, in verification order, and a total above the bound is `NotJudgedCause::TransactionWorkBudgetExceeded { input, limit, total }` at the crossing input, a per-input refusal keeping its own cause; `per_stream` (#1724) bounds the total across every unproven transaction of one verification, `NotJudgedCause::StreamWorkBudgetExceeded { input, limit, total }`, read by `stream_work_spent()`; the limits are absent from cursors, the charged totals are not (BSC5; the stream's behind bit 1 of BSC6's work presence byte).
- The streaming readers' memory budget is local policy, off by default (#91): `StreamMemoryBudget { element_bytes, index_bytes }` (`Option<u64>` each, `None` bounds nothing) on `StreamVerifier`, `AsyncStreamVerifier` and `BeefStream` by `with_stream_memory_budget`; `element_bytes` bounds the element the reader holds while it reads it; `index_bytes` bounds `BeefIndex::held_bytes`, the bytes the index's own collections asked for and hold, judged before every growth, which between two public calls hold at most 1.25 times it and 24 KiB; a spend check's own memory is the interpreter's (`set_memory_limit`, 32,000,000 bytes where none is set), gone when the step returns, so a caller sizing a small heap adds the three; past a bound the one decline is `ReaderDecline { offset, element, bound, limit, needed }` (`Verdict::ReaderDeclined`, `Stop::ReaderDeclined`, `StreamError::ReaderDeclined`), never invalid and never valid, so a caller with a budget asks `is_decline()` before anything else; a declined call changes no cursor byte and is answered at every later call; a budget set later is judged at the next call; the budget is absent from cursors; `BeefStream` keeps no index, so `index_bytes` bounds nothing there.
- A wire reader's pre-allocation is a hint, never a limit: the public `primitives::bounded_capacity(count, remaining, min_elem_bytes)` returns a count bounded by the bytes left alone (`min(count, remaining / min_elem_bytes)`). That count is not a reservation size: `Vec::<T>::with_capacity(n)` reserves `n * size_of::<T>()` bytes at once, which is larger than the count whenever `size_of::<T>()` exceeds `min_elem_bytes`. So a caller that sizes a `Vec::<T>::with_capacity` or a map's `with_capacity_and_hasher` from `bounded_capacity`'s count must cap it so the reserved bytes stay within a modest fixed budget and grow the collection as elements are read; capping the reserved bytes by one mebibyte holds the reservation to that budget on every target width while refusing no input. This crate's own readers reserve through private helpers that apply that cap, so a reservation stays on the order of a fixed budget whatever the declared count, and a larger honest collection is not refused for its size — it grows past the hint as the real elements arrive; `tests/arch_prealloc_bounded_by_element_1768.rs` holds that every reader under `src/` routes through one of those helpers. The budget is a hint, so no verdict, error text or wire byte turns on it.
- The one-input door (#855, `src/transaction/spending.rs`): `SpendingTransaction::from_bytes` reads exactly one transaction by `Transaction::from_binary`'s reader, once, as the node's deserializer reads it since #874 (an output amount any 64-bit value; every other refusal `from_binary`'s error; in the default mode a transaction holding an amount of 2^53 or more refused by `verify_input` before the index, in `from_binary`'s words; under a word no amount check; the door the node's script check, never its transaction check), and `verify_input(index, locking_script, source_satoshis, &InputRules)` judges one input, the node's consensus-library shape; the one-shot `transaction::verify_input(lock, amount, tx, index, &rules)` takes the node's argument order. `InputRules` is the default mode (`reference_default()`, `reference_default_with(DefaultMode)` for the push-only, minimal and Chronicle-opcode overrides) or a typed word (`under(ScriptFlags)`, `check`ed when built; an unknown bit refused by `from_bits`; `under_with(word, NodeFigures)` with a node operator's stack-memory policy, block-path consensus figure and number-length policy, which the default mode never takes, by type); a word takes no override (by type: the overrides live on `DefaultMode`, a `compile_fail` doc test); `with_memory_limit`/`with_work_limit` are local budgets, the setters commute; every public `Spend` setter and `SpendParams` field has its counterpart there or a stated allowance. The answer is `InputVerified { work_spent }` (always counted, the work budget's unit, with or without a limit) or `InputRefusal::{Invalid, Declined, InputIndex, Transaction}`, a verdict never a decline. `judge_input` is the one construction of a `Spend` for an input outside `src/script/`: `Transaction::verify` and the streaming reader call it, their public errors unchanged (`tests/arch_one_input_core.rs`, `tests/verify_input_door.rs`).
- Sighash lives in the templates; `SigningContext::compute_sighash` signs the digest the node's `SignatureHash` dispatches to (`compute_sighash_dispatched_for_signing`, the interpreter's; the SINGLE sentinel `one` kept), its scriptCode the locking script unless `with_script_code` names another (`chronicle_unlocking_script_code` for a CHECKSIG in a post-Chronicle unlocking script; 0.7.0); `SighashCache` for midstate reuse; RFC 6979 via k256 (k256 0.14 signs a digest at or above n with the bytes `@bsv/sdk` 2.0.16 and go-sdk produce, derived with both on 2026-10-24; k256 0.13 did not, and the pin of that regime moved with #125).
- Auth: BRC-103 (the code's older comments say BRC-31: the same protocol under its earlier name); a certificateRequest's `requestedCertificates` preimage is re-serialised from the parsed object with `JSON.stringify`'s order, escapes and numbers (#426), and certificateResponse re-serializes its parsed array too (#400; numeric field/keyring names in JS order); this one body is ordered at the signing site, with serde_json's default unchanged; session nonces are the canonical 48-byte form since 0.3.6. #445 deliberately closes the Peer legacy 32-byte acceptance window at intake (history and migration in CHANGELOG.md); message nonces are 32 bytes. Since #1244 the standalone nonce helpers read the canonical 48-byte form alone too, and since #1288 its canonical base64 spelling alone, as the reference's `verifyNonce` does (`verifyNonce.ts:45-58`), and compare the tag in constant time.
- Overlay: request coalescing (`tokio::sync::watch`) and host reputation are this crate's additions over the reference (documented, not divergences: the wire is the reference's).
- Wallet faults and abort acceptance (#439): `WalletFaultFamily`, `WalletFault` and `AbortAcceptance`, carried by `Error::WalletFault` and `Error::AbortAccepted`, are this crate's additions over the reference (documented, not divergences). The reference has no fault family or acceptance record; its string stays byte for byte. `WalletError(String)` and all existing emissions stay unchanged, save `ProtoWallet`'s fourteen unsupported-call stubs, which answer `WalletRefusal` of class `NotImplemented` in the same words since #843 (its row in the divergence list). The abort record preserves the guard's reference class and full message, its presence affirming that an abort guard refused the abort (stored acceptance, the chain or another guard, `kind` naming which since #604); `reference`, optional `txid`, `status`, `accepting_word` and the typed `kind` (`AbortKind`, `#[non_exhaustive]`: `OnChain` for a transaction mined or known to the chain, the toolbox's `StorageProvider.ts:878` predicate; `AcceptedInStore`; `Other`, the default `new()` leaves; #604) let hosts select the recovery hint without parsing; the kind moves no display text and no class, and no wire byte but one: kind `OnChain` answered to abortAction is the reference's `aborted: false` frame, code 8 (#819). `Error::AbortAccepted` carries `Box<AbortAcceptance>` (a host constructs `Error::AbortAccepted(Box::new(AbortAcceptance::new(reference, class, message)))`), so `Error` stays at 56 bytes; on the BRC-100 binary wire an accepted abort travels as its class's code and words, byte for byte as the `WalletRefusal` of the same class and message (an on-chain one on abortAction as code 8, #819), and a `WalletFault` as the `WalletError` of the same message: the typed record never goes on the wire. `tests/wallet_fault_439.rs` pins text, type, clone and equality for each family and the acceptance guards; `tests/wallet_fault_wire_439.rs` pins the frames for every refusal class and the error's size; `tests/abort_kind_604.rs` pins the kind (the default `Other`, the text unchanged by kind, the frame too but for `OnChain` on abortAction (`tests/wallet_abort_on_chain_819.rs`), equality and size); the shapes are held by the compiler (#819 and its fold): each of the three enums (`WalletFaultFamily`, `AbortKind`, `WalletRefusalClass`) is defined inside `non_exhaustive_enum!` (`src/util/non_exhaustive.rs`), which writes from the definition a `compile_fail` match of one arm per variant and its compiling twin with a wildcard, so the block names every variant whatever is added and fails when the `#[non_exhaustive]` goes; each of the two structs (`WalletFault`, `AbortAcceptance`) carries a `compile_fail` functional update that names no field, which fails when the attribute goes whatever the fields are; `tests/wallet_fault_shapes_819.rs` fails to build when an enum's `Hash` or a struct's `Error` goes; `WalletRefusalClass::ALL` is held against the definition by an in-crate test; each pinned struct is followed by `assert_no_drop!(Name, <pin's path>)`, so an `impl Drop` for it, in any file the build compiles, fails the build while that macro keeps its one general arm (a `Drop` type's functional update fails without the attribute too; an arm for one type's name ahead of it passed that type until #819's fourth fold, which pins the macro file whole by a digest of its text and each `macro_rules!` of it to one arm), and both macros make the compiler hold that the pin's path names the type (E0308 otherwise; #819's third fold), two types of one name read only when each pin's path begins with its file's top-level module, and the macro's file holding no `cfg_attr` and no inner attribute; since the third fold the evidence that every block exists, ran and passed is the doc suite's own lines (CI's doc step writes its log and the next step requires each pinned type's `compile fail ... ok` line by name, a pinned struct's at its functional update's line, `tests/arch_ci_runs_every_test.rs` pinning the two steps through the next step's opening line and refusing `continue-on-error` in their job), and the macros' doc tests `include!` the file and apply them to sample types; since the fifth fold every path in those macros' bodies is absolute (`::core::ops::Drop`, `::core::marker::Sized`, `::core::concat!`, `::core::stringify!`, `::core::primitive::str`), so no `use` at a call site changes them, `mod util` and `mod non_exhaustive` are each declared once with no attribute (as `mod sealed {` is held, rule 14), and the Test Suite job and its two doc-log steps carry only the keys of exact lists; the bound, as its header writes it: These machines keep a pinned type's attribute, fields and doc from going stale unnoticed by an ordinary change: one made to the type, its fields, its attribute or its doc for a reason of its own. They are not a defence against a change built to defeat them (a pinned text edited together with its pin, a digest with its constant, a doc attribute written to hide or stand in for a block, a doc suite that is not run): such a change is visible in its diff and is a reviewer's matter.

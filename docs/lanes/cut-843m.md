# cut-843m: the typed merkle leaf (#843)

Part of #843. Base: `cbff0363714d601c2d5d0fe23ce5c82703d228d9`, the tip of `beta` when the work began. By its end `beta` was at `6de2929e`, three commits on (a CI judge, a selector primitive behind an unstable flag, a broadcaster constructor); none touches a file of these rows' class, and the commit merges onto it without a conflict. On `beta` alone: the stable line takes emergency fixes only.

## What was decided, and what is built

Decided on 2026-11-17 and recorded on #843 (its comment of that date, the second item, with its sub-answers):

- `MerklePathLeaf { offset, node }` with `#[non_exhaustive] enum MerkleNode { Txid(Txid), Hash(MerkleHash), Duplicate }`;
- a distinct `MerkleHash` for interior nodes and the root;
- `Txid` at `contains`, `contains_and_mark`, `compute_root` (which returns `MerkleHash`), `verify`, `from_coinbase_txid` and `txids`; the text doors go;
- `ChainTracker` keeps its root as `&str`.

Built exactly so. The other answers of the same item (`Utxo.txid`, `add_input_from`, `get_source_txid`, the broadcasters' answer types, the byte holders below `transaction`) are not part of this build and no line of them moved.

## The reference, read

| | `ts-stack@edf6e03` (read) | its head `57c5f130` (read) | go-sdk@2ca481c (read) | This crate at the base | This crate now |
|---|---|---|---|---|---|
| A leaf | `{ offset: number, hash?: string, txid?: boolean, duplicate?: boolean }` (`packages/sdk/src/transaction/MerklePath.ts:6-11`) | the same (`:6-11`) | `PathElement { Offset uint64, Hash *chainhash.Hash, Txid *bool, Duplicate *bool }` (`transaction/merklepath.go:21-26`) | `{ offset: u64, hash: Option<String>, txid: bool, duplicate: bool }` | `{ offset: u64, node: MerkleNode }` |
| A root | a hex `string` (`computeRoot(txid?: string): string`, `:375`) | the same | `*chainhash.Hash`, the type of a txid too (`ComputeRoot`, `:339`) | a hex `String` | `MerkleHash` |
| The coinbase door | `fromCoinbaseTxidAndHeight(txid: string, ..)` (`:181`) | `:190` | `NewMerklePathFromCoinbaseTxid(txid *chainhash.Hash, ..)` (`:167`) | `from_coinbase_txid(&str, u32)` | `from_coinbase_txid(Txid, u32)` |
| `verify` | `verify(txid: string, chainTracker)` (`:476`) | `:499` | `Verify(ctx, txid *chainhash.Hash, ct)` (`:423`) | `verify(&str, &dyn ChainTracker)` | `verify(Txid, &dyn ChainTracker)` |
| The tracker's root | `isValidRootForHeight(root: string, height)` (`ChainTracker.ts:26`) | the same | a typed hash | `root: &str` | `root: &str`, unchanged by the decision |

No wire form, verdict, derivation or reference error text moves. The one new text is `MerkleHash::from_hex`'s refusal, this crate's own (`A merkle hash must be 64 hexadecimal digits.`): the reference has no such type.

## The class table

Every place the decision reaches, found on the base by `git grep` over `src/` for the leaf's fields, its constructors, the six doors, the walk and every holder of a root (`MerklePathLeaf`, `.hash`, `.txid`, `.duplicate` on a leaf, `new_txid`, `new_duplicate`, `compute_root(`, `contains(`, `contains_and_mark`, `from_coinbase_txid`, `.txids()`, `.verify(` on a path, `index_of(`, `root_from(`, `hash_pair`, `roots`, `merkle_root`, `root: &str`).

| Place | Class | Note |
|---|---|---|
| `MerklePathLeaf` (the struct) | built here | `{ offset, node }`; `src/transaction/merkle_node.rs` |
| `MerkleNode` | built here | `#[non_exhaustive]`, in `non_exhaustive_enum!` |
| `MerkleHash` | built here | 32 bytes, wire order |
| `MerklePathLeaf::new`, `new_txid` | built here | take a `MerkleHash`, a `Txid` |
| `MerklePathLeaf::new_duplicate` | already so | |
| `MerklePathLeaf::hash`, `txid`, `is_txid`, `is_duplicate`; `MerkleNode::hash` | built here | the readers the three fields were |
| `MerklePath::from_coinbase_txid` | built here | `Txid` |
| `MerklePath::compute_root` | built here | `Option<Txid>`, `Result<MerkleHash>` |
| `MerklePath::verify` | built here | `Txid`; the tracker asked `root.to_string()` |
| `MerklePath::contains`, `contains_and_mark` | built here | `Txid` |
| `MerklePath::txids` | built here | `Vec<Txid>` |
| `MerklePath::index_of`, `RootWalker::root_from`, `hash_pair`, `merkle_path_legal::rooted` (crate-private) | built here | typed; `hash_pair` infallible |
| `MerklePath::check_writable`, `write_unchecked` (crate-private) | built here | the four leaf refusals gone, the level count left; `writes_non_hex`, `INVALID_HEX`, `is_reference_hex` removed |
| `MerklePath::combine_verified` | built here | a held hash flagged; a held duplicate kept |
| `MerklePath::new`, `new_unchecked`, `from_binary`, `from_hex`, `from_reader`, `to_binary`, `to_hex`, `to_writer`, `combine`, `trim` | not of this class | they take and give no transaction id or root; signatures unchanged |
| `MerklePath { block_height, path }` (the public fields) | not of this class | the decision names the leaf and the doors |
| `Bump::to_merkle_path`, `merkle_path_root` (`beef/in_memory.rs`) | built here | the stream's leaves to typed leaves and back; no text step left |
| `Beef::find_bump`, `update_bump_indices`, `try_to_validate_bump_index`, `entries_as_folded`, `to_log_string`; `proves` (`beef_atomic.rs`); the linker's BUMP index (`beef/link.rs`) | built here | call sites: each compares 32 bytes where it compared text |
| `bump_heap` (`beef/link_weight.rs`) | built here | a leaf's charge is its struct; it owns no text buffer |
| `Beef::check_writable_in` (`beef_writable.rs`) | built here | the non-hex scan ahead of the entries removed with its state |
| `Transaction`'s ancestry collection (`transaction.rs`), `verify.rs`'s `proven` | built here | call sites |
| the wallet result reader's `bump` (`wallet/substrates/result_values/beef.rs`) | built here | a call site; its answer (texts) unchanged |
| `Beef::find_bump(Txid)` and the BEEF's other txid doors | already so | typed by the BEEF's cut |
| `ChainTracker::is_valid_root_for_height(root: &str, ..)` | already so | text by the decision; pinned |
| `MockChainTracker::roots`, `add_root(String)` | not of this class | the tracker's side, text as the tracker's door |
| `BeefValidationResult::roots`, `Beef::verify_structure`'s roots (`HashMap<u32, String>`) | not of this class | what a tracker is asked, text as its door; a question left with the decision, below |
| `beef_stream`'s `Bump.root`, `Leaf`, `Node`, `Hash32`, `Headers::carries` | not of this class | the stream's element records stay as they are, by the same day's third item |
| `block::MerkleRoot`, `block::merkle_root`, `BlockHeader::merkle_root` | not of this class | bytes, below `transaction` |
| `Utxo.txid`, `add_input_from`, `get_source_txid`, `BroadcastResponse.txid`, `BroadcastFailure.txid` | not of this class | another build's rows |

Counts: 29 rows; 19 built here, 3 already so, 7 not of this class.

## The states a caller could build before, and cannot now

| State | Built before by | Until now | Now |
|---|---|---|---|
| a leaf that is no duplicate and holds no hash | a literal with `hash: None, duplicate: false` | the walk paired an empty text; the writer refused `Missing hash at height H, offset O` | no value |
| a hash that is not 64 hex digits (non-hex, 62, 63, 66 digits, empty) | any `String` in `hash`, `new`, `new_txid`, `from_coinbase_txid` | the walk refused or padded it as the reference pads it; the writer refused it | no value; the text is refused where it is parsed |
| a duplicate that carries a hash | a literal with `hash: Some(..), duplicate: true` | the writer refused it | no value |
| a duplicate flagged as a transaction id | a literal, or `combine` | the writer refused it | no value; `combine` keeps the duplicate |
| a hash in upper case | any text | a miss in memory, a hit after a round trip | one leaf whatever the case |

## Where the compiler refuses each mix

The `compile_fail` doc tests of `src/transaction/merkle_node.rs` (each run on nightly too, where the stated error code is checked):

- a root handed to `contains` (E0308); a root handed to `TransactionInput::new` (E0308);
- a `Txid` handed to `MerklePathLeaf::new` (E0308); `txid.into()` for a `MerkleHash` (E0277);
- a text handed to `contains`, `contains_and_mark`, `compute_root`, `from_coinbase_txid`, `verify` (E0308); a `String` expected from `compute_root`, a `Vec<String>` from `txids` (E0308);
- the leaf literal with the three old fields (E0560);
- `MerkleNode` matched with no wildcard arm (E0004, the generated pin).

`tests/arch_merkle_typed_doors_843.rs` holds the same lexically: no `From`, `PartialEq`, `PartialOrd`, `AsRef` or `Borrow` between `Txid` and `MerkleHash` under `src/`.

## Tests

New: `tests/merkle_typed_leaf_843.rs` (7), `tests/arch_merkle_typed_doors_843.rs` (2), the units of `merkle_node.rs` (2), the doc tests (3 run, 13 `compile_fail`).

RED before, on a scratch copy of `cbff0363` with the two files overlaid (a target directory of its own): `merkle_typed_leaf_843` does not compile (51 errors: E0308 30, E0277 13, E0599 4, E0609 2, E0432 1, E0631 1); `arch_merkle_typed_doors_843` 2 of 2 failed, 16 refusals (the three declarations, the eight signatures, five text parameters).

Restated, each for a state that is gone, the recorded cells kept and counted by name (no vector edited):

| File | Before | Now |
|---|---|---|
| `tests/merkle_path_writer_refusals_817.rs` | 32 tests over 30 cells | 17 tests: 12 cells replayed (10 the reference's bytes, 2 stated), 18 counted (`UNBUILDABLE_843`) |
| `tests/merkle_path_hash_pair_817.rs` | 6 tests over 14 cells | 3 tests: 2 cells replayed, 12 counted |
| `tests/support/beef_merge_states_817.rs` and its two readers | 17 states built | 13 built, 4 more counted (`UNBUILDABLE_843M`); the pre-pass counts `(4, 9, 2, 0)` |
| `tests/beef_rows_843b.rs` | `a_bump_leaf_in_upper_case_is_found_by_no_txid_stated_843b` | `a_bump_leaf_built_from_upper_case_text_is_found_by_its_txid_843` |
| `tests/beef_writer_refusals_817.rs` | a 62-digit BUMP hash, a hashless txid leaf, a duplicate flagged txid | 256 levels, a level 0 of one duplicate, the last removed |
| `tests/text_doors_any_string.rs`, `tests/arch_text_doors.rs` | 111 text doors; `contains_and_mark` and `verify` listed | 109: three merkle text doors gone, `MerkleHash::from_hex` a row |
| `tests/beef_link_form_bound.rs` | a leaf's charge its struct and 64 bytes | its struct |
| `src/transaction/merkle_path.rs`'s equivalence module | the 0.3.34 walks on text | the same walks retyped; the generators make the three forms |

The call sites: 107 test binaries, 15 support files, 3 benches, 2 examples, 4 fuzz files, the README's two blocks; moved by the compiler's own diagnostics (a text handed where a `Txid` or a `MerkleHash` is expected), then by hand where a test built a state.

The bytes that must not move are held by tests green before and after: `every_merkle_path_the_vectors_hold_writes_and_reads_back_equal_817`, `tests/fixtures_replay.rs`, `tests/conformance_beef.rs`, `tests/merkle_path_two_readers_agree.rs`, `tests/beef_two_readers_agree.rs`. Two source guards of `tests/support/fixtures/binary.rs` (the digests of `examples/transaction.rs` and `examples/beef_spv.rs`) moved with the one changed line of each example; the recorded fixture bytes did not.

`.cargo/mutants.toml`: four entries re-pointed to their mutants' new lines (`beef.rs:949:29`, `merkle_path_walk.rs:137:27` twice, `137:33`); the mutants and their reasons are unchanged.

## Questions left with the decision

1. `BeefValidationResult::roots` and `Beef::verify_structure`'s answer stay `HashMap<u32, String>`. The decision names `MerklePath`'s doors and keeps the tracker's root as text; these roots are what a tracker is asked. Typing them would be a further break: `roots.get(&h).map(ToString::to_string)` at each reader.
2. `combine` over a held duplicate keeps the duplicate where the other path flags a transaction id at its offset. The other choice is to take the other path's leaf (its bytes are the sibling's, the roots being equal). Either is written faithfully; the kept duplicate is the leaf the path's own bytes read back to.
3. `MerklePathLeaf` stays buildable by a literal (the census's `Record` class) and `MerkleNode` is `#[non_exhaustive]`, as decided; `MerkleHash` has no serde, as `Txid` has none.

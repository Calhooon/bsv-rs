# cut-843w: the wallet's doubled and half-open shapes of #843

Part of #843. Four rows of its record of public shapes, built on `beta`
alone (the stable line takes emergency fixes only). BREAKING, in the 0.9.0
cut. Run on 2026-12-01 from `07757456` (`origin/beta`).

The rows were counted on `cbff0363`. Between it and the base one commit
landed (`07757456`, the broadcasters' `new` built through their
configuration): it touches nothing under these rows.

## What is decided, and where

- The linkage types unified: `docs/design/843-identity-and-framing.md`,
  section 9 item 6 (2026-11-12) and item 2 (4) (2026-11-10).
- The serde helper modules private: the same record, item 2 (7), and the
  decision of 2026-11-17 recorded on #843 (public items nothing uses leave
  the public surface).
- The enums that waited are each decided open or closed, and `Network` and
  `Protocol` stay declared twice on purpose: the decisions of 2026-11-17
  recorded on #843.
- A public field's setter is a chainable `self` method: the decision of
  2026-11-17 recorded on #843.
- One architecture test that lists the name pairs kept on purpose: the row
  recorded on #843 on 2026-11-15.

## The class tables

Every place of the crate each decision reaches, found by `git grep` on the
base, not from the rows alone.

### A public type name declared more than once (the linkage row and the test's row)

The census is the new test's own scan on the base: 415 public type names
(`pub struct`, `pub enum`, `pub trait`, `pub union`, `pub type`), nine
declared twice or more.

| Name | Declared on the base | Class |
|---|---|---|
| `RevealCounterpartyKeyLinkageArgs` | `src/wallet/interface.rs`, `src/wallet/proto_wallet.rs` | built here: the interface's stays |
| `RevealSpecificKeyLinkageArgs` | `src/wallet/interface.rs`, `src/wallet/proto_wallet.rs` | built here: the interface's stays |
| `RevealCounterpartyKeyLinkageResult` | `src/wallet/proto_wallet.rs`, `src/wallet/types/linkage.rs` | built here: `types`' stays |
| `RevealSpecificKeyLinkageResult` | `src/wallet/proto_wallet.rs`, `src/wallet/types/linkage.rs` | built here: `types`' stays |
| `Network` | `src/compat/bip32.rs`, `src/wallet/types.rs` | already so: two things on purpose (a row of `KEPT`) |
| `Protocol` | `src/overlay/types.rs`, `src/wallet/types.rs` | already so: two things on purpose (a row of `KEPT`) |
| `BroadcastFailure` | `src/identity/types.rs`, `src/registry/types.rs`, `src/transaction/broadcaster.rs` | not of this change: leaves with the one broadcast answer type (a `leaves with` row) |
| `BroadcastResult` | `src/identity/types.rs`, `src/transaction/broadcaster.rs` | not of this change: the same |
| `BroadcastSuccess` | `src/identity/types.rs`, `src/registry/types.rs` | not of this change: the same |

Counts: 4 built here, 2 already so, 3 not of this change. `QueryMode`,
doubled until its own change, is declared once on the base (already so) and
is held to one place by the new test.

Which declaration stays, and why. The reference names each record once, in
`Wallet.interfaces.ts` (`ts-stack@edf6e03` `:693-744`; `57c5f130`
`:720-771`): the arguments carry the keys, then `privileged` and
`privilegedReason`; the results extend `KeyLinkageResult`, flat, the keys as
`PubKeyHex`. Its `ProtoWallet` takes and answers those interface types and
validates inside (`ProtoWallet.ts:178-181,217-220`). So the argument records
of `src/wallet/interface.rs` stay (they are the ones with the two privilege
members), the result records of `src/wallet/types/linkage.rs` stay (they are
the ones with the reference's JSON), and `ProtoWallet`'s own four go.
go-sdk@2ca481c declares each once too (`wallet/interfaces.go`).

The places that named the four on the base: 60 files, 235 lines under
`src/`, `tests/`, `fuzz/`. Moved with the shape: `src/wallet/proto_wallet.rs`
(the two methods), `src/wallet/proto_wallet/interface.rs` (the trait
adapters hand on), `src/wallet/mod.rs` (the re-exports),
`src/wallet/proto_wallet/tests.rs`, `tests/support/wallet_proto_args_420.rs`
and `tests/wallet_specific_linkage_427.rs` (the three that built
`ProtoWallet`'s own records or read its hex members; no assertion's meaning
moved). Every other place named the kept records or the kept aliases
(`WalletRevealCounterpartyArgs`, `WalletRevealSpecificArgs`) and is
unchanged. `examples/`, the README blocks and `benches/` name none.

A conversion was added only where one line would have become two:
`RevealCounterpartyKeyLinkageArgs::new(counterparty, verifier)` and
`RevealSpecificKeyLinkageArgs::new(counterparty, verifier, protocol_id,
key_id)` (the required members, no privilege).

### The enums that waited (five rows of `CLOSED_ENUMS`)

The test's criterion, as its doc states it: a closed enum costs a major
version at its next variant, an open one a wildcard arm per outside match;
one is closed only where its set is fixed by what the thing is, or where a
caller's exhaustive match is the safety property.

| Enum | The reference's type | Can a value be added without a break of the protocol | Decided |
|---|---|---|---|
| `compat::bip32::Network` | none by name: `HD` holds the mainnet version-byte pair alone (`packages/sdk/src/compat/HD.ts:43-44` at `edf6e03` and `57c5f130`) and reads no other (`:186-194`); go-sdk's `Network byte` has two values (`primitives/ec/privatekey.go:28-33` at `2ca481c`) | no: a third value is a version word no reader of the format reads | closed: BIP-32's two version-byte pairs; a wildcard arm would choose a network for a key |
| `wallet::Network` | `WalletNetwork = 'mainnet' \| 'testnet'` (`Wallet.interfaces.ts:202` at `edf6e03`, `:219` at `57c5f130`); go-sdk the same two (`wallet/interfaces.go:641-646`) | no: getNetwork's answer is one byte on the wire, 0 or 1, any other refused, and BRC-100 names the two | closed: a wildcard arm would choose a chain |
| `overlay::Protocol` | `OverlayDiscoveryProtocol = 'SHIP' \| 'SLAP'` (`overlay-tools/OverlayAdminTokenTemplate.ts:20` at `edf6e03`, `:21` at `57c5f130`), refused otherwise by `assertProtocol` (`:52-56`); go-sdk the same two (`overlay/overlay.go:15-20`) | no: a token of a third kind is refused by every reader | closed: BRC-88's two advertisements |
| `wallet::QueryMode` | `'any' \| 'all'` (`Wallet.interfaces.ts:487,632` at `edf6e03`, `:507,652` at `57c5f130`); go-sdk the same two (`wallet/interfaces.go:286-290`) | no: the wire's flag is -1, 1 or 2, any other refused | closed: any or all, the two quantifiers; its row was held for its second declaration, gone since its own change |
| `identity::BroadcastResult` | (not of this change) | | left held: it leaves with the one broadcast answer type |

Counts: 4 built here (a reason and two lengths, no source line), 1 not of
this change. The 50 attributed enums and the 15 closed before are already
so. No enum's shape moves: none of the four takes `#[non_exhaustive]`, so a
caller's exhaustive match keeps compiling
(`the_four_closed_enums_match_without_a_wildcard_arm_843`).

Two names kept on purpose, by what each value means. `compat::bip32::Network`
selects an extended key's version bytes; `wallet::Network` is what a wallet
answers `getNetwork` with; `compat` does not depend on `wallet`.
`overlay::Protocol` is the kind of an overlay advertisement;
`wallet::Protocol` is a `[security level, name]` pair for key derivation.
Each says so in its rustdoc, in its `CLOSED_ENUMS` row and in `KEPT`.

### Public serde helper modules (the helper modules' row)

Every inline module under `src/` on the base, by `git grep`:

| Module | On the base | Class |
|---|---|---|
| `wallet::types::hex_bytes` | `pub mod` | built here: `pub(crate)` |
| `wallet::types::hex_bytes_option` | `pub mod` | built here: `pub(crate)` |
| `wallet::types::hex_txid` | `pub mod` | built here: `pub(crate)` |
| `wallet::types::hex_txid_vec_option` | `pub mod` | built here: `pub(crate)` |
| `wallet::types::json_forms::hex_txid_option` | `pub mod` in a private module | built here: `pub(crate)` (no public path reached it) |
| `wallet::types::json_forms::base64_bytes` | `pub mod` in a private module | built here: `pub(crate)` (the same) |
| `auth::certificates::certificate_json`'s `base64_32_bytes`, `revocation_outpoint_json`, `signature_hex` | private | already so |
| `wallet::types::linkage::protocol_tuple` | private | already so |
| `auth::transports::http::headers` | `pub mod` | not of this class: the BRC-104 header names, constants, no serde helper |
| `wallet::wire::{counterparty_codes, status_codes}` | `pub(crate)` | not of this class: wire codes, crate-private since the removals |

Counts: 6 built here, 4 already so, 3 not of this class. The one place
outside `src/wallet/types*` that named a helper by path was
`tests/wallet_txid_migration_843w1.rs`, which now compiles the Migration
form (a caller's own four helpers).

### A field of a setter-built struct without a setter (the setter rule's class)

The census is the test's own, with its excused list emptied, on the base:
seven attributed structs, 26 fields. Each built here.

| Struct | Fields given a `with_<field>` |
|---|---|
| `block::ChainParams` | `pow_limit`, `pow_target_spacing`, `pow_target_timespan`, `allow_min_difficulty_blocks`, `no_retargeting`, `daa_height`, `genesis_height`, `chronicle_height` |
| `AbortAcceptance` | `txid`, `status`, `accepting_word`, `kind` |
| `overlay::LookupLimits` | `max_hosts`, `max_hosts_per_tracker`, `max_response_bytes`, `max_total_bytes`, `max_outputs` |
| `overlay::LookupRequestOptions` | `max_response_bytes`, `max_outputs`, `budget` |
| `overlay::HostResponse` | `host`, `success`, `steak`, `error` |
| `auth::Certificate` | `received_unsigned` |
| `transaction::InputVerified` | `work_spent` |

Counts: 26 built here; the other 52 attributed structs already so; the
associated constructors of types the rule does not cover are not of this
class (listed by `docs/lanes/fix-843-setter-receivers.md`). The list and
its mechanism are deleted from the test: a field of an attributed struct
without a setter is refused, and nothing excuses one. Each setter is what an
assignment to the public field already did: none judges its value
(`ChainParams::with_activation_heights` still refuses what the node
refuses), and `InputVerified::with_work_spent` lives beside the unit it
counts in (`src/transaction/work_budget.rs`), `spending.rs` being at its
line bound.

## Every public item added, removed or changed

| Item | Kind | Before | After |
|---|---|---|---|
| `wallet::RevealCounterpartyKeyLinkageArgs` | struct (path) | `ProtoWallet`'s record: `counterparty`, `verifier` | the interface's record: also `privileged`, `privileged_reason` |
| `wallet::RevealSpecificKeyLinkageArgs` | struct (path) | `ProtoWallet`'s record: four members | the interface's record: also `privileged`, `privileged_reason` |
| `ProtoWallet::reveal_counterparty_key_linkage` | method | took and answered `ProtoWallet`'s own records (hex text) | takes the interface's arguments, returns `wallet::RevealCounterpartyKeyLinkageResult`, judges privilege |
| `ProtoWallet::reveal_specific_key_linkage` | method | the same | takes the interface's arguments, returns `wallet::RevealSpecificKeyLinkageResult`, judges privilege |
| `wallet::ProtoWalletRevealCounterpartyResult` | re-export | `ProtoWallet`'s own result | removed |
| `wallet::ProtoWalletRevealSpecificResult` | re-export | `ProtoWallet`'s own result | removed |
| `wallet::types::hex_bytes` | module (2 functions) | public | crate-private |
| `wallet::types::hex_bytes_option` | module (2 functions) | public | crate-private |
| `wallet::types::hex_txid` | module (2 functions) | public | crate-private |
| `wallet::types::hex_txid_vec_option` | module (2 functions) | public | crate-private |
| `RevealCounterpartyKeyLinkageArgs::new` | function | none | added |
| `RevealSpecificKeyLinkageArgs::new` | function | none | added |
| `ChainParams::with_pow_limit`, `with_pow_target_spacing`, `with_pow_target_timespan`, `with_allow_min_difficulty_blocks`, `with_no_retargeting`, `with_daa_height`, `with_genesis_height`, `with_chronicle_height` | methods | none | added |
| `AbortAcceptance::with_txid`, `with_status`, `with_accepting_word`, `with_kind` | methods | none | added |
| `LookupLimits::with_max_hosts`, `with_max_hosts_per_tracker`, `with_max_response_bytes`, `with_max_total_bytes`, `with_max_outputs` | methods | none | added |
| `LookupRequestOptions::with_max_response_bytes`, `with_max_outputs`, `with_budget` | methods | none | added |
| `HostResponse::with_host`, `with_success`, `with_steak`, `with_error` | methods | none | added |
| `auth::Certificate::with_received_unsigned` | method | none | added |
| `InputVerified::with_work_spent` | method | none | added |

Unchanged on purpose: `wallet::WalletRevealCounterpartyArgs` and
`wallet::WalletRevealSpecificArgs` (the same types under their older names),
`wallet::interface::{RevealCounterpartyKeyLinkageArgs,
RevealSpecificKeyLinkageArgs}`, `wallet::RevealCounterpartyKeyLinkageResult`,
`wallet::RevealSpecificKeyLinkageResult`, `wallet::KeyLinkageResult`, and the
four enums' shapes.

## The tests, and each one's RED

On a scratch copy of the base (`git archive` of `07757456`), a target
directory of its own, removed after.

- `tests/arch_one_public_name_843.rs` (new, 3 tests): overlaid on the base,
  2 of 3 RED: `a_public_type_name_is_declared_once_or_kept_on_purpose_843`
  naming the four linkage names with both places each, and
  `the_linkage_types_are_declared_once_and_the_serde_helpers_are_private_843`
  at the first name. The probe test is green on both.
- `tests/arch_non_exhaustive_843d.rs` (its lists moved in the same commit):
  overlaid on the base, 2 of 12 RED:
  `every_all_public_struct_is_attributed_or_listed_843d8a` naming the seven
  structs' 26 fields and the four second records, and the scan's census
  (216 where 212). The enum rows are the test's own list; they move no
  source line and have no RED.
- `tests/wallet_linkage_one_type_843.rs` (new, 5 tests): compile-RED on the
  base, 20 errors (E0599, E0560, E0609, E0308).
- `tests/field_setters_843.rs` (new, 1 test): compile-RED on the base, 29
  errors (E0599, E0277).
- Five doc tests in `src/wallet/mod.rs`: the one argument record at both
  entry points, and `compile_fail` for a removed alias (E0432) and for each
  of the four helper modules (E0603). Not run on the base: each names a
  path that compiles there.
- `tests/wallet_txid_migration_843w1.rs`: the test that named two helper
  modules by path is replaced by the Migration form (a caller's own four
  helpers writing the text the wallet's records write); the file keeps nine
  tests.

The bytes that must not move were pinned before and stay green:
`tests/wallet_http_json_shapes_105.rs` (the JSON),
`tests/wire_linkage_calls_406.rs` (the wire),
`tests/wallet_proto_args_420.rs` and `tests/wallet_specific_linkage_427.rs`
(both entry points against the reference's recordings). No vector is edited.

## The gate

On the tip, rustc 1.100.1 unless named:

- The three Rustfmt lines; clippy `--all-targets --all-features` and the
  twelve slices on 1.100.0; `cargo check --all-targets --all-features`.
- Unit tests, all features: 2,109 passed, 5 ignored.
- Every integration binary, `--features "full,http,websocket"`, in nine
  shards: 518 binaries, 4,878 passed, 0 failed, 36 ignored; the conformance
  files read the corpus at `ts-stack@57c5f130` and their pinned totals hold.
- Memory profiling (16) and the tracing step (20); doc tests 589 passed, 122
  ignored, and the doc pins' reader; the examples.
- The touched test files three times, once on one thread.
- The wasm32 slice; the fuzz crate checked on nightly; `cargo doc` with
  warnings denied.
- The ratchet against `origin/beta`; the mutants entries; both rows
  commands.

## Left open

- `wallet::WalletRevealCounterpartyArgs` and `wallet::WalletRevealSpecificArgs`
  are kept: no decision names them, and removing a name no caller needs to
  lose is a break of its own. With one type under two names they could be
  removed in the same cut; the migration is the rename to
  `RevealCounterpartyKeyLinkageArgs` and `RevealSpecificKeyLinkageArgs`.
- Three of the 26 setters set a field a caller seldom has reason to set:
  `Certificate::with_received_unsigned` (the prefix is used only while it
  reads back to the certificate's values), `InputVerified::with_work_spent`
  (an answer is built by the one-input door alone) and `ChainParams`' six
  difficulty fields (the node's constants). Each field was public already,
  so a setter grants nothing an assignment did not; the alternative is a
  listed exception per struct.
- The new test counts a second public name made by `pub use .. as ..` as a declaration of that name (a fold of #1171): six such names on this tree (`WalletRevealCounterpartyArgs`, `WalletRevealSpecificArgs`, `TotpAlgorithm`, `cursor_push_only_for_test`, `cursor_walk_for_test` and `CursorStepForTest`), none colliding with a declared name, so the census reads 421 and `KEPT` takes no new row.

# Money paths

The files where a fault can lose money, leak a secret or corrupt stored data. A change of what one
of them does needs two clean reads in a row, the second on another vendor's model.

A folder covers every shipped file under it, save a file the last table names. A new file under a
listed folder is on the list; a new module gets a row here in the change that adds it. A new file at
the top of `src/`, a new workflow or script that is handed a stored credential or builds what is
published, and a new generator each get a row in the change that adds them.

## In `src/`

| Path | Class | Why |
|---|---|---|
| `src/script/` | money, secret | evaluates the scripts a payment's verdict rests on, and reads and writes them; signs with a private key |
| `src/script/templates/` | money, secret | builds the locks and signs the unlocks |
| `src/transaction/` | money | reads, writes, signs and verifies transactions, BEEF and merkle paths; amounts, fees and change |
| `src/transaction/broadcasters/`, `src/transaction/chain_trackers/`, `src/transaction/fee_models/` | money, secret | say whether a payment was accepted, whether a merkle root is the chain's and what fee to pay; hold a service credential |
| `src/transaction/credential_debug.rs` | secret | prints the configurations that hold a credential |
| `src/block/` | money | judges headers, work, merkle roots, the subsidy and whole blocks |
| `src/primitives/` | money, secret | the numbers, hashes, encodings, curve, signature hash and random source under every verdict and key |
| `src/primitives/symmetric.rs` | secret, stored data | encrypts and decrypts messages and stored values |
| `src/wallet/` | money, secret | derives keys, signs and decrypts; carries a wallet's calls, amounts and outputs over the wire |
| `src/auth/` | secret | sessions, nonces, signed messages and certificates |
| `src/auth/clients/`, `src/auth/utils/` | money, secret | pay for a request, frame the payment and retry; make and check nonces |
| `src/messages/` | secret | signs and encrypts messages |
| `src/compat/` | money, secret | reads and writes seeds, extended keys and addresses; older encryption and signing |
| `src/totp/` | secret | makes and checks one-time codes from a shared secret |
| `src/kvstore/` | money, secret, stored data | writes, encrypts, spends and reads back the store's tokens |
| `src/registry/` | money, stored data | writes, spends and reads back definition tokens |
| `src/identity/` | money, secret, stored data | says whom a key belongs to; writes and encrypts contacts; reveals attributes |
| `src/storage/` | secret, stored data | uploads, renews and checks stored files, over signed requests |
| `src/overlay/` | money, secret, stored data | submits, signs and looks up tokens, reads the hosts' answers, keeps the hosts' record; redacts the credentials of a host's address when it prints one |
| `src/error.rs`, `src/error/` | money, secret | tells a refusal from a payment not judged; hands back an unresolved payment, its header redacted when printed |
| `src/outward_client.rs`, `src/public_address.rs` | money, secret, stored data | decide which hosts a broadcast, a fee query, a token or a stored file may reach |
| `src/util/` | money, secret, stored data | the one JSON reader, stored records included, the clock, the bounds of an exchange and the redaction of printed values |

## Outside `src/`

| Path | Class | Why |
|---|---|---|
| `Cargo.toml` | money, secret | names the cryptographic dependencies, the features and the build profiles |
| `.github/workflows/release.yml` | money, secret | publishes the crate its users build |
| `.github/workflows/release-checks.yml` | money, secret | builds the package and its SBOM, which `release.yml` signs and publishes, and picks the compiler it publishes with |
| `.github/workflows/ci.yml`, `.github/workflows/bench.yml`, `.github/workflows/sibling-judge.yml` | secret | are handed a stored credential |
| `.github/scripts/sibling_judge.py`, `.github/scripts/sibling_harness.py` | secret | the judge runs with one, and loads the harness into its process |

## What the tree generates

A generator, and the answers it writes, take the class of the paths it imports, which are judged by
those answers; one that writes a shipped file takes that file's class. Every module
named here is on the list above.

| Generator | Writes | Imports |
|---|---|---|
| `tests/fixtures_replay.rs`, `tests/support/fixtures/` | `tests/fixtures/` | `error`, `primitives`, `script`, `transaction`, `wallet` |
| `tests/support/fixtures_order_400.mjs` | `tests/fixtures/` | nothing: it merges a recording of the row above, keeping the order of the keys |
| `fuzz/corpus-gen/` | `fuzz/corpus/` (inputs, no answers) | `auth`, `compat`, `messages`, `overlay`, `primitives`, `script`, `storage`, `totp`, `transaction`, `wallet` |
| the ignored or environment-gated recorders in `tests/*.rs` and `src/kvstore/token_edges_tests.rs` | cells and answers for `tests/vectors/` | `auth`, `compat`, `error`, `identity`, `kvstore`, `overlay`, `primitives`, `script`, `transaction`, `wallet` |
| `tests/support/certificate_collation_table_249.mjs` | `src/wallet/collation_latin1.txt`, a shipped file (money, secret): the order of a certificate's fields | nothing: it reads the Unicode collation table |
| the other `.mjs`, `.go` and `.lean` recorders in `tests/support/` | the reference's answers in `tests/vectors/` | nothing of this crate: the reference's modules of the same names |
| `.github/scripts/sibling_harness.py`, with `.github/scripts/sibling_words.rs` | this crate's verdicts and reasons in `tests/sibling/column.json` | `script` |
| the list writers in `.github/scripts/` (`public_surface.py`, `affected_tests.py`, `indexing_allowed.py`, `mutants_entries.py`) | lists in `docs/`, `tests/indexing_allowed/` and `.cargo/mutants.d/` | nothing: they read the sources as text |
| `.github/scripts/wasm_sizes.py` | the size ceilings in `docs/wasm-budgets.json` | nothing: it measures the built module |
| `.github/scripts/mutants_record.py` | the floors in `docs/ratchets/tree.json`, the records `docs/census/mutants-*` | nothing: it reads a run's artifacts |
| `.github/scripts/changelog_fragments.py`, `.github/scripts/line_summary.py` | sections of `CHANGELOG.md` | nothing: they read the entries |

## Not a money path

| Path | Why not |
|---|---|
| `src/lib.rs` | declares and re-exports the modules |
| `src/send_rule.rs`, `src/send_rule/` | compile-time witnesses that a future is `Send`; nothing calls them |
| `src/util/non_exhaustive.rs` | macros that pin an enum's or a struct's declaration |
| `src/script/spend/differential.rs` | a test door, built under `internal-test-doors` alone |
| test files in `src/` (`*_tests.rs`, `#[cfg(test)]` modules), `tests/`, `fuzz/`, `benches/`, `examples/` | never in the shipped crate; the generators above apart |
| `build.rs` | refuses one feature on one target |
| `docs/`, `changelog.d/`, the pages and licences at the root | words |
| `tools/`, the rest of `.github/`, `.cargo/`, the lint and scan configurations at the root | run the checks and write the lists and the release's words; are handed no stored credential and build no part of the published package |

## How it was derived

From the `use` lines and inline `crate::` and `super::` paths of `src/`, each followed through its
re-exports to the file that declares the name, out from three sets of doors: the verdicts (script,
transaction, BEEF, merkle path, block), the keys (signing, derivation, backup, encryption,
sessions) and the writers of stored data. A path has a class when a door of that class reaches it or
it reaches one, and a fault in it can do that harm; a file no door reaches is placed by what its
header says it does. The imports of `src/`, those of the generators (a `#[path]` file is one more to
read), the folders the `.mjs` recorders name, and what under `.github/` is handed a secret or
packages the crate:

`git grep -nE '^ *(pub(\([a-z]+\))? )?use |(crate|super)::' -- src; git grep -hoE 'bsv_rs::([A-Za-z_0-9]+|\{.*)|#\[path = "[^"]+"' -- fuzz/corpus-gen .github/scripts/sibling_words.rs tests/support/fixtures $(git grep -lE 'fs::write' -- 'tests/*.rs') | sort | uniq -c; git grep -hoE 'src/[a-z-]+/' -- 'tests/support/*.mjs' | sort | uniq -c; git grep -nE 'secrets\.[A-Z]|id-token: write|cargo (package|publish|cyclonedx)' -- .github`

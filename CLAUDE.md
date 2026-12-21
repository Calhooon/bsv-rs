# CLAUDE.md: bsv-rs

The working rules for this crate. `README.md` is the guide for users (what it is, the quick start, the examples, the numbers; the contracts in `docs/CONTRACTS.md`); this file is for whoever changes it. Read both, then the module's own `CLAUDE.md` before touching that module.

## Reading order

For whoever is new to the crate, in this order. A module's guide comes after the guides of the modules it may use (the order `tests/arch_module_graph_1331.rs` holds). A guide one folder deeper stands under its parent's item, read after it. `tests/arch_guides_1331.rs` holds this list: it opens the guide, its numbers run from 1, every guide of the tree stands in it once, a deeper guide under the item of its nearest guide above, and each module guide after the guides of the modules it may use.

1. `README.md`: what the crate is for its users, the quick start and the examples (the contracts in full are `docs/CONTRACTS.md`).
2. `CLAUDE.md`: this file, the rules for whoever changes the crate, read with `docs/RULES.md`, the rules of a change beside the numbered ones below; the layout of the tree is `docs/LAYOUT.md`, the contracts in short are `docs/CONTRACTS.md`, "The contracts in short", and the divergence list is `docs/DIVERGENCES.md`, each read for the matter at hand.
3. `docs/ARCHITECTURE.md`: the module map, the invariants with the test that pins each, the lines and the gates.
4. `docs/ARCH-RULES.md`: the architecture tests, each with its rule and its list.
5. `src/CLAUDE.md`: the crate root's rules: the one `Error` enum, the Send rule and outward requests (the map of the modules is `docs/ARCHITECTURE.md`'s, item 3).
6. `src/primitives/CLAUDE.md`: hashes, keys, signatures, encodings and the symmetric cipher.
   - `src/primitives/ec/CLAUDE.md`: secret keys, public keys and the reading of keys and signatures.
   - `src/primitives/bsv/CLAUDE.md`: sighash and transaction signatures, Schnorr and Shamir backups.
7. `src/script/CLAUDE.md`: scripts, the interpreter and the templates.
   - `src/script/templates/CLAUDE.md`: P2PKH, P2PK, multisig, R-puzzle and PushDrop.
8. `src/block/CLAUDE.md`: block headers, proof of work and merkle roots.
9. `src/compat/CLAUDE.md`: BIP-32, BIP-39 and the older message and encryption forms.
   - `src/compat/bip39/CLAUDE.md`: mnemonic phrases and their wordlists.
10. `src/totp/CLAUDE.md`: one-time passwords.
11. `src/transaction/CLAUDE.md`: transactions, BEEF, merkle paths, fees, broadcasters and chain trackers.
   - `src/transaction/fee_models/CLAUDE.md`: the fee models.
   - `src/transaction/broadcasters/CLAUDE.md`: ARC, Teranode and WhatsOnChain broadcasts and their verdicts.
   - `src/transaction/chain_trackers/CLAUDE.md`: the chain trackers.
12. `src/wallet/CLAUDE.md`: key derivation, the wallet interface, its wire and its substrates.
   - `src/wallet/wire/CLAUDE.md`: the wire's frames, processor and transceiver.
   - `src/wallet/substrates/CLAUDE.md`: the HTTP substrates, their requests and answers.
13. `src/messages/CLAUDE.md`: signed and encrypted messages.
14. `src/auth/CLAUDE.md`: the authenticated peer, certificates and transports.
   - `src/auth/utils/CLAUDE.md`: nonces and the certificate helpers.
   - `src/auth/certificates/CLAUDE.md`: certificates, their binary and JSON forms and verdicts.
   - `src/auth/transports/CLAUDE.md`: the HTTP and WebSocket transports.
15. `src/overlay/CLAUDE.md`: lookup, topic broadcast and host reputation.
16. `src/storage/CLAUDE.md`: UHRP storage upload and download.
17. `src/registry/CLAUDE.md`: the definition registry.
18. `src/kvstore/CLAUDE.md`: the local and global key-value stores.
19. `src/identity/CLAUDE.md`: identity resolution and contacts.
20. `tests/CLAUDE.md`: the integration tests' rules.
   - `tests/sibling/CLAUDE.md`: the sibling judge, its column and its pin.
21. `fuzz/fuzz_targets/CLAUDE.md`: the fuzz targets' rules.
22. `benches/CLAUDE.md`: the benchmarks' rules.
23. `RELEASING.md`: the release, step by step.

## What this crate is, in one paragraph

A reference-parity port of the TypeScript `@bsv/sdk` (`~/bsv/ts-sdk`; the `ts-stack` monorepo at `~/bsv/ts-stack` carries the newer packages and the conformance corpus), cross-checked against the Go SDK (`~/bsv/go-sdk`). Fourteen feature-gated modules in dependency order (`primitives → {script, block} → transaction → wallet → {messages, auth, overlay} → {storage, registry, kvstore, identity}`; `compat` and `totp` stand on `primitives`; every path between modules held to that order by `tests/arch_module_graph_1331.rs`), one `Error` enum (`src/error.rs`, `Clone + PartialEq + Eq` so tests assert on it), and every public behavior pinned by a test that fails when the behavior changes. It ships to crates.io as `bsv-rs` and runs on native and `wasm32-unknown-unknown` (Cloudflare Workers are the production target). The features are `Cargo.toml`'s `[features]`; `internal-test-doors` and `a8-read-in-place` are no part of the API, never enabled by a consumer, and may change or vanish in any release; `a8-numbers` is a name that does nothing (#1520), kept so a manifest naming it resolves, and goes away at 0.10.

## Rules

1. **The reference decides.** Before writing or changing a wire format, a verdict, a derivation or an error text, read the TypeScript implementation first (`~/bsv/ts-sdk/src/...`; for overlay/auth transports also `~/bsv/ts-stack/packages/...`), then Go. Conform. If you cannot conform, the divergence is a STATED FINDING: a `### Notes: cross-SDK parity` paragraph in the changelog entry and a row in `docs/DIVERGENCES.md`, never a silent difference. A reference bug you do not follow is recorded the same way. Where the other side's behaviour is a defect a peer's input can reach, it goes to its maintainers privately before any public line here names it, and the public record states what this crate does alone.
2. **Every fix lands with a test that was RED before it.** Watch it fail on the pre-fix code (a scratch copy with the fix removed, never a `git checkout` of a dirty tree), then green. Regression tests name the finding in their function name. A fixture the test needs is built by this crate's own writer, so it cannot drift from the wire format.
3. **Vectors are the source of truth.** `tests/vectors/*.json` are shared byte-for-byte with the other SDKs: never edit one to make a test pass. The `ts-stack` corpus (`$BSV_CONFORMANCE_DIR`, default `../ts-stack/conformance`) is read, not copied; a vector this crate cannot express is counted in the enumerated `unsupported` allowlist with its reason, and the class totals are pinned (`tests/conformance_scripts.rs`, `tests/conformance_beef.rs`, `tests/conformance_node_words_1059.rs`). A total that moves is a finding.
4. **Tests are hermetic.** No test may depend on the network being present OR absent. A test that needs an overlay failure injects a resolver that cannot succeed (`GlobalKVStore::with_resolver`, `LookupResolverConfig::default().with_host_overrides(..).with_facilitator(..)`); a test that needs an HTTP answer uses `wiremock`. A fuzz target is held the same way: what it reports is a function of its input (`tests/arch_fuzz_targets_hermetic_1215.rs`).
5. **Nothing panics on input.** Parsers bound every pre-allocation by the bytes remaining (`primitives::bounded_capacity`), index with `get`, and return `Err` on a bad count; a count or length read as a `u64` is judged at that width and narrowed through `primitives::saturating_usize`, never cast down (`tests/arch_narrowing_guard_1197.rs`); on wasm32 a panic is an abort nobody can catch. The interpreter's budgets are errors of their own class (`ScriptResourceLimit`), never a hidden allocation. `cargo fuzz run <target>` on any parser you touch.
6. **wasm32 is a build target of every change.** `cargo build --target wasm32-unknown-unknown --no-default-features --features "auth,wallet,transaction,overlay,socketio,wasm"` must pass. So must `cargo build --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm"`. `http` is not in the slice: it is native-only, and `build.rs` refuses it on wasm32 with one message. No `std::time::SystemTime` (use `crate::util` time helpers), no `thread::spawn`, no tokio time driver outside `#[cfg(not(target_arch = "wasm32"))]`; a new dependency behind a feature must not break a wasm build of a sibling feature. Every public async trait is `Send` on every target, with no `cfg` in a public signature, held by the witnesses of `src/send_rule/` and `tests/arch_send_rule_843.rs`: a new public async door lands with its witness.
7. **Clippy is `-D warnings`, rustfmt is law, doc tests compile.** `tools/gates/run` (below) runs the gates of the required checks this machine can run, each by its step's own command; the gates and what each event of CI runs are `docs/RULES.md`, "What CI runs".
8. **The README's code is the examples.** Every ```rust block in `README.md` that opens with `// examples/<name>.rs` equals that file's body; `tests/readme_examples.rs` pins the bytes. Change the example, run it, paste it. Never write a README snippet that is not a compiled example. The first screen is held by `tests/front_page.rs` to its budgets.
9. **Semver within 0.3 is additive.** A new public field on a struct that downstreams build with a literal is called out in the changelog with the one-line migration. A release that is wrong against its predecessor is yanked and superseded; a defect that every published release carries is answered by a patch on the stable line and an advisory, and nothing is yanked. The public surface is also a checked-in text: `docs/public-surface.txt`, written by `python3 -B .github/scripts/public_surface.py` and held to the sources by `tests/arch_public_surface_843.rs`; a change of a public shape moves a line of it in the same commit.
10. **A release is a ritual, not a habit.** `Cargo.toml` version, a `CHANGELOG.md` entry (what changed, why it was wrong, which test pins it, the parity note if any; between releases the entry is a file of its own under `changelog.d/`, `python3 -B .github/scripts/changelog_fragments.py name <slug>` printing the path: a change adds that one file and never edits `CHANGELOG.md`), tag `vX.Y.Z`, push `main` and the tag (a version is published by `release.yml` alone, by crates.io trusted publishing); `RELEASING.md` holds every step. Downstreams pin `"0.3"` and pick a patch up on their next `cargo update -p bsv-rs`. A `v*` tag, once made, is neither deleted nor moved, by anyone. `main` is the only line.
11. **A finding is fixed as a class.** Name the invariant the instance broke, and in the same turn look for its siblings by a run (every door of the same shape, the stable line) and read the reference's mechanism at the pin. Then fix the class by a machine the compiler or CI runs (a type that owns what it derives, an architecture test over every door found by signature, a fuzz invariant, recorded cells), not the one door alone; so no public signature names a type of a dependency unlisted (`tests/arch_no_foreign_type_843d23.rs`), and every reader door of the crate is a row of `tests/arch_reader_doors_framing_843.rs`: a new door with no row fails.
12. **A defect reachable from outside input is worked off the public repository until its patch can be released in the same sitting.** This repository is public. While a published line carries a defect that a peer's bytes or text can reach, it goes to a draft security advisory (`SECURITY.md`), never to an issue, a PR description, a public branch or a working note; its fix is built and read on branches pushed only to the advisory's temporary private fork, and the public pull requests are opened only when the release can follow in the same sitting (`RELEASING.md` step 23).
13. **A choice with a public, wire or verdict consequence is decided by independent reads.** Three to five design reads, each alone, each with a distinct lens and a bounded block (decision, confidence, rationale, residual risks); a split goes to a tie-break of three. The decision is put as one recommendation with the count, the rejected options and the fact that decided each.
14. **A value's id is always the hash of its current fields; no caller duty.** A type that stores something derived from its fields (a cache, an index) owns those fields and lends them only through `&mut` doors that clear or repair what is derived, so a stale identity does not compile: `Transaction`'s four serialized fields are private (`src/transaction/transaction/fields.rs`, the one place its caches are emptied), and a `Beef` (`src/transaction/beef/rows.rs`) and a `Script` (`src/script/script_cache.rs`) are held the same way. Four machines hold the law: the compiler, `tests/arch_field_writes_843.rs`, the seeded properties `tests/transaction_identity_843.rs` and `tests/beef_rows_843b.rs`, and the fuzz invariants of `fuzz_transaction_parser` and `fuzz_beef_parser`; `tests/arch_owned_fields_843.rs` refuses a public field on any struct under `src/` that holds a cache or an index.

## Checking a change

`tools/gates/run` runs on this machine the gates of the required checks of `ci.yml` that a contributor's machine can run, each by its step's own command (`tools/gates/gates.toml` names each gate and the step it mirrors), and prints one line a gate: its name and `ok`, `FAILED` with its log, or `not run:` with what this machine lacks. It runs cargo under CI's stable by its number, installs no toolchain, and keeps its tools, target dir and logs outside the checkout (`BSV_RS_GATES_HOME`, `~/.cache/bsv-rs-gates` by default).

```sh
tools/gates/run                 # the gates CI's plan selects for what the working tree changes against origin/main
tools/gates/run --fast          # every gate that builds nothing (no cargo, and rustfmt)
tools/gates/run --all           # every gate
tools/gates/run --only clippy   # one gate; --list names them
tools/gates/run --body pr-body.md   # public-text also reads the pull request's body
```

Six required checks are not run here, each a row of the table with its reason that `--list` prints: `dependents`, `tests (32-bit, affected)`, `fuzz corpus replay`, `tests (feature sets)`, `tests (windows, affected)` and `sibling-judge`. `--quiet` prints only what did not pass; the exit status is 1 on a failure, 3 when a gate could not run here, and 2 when the tool itself cannot start.

## Downstreams to keep in mind

The list of dependents is `docs/DEPENDENTS.md`: its pin table under "Rust consumers" (each consumer's repository, the ref read, its requirement, its features and its target) and its "App trees". This section keeps only what that document does not say:

- `bsv-overlay-cloudflare`'s `overlay-engine` judges scripts at the submit door with a `Spend` per input it builds itself, behind its own static push-only refusal at every version (`crates/overlay-engine/src/script_door.rs:557,649,857` at `9a0f3c29`), not through `Transaction::verify`.
- The workers without a row in its tables and the local clones the grep below reads are its section "Notes moved from the root guide".

A change to a public struct's shape, an error text a downstream matches on, or a wasm-relevant dependency is a change to all of them: grep their `Cargo.toml`s and their code before you publish.

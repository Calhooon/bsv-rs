# Lane b-id-con: the identity and contacts buckets #818, #907, #959

Base: `beta` at `1cff1a8a`. One pull request; the two residues that were small and sure are built, every other line answered. On `beta` alone: the stable line takes emergency fixes only.

## The table

| Bucket | Line | Fate | Evidence |
|---|---|---|---|
| #818 | 1. An attribute-filter drop is counted nowhere (an additive `IdentityClient::attribute_filter_drops() -> u64`) | DECIDED, NOT BUILT (the decisions below) | A new public item; question D1 below |
| #818 | 2. The other identity doors send questions the overlay refuses | ALREADY TRUE | `src/identity/client_door_args.rs`; `tests/identity_door_args_818b.rs` (#905) |
| #818 | 3. Four mutations of the #751/#756 code survive | ALREADY TRUE | `src/identity/client_attributes_818_tests.rs`; `tests/identity_query_bounds_756.rs:219` `a_key_tagged_03_is_admitted_818` |
| #818 | 4. The evidence count over repeated entries is unpinned | ALREADY TRUE | `src/identity/evidence_818_tests.rs` (`:170` the raw entry written twice) |
| #818 | 5. A displaced liar's count is not in the CHANGELOG | ALREADY TRUE | `CHANGELOG.md`, the #818 entry's "A displaced liar's count." paragraph; `src/identity/evidence.rs:103-109` rustdoc |
| #907 | 1. `add_contact` and `remove_contact` answer `Ok` when the wallet failed | ALREADY TRUE | `src/identity/contacts.rs:187` (every wallet call `?`), `src/identity/contacts_actions.rs:307`; `tests/contacts_wallet_failures.rs` |
| #907 | 2. The contact actions' words, labels and options | ALREADY TRUE | `src/identity/contacts_actions.rs`; `tests/contacts_listed_spend.rs` |
| #907 | 3. `IdentityClient::new` leaves no door to its resolver's hint count | DECIDED, NOT BUILT (the decisions below) | A new public item; question D2 below. `IdentityClient::with_resolver` (`src/identity/client.rs:327`) over a caller's `Arc<LookupResolver>` reads both counts today |
| #907 | 4. `src/identity/` is in no mutation surface | BUILT (D3) | The measurement is built (#991's lane record); the five measured files are the `identity` surface since the fix-up (D3 below) |
| #907 | 5. Two blind spots in #897's tests | ALREADY TRUE | `tests/identity_hint_displaced_818.rs:205`; `src/identity/evidence_818_tests.rs` |
| #907 | 6. Inputs no identity test serves | ALREADY TRUE | the #907 cases of `tests/vectors/identity_attributes_751.json`, `identity_query_bounds_756.json`, `identity_evidence_818.json` and their tests |
| #959 | 1. The stable line answers a cached contacts read in a HashMap's order | DECIDED, NOT BUILT (the decisions below) | A stable-line question; nothing built here (beta alone). Question D4 below |
| #959 | 2. A contact key the basket holds twice (an additive `get_contacts_for_key`) | DECIDED, NOT BUILT (the decisions below) | A new public item; question D5 below |
| #959 | 3. What the contacts replay compares | ALREADY TRUE | `tests/contacts_replay.rs` (#991, #998) |
| #959 | 4. Three lines no test holds | ALREADY TRUE | `tests/contacts_replay.rs`; `tests/contacts_wallet_failures.rs`; the `contacts.rs` mutation run of #991 |
| #959 | The cold-cache load (beside line 3) | ALREADY TRUE | `src/identity/contacts.rs:226` `ensure_loaded`; `tests/contacts_wallet_failures.rs:402` (#998) |
| #959 | What a save caches (beside line 3) | ALREADY TRUE | `record::contact_of` in `add_contact`; `tests/contacts_replay.rs:827` (#998) |
| #959 | `get_contact` of a text that is no key answers `None` where the reference throws | BUILT | `src/identity/contacts.rs` `get_contact`; `tests/contacts_key_arguments.rs`, RED 15 cells on `1cff1a8a` |
| #959 | `update_contact(A, Contact { B })` writes B: the two keys are not compared | BUILT | `src/identity/contacts.rs` `update_contact`; `tests/contacts_key_arguments.rs`, RED on `1cff1a8a` |

Counts: built 2, already true 12, needs a decision 5, not a defect 0. After the fix-up's decisions: built 3 (D3 and the two lines), decided not to build 4 (D1, D2, D4 in the migration notes, D5 stated).

## The two built lines

`get_contact`: the reference's `getContacts(identityKey)` runs `validateIdentityKey` on the asked text before anything else (`ts-stack@edf6e03` `packages/sdk/src/identity/ContactsManager.ts:316-317`, the rule at `:83-94`). This crate answered `Ok(None)` and asked nothing. It now refuses the text as `Error::IdentityError` in the reference's words before any wallet call, through `contact_identity_key`, the helper the identity client's by-key door already used with contacts (#818b). The words of the 15 refused key cells are the ones `tests/vectors/identity_door_args_818b.json` recorded in its `resolve_with_contacts` column; the two accepted cells make the one `listOutputs` of the cold load. A change of an answer, so the commit carries `!` and a `BREAKING:` line.

`update_contact(key, contact)`: this crate's own door (the reference has `saveContact(contact)` alone, keyed by the contact's own key, `:527-534`). It checked `key` against the cache and then saved `contact` under `contact.identity_key`, so a caller whose two arguments disagreed wrote, or overwrote, the other contact. It now refuses that call before any wallet call, cold or warm, as `IdentityError("Invalid contact update: the contact's identityKey is not the identity key named")`, and nothing is written.

No consumer in the local clones of the dependents calls either method (a grep of their `*.rs` for `get_contact`, `update_contact` and `ContactsManager`).

## The questions (build nothing until answered)

D1 (#818 line 1). Should `IdentityClient` count the certificates the attribute matcher drops?
- (a) An additive `attribute_filter_drops() -> u64`, read as `txid_hint_contradictions` is: a caller can tell a padded host answer from a short one. Costs a caller nothing; one more public item to keep.
- (b) Nothing: the reference counts no drop either (`filterCertificatesByAttributes` returns the kept list alone).
- Recommendation: (b) for the cut, (a) only when a consumer asks; a count with no reference twin is a surface to defend.

D2 (#907 line 3). Should a client built by `IdentityClient::new` give its resolver's hint count?
- (a) An additive `lookup_txid_hint_contradictions() -> u64` forwarding `LookupResolver::txid_hint_contradictions`.
- (b) An additive `resolver(&self) -> &Arc<LookupResolver>` lending the resolver (more reach, more surface).
- (c) Nothing: `with_resolver` over a resolver the caller keeps already reads both counts.
- Recommendation: (c), stated in the rustdoc of `new`; (a) if a consumer needs it without building its own resolver.

D3 (#907 line 4). Does `src/identity/` become a mutation surface?
- (a) The five measured files now (`client_attributes.rs`, `query_bounds.rs`, `evidence.rs`, `contacts.rs`, `contacts_cache.rs`), floors recorded from #991's run.
- (b) The whole module (the parsers and the actions included; a longer nightly).
- (c) None.
- Recommendation: (a): every survivor there is caught or declared, so a floor costs no work and catches a regression; the rest after a run of its own.

D4 (#959 line 1). The stable line's cached contacts read answers a HashMap's order.
- (a) A stable patch of the cache alone (the beta change of #904's eighth fold, ported).
- (b) Leave it to the 0.9.0 cut, one sentence in its migration notes.
- Recommendation: (b): an order of a local cache is no fault from outside input, and the stable line takes emergency fixes only.

D5 (#959 line 2). A key the basket holds twice: should the managers gain `get_contacts_for_key(&str) -> Result<Vec<Contact>>`, with the by-key door with contacts answering every entry (`ContactsManager.ts:376`, `:388-390`; `IdentityClient.ts:575-576`)?
- (a) Additive door, the by-key identity door answering every entry: closer to the reference, one new public item, and `resolve_by_identity_key` may answer more than one identity for a contact.
- (b) Nothing: no writer of this crate or the reference produces the state (each save replaces the key's entry); the recorder keeps no such sequence.
- Recommendation: (b), stated; (a) at the cut if a consumer reads a basket another writer filled.

## The decisions (the pull request's fix-up)

- D1: no counter. The reference counts no certificate `filterCertificatesByAttributes` drops; stated in the CHANGELOG entry's parity note.
- D2: no door. `IdentityClient::with_resolver` over a resolver the caller keeps reads both counts; `IdentityClient::new`'s rustdoc says so.
- D3: yes, the five measured files. `.github/scripts/nightly_mutants.py`'s `identity` surface; `docs/ratchets.json`'s `mutation_floors` at the measured scores (`client_attributes.rs` 93, `query_bounds.rs` 100, `evidence.rs` 100, `contacts.rs` 100, `contacts_cache.rs` 86; the issue #907); one shard more in a complete run (twenty-four); `docs/NIGHTLY.md`; `IdentitySurface907` in `.github/scripts/test_nightly_mutants.py`. The six missed are not declared in `.cargo/mutants.toml` (an entry there asks three reads of its own); the floors carry them.
- D4: left to the 0.9.0 release, one sentence in the CHANGELOG entry's migration line.
- D5: no door. The difference is stated in the root `CLAUDE.md` list's #904 row: `get_contact` answers one entry, the reference's `getContacts(identityKey)` every entry of a key held twice, no writer of either side making the state.

Beside them, from the reads: `update_contact` judges the key named by `validateIdentityKey`'s rule first, so a text that is no key is refused in its words cold and warm alike (warm it answered `ContactNotFound`); `update_contact_refuses_a_named_text_that_is_no_key_cold_and_warm_959`, RED on `a7d5c4e0`.

## The gate

Run on the commit's tree: the three lines of the Rustfmt step; `cargo +1.100.0 clippy --all-targets --all-features -- -D warnings` (the slices of the Clippy step name no `identity` feature, so the change reaches none of them; not run); `cargo check --all-targets --all-features`; the lib's identity unit tests and every `identity_*`, `contacts_*`, `pushdrop_*` and `script_pushdrop_key_bytes_545` binary three times, the third with `--test-threads=1`, all green; `--test 'arch_*'` (247 passed); `fixtures_replay`; `readme_examples`; `cargo test --doc --all-features identity`; `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features`; the wasm32 build of rule 6; `tools/ratchet/run --check --against origin/beta`; `mutants_entries.py` and its tests; `rows_from_sources.py --check` and `test_rows_from_sources.py`; gitleaks over `origin/beta..HEAD`.

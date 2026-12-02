# Lane mig-910b: the migration page mended where a build of callers' code found it wrong or silent (#910)

Base: `origin/beta` at `8dd4d4c2a892e70c364649f15b8d6081ef565f01`. The newest 0.8 release: 0.8.17 (`v0.8.17`).

## What was measured

On 2026-12-02 six dependents were built against `beta` at `8dd4d4c2` and moved with `docs/MIGRATION-0.9.md`'s fixes in scratch copies; three built and passed their tests with the page's fixes alone. Every compiler error met was classed under the row of table 1 it belongs to. The page was wrong or silent in five places.

## The five

| Place | Before | After | The compile it rests on |
|---|---|---|---|
| Row 1, a sibling hash text that is not 64 hex digits | the fix named `new(offset, hash)` and said nothing of such a text | `MerkleHash::from_hex(&text)?` refuses it, so no leaf holds one; table 4 says what 0.8.17 answered | 0.8.17: a leaf of `"zz"` x 32 or 63 digits paired as the txid alone, 62 digits as 31 bytes, a root each, no error; the base: `MerkleHash::from_hex` refuses all three in `A merkle hash must be 64 hexadecimal digits.` |
| Row 10, `overlay::Steak` | not named | named, with E0599 and `Steak::default()` | 0.8.17: `Steak::new()` compiles; the base: E0599 `no associated function or constant named new found for struct HashMap<String, AdmittanceInstructions, SeededState>`; `Steak::default()` compiles and inserts |
| Row 1, `MerkleHash` has no `Default` | not on the page | E0277, and `.ok()` or `.map(\|h\| h.to_string()).unwrap_or_default()` | 0.8.17: `compute_root(Some(absent)).unwrap_or_default()` answers `""`; the base: E0277 `the trait bound MerkleHash: Default is not satisfied` |
| Table 4, the malformed sibling | not on the page | a row: the 0.8.17 answer and the 0.9 refusal | as row 1's |
| The steps, the order of moving | not on the page | step 1: a crate that depends on this crate directly and through another crate moves after that other crate's release on 0.9; `cargo tree -d`, `cargo tree -i bsv-rs@0.8`, `[patch.crates-io]` | a scratch pair (a crate requiring 0.8.17, a crate requiring it and the base): `cargo tree -d` lists `bsv-rs` twice, `cargo tree -i bsv-rs@0.8` names the crate that brings it, `cargo tree -i bsv-rs` answers `specification bsv-rs is ambiguous`, and passing one copy's `PrivateKey` where the other's is wanted is E0308 `expected PrivateKey, found a different PrivateKey` with the note `there are multiple different versions of crate bsv_rs in the dependency graph` |

The `MerkleHash` default is on row 1 and not a row of its own: it is `compute_root`'s retyped return, whose callers row 1's Met column counts already. The Met column was not counted again for any form added.

## The class: every row the measurement exercised

For each row of table 1 the measurement met (11 of 24), the compiler's opening lines callers saw against the row's text, and whether the fix compiles as written. A path qualification rustc adds where a name is ambiguous (`bsv_rs::Transaction` for `Transaction`, `std::string::String` for `String`) is read as the same line.

| Row | Lines callers saw | Verdict |
|---|---|---|
| 1 | E0560 on a literal (on the page); E0615 `attempted to take value of method hash on type &MerklePathLeaf` and E0609 `no field duplicate` on a leaf's fields read; E0308 on `compute_root`'s answer (on the page); E0308 `expected MerkleHash, found String`, `expected Txid, found &str`; E0277 `MerkleHash: Default` | mended here (the reads, the default, the hash text) |
| 2 | E0308 `expected Txid, found String` | true as written |
| 3 | E0308 `expected Txid, found &String` (on the page); E0599 `no method named as_str found for struct Txid`, `to_ascii_lowercase`; E0277 `Txid: AsRef<[u8]>` | mended here (the text methods; the E0277 site is read through `.to_string()`, the fix the row gives) |
| 4 | E0063 `missing fields privileged, privileged_reason and seek_permission` | true as written |
| 5 | E0639 `cannot create non-exhaustive struct using struct expression` | true as written |
| 6 | E0615 on `version`, `inputs`, `outputs`; E0599 `invalidate_caches` | true as written |
| 7 | E0615 on `txs`, `bumps`; E0599 `find_txid_mut` | true as written |
| 8 | E0308 `expected Vec<u8>, found Result<Vec<u8>, Error>` (on the page); E0308 `expected &[u8], found &Result<..>`, E0608, E0599 `shrink_to_fit` on `Result`, E0277 `Result<..>: AsRef<[u8]>` | true as written (each another use of the same `Result`; the row's `?` mends every one) |
| 9 | E0004 `non-exhaustive patterns: _ not covered` (1 site) and `&_ not covered` (3 sites) | mended here (`&_`; what the wildcard answers) |
| 10 | E0599 on `Steak::new()` | mended here |
| 13 | E0308 `expected Option<&str>, found &str` | true as written |

Counts: 11 rows exercised, 7 true as written, 4 mended here.

## RED

- `tests/migration_page_910.rs`' `the_page_names_the_forms_its_measurement_against_callers_met_910`: on a scratch copy of the base with the file overlaid, 1 of 9 RED, naming the nineteen statements the page lacked; green on the tip.
- `tests/migration_0_9_forms_910.rs`' five new forms are documents of the tree as it is: green on the tip; the forms they replace are the scratch crate's (above).

## On `beta` alone

The stable line takes emergency fixes only.

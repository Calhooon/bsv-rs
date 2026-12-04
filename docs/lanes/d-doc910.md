# Lane d-doc910: the documents bucket (#910)

Base: `origin/beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. The issue's five lines and its one later line, each read again at that commit.

## The table

| Line | Fate | Evidence |
|---|---|---|
| 1. The #843 entry names E0616 and E0451 for the doc tests | ALREADY TRUE | `CHANGELOG.md:4390` names `E0615` for the four field doc tests and `E0560` for the literal; `:4402` says E0616 and E0451 are what code inside the crate meets (done by #923) |
| 2. The wallet door's header counts five wallet sites | ALREADY TRUE | `src/script/templates/pushdrop_wallet.rs:18-27` names the reader (`read_wallet_key`) and counts no sites (done by #992) |
| 3. A stream test's comment says push-only always | ALREADY TRUE | `tests/beef_stream_603_s4.rs:595-597`: "push-only at a version of 1 or below alone, #816, and the child here is version 1" (done by #923) |
| 4. The migration table a dependent on the stable line reads must carry the earlier prereleases' breaks | NEEDS A DECISION | Where the cut's migration table lives and how its counts are made (below); nothing built |
| 5. Two downstream paths in the root `CLAUDE.md` do not exist | ALREADY TRUE | `CLAUDE.md:308` names the five clones that exist and says the two named until 2026-11-14 are no folder; `src/block/CLAUDE.md:85` the same (done by #992) |
| 6. The relay's row says its features were not read | BUILT | `docs/DEPENDENTS.md`: the row's features cell is the manifest at `44a63204` (`=0.6.0`, default + `auth,wallet,transaction,wasm`; `tests/load_gen/` default + `auth,wallet,http,primitives`), its target cell wasm32 (`crate-type` `cdylib`, `rlib`), read from the clone at that commit; the paragraph that dates the row's cells says so |

Counts: built 1, already true 4, needs a decision 1, not a defect 0.

## Line 4, the question

Where does the cut's migration table live, and is it made by a compile per consumer or by a grep?

- (a) One table in the cut's CHANGELOG entry, rows for every break since the last stable release (the prereleases' included), each count said to be a compile's or a grep's. A caller on the stable line reads one place; the entry grows long.
- (b) A document of its own under `docs/` linked from the entry and the release page. One place to read and to keep; the release page carries a link, not the rows.
- (c) Each prerelease's Migration block left where it is, the cut's entry listing them. Nothing to write; a caller on the stable line walks a dozen entries.

Recommendation: (b), with one scratch compile per consumer for the counts. No line of this lane builds any of them.

## No RED

The one built line is a document no test reads; no file under `src/`, `tests/` or `.github/` moves. On `beta` alone: the stable line takes emergency fixes only.

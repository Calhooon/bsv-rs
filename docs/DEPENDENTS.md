# bsv-rs dependents

Snapshot: 2026-10-23 for the features, targets, production cells and app trees; the Rust consumers' pin table refreshed on 2026-11-14 from the public dependents' live branch tips (15:02Z to 15:03Z; the table's date line below); the ledger from crates.io's reverse-dependency list is 2026-11-10's, read after 0.8.5 was published, and read again on 2026-11-14 (below). `[X]` means read from the named remote commit or run;
`[D]` means reported, including historical production records. A manifest
version is not evidence of the version running in production. The source of
the build matrix is [dependents.lock](dependents.lock); all its revisions were
default-branch heads when read (on 2026-11-14 since the lock's move of that day, the section before the last), save the toolbox's row, read at the tip of its `beta` line since 2026-12-05, again on 2026-12-15 ("The toolbox's row at its 0.9 line"), again on 2026-12-23 ("The toolbox's row at its 0.10 line (2026-12-23)") and again on 2026-12-24 ("The toolbox's row at its 0.11 line (2026-12-24)"), four rows read again at the tips of their `main` lines on 2026-12-17 ("The rows at their consumers' 0.9 lines (2026-12-17)"), and three rows read again on 2026-12-25, `bsv-tracker`'s and `bsv-wallet-cli`'s on their `beta` lines since ("The rows at their lines of 2026-12-25"). Each pin-move pull request
refreshes the lock. The map and scope come from [#83](https://github.com/Calhooon/bsv-rs/issues/83)
and [#101](https://github.com/Calhooon/bsv-rs/issues/101).

## The ledger on crates.io (2026-11-10)

Read on 2026-11-10 after 0.8.5 was on crates.io (20:51:59Z), with
`curl -s -A <client> "https://crates.io/api/v1/crates/bsv-rs/reverse_dependencies?per_page=50"`
(13 crates, `meta.total` 13), each crate's newest version from
`https://crates.io/api/v1/crates/<crate>` (`max_version`, `max_stable_version`)
and a prerelease's requirement from
`https://crates.io/api/v1/crates/<crate>/<version>/dependencies`. These are the
published crates' requirements, not their branch tips (the table after this one).
Pins and actions only. `RELEASING.md` step 23 (g) makes this list, read that
day, the list of who is told.

| Crate on crates.io | Newest stable: requirement | Does 0.8.5 satisfy it? | Newest prerelease: requirement | Action |
|---|---|---|---|---|
| bsv-wallet-toolbox-rs | 0.13.1: `^0.8.0` | yes | 0.14.0-beta.6: `=0.9.0-beta.6` (inside the advisory's prerelease range) | stable: `cargo update -p bsv-rs`; beta: a pin edit to the bsv-rs prerelease that carries the fix, when published |
| bsv-tracker | 0.8.0: `^0.8.0` | yes | 0.9.0-beta.7: `=0.9.0-beta.7` (inside the advisory's prerelease range) | stable: `cargo update -p bsv-rs`; beta: a pin edit, as above |
| bsv-wallet-cli | 0.18.2: `=0.8.3` | no: an exact pin | 0.19.0-beta.7: `=0.9.0-beta.6` (inside the advisory's prerelease range) | stable: a pin edit to `=0.8.5`; beta: a pin edit, as above |
| bsv-middleware-cloudflare | 0.7.2: `^0.8` | yes | none | `cargo update -p bsv-rs` |
| bsv-middleware-core | 0.4.1: `^0.8` | yes | none | `cargo update -p bsv-rs` |
| bsv-middleware-rs | 0.6.2: `^0.8.0` | yes | none | `cargo update -p bsv-rs` |
| bsv-messagebox-cloudflare | 0.8.4: `^0.8.2` | yes | none | `cargo update -p bsv-rs` |
| bsv-chaintracks-cloudflare | 0.7.3: `^0.8.1` | yes | none | `cargo update -p bsv-rs` |
| bsv-wallet-infra-cloudflare | 0.6.0: `^0.8.1` | yes | none | `cargo update -p bsv-rs` |
| bsv-overlay-engine | 0.3.1: `=0.7.0` | no: an exact pin on the 0.7 line | none | a port onto the 0.8 line (no 0.7 patch is published); its repository's `main` pins `=0.7.2` (the table below) |
| bsv-overlay-discovery | 0.3.1: `=0.7.0` | no, as above | none | as above |
| bsv-overlay-cloudflare | 0.3.1: `=0.7.0` | no, as above | none | as above |
| bsv-storage-cloudflare | 0.2.3: `=0.4.5` | no: an exact pin on the 0.4 line | none | a port onto the 0.8 line (no 0.4 patch is published) |

Eight of the thirteen take 0.8.5 on `cargo update -p bsv-rs`; five need a pin
edit or a port; three prereleases pin a `=0.9.0-beta.N` inside the advisory's prerelease range. Two rows of
the table below are not on crates.io's list that day (rust-message-box and
bsv-agent-template): they keep their earlier cells.

Read again on 2026-11-14 at 15:03Z by the same three calls: the same thirteen
crates (`meta.total` 13) at the same newest versions and requirements as the
table above, and bsv-rs's newest stable there 0.8.9 (published 2026-11-13;
0.8.6, 0.8.7 and 0.8.8 between). The column's answer for 0.8.5 is the answer
for 0.8.9: the eight caret rows take it on `cargo update -p bsv-rs`, the CLI's
`=0.8.3` takes no patch without a pin edit, and the four crates pinned on the
0.7 and 0.4 lines sit on lines whose newest published versions are 0.7.2
(2026-10-19) and 0.4.5 (2026-10-12), which no 0.8 patch reaches.

## Rust consumers

Features below are bsv-rs features. `default` means the dependency also enables
`primitives,script`. Slices name the actual feature sets, for the architecture
lane's wasm matrix ([#80](https://github.com/Calhooon/bsv-rs/issues/80)). In
this tree (0.9.0-beta.7, as in 0.8.2), enabling `transaction` also enables `block,script,primitives`.
Worker checks compile the library on `wasm32-unknown-unknown`; their hermetic
tests run natively.

In #80's slice names, the auth/wallet workers match the watchtower slice,
the wasm tracker matches the monitor, `block` is chaintracks, and
`overlay,wasm` is the overlay worker. That lane also checks the broader
`auth,wallet,transaction,overlay,socketio,wasm` slice and the
`auth,socketio,wasm` relay slice. Each dependent here takes its own manifest's
features; the current messagebox manifest requests auth/wallet/transaction/wasm.

### The wasm32 cells and the lines they hold

Each consumer line below is the feature list a production manifest asks for
(received 2026-12-05), and each is held by the build named beside it: a wasm32
cell of `features.yml` (`--no-default-features`, run on a dispatch and before
every tag) or the combined step of `ci.yml`'s `checks`. Default features add
nothing to these sets: `default` is `primitives,script`, and `transaction`
implies both, so a list that names `transaction` resolves to the same set with
default features on or off.

| Consumer line | Its features | Held by |
| --- | --- | --- |
| The auth and wallet Workers (bsv-wallet-infra-cloudflare, bsv-messagebox-cloudflare, bsv-middleware-cloudflare, bsv-agent-template, and the agent crates) | default + `auth,wallet,transaction,wasm` | `wasm32 (watchtower)`: `wallet,auth,transaction,wasm` |
| The storage Worker (bsv-storage-cloudflare) | default + `auth,wallet,transaction,script,overlay,wasm` | `wasm32 (storage)`: `auth,wallet,transaction,overlay,wasm` |
| The chain tracker's Worker (chaintracks-cloudflare) | `block`, no defaults | `wasm32 (chaintracks)`: `block` |
| Two library crates, built natively and into the auth and wallet Workers above | default + `auth,wallet,transaction` | natively by the `features` job's `cargo hack` run of `auth` alone and by the test matrix; on wasm32 inside the Workers by `wasm32 (watchtower)` |
| A native tool | `full` | the test matrix and Clippy (`--all-features`) |

The other cells hold lines of the tables below: `wasm32 (monitor)`,
`transaction,wasm`, the wasm tracker (bsv-tracker); `wasm32 (overlay)`,
`overlay,wasm`, the overlay worker (bsv-overlay-cloudflare); `wasm32 (app-layer)`,
`overlay` without `wasm`, the overlay app layer (bsv-overlay-app-layer), whose lock
row builds it on wasm32 and on no other target; `wasm32 (relay)`,
`auth,socketio,wasm`, a relay slice no row asks for; `wasm32 (beef-reader)`,
`wallet`, a consumer that reads a BEEF and verifies nothing, no row's set, there for its
ceiling; and `wasm32 (combined)`,
`auth,wallet,transaction,overlay,socketio,wasm`, on every event. No line names
`socketio`, so before the storage cell no build held the storage Worker's set,
`auth` and `overlay` together without it. Every wasm32 row of `docs/dependents.lock`
resolves to exactly one cell's set (`tests/arch_wasm_slices.rs`; a row whose
`wasm_features` turn on features of this crate names them in `wasm_sdk_features`).

The pin table's rows for the lock's consumers were read again on 2026-11-28,
at 01:0xZ, each at its branch's live tip on GitHub with `gh api`
(the tip from `repos/<owner>/<repo>/commits/<branch>`, the manifests the lock's
row names and the `Cargo.lock` at that tip from `contents/<path>?ref=<sha>`; no
local clone); the section "The lock at the dependents' lines of 2026-11-28"
below says what moved. The three beta-line rows and the relay's row
(rust-message-box) were not read on 2026-11-28 and keep their 2026-11-14 (the
relay's 2026-11-12, but its features and target cells, read at the same
commit on 2026-11-29) cells whole, and crates.io's reverse-dependency list was last
read on 2026-11-14 at 15:03Z (13 crates, `meta.total` 13; bsv-rs's newest stable
there was 0.8.9): every crate on it lives in a repository with a row here (the
overlay's row names its three crates, the middleware worker's its two), and the
two rows it lacks say so. The requirement is the manifest's own text (a bare
`0.8.0` is cargo's caret, `^0.8.0`), the resolved version is what a lockfile
committed at that tip holds, and the date beside a sha is its commit's committer
date (UTC). This table is refreshed before every release, by a pull request
of its own ahead of the release pull request (`RELEASING.md`, the step "A
release is a PR like any other"). The features, targets, test selections,
production cells and captains are the 2026-10-23 snapshot's unless a cell says
otherwise.

| Consumer and remote manifest | Ref read | bsv-rs requirement | Resolved version | Features and slice (2026-10-23 `[X]`) | Target; hermetic test selection | Production bsv-rs | Captain `[D]` |
|---|---|---|---|---|---|---|---|
| [bsv-wallet-cli](https://github.com/Calhooon/bsv-wallet-cli), alias `bsv-sdk`, stable line (the lock's row until 2026-12-25) | `main` `c76892ea` (2026-12-25, its tag `v0.18.14`), read 2026-12-25 `[X]` | `=0.8.16` `[X]` | 0.8.16 (`Cargo.lock`) `[X]` | default + `full` | Native, CLI and MCP workspace; an exact pin admits no patch without a pin edit | [D] Unknown | CLI captain |
| bsv-wallet-cli, beta line (the lock's row since 2026-12-25) | `beta` `e237fd15` (2026-12-25), read 2026-12-25 `[X]` | `0.11.2` in the root and in `fuzz/` `[X]` | 0.11.2 (`Cargo.lock` and `fuzz/Cargo.lock`) `[X]` | as above | as above | [D] Unknown | CLI captain |
| [bsv-wallet-toolbox-rs](https://github.com/Calhooon/bsv-wallet-toolbox-rs) | `main` `baaf7c90` (2026-11-28), read 2026-11-28 `[X]` | `0.8.13` `[X]` | no lock committed `[X]` | default + `full,http` | Native, `sqlite`; library and integration tests, the whole selection since 2026-11-28 | [D] Unknown | Toolbox captain, stack keeper |
| bsv-wallet-toolbox-rs, beta line (the lock's row since 2026-12-05) | `beta` `351447e5` (2026-12-25), read 2026-12-25 `[X]` | `0.11.3` in the root and in `fuzz/` `[X]` | no lock committed `[X]` | as above | as above | [D] Unknown | as above |
| [bsv-overlay-cloudflare](https://github.com/Calhooon/bsv-overlay-cloudflare), crates `bsv-overlay-engine`, `bsv-overlay-discovery` and `bsv-overlay-cloudflare` | `main` `a2f8c7bc` (2026-11-28), read 2026-11-28 `[X]` | `0.8.12` in the root and in `workers/` (a caret requirement since `2c626f7c`, 2026-11-17; `=0.7.2` before) `[X]` | 0.8.13 (`Cargo.lock` and `workers/Cargo.lock`) `[X]` | default + `overlay`; overlay worker adds `wasm`, app-layer tests add `auth` | Native engine workspace and wasm32 worker workspace (`workers/Cargo.toml`, which `crates/overlay-cloudflare` and `crates/low-app-layer` name by `package.workspace`) | `[D]` 0.5.0 with worker 0.1.3 on 2026-10-13; current unknown | Stack keeper until named |
| rust-message-box (the relay); not on crates.io's reverse-dependency list on 2026-11-12 | `main` `44a63204` (2026-10-21), read 2026-11-12 `[X]` | `=0.6.0` `[X]` | 0.6.0 (`Cargo.lock`) `[X]` | default + `auth,wallet,transaction,wasm` (read at `44a63204` on 2026-11-29 `[X]`; not read on 2026-10-23 or 2026-11-10); `tests/load_gen/`, a native binary, asks default + `auth,wallet,http,primitives` `[X]` | wasm32 (`crate-type` `cdylib`, `rlib`) `[X]`; test selection not read | [D] Unknown | Stack keeper until named |
| [bsv-middleware-rs](https://github.com/Calhooon/bsv-middleware-rs) | `main` `23ec7708` (2026-12-09), read 2026-12-17 `[X]` | `0.9.6` `[X]` | no lock committed `[X]` | default + `auth,wallet,transaction` | Native with consumer feature `axum`; library and integration tests, the whole selection since `4a99c088` (below) | [D] Unknown | Stack keeper until named |
| [chaintracks-cloudflare](https://github.com/Calhooon/chaintracks-cloudflare), crate `bsv-chaintracks-cloudflare` | `main` `05fe1b5d` (2026-12-09), read 2026-12-17 `[X]` | `0.9.3` `[X]` | 0.9.3 (`Cargo.lock`, committed since `413f9eec`, 2026-11-17) `[X]` | `block`, no defaults `[X]` | wasm32; native library and integration tests but two tests that assert the resolved version is 0.9.3 (below) | [D] Unknown | Stack keeper until named |
| [bsv-tracker](https://github.com/Calhooon/bsv-tracker/blob/96a55b5be5af5b2eecc88d3ac2cf36edcb8ddd06/Cargo.toml) | `main` `96a55b5b` (2026-11-18), read 2026-11-28 `[X]` | `0.8.0` `[X]` | 0.8.13 (`Cargo.lock`) `[X]` | `transaction`, no defaults; wasm adds `wasm` | Native and wasm32; native library and integration tests | [D] Unknown | Stack keeper until named |
| bsv-tracker, beta line (the lock's row since 2026-12-25) | `beta` `0712ca78` (2026-12-25), read 2026-12-25 `[X]` | `0.11.2` `[X]` | 0.11.2 (`Cargo.lock`) `[X]` | `transaction`, no defaults; wasm adds `wasm` (read 2026-12-25 `[X]`) | Native and wasm32; native library and integration tests | [D] Unknown | Stack keeper until named |
| [bsv-wallet-infra-cloudflare](https://github.com/Calhooon/bsv-wallet-infra-cloudflare/blob/fb996354a5219d65b4694d762e39fed7d753347b/Cargo.toml), alias `bsv-sdk` | `main` `fb996354` (2026-12-21), read 2026-12-21 `[X]` | `0.9.8` `[X]` | 0.9.10 (`Cargo.lock`) `[X]` | default + `auth,wallet,transaction,wasm` | wasm32; native library and integration tests, the whole selection since `208f7482` (below) | [D] Unknown | Stack keeper until named |
| [bsv-messagebox-cloudflare](https://github.com/Calhooon/bsv-messagebox-cloudflare/blob/9e9082e40171efe7a98e8effdc57aa2a7f4aaa1c/Cargo.toml) | `main` `9e9082e4` (2026-11-27), read 2026-11-28 `[X]` | `0.8.12` in the root, `0.8.1` in `tests/load_gen/` `[X]` | 0.8.12 (`Cargo.lock`, committed since 2026-11-17) `[X]` | default + `auth,wallet,transaction,wasm` | wasm32; native library tests; the integration suite's version guard asserts the resolved bsv-rs is 0.8.12 (0.8.3 at the revision locked until 2026-11-28) and is excluded, as any later patch fails it; `tests/load_gen` is a separate live client, excluded | [D] Unknown | Stack keeper until named |
| [bsv-middleware-cloudflare](https://github.com/Calhooon/bsv-middleware-cloudflare/blob/d132d0016d0af65c8cbccba702fba9a05dd21def/Cargo.toml), alias `bsv-sdk`; crates `bsv-middleware-cloudflare` and `bsv-middleware-core` (the `core/` member) | `main` `d132d001` (2026-12-21), read 2026-12-21 `[X]` | `0.9.6` in the root, `0.9.5` in `core/` `[X]` | no lock committed `[X]` | default + `auth,wallet,transaction,wasm`; workspace `core` takes the same slice without `wasm` | wasm32 with consumer features `refund,d1-claims`; native workspace library and integration tests | [D] Unknown; see Zanaadu's historical embedded worker below | Stack keeper until named |
| [bsv-agent-template](https://github.com/Calhooon/bsv-agent-template/blob/b1dcbdbfa9d8beab6783dc515789f5690968f462/Cargo.toml), alias `bsv-sdk`; not on crates.io's reverse-dependency list on 2026-11-14 | `main` `b1dcbdbf` (2026-10-13; the linked commit, still the tip), read 2026-11-28 `[X]` | `0.6.0` `[X]` | 0.6.0 (`Cargo.lock`) `[X]` | default + `auth,wallet,transaction,wasm` | wasm32 | [D] Unknown | Stack keeper until named |
| [bsv-storage-cloudflare](https://github.com/Calhooon/bsv-storage-cloudflare/blob/b5f569449b2cfaf975bfd49c85164d7805e87cfd/Cargo.toml) | `main` `b5f56944` (2026-11-18), read 2026-11-28 `[X]` | `0.8.13` in the root and in `tests/parity/` `[X]` | 0.8.13 (`Cargo.lock`) `[X]` | default + `auth,wallet,transaction,script,overlay,wasm` (`overlay` new since 2026-11-14); parity member `auth,http,overlay` | wasm32 worker; native parity client is live and excluded | `[D]` 0.4.5 with worker 0.2.1 on 2026-10-13; current unknown | Stack keeper until named |

The selected native suites use in-memory data, local databases or local mocks;
their existing ignored live tests remain ignored. No `--ignored`, load
generator, wallet, broadcaster example or deployment command is run. The
toolbox's test rules identify its ignored network tests explicitly. The wasm
checks exclude host-only dev dependencies such as SQLite.

The CLI's exact pin does **not** admit a patch (on 2026-10-23 it was `=0.8.1`
and did not admit 0.8.2; on 2026-11-10 it is `=0.8.3` and does not admit
0.8.4 or 0.8.5; 0.8.4 was tagged and never published; on 2026-11-14 it is
still `=0.8.3` and admits none of 0.8.5 to 0.8.9; on 2026-11-28 it is `=0.8.13` and does not admit 0.8.14). It is recorded and reported as skipped, rather than silently compiled
against its registry copy. On 2026-10-23 seven public Rust repositories
admitted that tree. A stable caret does not admit a
beta prerelease either. The planner prints every exclusion and builds all
admitted rows without a best-effort or continue-on-error path.

## App trees

Not measured on 2026-11-10: every row of this section is the 2026-10-23
snapshot's, and the pins below (Zanaadu's `=0.4.5` among them) are not reached
by a 0.8 patch.

These private remote manifests were read with the available read credential,
not from local app checkouts. The epic's older app pins are superseded by this
snapshot. There is one app row here even when the lock needs several distinct
Rust requirements for that app.

| App and remote revision `[X]` | Direct and layer pins `[X]` | Features, target and test scope | Production bsv-rs | Captain `[D]` |
|---|---|---|---|---|
| `~/bsv/agents` (private) | Twelve agent crates plus `viewer` use `0.8`; middleware `0.7.2`. `manage` uses bsv-rs `0.5.0`, toolbox `0.7.7` | Agents: default + `auth,wallet,transaction,wasm`; viewer omits explicit `transaction` (wallet enables it). wasm32 compile only; no agent execution or unreviewed app tests. `manage`: native `full`, excluded | [D] Unknown | Agents captain; keeper coordinates |
| `~/bsv/zanaadu` (private) | `overlay-lib`, `parity-harness`, `middleware`, `app-layer-lib`: `=0.4.5`; tracker `=0.2.1`; middleware `=0.5.2`; overlay engine/discovery git `bd6cdb47`. Audit `door-census` also carries `0.3.35`. Frontend SDK `^1.8.11`, toolbox-client `^1.7.13`; contracts SDK `^1.8.8`, toolbox `^1.2.48` | Default + `wasm`; middleware/app-layer add `transaction`. wasm32 libraries, native parity harness. Excluded Rust pin; TS consumes worker contracts, not a Cargo patch | `[D]` embedded middleware 0.5.2 / bsv-rs 0.4.5 on 2026-10-12; current unknown | Zanaadu captain; keeper coordinates |
| `~/bsv/teragunv2` (private) | API, gun, signer workspace: `0.7`; identity resolver `=0.4.5`; identity node uses Zanaadu overlay-lib git `94214d9f` and engine git `3028a3a9`; frontend/test-harness SDK `^3.2.1`, gun tests SDK `^1.1.25` | Default + `wallet,auth,transaction,wasm` workspace; resolver defaults. wasm32 API/identity, native test utilities. Excluded Rust pins | [D] Unknown | Teragun captain to be confirmed by keeper |
| `~/bsv/the-composer` (private) | SDK `^1.10.4`; no Cargo manifest | TypeScript app consumes the workers; no direct Rust build | [D] Unknown | Composer captain to be confirmed by keeper |

Twelve agent crates are admitted at this snapshot. The matrix checks all thirteen libraries.

Historical production cells above are reports from the keeper's
`bsv-stack-lean/docs/p0/versions-2026-10-10.md`, read 2026-10-23. That page's
later dated entries are history, not a fresh deployment inventory. No service
was contacted to infer its current version. The proposed re-pin dates have
passed (the next section); no fresh production version and no newly named owner
is recorded here.

## The re-pin train proposed on 2026-10-23, and where the pins stand

The table below is the proposal as written on 2026-10-23, kept as the record
of what was proposed. Its dates were review targets, subject to each captain's
acceptance and the CLI gate; they authorized no pin move and no deployment.
All eight have passed, no acceptance is recorded here, and this page sets no
new date. The keeper owns unnamed worker rows until a captain is recorded.

| Proposed date (passed) | Captain | Re-pin scope and gate |
|---|---|---|
| 2026-10-24 | CLI and toolbox captains | CLI exact `=0.8.1` to the approved stable pin, then both beta lines explicitly take the chosen bsv-rs beta prerelease; refresh lock revisions and run the CLI gate |
| 2026-10-24 | Stack keeper, overlay captain when named | Overlay's two workspaces and worker members off `=0.7.2`; align its tracker/middleware pins in its own PR, run engine and worker fixtures |
| 2026-10-25 | Stack keeper, agent-template captain when named | Template off `0.6.0`, with its middleware line; wasm32 and hermetic route fixtures after the CLI gate |
| 2026-10-26 | Stack keeper, storage captain when named | Storage off `=0.4.5`, including its parity member and engine/middleware dependencies; check the existing registry dependency, then the storage fixtures; a live parity run needs separate authority |
| 2026-10-26 | Agents captain | Keep the admitted agent/viewer `0.8` rows current; move `manage` off `0.5.0` with its toolbox in the app's own PR |
| 2026-10-27 | Zanaadu captain | Move the four `=0.4.5` library/harness rows together with tracker, middleware and overlay dependencies; audit tools stay explicitly separate; review the TS worker contracts |
| 2026-10-27 | Teragun captain via keeper | Move the `0.7` workspace and `=0.4.5` identity resolver with the embedded overlay dependencies; review both TS SDK lines and worker contracts |
| 2026-10-27 | Composer captain via keeper | Review the worker API/recorded exchanges against the CLI canary; no Cargo pin to change |

What the public dependents' own lines read on 2026-11-14 (the pin table above;
the newest published version of each bsv-rs line from crates.io at 15:04Z:
0.8.9 of 2026-11-13, 0.7.2 of 2026-10-19, 0.6.1 of 2026-10-15, 0.4.5 of
2026-10-12, and the prerelease 0.9.0-beta.7 of 2026-11-04):

| The line a dependent asks for | Dependents (requirement at the tip read) | What reaches it |
|---|---|---|
| A caret on 0.8 | bsv-wallet-toolbox-rs `main` (`0.8.0`), bsv-middleware-rs (`0.8.0`), chaintracks-cloudflare (`0.8.1`), bsv-tracker `main` (`0.8.0`), bsv-wallet-infra-cloudflare (`0.8.1`), bsv-messagebox-cloudflare (`0.8.2`; `0.8.1` in `tests/load_gen/`), bsv-middleware-cloudflare and its `core/` (`0.8`) | Every stable 0.8 patch, on `cargo update -p bsv-rs`. A committed lock holds its version until that update: the tracker's holds 0.8.9, the wallet infra's and the message box's `tests/load_gen/` hold 0.8.1; the other four, and the message box's root, commit no lock |
| An exact pin on 0.8 | bsv-wallet-cli `main` (`=0.8.3`) | No patch without a pin edit |
| An exact prerelease | bsv-wallet-cli `beta` (`=0.9.0-beta.6`), bsv-wallet-toolbox-rs `beta` and bsv-tracker `beta` (`=0.9.0-beta.7`) | That prerelease alone; no stable patch |
| The 0.7 line | bsv-overlay-cloudflare (`=0.7.2`; its three published crates `=0.7.0`) | No 0.8 patch; 0.7.2 is the newest 0.7 |
| The 0.6 line | bsv-agent-template (`0.6.0`, a caret; its lock 0.6.0) | No 0.8 patch; 0.6.1 on `cargo update -p bsv-rs` |
| The 0.4 line | bsv-storage-cloudflare (`=0.4.5`, root and `tests/parity/`) | No 0.8 patch; 0.4.5 is the newest 0.4 |

Against the proposal's rows that name a public repository: the CLI's `main`
reads `=0.8.3` where the proposal read `=0.8.1`, an exact pin still, and the
three beta lines each pin a published prerelease; the overlay (`=0.7.2`), the
template (`0.6.0`) and the storage worker (`=0.4.5`) read as the proposal found
them. The relay's row and the four private app rows were not read on
2026-11-14: nothing here says whether they moved.

Other admitted workers and LOW re-pin by their captains after the CLI gate,
as [RELEASING.md](../RELEASING.md) describes. Re-pin PRs update the exact remote
revision, requirement, manifests, features, targets and test selection in the
lock; new feature/target shapes also update the architecture lane's matrix.

## The lock against the table (2026-11-14)

[dependents.lock](dependents.lock) was the 2026-10-23 snapshot until
2026-11-14, when the read above found nine of its fourteen rows (seven
repositories) behind their branches' tips, two of them with an older
requirement, and the lock was moved to the tips the same day (each tip read
again with `gh api` at 18:48Z: the eleven repositories public, none archived,
the eleven shas the table's). The lock names the revisions the `dependents` job
checks out and builds, and at each the requirement, features and manifests it
declares are that revision's manifest's (the job verifies it; every moved row
was read at its new revision by the job's own reader, `declared_dependency`).

| Lock rows | Revision until 2026-11-14 | Revision since (the tip of `main`) | What moved |
|---|---|---|---|
| `bsv-wallet-cli` | `5e0dbb06`, `=0.8.1` | `2cc76c9d`, `=0.8.3` | revision and requirement |
| `bsv-wallet-toolbox-rs` | `e9857b8b`, `0.8.0` | `3ddf48db`, `0.8.0` | revision |
| `bsv-tracker` | `c127bccd`, `0.8.0` | `fdc88960`, `0.8.0` | revision |
| `bsv-wallet-infra-cloudflare` | `d0dba8d2`, `0.8.1` | `2025fcde`, `0.8.1` | revision |
| `chaintracks-cloudflare` | `dcfa491a`, `0.8.1` | `eff96cbc`, `0.8.1` | revision |
| `bsv-messagebox-cloudflare` | `190a8a78`, `0.8.1` | `32afeeed`, `0.8.2` | revision, requirement and the test selection's comment |
| `bsv-overlay-cloudflare`, `bsv-overlay-worker`, `bsv-overlay-app-layer` | `a10ada00`, `=0.7.2` | `2abcd748`, `=0.7.2` | revision |
| `bsv-middleware-rs` | `5a1fd275`, `0.8.0` | the same | nothing: at the tip |
| `bsv-middleware-cloudflare` | `d7ccb6c1`, `0.8` | the same | nothing: at the tip |
| `bsv-agent-template` | `b1dcbdbf`, `0.6.0` | the same | nothing: at the tip |
| `bsv-storage-cloudflare`, `bsv-storage-parity` | `25632935`, `=0.4.5` | the same | nothing: at the tip |

No row's features, targets, manifests or test selection moved. The message
box's selection stays its library tests: at `32afeeed` its integration suite's
version guard (`tests/middleware_version_guard.rs`) asserts that the resolved
bsv-rs is 0.8.3, which any later patch fails, where at `190a8a78` it pinned
0.8.1; the row's comment says so. The three beta lines are not rows of the lock.

What the plan admits (`dependents.py plan`, run on 2026-11-14 with the moved
lock). On the stable line's tree (0.8.9): seven rows, the seven caret
repositories (`bsv-wallet-toolbox-rs`, `bsv-tracker`,
`bsv-wallet-infra-cloudflare`, `chaintracks-cloudflare`,
`bsv-messagebox-cloudflare`, `bsv-middleware-rs`, `bsv-middleware-cloudflare`),
and seven `SKIP` lines (the CLI's `=0.8.3`, the overlay's three rows at
`=0.7.2`, the template's `0.6.0`, the storage worker's two at `=0.4.5`); the
same seven as with the lock before the move, five of them at a newer revision.
On this tree (0.9.0-beta.7): no row, fourteen `SKIP` lines and
`{"include":[]}`, before the move and after it. That is by design: `admits`
does not guess a prerelease's ordering and admits one only to an exact
requirement equal to it (`.github/scripts/dependents.py`, the branch under
"Pre-release ordering is deliberately not guessed";
`test_caret_pins_admit_only_their_compatible_line` and
`test_beta_requires_an_explicit_exact_pin` pin it), no row of the lock carries
such a requirement, and with a count of 0 the `dependents` status passes on no
check; [#100](https://github.com/Calhooon/bsv-rs/issues/100) owns the beta
lines' rows.

The five moved rows the stable tree admits were run on 2026-11-14 at their new
revisions against `origin/main` (`f569499a`, 0.8.9) with the moved lock, by
`dependents.py run` (macOS arm64, rustc 1.98.1, `RUSTFLAGS=-Dwarnings` as the
workflow sets it), each resolving to the path override (`VERIFIED ... -> bsv-rs
0.8.9 at PR tree`):

| Row | Checks | Tests: passed / failed / ignored |
|---|---|---|
| `bsv-wallet-toolbox-rs` at `3ddf48db` | native, passed | 1,305 / 0 / 14 (27 binaries) |
| `bsv-tracker` at `fdc88960` | native and wasm32, passed | 61 / 0 / 0 (10 binaries) |
| `bsv-wallet-infra-cloudflare` at `2025fcde` | wasm32, passed | 876 / 0 / 1 (8 binaries) |
| `chaintracks-cloudflare` at `eff96cbc` | wasm32, passed | 340 / 0 / 2 |
| `bsv-messagebox-cloudflare` at `32afeeed` | wasm32: not run to an answer on that host (below) | 608 / 0 / 1, the row's test command run by hand |

The message box's wasm32 check builds `ring`'s C sources, and that host's
`clang` has no wasm32 backend (`No available targets are compatible with triple
"wasm32-unknown-unknown"`); the same command stops at the same line at the old
revision `190a8a78`, where `ring` is the same direct dependency, so the stop is
the host's and says nothing of either revision. That check is CI's to witness,
on the `dependents` job's Linux runner. The four moved rows the stable tree
does not admit (the CLI's and the overlay's three) were read, not built.

## The chaintracks row's move of 2026-11-27

The `chaintracks-cloudflare` row moved to `54336437` (the tip of its `main` on
2026-11-27), its requirement to `0.8.12` as the manifest at that revision states
it; no feature, target, manifest or test selection moved. The reason is the
lock, not the code: the revisions this row named before (`dcfa491a` on the
stable line, `eff96cbc` here) commit no `Cargo.lock`, so the `dependents` job
resolved the consumer's graph afresh from the registry on every run. On
2026-11-27 a dispatch of `ci.yml` on `main`'s tip (run 46060791591) was red at
that one cell with no change of this crate or of the consumer: between that run
and the green one of 2026-11-18 (run 44211319788) a release in the registry
moved one proc-macro crate of the graph, and another crate of it stopped
compiling. The consumer has committed its lock since `413f9eec` (2026-11-17),
so at the new revision the job builds what the consumer ships. A row pinned at a
revision with no committed lock can turn red the same way on any day; the table
above says which rows those are (`no lock committed`).

## The lock at the dependents' lines of 2026-11-28

[dependents.lock](dependents.lock) was moved on 2026-11-28 to the tips of the
consumers' `main` branches, every row read at 01:0xZ as the table above says.
Two facts asked for it. The stable release 0.8.14 (2026-11-28) was held for
half an hour by two consumers' unit tests at revisions of October and early
November that asserted verdicts the release corrects, and the lock left them
out by name (`-- --skip <name>`, [#1085](https://github.com/Calhooon/bsv-rs/pull/1085)
here, #1086 on `main`) until the rows moved. And the overlay's three rows still
said `=0.7.2`, so the plan skipped them, where both of the overlay's workspaces
have required `0.8.12` by caret since 2026-11-17 and both its locks hold 0.8.13:
the `dependents` check on `main` had not built the overlay since then. Every
moved row was read at its new revision by the job's own reader
(`declared_dependency`, run over the tip's manifests as `gh api` serves them):
the requirement, features and default features it finds are the row's, all
fourteen rows.

| Lock rows | Revision until 2026-11-28 | Revision since (the tip of `main`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-wallet-cli` | `2cc76c9d`, `=0.8.3` | `9358665d`, `=0.8.13` | 0.8.13 | revision and requirement |
| `bsv-wallet-toolbox-rs` | `3ddf48db`, `0.8.0` | `baaf7c90`, `0.8.13` | none | revision, requirement and the test selection: `tsc_proof::tests::test_hex_roundtrip` is run again, its fixture's index inside its tree since `baaf7c90` (the consumer's pull request #873), and `sqlite` is the row's `features` again |
| `bsv-tracker` | `fdc88960`, `0.8.0` | `96a55b5b`, `0.8.0` | 0.8.13 | revision |
| `bsv-wallet-infra-cloudflare` | `2025fcde`, `0.8.1` | `7f430ccd`, `0.8.11` | 0.8.11 | revision and requirement |
| `chaintracks-cloudflare` | `54336437`, `0.8.12` | the same | 0.8.12 | nothing: at the tip since 2026-11-27 |
| `bsv-messagebox-cloudflare` | `32afeeed`, `0.8.2` | `9e9082e4`, `0.8.12` | 0.8.12 | revision, requirement and the test selection's comment (its version guard now asserts 0.8.12) |
| `bsv-middleware-rs` | `5a1fd275`, `0.8.0` | `97d003bb`, `0.8.12` | none | revision and requirement; the excluded test stays excluded (below) |
| `bsv-middleware-cloudflare` | `d7ccb6c1`, `0.8` | `751e4877`, `0.8.12` | none | revision and requirement |
| `bsv-overlay-cloudflare`, `bsv-overlay-worker`, `bsv-overlay-app-layer` | `2abcd748`, `=0.7.2` | `a2f8c7bc`, `0.8.12` | 0.8.13 (`Cargo.lock` and `workers/Cargo.lock`) | revision and requirement |
| `bsv-agent-template` | `b1dcbdbf`, `0.6.0` | the same | 0.6.0 | nothing: at the tip |
| `bsv-storage-cloudflare`, `bsv-storage-parity` | `25632935`, `=0.4.5` | `b5f56944`, `0.8.13` | 0.8.13 | revision and requirement; the worker's features add `overlay`, as its manifest does |

Twelve rows of nine repositories moved. Three tips commit no `Cargo.lock`
(the toolbox, `bsv-middleware-rs` and `bsv-middleware-cloudflare`), and none of
the three branches committed one in the thirty days before the read, so those
rows stay resolved afresh on every run, as "The chaintracks row's move of
2026-11-27" describes; the lock is the consumer's to commit. No manifest,
target or argument list moved but the toolbox's.

`bsv-middleware-rs` keeps its exclusion: its test
`payment_core::tests::the_door_verifies_against_the_sdks_dispatched_signing_digest`
spends at transaction version 1 with a `SIGHASH_CHRONICLE` signature and expects
it verified, which 0.8.14 refuses in the default mode, and on 2026-11-28 the
mend (the spend built at version 2) is the consumer's pull request #36, open and
not on its `main`. The row's skip goes when a revision of that `main` carries it.

What the plan admits (`dependents.py plan`, run on 2026-11-28 with the moved
lock). On the stable line's tree (0.8.14): twelve rows (`bsv-wallet-toolbox-rs`,
`bsv-tracker`, `bsv-wallet-infra-cloudflare`, `chaintracks-cloudflare`,
`bsv-messagebox-cloudflare`, `bsv-middleware-rs`, `bsv-middleware-cloudflare`,
the overlay's three and the storage worker's two) and two `SKIP` lines (the
CLI's `=0.8.13`, the template's `0.6.0`). On this tree (0.9.0-beta.10): no row,
fourteen `SKIP` lines and `{"include":[]}`, by design (the section of
2026-11-14 above). The check has not built the overlay's or the storage
worker's rows on the 0.8 line before; no consumer's build was run for this
move, so the pull request into `main` that carries it is the witness.

## The rows' moves after 2026-11-28

Two rows changed after the move of 2026-11-28, each by a pull request of its
own, and the pin table above is theirs since.

- `bsv-middleware-rs` moved to `4a99c088` (the tip of its `main` from
  2026-11-28 03:22Z, the consumer's pull request #36): the test the section
  above left out builds its `SIGHASH_CHRONICLE` spend at transaction version 2
  there, so the exclusion went and the row runs its library and integration
  tests whole; its requirement stays `0.8.12`.
- `bsv-wallet-infra-cloudflare` leaves out three tests at `7f430ccd`, by name:
  the unit test `door::beef_measure::tests::the_counts_are_the_parses` and, in
  `tests/beef_measure.rs`, `the_estimate_bounds_the_parse` and
  `the_inline_door_holds_its_request_under_the_ceiling`. Each builds a BEEF by
  hand whose BUMP places leaves outside its one-level tree and expects it
  parsed, which 0.8.14's reader refuses; the three go when the row moves to a
  revision whose fixture holds on both sides of 0.8.14. They went with the
  row's move to `208f7482` on 2026-12-17, where all three pass against this
  tree ("The rows at their consumers' 0.9 lines (2026-12-17)").

## How the consumers name this crate

Every requirement of [dependents.lock](dependents.lock) is a version on
crates.io, a caret (`0.8.12`, `0.6.0`, `0.11.3`) in every row since 2026-12-25;
an exact version (`=0.8.16`) is the pin table's row for `bsv-wallet-cli`'s
stable line, the lock's row until that day. The
pin table's rows for a consumer's `beta` line name a caret on 0.11 since
2026-12-25 (`0.11.3`, `0.11.2`), where they named an exact prerelease
(`=0.9.0-beta.N`) before; the toolbox's is the lock's row since 2026-12-05 and
`bsv-tracker`'s and `bsv-wallet-cli`'s since 2026-12-25. No row names a git source, a
branch or a tag of this repository; a row's `branch` is the consumer's own
branch, the one its `rev` was read on. For every row the plan admits, the
`dependents` job reads each manifest of the row at the row's revision and
refuses, before it builds that manifest, a requirement or features other than
the row's or a `git` or `path` source (`.github/scripts/dependents.py`, `run`).

A consumer moves to 0.9.0 by its own pull request: the move from the newest
0.8 release is [MIGRATION-0.9.md](MIGRATION-0.9.md), every break with its fix.
Until a consumer's requirement admits 0.9.0, the plan skips its row on a 0.9
tree (on 0.9.0-beta.13, 0.9.0 and 0.9.1 alike: `0.8.12 excludes 0.9.0`), and
the row's requirement and revision move here when its pin does. The toolbox's
row moved first (the next section), and four rows followed on 2026-12-17
("The rows at their consumers' 0.9 lines (2026-12-17)").

## The toolbox's row at its 0.9 line (2026-12-05)

The toolbox's port to 0.9 landed on its `beta` line on 2026-12-05 (merged at
22:54:08Z, `afb94555`), and both of its manifests (`Cargo.toml` and
`fuzz/Cargo.toml`) ask `bsv-rs = { version = "0.9", features = ["full",
"http"] }` from the registry there. The row `bsv-wallet-toolbox-rs` moved from
`main` `baaf7c90` (`0.8.13`, which every 0.9 tree skips) to the tip of `beta`,
`a73a1a6b` (2026-12-05 22:56:13Z), two commits after `afb94555` that change
documents alone (`HANDOFF.md` and three files under `docs/`); `afb94555` is an
ancestor of it (`git merge-base --is-ancestor` on a clone of the line). The
tip was read with `gh api` (`repos/<owner>/<repo>/commits/beta` and
`compare/afb94555...beta`) and the manifests in that clone; no `Cargo.lock` is
committed there, so the row is resolved afresh on every run, as before. The
features (`sqlite`), target (native), manifest (the root alone) and the check
and test arguments did not move.

On this tree (0.9.1) the plan admits this one row and skips the other
thirteen, so the `dependents` check builds and tests the toolbox against every
change from now; its `main` line, still on 0.8, is no row of the lock.

The row was run on 2026-12-05 at `a73a1a6b` against `origin/main` (`14ac6ec9`,
0.9.1) with the moved lock, by `dependents.py run` (macOS arm64, rustc 1.98.1,
`RUSTFLAGS=-Dwarnings` as the workflow sets it), resolving to the path override
(`VERIFIED bsv-wallet-toolbox-rs -> bsv-rs 0.9.1 at PR tree`): native check
passed, tests 2,601 passed, 0 failed, 16 ignored (70 binaries).

The row moved again on 2026-12-15, to the tip of `beta`, `926ffb69`
(2026-12-15 14:25:18Z), one commit after `a73a1a6b` and none behind it
(`gh api` `repos/<owner>/<repo>/branches/beta` and
`compare/a73a1a6b...926ffb69`). That commit changes two issuance tests,
which asserted the whole text of a refusal of this crate, sample of the
refused input included, to assert its class and its fixed words in their
order, and two documents; the manifests, features, target and arguments did
not move. It was run that day against the tree that writes no excerpt of a
refused input, by `dependents.py run` (macOS arm64, rustc 1.100.1,
`RUSTFLAGS=-Dwarnings`), resolving to the path override
(`VERIFIED bsv-wallet-toolbox-rs -> bsv-rs 0.9.11 at PR tree`): native check
passed, tests 2,601 passed, 0 failed, 16 ignored (70 binaries).

## The rows at their consumers' 0.9 lines (2026-12-17)

On this tree (0.9.13) the plan of the push run 49958252277 on `main` admitted
the toolbox's row alone and skipped thirteen (`SKIP ... excludes 0.9.13`),
where four consumers' `main` lines had since moved to a requirement that
admits it. Those four rows moved on 2026-12-17 to the tips of their `main`
lines, each tip read at 16:35Z with `gh api`
(`repos/<owner>/<repo>/commits/main`, and the manifests the row names and the
`Cargo.lock` at that tip from `contents/<path>?ref=<sha>`), and the
requirement, features and default features read by the job's own reader
(`declared_dependency`) over those manifests: each is the row's. The same read
of the other ten rows found none whose branch admits 0.9.13 (the CLI's
`=0.8.16`, the tracker's `0.8.0`, the message box's `=0.8.16`, the overlay's
three at `0.8.17`, the template's `0.6.0`, the storage worker's two at
`0.8.15`; the toolbox's row already at its tip), so they stay where they were.

| Lock rows | Revision until 2026-12-17 | Revision since (the tip of `main`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-wallet-infra-cloudflare` | `7f430ccd`, `0.8.11` | `208f7482`, `0.9.8` | 0.9.10 | revision, requirement and the test selection: its three tests of one hand-built BEEF fixture run again ("The rows' moves after 2026-11-28") |
| `chaintracks-cloudflare` | `54336437`, `0.8.12` | `05fe1b5d`, `0.9.3` | 0.9.3 | revision, requirement and the test selection: two unit tests left out by name (below) |
| `bsv-middleware-rs` | `4a99c088`, `0.8.12` | `23ec7708`, `0.9.6` | none | revision and requirement |
| `bsv-middleware-cloudflare` | `751e4877`, `0.8.12` | `fdbc463e`, `0.9.6` | none | revision and requirement |

No manifest, target, feature or check argument moved. Two of the four tips
commit no `Cargo.lock` (`bsv-middleware-rs` and `bsv-middleware-cloudflare`),
so those rows stay resolved afresh on every run.

`chaintracks-cloudflare` leaves out two unit tests at `05fe1b5d`, by name:
`health::tests::health_names_the_bsv_rs_the_lock_carries` and
`storage_host_tests::get_info_answers_the_reference_members_with_this_services_values`.
Each asserts that the resolved bsv-rs is 0.9.3, the version its lock holds, so
any later patch fails it, as the message box's version guard does. Run whole
against this tree, those two failed on that assertion alone (left `0.9.13`,
right `0.9.3`) and the job's baseline passed them at 0.9.3 from the registry.

Each moved row was run on 2026-12-17 at its new revision against this tree
(0.9.13) with the moved lock, by `dependents.py run` as the workflow runs it
(macOS arm64, rustc 1.100.1, `RUSTFLAGS=-Dwarnings`), each resolving to the
path override (`VERIFIED ... -> bsv-rs 0.9.13 at PR tree`) and ending `PASS`:

| Row | Checks | Tests: passed / failed / ignored |
|---|---|---|
| `bsv-wallet-infra-cloudflare` at `208f7482` | wasm32, passed | 1,094 / 0 / 1 (17 binaries) |
| `chaintracks-cloudflare` at `05fe1b5d` | wasm32, passed | 352 / 0 / 2, two left out by name |
| `bsv-middleware-rs` at `23ec7708` | native, passed | 158 / 0 / 0 (9 binaries) |
| `bsv-middleware-cloudflare` at `fdbc463e` | wasm32, passed | 677 / 0 / 5 (17 binaries) |

On this tree the plan admits five rows and skips nine. The cells run side by
side under the matrix's `max-parallel`, so the job's time stays that of its
longest cell; in run 41579745459 (2026-11-03, at the revisions these rows named
that day), each of the four took between 1m37s and 3m27s, inside the toolbox's 7m08s.

## The middleware Worker's row at its heap test (2026-12-18)

`bsv-middleware-cloudflare`'s row moved on 2026-12-18 to the tip of its `main`
line, `aaeffa14` (2026-12-18 14:08:17Z), one commit after `fdbc463e` and none
behind it (`gh api`
`repos/Calhooon/bsv-middleware-cloudflare/commits/main` and
`compare/fdbc463e...aaeffa14`). That commit changes one test file,
`src/middleware/payment_heap_tests.rs`: the control of its paid path's heap
test was held against an absolute bound fitted to this crate's former fixed
heap, so a tree under which the cached key deriver holds fewer bytes put the
control under the bound though nothing of the consumer was worse; at the tip
the control is compared with the paid path measured in the same run. The
manifests, requirement (`0.9.6` in the root, `0.9.5` in `core/`), features,
target and arguments did not move, and the tip commits no `Cargo.lock`.

| Lock rows | Revision until 2026-12-18 | Revision since (the tip of `main`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-middleware-cloudflare` | `fdbc463e`, `0.9.6` | `aaeffa14`, `0.9.6` | none | revision |

It was run that day against the tree whose cached key deriver keeps each
cached key in one heap place, by `dependents.py run` as the workflow runs it
(macOS arm64, rustc 1.100.1, `RUSTFLAGS=-Dwarnings`), resolving to the path
override (`VERIFIED bsv-middleware-cloudflare -> bsv-rs 0.9.13 at PR tree`) and
ending `PASS`: wasm32 check passed, tests 677 passed, 0 failed, 5 ignored
(17 binaries), the heap test
`middleware::payment::heap_tests::the_paid_path_to_the_wallet_call_is_a_floor_plus_a_multiple_of_the_header`
among them.

## The middleware Worker's row at its work budget tests (2026-12-21)

`bsv-middleware-cloudflare`'s row moved on 2026-12-21 to the tip of its `main`
line, `d132d001` (2026-12-21 03:16:42Z), one commit after `aaeffa14` and none
behind it (`gh api`
`repos/Calhooon/bsv-middleware-cloudflare/commits/main` and
`compare/aaeffa14...d132d001`). That commit changes two test files,
`tests/support/work_budget.rs` and `core/tests/support/work_budget.rs`: two
tests of each pinned figures of this crate's work accounting (an honest
one-input payment's smallest work limit, 490, and the work count in the text
of a hostile body's decline, `work_done: 4`), and 0.9.15 charges the scriptCode
a signature check builds, which moves both (515, `work_done: 360006`). At the
tip each figure is pinned per line of this crate, chosen by the version the
library reports of itself, and no other value passes. The manifests,
requirement (`0.9.6` in the root, `0.9.5` in `core/`), features, target and
arguments did not move, and the tip commits no `Cargo.lock`.

| Lock rows | Revision until 2026-12-21 | Revision since (the tip of `main`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-middleware-cloudflare` | `aaeffa14`, `0.9.6` | `d132d001`, `0.9.6` | none | revision |

It was run that day against the 0.9.15 tree that charges that scriptCode, by
`dependents.py run` as the workflow runs it (macOS arm64, rustc 1.100.1,
`RUSTFLAGS=-Dwarnings`), resolving to the path override
(`VERIFIED bsv-middleware-cloudflare -> bsv-rs 0.9.15 at PR tree`). At
`aaeffa14` it read `honest_p2pkh_verifies_at_490_and_declines_at_489` and
`hostile_body_declines_at_one_million` failed, and the same command passed
without this tree (0.9.14 from the registry). At `d132d001` it ended `PASS`:
wasm32 check passed, tests 677 passed, 0 failed, 5 ignored (17 binaries), the
two tests of each work budget file among them.

## The wallet Worker's row at its coin era tests (2026-12-21)

`bsv-wallet-infra-cloudflare`'s row moved on 2026-12-21 to the tip of its
`main` line, `fb996354` (2026-12-21 13:24:33Z), one commit after `208f7482`
and none behind it (`gh api`
`repos/Calhooon/bsv-wallet-infra-cloudflare/commits/main` and
`compare/208f7482...fb996354`; its change
`Calhooon/bsv-wallet-infra-cloudflare#92`). A tree that judges an unproven
coin across every era its height can lie in answers a new not-judged cause,
`CoinEraUnsettled`, and charges such a coin the sum of its era runs. That
commit adds one arm to the consumer's one mapping of this crate's causes
(`src/node_word.rs`): the new cause answers the consumer's own word for an
unsettled coin era, where it read its catch-all word before, and the arm
matches the cause by its name in the derived `Debug` text so that it builds
against 0.9.10 too, which has no such variant (until the consumer's
requirement moves, that name is text this consumer reads). It also changes
two test files and adds one support file (`tests/coin_era_doors.rs`,
`tests/every_form.rs`, `tests/support/library_line.rs`, with its line in
`tests/support/mod.rs`): a heavy lock's hash count and the count of the
consumer's own readings are pinned per line of this crate, chosen by the
version the library reports of itself. The manifest (the same blob at both
revisions), requirement (`0.9.8`), features, target and arguments did not
move, and the committed `Cargo.lock` still resolves 0.9.10.

| Lock rows | Revision until 2026-12-21 | Revision since (the tip of `main`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-wallet-infra-cloudflare` | `208f7482`, `0.9.8` | `fb996354`, `0.9.8` | 0.9.10 | revision |

It was run that day against the 0.9.15 tree that answers that cause, by
`dependents.py run` as the workflow runs it (macOS arm64, rustc 1.100.1;
`RUSTFLAGS=-Dwarnings` at the tip), resolving to the path override
(`VERIFIED bsv-wallet-infra-cloudflare -> bsv-rs 0.9.15 at PR tree`). At
`208f7482` six tests of `tests/coin_era_doors.rs` failed (5 passed, 6 failed,
among them `the_stacks_coin_era_vectors_through_both_doors` and
`the_other_readings_are_inside_the_transactions_work_budget`; the run stops at
that binary), and the same command passed without this tree (0.9.10 from the
registry: 1,094 passed, 0 failed, 1 ignored). At `fb996354` it ended `PASS`:
wasm32 check passed, tests 1,094 passed, 0 failed, 1 ignored (17 binaries),
`tests/coin_era_doors.rs` 11 of 11, `tests/every_form.rs` 6 of 6 and
`tests/beef_at_rest.rs` 18 of 18 in 10.54 s among them.

## The toolbox's row at its 0.10 line (2026-12-23)

`bsv-wallet-toolbox-rs`'s row moved on 2026-12-23 to the tip of its `beta`
line, `f410f5f5` (2026-12-23 01:18:46Z), five commits after `926ffb69` and none
behind it (`gh api`
`repos/Calhooon/bsv-wallet-toolbox-rs/commits/beta` and
`compare/926ffb69...f410f5f5`). Both of its manifests (`Cargo.toml` and
`fuzz/Cargo.toml`) ask `0.10` there. Three tests of its work budget move their
bound from 600 to 900 units, since 0.10 also charges each byte written onto
either stack; the rest is documents and comments. The features, target and
arguments did not move, and the tip commits no `Cargo.lock`.

| Lock rows | Revision until 2026-12-23 | Revision since (the tip of `beta`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-wallet-toolbox-rs` | `926ffb69`, `0.9` | `f410f5f5`, `0.10` | none | revision and requirement |

It is the first row whose requirement admits 0.10: on the 0.10.0 tree the plan
skipped all fourteen rows before the move, and admits this one and skips
thirteen after it. It was run that day against the 0.10.0 tree, by
`dependents.py run` as the workflow runs it (macOS arm64, rustc 1.100.1,
`RUSTFLAGS=-Dwarnings`), resolving to the path override
(`VERIFIED bsv-wallet-toolbox-rs -> bsv-rs 0.10.0 at PR tree`) and ending
`PASS`: native check passed, tests 2,601 passed, 0 failed, 16 ignored
(70 binaries).

## The toolbox's row at its 0.11 line (2026-12-24)

`bsv-wallet-toolbox-rs`'s row moved on 2026-12-24 to the tip of its `beta`
line, `97c63968` (2026-12-24 07:44:04Z, read with `git ls-remote`), whose port
to 0.11 is `d3e95726`, five commits before it. Both of its manifests
(`Cargo.toml` and `fuzz/Cargo.toml`) ask `0.11.1` there. The features, target and
arguments did not move, and the tip commits no `Cargo.lock`.

| Lock rows | Revision until 2026-12-24 | Revision since (the tip of `beta`) | Lock at the tip | What moved |
|---|---|---|---|---|
| `bsv-wallet-toolbox-rs` | `7c5571ad`, `0.10` | `97c63968`, `0.11.1` | none | revision and requirement |

It is the first row whose requirement admits 0.11: on the 0.11.1 tree the plan
skipped all fourteen rows before the move, and admits this one and skips
thirteen after it. It was run that day against the 0.11.1 tree, by
`dependents.py run` as the workflow runs it (macOS arm64, rustc 1.100.1,
`RUSTFLAGS=-Dwarnings`), resolving to the path override
(`VERIFIED bsv-wallet-toolbox-rs -> bsv-rs 0.11.1 at PR tree`) and ending
`PASS`: native check passed, tests 3,101 passed, 0 failed, 41 ignored
(118 binaries).

## The rows at their lines of 2026-12-25

Three rows moved on 2026-12-25, each to a commit read that day with `gh api`
(`repos/Calhooon/<repository>/commits/<revision>`, `branches/<branch>` and
`contents/Cargo.toml?ref=<revision>`): the commit is the tip of the branch
named, and its manifest asks this crate as the row says.

| Lock rows | Revision until 2026-12-25 | Revision since | Lock at the revision | What moved |
|---|---|---|---|---|
| `bsv-wallet-toolbox-rs` | `beta` `97c63968`, `0.11.1` | `beta` `351447e5` (2026-12-25 10:21:14Z), `0.11.3` | none | revision and requirement |
| `bsv-tracker` | `main` `96a55b5b`, `0.8.0` | `beta` `0712ca78` (2026-12-25 08:13:32Z), `0.11.2` | 0.11.2 | branch, revision and requirement |
| `bsv-wallet-cli` | `main` `9358665d`, `=0.8.13` | `beta` `e237fd15` (2026-12-25 11:42:52Z), `0.11.2` | 0.11.2 | branch, revision and requirement |

`bsv-tracker`'s row follows its `beta` line from this day, as the toolbox's
does since 2026-12-05: its features (`transaction`, no defaults; `wasm =
["bsv-rs/wasm"]`), targets and arguments did not move. `bsv-wallet-cli`'s row
follows its `beta` line from this day too: the check builds this crate's
changes against the dependents on its current line, and a row an exact pin
keeps skipped checks nothing. Its features (default and `full`), manifest,
target and arguments did not move. Its commit is the one its captain gave;
the tip of its `beta` line that day was `0d8ac9f3` (11:56:35Z), one commit
later that changes `HANDOFF.md` alone. The stable line it leaves (`main`
`c76892ea`, 2026-12-25 03:51:03Z, its tag `v0.18.14`, which asks `=0.8.16`
and locks 0.8.16) is a row of the pin table above and no row of the lock.

On the 0.11.3 tree the plan admitted one row and skipped thirteen before the
move, and admits three (`bsv-wallet-cli`, `bsv-wallet-toolbox-rs`,
`bsv-tracker`) and skips eleven after it. Each was run that day against the
0.11.3 tree, by `dependents.py run` as the workflow runs it (macOS arm64,
rustc 1.100.1, `RUSTFLAGS=-Dwarnings`), each resolving to the path override:

- `VERIFIED bsv-tracker -> bsv-rs 0.11.3 at PR tree`, ending `PASS`: native
  and wasm32 checks passed, tests 315 passed, 0 failed, 0 ignored
  (23 binaries).
- `VERIFIED bsv-wallet-toolbox-rs -> bsv-rs 0.11.3 at PR tree`, ending
  `PASS`: native check passed, tests 3,220 passed, 0 failed, 45 ignored
  (133 binaries).
- `VERIFIED bsv-wallet-cli -> bsv-rs 0.11.3 at PR tree`, ending `PASS`:
  native check passed, tests 1,371 passed, 0 failed, 0 ignored
  (37 binaries).

## How the checks work

`dependents-plan` validates the lock and selects admitted requirements on pull
requests into `main` (where `dependents` is required), on pushes to `beta` and
`main`, in the nightly and on release workflow calls, before publication; a pull
request into `beta` does not run it (the set a pull request runs is its line's
required set, 2026-10-26).
Each `dependent` matrix entry checks out its immutable revision, verifies its declared SDK
requirement/features, applies Cargo's `patch.crates-io.bsv-rs.path` override,
updates an admitted locked registry copy, and inspects Cargo metadata to prove
the direct dependency resolves to the PR tree. Each failure names its consumer.
Unrelated older SDK lines in the same graph are not widened or replaced.
The stable `dependents` status fails if planning or any selected matrix entry
fails or is cancelled, so branch protection does not need a changing list of
consumer check names.

A consumer that fails at its pin without the PR tree too (the same command run once more without the override, after it failed with it) is reported as not judged and never counted against the tree: an issue is filed on that consumer's tracker the same day and its pin moves by a pull request once the consumer is mended ([RELEASING.md](../RELEASING.md) step 2); `dependents` fails when every eligible consumer came back not judged.

The lock supports exact and caret requirements. Beta entries use an explicit
exact prerelease; unsupported requirement syntax fails closed for review.
Run the same check locally in an external consumer checkout with an external
`CARGO_TARGET_DIR`:

```sh
python3 -B .github/scripts/dependents.py plan --sdk "$PWD"
python3 -B .github/scripts/dependents.py run --sdk "$PWD" \
  --checkout "$DEPENDENT_CHECKOUT" --consumer bsv-tracker
```

The compatible private app rows require the Actions secret
`DEPENDENTS_READ_TOKEN`, with repository contents read access to
the private app trees (and other private apps when their pins become eligible).
The captain requests it from the owner. The workflow fails with that name
when the secret is missing; it neither prints nor persists the credential.
The release caller forwards this one named secret to CI. Fork PRs without
that secret cannot complete those private checks.

`semver` runs on every pull request that changes code, using
`cargo-semver-checks 0.51.0` and Rust `1.95.0` (the pinned compiler avoids drift
in rustdoc JSON formats), with `--all-features`. The
[tool's baseline-rev mode](https://github.com/obi1kenobi/cargo-semver-checks/tree/v0.51.0#does-the-crate-im-checking-have-to-be-published-on-cratesio)
reads the baseline's tree, and the tool documents its
[release-type override](https://github.com/obi1kenobi/cargo-semver-checks/blob/v0.51.0/src/main.rs).
One step serves every base, its rule chosen by the pull request's base
(`.github/scripts/semver_rule.sh`). The label rule, when the base branch is
`beta` or the base commit's manifest reads a prerelease version (#886): the
baseline is the commit the pull request is tested on (`HEAD^1` of the merge
ref) and the release type is named, `--release-type minor`, since the tool,
left to infer the type, reads any prerelease step as a major one and runs no
check; a lint failure passes only under the `api-break` label, read live
before the check (`RELEASING.md` step 2). The stable rule, for any other
base: the baseline is the newest stable tag behind the base commit (a
prerelease's tag is never one), and a version whose `major.minor` is the
baseline's is held to `--release-type patch`, any other move inferred by the
tool. What the tool has no lint for it passes under either rule: a changed
return type (beyond a value gained or lost) and a changed parameter type among
them, so a green `semver` is no evidence for such a change: `docs/public-surface.txt`
(every item the sources declare `pub`, with its whole signature) is, since a
pull request that retypes a door must carry the moved line
(`python3 -B .github/scripts/public_surface.py`, checked by `checks`'
plan step, #843). The `api-break` label excuses a lint failure only while the
base's version is a 0.9.0 prerelease, and the check also runs on wasm32 with
the Workers' feature slice.

Design alignment: the bounded, pinned consumer matrix serves T1 (work scales
with the consumers) and T3 (targeted checks); exact revisions and resolution
witnesses serve T2 (verifiable evidence) and T5 (fewer trusted claims); Cargo
requirements and semver lints serve T4 (executable rules); CI and reproducible
commands serve T6 (executable). These are design connections, not claims of
chain or script verification by this lane.

## Notes moved from the root guide

The root guide once kept these two notes beside this document's tables; they stand here as they were written, each with its date, save their referents, which are adjusted to this page:

- The LOW workers have no row in this document's tables (the pin table under "Rust consumers" and "App trees"): `~/bsv/bsv-low/workers/low-watchtower` (`wallet`, `auth`, `transaction`, `wasm`), `low-monitor` (`transaction`, `wasm`) and `crates/low-tower-key`, kept as the root guide's section "Downstreams to keep in mind" named them (not checked on 2026-11-14).
- Local clones, for the grep the root guide's section "Downstreams to keep in mind" asks in its last sentence (grep their `Cargo.toml`s and their code before you publish): the host that held the clones on 2026-11-14 held `~/bsv/bsv-overlay-cloudflare`, `~/bsv/rust-message-box`, `~/bsv/bsv-middleware-cloudflare`, `~/bsv/bsv-middleware-rs` and `~/bsv/chaintracks-cloudflare`; `~/bsv/bsv-middleware-cloudflare-public` and `~/bsv/rust-chaintracks`, the two paths that section named until then, are no folder there (the table's rows are `bsv-middleware-cloudflare`, `bsv-middleware-rs` and `chaintracks-cloudflare`).

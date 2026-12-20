# Benchmark measurements and gate

The eight added benches use Criterion, as do the four existing ones. None judges
an interpreter verdict. A refusal is timed and black-boxed; conformance belongs
to the sibling evaluator and this crate's witness tests.

A change made for speed is entered in [docs/SPEED-LOOP.md](../docs/SPEED-LOOP.md), the record of every such change with the rule that decides a keep or a revert (#1183).

A speed change, a function cut on a measured path and a release are judged by
the counts `speed-stage1.yml` reads on hosted runners (instructions and heap,
A against B), not by a timing (#1348; the rule in
[docs/SPEED-LOOP.md](../docs/SPEED-LOOP.md), the release in `RELEASING.md` step
4). The timings below are the scoreboard and the record; a timing on the quiet
host is a confirmation a change may bring, never a gate.

## Which benches reach which modules (#1348)

A change is screened by the bench targets that can reach the code it changes.
The table gives, for each target, the top-level subtrees of `src/` its timed
code can reach. It is derived in two steps, by reading the benches: the
modules each target and the support files it includes name (`bsv_rs::<module>`
in `benches/<target>.rs`, `benches/support/` and `benches/wire_codec/`), then
every module those may use by the crate's module order
(`primitives -> {script, block} -> transaction -> wallet`, held by
`tests/arch_module_graph_1331.rs`). It is a bound, not a call graph: a target
can reach every subtree listed and no other, and a change under none of a
target's subtrees cannot move its counts. `src/util/`, `src/error.rs`,
`src/error/` and `src/lib.rs` stand under every module, so a change there
reaches every target; `src/outward_client.rs` stands under `transaction` (its
broadcasters, trackers and fee policy); the table does not name it, so
`affected` reads a change there as reaching every target.

| target | subtrees of `src/` it can reach | files of the tree it reads when it runs |
|---|---|---|
| `hash_bench`, `primitives_bench`, `memory_bench` | `primitives` | |
| `script_bench`, `numbers`, `numbers_large` | `script`, `primitives` | |
| `numbers_mib` | `src/primitives/bignum*.rs`, `src/primitives/number/` | |
| `beef_stream`, `beef_stream_memory`, `beef_payment`, `beef_link`, `merkle_path`, `merkle_verify_block`, `chain_tracker`, `transaction_sign_verify`, `script_spend` | `transaction`, `script`, `block`, `primitives` | |
| `wire_codec` | `wallet`, `transaction`, `script`, `block`, `primitives` | `tests/fixtures/wire/` |
| `sign_paths` | `wallet`, `transaction`, `script`, `block`, `primitives` | |
| `wallet_http` | `wallet`, `transaction`, `script`, `block`, `primitives`, and the HTTP client the wallet's substrates use | |

No target reaches `auth`, `messages`, `overlay`, `storage`, `registry`,
`kvstore`, `identity`, `compat`, `totp`, `public_address.rs` or `send_rule`
(the `Send` rule's witnesses, built and never called): a change confined to
those moves no count, and its speed, where it claims one, needs a bench of its own first
(`docs/SPEED-LOOP.md`, "Rows added for a later entry"). A target added, or a
module a target starts to name, changes this table in the same pull request;
`tests/arch_speed_stage1_1345.rs` refuses a target with no row, a path that
does not exist, and a top-level module of `src/` this section does not name.

A row that names paths below a subtree, and no subtree, is narrower than the
module bound by choice: `numbers_mib`. Its six rows time `BigNumber::mul` and
`BigNumber::div` at 1 MiB and nothing else of the crate, and the code of those
two is the files the row names: `BigNumber` with its arithmetic, its engine
seam and the engine behind the seam (`src/primitives/bignum*.rs`), and the number engine's modules
(`src/primitives/number/`). A folder is written with its `/`; a file's name may
hold `*` for any run of characters. `affected` names such a target for a change
to measured code under those paths, or to the target's own sources, and for no
other change: not for a change elsewhere under `primitives`, and not for a
change it cannot place (an input of every build, `src/lib.rs`, a subtree this
section does not mention), for which it prints every other target by name in
place of `every target`. The reason is the cost: under the hosted counts the
`numbers` job took 5.9 to 6.3 minutes a side before the six rows (run
48948949745) and 27.5 to 39.0 minutes a side with them (runs 49017791204 and
49036221657). A
dispatch with no `benches` input and `narrow` off counts `numbers_mib` with
every other target, so a release's counts (`RELEASING.md` step 4) read the six
rows against the last release's, and `-f benches='numbers_mib'` counts it by
name. What the narrowing gives up is stated, not hidden: a change of a build
input or of a helper outside those files that moved a 1 MiB row alone is read
at the next whole run, and the same operations' rows at 4 KiB, 64 KiB and
256 KiB stay in `numbers`, counted for every change that reaches `primitives`.

The table is read by `.github/scripts/speed_stage1.py affected <base> <head>`,
which narrows a pull request's counts to the targets its change can reach: it
keeps the changed paths under `src/` that hold measured code (no document, no
file the counts' build compiles out, no hunk of comments or of an inline
module that build compiles out alone), maps each one's top-level subtree
through this table as it stands at `<head>`, drops the targets the script
excludes, and prints the list the workflow's `benches` input takes, `none`
when no measured code changed or what changed lies wholly in the modules the
paragraph above says no target reaches, or `every target` when a changed
subtree is none of the table's and none of that paragraph's (`src/util/`,
`src/error.rs`, `src/lib.rs`, or a module this section does not mention). The counts' build compiles a file out when every `mod` declaration that
leads to it, followed from `src/lib.rs` down, stands under a `cfg` that build
makes false: `#[cfg(test)]`, or `#[cfg(feature = "<f>")]` for a feature the
counts do not turn on. The features they turn on are read from the manifest at
each commit: the script's `FEATURES` (`wallet`), `default`, and every feature
those name, so `http` and `auth` are off. A change wholly inside
such files reaches no target (`src/primitives/bignum_engine.rs` and
`src/primitives/bignum_oracle.rs`, the unit tests' oracle under `#[cfg(test)]`); a
change to such a file and to a compiled one maps as the compiled one does. A file declared under no such `cfg` and again under one
(plainly and by a test module, or under a feature and under its absence) is measured, adding or removing a `cfg` line is a
measured change, and a `cfg` the script cannot decide (a target, a predicate
over several lines) reads as compiled. The day a gate is lifted, or the counts
or `default` gain the feature, the files map as their paths do, with no list
to edit. A change that lifts a gate is not itself counted on a row whose
paths it compiles in by this rule (the files are compiled out until it is
merged, and the lines it changes, `cfg` lines of a module file or `default` in
the manifest, may be outside the row's paths, so its narrowed run names every
other target): whoever builds it dispatches its counts by hand with the target
named (`-f benches='numbers_mib'`, or no `benches` input). The number engine's
switch (#1520) was such a change. Outside
`src/`, a change to the manifest, the lock file, the build script, the
toolchain file or cargo's configuration file (`.cargo/config.toml`,
`.cargo/config`) reaches every target but one whose row names paths, and the
equivalent-mutants record under
`.cargo/` (`mutants.toml`, `mutants.d/`), which no build reads, reaches none; a change to a
bench target's own source (`benches/<target>.rs`) or to a file its source
declares, to every depth (`benches/support/`, `benches/wire_codec/`, a file of
`tests/` a `#[path]` names), reaches the targets that declare it; a change to
a file the table's third column lists for a target, or to a file under a folder
it lists (the wallet call recordings `wire_codec` reads when it runs), reaches
that target; any other file under `benches/` but a document and
`baseline.json` reaches every target but one whose row names paths, as the
script cannot tell which target
reads it; any other path outside `src/` reaches none. The script's tests
refuse a bench source that names a path of the tree in a string literal (a
`CARGO_MANIFEST_DIR` join, an `include_str!`, a path it opens) the third
column does not list for its target; a path built at run time from data, or
read from a variable of the environment, is outside what they can see. A path
a format literal builds with a placeholder (`format!("tests/fixtures/{name}.json")`)
names no path whole, so no read of it is matched. A dispatch with `-f narrow=true` and no `benches` asks the plan to
fill `benches` that way; a release's counts stay whole, as `narrow` is off by
default. The script's tests hold the table and the manifest to each other
(every target in a row or excluded with its reason, no row naming a target the
manifest lacks).

The counts build each side with `cargo bench --no-run --features wallet` under
the bench profile with one codegen unit (`CARGO_PROFILE_BENCH_CODEGEN_UNITS`,
the input `codegen_units`, `1` by default for a pull request's counts and a
release's alike), so a row's count does not move with how the compiler splits
the crate into units (`docs/SPEED-LOOP.md`, "The rule", names the two runs that
showed it). A dispatch with the word `manifest`, `-f codegen_units=manifest`,
counts both sides as each commit's manifest sets the profile, as the counts
were built before, and one with another number builds both sides with it; `16`
is not the build of before, as the compiler merges its small units only when
no number is given. An empty value, `-f codegen_units=`, is not that build
either: a dispatch that sends the input empty is given its default, one unit
(run 48417059542, sent so, read `Built with the bench profile's codegen units
set to 1 on every side.`). The plan takes a whole number from 1 to 256 or that
word and refuses anything else. The comparison's heading names the build it
read, and cells built with two settings are refused. `python3 -B
.github/scripts/speed_stage1.py verdict stage1.json` prints the run's one
line, `rows <n> moved <n> faster <n> slower <n> new <n> removed <n>`, by the
rule of `docs/SPEED-LOOP.md`, and names each slower row; a run that counted no
target adds the line `NO TARGET COUNTED: ...`, so its `rows 0` is never read as
a clean pass.

A row whose callgrind count is zero is refused with a diagnostic: the
binary's symbols of Criterion's `Bencher::iter*` frame (with any other name at
each one's address), and the row run once more collecting everything, how many
functions the tool named and could not name, the functions the toggle matches,
the costliest functions and the tool's last words; then the binary's ELF
header, program headers and sections with their addresses and sizes
(`readelf -hlSW`), the linker and compilers its `.comment` names, its defined
functions by symbol table against the functions the tool named and named by an
address alone under each object, the tool's own trace of reading the binary's
symbols (`valgrind -v --trace-symtab=yes`, its symbol records counted and its
other lines printed), and for the costliest functions of the binary the tool
could not name, the section and the symbol the file's own table gives at that
address. The input `diagnose` (`-f diagnose=true`, off by default) prints the
same diagnostic once, for each counted bench's opening row, on a row that
counts, and moves no count.

Every side's counted bench build is linked by one link layout, the input
`link_layout` (the script's `--link-layout`), the same on every side:
`system-linker`, the default, links with the system's linker in place of the
toolchain's bundled one (`-C linker-features=-lld`); `unchanged` passes
nothing, the build's own layout. The flags are added to `RUSTFLAGS` for that
one build. Under one codegen unit, the build's own layout lost every row of
`memory_bench` and `beef_payment` on hosted runners: the tool named none of
the bench binary's functions (`???: named 0`), its trace of reading symbols
held no line for the binary (`symbol records (rec() 0`), and each row was
refused. The runs of 2026-12-10, each dispatched with `diagnose=true` on those
two targets and on the bases `661a0003`, `28486fa9`, `9505b1e4`, `f8dc5860`
and `2af307fd`, show this:

- with each loadable segment on pages of its own (runs 48492793493,
  48492818346, 48492831816, 48492844729, 48492857710), every side of every
  run refused as above;
- with the build's own layout (run 48492920464, base `661a0003`), the base and
  its second count refused as above, while the head was read
  (`(the binary): named 411`, two `rw_map` lines in the trace); a second run
  of that layout on the same base (48501553692, the head at `aadf6c44`)
  refused every side, the head's binary now laid out as the base's
  (`RW 0x3a4d10 ...`, then `RW 0x3d5000`), so under the build's own layout a
  side is read or not by how its own build happens to be laid out;
- with the system linker (runs 48494067851, 48494085025, 48494101957,
  48494119222, 48494135905), every side of every run counted, in Criterion's
  own frame (`Memory/Encryption/aes_gcm_encrypt/64 bytes` at `661a0003`:
  `instructions [3519, 3519]`, `(the binary): named 409`).

In every build the tool left unread, the binary had two writable load
segments and the first ended where the second began, in address and, to its
page, in file offset (the build's own layout at `661a0003`:
`RW 0x3a4d10 0x3a6d10 ... 0x0302f0`, then `RW 0x3d5000 0x3d7000`; with each
segment on pages of its own, `RW 0x3a6000 0x3a6000 ... memsz 0x031000`, then
`RW 0x3d7000 0x3d7000`); in every build it read, the second began inside a
page (`0x3d8638`) or the binary had one writable segment (every build of the
system linker, whose `.comment` names no LLD). Why the tool leaves such a
binary unread is not shown here. The setting acts on the link alone: the link takes the same object files and
places them, and a row's count moves only by what the link moves. The cell
records the setting (`link_layout`; a cell that names none was linked
unchanged), cells of two settings are refused in words that name both, and the
comparison prints the layout it read under its heading.

| bench | one timed operation |
|---|---|
| `beef_stream` | Read an entire 1,000,000-byte or 10,000,000-byte BEEF from a file, with script checks or with `verify_stream_structure` |
| `beef_payment` | Read one in-memory Atomic BEEF through `StreamVerifier` as a payment check reads it, every unproven input's script run: a payment-sized one or a large payment held under a 600 KiB bound ("The payment rows" below); outside the comparison |
| `beef_link` | Read one BEEF of 500 small transactions in a chain through `Transaction::from_beef`, the whole-buffer reader and the input linking it drives, each transaction's source attached (#1607); outside the comparison |
| `merkle_path` | Compute and check 10,000 distinct depth-20 paths against one synthetic block root |
| `merkle_verify_block` | `Transaction::verify` of one transaction spending output 0 of many proven parents of one synthetic depth-20 block: 10,000 parents each holding its own path, or 256 read from one BEEF under one compound BUMP ("The rows of many proofs of one block" below); outside the comparison |
| `chain_tracker` | Ask a `WindowedChainTracker` the 10,000 roots its `HeaderWindow` holds, the tracker it wraps failing every question ("The header window's row" below); outside the comparison |
| `transaction_sign_verify` | `Transaction::sign` or `Transaction::verify` for all 100 P2PKH inputs |
| `wire_codec` | Encode or decode the recorded request or successful result frame of one wallet call (#76's `full` case), including the envelope |
| `sign_paths` | `Transaction::sign` or `Transaction::verify` for 100 P2PKH inputs each under a key of its own; `public_key()` of a key just read from bytes; `derive_private_key` of a `CachedKeyDeriver` asked again (a hit) or with a new key ID for a counterparty it has met; `ProtoWallet::create_signature` of a given digest with a new key ID; 100 key IDs derived for one counterparty by `KeyDeriver` (#92); outside the comparison |
| `script_spend` | Visit every seed row's inputs in corpus order through `Spend::validate` under the block word |
| `numbers` | One script number operation from its operands' bytes to its result's; a loop of 1,000 arithmetic opcodes through `Spend::validate`; a multiplication, a square, a division and a remainder of operands of 1 KiB to 256 KiB, through `num-bigint` called directly and through `BigNumber` ("The number rows" below) |
| `numbers_mib` | The multiplication, the square and the division at 1 MiB, six rows of `numbers`' groups under their names (`numbers/{mul,sqr,divrem}/{oracle,engine}/1048576`); the timing tool runs it with `numbers`, the hosted counts on a whole run and on a change to `BigNumber`'s files alone ("The number rows" below) |
| `numbers_large` | The same three operations at 1 to 16 MiB, and one 16 MiB `OP_MUL` through `Spend::validate`; not measured on a hosted runner ("The number rows" below) |
| `wallet_http` | 1,000 `getHeight` calls, one after another, through `HttpWalletJson` against a local stub (#94); outside the comparison (below) |

A tenth bench, `beef_stream_memory`, times nothing: it prints the streaming
BEEF reader's memory line, an allocator's peak for three families of BEEF at
1, 10 and 100 MB (#91; "The memory line" below). The tool runs it with
`beef_stream` and skips it with `beef_stream`.

`wallet_http` stands outside the comparison: it needs the `http` feature, the
tool measures with `--features wallet` (a part of a baseline entry's
identity), and its rows time a loopback socket, which reads the host's load
more than the code. So `tools/bench-compare` does not run it, `bench.yml`'s
measuring runs do not name it, and `benches/baseline.json` holds no row of
it; a build of every bench (`cargo bench --no-run --all-features`) builds it.
It claims no speed. What it shows is the pooled client's effect on 1,000
calls, as time and as a count: a batch on one substrate, a batch on a
substrate built by `new` for each call (every call under a runtime takes that
runtime's pooled client, so both reuse one connection), and a batch against a
stub that closes after each answer, a connection a call. The stub
(`tests/support/wallet_stub_94.rs`) binds an ephemeral loopback port and
counts the connections it accepts; each row prints its count to stderr. The
count itself is held by `tests/wallet_http_pool_94.rs`, where the host's load
cannot move it. Run it by name:

```sh
cargo bench --features "wallet,http" --bench wallet_http
```

Build output and measurements must be outside this checkout:

```sh
export CARGO_TARGET_DIR=/Volumes/Lanes/targets/bsv-rs-oracle-benches
export BSV_BENCH_ARTIFACT_DIR=/Volumes/Lanes/out/bsv-rs/oracle-benches/runs
export BSV_SCRIPT_CORPUS=/path/to/bsv-script-lean/corpus/seed
cargo generate-lockfile   # this library does not commit Cargo.lock
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml
```

The tool runs `cargo bench --locked`, so the root lockfile must exist; CI
resolves it in the job, as the deny step of `ci.yml`'s `lint` job does. The tool's own lockfile is
committed (`tools/bench-compare/Cargo.lock`).

On a host without `/Volumes/Lanes`, select an external target and artifact
directory under that host's `$TMPDIR`. `--output DIR` names a fresh directory;
reusing one is refused. `--from-run DIR/run.json` compares saved evidence
without measuring or recording. It uses the saved platform and hardware.

## Percentiles

The tool uses 100 Criterion samples, a 1-second warm-up and a 3-second requested
measurement interval per benchmark, with `--features wallet`. The rows of
`numbers_large` take ten samples, set in that bench ("The number rows" below). Slow workloads
can exceed that requested interval to obtain all samples. For each sample it
divides `times` (nanoseconds) by `iters`, sorts those normalized times and takes
the linearly interpolated 50th and 99th percentiles. These are **percentiles of
Criterion sample averages**, not a distribution of individual request latencies.
For the script, proof and signing batches the unit is the entire batch. Original
`sample.json` files remain in the run's `criterion` directory for inspection.

## The A/B gate (#1107)

The regression gate compares like for like: the base's tree and the head's,
measured back to back on one machine, their medians (`p50_ns`) compared, so
the CPU model and the machine's load cancel.

```sh
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --repo <base worktree> --output <dir>/base1
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --output <dir>/head1
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --ab <dir>/base1/run.json <dir>/head1/run.json
```

`--measure` runs the benches of `--repo DIR` (default this checkout) and writes
`run.json`; it compares nothing. The head is held to the whole inventory; a
base tree to sound rows alone, so a row the base lacks is printed `NEW` and not
compared, and a row the head lacks `GONE`. A base tree that has no file
`benches/<name>.rs` for one of the eleven benches is measured without it: the
bench is printed `ABSENT` and not handed to `cargo bench`, which refuses a
target its manifest does not declare, and the head's rows of it are `NEW`.
A bench the head skips (`--skip`) is named `SKIPPED` after the verdict.
`--ab BASE HEAD` judges one attempt: no median over +5% exits 0; any row over
exits 4, measure again. Given twice (`--ab B1 H1 --ab B2 H2`), a row fails
(exit 1) only when its median is over +5% and over 50 ns in both attempts; a
row over +5% in one alone is printed `NOISE` and passes. A row over +5% in
both attempts and not over 50 ns in both is printed
`UNRESOLVED <row>: +a% (+x ns) then +b% (+y ns); ...` and, with no
regression, the tool exits 5: not a pass and not a regression. Each attempt's
table marks such a row `OVER <50 ns`. Such a row that is under 1000 ns on both
sides of both attempts, and that the counts hold a row of, is printed
`READ BY ITS COUNTS <row>: +a% (+x ns) then +b% (+y ns); ...` in place of
`UNRESOLVED`, counted apart in the verdict's line (`<n> rows read by their
counts`) and no part of the verdict or the exit (#1346; the rule and its two
limits follow "To read an `UNRESOLVED` row" below). The base and the head of every attempt must be
one machine, with one settings block, or exit 2.

One row, or a few, can be measured alone (#1183): `--measure --only <id>`,
repeatable, the ids as `run.json` names them.

```sh
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --repo <A worktree> --only 'Hashing/sha256 (1KB)' --output <dir>/a1
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --only 'Hashing/sha256 (1KB)' --output <dir>/b1
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --only 'Hashing/sha256 (1KB)' --output <dir>/b2
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --repo <A worktree> --only 'Hashing/sha256 (1KB)' --output <dir>/a2
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --ab <dir>/a1/run.json <dir>/b1/run.json --ab <dir>/a2/run.json <dir>/b2/run.json
```

Each id is looked up in the tree's own inventory (Criterion's `--list` of the
bench its prefix names, or of `hash_bench`, `primitives_bench`,
`script_bench` and `memory_bench` for an id with no bench prefix); an id no
bench lists is refused (exit 2) with the ids near it. The benches holding the
named rows then run with one anchored filter (`^(<id>|...)$`, the regex
crate's meta characters escaped) and the tool's own settings, and nothing
else: no other bench, no memory line. `run.json` holds the named rows alone
and an `only` member naming them, sorted; no `baseline.json` is written. A
run without `--only` is what it was, its `run.json` byte for byte. `--ab`
compares a narrowed run only with runs narrowed to the same ids (any other
pair is exit 2), judges the named rows by the rule above, and prints
`NARROWED to <n> rows (--only): <ids>; ...` after its verdict; a narrowed run
is no whole run, so `--from-run` and `--record` refuse it. A row of
`script_spend` needs `BSV_SCRIPT_CORPUS` as a whole run does. On the quiet
host a narrowed run is held to the same load rule as a whole one
([docs/SPEED-LOOP.md](../docs/SPEED-LOOP.md), "The rule"): a measurement
taken at load enters no cell of the table, whatever its length. The hosted
comparison (`bench.yml`) runs every row and does not use it.

The rows judged are the rows both runs measured on the same input (#1247).
`script_spend` is the one bench that reads the script corpus, and each run
reports the corpus it read (its SHA-256, its row counts, the adapter). Where
the base's run and the head's report other corpora, each `script_spend` row
both measured is printed `NOT COMPARABLE (the input differs)` in the table and
`NOT COMPARABLE <row>: the input differs (...)` after the verdict, counted in
the verdict's line (`...; <n> rows not comparable (the input differs)`) and
judged in no attempt: neither a pass nor a regression, whatever its medians.
Every other row keeps the threshold, the floor and the two-attempt rule. A
base tree that has no `script_spend` bench read no corpus, so nothing is set
apart for it: the head's `script_spend` rows are `NEW`. An A/B in which no
row is left to compare (the trees share no row, or share only rows whose
input differs) is a setup error, exit 2,
`an A/B's base and head share no row whose input is the same in both: nothing to compare`,
never a pass. Until #1247 two corpora were a refusal of the whole A/B (exit 2,
`an A/B's base and head read other script corpora`), also where the base had
read none: the weekly run of 2026-12-04 (47413033109) took `v0.8.17` as its
base, a tree with four of the nine benches and no `script_spend`, and ended
there with no row judged. CI builds
both trees by one recipe (#1346): each a worktree of the checkout beside the
other at one depth (`bench-head`, `bench-base`), each with a target dir of one
shape (`bsv-rs-bench-target-head`, `-base`), both under one set of flags,
`-Dwarnings --cap-lints=warn` (`AB_RUSTFLAGS`; under the cap `-Dwarnings`
denies nothing, so a lint a newer stable adds since the base's commit stops
neither build), and both through the head's tool
run from the head's tree; until #1346 the base was built in another
directory and target dir with `RUSTFLAGS=''` and the head in the checkout
under `-Dwarnings`. The head's lint gate is the Benchmarks Build job, which
builds every bench of the head under `-Dwarnings` uncapped. Each side of each
attempt is measured in three link layouts (`AB_LAYOUTS`, "Layouts" below) by
`tools/layouts/measure.py`, and a row's median for that side is the least of
its three (`--layouts 3` over the pairs); the head's layout 0, the tree as
cargo builds it, is also kept as `head1/run.json` with its layout mark taken
off, the run the baseline comparison reads. Three layouts take about three
times the measuring of one build a side, about four hours for two attempts,
and the job states a limit of 345 minutes. After the
attempts the job says whether the two trees built the same bench code
(#1346): for each bench binary of each layout of each side's attempt 1 (as
`measure.py` keeps them, `<bench>-L<k>`), the SHA-256 of its `.text` section
(`objcopy`), written to `builds.json` in the evidence and one line of the
summary, `builds: same code (...)`,
`builds: <n> of <m> bench binaries differ in their .text: ...` or
`builds: NOT READ (...)`; the line judges nothing, and a row named over the
same code is the runner's, not the build's (`tools/bench-compare/tests/builds.rs`
runs the step). The binaries and the order files stay out of the evidence.
CI measures
attempt 1 the base before the head and attempt 2 the head before the base, and
runs attempt 2 only when
attempt 1 exits 4.

The 50 ns floor (#1107's reopening) is the hosted runner's resolution, measured
on the check's run 46375297132 (`c827d3ac` against `v0.9.0-beta.12`, an
Intel Xeon 6975P-C, 4 cores, nothing changed on the rows below). The same
build measured twice moved a row under a microsecond by a median 0.8% and up
to 29.9%; two builds of one source moved
`wire_codec/proveCertificate/request_decode` (550 ns) by +29.2 ns, then
+35.4 ns, while each build repeated itself to 1%: a shift of the build's
layout, which a second attempt repeats and a row's own spread does not show.
At +5% alone the run put 8 rows over in attempt 1 and 13 in attempt 2, 1 in
both, and the size bands' rows counted as independent expect 0.69 such rows a
run, so about one run in two went red on a change of nothing. The largest
change of an unchanged row under a microsecond was 42.3 ns in one attempt and
29.2 ns in both; at 50 ns no row of the run is over in both, and the expected
count by the same reckoning is 0. So the gate fails any row of a microsecond or
more at +5% and a smaller row once it slows by 50 ns (a 100 ns row at +50%, a
550 ns row at +9.1%), and names a smaller row between the two: as
`READ BY ITS COUNTS`, no part of the verdict, so the run may pass beside it,
where the row is under 1000 ns on both sides of both attempts and the counts
hold it (#1346, below), and as `UNRESOLVED`, never a pass, otherwise.
To read an `UNRESOLVED` row: its four numbers are the two attempts' changes;
read the two commits' counts by `speed-stage1.yml`, the judge of a speed change
and of a release (`docs/SPEED-LOOP.md`, "The rule"; #1348), and, where a timing
is wanted as a confirmation, time that row on the quiet host (the entry below),
where a build's repeats agree to under 1% on most rows.
A row read by its counts (#1346): six A against A runs of this check, two
trees of one code, left rows over +5% in both attempts and under 50 ns in
both in four of them, on three processor models, the last at the least of
three link layouts (`docs/SPEED-LOOP.md`, "The timing record, A against A");
none of those rows held a median over 676.09 ns. A shared runner does not time
a row that short to one part in twenty, and its instructions and heap counts
are exact on every runner, so the tool leaves such a row to them: a row of the
unresolved class whose base and head medians are under 1000 ns in both
attempts is `READ BY ITS COUNTS`. The 1000 ns is the floor of change over the
share (50 ns over 5%, `counts::TIME_FLOOR_NS`), the time from which 5% of a
row is over 50 ns and the class cannot occur, never a number set beside them.
Two limits: a row over +5% and over 50 ns in both attempts is a `REGRESSION`
whatever its time and its counts (a cache or a layout effect moves no count,
so equal counts never clear a timing two attempts agree on), and a row of a
bench the counts read no row of (`numbers_large`, `counts::NOT_COUNTED`, held
to `speed_stage1.py`'s `EXCLUDED` by `tests/arch_bench_ab_1107.rs` on its text
and by `test_speed_stage1.py`'s `TimingToolNotCounted` on its value) stays
`UNRESOLVED`. The run's summary lists each such row under the verdict. What
the rule leaves is `docs/SPEED-LOOP.md`'s, "A row read by its counts": a short
row slower by under 50 ns with equal counts passes this comparison.
In CI the job's warning gives the count, the run's summary lists the rows,
and the `A/B every row resolved` job is skipped (never green); it runs, green,
only where the gate succeeded and no row is unresolved; a pass that set rows
apart as not comparable leaves it skipped too, with a warning giving the
count, and the summary's `A/B:` line carries the count and each row's line
(#1247). The run concludes
success either way, so `nightly.yml`'s bench leg reads that job of a
successful run and warns when it is skipped or failed: it reads the gate's
log for its warning's count, and a pass that set rows apart is announced as
rows not comparable with that count, never as rows unresolved (#1247).
`weekly.yml` reads no A/B job: it dispatches the build alone
(`bench_build_only`, under "Recording and CI"). A row
under 50 ns
(about thirty of the 212) fails only once it more than doubles; under 1 us
the floor, not 5%, decides.

## Layouts (#1346)

Two builds of one source time differently by their link layout alone: where
the linker puts each function moves its offset in a cache line and a page and
the distance of its calls, and on the quiet host one layout of five read a
33 us row 5.1% slower than the others with every function's instructions the
same. One build a side therefore judges the layout each side drew as much as
the change. The speed loop (`docs/SPEED-LOOP.md`, "The rule") measures each
side in three layouts and reads a row's median for that side as the least of
the three:

```sh
python3 -B tools/layouts/measure.py --layouts 3 --repo <A worktree> --output <dir>/a1
python3 -B tools/layouts/measure.py --layouts 3 --output <dir>/b1
python3 -B tools/layouts/measure.py --layouts 3 --output <dir>/b2
python3 -B tools/layouts/measure.py --layouts 3 --repo <A worktree> --output <dir>/a2
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --layouts 3 \
  --ab <dir>/a1/layout-0/run.json <dir>/b1/layout-0/run.json \
  --ab <dir>/a1/layout-1/run.json <dir>/b1/layout-1/run.json \
  --ab <dir>/a1/layout-2/run.json <dir>/b1/layout-2/run.json \
  --ab <dir>/a2/layout-0/run.json <dir>/b2/layout-0/run.json \
  --ab <dir>/a2/layout-1/run.json <dir>/b2/layout-1/run.json \
  --ab <dir>/a2/layout-2/run.json <dir>/b2/layout-2/run.json
```

`measure.py` runs `bench-compare --measure --layout <k> --output
<dir>/layout-<k>` for each layout, one after another, with the other
arguments passed through (`--repo`, `--only <id>`, ...). The recipe of a
layout, every piece of it in `tools/layouts/`: layout 0 is the tree's benches
as cargo builds them. Layout k is the same objects relinked: `mkorder.py` cuts
layout 0's text symbols (`nm -n`) in address order into eight blocks at seven
points drawn by `random.Random(k)` and writes the blocks in an order drawn by
the same generator (never the identity); `measure.py` touches the bench
sources (their modification time alone) so that cargo compiles the bench
crates alone again, and `rustc_order.py`, set as `RUSTC_WRAPPER`, hands each
bench crate its order file as one linker argument: ld64's
`-C link-arg=-Wl,-order_file,<file>` on macOS, lld's
`-C link-arg=-Wl,--symbol-ordering-file,<file>` on Linux, where rustc links
x86_64 with its own lld since Rust 1.90 (a GNU ld knows no such option and
stops the link in words). The recipe runs on macOS and on x86_64 Linux;
`measure.py` refuses every other platform in words. The symbols are named as
`nm -n` prints them, with Mach-O's leading underscore and ELF's names as they
stand, as each linker's order file reads them.
Cargo does not see that argument, so the crates' symbol names are the same in
every layout and the order file names the symbols of every relink. A layout is
so a function of the tree, the toolchain, the lockfile and its seed; it is
built in the scratch `CARGO_TARGET_DIR` and nothing of it is committed. The
order files and each layout's bench binaries are kept under `<dir>`, and a
layout whose binary equals layout 0's is refused. The bench binaries are the
ones cargo names: `bench-compare --measure` writes the arguments it gave
`cargo bench` to `cargo.json` in its output folder, and after each layout
`measure.py` gives them again, before their `--`, to `cargo bench --no-run
--message-format=json` in the same folder, with the same target folder and
compiler wrapper, and reads the `executable` member of each bench's artifact
message (cargo writes the benches under
`target/release/deps` before cargo 1.100 and under `target/release/build`
since); that query builds nothing, and an artifact it reports as built again,
or an answer naming no bench, is refused in words. The comparison tool itself
is the executable cargo names for it the same way. On every exit, the last
layout measured or a failure on the way, `measure.py` touches the bench
sources once more, so the next cargo build in that target folder (a plain
`--measure` among them) compiles the benches as cargo builds them and never
times a relinked binary left in place. The three scripts need Python 3.9 or
later (the `python3` a macOS host ships) and refuse an older one in words;
their own tests (`tools/layouts/test_layouts.py`) run with the tool's.

`--layout <k>` writes `"layout": <k>` in the run's settings; a run without it
writes none, byte for byte as before. A run of a layout enters no record and
no p99 comparison (exit 2, as a run of an extra feature), and writes no entry
in the baseline's shape beside its `run.json`, as an A/B's base does not.
`--layouts N` reads the `--ab` pairs in order, N an attempt (pair k holding
layout k of the base and of the head), and
folds each side of an attempt into one run whose median of each row is the
least of its N layouts' (`LAYOUTS N: ...` heads the output), then judges by the
rule above. It refuses, with exit 2, a count of pairs that is not N or 2N, a
side whose runs are not layouts 0 to N - 1 each once, a run that names no
layout, a pair whose base and head are of other layouts, and a side whose
layouts are not one tree measured alike (the commit,
the machine, the toolchain, the settings less the layout, the corpus, the
skips and the rows) or measured other rows. Without `--layouts` the A/B is
what it was; it refuses a base and a head of other layouts as runs of other
settings.

The rule rests on a measurement of 2026-12-07 on the quiet host
(`docs/SPEED-LOOP.md`, "The measurement the layouts rest on"; its parameters
and tables in [docs/SPEED-LOOP-LAYOUTS.md](../docs/SPEED-LOOP-LAYOUTS.md)): one tree in five
layouts, judged against itself, named a row by one build a side and none by
the least of three, and three slowdowns planted at about 5 percent were named
by the least of three, one by one build a side. Its cost is three builds and
three runs a side: a whole judgement of every row takes about three times the
minutes of one build a side, and a judgement narrowed by `--only` stays
seconds a row. A fresh binary on the quiet host sets its malware scanner
reading it for minutes: run each new binary once and wait for a quiet minute
before any timed run. The hosted A against B (`bench.yml`) measures each side
in three layouts by the same recipe on its x86_64 Linux runner ("The A/B gate
(#1107)" above).

## The record comparison

Without `--ab` the tool compares a run's p99 with its machine's entry in
`benches/baseline.json`, the record the scoreboard reads. An increase strictly
greater than 5% in any sample p99 exits 1. Setup errors,
missing/invalid samples, absent corpus, changed benchmark inventory, a changed
corpus digest, or a different CPU model/core count exit 2. A platform, CPU
model and core count with no baseline entry exits 3 and prints
`NO BASELINE ENTRY: <key>`: nothing was compared, never a pass. A run must include
all four codec operations for all 28 calls and all added workloads. No result
can pass merely because a benchmark stopped being registered. The machine
line contains only the CPU model and available logical core count. The run
also records its platform, Rust version, source commit and sampling settings.

`run.json` contains every p50/p99 in nanoseconds, the RSS observations and the
memory line's rows (in `memory`, each naming its `family`);
`baseline.json` is the same run alone in the baseline's shape (the scoreboard
job reads it from the artifact; it is never written over `benches/baseline.json`);
`bench.log` contains the benchmark output. CI retains each measurement's
directory under `bench-results/` (`base1` and `head1`; `head2` and `base2`
when attempt 2 runs; `record` for a record), its `run.json`, `bench.log` and
Criterion samples, even when the A/B fails the job. When attempt 2 runs, the
artifact carries two proposed entries, `head1/` and `head2/`, and the
scoreboard records both. The console prints the complete comparison table.

## Workload scope

The BEEF writer builds a chain of approximately 1 KB transactions with one
proof, a push-only padding unlock and an `OP_DROP OP_TRUE` lock. The final
transaction is adjusted to the exact byte count. Each file is serialized by
`Beef::to_binary`, then read through a 64 KiB buffer. File open, reads, decoding,
indexing and verification are timed; fixture generation is excluded. The file
is read repeatedly and is normally in the operating system's page cache.

RSS uses `memory_stats::memory_stats().physical_mem`, the same API as
`memory_bench`. Each size/mode is measured in a fresh child process without
the writer's allocations or a resident BEEF byte vector. A sampler observes
RSS every 100 microseconds and at completion while the index is still alive.
The JSON records starting RSS, sampled high water, their difference, byte
count, wall time and index entry count. Sampling can miss shorter transient
allocations; it is not an allocator-level peak. The memory slope is
`(peak_10_MB - peak_1_MB) / 9_000_000` bytes of RSS per byte of BEEF, separately
for each mode. The ancestry index grows with transaction count; this workload
measures that growth rather than assuming constant memory.

## The memory line

`beef_stream_memory` (#91, step S1 of
[docs/design/91-beef-streaming-memory.md](../docs/design/91-beef-streaming-memory.md))
measures what the streaming reader holds, by an allocator's count, where the
sampled RSS above cannot say it: a sampler misses a short allocation and its
unit is a page. Three families, each at 1,000,000, 10,000,000 and 100,000,000
bytes, written by `Beef::to_binary` (`benches/support/beef_fixture.rs`, the
writer `beef_stream` shares) and removed once read. The rows read
`StreamVerifier` and `verify_stream_two_pass`; `verify_stream_async` drives the
same decoder and index from its caller's chunks and is not read here:

| family | what grows with the size | modes |
|---|---|---|
| `count` | the count of 1 KB links (1,000, 10,000, 100,000): the index, one entry an element | `structure`, `scripts` |
| `bytes` | the unlocking push of each of 1,000 transactions (1 KB, 10 KB, 100 KB a transaction): the bytes, not the element count | `structure`, `scripts` |
| `outputs` | an output nothing spends in each of 1,000 transactions | `scripts` (one pass), `two_pass` (`verify_stream_two_pass`) |

A row is one reading under a dhat profile of its own, opened before the
source is opened and read at the verdict (`peak_alloc_bytes`: the most heap
bytes live at once, with the source's 64 KiB buffer and the reader's 16 KiB
chunk). The crate forbids `unsafe`, so the count is dhat's and not an
allocator of the bench's own; under it a clock reads the profiler, so the row
carries no time and the bench is a target of its own, apart from the timed
one. The count repeats to the byte from run to run on one platform (two runs
on the tree at `18067387`: the eighteen rows equal). A row is printed
`BSV_BENCH_MEMORY {json}` with `family`, `bytes`, `mode`, `transactions`,
`largest_element_bytes`, `peak_alloc_bytes`, `entries`,
`retained_output_script_bytes` and `verdict`. `retained_output_script_bytes`
is the reader's own count: the most script bytes of outputs kept for later
inputs that its index answered over the reading
(`BeefIndex::retained_outputs`); it is null in `two_pass`, whose reader lends
no index. The
bench takes about a minute and, at its largest, 100 MB of disk and more than
200 MB of memory while that fixture is written (the BEEF held and its bytes
beside it); a reading holds at most the 100 MB of the one-pass `outputs` row.

The tool judges the rows of every run it compares (`--from-run`, the default
comparison, `--record`, and the head of an `--ab`; `src/memory.rs`):

- `bytes` and `outputs` (the count of entries is fixed, the bytes grow): each
  row at 10 MB and at 100 MB is read against its family's 1 MB row in the same
  mode, eight rows in all. From both peaks the row's
  `retained_output_script_bytes` are taken off first: the locking scripts a
  one-pass reader must keep until they are spent grow with the scripts still
  spendable, not with the element, and a caller's limit is what bounds them.
  The count is the largest the index answered after any step of the
  reading, and the peak may fall at an earlier step: the row is then read
  lower than what the reader held beside its retained scripts at its peak,
  by the scripts kept after the peak (in `outputs` nothing is spent, so the
  count only rises to the verdict). Each byte counted is a kept script's own
  heap byte, so the step with the most of them lies under the peak too: the
  shortfall is at most what the reader's other holdings fell by after its
  peak, and the figure judged is never below what the reader holds beside
  its retained scripts at that step, the verdict's in `outputs`. No tighter
  bound is shown: a holding let go of before the last output is kept may
  pass the row more easily by at most that fall, and one kept to the
  verdict is judged whole. The 1 MB row is read the same way, so its own
  shortfall can only raise the growth judged.
  What is left may grow by at most the mode's factor times the row's largest
  element, one chunk (16,384) and a slack of 65,536 bytes. The factor is 1 in
  `structure` (the element in hand, once) and 2 where scripts run, `scripts`
  and `two_pass` (the element once, and its largest push once more on a stack
  that owns its items): #91's comment of 2026-12-16. A row past its bound is
  printed `NOT FLAT <family>/<mode>/<size> MB: ...` with its figures and the
  bytes it is past by, and the run exits 1, whatever its time rows read. A
  row within it is printed `FLAT ...`. The slack is measured: in `structure`
  mode `bytes` grows 161,474 bytes for an element of 99,999 (45,091 over one
  element and one chunk; the element is built in a vector that doubles).
- Measured on the tree at `e059c7af4`
  (`tools/bench-compare/tests/fixtures/memory_line_e059c7af4.json`, the
  bench's own lines), growth from 1 MB to 100 MB with the retained scripts
  off, against the bound: `bytes/structure` 161,474 against 181,919;
  `bytes/scripts` 490,547 against 281,918, **208,629 bytes past it** (4.9
  largest elements against 2); `outputs/scripts` 95,185 against 281,918 (its
  peak is 100,372,445 bytes, of which 99,921,952 are retained scripts);
  `outputs/two_pass` 190,757 against 281,918. The four rows at 10 MB grow
  11,215 to 18,000 bytes and are within their bounds. So one row of the eight
  fails today: `bytes/scripts` at 100 MB.
- That row is held by one allowance, named and dated in the tool's source
  (`ALLOWED` of `src/memory.rs`): `91-scripts-row-above-two-elements`, of
  2026-12-18, for `bytes/scripts` at 100 MB alone, under a ceiling of 490,547
  bytes of growth, the figure measured the day it was granted (the larger of
  the two platforms `benches/baseline.json` records: 490,547 on
  macos-aarch64, 490,531 on linux-x86_64). The row is printed
  `ALLOWED PAST ITS FACTOR bytes/scripts/100 MB: ...` with the allowance's
  name, date, ceiling and the bytes the row is past its bound, and counted in
  the verdict's line: never a silent pass. Past the ceiling the row is
  `NOT FLAT`; within its factor it is `NOT FLAT` too ("take the allowance off
  the list"), so the allowance leaves with the change that brings the reader
  to its factor. The ceiling only falls:
  `the_allowance_is_the_scripts_row_at_100_mb_alone_and_its_ceiling_only_falls_91`
  holds the list to that one row and the ceiling to at most 490,547.
- A run none of whose rows carries `retained_output_script_bytes` was
  recorded before the bench printed it (the entries of `benches/baseline.json`
  as they stand). A row with no count cannot be held to a factor, so its
  `bytes` and `outputs` rows are neither passed nor failed: the run is
  printed `NOT JUDGED BY ITS FACTORS: ...` in the rows' place, and its
  verdict's line opens with those words in place of `PASS` and ends
  `; the bytes and outputs rows not judged`. Its `count` family is judged
  all the same and fails the run (`FAIL`, exit 1) where it fails; otherwise
  the exit is 0, as for a run that was not measured. Only a saved run can be
  such a run: a fresh run of this tree whose rows carry no count is a setup
  error where it is measured (exit 2), never a run that is not judged. A run
  in which some row names the field and a row that should carry its count
  does not is a setup error (exit 2); the tool's tests hold the bench of
  this tree to printing it.
- `count`: the bytes an added entry costs, read against the 1 MB row, are at
  most 400 at 10 MB and at 100 MB (the figure `tests/memory_profiling.rs`
  holds an element to) and do not rise from the one to the other; else
  `NOT FLAT PER ENTRY count/<mode>: ...` and exit 1. Measured: 250.9 and
  205.3 bytes in both modes.

The verdict's line is `PASS (memory line): <n> rows not flat; <n> rows allowed
past their factor`, `FAIL (memory line): ...`, or, for a run recorded before
the count with no failing row, `NOT JUDGED BY ITS FACTORS (memory line): ...`.
A run with no row of the families (an
entry of `benches/baseline.json` recorded before the bench, a base tree
without its file, `--skip beef_stream`) is printed
`MEMORY LINE NOT MEASURED: ...`: nothing of it was judged, neither a pass nor
a failure. A fresh run of this tree that prints no row is a setup error.
`--measure` writes the rows and judges nothing, as it compares nothing.
`--record` of a run whose memory line fails writes nothing (`NOT RECORDED`,
exit 1).

`bench.yml`'s summary reads the tool's exit beside its verdict lines: a run
whose medians pass and whose memory line fails is said
`A/B: FAIL (memory line: ...)`, each `NOT FLAT` row is copied into the
summary, and a verdict line the exit does not agree with is said
`A/B: TOOLING FAILURE` with the exit (`tools/bench-compare/tests/summary.rs`
runs the workflow's own steps over every way the tool ends). Two places read
the memory line's verdict line, both in `bench.yml`. The A/B's summary step
copies it after the A/B's own verdict: a head that is not judged is said
`memory line NOT JUDGED BY ITS FACTORS: ...`, never `memory line PASS`, and
the step changes no job's conclusion. The baseline job counts the lines that
open `FAIL (memory line)` and says nothing of a memory line that did not
fail. No job turns green by a run that is not judged: the exit that decides
is the medians' (or the p99 rows'), and the head either job reads is a fresh
run, refused without its counts where it is measured.

`BSV_BEEF_PLANT=hold` plants a source that keeps a copy of every byte it has
handed out, as a reader that buffered the body would. Its rows
(`tools/bench-compare/tests/fixtures/memory_line_planted_hold.json`, beside
the tree's own, `memory_line_e059c7af4.json`) fail all eight rows judged by a
factor and both `count` rows, and the tool's tests hold that.

The proof fixture has 2^20 distinct synthetic leaves. All 10,000 paths belong
to that single block. Building the tree and paths is excluded. The signing
fixture has a proven funding transaction with 100 outputs. Its key exists
only in memory. Transaction cloning and installation of all 100 signing
callbacks are outside the signing interval. Cloning drops callbacks, so each
iteration's setup reinstalls them. All
signature creation, source resolution, sighash work and template execution
remain inside the measured operation. Verification includes checking the
funding proof against a local `MockChainTracker`.
The proof and signing benches print their prepared workload observations
outside timing; they do not assert an acceptance verdict.

The wire bench's bytes are #76's recordings, not a schema of its own (#138):
for each of the 28 calls it reads the `full` case of
`tests/fixtures/wire/<method>.json`, the request frame the transceiver wrote
(`request_hex`) and the result frame the wallet side wrote (`response_hex`:
the processor's, or `WireWriter`'s type writers for the 13 calls the processor
does not answer), outside timing. A per-call layout (`wire_codec/support.rs`)
names the public `WireReader`/`WireWriter` call of each field and carries no
value: the decode op reads the recorded frame through it, the encode op writes
the values read back to the same bytes, and the bench asserts that before it
times. It measures field serialization and decoding, including walker
overhead; it does not measure asynchronous dispatch or a wallet operation.
`tests/wire_codec_bench_bytes.rs` pins every layout to both recorded cases
(the frame consumed exactly, re-encoded byte for byte), and `fixtures_replay`
pins the recordings to the crate's writers, so a wire change that re-records
the fixtures turns the test red until the layout follows. The layouts follow
the recorded bytes where the transceiver reads them otherwise: the
certificate results carry `write_wallet_certificate`'s order (type, serial,
subject, certifier, outpoint, fields, the signature unprefixed), which the
transceiver's parser does not read (the recordings pin its underflow), and
getHeaderForHeight's result carries the processor's length prefix, which the
transceiver keeps as the header's leading byte. The recordings' keys are fixed
public curve points.

`BSV_SCRIPT_CORPUS` accepts `corpus/seed` or its `seed.jsonl`. Absence prints
`SKIP script_spend` when that bench is run alone; the comparison tool requires
it and fails closed unless given `--skip script_spend`, or unless the run is
narrowed by `--only` to ids of no `script_spend` row. `--skip <bench>`
(repeatable; one of `beef_stream`, `merkle_path`, `transaction_sign_verify`,
`wire_codec`, `script_spend`, `numbers`, `numbers_large`, whose ids carry the bench's name) does not run
that bench, records it as `skipped` in `run.json`, leaves its rows out of the
table and names it in the summary as `SKIPPED`: not measured, never a pass
and never a regression. `--record` refuses every skip but `--skip numbers_large` (below). Bad paths and malformed/empty input fail. The adapter
follows `harness/src/engine.rs` at sibling commit
`8840488cc7922fa908ebcaa6333e885a49c6ca7c`: each input's spend height chooses
the block word, and the UTXO height chooses its Chronicle marker. The
transaction's own version is retained. Parsing/preparing the corpus is outside
timing; constructing `Spend` and executing every input is inside. The run
records the source bytes' SHA256, row count, input count and block words.

## The payment rows (#1183)

`beef_payment` reads two payment shapes through the streaming reader as a
payment check reads them: the received bytes, in memory, through
`StreamVerifier::new` in the default mode (no word), every unproven input's
script run against the output it spends, a per-input work limit of 1,000,000
units (`with_work_budget`) and a stack memory budget of 1,000,000 bytes per
stack (`set_memory_limit`), the three defined once in
`support/payment_fixture.rs` (`check`, `WORK_LIMIT`, `MEMORY_LIMIT`), the roots answered by a chain tracker of the bench's own
(`Roots`, which carries exactly the roots the fixture's BUMPs compute).

| row | the shape |
|---|---|
| `beef_payment/common` | A payment-sized Atomic BEEF: one unproven subject with a pay-to-public-key-hash payment output and a change output, spending two pay-to-public-key-hash outputs of two parents the BEEF carries, each parent proven by a BUMP of twelve levels |
| `beef_payment/large` | A large payment held under a 600 KiB bound, its sizes the ones `tests/bench_payment_fixtures.rs` holds: four proven funding transactions, three layers of 100 unproven pay-to-public-key-hash transactions of ten inputs and ten outputs each, and a subject spending one output of each transaction of the last layer; every input of the layers and the subject run |

Both fixtures are built at set-up by this crate's own writers
(`support/payment_fixture.rs`: `add_input_from`, `Transaction::sign`,
`MerklePath::new`, `Beef::merge_bump`, `merge_raw_tx`, `to_binary_atomic`)
from fixed keys and a fixed seed, so their bytes are the same on every host
and no file is checked in; the signatures are deterministic. Building them,
and one reading that asserts each valid, are outside the timed routine.
`tests/bench_payment_fixtures.rs` holds each fixture's bytes, its proven and
unproven transactions, its inputs and the inputs whose scripts run, and that
the large one stays under 600 KiB and both read valid through the bench's own
`check`:
a change of a fixture's shape is a change of that test.

The bench stands outside `tools/bench-compare`'s inventory: a record
comparison refuses a run whose inventory differs from its machine's entry of
`baseline.json`, and an entry is recorded on its own machine. It is counted
by `speed-stage1.yml`, which reads every bench target of the manifest but the
ones its script excludes: each row's instructions and the heap blocks and
bytes allocated inside its routine, on every speed change, function cut on a
measured path and release. It claims no speed. A peak-heap line beside
`beef_stream_memory`'s is not added: that bench's rows are its three families
at three sizes, which the tool's memory line validates whole.

```sh
cargo bench --features wallet --bench beef_payment
```

## The rows of many proofs of one block (#93)

`merkle_verify_block` times `Transaction::verify` of one transaction that
spends output 0 of many proven parents of one block, so that a verification
which hashes a block's shared nodes once and asks its tracker once per root
has rows to stand on. `merkle_path` cannot show that: each of its 10,000
paths is computed and asked alone, outside any verification.

The block is synthetic, depth 20; parent `i` is a transaction of one input
and one output of 1,000 satoshis locked by `OP_1`, its id the leaf at offset
`i * 97` (the offsets of `merkle_path`). The subject spends each parent's
output with an empty unlocking script, so no signature is on the clock. The
tracker is a `MockChainTracker` holding the root, its tip 1,000 blocks above.

| row | the proofs |
|---|---|
| `merkle_verify_block/own_paths_10000` | 10,000 parents, each holding its own depth-20 path to the root (210,000 leaves in all) |
| `merkle_verify_block/one_bump_256` | 256 parents read through `Transaction::from_beef` of one BEEF holding them under one compound BUMP, each parent carrying its own copy of it (495,104 leaves in all) |

The second row stops at 256 because a BEEF of K parents of one block links
into K copies of a BUMP of O(K) leaves: the link's default heap bound
(`BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES`), measured when the bench was
added, admits 280 parents at these offsets and refuses 300. Building the fixtures, and one verification that
asserts each valid, are outside the timed routine. Like `beef_payment`, the
bench stands outside `tools/bench-compare`'s inventory and is counted by
`speed-stage1.yml`. It claims no speed.

```sh
cargo bench --features transaction --bench merkle_verify_block
```

## The header window's row (#93)

`chain_tracker/window_hit_10000` times a `WindowedChainTracker` answering
10,000 roots from the `HeaderWindow` it reads: 10,000 linked headers at
`min_depth` 0, each root asked once as display hex through
`ChainTracker::is_valid_root_for_height`, in one future on a current-thread
runtime. The tracker it wraps fails every question, so a row that finishes
asked no network. The window is built and every answer asserted `true` at
set-up, outside the timed routine. Like `merkle_verify_block`, the bench
stands outside `tools/bench-compare`'s inventory and is counted by
`speed-stage1.yml`. It claims no speed.

```sh
cargo bench --features transaction --bench chain_tracker
```

## The number rows (#514)

`numbers`, `numbers_mib` and `numbers_large` measure the script numbers'
arithmetic, so that a later change to the number type has rows to stand on. They claim no speed:
a speed change is entered in [docs/SPEED-LOOP.md](../docs/SPEED-LOOP.md) and
decided there, A against B by the counts of `speed-stage1.yml`.

| rows | one timed operation |
|---|---|
| `numbers/small/{add,mul,div,numequal}/{4,8,9,16}` | `ScriptNum::from_bytes` of both operands, the `BigNumber` operation, `ScriptNum::to_bytes` of the result; operands of 4, 8, 9 and 16 bytes |
| `numbers/spend_loop/{OP_ADD,OP_MUL,OP_DIV}/{8,9}` | One `Spend::validate` in the default mode at version 2 of `<a> <b>`, then `OP_2DUP <op> OP_DROP` 1,000 times, then `OP_2DROP OP_1`; the `Spend` is built outside the timing. Three opcodes by choice: `OP_SUB` and `OP_MOD` share `OP_ADD`'s and `OP_DIV`'s path |
| `numbers/add/{oracle,engine}/{32,64,128,256,512}` | `a + b`, `n` by `n` bytes (`BigNumber::add`) |
| `numbers/mul/{oracle,engine}/{32,64,128,256,512,1024,4096,16384,65536,262144,1048576}` | `a * b`, `n` by `n` bytes; the rows at 1048576 are the target `numbers_mib`'s |
| `numbers/sqr/{oracle,engine}/{32,64,128,256,512,4096,65536,1048576}` | `a * a`, `n` bytes, the two operands equal and held apart, as `OP_DUP OP_MUL` leaves them (`BigNumber::mul`); the rows at 1048576 are the target `numbers_mib`'s |
| `numbers/divrem/{oracle,engine}/{32,64,128,256,512,1024,4096,16384,65536,262144,1048576}` | The quotient of `2n` by `n` bytes (`BigNumber::div`); `divrem` names the division, the row times the quotient alone; the rows at 1048576 are the target `numbers_mib`'s |
| `numbers/mod/{oracle,engine}/16384` | The truncated remainder of `2n` by `n` bytes (`BigNumber::mod_floor`, the `OP_MOD` rule) |
| `numbers_large/mul/{oracle,engine}/{1048576,4194304,16777216}` | `a * b` at 1, 4 and 16 MiB |
| `numbers_large/divrem/{oracle,engine}/{1048576,4194304,8388608}` | The quotient of `2n` by `n` bytes, `n` of 1, 4 and 8 MiB |
| `numbers_large/mod/{oracle,engine}/{1048576,8388608}` | The truncated remainder of `2n` by `n` bytes, `n` of 1 and 8 MiB |
| `numbers_large/op_mul_step/16777216` | One `Spend::validate` in the default mode with no memory limit of #378's witness, `OP_1 <16777216> OP_NUM2BIN OP_INVERT OP_DUP OP_MUL OP_DROP OP_1` |

Each operand is built outside the timing from a fixed seed
(`0x9e3779b97f4a7c15` for the left, `0xdeadbeefcafef00d` for the right) by
xorshift, its most significant byte's `0x40` set and `0x80` clear: a positive
number of exactly its length, minimally encoded as a script number
(`support/number_operands.rs`), so a run is the same run every time. Every
result is black-boxed. A pair's `oracle` row calls `num-bigint` directly and
its `engine` row goes through `BigNumber`: the one run holds both, and in the
default build their difference is the wrapper's cost alone. The interpreter's
arithmetic opcodes take their operands out of `BigNumber` and compute with
`num-bigint` directly (`src/script/spend/arithmetic.rs`), so the `engine` rows
time `BigNumber`'s own methods; the interpreter's arithmetic is timed by the
`spend_loop` and `op_mul_step` rows.

The rows of `mul`, `sqr` and `divrem` at 4096, 65536 and 1048576 bytes are the
rows the hosted counts read a number engine on (`speed-stage1.yml` counts
`numbers` and `numbers_mib` and no row of `numbers_large`): 4 KiB and 64 KiB
stand one each side of the transform multiply's crossover as the large form's
design reads it (`docs/a8/design-514-large-form.md`, section 3.6), and 1 MiB
is the largest size the counts read. The six rows at 1 MiB are a bench target
of their own, `numbers_mib` (`benches/numbers_mib.rs`), under the names they
had in `numbers`: a row's id is its group, its side and its size, never its
target's name, so the timing tool, a baseline entry and the counts'
comparison of a release with the last one read each as the row it was. The
timing tool runs `numbers_mib` wherever it runs `numbers` and skips it with
`--skip numbers`; the counts read it as "Which benches reach which modules"
says, on a whole run and on a change to `BigNumber`'s files. A `sqr` row's two operands are equal
values in two buffers, so an engine that takes its square for equal operands
is read on it and one that does not is read on a product.

The rows of `add`, `mul`, `sqr`, `divrem` and `mod` sample flat (one or more
iterations a sample, each timed alone). The `numbers` rows keep the tool's settings. The
`numbers_mib` rows take ten samples of one or two iterations each, and the
`numbers_large` rows ten samples of one iteration each, set in the benches'
groups (a group's setting takes precedence over the command line's); the tool
holds those rows to ten samples and every other row to a hundred. The `numbers_large` operands run
to 16 MiB: `bench.yml` does not measure that bench
(`--skip numbers_large` in both A/B attempts and in its record), and a
machine's entry may leave it out by name, the one skip `--record` takes. A
comparison with such an entry compares the rows both runs measured.

A run holds every row of a number bench or none: a run with some of them is
refused, and a fresh run of this tree that reports none of a bench it did not
skip is a setup error. An entry recorded before the benches holds none of
their rows and names them `NOT IN THE RUN` (the entries above). The
fifty-eight rows `numbers` gained after its opening rows (`mul`, `sqr` and
`divrem` at 4096, 65536 and 1048576, and `add`, `mul`, `sqr` and `divrem` at
32, 64, 128, 256 and 512) are held the same way, as one set: a run holds all
of them or none, a fresh run of this tree all, and an entry recorded before
them is read with one more line,
`NOT IN THE RUN numbers/{mul,sqr,divrem}/{oracle,engine}/{4096,65536,1048576} and numbers/{add,mul,sqr,divrem}/{oracle,engine}/{32,64,128,256,512}: recorded before the rows, neither a pass nor a regression`.

The rows at 32 to 512 bytes read the sizes between the small rows' 16 bytes
and the pairs' opening 1 KiB, the sizes most numbers a wallet or a script
meets: a sum, a product, a square and a quotient of `2n` by `n` bytes, each
through `num-bigint` and through `BigNumber`, with the operands of every
other pair. A number engine's fixed costs (its reservations, its copies of
the operands, its normalisation of the result) weigh most there, and no row
read them before.

A feature's A/B on one tree. `--measure --extra-features <name>` builds the
benches with that feature beside `wallet` and records it in `run.json`'s
`settings` (`extra_features`, absent when not given, so a run without it is
written as before). `--ab` takes two runs whose settings differ in that field
alone, names it (`FEATURES DIFFER ...`) and judges the rows by its usual
rule: one tree measured with the feature off as A and on as B, interleaved as
the speed loop's rule asks. Such a run enters no record and no p99
comparison.

```sh
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --only 'numbers/mul/engine/16384' --output <dir>/a1
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --only 'numbers/mul/engine/16384' --extra-features <feature> --output <dir>/b1
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --only 'numbers/mul/engine/16384' --extra-features <feature> --output <dir>/b2
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --measure --only 'numbers/mul/engine/16384' --output <dir>/a2
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --ab <dir>/a1/run.json <dir>/b1/run.json --ab <dir>/a2/run.json <dir>/b2/run.json
```

## Recording and CI

An explicit baseline update is:

```sh
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --record
```

This replaces the measured machine's entry in `benches/baseline.json`,
keyed by platform, CPU model and core count, and writes the file again (the
other entries are read and printed again: the paragraph on recording Linux
below says what that moves).
Use it only in a run that requests a baseline update (the dispatch input below). The table
and retained run show exactly what changed. Ordinary comparisons never write
the baseline. A run on a CPU model or core count with no entry exits 3 and names
the recorded entries; hosted runners draw from several CPUs, so each one the
job lands on needs its own reviewed entry.

The `benchmarks` job (Benchmark Regression Check) lives in
[`.github/workflows/bench.yml`](../.github/workflows/bench.yml) with
`benchmarks-build` (every bench compiled with all features) and the
scoreboard. No branch push and no pull request runs it: it judges the runner's load
as much as the commit (beta's push run went red on it alone, and the owner's
word of 2026-10-27 took it off the push run). It runs on a dispatch
(`gh workflow run bench.yml --ref <line>`). Every version tag's `release.yml`
calls the workflow beside the publish, which it does not hold, after `features.yml`,
so the scoreboard reads that run's `wasm-sizes-*` artifacts (#1352), but only builds
the benchmarks and collects the scoreboard: comparisons reject tag refs,
including a tag selected for manual dispatch (#515).
A dispatch can ask for the same on a branch
(`gh workflow run bench.yml --ref <line> -f bench_build_only=true`, off by
default; #1247): the benches are built and the scoreboard runs, the A/B, the
record comparison and `A/B every row resolved` do not, and the run's summary
ends with one sentence: `bench: BUILD ONLY at <sha>: every bench was built
(cargo bench --no-run --all-features --locked) and the scoreboard ran, as a
tag's run does; NO benchmark was measured and NO speed was compared, so this
green says nothing about a regression (a comparison is a dispatch of
bench.yml without bench_build_only, or the speed loop, docs/SPEED-LOOP.md).`
A build-only run has its own concurrency mark, so it never waits behind a
comparison dispatched on the same ref.
The weekly run (`weekly.yml`, #1025) dispatches it so: its charter is what a
tag's run calls, and a tag's run never compares. The hosted A/B answered
`PASS` in none of its nine two-attempt runs to 2026-12-05 (4 `FAIL`, 5
`UNRESOLVED`) and named rows on all three pairs of trees whose measured
sources were identical (runs 47424790375, 47437317247, 47454313198; the last
a `FAIL` on `Memory/Shamir/recover_3_of_5` with the build and the scoreboard
green), so the week's leg was red or warning by the runner and not by the
line. The comparison still runs on a plain dispatch (before a tag,
`RELEASING.md` step 4) and on `nightly.yml`'s bench leg (its `weekly` input),
which exercise its plumbing (the base's choice, the corpus rule); a claim or
a loss of speed is decided by the counts of `speed-stage1.yml`
(`docs/SPEED-LOOP.md`, "The rule"), and so is a release before its tag
(`RELEASING.md` step 4, #1348): this A/B is the scoreboard's timing, the
record, and holds no tag but for a row of the rule's case (b), not exact on
both stage-1 runs of a release, read by its own line of this record.
The job is the A/B above (#1107): its base is the dispatch's `bench_base`
input (`gh workflow run bench.yml --ref <line> -f bench_base=<rev>`), else a
pull request's merge base, else the last published release among the
head's ancestors (#1348): the newest `v*` tag by version of the head's
kind (a stable head's a stable tag, a prerelease tag passed over; a prerelease
head's a prerelease tag) that the head descends from, a tag on the head itself
excepted, whose version crates.io's index lists and does not mark yanked,
named by `python3 -B .github/scripts/published_base.py --head HEAD --index <file>`
over the index the step fetches, the script `RELEASING.md` step 4 names the
counts' base with. So the default base is the last release of the head's own
line that reached the registry, a tree that holds the head's benches: a tag
made and never published, as `v0.9.2`, is skipped for the version before it.
From #1247 until #1348 the default was the top of
`git -c versionsort.suffix=- tag --list 'v*' --merged HEAD --no-contains HEAD --sort=-v:refname`
alone, which named such a tag. Until #1247 the default was
`git describe --tags --abbrev=0 --match 'v*' HEAD^`, the nearest tag of the
parent `HEAD^` names, which on `main`'s merge of the 0.9 line named `v0.8.17`.
A head with no `v*` tag among its ancestors is refused (name a base). The base
is a worktree of the checkout at that commit, beside the head's own worktree
(#1346), each given the head's lockfile and benched by the head's tool, and a
base equal to the head is refused. Attempt 1
measures the base then the head; only when it exits 4 does attempt 2 measure
the head then the base, so a run costs two measurements of the suite, four
when a row is over the threshold. The record comparison is the workflow's
`baseline` job: it reads the head's saved run and runs only where the
runner's key has an entry in `benches/baseline.json`; a p99 over +5% there is
a warning, since the A/B is the comparison the job makes. Its tool run names an output directory
under `$RUNNER_TEMP` (`--output`), as the tool requires of every run (a
measuring run checks it is outside the checkout); a hosted runner sets none of `BSV_BENCH_ARTIFACT_DIR`,
`CARGO_TARGET_DIR` or `TMPDIR` for that job, so until it named one the job ended
at once, exit 2, and compared nothing. The run's summary says each comparison
in one line, so a red run names which of its two failed:
`A/B: PASS | FAIL | UNRESOLVED (<n> rows over in both attempts; <n> unresolved; <n> read by their counts)`
(`A/B: PASS (0 rows over in attempt 1; 0 unresolved)` where attempt 1 alone ran,
`A/B: TOOLING FAILURE` where no attempt reached a verdict, a step that failed
before attempt 1 included) and
`baseline: compared (<n> rows; ...) | NO ENTRY for <key> | TOOLING FAILURE (...)`.
A runner with no entry writes `baseline: NO ENTRY for <key>` and skips the
`baseline` job; were the job to reach the tool's exit 3 it ends red, never green.
The seed repository `Calgooon/bsv-script-lean` is private. The captain must
provision `BSV_SCRIPT_CORPUS_TOKEN` with read access; CI downloads only
`corpus/seed/seed.jsonl` at the named commit. No wallet or network request is
made by a benchmark. Where the token is absent (a fork, a PR from outside, a
repository without the secret) the job warns
`script_spend skipped: BSV_SCRIPT_CORPUS_TOKEN not set (the script corpus is private)`
and compares the other eight benches with `--skip script_spend` on both sides.
Where the runner's platform/CPU/cores key has no entry the `benchmarks` job
writes the notice
`no baseline entry for <key>: the baseline comparison is skipped, nothing is compared with the record (record one with gh workflow run bench.yml -f bench_baseline_record=true)`
and the `baseline` job is skipped, its name `Baseline comparison (<key>)`:
nothing was compared with the record, and it never shows green (until #1107
that case was a warning on a green job, so the record compared nothing on the
CPU models the runner pool assigns most).

A machine's entry is recorded whole, in one run of `--record`, and the record
is the captain's act (the dispatch below for Linux, one `--record` in a quiet
window on any other machine), never row by row, one bench at a time or by
hand, which is the form pull request #993 used for the M1 Max entry (its nine
bench binaries measured one at a time with the tool's own cargo line, the
entry put together by a script and checked by `--from-run`; #911). An entry
carries one `source_commit`, one `rustc` and one time, so its rows are one
run's. `--record` measures the machine it runs on. To record Linux, the captain
dispatches the bench workflow on the baseline PR's branch with the record input:
`gh workflow run bench.yml --ref <branch> -f bench_baseline_record=true` (`ci.yml`
carried the input until 2026-10-27; until
2026-10-26 a `[bench-baseline-record]` marker in the PR's description did this;
no pull request runs the job now). That run proposes `linux-baseline.json` as an artifact; it does not commit or
publish it. Review the machine line and measurements, commit the entry of the
CPU model the run drew, and dispatch the run again to exercise the comparison path. Commit the
entry's own lines from the artifact, never the artifact's file whole:
`--record` reads every other entry and prints it again, the keys sorted, and
its reader is not the round-trip one, so some of their numbers come back one
unit in the last place off (38 of the M1 Max entry's 636 in the record of
2026-11-15; `docs/lanes/bench-245-linux-entry.md` gives the script). Record that
run's URL in the landing report. If three Linux repeats demonstrate noise
above 5%, report their numbers before proposing a wider threshold. The tool
has no option to silently widen it.

## The entries and the quiet local host

`benches/baseline.json` holds four entries, each read only by a run on its
own platform, CPU model and core count:

| entry | what it is for |
|---|---|
| `linux-x86_64 / AMD EPYC 7763 64-Core Processor / 4 cores` | CI's record: a dispatch of `bench.yml` on a runner of that CPU model compares with it (one hosted CPU model of several; a run that draws a model with no entry answers exit 3); no pull request or push runs it |
| `linux-x86_64 / INTEL(R) XEON(R) PLATINUM 8573C / 4 cores` | CI's record for a runner of that CPU model, as the line above: the hosted pool assigns several models, so each has its own entry |
| `linux-x86_64 / AMD EPYC 9V74 80-Core Processor / 4 cores` | CI's record for a runner of that CPU model, as the two lines above |
| `macos-aarch64 / Apple M1 / 8 cores` | The trusted local measure: a quiet local host (an Apple M1, 8 cores, 8 GB, macOS 26.6.2) that runs nothing else, where a change's before and after are measured |

An entry the file once held beside these, `macos-aarch64 / Apple M1 Max / 10 cores`,
was a reference and no verdict: a busy development host, recorded row by row (#993), whose three
quiet samples differed by more than the 5% tolerance in p99 on 5 to 12
percent of their rows (#245). It was to be removed by the next change of the
benchmark inventory instead of being recorded again, and the number benches
(#514) are that change: it is gone.

The AMD EPYC 7763 entry was recorded before the number benches and holds none of
their rows, nor the nine `Script Parsing` rows of the two walkers
(`Script::chunks` and `Script::truncated_push` over the scripts of pushes);
it lacks 103 rows of the inventory. Read as a saved run, it answers `PASS (9 of 11 benches measured)`
and names the two as `NOT IN THE RUN`, neither a pass nor a regression; a
fresh run of this tree compared with it answers exit 2,
`benchmark inventory changed`, until it is recorded again whole ("Recording
and CI"). Its Shamir rows were taken with a key drawn in that run, before
those rows read a fixed key (#1347). The Apple M1 entry holds every row the
eleven benches had when it was recorded (below).

The Intel Xeon and Apple M1 entries were recorded before `numbers` gained its
rows at 4096, 65536 and 1048576 bytes and at 32 to 512 bytes ("The number
rows") and before the nine walker rows, and hold none of them: each lacks 67
rows (58 of `numbers`, the nine walker rows). Read as a saved run, each answers
as before with the line that names those number rows `NOT IN THE RUN`; a fresh
run of this tree compared with either answers exit 2, `benchmark inventory
changed`, until that entry is recorded again whole. An entry recorded again
stands beside one that waits: the file's test compares two entries less those
rows where either holds none of them, and holds each entry to the walker rows
whole or none.

The AMD EPYC 9V74 entry was recorded on 2026-12-20 by one dispatch of
`bench.yml` with `bench_baseline_record`
(https://github.com/Calhooon/bsv-rs/actions/runs/50626298252, on `main` at
`a2a7bcef`, `rustc 1.100.1`, the seed corpus at the workflow's pin, sha256
`bc0651d0...54b0`), the hosted runner drawing that CPU model. It is a new
key, so it stands beside the other three, whose bytes are unchanged. It holds
315 rows, every row of the tree's inventory but the 17 of `numbers_large`
(the one skip `--record` takes), 100 samples a row, the walker rows and every
row of `numbers` among them. Read as a saved run, it answers
`PASS (10 of 11 benches measured)`, and a plain dispatch whose runner draws
that CPU model compares with it. A runner of the AMD EPYC 7763 or the Intel
Xeon model still answers exit 2 until a dispatch with `bench_baseline_record`
draws that model again; the Apple M1 entry waits for the quiet local host.

The Intel Xeon entry was recorded on 2026-12-07 by one dispatch of
`bench.yml` with `bench_baseline_record` (run 47724149062, on `main` at
`8738b6b1`, `rustc 1.100.1`, the seed corpus at the workflow's pin, sha256
`bc0651d0...54b0`), the hosted runner drawing that CPU model. It is a new key,
so it stands beside the AMD EPYC 7763 entry, whose bytes are unchanged. It holds
every row of the ten benches the record measured, 100 samples a row,
`numbers_large` left out by name (the one skip `--record` takes), and its
Shamir rows read the fixed key (#1347). Read as a saved run, it answers
`PASS (10 of 11 benches measured)`. A later plain dispatch
(`gh workflow run bench.yml --ref main`) compares with it when its runner
draws that CPU model, and with the entry of the model it draws otherwise.

The Apple M1 entry was recorded again on 2026-12-06 at `0b64f8c8`, whole, by
`--record` (#1347), `rustc 1.100.1`, the lockfile resolved once for that tree
by `cargo generate-lockfile` and kept for every run, the seed corpus at the
commit `bench.yml` pins (sha256 `bc0651d0...54b0`). It holds the
rows of both number benches and the Shamir rows of `memory_bench` and
`primitives_bench` as they read a fixed key with fixed draws, so every row of
the entry is a measurement of one input. It replaces the entry of 2026-12-03
(`v0.9.0-beta.13`, `d3aec0f0`), recorded before the number benches, whose
Shamir rows were taken with a drawn key, all but
`Memory/Shamir/recover_3_of_5`, which was recorded again alone earlier on
2026-12-06 from a tree of #1347 that reads the fixed key. The AMD EPYC 7763 entry's bytes were unchanged. Two
whole runs one after another, the one-minute load 1.80 and 1.91 before each,
the second the `--record`:

| over 265 rows, p50 | spread of the two runs (greater over lesser) |
|---|---:|
| median | 0.11% |
| 90th percentile | 1.37% |
| widest | 4.2% (`wire_codec/abortAction/result_encode`) |
| rows spread more than 5% | 0 |

The Shamir rows of both benches spread 0.05% to 0.56% between the two runs
(`Memory/Shamir/recover_3_of_5` 0.13%, p50 59,211 and 59,289 ns); the
recording of 2026-12-03 read them up to 20.4% apart.

The issue's own command,
`cargo bench --bench memory_bench -- 'Shamir/recover_3_of_5'`, twice on the same tree before the two runs (load
1.06 and 1.05 before each): 59.543 and 59.628 us, Criterion's estimate, 0.14%
apart.

The recording of 2026-12-03 (three runs at loads 1.92, 1.65 and 1.98) read a
median p50 spread of 0.29%, a 90th percentile of 2.11% and 15 rows over 5%,
mostly the Shamir recovery rows, whose input was drawn in every run.

The recording of 2026-11-30 (`1cff1a8a`, three runs at loads 1.77, 1.99 and
1.56) read a median p50 spread of 0.73% and a median p99 spread of 0.96%. A
fourth run of that commit, compared with its own entry by the plain gate
(load 1.68 before it), answered `FAIL` on 2 of 212 rows: `sha256` +15.81% in
p99 (its p50 moved by the same amount, 28.5 ns to 33.1 ns, a shift of the
whole distribution, where the three repeats agreed to 0.03%) and
`Memory/Shamir/recover_3_of_5` +9.41% (a row whose own three repeats spread
9.04%). A second comparison of the same commit, four benches and
`merkle_path`, flagged two others (`Symmetric Encryption/encrypt/4096 bytes`
+7.56%, `Verification/P256PublicKey::verify` +5.17%). So on this host a
flagged row is read as a change only when a second run flags it again; the
threshold is not widened.

To compare a commit on that host (no build output or measurement inside the
checkout; the corpus is the seed file at `bench.yml`'s pinned commit; the
lockfile is the one the entry was recorded with, so the graph is the same):

```sh
export RUSTUP_TOOLCHAIN=1.100.1
export CARGO_TARGET_DIR=$HOME/bench-out/target
export BSV_SCRIPT_CORPUS=$HOME/bench-out/corpus/seed.jsonl
git checkout --detach <commit>
cp $HOME/bench-out/Cargo.lock Cargo.lock
sed -i '' -e '/^name = "bsv-rs"$/{n;s/^version = .*/version = "<commit version>"/;}' Cargo.lock
cargo metadata --locked --format-version 1 > /dev/null
cargo run --locked --manifest-path tools/bench-compare/Cargo.toml -- --output $HOME/bench-out/runs/<fresh name>
```

The `cargo metadata --locked` line stops before any build when the
commit's graph no longer fits the entry's lockfile (exit 101): the entry is
then recorded again, as below, rather than compared with a lockfile the tree
does not take. The crate's own `version` line in the copied lockfile moves
with every release and is no dependency: the `sed` line sets it to the commit's version (the
`version` of the commit's `Cargo.toml`, in place of `<commit version>`), or
every commit of another version reads as a graph that no longer fits.

Each run took about seventeen minutes before the number benches and about
forty-seven minutes with them (the `numbers_large` rows take most of the added
time). Start it only when the one-minute
load reads under 2 and no other build runs. To record the entry again (the
inventory changed, or the toolchain), the same lines with
`cargo generate-lockfile` in place of the copy, three runs where the time
allows and two at the least, the last with `--record --output <fresh name>`; then place that run's `run.json`, indented,
as the entry's text, leaving the other entries' bytes as they are (the
paragraph above on `--record` printing them again). The quiet host's entry
records both number benches, so its `--record` takes no `--skip`.

## What the tests hold of the entries

`tools/bench-compare` has one hundred and twenty-four tests, run by `bench.yml` and, since
#1247, by the `lint` job of `ci.yml` on every pull request. Six
(`src/numbers_tests.rs`) hold the number benches (#514): their rows by name,
the bench's own text naming the groups, sizes and samples of the rows it
gained later,
a run holding every row of a bench or none, a large row's and a 1 MiB row's
ten samples, the rows `numbers` gained later held whole or not at all (an
entry recorded before them a sound run, named, and no fresh run), the
one skip an entry may carry and an extra feature on one side of an A/B and
never in a record. Eleven
(`src/memory_tests.rs`) and nine (`tests/memory_line.rs`) hold the memory
line (#91) on the two recordings named under "The memory line": the tree's
rows pass with `bytes/scripts` at 100 MB named as allowed past its factor,
the planted rows fail, each mode's factor holds to the byte on both sides (a
`structure` row at the bound of `scripts` fails), the one-pass `outputs` row
fails when its retained scripts are not taken off, the allowance is that one
row with a ceiling of at most 490,547 and the row fails one byte past it and
once it is within its factor, a run recorded before the count says its rows
were not judged, in the binary's own lines and in its verdict's line, which
never opens with `PASS`: with `NOT JUDGED BY ITS FACTORS` where no row of its
`count` family fails and with `FAIL` where one does (a run with no memory row
opens `MEMORY LINE NOT MEASURED`), an entry over its pin or dearer at the
larger size fails, an
incomplete or invalid set of rows is refused, a run without the rows says so,
and the binary answers exit 1 for the planted run under `--from-run` and
under `--ab`. Twenty-seven (`src/tests.rs`) judge a
fixture built in the test and never open `benches/baseline.json`; three of
them hold the 50 ns floor (#1107's reopening): the red run's two tables
(`tests/fixtures/run_46375297132_ab.json`, written from the job's log by
`tests/fixtures/ab_tables_from_log.py`) are read by their counts and never
failed (#1346; unresolved until then), slowdowns planted
on those tables (a 550 ns row at +20%, a 78 ns row at +80%, rows of 1.6 us,
37 us and over 1 ms at +6%) fail, and the floor's boundary holds on both
sides, on a row the counts do not hold and on one they hold; seven
(`src/counts_tests.rs`) hold the counts' rule (#1346): the time floor is the
floor of change over the share, the counts hold every row but the large number
bench's, run 48725985010's two rows at its medians are read by their counts,
the same medians on a row the counts do not hold stay unresolved, a row with a
median at or over 1000 ns on any side stays unresolved, a short row over both
bars in both attempts is a regression whatever its counts, and the line's
words; seven of
them hold the A/B (#1107): both sides slowed by one factor pass, the head alone
slowed asks for a second attempt and fails in two, a row over in one attempt
alone is noise, the threshold is inclusive at +5% on the median, a move of the
p99 alone passes, two machines are refused, and a row on one side
alone is not compared; an eighth holds that a base tree lacking a bench's file
is measured without it (the memory bench handed to cargo with `beef_stream`
alone); one holds that the families' rows stand beside the four sampled rows
(#91); four hold the rows whose input differs (#1247): two
trees whose script corpus differs are judged on every other row (a pass, a
second attempt asked, a regression in two, noise in one) with the
`script_spend` row judged at no median, a base tree without the corpus bench
is judged on the rows it has, an A/B with no row to compare is an error, and
only the corpus bench's own rows are set apart (a row whose name merely
begins with the bench's name is judged).
Twelve (`src/layouts_tests.rs`) and three (`tests/layouts.rs`, the binary
and the layout scripts' own tests) hold the A/B over link layouts (#1346, "Layouts" above): one tree's three layouts,
a different one slow on each side, name no row, where one build a side names
every row; a slowdown planted in every layout of the head is named (and one
attempt alone asks for a second); a slowdown in one layout alone is not; a row
over +5% and under 50 ns is unresolved as before where its head is over
1000 ns, and read by its counts where it is short; the least is taken row by
row; a count of pairs that is not N or 2N, a layout given twice or missing, a
run naming no layout, a pair of other layouts, two trees (each field of one
tree measured alike planted in turn) or other rows on one side are refused,
each option given once; the folded side carries layout 0's memory line and
names no layout; a `--measure` run records its layout (the settings it
writes, one function) and a run of a layout proposes no baseline entry; the
count starts at two; a plain `--ab` refuses runs of other layouts; and the
scripts parse as Python 3.9, refuse an older one and a bad argument in words,
hand each linker its own order option (ld64's on macOS, lld's on Linux) and
refuse every platform but macOS and x86_64 Linux in words, name the symbols as
`nm` prints them (ELF's and Mach-O's),
leave the bench sources newer than every binary they relinked, a run
ended or failed, and take each bench executable and the comparison tool from
cargo's JSON answer, under `target/release/deps` and under
`target/release/build` alike (answers in the shape cargo 1.95 and 1.100.1
write, paths shortened), refusing in words an answer that names none or a
bench cargo built again, each query run in the tree with the measure's target
folder and compiler wrapper. One more (`tests/measure_cargo_args.rs`) runs the
binary's `--measure` with a stand-in `cargo` and holds that its `cargo.json`
is exactly the arguments that `cargo` was given.
Thirteen (`tests/ab.rs`) run the binary: five more of #1247 (the differing corpus:
exit 0 and exit 1 with the row's `NOT COMPARABLE` lines and its count in the
verdict's line; nothing comparable: exit 2 in the tool's words, no `PASS`; a
row set apart in one attempt alone judged in neither, counted and named once;
the help's two lines; the rows set apart over two attempts named in one
order, by name);
four its `--ab`
on the committed entry scaled (exit 0, 4, 1 and 2) and a run on a CPU model no
entry names (exit 3, never 0); a fifth holds that the new modes refuse each
other and their misuse with exit 2; a sixth gives it the red run's two tables
and reads exit 0 with the row's line as read by its counts; a seventh gives it
the two tables of the A against A run 48725985010
(`tests/fixtures/run_48725985010_ab.json`, from the artifact's `ab2.out` by
the same script) and reads a pass with its two rows named and counted; an
eighth reads each arm of the counts' rule in one run (a short row the counts
hold, one they do not, a row over 1000 ns, a short row over both bars) with
the verdict's line counting each class. Nine
(`tests/from_run.rs`) read the file; the eighth,
`a_run_of_a_layout_enters_no_record_and_no_comparison_1346`, reads that a run
of a link layout is refused by `--from-run --record` with no baseline written
and by the comparison in its own words, against an entry of the same layout
too. Two take the entry whose key sorts ahead
of every other (today the AMD EPYC 7763 one) as a saved run: the binary must answer
exit 3 with that run's key against an empty baseline and exit 0 against a
baseline holding that entry alone. The third,
`every_committed_baseline_entry_is_a_run_the_tool_passes_against_the_file_911`,
reads every entry (#911): the file's keys are the four it lists, each entry is
filed under its own platform, CPU model and core count, every entry holds the
same benchmark rows but those of a bench an entry leaves out by name
(`numbers_large`, the one skip `--record` takes; a test builds such an entry
beside a whole one, `an_entry_recorded_with_the_hosted_skip_holds_the_same_rows_514`)
or of a number bench an entry recorded before it holds none of (a test builds
such an entry beside a whole one, and refuses one holding some of a number
bench's rows and not all,
`an_entry_recorded_before_the_number_benches_stands_beside_a_whole_one_1347`)
or of the rows `numbers` gained later where an entry recorded before them holds
none (a test builds such an entry beside a whole one, reads the line that names
it, and refuses one holding some of those rows and not all,
`an_entry_recorded_before_the_rows_of_the_counts_stands_beside_a_whole_one_514`)
or of the nine `Script Parsing` walker rows where an entry recorded before them
holds none (an entry holding some of them and not all is refused), and each entry, given to the binary as a saved run against the committed file
whole, answers `PASS` with the count of the benches it holds, exit 0: the
AMD EPYC 7763 entry, recorded before the number benches, `PASS (9 of 11 benches
measured)` with the two named `NOT IN THE RUN`, the Intel Xeon and AMD EPYC
9V74 entries `PASS (10 of 11 benches measured)` with `numbers_large` skipped by name, and
the Apple M1 entry `PASS (11 of 11 benches measured)` with neither named, the
number benches each entry holds pinned by its key (`NUMBER_BENCHES_HELD`), each
held whole, the entries that hold the walker rows pinned by key (`WALKERS_HELD`), and
the skip each entry names pinned by key (`HOSTED_SKIP_NAMED`); a test deletes every row of each number bench, and then one row of
it, from the Apple M1 entry and reads that neither matches the pin
(`an_entry_that_loses_the_rows_of_a_number_bench_no_longer_matches_its_pin_1347`). So a hand edit to any entry that deletes a row, puts a p99 under its
p50, adds an unknown member (the tool would refuse the whole file), files it
under another machine's key or deletes the entry fails that test; each was run
on a scratch copy with a hand edit to the M1 Max entry, and the other two
tests passed each time (`docs/lanes/b-bench911.md`). A record on a machine with
no entry adds its key to the test's list in the same pull request. The
fourth, `the_baseline_jobs_command_compares_only_with_an_output_named`, runs
the `baseline` job's command with `BSV_BENCH_ARTIFACT_DIR`, `CARGO_TARGET_DIR`
and `TMPDIR` removed: without `--output` it exits 2 in the output rule's
words, and with one it compares every row of the entry.

What they do not hold:

- Any number of an entry that keeps p50 at or under p99. With a p99 of the
  M1 entry multiplied by ten, all of them pass, and the gate passes a run
  that much slower on that machine.
- That an entry is the measurement of a run. Nothing compares an entry with
  its run's evidence; the review of a record's pull request does (the
  artifact's entry against the committed one, byte for byte).
- Any pull request. (The workflow's A/B shape is held on every pull request
  by `tests/arch_bench_ab_1107.rs`, a test of the crate.) The tool's tests run in `ci.yml`'s `lint` job on every pull request
  (its ratchet step, #1247) and in `bench.yml`'s `benchmarks` job on a
  dispatch that compares; a build-only dispatch and a tag's call skip that
  job.

## Stack alignment

T1 (scale with use): file-backed BEEF with explicit byte and entry counts.
T2 (headers and proof): the proof and funding fixtures check known local roots.
T3 (fast and cheap): time, throughput, RSS and the p99 gate are executable.
T4 (script or math): the block-word adapter and proof hashing call this crate.
T5 (fewer trusted claims): committed sampling settings, source digests and raw
samples explain each number; external setup failures never pass as measurements.
T6 (executable): the benches and standalone comparison tool are the commands.
The corpus/gate choices address T3/T4/T5/T6, BEEF T1/T3/T6, proof workloads
T2/T3/T4/T6, and signing/wire T3/T4/T5/T6.

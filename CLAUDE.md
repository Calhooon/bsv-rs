# CLAUDE.md: bsv-rs

A port of the TypeScript `@bsv/sdk` that answers as the reference does, cross-checked against
the Go SDK and the node. It ships to crates.io as `bsv-rs` and runs on native and on
`wasm32-unknown-unknown` (Cloudflare Workers are the production target). `README.md` is the
guide for its users, `docs/ARCHITECTURE.md` the map of the modules and `docs/NORTH-STAR.md`
where the project is going. This page is for whoever changes the crate.

**The checks decide.** A rule a check holds is in that check, with its reason, and not here. A
change is right when the checks are green and it keeps the rules below, which no check can hold.
A trap of one module is a comment at the code it concerns.

## Rules

1. **The reference decides.** Before you write or change a wire format, a verdict, a derivation
   or an error text, read the TypeScript implementation (`~/bsv/ts-sdk/src/`; for overlay and
   auth transports also `~/bsv/ts-stack/packages/`), then Go (`~/bsv/go-sdk`), and conform. A
   difference you cannot conform away is a row of `docs/DIVERGENCES.md` and a parity note in the
   changelog entry, never silent. Under a word the node decides: a change to an opcode, a flag
   word, the signature hash or a verdict of the interpreter asks the script oracle, where it is
   installed (`forge-oracle script`, or its MCP tool `check_script`), for the node's verdict on
   each new or changed test, under the test's own word, era and flags. A verdict that contradicts
   the test is a finding, settled at the node's own line (`~/bsv/bitcoin-sv`), never by editing
   the test to agree unread.
2. **A fix lands with a test that failed before it.** Watch it fail on a copy of the tree with
   the fix taken out, then fix every door of the same shape, not the one that was reported. An
   answer two code paths must agree on gets a generated test that compares them.
3. **Vectors are never edited to pass.** `tests/vectors/*.json` and the `ts-stack` corpus
   (`$BSV_CONFORMANCE_DIR`) are shared with the other SDKs. A pinned total that moves is a
   finding to explain, not a number to update.
4. **Tests are hermetic.** No test depends on the network being present or absent: an HTTP
   answer is `wiremock`'s, an overlay failure an injected resolver's. A deadline that is not
   itself under test is at least 30 seconds.
5. **Nothing panics on input.** A parser bounds every allocation by the bytes remaining
   (`primitives::bounded_capacity`), indexes with `get`, judges a count at the width it was read
   and returns `Err`. On wasm32 a panic is an abort nobody can catch. Run `cargo fuzz run
   <target>` on a parser you touch.
6. **wasm32 is a build target of every change.** Both build:
   `cargo build --target wasm32-unknown-unknown --no-default-features --features "auth,wallet,transaction,overlay,socketio,wasm"`
   and `cargo build --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm"`.
   `http` is native only. Every public async door is `Send` on every target, with its witness in
   `src/send_rule/`.
7. **A security defect is private until its fix is released.** One that outside bytes or text
   can reach goes to a draft advisory (`SECURITY.md`), never to an issue, a pull request, a
   public branch or a note; its public pull request opens when the release can follow in the
   same sitting (`RELEASING.md` step 23). A defect of another SDK goes to its maintainers
   privately before a public line names it.
8. **A patch changes no default of a wire, auth or payment path**, and within a minor the public
   surface only grows. Consumers match on error texts and struct shapes: grep the repositories
   of `docs/DEPENDENTS.md` before you change one. A later variant of an open enum
   (`#[non_exhaustive]`) is additive: at a door the wildcard arm it reaches refuses, it never
   skips, and inside the crate a match over one of the crate's own enums stays exhaustive, with
   no wildcard arm for the attribute's sake; a catch-all that stands there is one meant for every
   other value.

## Checking a change

```sh
tools/gates/run          # the gates CI's plan selects for what the tree changes
tools/gates/run --fast   # every gate that builds nothing
tools/gates/run --list   # each gate, and what only CI runs
```

A change adds one changelog entry, a file of its own whose path
`python3 -B .github/scripts/changelog_fragments.py name <slug>` prints; a change of a public
item also runs `python3 -B .github/scripts/public_surface.py`. A change of a path on
`docs/MONEY-PATHS.md` needs two clean reads in a row, the second on another vendor's model. What CI
runs is at the head of `.github/workflows/ci.yml`; a release is `RELEASING.md`; the node oracle's
judge is `tests/sibling/CLAUDE.md`.

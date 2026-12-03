# Lane t-node59: the node's fixtures under the era words (#1059)

Base: `beta` at `54c3fd6d`. One commit, a test file and documents; no file under `src/` moves.

## What was asked

A standing test that drives the node's own script and digest fixtures through the words this crate
assembles, the block and standard words of each era, with a count of agree, disagree and not
drivable (a pre-Genesis vector counted and named, never dropped), and the assembled words compared
with the node's assembly. The node's fixture files are under the Open BSV licence: read in place
from a checkout, never copied.

## What was built

`tests/conformance_node_words_1059.rs`, three tests, each a SKIP without a checkout
(`$BSV_NODE_DIR`, default `../bitcoin-sv`):

1. `the_node_script_fixtures_under_the_era_words_are_a_pinned_census_1059`: `script_tests.json`
   under four words (block and standard, post-Genesis and post-Chronicle blocks, the coin bits of
   the vector's UTXO era). The fixture's expected answer is the node's under the fixture's own
   flags; a disagreement is attributed only when a flag that governs the refused rule is set by one
   word and not the other (after the node's malleability gate at the vector's version), else listed
   as unattributed by row.
2. `the_node_digest_fixtures_through_the_interpreters_dispatch_and_the_era_words_1059`:
   `sighash.json` through the interpreter's dispatch and the original digest, the node's own check
   that the two columns part exactly at the BIP143 dispatch, and per word whether a signature could
   carry the hash type at all.
3. `the_era_words_are_the_nodes_assembly_read_from_its_source_1059`: the node's flag bits, names,
   mandatory and standard sets and its three assembly functions read from its text and evaluated
   per era against this crate's words.

## The census on bitcoin-sv v1.2.3 (`6504a3a`)

| Word | Agree | Attributed | Unattributed | Pre-Genesis coin | Post-Chronicle coin, post-Genesis block |
|---|---:|---:|---:|---:|---:|
| block, post-Genesis | 89 | 2 | 0 | 1,350 | 42 |
| standard, post-Genesis | 72 | 19 | 0 | 1,350 | 42 |
| block, post-Chronicle | 116 | 17 | 0 | 1,350 | 0 |
| standard, post-Chronicle | 92 | 41 | 0 | 1,350 | 0 |

The attributed classes: CLEANSTACK (the fixture refuses under it where the block word lacks it, one
per block word; the standard word refuses where the fixture lacks it, 18 and 22), SIGPUSHONLY (the
word refuses a non-push unlocking script the fixture's flags allow, 1, 1, 16, 16) and MINIMALDATA
(3, standard post-Chronicle).

Digests: 1,000 vectors, both columns equal on all; 254 dispatched to BIP143, 746 to the original
digest. Every hash type is a 32-bit value above 255, so no signature under any word carries one: 0
reachable per word, counted.

Assembly: the four same-era words and the two mixed-era words equal the node's (`0x3D462F`,
`0x3D47FF` post-Chronicle).

## RED

No behaviour changed; the RED is a plant on a scratch copy of the tree, each reverted:

- the standard word without MINIMALDATA (`flags.rs`' standard-only set): the assembly test and the
  census RED;
- the interpreter's CLEANSTACK gate off: the census RED (89 agree, one unattributed under the
  post-Genesis standard word);
- the digest dispatch reading FORKID without CHRONICLE: the digest test RED.

## CI

The `checks` job's `vectors` gate checks out the nine files the census reads from
`bitcoin-sv/bitcoin-sv` at `6504a3a` (v1.2.3), a shallow sparse checkout beside the ts-stack corpus,
sets `BSV_NODE_DIR`, asserts the checkout and runs the file by name. A `BSV_NODE_DIR` naming no
checkout fails, and the two fixture files are held to their SHA-256 at v1.2.3; only an unset
`BSV_NODE_DIR` with no checkout at the default path SKIPs.

## The fold

The reads' mends: the checkout and its digests, the unreachable reasons pinned, the node's
push-only gate read with its GENESIS conjunct (no count moved), a bare `-` read as `OP_0` as the
node's `ParseScript` reads it, the CLEANSTACK citation corrected to `script_tests.cpp:281-282`,
and a reverse check of the flag names, which found the name table read one entry of 20 (every
entry after the earliest opens with a comma); it reads all 20 now, and the counts are pinned.

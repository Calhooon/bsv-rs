# Rules

1. Every target `fuzz/Cargo.toml` builds is in the nightly's fuzz matrix and has a checked-in
   seed corpus (`tests/arch_fuzz_targets_dispatched.rs`).
2. The shipped path is fuzzed as it ships: a target builds `--features shipped`, which turns
   nothing on, save the targets of `a8-read-in-place`, built under the fuzz crate's `a8`
   feature alone, the matrix naming each with its feature
   (`tests/arch_fuzz_targets_dispatched.rs`); the interpreter's targets so run a script
   given as bytes read in place, as every build does.
3. The checked-in corpus is what `fuzz/corpus-gen/` writes, byte for byte on a rerun: a seed
   the generator writes is committed by rerunning it, and a seed added by hand or merged from a
   night is added to `KEPT` and `COUNTS` in the same commit
   (`tests/fuzz_corpus_regenerates_802.rs`).
4. A target is hermetic and deterministic: no socket, thread or task, sleep or clock of its own
   (save the rows the test lists, a list that only shrinks) and no runtime built for each
   input; a reader behind a socket that a new target needs is reached from memory, through a
   door under `internal-test-doors` if the library has none
   (`tests/arch_fuzz_targets_hermetic_1215.rs`).
5. A failure's input never leaves the runner: a failure is reported by its target, its kind,
   its input's SHA-256 and its length (`tests/arch_fuzz_no_published_input.rs`).

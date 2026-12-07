### CI: the nightly's fuzz job builds every target from source, with no saved cache (#1342)

- **What changed.** The `fuzz` job of `.github/workflows/nightly.yml` no longer restores or saves a build cache: each target is built from source on every run. The job checks out the commit its dispatch names and may write issues, and code scanning's cache-poisoning query flagged its cache step; the job needs no saved state between runs, so the step is removed rather than dismissed. The targets, sanitizers, features, budget and crash handling are as before.
- **Pinned by.** `tests/arch_fuzz_targets_dispatched.rs`: `the_fuzz_job_builds_from_source_without_a_saved_cache` holds that no step of the job uses a cache action or asks an action for a cache, and `a_cache_step_in_the_fuzz_job_is_refused` plants four cache steps in the job and sees each refused.
- **Migration.** None: no file under `src/` changes. Parity: none, no wire form, verdict, derivation or error text moves.

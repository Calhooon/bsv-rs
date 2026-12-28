### Removed: six structure tests whose ground another check holds (#1890)

- Six of the tests that read the source tree (`tests/arch_*.rs`) are gone: a denied lint, the public surface's text or a behaviour test holds what each guarded. The one assertion nothing else held, that every pull request runs the public surface's check, is now in `tests/arch_ci_runs_every_test.rs`. No file of the library changes, and no answer.

Migration: none.

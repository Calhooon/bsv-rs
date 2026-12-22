# Rules

1. A change made for speed states in its pull request the rows it claims, A against B by the
   counts of `.github/workflows/speed-stage1.yml` on hosted runners, and that run's verdict; a
   timing on the quiet host is a confirmation, never a gate.
2. A row of the A/B gate fails only over +5% and over 50 ns in both attempts; a row that does
   not resolve is `UNRESOLVED`, never a pass, and the `A/B every row resolved` job is skipped,
   never green (`tools/bench-compare/tests/ab.rs`).
3. A bench that names a feature-gated module carries `required-features` in `Cargo.toml`; no
   test: a build without the feature fails.

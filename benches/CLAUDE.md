# Rules

1. A change made for speed is entered in `docs/SPEED-LOOP.md`: the rows it claims, A against B
   by the counts of `.github/workflows/speed-stage1.yml` on hosted runners, and its verdict; a
   timing on the quiet host is a confirmation, never a gate
   (`tests/arch_speed_loop_record_1183.rs`).
2. A row of the A/B gate fails only over +5% and over 50 ns in both attempts; a row that does
   not resolve is `UNRESOLVED`, never a pass, and the `A/B every row resolved` job is skipped,
   never green (`tools/bench-compare/tests/ab.rs`, `tests/arch_bench_ab_1107.rs`).
3. A bench that names a feature-gated module carries `required-features` in `Cargo.toml`
   (`tests/arch_feature_gated_targets.rs`).

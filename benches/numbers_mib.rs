//! The number rows of #514 at 1 MiB: the product, the square and the quotient, each through
//! `num-bigint` called directly (`oracle`) and through `BigNumber` (`engine`), so one run holds
//! both. A measurement: no row claims a speed (docs/SPEED-LOOP.md).
//! The six rows carry the groups of `numbers.rs` (`numbers/mul`, `numbers/sqr`,
//! `numbers/divrem`) and stand beside that bench's rows at 4 KiB and 64 KiB; they are a target
//! of their own for what they cost under the hosted counts, which read this target on a whole
//! run and on a change to the files of `BigNumber` and its engine alone (benches/README.md,
//! "Which benches reach which modules"). Ten samples a row, set in the group (a group's setting
//! takes precedence over the command line's): one such division is near a second.
//! The operands are built from fixed seeds outside every timed closure
//! (`support/number_operands.rs`); every result is black-boxed. Each row builds its own
//! operands inside its own closure, so a row run alone follows no other row's setup (as
//! `numbers.rs` says).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use criterion::measurement::WallTime;
use criterion::{
    black_box, criterion_group, criterion_main, BenchmarkGroup, BenchmarkId, Criterion,
    SamplingMode,
};

#[path = "support/number_operands.rs"]
mod number_operands;
use number_operands::{engine, oracle, SEEDS};

/// The operand size of every row: 1 MiB.
const MIB: usize = 1 << 20;
/// The samples of every row.
const MIB_SAMPLES: usize = 10;

/// A flat-sampled group of [`MIB_SAMPLES`] samples a row.
fn flat<'a>(c: &'a mut Criterion, name: &str) -> BenchmarkGroup<'a, WallTime> {
    let mut group = c.benchmark_group(name);
    group.sample_size(MIB_SAMPLES);
    group.sampling_mode(SamplingMode::Flat);
    group
}

/// `a * b`, 1 MiB by 1 MiB; `a * a` of two equal operands held apart, as `OP_DUP OP_MUL`
/// leaves them; the quotient of 2 MiB by 1 MiB: each through `num-bigint` and through
/// `BigNumber`.
fn pairs(c: &mut Criterion) {
    let n = MIB;

    let mut group = flat(c, "numbers/mul");
    group.bench_function(BenchmarkId::new("oracle", n), |bench| {
        let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[1], n));
        bench.iter(|| black_box(black_box(&a) * black_box(&b)));
    });
    group.bench_function(BenchmarkId::new("engine", n), |bench| {
        let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[1], n));
        bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
    });
    group.finish();

    let mut group = flat(c, "numbers/sqr");
    group.bench_function(BenchmarkId::new("oracle", n), |bench| {
        let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[0], n));
        bench.iter(|| black_box(black_box(&a) * black_box(&b)));
    });
    group.bench_function(BenchmarkId::new("engine", n), |bench| {
        let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[0], n));
        bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
    });
    group.finish();

    let mut group = flat(c, "numbers/divrem");
    group.bench_function(BenchmarkId::new("oracle", n), |bench| {
        let (a, b) = (oracle(SEEDS[0], 2 * n), oracle(SEEDS[1], n));
        bench.iter(|| black_box(black_box(&a) / black_box(&b)));
    });
    group.bench_function(BenchmarkId::new("engine", n), |bench| {
        let (a, b) = (engine(SEEDS[0], 2 * n), engine(SEEDS[1], n));
        bench.iter(|| black_box(black_box(&a).div(black_box(&b))));
    });
    group.finish();
}

criterion_group!(benches, pairs);
criterion_main!(benches);

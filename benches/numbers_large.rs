//! The number rows of #514 at the sizes of #378: multiplication, division and the truncated
//! remainder of operands of 1 to 16 MiB, each through `num-bigint` called directly (`oracle`)
//! and through `BigNumber` (`engine`) in one run, and one `OP_MUL` of two 16 MiB operands
//! through `Spend` (`op_mul_step`). A measurement: no row claims a speed (docs/SPEED-LOOP.md).
//! Ten samples a row, one iteration each, set in the group (a group's setting takes precedence
//! over the command line's). A hosted runner skips this bench (`--skip numbers_large`,
//! benches/README.md).
//! The operands are built from fixed seeds outside every timed closure
//! (`support/number_operands.rs`); every result is black-boxed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use bsv_rs::script::op::{OP_1, OP_DROP, OP_DUP, OP_INVERT, OP_MUL, OP_NUM2BIN};
use bsv_rs::script::{LockingScript, Script, Spend, SpendParams, UnlockingScript};
use criterion::{
    black_box, criterion_group, criterion_main, BatchSize, BenchmarkGroup, BenchmarkId, Criterion,
    SamplingMode,
};

#[path = "support/number_operands.rs"]
mod number_operands;
use number_operands::{engine, oracle, SEEDS};

/// The samples of every row of this bench.
const SAMPLES: usize = 10;
const MIB: usize = 1 << 20;
/// The multiplication's operand sizes: 1, 4 and 16 MiB.
const MUL: [usize; 3] = [MIB, 4 * MIB, 16 * MIB];
/// The division's divisor sizes (the dividend twice as long): 1, 4 and 8 MiB.
const DIVREM: [usize; 3] = [MIB, 4 * MIB, 8 * MIB];
/// The remainder's divisor sizes (the dividend twice as long): 1 and 8 MiB.
const MOD: [usize; 2] = [MIB, 8 * MIB];
/// The operand of `op_mul_step`: 16 MiB.
const STEP: usize = 16 * MIB;

fn group<'a>(
    c: &'a mut Criterion,
    name: &str,
) -> BenchmarkGroup<'a, criterion::measurement::WallTime> {
    let mut group = c.benchmark_group(name);
    group.sample_size(SAMPLES);
    group.sampling_mode(SamplingMode::Flat);
    group
}

fn mul(c: &mut Criterion) {
    let mut group = group(c, "numbers_large/mul");
    for n in MUL {
        let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[1], n));
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            bench.iter(|| black_box(black_box(&a) * black_box(&b)));
        });
        drop((a, b));
        let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[1], n));
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
        });
    }
    group.finish();
}

fn divrem(c: &mut Criterion) {
    let mut group = group(c, "numbers_large/divrem");
    for n in DIVREM {
        let (a, b) = (oracle(SEEDS[0], 2 * n), oracle(SEEDS[1], n));
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            bench.iter(|| black_box(black_box(&a) / black_box(&b)));
        });
        drop((a, b));
        let (a, b) = (engine(SEEDS[0], 2 * n), engine(SEEDS[1], n));
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            bench.iter(|| black_box(black_box(&a).div(black_box(&b))));
        });
    }
    group.finish();
}

fn remainder(c: &mut Criterion) {
    let mut group = group(c, "numbers_large/mod");
    for n in MOD {
        let (a, b) = (oracle(SEEDS[0], 2 * n), oracle(SEEDS[1], n));
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            bench.iter(|| black_box(black_box(&a) % black_box(&b)));
        });
        drop((a, b));
        let (a, b) = (engine(SEEDS[0], 2 * n), engine(SEEDS[1], n));
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            bench.iter(|| black_box(black_box(&a).mod_floor(black_box(&b))));
        });
    }
    group.finish();
}

/// #378's witness: `OP_1 <16777216> OP_NUM2BIN OP_INVERT OP_DUP OP_MUL OP_DROP OP_1`, one
/// `Spend::validate` in the default mode at version 2 with no memory limit; the `Spend` is
/// built outside the timing.
fn op_mul_step(c: &mut Criterion) {
    let mut lock = Script::new();
    lock.write_opcode(OP_1)
        .write_bin(&u32::try_from(STEP).unwrap().to_le_bytes())
        .write_opcode(OP_NUM2BIN)
        .write_opcode(OP_INVERT)
        .write_opcode(OP_DUP)
        .write_opcode(OP_MUL)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    let lock = LockingScript::from_script(lock);
    let spend = || {
        Spend::new(SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 1000,
            locking_script: lock.clone(),
            transaction_version: 2,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: UnlockingScript::new(),
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        })
    };
    let mut group = group(c, "numbers_large/op_mul_step");
    group.bench_function(BenchmarkId::from_parameter(STEP), |bench| {
        bench.iter_batched(
            spend,
            |mut spend| black_box(spend.validate().ok()),
            BatchSize::LargeInput,
        );
    });
    group.finish();
}

criterion_group!(benches, mul, divrem, remainder, op_mul_step);
criterion_main!(benches);

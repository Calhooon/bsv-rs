//! The number rows of #514, small and medium sizes: what one script number operation costs from
//! its operands' bytes to its result's (`ScriptNum` and `BigNumber`), a loop of opcodes through
//! `Spend`, and the larger operations
//! side by side through `num-bigint` called directly (`oracle`) and through `BigNumber`
//! (`engine`), so one run holds both. A measurement: no row claims a speed (docs/SPEED-LOOP.md).
//! The sum, the product, the square and the quotient are read at 32 to 512 bytes, the sizes
//! most numbers a wallet or a script meets, between the small rows and 1 KiB.
//! The product, the square and the quotient are also read at 4 KiB and 64 KiB, two of the three
//! sizes the hosted counts judge a number engine on; the third, 1 MiB, is the same three groups'
//! rows in `numbers_mib.rs`, a target of its own (benches/README.md, "The number rows").
//! The operands are built from fixed seeds outside every timed closure
//! (`support/number_operands.rs`); every result is black-boxed. Each row builds its own
//! operands and scripts, and runs the rest of its setup, inside its own closure, so a row run alone
//! (as the hosted counts run each) follows no other row's setup: an `oracle` row's count is then
//! the same whichever engine `BigNumber` stands on, where the allocator's state left by the
//! engine rows' operands had moved it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use bsv_rs::primitives::BigNumber;
use bsv_rs::script::op::{OP_1, OP_2DROP, OP_2DUP, OP_ADD, OP_DIV, OP_DROP, OP_MUL};
use bsv_rs::script::{LockingScript, Script, ScriptNum, Spend, SpendParams, UnlockingScript};
use criterion::measurement::WallTime;
use criterion::{
    black_box, criterion_group, criterion_main, BatchSize, BenchmarkGroup, BenchmarkId, Criterion,
    SamplingMode,
};

#[path = "support/number_operands.rs"]
mod number_operands;
use number_operands::{engine, little_endian, oracle, SEEDS};

/// The script number sizes of the small rows: four and eight bytes (an `int64`'s room), nine
/// (one past it) and sixteen.
const SMALL: [usize; 4] = [4, 8, 9, 16];
/// The operand sizes of the opcode loop.
const LOOP: [usize; 2] = [8, 9];
/// How many times the loop runs its opcode.
const LOOP_STEPS: usize = 1_000;
/// The short sizes of the oracle and engine pairs, between the small rows' 16 bytes and
/// 1 KiB: 32, 64, 128, 256 and 512 bytes.
const SHORT: [usize; 5] = [32, 64, 128, 256, 512];
/// The medium sizes of the oracle and engine pairs: 1 KiB, 16 KiB, 256 KiB.
const MEDIUM: [usize; 3] = [1024, 16_384, 262_144];
/// The sizes the hosted counts read beside them: 4 KiB and 64 KiB, one each side of a
/// transform multiply's crossover as the large form's design reads it
/// (docs/a8/design-514-large-form.md, section 3.6). The rows at 1 MiB are `numbers_mib.rs`'s.
const COUNTED: [usize; 2] = [4096, 65_536];

/// The sizes of the product's and the quotient's rows, ascending: [`SHORT`], [`MEDIUM`] and
/// [`COUNTED`].
fn pair_sizes() -> Vec<usize> {
    let mut sizes = [&SHORT[..], &MEDIUM[..], &COUNTED[..]].concat();
    sizes.sort_unstable();
    sizes
}

/// A flat-sampled group, each row of the command line's sample count.
fn flat<'a>(c: &'a mut Criterion, name: &str) -> BenchmarkGroup<'a, WallTime> {
    let mut group = c.benchmark_group(name);
    group.sampling_mode(SamplingMode::Flat);
    group
}

/// One operation of the small rows, on two operands.
type Op = fn(&BigNumber, &BigNumber) -> BigNumber;

/// `ScriptNum::from_bytes` of both operands, the operation, `ScriptNum::to_bytes` of the result.
fn small(c: &mut Criterion) {
    let mut group = c.benchmark_group("numbers/small");
    let ops: [(&str, Op); 4] = [
        ("add", |a, b| a.add(b)),
        ("mul", |a, b| a.mul(b)),
        ("div", |a, b| a.div(b)),
        ("numequal", |a, b| BigNumber::from_i64(i64::from(a == b))),
    ];
    for (name, op) in ops {
        for n in SMALL {
            group.bench_function(BenchmarkId::new(name, n), |bench| {
                let a = little_endian(SEEDS[0], n);
                let b = little_endian(SEEDS[1], n);
                bench.iter(|| {
                    let x = ScriptNum::from_bytes(black_box(&a), true).unwrap();
                    let y = ScriptNum::from_bytes(black_box(&b), true).unwrap();
                    black_box(ScriptNum::to_bytes(&op(&x, &y)))
                });
            });
        }
    }
    group.finish();
}

/// `<a> <b>` then `OP_2DUP <op> OP_DROP` `LOOP_STEPS` times then `OP_2DROP OP_1`, one
/// `Spend::validate` in the default mode at version 2; the scripts and the `Spend` are built
/// in the row's own closure, outside the timing.
fn spend_loop(c: &mut Criterion) {
    let mut group = c.benchmark_group("numbers/spend_loop");
    for (name, op) in [("OP_ADD", OP_ADD), ("OP_MUL", OP_MUL), ("OP_DIV", OP_DIV)] {
        for n in LOOP {
            group.bench_function(BenchmarkId::new(name, n), |bench| {
                let mut unlock = Script::new();
                unlock
                    .write_bin(&little_endian(SEEDS[0], n))
                    .write_bin(&little_endian(SEEDS[1], n));
                let mut lock = Script::new();
                for _ in 0..LOOP_STEPS {
                    lock.write_opcode(OP_2DUP)
                        .write_opcode(op)
                        .write_opcode(OP_DROP);
                }
                lock.write_opcode(OP_2DROP).write_opcode(OP_1);
                let lock = LockingScript::from_script(lock);
                let unlock = UnlockingScript::from_script(unlock);
                let mut check = spend(&lock, &unlock, None);
                assert_eq!(check.validate().ok(), Some(true), "{name}/{n} validates");
                bench.iter_batched(
                    || spend(&lock, &unlock, None),
                    |mut spend| black_box(spend.validate().ok()),
                    BatchSize::SmallInput,
                );
            });
        }
    }
    group.finish();
}

/// A default-mode `Spend` of one input at version 2 over the two scripts.
fn spend(lock: &LockingScript, unlock: &UnlockingScript, memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: lock.clone(),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlock.clone(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    })
}

/// `a + b`, `n` by `n` bytes at the short sizes, through `num-bigint` and through `BigNumber`.
fn sums(c: &mut Criterion) {
    let mut group = flat(c, "numbers/add");
    for n in SHORT {
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a) + black_box(&b)));
        });
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a).add(black_box(&b))));
        });
    }
    group.finish();
}

/// `a * b`, `n` by `n` bytes; `a * a` of two equal operands held apart, as `OP_DUP OP_MUL`
/// leaves them, at the short sizes and the counted ones; the quotient of `2n` by `n` bytes;
/// the truncated remainder (the `OP_MOD` rule) of `2n` by 16 KiB: each through `num-bigint`
/// and through `BigNumber`.
fn pairs(c: &mut Criterion) {
    let mut group = flat(c, "numbers/mul");
    for n in pair_sizes() {
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a) * black_box(&b)));
        });
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
        });
    }
    group.finish();

    let mut group = flat(c, "numbers/sqr");
    for n in SHORT.into_iter().chain(COUNTED) {
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[0], n));
            bench.iter(|| black_box(black_box(&a) * black_box(&b)));
        });
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[0], n));
            bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
        });
    }
    group.finish();

    let mut group = flat(c, "numbers/divrem");
    for n in pair_sizes() {
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            let (a, b) = (oracle(SEEDS[0], 2 * n), oracle(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a) / black_box(&b)));
        });
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            let (a, b) = (engine(SEEDS[0], 2 * n), engine(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a).div(black_box(&b))));
        });
    }
    group.finish();

    let mut group = flat(c, "numbers/mod");
    let n = 16_384;
    group.bench_function(BenchmarkId::new("oracle", n), |bench| {
        let (a, b) = (oracle(SEEDS[0], 2 * n), oracle(SEEDS[1], n));
        bench.iter(|| black_box(black_box(&a) % black_box(&b)));
    });
    group.bench_function(BenchmarkId::new("engine", n), |bench| {
        let (a, b) = (engine(SEEDS[0], 2 * n), engine(SEEDS[1], n));
        bench.iter(|| black_box(black_box(&a).mod_floor(black_box(&b))));
    });
    group.finish();
}

criterion_group!(benches, small, spend_loop, sums, pairs);
criterion_main!(benches);

//! Two payment shapes read as a payment check reads them (#1183): the
//! streaming reader over the received bytes in the default mode, every
//! unproven input's script run against the output it spends, a per-input work
//! limit of `WORK_LIMIT` units and a stack memory budget of `MEMORY_LIMIT`
//! bytes per stack (both, and the reading `check`, defined once in
//! `support/payment_fixture.rs`, which the fixtures' test reads too), the roots answered by a chain tracker of the bench's own that
//! carries exactly the fixture's roots.
//!
//! - `beef_payment/common`: a payment-sized Atomic BEEF (two proven parents,
//!   one unproven subject with a payment and a change output).
//! - `beef_payment/large`: a large payment held under a 600 KiB bound (proven funding,
//!   then layers of unproven pay-to-public-key-hash transactions, thousands of
//!   inputs run); its sizes are the ones `tests/bench_payment_fixtures.rs`
//!   holds.
//!
//! The fixtures are built at set-up by this crate's own writers from fixed keys
//! and a fixed seed (`support/payment_fixture.rs`); building them is outside
//! the timed routine, and each is read once and asserted valid before it is
//! timed. The rows carry no speed claim: they are counted, instructions and
//! heap, on every release by `speed-stage1.yml`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

#[path = "support/payment_fixture.rs"]
mod payment_fixture;
use payment_fixture::{check, common_payment, large_payment, Payment, Roots};

fn row(c: &mut Criterion, name: &str, payment: &Payment) {
    let roots = Roots(payment.roots.clone());
    let verdict = check(&payment.bytes, &roots);
    assert!(verdict.is_valid(), "{name}: the fixture reads {verdict:?}");
    println!(
        "BSV_BENCH_FIXTURE beef_payment/{name} bytes={} proven={} unproven={} inputs_run={}",
        payment.bytes.len(),
        payment.proven,
        payment.unproven,
        payment.inputs_run
    );
    let mut group = c.benchmark_group("beef_payment");
    group.throughput(Throughput::Bytes(payment.bytes.len() as u64));
    group.bench_function(name, |b| {
        b.iter(|| black_box(check(black_box(&payment.bytes), &roots)));
    });
    group.finish();
}

fn bench(c: &mut Criterion) {
    row(c, "common", &common_payment());
    row(c, "large", &large_payment());
}

criterion_group!(benches, bench);
criterion_main!(benches);

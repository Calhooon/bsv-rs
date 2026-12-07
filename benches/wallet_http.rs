//! 1,000 `getHeight` calls through `HttpWalletJson` against a local stub
//! (#94): the connection pool's effect, as time and as connections opened.
//!
//! Three rows, each one batch of 1,000 calls made one after another:
//! one substrate for the batch; a substrate built by `new` for each call
//! (they share their runtime's one pooled client); and the same against a stub that
//! closes after every answer, a connection a call, which is what the calls
//! cost with no pool. The stub binds an ephemeral loopback port and counts
//! the connections it accepts; each row prints its count over its batches.
//!
//! Outside `tools/bench-compare`'s inventory and `benches/baseline.json`
//! (the comparison measures under `--features wallet`; this needs `http`).
//! It claims no speed: its rows time a loopback socket, and the connection
//! count is held by `tests/wallet_http_pool_94.rs` (`benches/README.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // benchmark setup
#![allow(missing_docs)] // Criterion entry point

use std::time::Duration;

use bsv_rs::wallet::substrates::HttpWalletJson;
use criterion::{criterion_group, criterion_main, Criterion, SamplingMode};

#[path = "../tests/support/wallet_stub_94.rs"]
mod wallet_stub;
use wallet_stub::{WalletStub, HEIGHT};

const CALLS: usize = 1_000;

fn substrate(url: &str) -> HttpWalletJson {
    HttpWalletJson::new(Some("bench.example.com".into()), Some(url.to_string()))
        .expect("the substrate is configured")
}

async fn one_substrate(url: &str) {
    let json = substrate(url);
    for _ in 0..CALLS {
        assert_eq!(json.get_height(None).await.expect("the height"), HEIGHT);
    }
}

async fn substrate_per_call(url: &str) {
    for _ in 0..CALLS {
        let height = substrate(url).get_height(None).await;
        assert_eq!(height.expect("the height"), HEIGHT);
    }
}

fn bench(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut group = c.benchmark_group("wallet_http");
    // A batch is tens of milliseconds and the closing row opens 1,000
    // connections a batch: few samples, one batch each.
    group
        .sample_size(10)
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2));

    let rows: [(&str, WalletStub, bool); 3] = [
        ("1000_calls/one_substrate", WalletStub::height(), false),
        ("1000_calls/substrate_per_call", WalletStub::height(), true),
        (
            "1000_calls/connection_per_call",
            WalletStub::height_closing(),
            true,
        ),
    ];
    for (name, stub, per_call) in rows {
        let mut batches = 0usize;
        group.bench_function(name, |b| {
            b.iter(|| {
                batches += 1;
                if per_call {
                    runtime.block_on(substrate_per_call(&stub.url));
                } else {
                    runtime.block_on(one_substrate(&stub.url));
                }
            });
        });
        let opened = stub.connections();
        eprintln!(
            "wallet_http/{name}: {opened} connection(s) over {batches} batch(es) of {CALLS} calls"
        );
    }
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);

//! A windowed chain tracker answering roots its header window holds (#93).
//!
//! The window holds 10,000 linked headers, each with its own merkle root, at
//! `min_depth` 0; the tracker it reads wraps one that fails every question, so
//! a row that finishes asked no network. One iteration asks the 10,000 held
//! roots, each as display hex, through `ChainTracker::is_valid_root_for_height`
//! inside one future driven by a current-thread runtime.
//!
//! The fixture is built at set-up by this crate's own types, outside the timed
//! routine, and every answer asserted `true` once before it is timed. The row
//! carries no speed claim: it is counted, instructions and heap, by
//! `speed-stage1.yml`, outside `tools/bench-compare`'s inventory.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use std::sync::Arc;

use async_trait::async_trait;
use bsv_rs::block::BlockHeader;
use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::{ChainTracker, ChainTrackerError, HeaderWindow, WindowedChainTracker};
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

const HEADERS: u32 = 10_000;
const BASE: u32 = 800_000;

/// A tracker that has no network: every question fails.
struct NoNetwork;

#[async_trait]
impl ChainTracker for NoNetwork {
    async fn is_valid_root_for_height(
        &self,
        _root: &str,
        _height: u32,
    ) -> Result<bool, ChainTrackerError> {
        Err(ChainTrackerError::NetworkError("no network".into()))
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        Err(ChainTrackerError::NetworkError("no network".into()))
    }
}

/// Asks every `(root, height)`; `true` when the tracker confirmed each.
async fn ask_all(tracker: &dyn ChainTracker, roots: &[(String, u32)]) -> bool {
    let mut all = true;
    for (root, height) in roots {
        all &= tracker
            .is_valid_root_for_height(root, *height)
            .await
            .unwrap_or(false);
    }
    all
}

fn bench(c: &mut Criterion) {
    let window = Arc::new(HeaderWindow::new(HEADERS as usize, 0));
    let mut roots = Vec::with_capacity(HEADERS as usize);
    let mut prev = [0u8; 32];
    for i in 0..HEADERS {
        let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
        header.prev_hash = prev;
        header.merkle_root = sha256d(&i.to_le_bytes());
        window.insert(BASE + i, header).unwrap();
        roots.push((header.merkle_root_hex(), BASE + i));
        prev = header.hash();
    }
    let tracker = WindowedChainTracker::new(NoNetwork, Arc::clone(&window));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    assert!(
        runtime.block_on(ask_all(&tracker, &roots)),
        "every held root confirms"
    );
    // This observation is not a conformance assertion or part of the timing.
    println!("BSV_BENCH_FIXTURE chain_tracker headers={HEADERS} window={window:?}");

    let mut group = c.benchmark_group("chain_tracker");
    group.sample_size(10);
    group.throughput(Throughput::Elements(u64::from(HEADERS)));
    group.bench_function("window_hit_10000", |b| {
        b.iter(|| black_box(runtime.block_on(ask_all(&tracker, black_box(&roots)))));
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);

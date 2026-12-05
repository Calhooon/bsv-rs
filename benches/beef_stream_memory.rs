//! The streaming BEEF reader's memory line, by an allocator's count (#91).
//!
//! Three families of BEEF, each at 1, 10 and 100 MB (decimal), written by this
//! crate's own writer to a file outside the checkout and read back through a
//! 64 KiB buffer:
//!
//! - `count`: links of about 1 KB, so the element count grows with the size.
//!   What grows is the index, one entry an element. Read `structure` (no
//!   script run) and `scripts`.
//! - `bytes`: 1,000 transactions at every size, the unlocking push grown, so
//!   the bytes grow and the element count does not. Read `structure` and
//!   `scripts`.
//! - `outputs`: 1,000 transactions at every size, the bytes in an output that
//!   nothing spends. Read in one pass (`scripts`) and in two (`two_pass`).
//!
//! Each row is the peak of the heap bytes live at once during one reading,
//! from before the source is opened to the verdict: the source's buffer, the
//! reader's chunk, the element in hand, the index. The count is dhat's (the
//! crate forbids `unsafe`, so it has no allocator of its own); it repeats to
//! the byte, where a sampled resident set does not. A row is printed as
//! `BSV_BENCH_MEMORY {json}`; `tools/bench-compare` keeps the rows in
//! `run.json` and judges them (`benches/README.md`, "The memory line").
//!
//! Nothing here is timed: under a profiling allocator a clock reads the
//! profiler. The timed rows are `beef_stream`'s.
//!
//! `BSV_BEEF_PLANT=hold` plants a source that keeps a copy of every byte it
//! has handed out, as a reader that buffered the body whole would. Its rows
//! are not flat and the comparison tool refuses them; the tool's own tests
//! hold a recording of them. Off by default.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use bsv_rs::transaction::{verify_stream_two_pass, Progress, StreamVerifier, Verdict};

#[path = "support/beef_fixture.rs"]
mod fixture;
use fixture::{build_fixture, fixtures_dir, Family, Fixture, HEIGHT};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The sizes of every family.
const SIZES: [usize; 3] = [1_000_000, 10_000_000, 100_000_000];

/// The modes a family's rows are read in.
fn modes(family: Family) -> [&'static str; 2] {
    match family {
        Family::Count | Family::Bytes => ["structure", "scripts"],
        Family::Outputs => ["scripts", "two_pass"],
    }
}

/// The plant (`BSV_BEEF_PLANT=hold`): a source that keeps a copy of every
/// byte it has handed out. Without the plant it holds nothing.
struct Source<R> {
    inner: R,
    held: Option<Vec<u8>>,
}

impl<R: Read> Read for Source<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Some(held) = self.held.as_mut() {
            held.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }
}

impl<R: Seek> Seek for Source<R> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

/// One reading of the fixture at `path` in `mode`: its verdict and, where the
/// reader lends its index, the index's entries.
fn read(path: &Path, root: [u8; 32], mode: &str, planted: bool) -> (Verdict, Option<u64>) {
    let headers = HashMap::from([(HEIGHT, root)]);
    let source = Source {
        inner: BufReader::with_capacity(64 * 1024, File::open(path).expect("fixture")),
        held: planted.then(Vec::new),
    };
    if mode == "two_pass" {
        let verdict = verify_stream_two_pass(source, &headers, None).expect("read fixture");
        return (verdict, None);
    }
    let mut reader = if mode == "scripts" {
        StreamVerifier::new(source, headers, None)
    } else {
        StreamVerifier::structure_only(source, headers, None)
    };
    loop {
        if let Progress::Verdict(verdict) = reader.step().expect("read fixture") {
            return (verdict, Some(reader.index().entries()));
        }
    }
}

/// Reads the fixture once under a profile of its own and prints the row.
fn row(family: Family, path: &Path, fixture: &Fixture, mode: &str, planted: bool) {
    let bytes = std::fs::metadata(path).expect("fixture length").len();
    // The profile opens empty: a block allocated before it (the fixture's
    // writer, this function's arguments) is not counted, live or freed.
    let profiler = dhat::Profiler::builder().testing().build();
    let (verdict, entries) = read(path, fixture.root, mode, planted);
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    println!(
        "BSV_BENCH_MEMORY {}",
        serde_json::json!({
            "family": family.name(),
            "bytes": bytes,
            "mode": mode,
            "transactions": fixture.transactions,
            "largest_element_bytes": fixture.largest_element,
            "peak_alloc_bytes": peak,
            "entries": entries,
            "verdict": format!("{verdict:?}").split('{').next().unwrap_or("unknown").trim(),
        })
    );
}

fn main() {
    // `cargo bench` hands every bench `--bench` and Criterion's arguments. Without
    // `--bench` (`cargo test --benches`) the smallest size alone is read, as a smoke.
    let whole = std::env::args().any(|arg| arg == "--bench");
    let planted = std::env::var("BSV_BEEF_PLANT").is_ok_and(|plant| plant == "hold");
    let dir = fixtures_dir();
    for family in Family::ALL {
        for bytes in SIZES.into_iter().take(if whole { SIZES.len() } else { 1 }) {
            // A name of its own: `beef_stream` keeps its two timed fixtures.
            let path = dir.join(format!("{bytes}.{}.memory.beef", family.name()));
            let fixture = build_fixture(family, &path, bytes);
            for mode in modes(family) {
                row(family, &path, &fixture, mode, planted);
            }
            // A third of a gigabyte in all: each leaves the disk once read.
            std::fs::remove_file(&path).expect("remove fixture");
        }
    }
}

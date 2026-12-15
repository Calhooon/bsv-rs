//! `fuzz_beef_async_reader`'s seeds: the target's layout (byte 0 the mode,
//! byte 1 the chunk figure, byte 2 the further settings, then the BEEF) over
//! rows of
//! `tests/vectors/beef_of_any_size/`: a valid BEEF under each chunking, the
//! same BEEF cut at each element's end, a proven and an unproven txid-only
//! entry, Atomic frames with and without their subject named, refusals of the
//! frame, the roots and the graph, a spend under the two budgets, the
//! structure alone, the per-transaction work budget, the chain parameters, a
//! resume at each element of a BEEF, and the BEEF of no bytes.
use super::{root, Corpus};
use bsv_rs::transaction::beef_stream::{Hash32, HeadersFn};
use bsv_rs::transaction::{Progress, StreamVerifier, Timed};
use std::fs;
use std::path::Path;

/// The mode byte's bits (`fuzz_beef_async_reader.rs`).
const ONE_BYTE: u8 = 1;
const FIXED: u8 = 2;
const FROM_BYTES: u8 = 3;
const NO_ROOT: u8 = 1 << 2;
const EVEN_ROOTS: u8 = 2 << 2;
const EVEN_HEIGHTS: u8 = 3 << 2;
const TIP: u8 = 0x10;
const STRUCTURE: u8 = 0x20;
const BUDGETS: u8 = 0x40;
const SUBJECT: u8 = 0x80;
/// Byte 2's bits.
const TRANSACTION_WORK: u8 = 1;
const CHAIN: u8 = 2;
/// A resume after `k` steps, `k` from 1 to 63.
fn resume_at(k: usize) -> u8 {
    u8::try_from(k).unwrap() << 2
}

fn row(name: &str) -> Vec<u8> {
    fs::read(root().join(format!("tests/vectors/beef_of_any_size/{name}.bin"))).unwrap()
}

fn seed(mode: u8, figure: u8, beef: &[u8]) -> Vec<u8> {
    seed_with(mode, figure, 0, beef)
}

fn seed_with(mode: u8, figure: u8, extra: u8, beef: &[u8]) -> Vec<u8> {
    let mut out = vec![mode, figure, extra];
    out.extend_from_slice(beef);
    out
}

/// Where each element of `beef` ends: the position of the reader over a
/// `Read` after each step, under headers that carry every root.
fn element_ends(beef: &[u8]) -> Vec<usize> {
    let headers = HeadersFn(|_: u64, _: &Hash32| true);
    let mut reader = StreamVerifier::new(beef, headers, None);
    let mut ends = vec![usize::try_from(reader.cursor().offset()).unwrap()];
    while let Timed::Paused | Timed::Progress(Progress::Stepped) =
        reader.step_until(&mut || false).unwrap()
    {
        ends.push(usize::try_from(reader.cursor().offset()).unwrap());
    }
    ends.dedup();
    ends
}

/// The steps the reader over a `Read` takes on `beef` before its verdict,
/// under headers that carry every root.
fn steps(beef: &[u8]) -> usize {
    let headers = HeadersFn(|_: u64, _: &Hash32| true);
    let mut reader = StreamVerifier::new(beef, headers, None);
    let mut steps = 0;
    while let Timed::Paused | Timed::Progress(Progress::Stepped) =
        reader.step_until(&mut || false).unwrap()
    {
        steps += 1;
    }
    steps
}

pub(crate) fn beef_async_reader_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_beef_async_reader");
    let example = row("example");

    // A valid BEEF under each chunking, with and without a tip.
    seeds.add("valid-whole", &seed(0, 0, &example));
    seeds.add("valid-one-byte", &seed(ONE_BYTE, 0, &example));
    seeds.add("valid-chunks-of-7", &seed(FIXED, 6, &example));
    seeds.add("valid-chunks-of-256", &seed(FIXED, 255, &example));
    seeds.add("valid-sizes-from-bytes", &seed(FROM_BYTES, 0, &example));
    seeds.add("valid-tip-one-byte", &seed(TIP | ONE_BYTE, 0, &example));
    seeds.add(
        "valid-low-tip-chunks-of-135",
        &seed(TIP | FIXED, 0x86, &example),
    );

    // The same BEEF cut at each element's end (no bytes at all among them), and
    // one byte short of it.
    for (i, end) in element_ends(&example).into_iter().enumerate() {
        seeds.add(
            &format!("truncated-at-element-{i}"),
            &seed(FROM_BYTES, 0, &example[..end.min(example.len())]),
        );
        if let Some(short) = end.checked_sub(1) {
            seeds.add(
                &format!("truncated-inside-element-{i}"),
                &seed(ONE_BYTE, 0, &example[..short.min(example.len())]),
            );
        }
    }

    // A txid-only entry, proven and not.
    seeds.add("stub-proven", &seed(FROM_BYTES, 0, &row("stub_proven")));
    seeds.add(
        "stub-not-proven",
        &seed(ONE_BYTE, 0, &row("stub_not_proven")),
    );

    // Atomic frames: the subject the prefix names, named by the caller too,
    // and frames the atomic rule refuses.
    for name in [
        "example_atomic_payment",
        "example_atomic_parent",
        "small_chain_atomic",
        "lone_atomic",
        "wrong_subject",
        "unrelated",
        "side_without_subject",
    ] {
        let beef = row(name);
        seeds.add(&format!("atomic-{name}"), &seed(FIXED, 6, &beef));
        seeds.add(
            &format!("atomic-{name}-subject-named"),
            &seed(SUBJECT | FROM_BYTES, 0, &beef),
        );
    }

    // The roots: none carried, and the two rules that carry some.
    seeds.add("no-root", &seed(NO_ROOT | ONE_BYTE, 0, &example));
    seeds.add("even-roots", &seed(EVEN_ROOTS | FROM_BYTES, 0, &example));
    seeds.add("even-heights", &seed(EVEN_HEIGHTS | FIXED, 2, &example));
    seeds.add(
        "compound-even-roots",
        &seed(EVEN_ROOTS, 0, &row("compound")),
    );

    // Refusals of the frame, a BUMP and the graph.
    for name in [
        "bad_version",
        "bad_index",
        "not_in_bump",
        "compound_broken",
        "example_trailing",
        "huge_count",
        "lone_at_one",
        "lone_dup",
        "no_input",
        "no_output",
        "orphan",
        "proven_orphan",
        "height65",
    ] {
        seeds.add(&format!("refused-{name}"), &seed(FROM_BYTES, 0, &row(name)));
    }

    // Scripts under the two budgets, and the structure alone.
    for name in ["example", "small_chain", "stranger_payment"] {
        let beef = row(name);
        seeds.add(
            &format!("budgets-{name}"),
            &seed(BUDGETS | TIP | FIXED, 6, &beef),
        );
        seeds.add(
            &format!("structure-{name}"),
            &seed(STRUCTURE | ONE_BYTE, 0, &beef),
        );
    }
    seeds.add("small-chain-whole", &seed(0, 0, &row("small_chain")));
    seeds.add(
        "wide-sizes-from-bytes",
        &seed(FROM_BYTES, 0, &row("wide_2")),
    );

    // The per-transaction work budget, alone and beside the per-input one.
    for name in ["example", "small_chain"] {
        let beef = row(name);
        seeds.add(
            &format!("transaction-budget-{name}"),
            &seed_with(TIP | FIXED, 6, TRANSACTION_WORK, &beef),
        );
        seeds.add(
            &format!("transaction-budget-both-{name}"),
            &seed_with(BUDGETS | TIP | ONE_BYTE, 0, TRANSACTION_WORK, &beef),
        );
    }

    // Mainnet's chain parameters at the high tip, at the low one (before
    // Genesis) and with no tip.
    for name in ["example", "small_chain", "stranger_payment"] {
        let beef = row(name);
        seeds.add(
            &format!("chain-params-{name}"),
            &seed_with(TIP | FIXED, 6, CHAIN, &beef),
        );
    }
    seeds.add(
        "chain-params-low-tip",
        &seed_with(TIP | FIXED, 0x86, CHAIN, &row("small_chain")),
    );
    seeds.add(
        "chain-params-no-tip",
        &seed_with(FROM_BYTES, 0, CHAIN, &row("small_chain")),
    );

    // A resume from the cursor after each step of a reader over a `Read`.
    for k in 1..=steps(&example) {
        seeds.add(
            &format!("resume-at-step-{k}"),
            &seed_with(ONE_BYTE, 0, resume_at(k), &example),
        );
    }
    seeds.add(
        "resume-small-chain-every-setting",
        &seed_with(
            BUDGETS | TIP | FROM_BYTES,
            0,
            resume_at(2) | TRANSACTION_WORK | CHAIN,
            &row("small_chain"),
        ),
    );
    seeds.add(
        "resume-structure-wide",
        &seed_with(STRUCTURE | FIXED, 6, resume_at(2), &row("wide_2")),
    );

    // The BEEF of no bytes, whole and one byte a chunk (under sizes from its
    // bytes it is truncated-at-element-0).
    seeds.add("empty-whole", &seed(0, 0, &[]));
    seeds.add("empty-one-byte", &seed(ONE_BYTE, 0, &[]));

    seeds.report("fuzz_beef_async_reader");
}

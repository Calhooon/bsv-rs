//! The BEEF fixtures of `beef_stream` and `beef_stream_memory`: one BUMP and a
//! chain of transactions, written by this crate's own writer to a file outside
//! the checkout, exactly as many bytes as asked. Three families, by what
//! grows with the size (#91):
//!
//! - `count`: links of about 1 KB, so the element count grows.
//! - `bytes`: 1,000 transactions at every size, the unlocking push grown.
//! - `outputs`: 1,000 transactions at every size, the bytes in a second output
//!   that nothing spends.
#![allow(dead_code)] // each bench uses its own part of the module

use std::path::{Path, PathBuf};

use bsv_rs::primitives::sha256d;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

/// The height the one BUMP of a fixture proves its funding transaction at.
pub(crate) const HEIGHT: u64 = 800_000;
/// The transactions of a `bytes` or `outputs` fixture, at every size.
pub(crate) const FIXED_TRANSACTIONS: usize = 1_000;

/// What grows with a fixture's size.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Family {
    /// The count of 1 KB links.
    Count,
    /// The unlocking push of each of [`FIXED_TRANSACTIONS`] transactions.
    Bytes,
    /// An output nothing spends, in each of [`FIXED_TRANSACTIONS`] transactions.
    Outputs,
}

impl Family {
    pub(crate) const ALL: [Family; 3] = [Family::Count, Family::Bytes, Family::Outputs];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Family::Count => "count",
            Family::Bytes => "bytes",
            Family::Outputs => "outputs",
        }
    }

    fn transactions(self, bytes: usize) -> usize {
        match self {
            Family::Count => bytes / 1_000,
            Family::Bytes | Family::Outputs => FIXED_TRANSACTIONS,
        }
    }
}

/// The push of `payload` zero bytes by the smallest opcode that carries it.
fn push(payload: usize) -> Vec<u8> {
    let mut script = match payload {
        0..=75 => vec![payload as u8],
        76..=255 => vec![0x4c, payload as u8],
        256..=65_535 => {
            let mut header = vec![0x4d]; // OP_PUSHDATA2
            header.extend_from_slice(&(payload as u16).to_le_bytes());
            header
        }
        _ => {
            let mut header = vec![0x4e]; // OP_PUSHDATA4
            header.extend_from_slice(&(payload as u32).to_le_bytes());
            header
        }
    };
    let header = script.len();
    script.resize(header + payload, 0);
    script
}

/// One link: it spends output 0 of `previous`. `grown` is the size of what
/// the family grows: the unlocking push, or the script of a second output
/// that nothing spends.
fn transaction(family: Family, previous: String, grown: usize) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new(previous.parse().unwrap(), 0);
    // A push-only unlock; the lock consumes the padding, then leaves true.
    let unlock = push(if family == Family::Outputs { 1 } else { grown });
    input.unlocking_script = Some(UnlockingScript::from_binary(&unlock).expect("padding push"));
    tx.inputs_mut().push(input);
    tx.outputs_mut().push(TransactionOutput::new(
        1_000,
        LockingScript::from_binary(&[0x75, 0x51]).expect("OP_DROP OP_TRUE"),
    ));
    if family == Family::Outputs {
        // OP_FALSE OP_RETURN and padding: an output no input of the BEEF names.
        let mut data = vec![0x00, 0x6a];
        data.resize(grown, 0);
        tx.outputs_mut().push(TransactionOutput::new(
            0,
            LockingScript::from_binary(&data).expect("a data output"),
        ));
    }
    tx
}

/// The directory the fixtures are written to, outside the checkout.
pub(crate) fn fixtures_dir() -> PathBuf {
    let base = std::env::var_os("BSV_BENCH_ARTIFACT_DIR")
        .or_else(|| std::env::var_os("CARGO_TARGET_DIR"))
        .or_else(|| std::env::var_os("TMPDIR"))
        .expect("set BSV_BENCH_ARTIFACT_DIR, CARGO_TARGET_DIR or TMPDIR outside the checkout");
    let dir = PathBuf::from(base).join("beef-fixtures");
    std::fs::create_dir_all(&dir).expect("create fixture directory");
    dir
}

/// A fixture as written: the root its one BUMP computes, the count of its
/// transactions and the bytes of the largest of them.
pub(crate) struct Fixture {
    pub root: [u8; 32],
    pub transactions: usize,
    pub largest_element: usize,
}

/// Writes the fixture of `family` at `path`, `bytes` long to the byte.
pub(crate) fn build_fixture(family: Family, path: &Path, bytes: usize) -> Fixture {
    // One BUMP and a chain of transactions, all written by Beef. Neither
    // fixture construction nor a resident byte vector is timed.
    let count = family.transactions(bytes);
    // A link's bytes: with its format byte, `bytes / count` of the frame.
    let link = bytes / count - 1;
    let guess = link - link / 10;
    let sample = transaction(family, "aa".repeat(32), guess);
    let grown = link - sample.to_binary().len() + guess;
    let funding = transaction(family, "aa".repeat(32), grown);
    let mut largest_element = funding.to_binary().len();
    let root = sha256d(&funding.to_binary());
    let mut prev = funding.id();
    // Through the merge doors (#843b: pushes onto the public `bumps` and
    // `txs` until then), each entry appended in the chain's order.
    let mut beef = Beef::new();
    let index = beef.merge_bump(MerklePath::from_coinbase_txid(
        prev.parse().expect("a txid"),
        HEIGHT as u32,
    ));
    beef.merge_raw_tx(funding.to_binary(), Some(index))
        .expect("the bytes are one transaction");
    for _ in 1..count - 1 {
        let tx = transaction(family, prev, grown);
        prev = tx.id();
        let raw = tx.to_binary();
        largest_element = largest_element.max(raw.len());
        beef.merge_raw_tx(raw, None)
            .expect("the bytes are one transaction");
    }
    let tail = transaction(family, prev.clone(), grown);
    let sized = beef
        .merge_raw_tx(tail.to_binary(), None)
        .expect("the bytes are one transaction")
        .txid();
    let overhead = beef.to_binary().expect("the BEEF is writable").len() - bytes;
    // The tail again at the size that makes the frame `bytes` long.
    let tail = transaction(family, prev, grown - overhead);
    beef.retain_txs(|entry| entry.txid() != sized);
    beef.merge_raw_tx(tail.to_binary(), None)
        .expect("the bytes are one transaction");
    let encoded = beef.to_binary().expect("the BEEF is writable");
    assert_eq!(encoded.len(), bytes, "fixture byte count");
    std::fs::write(path, encoded).expect("write fixture");
    Fixture {
        root,
        transactions: count,
        largest_element,
    }
}

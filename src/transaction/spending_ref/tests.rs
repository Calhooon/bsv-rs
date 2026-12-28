//! The digests and the work of a transaction read in place against the owned cache's (#1851):
//! every hash type, over generated transactions of 1 to 20 inputs and 0 to 20 outputs.
#![cfg(test)]

use super::{SpendingTransactionRef, SpentTransaction};
use crate::primitives::bsv::sighash::{parse_transaction, TxSighashCache};
use crate::primitives::{to_var_int, Writer};

/// A deterministic generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[(self.next() % from.len() as u64) as usize]
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Script lengths on both sides of the 1-byte and the 3-byte length.
const LENGTHS: [usize; 7] = [0, 1, 25, 107, 252, 253, 300];

fn generated(rng: &mut Rng, inputs: usize, outputs: usize) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32_le(rng.next() as u32);
    writer.write_var_int(inputs as u64);
    for _ in 0..inputs {
        let len = rng.pick(&LENGTHS);
        writer.write_bytes(&rng.bytes(36));
        writer.write_bytes(&to_var_int(len as u64));
        writer.write_bytes(&rng.bytes(len + 4));
    }
    writer.write_var_int(outputs as u64);
    for _ in 0..outputs {
        let len = rng.pick(&LENGTHS);
        writer.write_bytes(&rng.bytes(8));
        writer.write_bytes(&to_var_int(len as u64));
        writer.write_bytes(&rng.bytes(len));
    }
    writer.write_u32_le(rng.next() as u32);
    writer.into_bytes()
}

fn owned(bytes: &[u8]) -> TxSighashCache {
    let tx = parse_transaction(bytes).unwrap();
    TxSighashCache::new(tx.version, tx.inputs, tx.outputs, tx.locktime)
}

/// ScriptCodes: empty, plain, with separators (one in push data, which stays), with a push cut
/// short after a separator, and longer than a one-byte length.
fn script_codes(rng: &mut Rng) -> [Vec<u8>; 5] {
    [
        vec![],
        [&[0x76, 0xa9, 0x14][..], &rng.bytes(20), &[0x88, 0xac]].concat(),
        vec![0xab, 0x51, 0x02, 0xab, 0xab, 0xab, 0xac, 0xab],
        vec![0x51, 0xab, 0x75, 0x4d, 0xff, 0x00, 0xab],
        [vec![0x61; 260], vec![0xab, 0xac]].concat(),
    ]
}

#[test]
fn every_hash_type_gives_one_digest_and_one_work_in_place_and_owned_1851() {
    let mut rng = Rng(1851);
    let (mut compared, mut past_outputs, mut unequal) = (0u64, 0u64, Vec::new());
    for inputs in 1..=20 {
        for outputs in 0..=20 {
            let bytes = generated(&mut rng, inputs, outputs);
            let tx = SpendingTransactionRef::from_bytes(&bytes).unwrap();
            let held = owned(&bytes);
            let both: [&dyn SpentTransaction; 2] = [&tx.transaction, &held];
            let codes = script_codes(&mut rng);
            for scope in 0..=255u32 {
                // each scope at one input, every input and scriptCode in turn, one cache for all
                let input = (scope as usize + outputs) % inputs;
                let code = &codes[(scope as usize / 2 + inputs) % codes.len()];
                let satoshis = rng.next();
                let owed = scope as u8 & 7;
                past_outputs += u64::from(input >= outputs);
                let work = both.map(|tx| {
                    // before the digest, which computes its midstates, and after it
                    let before = tx.hashing_work(input, code, scope, 0);
                    let digest = tx.digest(input, code, satoshis, scope);
                    let after = tx.hashing_work(input, code, scope, 0);
                    (
                        before,
                        digest,
                        after,
                        tx.hashing_work(input, code, scope, owed),
                    )
                });
                compared += 1;
                if work[0] != work[1] || work[0].1.is_none() {
                    unequal.push((inputs, outputs, input, scope));
                }
            }
        }
    }
    println!(
        "digests compared {compared}; unequal {}; past the outputs {past_outputs}",
        unequal.len()
    );
    assert_eq!(unequal, []);
    assert_eq!(compared, 20 * 21 * 256);
    assert!(past_outputs > 10_000);
}

#[test]
fn the_fields_read_in_place_are_the_parsed_ones_1851() {
    let mut rng = Rng(7);
    for (inputs, outputs) in [(1, 0), (1, 1), (3, 2), (300, 260)] {
        let bytes = generated(&mut rng, inputs, outputs);
        let tx = SpendingTransactionRef::from_bytes(&bytes).unwrap();
        let (tx, parsed) = (&tx.transaction, parse_transaction(&bytes).unwrap());
        assert_eq!(tx.version(), parsed.version);
        assert_eq!(tx.locktime(), parsed.locktime);
        assert_eq!((tx.input_count(), tx.output_count()), (inputs, outputs));
        for (index, held) in parsed.inputs.iter().enumerate() {
            let read = tx.input(index).unwrap();
            assert_eq!(*read.txid, held.txid);
            assert_eq!(read.output_index, held.output_index);
            assert_eq!(read.script, held.script);
            assert_eq!(read.sequence, held.sequence);
        }
        for (index, held) in parsed.outputs.iter().enumerate() {
            let read = tx.output(index).unwrap();
            assert_eq!(read, (held.satoshis, held.script.as_slice()));
        }
    }
}

/// An index past the inputs: the original and Chronicle digests are the
/// reference's `one` (`SignatureHashOriginal`), as the owned cache gives it,
/// and the two readers agree; a FORKID scope, whose preimage reads the input,
/// has no digest, so its signature verifies against nothing (#1908, correcting
/// the earlier reading that every out-of-range scope was absent).
#[test]
fn an_index_that_names_no_input_is_the_reference_one_or_verifies_against_nothing_1908() {
    let mut one = [0u8; 32];
    one[0] = 1;
    let bytes = generated(&mut Rng(1), 2, 3);
    let tx = SpendingTransactionRef::from_bytes(&bytes).unwrap();
    let held = owned(&bytes);
    let both: [&dyn SpentTransaction; 2] = [&tx.transaction, &held];
    for tx in both {
        for scope in [0x01u32, 0x03, 0x41, 0x43, 0x61, 0xc1] {
            // In range: a digest.
            assert!(tx.digest(1, &[], 0, scope).is_some());
            // Past the inputs: `one` for the original and Chronicle digests
            // (FORKID clear or CHRONICLE set), absent for a FORKID scope.
            let got = tx.digest(2, &[], 0, scope);
            if scope & 0x40 == 0 || scope & 0x20 != 0 {
                assert_eq!(got, Some(one), "oob original/chronicle {scope:#04x}");
            } else {
                assert_eq!(got, None, "oob forkid {scope:#04x}");
            }
        }
        assert!(tx.input(2).is_none() && tx.output(3).is_none());
    }
}

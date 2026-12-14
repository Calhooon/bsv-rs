#![cfg(test)]
//! The BUMP index the whole-bundle reader keeps, read and written back at the
//! platform's index width and at a 32-bit one (#1650): an index up to
//! `u32::MAX` is kept and written back as the bytes read, whether or not it
//! names a BUMP (verification refuses one that names none), and one above it
//! is refused alike on every target, in the streaming reader's words. The
//! writers refuse what the readers refuse, in the entry reader's words, so
//! every bundle a writer writes reads back as written. Out of line from
//! `beef.rs`.

use crate::primitives::{at_both_widths, to_var_int, Writer};
use crate::transaction::{Beef, BeefTx, MerklePath, Transaction, Txid, BEEF_V1, BEEF_V2};

/// The one transaction of the bundles, written by this crate's writer.
fn tx_bytes() -> Vec<u8> {
    let one_input = [&[0x01][..], &[0x11; 36], &[0x00], &[0xff; 4]].concat();
    let tx = [
        &[0x01, 0x00, 0x00, 0x00][..],
        &one_input,
        &[0x01],
        &[0x00; 9],
        &[0x00; 4],
    ]
    .concat();
    Transaction::from_binary(&tx).unwrap().to_binary()
}

/// The one BUMP of the bundles.
fn bump() -> MerklePath {
    MerklePath::from_coinbase_txid(Txid::from_wire_bytes([0x22; 32]), 7)
}

/// A bundle of one BUMP and one transaction claiming the BUMP `index`, in the
/// form `version` writes: each part written by this crate's own writers.
fn bundle(version: u32, index: u64) -> Vec<u8> {
    let tx = tx_bytes();
    let bump = bump().to_binary().unwrap();
    let mut writer = Writer::new();
    writer.write_u32_le(version);
    writer.write_var_int(1);
    writer.write_bytes(&bump);
    writer.write_var_int(1);
    if version == BEEF_V2 {
        writer.write_u8(0x01);
        writer.write_bytes(&to_var_int(index));
        writer.write_bytes(&tx);
    } else {
        writer.write_bytes(&tx);
        writer.write_u8(0x01);
        writer.write_bytes(&to_var_int(index));
    }
    writer.into_bytes()
}

/// The index the read keeps and the bytes the bundle writes back.
fn read_back(bytes: &[u8]) -> crate::Result<(Option<usize>, Vec<u8>)> {
    let mut beef = Beef::from_binary(bytes)?;
    let index = beef.txs()[0].bump_index_as_written();
    Ok((index, beef.to_binary()?))
}

#[test]
fn a_bundle_keeps_its_bump_index_or_refuses_it_alike_at_both_widths_1650() {
    let max = u64::from(u32::MAX);
    for version in [BEEF_V1, BEEF_V2] {
        for index in [0, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, max] {
            let bytes = bundle(version, index);
            for answer in at_both_widths(|| read_back(&bytes)) {
                let held = usize::try_from(index).ok();
                assert_eq!(answer.unwrap(), (held, bytes.clone()), "index {index}");
            }
        }
        for index in [max + 1, max + 2, u64::MAX] {
            let bytes = bundle(version, index);
            let [wide, narrow] = at_both_widths(|| read_back(&bytes));
            assert_eq!(wide, narrow, "index {index}");
            let words = format!("BumpIndexNamesNoBump {{ index: {index} }}");
            assert!(
                matches!(&wide, Err(crate::Error::BeefError(text)) if text.ends_with(&words)),
                "index {index}: {wide:?}"
            );
        }
    }
}

/// Every BUMP index the varint can carry at each form's edge: each power of
/// two, one under it and one over it, and the type's last values.
fn indexes() -> Vec<u64> {
    let mut all = vec![0, u64::MAX - 1, u64::MAX];
    for k in 0..64 {
        let p = 1u64 << k;
        all.extend([p - 1, p, p + 1]);
    }
    all.extend([0xfc, 0xfd, 0xfe, 0xffff, 0x1_0000, u64::from(u32::MAX) - 1]);
    all.sort_unstable();
    all.dedup();
    all
}

/// A bundle holding the BUMP and the transaction under `index` as a caller
/// puts it there (`merge_raw_tx` stores an index as given).
fn held(version: u32, index: usize) -> Beef {
    let mut beef = Beef::with_version(version);
    beef.merge_bump(bump());
    beef.merge_raw_tx(tx_bytes(), Some(index)).unwrap();
    beef
}

/// What the writers answer for an entry under `index`: the whole bundle,
/// the atomic form, the entry alone and a merge of it into an empty bundle,
/// whose target is untouched on a refusal.
fn written(version: u32, index: usize) -> [crate::Result<Vec<u8>>; 4] {
    let mut beef = held(version, index);
    let whole = beef.to_binary();
    let txid = beef.txs()[0].txid();
    let atomic = beef
        .to_binary_atomic(txid)
        .map(|bytes| bytes[36..].to_vec());
    let mut writer = Writer::new();
    let entry = BeefTx::from_raw_tx(tx_bytes(), Some(index))
        .unwrap()
        .to_writer(&mut writer, version)
        .map(|()| writer.into_bytes());
    let mut target = Beef::with_version(version);
    let merged = match target.merge_beef(&beef) {
        Ok(()) => target.to_binary(),
        Err(error) => {
            assert!(target.txs().is_empty() && target.bumps().is_empty());
            Err(error)
        }
    };
    [whole, atomic, entry, merged]
}

/// Over the index's whole range, at the platform's width and at a 32-bit
/// one: every bundle a writer accepts reads back as the bytes written, and
/// every index the readers refuse the writers that write it refuse, in the
/// readers' class: the writers in the entry reader's words, the whole-bundle
/// reader in the streaming reader's.
#[test]
fn the_writers_refuse_every_bump_index_the_readers_refuse_1650() {
    let max = u64::from(u32::MAX);
    for version in [BEEF_V1, BEEF_V2] {
        for index in indexes() {
            let bytes = bundle(version, index);
            let read = at_both_widths(|| read_back(&bytes));
            assert_eq!(read[0].is_err(), index > max, "index {index}");
            let Ok(index) = usize::try_from(index) else {
                // A 32-bit target cannot hold the index for a writer to write.
                continue;
            };
            for (writes, reads) in at_both_widths(|| written(version, index)).iter().zip(&read) {
                for (door, answer) in writes.iter().enumerate() {
                    match (answer, reads) {
                        // The entry alone is the bundle's last bytes.
                        (Ok(out), Ok(_)) if door == 2 => {
                            assert!(bytes.ends_with(out), "index {index}");
                        }
                        // The atomic form writes the subject's closure and a
                        // merge re-judges the entry's proof, so each may write
                        // other bytes than the bundle: each reads back as written.
                        (Ok(out), Ok(_)) => {
                            assert_eq!(&read_back(out).unwrap().1, out, "index {index}");
                            if door == 0 {
                                assert_eq!(out, &bytes, "index {index}");
                            }
                        }
                        // The atomic form writes no index that names no BUMP
                        // (its entry is written unproven), at every index alike.
                        (Ok(out), Err(_)) if door == 1 => {
                            assert_eq!(&read_back(out).unwrap(), &(None, out.clone()));
                        }
                        (
                            Err(crate::Error::BeefError(text)),
                            Err(crate::Error::BeefError(read)),
                        ) => {
                            assert_eq!(text, &format!("BUMP index {index} is above u32::MAX"));
                            assert!(read
                                .ends_with(&format!("BumpIndexNamesNoBump {{ index: {index} }}")));
                        }
                        (wrote, read) => {
                            panic!("door {door}, index {index}: wrote {wrote:?}, read {read:?}")
                        }
                    }
                }
            }
        }
    }
}

/// A txid-only entry writes no BUMP index (V2's form is its txid alone), so
/// an index it holds is not judged by the writers (#1650): the entry and a
/// bundle holding it are written at every index, and the bundle reads back
/// as written, the entry txid-only and holding no index.
#[test]
fn a_txid_only_entry_is_not_refused_for_an_index_it_does_not_write_1650() {
    let txid = Txid::from_wire_bytes([0x33; 32]);
    let max = u64::from(u32::MAX);
    for index in [0, max, max + 1, u64::MAX] {
        // A 32-bit target cannot hold an index above `u32::MAX` to write.
        let Ok(index) = usize::try_from(index) else {
            continue;
        };
        let mut entry = BeefTx::from_txid(txid);
        entry.set_bump_index(Some(index));
        let mut writer = Writer::new();
        entry.to_writer(&mut writer, BEEF_V2).unwrap();
        let wire = [&[0x02][..], txid.as_wire_bytes()].concat();
        assert_eq!(writer.into_bytes(), wire, "index {index}");

        let mut beef = Beef::with_version(BEEF_V2);
        beef.merge_txid_only(txid);
        beef.set_bump_index(txid, Some(index)).unwrap();
        let bytes = beef.to_binary().unwrap();
        let mut read = Beef::from_binary(&bytes).unwrap();
        assert!(read.txs()[0].is_txid_only(), "index {index}");
        assert_eq!(read.txs()[0].bump_index_as_written(), None, "index {index}");
        assert_eq!(read.to_binary().unwrap(), bytes, "index {index}");
        let mut target = Beef::with_version(BEEF_V2);
        target.merge_beef(&beef).unwrap();
    }
}

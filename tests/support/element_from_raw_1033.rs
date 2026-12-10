//! A streamed transaction element built by hand from raw bytes (#1033): the
//! fields the decoder would give a transaction whose leading byte is at
//! `offset`, read here by a reader of the test's own, so a hand-built
//! element agrees with itself and the public `BeefIndex::fold` judges it by
//! the decoder's checks.

use bsv_rs::primitives::{sha256d, Reader};
use bsv_rs::transaction::beef_stream::{InputRef, OutputRef, TxBody};
use bsv_rs::transaction::Element;

pub(crate) fn element_from_raw(offset: u64, raw: &[u8], bump_index: Option<u64>) -> Element {
    let mut reader = Reader::new(raw);
    let version = reader.read_u32_le().unwrap();
    let mut inputs = Vec::new();
    for _ in 0..reader.read_var_int().unwrap() {
        let at = offset + reader.position() as u64;
        let prev = reader.read_bytes(32).unwrap().try_into().unwrap();
        let vout = reader.read_u32_le().unwrap();
        let length = reader.read_var_int_num().unwrap();
        let start = reader.position();
        reader.read_bytes(length).unwrap();
        inputs.push(InputRef {
            at,
            prev,
            vout,
            script: start..start + length,
            sequence: reader.read_u32_le().unwrap(),
        });
    }
    let mut outputs = Vec::new();
    for _ in 0..reader.read_var_int().unwrap() {
        let at = offset + reader.position() as u64;
        let satoshis = reader.read_u64_le().unwrap();
        let length = reader.read_var_int_num().unwrap();
        let start = reader.position();
        reader.read_bytes(length).unwrap();
        outputs.push(OutputRef {
            at,
            satoshis,
            script: start..start + length,
        });
    }
    let lock_time = reader.read_u32_le().unwrap();
    assert!(reader.is_empty(), "exactly one transaction");
    Element::Tx {
        offset,
        txid: sha256d(raw),
        bump_index,
        body: TxBody {
            raw: raw.to_vec(),
            version,
            inputs,
            outputs,
            lock_time,
        },
    }
}

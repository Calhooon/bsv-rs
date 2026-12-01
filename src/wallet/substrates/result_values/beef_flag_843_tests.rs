//! #843: a BUMP leaf whose flag byte carries both bits (`03`, duplicate and
//! txid, the bytes the reference writes for `combine`'s duplicate-and-txid
//! pair) inside a BEEF of a wallet's JSON answer. This reader reads the flag
//! as the reference's does (`flags & 1`, `WalletResultBEEF.ts:243-245` at
//! `ts-stack@edf6e03`; `MerklePath.ts:133-134`): a plain duplicate, the leaf
//! answered as the `01` leaf is. The BUMP readers of `transaction` refuse it
//! (`tests/merkle_typed_leaf_843.rs`).
#![cfg(test)]

use crate::primitives::Reader;

fn bump_with_flag(flag: u8) -> Vec<u8> {
    let mut bytes = vec![0x05, 0x01, 0x02, 0x00, 0x02];
    bytes.extend([0x01; 32]);
    bytes.extend([0x01, flag]);
    bytes
}

#[test]
fn a_leaf_flagged_both_is_read_as_a_duplicate_843() {
    let both = bump_with_flag(0x03);
    let duplicate = bump_with_flag(0x01);
    let mut reader = Reader::new(&both);
    let read = super::bump(&mut reader).expect("read as a duplicate");
    assert!(
        reader.is_empty(),
        "the BUMP read whole, no hash after the flag"
    );
    assert_eq!(read.len(), 1, "one hashed leaf at level 0");
    assert_eq!(
        read,
        super::bump(&mut Reader::new(&duplicate)).expect("the `01` leaf")
    );
}

//! The sighash's midstate and preimage writers reserve each buffer once, at
//! its length, and move no byte (#514, the `Sighash/compute_sighash (5 inputs,
//! 5 outputs)` row): `compute_hash_prevouts`, `compute_hash_sequence` and
//! `compute_hash_outputs` each write into a buffer sized before its first
//! byte (36 bytes an input; 4 an input; an output's 8, its length prefix and
//! its script), as the BIP-143 preimage's writer is sized (its scriptCode's
//! prefix at the widest, 8 bytes at most past what it writes), and the
//! original digest's preimage writer is sized at the bytes its scope writes.
//!
//! Two parts, one test (the profiler counts the whole process):
//!
//! - the answers: for the bench row's own transaction, every scope the tree
//!   defines (each base type, with and without `SIGHASH_ANYONECANPAY`,
//!   `SIGHASH_FORKID` and `SIGHASH_CHRONICLE`) and the first and last input,
//!   `compute_sighash`, `build_sighash_preimage` and
//!   `build_sighash_preimage_original` are held to what they answered before
//!   the buffers were sized (`2e00ef063`), by one SHA-256 over the three
//!   answers a case; the row's own preimage and digest are held whole; and
//!   the shapes that transaction does not reach ([`widened_shapes`]: scripts
//!   at each width of the length prefix, txids and sequences that are no
//!   palindromes, `SIGHASH_SINGLE` past the outputs, scriptCodes with
//!   `OP_CODESEPARATOR` and a truncated push, a large output under NONE and
//!   SINGLE), on the fork-id path and the original one, held to the answers
//!   the tree gave at `717301e85`, before the buffers were sized (generated
//!   by [`widened_answers`] run in a copy of that commit), with each
//!   original preimage's capacity its length;
//! - the heap, by `dhat` (`support/heap_count.rs`): one `compute_sighash` on
//!   the row's transaction at this change's blocks and bytes (14 blocks and
//!   1,227 bytes before), the original digest's preimage one block of the
//!   bytes it writes, and the other three `Sighash` rows' paths at or below
//!   what they counted before.
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::primitives::bsv::sighash::{
    build_sighash_preimage, build_sighash_preimage_original, compute_sighash,
    compute_sighash_dispatched_for_signing, compute_sighash_for_signing, compute_sighash_from_raw,
    SighashCache, SighashParams, TxInput, TxOutput, TxSighashCache, SIGHASH_ALL,
    SIGHASH_ANYONECANPAY, SIGHASH_CHRONICLE, SIGHASH_FORKID, SIGHASH_NONE, SIGHASH_SINGLE,
};
use bsv_rs::primitives::encoding::{to_hex, Writer};
use bsv_rs::primitives::hash::sha256;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The blocks and bytes `f` allocates, the least of several counts.
fn heap<T>(mut f: impl FnMut() -> T) -> (u64, u64) {
    let (counted, _) = heap_count::least_heap(|| (), |()| f());
    (counted.blocks, counted.bytes)
}

/// The 25-byte P2PKH script of the bench's transactions.
fn p2pkh() -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(&[0; 20]);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

/// The bench row's transaction: five inputs, five outputs.
fn row_transaction() -> (Vec<TxInput>, Vec<TxOutput>) {
    let inputs = (0..5u8)
        .map(|i| TxInput {
            txid: [i; 32],
            output_index: u32::from(i),
            script: p2pkh(),
            sequence: 0xffff_ffff,
        })
        .collect();
    let outputs = (0..5u64)
        .map(|i| TxOutput {
            satoshis: 50_000 * (i + 1),
            script: p2pkh(),
        })
        .collect();
    (inputs, outputs)
}

/// The fifty-input transaction of the other three `Sighash` rows.
fn fifty_inputs() -> (Vec<TxInput>, Vec<TxOutput>, Vec<u8>) {
    let inputs: Vec<TxInput> = (0..50u8)
        .map(|i| {
            let mut txid = [0u8; 32];
            txid[0] = i;
            txid[31] = 0x50;
            TxInput {
                txid,
                output_index: u32::from(i),
                script: vec![],
                sequence: 0xffff_ffff,
            }
        })
        .collect();
    let outputs: Vec<TxOutput> = (0..2u64)
        .map(|i| TxOutput {
            satoshis: 1000 + i,
            script: p2pkh(),
        })
        .collect();
    let mut w = Writer::new();
    w.write_i32_le(1);
    w.write_var_int(inputs.len() as u64);
    for input in &inputs {
        w.write_bytes(&input.txid);
        w.write_u32_le(input.output_index);
        w.write_var_int(input.script.len() as u64);
        w.write_bytes(&input.script);
        w.write_u32_le(input.sequence);
    }
    w.write_var_int(outputs.len() as u64);
    for output in &outputs {
        w.write_u64_le(output.satoshis);
        w.write_var_int(output.script.len() as u64);
        w.write_bytes(&output.script);
    }
    w.write_u32_le(0);
    (inputs, outputs, w.into_bytes())
}

/// The bench row's preimage (`SIGHASH_ALL | SIGHASH_FORKID`, input 0) as it
/// was before the buffers were sized.
const ROW_PREIMAGE: &str = concat!(
    "01000000470699e9c8b575c03b9adc1cd87971ebf6579dd55c606067ce61d6c3",
    "ebb7b1b799399659a6e129b6497faa061be7d8f6558a8594b5dd80474859a12d",
    "6ccf0b2000000000000000000000000000000000000000000000000000000000",
    "00000000000000001976a9140000000000000000000000000000000000000000",
    "88aca086010000000000ffffffffaf8e9e2945a5c4619367f023fa09f09043d2",
    "c548a3815eb3480e0422f6a013280000000041000000",
);
/// The bench row's digest, in display order, as it was.
const ROW_DIGEST: &str = "c1d81873a2b88a173690065fd6cccdbf03f928ba735e23468b214ad693dd3adc";

/// For each scope (in the order of `scopes`) and the inputs 0 and 4: the
/// SHA-256 of `compute_sighash`, `build_sighash_preimage` and
/// `build_sighash_preimage_original` written one after another, as they were.
const ANSWERS: [&str; 48] = [
    "32be11136fcd23f13368ac916ddc110570b4d1e2cb2d8ee7729f3841d4d176e9",
    "30d7b0ff7bb3e3033f17f1d3d22a87f34d6d57bc8bb1cbadf82f5588c3d7bdb8",
    "93d2886e07c088d252960235ac3416b29afe3decdf9b5682138add2a94a39f72",
    "51a6f0992329b33d6dddbd6333bb1a2774ca14110a5dd064d24b521a3c99e04b",
    "5f34cc17a8e430c9edbf4e1b516bcb7c11a978c7931d5c0c700379e7f6a24ef5",
    "90a0d322c947c03ece1274acc415e270003a7ef8f1cb08c7fa5431bed181d2b0",
    "f61807aa17b76a54b48724b196b521792e566248f73ea7eca02fed518775bd1d",
    "9057f0a0379f530c3aa3444f19f2b8ffb2b017b513f5f9d28dc6279d7b3ce68d",
    "232e162954206b24abd673a75c2b859ff00da3d3caec3485824d4cd91119925c",
    "7966f192e35f479ca13035ef9bcea1e3bc61d05a37e6bde44a540220a4d17ca7",
    "e8d0fa63401dbdd539bc715760bab4f4f361a850f05e7724748b10a7fdeb0acc",
    "a215cdc8633aee4c3b36da7910c4638587984ef95eb64e4f51147e0104326115",
    "a13e6240c6c16cd8f7a6a379e4ed8e1a5ff49009867f4486116820785f1846ee",
    "993649e58b84412f18acb62d76b2e4cfd571b8311e6ce62302f3f6e09799c957",
    "0b162806c06686a891bcfd05ccccea11005e1b7c6d7a5c342bf871775897175b",
    "57d33fe9f9b6c72f88a09932b5b96384c7874d5353c173a15cc6b7501b57b5a0",
    "8f3b1a055b39e86d90056c110611d5034afd6966ba2b59f44424c44f4af35661",
    "ffc4bf23d8ecd7e88ce1e3054fea18faa42cdb1befcf28eee702e1b27226969d",
    "db412f8a41ed9a2481f8881a51a5e484aa9e8554d3e52417f4f05c7e63e7ecb5",
    "464ea06709e72877a51bb75c20d6055bdb8064f6af5271c69b91a337860cefc4",
    "e35982cd9c788c0ae34b97a8f51a4c20061aec1cf0c7913a2bb302001cfdcbdd",
    "d6c1927165b1e146025238934faac1bbbaef8a5379651aa1b52db5fafc1562db",
    "dff65dea57ee916c029ec99f9ac9dba663aa1dd4038ac1bcd0cd990fe417eb0a",
    "c8d767fa1b168db43265885b23df8835034393434048e9db52da0a9a544c30a5",
    "26746a20ba7fd4f2425e9b71664ab01cdfdb2385f56fcce38996a4a37559a7a1",
    "ef0df818ed83f710d3d52af2dfb213164d6d1695ffa81c91485c56b9fa26dbb0",
    "1fa23d48d69292f84c1be71e13e52eb3cd061aa95cfe6748dc3de107c551bc6d",
    "48101aaa3cd735eb0961e38aa943711c0025670aa1e0086dca673e6e52ad25d1",
    "92460d1ca96490e212692002375a5f3d061e4d4b7dd0198d4572c4eb9057c233",
    "16add7f3d0415a271d61322332061c9c488446be0b39a48911d98923306a05e1",
    "c3ee821edcf62f1994d40365ee6ddb35c42613d9c1dfef5f47d72dd0902fc143",
    "ebe3f573a760d87bb039005b0138fbd44376f89c89c5ca9c80954cb5d0a9fa63",
    "fe83878276c41cb86e08fd6358d87ffdae995d0ad5a487df02b2249e3b3aaed1",
    "350fb1122134850cfd20c8d4dab5aa7976254665d4357321cfc3601eb243f9c4",
    "aeeb1a620e00f0734f8278ac3b59bff77d5ba7f041b201a2013aafc48f370efe",
    "aa1d5deee4b1a4bea3fa2189ecd7355be4e27931d09df99b58e8ad1d30d812d7",
    "083e868d3b9b87fe91b45be616564bc5b4044243e641a536be86f9e7b6c27e6f",
    "ab2067a0c8529fd325de297cd34faf91a736a29a1382051342313de0c0353a4e",
    "7824ca56ae2bc032af9e92b70a14d1deaaf9cff42bfd77c763852635e58b0f37",
    "973abe068cd8edb66f67a4555277315a98c32a3bd4be83b7062ad36d580f7abf",
    "8fad68db0363ea4518dee31da0d85b2d2bcc685d7b2a9135a6cea5d03c7faa54",
    "840a3169a665aa68ac7bf6e8857459703de8fd75023b91dbdff3b18fea3848ce",
    "16ec4d22681bdb34090b02e511e688606308565122547b4e6632096bb03cd1d1",
    "cf56727073b5588bd734dabdd0b802fed1fe57da6102f48aea706ced447cf767",
    "7b36f507642d54ee0e041b7d70ec8324a97936ca6e7e6ba2ddaacd736286da79",
    "03fa1c1b04a0ef034c7a042288a98cf9b5c2f8c0d927db4f7e518eeb93e18089",
    "83979cf852b003814e8a1adfdd7d9159a0fc8b8f7d27127760a8962f4ab38c3e",
    "3d5e6a85be72725ec06cd18d9f05aad137fed07983ca6d2cee0221c7901a97ce",
];

/// [`widened_answers`] as the tree at `717301e85` answered them, before the
/// buffers were sized, in its order: the five-output
/// shape's four scriptCodes, then the two-output shape's.
const WIDENED: [&str; 8] = [
    "35bf596abf5ad6f9bcb510ce7b3f62c9c336c6262acfeb5f77b6526fc879ba48",
    "d9eb9627146bbf7a447e22b8078b774ac4c2969c0a271a1f69d85a66a820adcc",
    "7414fe34ff3f4195d2d793af38dd555fe7bef0bd376a831d882d1ae96b3d6ba8",
    "1b6e54a61452ce73400ff1655a8681df9ca72e682484784a3b4f602b95a737f6",
    "7ccf97935b7022c432ab34456f6202f870987561b7a42cb1665be36889baf9cc",
    "1ba6add1cbf68a4b0997f61faa37bcdadb2c32209bf861e46f6526f426dc569e",
    "e220d36c60aecf80b3b01d7aa91ef266b5fd05acf39bd1450bc3668378144e60",
    "7c7ce6b0fa08cce15afc89bb1147db38cc4d3a0e6fa364596806a14542f011e5",
];

/// One `compute_sighash` on the row's transaction, blocks and bytes. The
/// midstates (`hashPrevouts`/`hashSequence`/`hashOutputs`) are hashed as they
/// are written, so `compute_sighash` holds one buffer: the preimage it
/// double-hashes.
const ROW_HEAP: (u64, u64) = (1, 190);
/// The other rows' paths and the original digest's preimage before the
/// buffers were sized, blocks and bytes.
const REUSED_BEFORE: (u64, u64) = (67, 14_194);
const FREE_BEFORE: (u64, u64) = (900, 244_200);
const FROM_RAW_BEFORE: (u64, u64) = (1_100, 409_900);
const ORIGINAL_BEFORE: (u64, u64) = (6, 1_155);
/// The bytes a figure may read above this host's (aarch64): a hash table's
/// allocation differs by host in its control bytes and their padding (the
/// hosted counts of a Shamir recovery read 8 bytes above this host's, with
/// the same blocks), so the blocks are held exactly and the bytes by this
/// allowance.
const HOST_BYTES: u64 = 64;

/// Every scope the tree defines: each base type, with and without each flag.
fn scopes() -> Vec<u32> {
    let mut scopes = Vec::new();
    for base in [SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE] {
        for anyone in [0, SIGHASH_ANYONECANPAY] {
            for forkid in [0, SIGHASH_FORKID] {
                for chronicle in [0, SIGHASH_CHRONICLE] {
                    scopes.push(base | anyone | forkid | chronicle);
                }
            }
        }
    }
    scopes
}

/// Bytes `len` long that read the same from neither end, from `seed`.
fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8).wrapping_mul(31))
        .collect()
}

/// A transaction's inputs and outputs and the scriptCodes signed with it.
type Shape = (Vec<TxInput>, Vec<TxOutput>, Vec<Vec<u8>>);

/// The shapes the row's transaction does not reach, each a transaction and
/// the scriptCodes signed with it: outputs whose scripts take each width of
/// the length prefix (0, 252, 253, 65,535 and 65,536 bytes) under txids and
/// sequences that are no palindromes; and three inputs over two outputs,
/// one of 100,000 bytes, so `SIGHASH_SINGLE` names an output past the last
/// and NONE and SINGLE leave a large output unwritten. The scriptCodes:
/// empty, 253 bytes, one holding `OP_CODESEPARATOR`s (one inside a push's
/// data, which is data) and one cut short by a truncated push.
fn widened_shapes() -> Vec<Shape> {
    let inputs = |n: u8| -> Vec<TxInput> {
        (0..n)
            .map(|i| TxInput {
                txid: bytes(32, 3 * i + 1).try_into().unwrap(),
                output_index: 0x0102_0304 + u32::from(i),
                script: vec![],
                sequence: 0xfeed_0001 + u32::from(i),
            })
            .collect()
    };
    let outputs = |lens: &[usize]| -> Vec<TxOutput> {
        lens.iter()
            .zip(1u8..)
            .map(|(&len, seed)| TxOutput {
                satoshis: 0x0011_2233_4455_6677 + u64::from(seed),
                script: bytes(len, seed),
            })
            .collect()
    };
    let codes = vec![
        vec![],
        bytes(253, 9),
        vec![0x51, 0xab, 0x52, 0x4c, 0x01, 0xab, 0xab, 0x53, 0xab],
        vec![0x51, 0xab, 0x4d, 0x00, 0x02, 1, 2, 3],
    ];
    vec![
        (
            inputs(3),
            outputs(&[0, 252, 253, 65_535, 65_536]),
            codes.clone(),
        ),
        (inputs(3), outputs(&[0, 100_000]), codes),
    ]
}

/// For each shape and scriptCode: one SHA-256 over every scope and every
/// input's `compute_sighash`, `build_sighash_preimage`,
/// `compute_sighash_dispatched_for_signing`, the shared cache's digest and
/// (where it is written) `build_sighash_preimage_original`.
fn widened_answers() -> Vec<String> {
    let mut answers = Vec::new();
    for (inputs, outputs, codes) in widened_shapes() {
        let cache = TxSighashCache::new(7, inputs.clone(), outputs.clone(), 0x0506_0708);
        for code in codes {
            let mut all = Vec::new();
            for scope in scopes() {
                for input_index in 0..inputs.len() {
                    let p = SighashParams {
                        version: 7,
                        inputs: &inputs,
                        outputs: &outputs,
                        locktime: 0x0506_0708,
                        input_index,
                        subscript: &code,
                        satoshis: 0x0102_0304_0506,
                        scope,
                    };
                    all.extend(compute_sighash(&p));
                    let preimage = build_sighash_preimage(&p);
                    // its scriptCode's prefix reserved at the widest, 9 bytes
                    assert!(preimage.capacity() - preimage.len() <= 8);
                    all.extend(preimage);
                    all.extend(compute_sighash_dispatched_for_signing(&p));
                    all.extend(cache.sighash_dispatched_for_signing(
                        input_index,
                        &code,
                        p.satoshis,
                        scope,
                    ));
                    let past = scope & 0x1f == SIGHASH_SINGLE && input_index >= outputs.len();
                    if !past {
                        let original = build_sighash_preimage_original(&p);
                        assert_eq!(
                            original.capacity(),
                            original.len(),
                            "{scope:#x} {input_index}"
                        );
                        all.extend(original);
                    }
                }
            }
            answers.push(to_hex(&sha256(&all)));
        }
    }
    answers
}

/// One test, so no neighbour allocates while it counts.
#[test]
#[cfg_attr(
    not(target_pointer_width = "64"),
    ignore = "the heap figures are of a 64-bit target"
)]
fn the_sighash_buffers_are_sized_once_and_move_no_byte_514() {
    let (inputs, outputs) = row_transaction();
    let subscript = p2pkh();
    let params = |input_index: usize, scope: u32| SighashParams {
        version: 1,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
        input_index,
        subscript: &subscript,
        satoshis: 100_000,
        scope,
    };

    // the answers, byte for byte
    let row = params(0, SIGHASH_ALL | SIGHASH_FORKID);
    let mut answers = Vec::new();
    for scope in scopes() {
        for input_index in [0, 4] {
            let p = params(input_index, scope);
            let mut all = compute_sighash(&p).to_vec();
            all.extend(build_sighash_preimage(&p));
            all.extend(build_sighash_preimage_original(&p));
            answers.push(to_hex(&sha256(&all)));
        }
    }
    let row_preimage = to_hex(&build_sighash_preimage(&row));
    let row_digest = to_hex(&compute_sighash(&row));
    assert_eq!(row_preimage, ROW_PREIMAGE);
    assert_eq!(row_digest, ROW_DIGEST);
    assert_eq!(answers, ANSWERS);
    assert_eq!(widened_answers(), WIDENED);

    // the heap: the row's own call, at this change's figure
    let row_heap = heap(|| compute_sighash(&row));
    eprintln!("compute_sighash, the row's transaction: {row_heap:?} blocks and bytes");
    assert!(
        row_heap.0 == ROW_HEAP.0 && row_heap.1 <= ROW_HEAP.1 + HOST_BYTES,
        "compute_sighash on the row's transaction: {row_heap:?} blocks and bytes, against {ROW_HEAP:?}"
    );

    // the other three rows' paths, at or below their figures before
    let (inputs, outputs, raw) = fifty_inputs();
    let scope = SIGHASH_ALL | SIGHASH_FORKID;
    let reused = heap(|| {
        let mut cache = SighashCache::from_parts(1, &inputs, &outputs, 0);
        for i in 0..inputs.len() {
            cache
                .sighash_for_signing(i, &subscript, 700 + i as u64, scope)
                .unwrap();
        }
    });
    let free = heap(|| {
        for i in 0..inputs.len() {
            let _ = compute_sighash_for_signing(&SighashParams {
                version: 1,
                inputs: &inputs,
                outputs: &outputs,
                locktime: 0,
                input_index: i,
                subscript: &subscript,
                satoshis: 700 + i as u64,
                scope,
            });
        }
    });
    let from_raw = heap(|| {
        for i in 0..inputs.len() {
            compute_sighash_from_raw(&raw, i, &subscript, 700 + i as u64, scope).unwrap();
        }
    });
    let original = heap(|| build_sighash_preimage_original(&row));
    for (what, counted, before) in [
        (
            "the cache reused across fifty inputs",
            reused,
            REUSED_BEFORE,
        ),
        ("the free function on fifty inputs", free, FREE_BEFORE),
        (
            "compute_sighash_from_raw on fifty inputs",
            from_raw,
            FROM_RAW_BEFORE,
        ),
        ("the original digest's preimage", original, ORIGINAL_BEFORE),
    ] {
        eprintln!("{what}: {counted:?} blocks and bytes; before {before:?}");
        assert!(
            counted.0 <= before.0 && counted.1 <= before.1 + HOST_BYTES,
            "{what}: {counted:?} blocks and bytes, against {before:?} before"
        );
    }
    // the original digest's preimage: its one buffer, sized once at the
    // bytes written
    assert_eq!(original.0, 1, "the original digest's preimage");
    let written = build_sighash_preimage_original(&row).len() as u64;
    assert_eq!(original.1, written, "the original digest's preimage");
}

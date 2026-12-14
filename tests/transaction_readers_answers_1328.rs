//! The transaction readers, the BEEF subject doors and the two 32-byte ids
//! answer as they did before their shared steps were written once (#1328).
//!
//! Every door that reads a transaction (`from_binary`, `from_reader`,
//! `from_ef`), every door that picks a BEEF's subject (`from_beef`,
//! `from_beef_with_limits`, `from_beef_subject`, `from_beef_with_budget`,
//! `from_atomic_beef`, `from_atomic_beef_with_limits`) and every
//! `find_atomic_transaction` form is run over inputs this crate's own writer
//! made, each cut short at every length, each byte flipped and one byte
//! appended; each answer is written as a line (the transaction's bytes, its
//! id, what it links and what it holds aside, or the refusal's variant and
//! words) and the lines are hashed. `Txid` and `MerkleHash` are run the same
//! way over texts and bytes. The digests were taken on the code before the
//! change, so a refusal's words, a variant, a pick of the subject or a link
//! that moves turns the test red.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fmt::Write as _;

use bsv_rs::primitives::{sha256, to_hex, Reader};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkBudget, BeefLinkLimits, MerkleHash, MerklePath, Transaction, TransactionInput,
    TransactionOutput, Txid,
};
use bsv_rs::Result;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A proven parent of two outputs and a child spending both, linked.
fn family() -> (Transaction, Transaction) {
    let mut parent = Transaction::new();
    let mut first = TransactionInput::new("22".repeat(32).parse().unwrap(), 0);
    first.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(first).unwrap();
    parent
        .add_output(TransactionOutput::new(1_000, op_true()))
        .unwrap();
    parent
        .add_output(TransactionOutput::new(2_000, op_true()))
        .unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    let mut child = Transaction::new();
    for index in 0..2 {
        let mut input = TransactionInput::new(parent.txid(), index);
        input.source_transaction = Some(Box::new(parent.clone()));
        input.unlocking_script = Some(UnlockingScript::from_binary(&[0x52, 0x53]).unwrap());
        child.add_input(input).unwrap();
    }
    child
        .add_output(TransactionOutput::new(2_500, op_true()))
        .unwrap();
    child
        .add_output(TransactionOutput::new(400, op_true()))
        .unwrap();
    (parent, child)
}

/// One line for a transaction an answer holds: its bytes, id, proof, and
/// per input what is linked and what is held aside.
fn line_of(tx: &Transaction) -> String {
    let mut line = format!(
        "ok {} {} proof={}",
        to_hex(&tx.to_binary()),
        tx.id(),
        tx.merkle_path.is_some()
    );
    for input in tx.inputs() {
        let linked = input
            .source_transaction
            .as_ref()
            .map(|source| format!("{}/{}", source.id(), source.merkle_path.is_some()));
        let aside = input
            .source_output
            .as_ref()
            .map(|output| format!("{:?}/{}", output.satoshis, output.locking_script.to_hex()));
        write!(line, " in[{linked:?} {aside:?}]").unwrap();
    }
    line
}

fn answer(out: &mut Vec<String>, door: &str, at: usize, result: Result<String>) {
    out.push(match result {
        Ok(line) => format!("{door} {at} {line}"),
        Err(error) => format!("{door} {at} err {error:?}"),
    });
}

/// The input, every prefix of it, every byte flipped, and one byte appended.
fn variants(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut all = vec![bytes.to_vec()];
    for len in 0..bytes.len() {
        all.push(bytes[..len].to_vec());
    }
    for at in 0..bytes.len() {
        for mask in [0x01, 0xff] {
            let mut flipped = bytes.to_vec();
            flipped[at] ^= mask;
            all.push(flipped);
        }
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    all.push(longer);
    all
}

fn digest(lines: &[String]) -> String {
    to_hex(&sha256(lines.join("\n").as_bytes()))
}

#[test]
fn the_transaction_readers_answer_as_before_their_steps_were_shared_1328() {
    let (parent, child) = family();
    let mut out = Vec::new();
    for (name, bytes) in [
        ("child", child.to_binary()),
        ("parent", parent.to_binary()),
        ("child-ef", child.to_ef().unwrap()),
    ] {
        for (at, input) in variants(&bytes).iter().enumerate() {
            let door = format!("{name} binary");
            answer(
                &mut out,
                &door,
                at,
                Transaction::from_binary(input).map(|tx| line_of(&tx)),
            );
            let mut reader = Reader::new(input);
            let read = Transaction::from_reader(&mut reader)
                .map(|tx| format!("{} left={}", line_of(&tx), reader.remaining()));
            answer(&mut out, &format!("{name} reader"), at, read);
            answer(
                &mut out,
                &format!("{name} ef"),
                at,
                Transaction::from_ef(input).map(|tx| line_of(&tx)),
            );
        }
    }
    assert_eq!(
        (out.len(), digest(&out).as_str()),
        TRANSACTION_READERS_PIN,
        "a transaction reader's answer moved"
    );
}

/// The count and digest of the transaction readers' answers on the target
/// built. Both targets refuse the same inputs, but four refusals differ in
/// class, because a count's read narrows to `usize` before the bytes are
/// checked, and on a 32-bit target a count above `u32::MAX` fails that
/// narrowing first. The four lines, each a variant of `child-ef` (the
/// child's Extended Format, 142 bytes) with one byte xored with 0xff:
///
/// - `child-ef binary 152` and `child-ef reader 152` (byte 4): 64-bit
///   `ReaderUnderflow { needed: 32, available: 5 }`, 32-bit
///   `CryptoError("varint value 10087784915853639680 exceeds maximum usize")`;
/// - `child-ef binary 154` and `child-ef reader 154` (byte 5): 64-bit
///   `TransactionError("Number can only safely store up to 53 bits")`, 32-bit
///   `CryptoError("varint value 12145081208199446528 exceeds maximum usize")`.
///
/// The two pins become one when the readers answer alike on every target
/// (Serves #1650).
#[cfg(target_pointer_width = "64")]
const TRANSACTION_READERS_PIN: (usize, &str) = (
    2_988,
    "e3fc83fbf69a04cd8aade1025ce767553bec073eef3b5afaefbecffd49c6e8c5",
);
/// The 32-bit target's count and digest: see the 64-bit pin above.
#[cfg(target_pointer_width = "32")]
const TRANSACTION_READERS_PIN: (usize, &str) = (
    2_988,
    "dcc503752998de744527fbb84c59fc94a0884b47db2731ea080f3a962b702585",
);
#[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
compile_error!(
    "the transaction readers' answers are pinned for 64-bit and 32-bit targets alone: \
     take a pin for this pointer width first"
);
// What the two pins share, proved by `cargo check --tests --target <t>`: the
// count is the same on every target and a digest is 64 hex digits.
const _: () = assert!(TRANSACTION_READERS_PIN.0 == 2_988);
const _: () = assert!(TRANSACTION_READERS_PIN.1.len() == 64);

#[test]
fn the_beef_subject_doors_answer_as_before_the_lookup_was_shared_1328() {
    let (parent, child) = family();
    let absent: Txid = "33".repeat(32).parse().unwrap();
    let targets = [None, Some(child.txid()), Some(parent.txid()), Some(absent)];
    let tight = BeefLinkLimits::default().with_max_link_bytes(Some(0));
    let mut out = Vec::new();
    for (name, bytes) in [
        ("v2", child.to_beef(false).unwrap()),
        ("v1", child.to_beef_v1(false).unwrap()),
        ("atomic", child.to_atomic_beef(false).unwrap()),
        ("empty", Beef::new().to_binary().unwrap()),
    ] {
        for (at, input) in variants(&bytes).iter().enumerate() {
            for target in targets {
                let door = format!("{name} {target:?}");
                answer(
                    &mut out,
                    &format!("{door} from_beef"),
                    at,
                    Transaction::from_beef(input, target).map(|tx| line_of(&tx)),
                );
                answer(
                    &mut out,
                    &format!("{door} from_beef_with_limits"),
                    at,
                    Transaction::from_beef_with_limits(input, target, &tight)
                        .map(|tx| line_of(&tx)),
                );
                answer(
                    &mut out,
                    &format!("{door} from_beef_subject"),
                    at,
                    Transaction::from_beef_subject(input, target).map(|tx| line_of(&tx)),
                );
                answer(
                    &mut out,
                    &format!("{door} from_beef_with_budget"),
                    at,
                    Transaction::from_beef_with_budget(input, target, &BeefLinkBudget::per_link())
                        .map(|tx| line_of(&tx)),
                );
                answer(
                    &mut out,
                    &format!("{door} from_beef_with_budget shared"),
                    at,
                    Transaction::from_beef_with_budget(input, target, &BeefLinkBudget::shared(0))
                        .map(|tx| line_of(&tx)),
                );
            }
            answer(
                &mut out,
                &format!("{name} from_atomic_beef"),
                at,
                Transaction::from_atomic_beef(input).map(|tx| line_of(&tx)),
            );
            answer(
                &mut out,
                &format!("{name} from_atomic_beef_with_limits"),
                at,
                Transaction::from_atomic_beef_with_limits(input, &tight).map(|tx| line_of(&tx)),
            );
            let Ok(beef) = Beef::from_binary(input) else {
                continue;
            };
            for target in [child.txid(), parent.txid(), absent] {
                let door = format!("{name} {target}");
                answer(
                    &mut out,
                    &format!("{door} find"),
                    at,
                    beef.find_atomic_transaction(target)
                        .map(|tx| format!("{:?}", tx.as_ref().map(line_of))),
                );
                answer(
                    &mut out,
                    &format!("{door} find_limited"),
                    at,
                    beef.find_atomic_transaction_limited(target, &tight)
                        .map(|tx| format!("{:?}", tx.as_ref().map(line_of))),
                );
                for budget in [
                    BeefLinkBudget::per_link(),
                    BeefLinkBudget::per_link_bytes(Some(0)),
                    BeefLinkBudget::unbounded(),
                    BeefLinkBudget::shared(0),
                ] {
                    answer(
                        &mut out,
                        &format!("{door} find_with_budget {budget:?}"),
                        at,
                        beef.find_atomic_transaction_with_budget(target, &budget)
                            .map(|tx| format!("{:?}", tx.as_deref().map(line_of))),
                    );
                }
            }
        }
    }
    assert_eq!(
        (out.len(), digest(&out).as_str()),
        (
            73_706,
            "2e30e333385e63abd2b3df212dc26522217d28bcd50d86fc1c39f6d1bca64c54"
        ),
        "a BEEF subject door's answer moved"
    );
}

#[test]
fn the_two_32_byte_ids_answer_as_before_their_doors_were_shared_1328() {
    let text = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";
    let mut texts = vec![
        text.to_string(),
        text.to_uppercase(),
        String::new(),
        "abcd".to_string(),
        "a".repeat(63),
        "a".repeat(65),
        "zz".repeat(32),
        format!("é{}", "a".repeat(62)),
        format!(" {}", &text[1..]),
    ];
    for at in 0..text.len() {
        let mut bytes = text.as_bytes().to_vec();
        bytes[at] = b'g';
        texts.push(String::from_utf8(bytes).unwrap());
    }
    let mut out = Vec::new();
    for text in &texts {
        let txid = Txid::from_hex(text);
        let hash = MerkleHash::from_hex(text);
        out.push(format!(
            "{text:?} {txid:?} {hash:?} {:?} {:?}",
            text.parse::<Txid>(),
            text.parse::<MerkleHash>()
        ));
        if let (Ok(txid), Ok(hash)) = (txid, hash) {
            out.push(format!(
                "{txid} {hash} {} {} {} {} {} {}",
                to_hex(txid.as_wire_bytes()),
                to_hex(&txid.to_display_bytes()),
                to_hex(hash.as_wire_bytes()),
                to_hex(&hash.to_display_bytes()),
                txid.is_null(),
                Txid::from_display_bytes(txid.to_display_bytes()) == txid,
            ));
        }
        for other in &texts {
            out.push(format!(
                "{} {} {} {} {} {}",
                Txid::from_hex(text).is_ok_and(|id| id == **other),
                Txid::from_hex(text).is_ok_and(|id| id == other.as_str()),
                Txid::from_hex(text).is_ok_and(|id| id == *other),
                MerkleHash::from_hex(text).is_ok_and(|hash| hash == **other),
                MerkleHash::from_hex(text).is_ok_and(|hash| hash == other.as_str()),
                MerkleHash::from_hex(text).is_ok_and(|hash| hash == *other),
            ));
        }
    }
    for bytes in [[0u8; 32], [0xff; 32], core::array::from_fn(|i| i as u8)] {
        let txid = Txid::from_wire_bytes(bytes);
        let hash = MerkleHash::from_wire_bytes(bytes);
        let from_display = MerkleHash::from_display_bytes(bytes);
        out.push(format!(
            "{txid} {txid:?} {hash} {hash:?} {from_display} {} {} {}",
            to_hex(&hash.to_display_bytes()),
            to_hex(from_display.as_wire_bytes()),
            txid.is_null()
        ));
    }
    assert_eq!(
        (out.len(), digest(&out).as_str()),
        (
            5_407,
            "36f2a717542bdc92adb2a1d4d2da95bb977bb713741869903fc84e04f24506a4"
        ),
        "a 32-byte id's answer moved"
    );
}

/// A proven parent of `outputs` outputs, each locked by `script`, and a
/// child of `inputs` inputs naming it, in one BEEF: the shape that makes the
/// signing door clone the parent once per input.
fn shared_parent_beef(outputs: usize, script: &LockingScript, inputs: u32) -> (Beef, Txid) {
    let mut parent = Transaction::new();
    let mut first = TransactionInput::new("22".repeat(32).parse().unwrap(), 0);
    first.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(first).unwrap();
    for _ in 0..outputs {
        parent
            .add_output(TransactionOutput::new(1, script.clone()))
            .unwrap();
    }
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    let mut child = Transaction::new();
    for index in 0..inputs {
        let mut input = TransactionInput::new(parent.txid(), index);
        input.source_transaction = Some(Box::new(parent.clone()));
        input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
        child.add_input(input).unwrap();
    }
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let beef = Beef::from_binary(&child.to_beef(false).unwrap()).unwrap();
    (beef, child.txid())
}

#[test]
fn the_signing_door_answers_as_before_the_lookup_was_shared_1328() {
    let (parent, child) = family();
    let absent: Txid = "33".repeat(32).parse().unwrap();
    let mut out = Vec::new();
    for (name, bytes) in [
        ("v2", child.to_beef(false).unwrap()),
        ("v1", child.to_beef_v1(false).unwrap()),
        ("atomic", child.to_atomic_beef(false).unwrap()),
        ("empty", Beef::new().to_binary().unwrap()),
    ] {
        for (at, input) in variants(&bytes).iter().enumerate() {
            let Ok(beef) = Beef::from_binary(input) else {
                continue;
            };
            for target in [child.txid(), parent.txid(), absent] {
                answer(
                    &mut out,
                    &format!("{name} {target} signing"),
                    at,
                    beef.find_transaction_for_signing(target)
                        .map(|tx| format!("{:?}", tx.as_ref().map(line_of))),
                );
            }
        }
    }
    // A txid held as a txid alone, and the two refusals of the default
    // bounds: the wire of 17 clones of a parent of one 1 MiB script, and the
    // heap of 8 clones of a parent of 200,000 empty outputs.
    let mut txid_only = Beef::new();
    txid_only.merge_txid_only(absent);
    answer(
        &mut out,
        "txid-only signing",
        0,
        txid_only
            .find_transaction_for_signing(absent)
            .map(|tx| format!("{:?}", tx.as_ref().map(line_of))),
    );
    let mut push = vec![0x4e];
    push.extend_from_slice(&(1u32 << 20).to_le_bytes());
    push.resize(5 + (1 << 20), 0x61);
    let big = LockingScript::from_binary(&push).unwrap();
    for (name, (beef, subject)) in [
        ("wire", shared_parent_beef(17, &big, 17)),
        (
            "heap",
            shared_parent_beef(200_000, &LockingScript::new(), 8),
        ),
    ] {
        answer(
            &mut out,
            &format!("{name} signing"),
            0,
            beef.find_transaction_for_signing(subject)
                .map(|tx| format!("{:?}", tx.map(|tx| tx.id()))),
        );
    }
    let tail = out[out.len() - 2..].join("\n");
    assert!(
        tail.contains("16777216 wire bytes") && tail.contains("58720256 heap bytes"),
        "both bounds' refusals are reached: {tail}"
    );
    assert_eq!(
        (out.len(), digest(&out).as_str()),
        (
            3_942,
            "90f3afa6f592ffe121f0969a770ee157e3594b2057ff00ccd293c250dc9895ec"
        ),
        "the signing door's answer moved"
    );
}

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

/// The count and digest of the transaction readers' answers: one pin on
/// every target, since each reader answers a count or a length past a 32-bit
/// index alike at every pointer width.
const TRANSACTION_READERS_PIN: (usize, &str) = (
    2_988,
    "e3fc83fbf69a04cd8aade1025ce767553bec073eef3b5afaefbecffd49c6e8c5",
);
// Proved by `cargo check --tests --target <t>`: the count and a digest of 64
// hex digits.
const _: () = assert!(TRANSACTION_READERS_PIN.0 == 2_988);
const _: () = assert!(TRANSACTION_READERS_PIN.1.len() == 64);

/// One line for a refusal, with an underflow's `needed` at or past
/// `u32::MAX` written as that and not as its figure: the largest figure a
/// 32-bit index holds is `u32::MAX`, so a 32-bit target names every such
/// length by it, where a 64-bit target names the length itself.
fn width_free(error: &bsv_rs::Error) -> String {
    match error {
        bsv_rs::Error::ReaderUnderflow { needed, available }
            if u64::try_from(*needed).unwrap() >= u64::from(u32::MAX) =>
        {
            format!("ReaderUnderflow {{ needed: past a 32-bit index, available: {available} }}")
        }
        other => format!("{other:?}"),
    }
}

/// Every count and every script length of the three readers' inputs at
/// 2^32 (#1650): each byte of each input is replaced in turn by the nine
/// bytes of the varint 2^32, so a count, an unlocking script's length and a
/// locking script's length each carry a value past a 32-bit index. The one
/// digest holds on every target: each reader reads its counts and lengths at
/// the varint's 64-bit width and narrows them by saturating, so a 32-bit
/// target refuses each in the class a 64-bit one does, and the one figure a
/// 32-bit index cannot hold, an underflow's `needed` past `u32::MAX`, is
/// written as that (`width_free`).
#[test]
fn the_transaction_readers_answer_a_count_or_length_past_a_32_bit_index_alike_1650() {
    let (parent, child) = family();
    let past_32 = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    let mut out = Vec::new();
    for (name, bytes) in [
        ("child", child.to_binary()),
        ("parent", parent.to_binary()),
        ("child-ef", child.to_ef().unwrap()),
    ] {
        for at in 0..bytes.len() {
            let input = [&bytes[..at], &past_32, &bytes[at + 1..]].concat();
            let line = |result: Result<String>| match result {
                Ok(line) => format!("{name} {at} {line}"),
                Err(error) => format!("{name} {at} err {}", width_free(&error)),
            };
            out.push(line(
                Transaction::from_binary(&input).map(|tx| line_of(&tx)),
            ));
            let mut reader = Reader::new(&input);
            out.push(line(Transaction::from_reader(&mut reader).map(|tx| {
                format!("{} left={}", line_of(&tx), reader.remaining())
            })));
            out.push(line(Transaction::from_ef(&input).map(|tx| line_of(&tx))));
            out.push(line(
                Transaction::parse_script_offsets(&input).map(|offsets| format!("{offsets:?}")),
            ));
        }
    }
    let past = out
        .iter()
        .filter(|line| line.contains("past a 32-bit index"))
        .count();
    assert!(past > 0, "no script length past a 32-bit index was read");
    assert_eq!(
        (out.len(), past, digest(&out).as_str()),
        (
            1_320,
            27,
            "dacd4045ee2ff2fa51fe13f0e0fb2ead28799ad48ce177a7b6a6b3396caaa2e8"
        ),
        "a transaction reader's answer to a value past a 32-bit index moved"
    );
}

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

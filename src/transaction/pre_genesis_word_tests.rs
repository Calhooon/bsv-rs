//! The block word of a coin made before Genesis against the default mode's
//! second evaluation of the same spend (`Spend::pre_genesis_refusal`) alone
//! (#1850): the rules of such a coin are one set, so the two part only where
//! one of them has a rule of its own. `OWN_RULES` lists each.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::primitives::bsv::sighash::{compute_sighash_for_signing, SighashParams};
use crate::primitives::bsv::sighash::{OwnedTxRef, TxInput, TxSighashCache};
use crate::primitives::hash::hash160;
use crate::primitives::PrivateKey;
use crate::script::flags::{ProtocolEra, ScriptFlags};
use crate::script::op::*;
use crate::script::spend::{LentInput, Spend, SpendRun};
use crate::Result;

/// Each rule one of the two evaluations has and the other has not, as
/// `(version, the side that refuses, the words of its refusal)`.
const OWN_RULES: &[(i32, &str, &str)] = &[
    // The default mode is strict at version 1 (Spend.ts's `#isRelaxed`), where the block word
    // leaves these to a relaying node's policy (`policy.h`'s standard flags).
    (1, "the default mode", "The clean stack rule requires"),
    (1, "the default mode", "This data is not minimally-encoded."),
    (1, "the default mode", "non-minimally encoded script number"),
    (
        1,
        "the default mode",
        "the extra stack item (dummy) to be empty",
    ),
    // NULLFAIL is in the block word and not in the default mode (`interpreter.cpp:1488-1491`).
    (1, "the word", "requires failing signatures to be empty"),
];

const SPENDS: usize = 60_000;
const COIN: u64 = 1_000;

/// A xorshift generator: the run is the same at every run.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % bound
    }

    /// One of `from`, a list of fewer than 256.
    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        let [at, ..] = self.below(from.len() as u64).to_le_bytes();
        from[usize::from(at)]
    }

    fn byte(&mut self, bound: u8) -> u8 {
        let [byte, ..] = self.below(u64::from(bound)).to_le_bytes();
        byte
    }
}

fn push(script: &mut Vec<u8>, data: &[u8]) {
    match u8::try_from(data.len()) {
        Ok(len @ 0..=75) => script.push(len),
        Ok(len) => script.extend([OP_PUSHDATA1, len]),
        Err(_) => {
            script.push(OP_PUSHDATA2);
            script.extend(&data.len().to_le_bytes()[..2]);
        }
    }
    script.extend(data);
}

/// Up to six pushes, or up to fourteen instructions of every kind.
fn random_script(random: &mut Random, pushes: bool) -> Vec<u8> {
    let (most, kinds) = if pushes { (6, 5) } else { (14, 12) };
    let mut script = Vec::new();
    for _ in 0..random.below(most) {
        match random.below(kinds) {
            0..=2 => script.push(OP_1 + random.byte(6)),
            3 => {
                let len = random.pick(&[0, 1, 3, 4, 5, 6, 260, 520, 521]);
                let data: Vec<u8> = (0..len).map(|_| random.byte(255)).collect();
                push(&mut script, &data);
            }
            4 => script.push(OP_0),
            5 => script.push(OP_IF + random.byte(6)),
            6 | 7 => script.push(OP_DUP + random.byte(8)),
            _ => script.push(OP_NOP + random.byte(OP_NOP10 + 2 - OP_NOP)),
        }
    }
    if !pushes && random.below(2) == 0 {
        script.push(OP_1);
    }
    script
}

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    [&[OP_HASH160, 0x14], hash160(redeem).as_slice(), &[OP_EQUAL]].concat()
}

struct Generated {
    transaction: Arc<TxSighashCache>,
    locking: Vec<u8>,
    unlocking: Vec<u8>,
    signed: bool,
}

/// The input of a generated spend, before its unlocking script.
struct Shape {
    version: i32,
    sequence: u32,
    lock_time: u32,
}

impl Shape {
    fn input(&self, script: Vec<u8>) -> TxInput {
        TxInput {
            txid: Default::default(),
            output_index: 0,
            script,
            sequence: self.sequence,
        }
    }

    fn spend(&self, locking: Vec<u8>, unlocking: Vec<u8>, signed: bool) -> Generated {
        let input = self.input(unlocking.clone());
        Generated {
            transaction: Arc::new(TxSighashCache::new(
                self.version,
                vec![input],
                vec![],
                self.lock_time,
            )),
            locking,
            unlocking,
            signed,
        }
    }

    /// A signature of `key` over `code`: low S or high, over the right digest
    /// or another, or empty, and its hash type.
    fn signature(&self, random: &mut Random, key: &PrivateKey, code: &[u8]) -> Result<Vec<u8>> {
        let kind = random.below(8);
        if kind == 0 {
            return Ok(vec![]);
        }
        let scope = random.pick(&[0x41_u8, 0x41, 0x41, 0x41, 0xc3, 0x42, 0x01, 0x61, 0x44]);
        let mut digest = compute_sighash_for_signing(&SighashParams {
            version: self.version,
            inputs: &[self.input(vec![])],
            outputs: &[],
            locktime: self.lock_time,
            input_index: 0,
            subscript: code,
            satoshis: COIN,
            scope: u32::from(scope),
        });
        if kind == 1 {
            digest[0] ^= 1;
        }
        let signature = key.sign(&digest)?;
        let mut s = *signature.s();
        if kind == 2 {
            s = high(&s);
        }
        Ok([der(signature.r(), &s), vec![scope]].concat())
    }

    /// A spend whose script checks a signature, bare or through a redeem script.
    fn signed(&self, random: &mut Random, key: &PrivateKey) -> Result<Generated> {
        let public = key.public_key().to_compressed();
        let mut code = Vec::new();
        let kind = random.below(4);
        match kind {
            0 => code.extend([&[OP_DUP, OP_HASH160, 0x14], hash160(&public).as_slice()].concat()),
            1 => code.push(OP_1),
            _ => {}
        }
        match kind {
            0 => code.extend([OP_EQUALVERIFY, OP_CHECKSIG]),
            1 => {
                push(&mut code, &public);
                code.extend([OP_1, OP_CHECKMULTISIG]);
            }
            _ => {
                push(&mut code, &public);
                code.push(OP_CHECKSIG);
            }
        }
        if kind == 3 {
            code.push(OP_NOT);
        }
        let mut unlocking = Vec::new();
        if random.below(6) == 0 {
            unlocking.push(OP_1);
        }
        if kind == 1 {
            unlocking.push(random.pick(&[OP_0, OP_0, OP_1]));
        }
        push(&mut unlocking, &self.signature(random, key, &code)?);
        if kind == 0 {
            push(&mut unlocking, &public);
        }
        if random.below(2) == 0 {
            push(&mut unlocking, &code);
            code = p2sh(&code);
        }
        Ok(self.spend(code, unlocking, true))
    }

    fn unsigned(&self, random: &mut Random) -> Generated {
        let (mut unlocking, mut locking) =
            (random_script(random, true), random_script(random, false));
        if random.below(3) == 0 {
            if locking.len() <= 520 {
                push(&mut unlocking, &locking);
            }
            locking = p2sh(&locking);
        }
        self.spend(locking, unlocking, false)
    }
}

/// `n - s`, the other value of the same signature.
fn high(s: &[u8; 32]) -> [u8; 32] {
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let (mut out, mut borrow) = ([0; 32], false);
    for i in (0..32).rev() {
        let (less, under) = ORDER[i].overflowing_sub(s[i]);
        let (less, under_again) = less.overflowing_sub(u8::from(borrow));
        out[i] = less;
        borrow = under || under_again;
    }
    out
}

/// The DER form of `r` and `s` as given (this crate's own writer lowers S).
fn der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let integer = |value: &[u8; 32]| {
        let zeros = value.iter().take_while(|byte| **byte == 0).count();
        let mut bytes = value[zeros..].to_vec();
        if bytes[0] & 0x80 != 0 {
            bytes.insert(0, 0);
        }
        [vec![0x02, bytes.len().to_le_bytes()[0]], bytes].concat()
    };
    let body = [integer(r), integer(s)].concat();
    [vec![0x30, body.len().to_le_bytes()[0]], body].concat()
}

fn under_the_word(spend: &Generated, word: ScriptFlags) -> std::result::Result<(), String> {
    let input = LentInput {
        transaction: &OwnedTxRef(spend.transaction.as_ref()),
        input_index: 0,
        source_satoshis: COIN,
        locking: &spend.locking,
        unlocking: &spend.unlocking,
        memory_limit: None,
        work_limit: None,
    };
    let mut run = SpendRun::lent(&input).map_err(|e| e.to_string())?;
    run.set_flags(word);
    run.validate().map(|_| ()).map_err(|e| e.message)
}

fn by_the_second_evaluation(spend: &Generated) -> std::result::Result<(), String> {
    let (refusal, _work) = Spend::pre_genesis_refusal(
        &OwnedTxRef(spend.transaction.as_ref()),
        0,
        &spend.locking,
        &spend.unlocking,
        COIN,
        None,
        None,
    );
    refusal.map_or(Ok(()), |e| Err(e.message))
}

/// The second evaluation asks both scripts' sizes before either runs, so a
/// spend that breaks another rule too is refused in the size's words.
#[test]
fn the_second_evaluation_names_a_scripts_size_first_1850() {
    let mut unlocking = Vec::new();
    push(&mut unlocking, &[7; 521]);
    let locking = [vec![OP_NOP; 10_000], vec![OP_1]].concat();
    let shape = Shape {
        version: 2,
        sequence: 0,
        lock_time: 0,
    };
    let refusal = by_the_second_evaluation(&shape.spend(locking, unlocking, false));
    assert!(
        matches!(&refusal, Err(words) if words.contains("SCRIPT_ERR_SCRIPT_SIZE")),
        "{refusal:?}"
    );
}

#[test]
fn the_block_word_answers_as_the_second_evaluation_save_each_ones_own_rules_1850() -> Result<()> {
    let word = ScriptFlags::block(ProtocolEra::PostChronicle)
        .without(ScriptFlags::UTXO_AFTER_GENESIS | ScriptFlags::UTXO_AFTER_CHRONICLE);
    let key = PrivateKey::from_hex(&"42".repeat(32))?;
    let mut random = Random(0x1850_9e37_79b9);
    let (mut signed, mut valid, mut signed_valid) = (0, 0, 0);
    let mut parted: BTreeMap<(i32, &str, &str), usize> = BTreeMap::new();
    let mut unlisted = Vec::new();
    for _ in 0..SPENDS {
        let shape = Shape {
            version: random.pick(&[1, 2]),
            sequence: random.pick(&[0xffff_ffff, 0, 3]),
            lock_time: u32::from(random.byte(8)),
        };
        let spend = if random.below(10) == 0 {
            shape.signed(&mut random, &key)?
        } else {
            shape.unsigned(&mut random)
        };
        signed += usize::from(spend.signed);
        let (word, second) = (
            under_the_word(&spend, word),
            by_the_second_evaluation(&spend),
        );
        valid += usize::from(word.is_ok());
        signed_valid += usize::from(word.is_ok() && spend.signed);
        let (side, message) = match (&word, &second) {
            (Err(message), Ok(())) => ("the word", message),
            (Ok(()), Err(message)) => ("the default mode", message),
            _ => continue,
        };
        let rule = OWN_RULES.iter().find(|(version, refuses, words)| {
            (*version, *refuses) == (shape.version, side) && message.contains(words)
        });
        match rule {
            Some(rule) => *parted.entry(*rule).or_default() += 1,
            None => unlisted.push(format!("version {}, {side}: {message}", shape.version)),
        }
    }
    println!(
        "{SPENDS} spends, {signed} signed; valid under the word {valid}, {signed_valid} signed; \
         parted {}: {parted:#?}",
        parted.values().sum::<usize>()
    );
    unlisted.sort();
    unlisted.dedup();
    assert!(unlisted.is_empty(), "{}", unlisted.join("\n"));
    // Each listed rule is met, and both answers are common.
    assert_eq!(parted.len(), OWN_RULES.len(), "{parted:#?}");
    assert!(valid > 10_000 && signed_valid > 1_000);
    Ok(())
}

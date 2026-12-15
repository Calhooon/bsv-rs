#![cfg(test)]
//! A transaction's signing reads its sighash midstates once (#92): the
//! digest a context answers from the lent midstates is the digest it
//! answers by parsing its bytes, for every scope, input and scriptCode; a
//! signing parses its bytes once and leaves nothing lent, a panicking
//! template included; a context over other bytes answers for those bytes,
//! and a template that signs another transaction while it begins leaves
//! the outer signing its own midstates.

use super::Transaction;
use crate::primitives::bsv::sighash::{
    parse_transaction, TxSighashCache, PARSES, SIGHASH_ANYONECANPAY, SIGHASH_CHRONICLE,
    SIGHASH_FORKID,
};
use crate::primitives::PrivateKey;
use crate::script::template::{any_lent, with_lent_sighash};
use crate::script::templates::P2PKH;
use crate::script::{
    LockingScript, Script, ScriptTemplate, ScriptTemplateUnlock, SignOutputs, SigningContext,
    UnlockingScript,
};
use crate::transaction::{TransactionInput, TransactionOutput, Txid};
use std::sync::Arc;

/// A small seeded generator: the shapes are a function of the seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// A script of up to `max` opcodes that carry no data (`OP_1` to
    /// `OP_NOP10`, `OP_CODESEPARATOR` among them), so any draw parses.
    fn script(&mut self, max: u64) -> Script {
        let len = self.below(max + 1);
        let bytes: Vec<u8> = (0..len)
            .map(|_| 0x51 + (self.below(0xb9 - 0x51 + 1) as u8))
            .collect();
        Script::from_binary(&bytes).unwrap()
    }
}

/// A transaction written by this crate's writer: one to five inputs, none
/// to four outputs (so `SIGHASH_SINGLE` names a missing output for some
/// inputs), scripts of any bytes, and the version's sign bit set on some.
fn transaction(draw: &mut Draw) -> Transaction {
    let mut tx = Transaction::new();
    tx.set_version((draw.next() & 0xffff_ffff) as u32);
    tx.set_lock_time((draw.next() & 0xffff_ffff) as u32);
    for _ in 0..=draw.below(5) {
        let txid: [u8; 32] = std::array::from_fn(|_| (draw.next() & 0xff) as u8);
        let mut input = TransactionInput::new(
            Txid::from_hex(&hex::encode(txid)).unwrap(),
            (draw.next() & 0xffff_ffff) as u32,
        );
        input.sequence = (draw.next() & 0xffff_ffff) as u32;
        input.unlocking_script = Some(crate::script::UnlockingScript::from_script(draw.script(40)));
        tx.inputs_mut().push(input);
    }
    for _ in 0..draw.below(5) {
        tx.outputs_mut().push(TransactionOutput::new(
            draw.next() >> 12,
            LockingScript::from_script(draw.script(40)),
        ));
    }
    tx
}

/// Every hash type a template makes and every class around it: each base
/// of the low five bits (the undefined `0`, the three defined and the
/// undefined `4` to `31`), with and without FORKID, ANYONECANPAY and the
/// CHRONICLE bit, and the same with high bits set.
fn scopes() -> Vec<u32> {
    let mut out = Vec::new();
    for base in 0..32u32 {
        for bits in 0..8u32 {
            let mut scope = base;
            if bits & 1 != 0 {
                scope |= SIGHASH_FORKID;
            }
            if bits & 2 != 0 {
                scope |= SIGHASH_ANYONECANPAY;
            }
            if bits & 4 != 0 {
                scope |= SIGHASH_CHRONICLE;
            }
            out.push(scope);
            out.push(scope | 0x0100_0000);
        }
    }
    for outputs in [SignOutputs::All, SignOutputs::None, SignOutputs::Single] {
        for anyone in [false, true] {
            let scope = crate::script::template::compute_sighash_scope(outputs, anyone);
            assert!(out.contains(&scope), "scope {scope:#x} is walked");
        }
    }
    out
}

fn cache_of(raw: &[u8]) -> Arc<TxSighashCache> {
    let tx = parse_transaction(raw).unwrap();
    Arc::new(TxSighashCache::new(
        tx.version,
        tx.inputs,
        tx.outputs,
        tx.locktime,
    ))
}

#[test]
fn a_shared_context_digest_equals_the_parsed_one_92() {
    let scopes = scopes();
    let mut compared = 0usize;
    let mut single_past_outputs = 0usize;
    for seed in 1..=48u64 {
        let mut draw = Draw(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let tx = transaction(&mut draw);
        let raw = tx.to_binary();
        let cache = cache_of(&raw);
        let lock = draw.script(30);
        let code = Script::from_binary(
            &[
                draw.script(10).to_binary(),
                vec![0xab],
                draw.script(10).to_binary(),
            ]
            .concat(),
        )
        .unwrap();
        // A scriptCode holding the byte `0xab` as data: a push of one byte.
        let pushed = Script::from_binary(
            &[
                draw.script(10).to_binary(),
                vec![0x01, 0xab],
                draw.script(10).to_binary(),
            ]
            .concat(),
        )
        .unwrap();
        let satoshis = draw.next();
        // One index past the inputs: both forms refuse it alike.
        for index in 0..=tx.inputs().len() {
            if index >= tx.outputs().len() && index < tx.inputs().len() {
                single_past_outputs += 1;
            }
            for script_code in [None, Some(&code), Some(&pushed)] {
                let mut parsed = SigningContext::new(&raw, index, satoshis, &lock);
                if let Some(code) = script_code {
                    parsed = parsed.with_script_code(code);
                }
                for &scope in &scopes {
                    let answer = parsed.compute_sighash(scope);
                    let shared = with_lent_sighash(&raw, Arc::clone(&cache), || {
                        parsed.compute_sighash(scope)
                    });
                    assert_eq!(
                        shared,
                        answer,
                        "seed {seed}, input {index}, scope {scope:#x}, scriptCode {}",
                        script_code.is_some()
                    );
                    compared += 1;
                }
            }
        }
    }
    // The walk's reach, so a generator that stops making a shape fails here.
    assert!(compared >= 48 * 2 * 3 * 512, "compared {compared}");
    assert!(
        single_past_outputs >= 20,
        "SINGLE past the outputs {single_past_outputs}"
    );
}

#[test]
fn signing_n_inputs_parses_the_transaction_once_92() {
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();
    let mut source = Transaction::new();
    source.inputs_mut().push(TransactionInput::new(
        Txid::from_hex(&"aa".repeat(32)).unwrap(),
        0,
    ));
    *source.outputs_mut() = (0..100)
        .map(|_| TransactionOutput::new(1_000, lock.clone()))
        .collect();
    let mut tx = Transaction::new();
    for index in 0..100 {
        tx.inputs_mut()
            .push(TransactionInput::with_source_transaction(
                source.clone(),
                index,
            ));
        if let Some(input) = tx.inputs_mut().last_mut() {
            input.unlocking_script_template =
                Some(Box::new(P2PKH::unlock(&key, SignOutputs::All, false)));
        }
    }
    tx.outputs_mut().push(TransactionOutput::new(
        99_000,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    PARSES.with(|count| count.set(0));
    futures::executor::block_on(tx.sign()).unwrap();
    let parses = PARSES.with(std::cell::Cell::get);
    assert_eq!(parses, 1, "one signing parsed its bytes {parses} times");
    assert!(!any_lent(), "a signing leaves nothing lent");
    assert!(tx
        .inputs()
        .iter()
        .all(|input| input.unlocking_script.is_some()));
}

#[test]
fn a_context_over_other_bytes_answers_for_those_bytes_92() {
    let mut draw = Draw(0x5eed);
    let mut tx = transaction(&mut draw);
    let raw = tx.to_binary();
    // Bytes of the same length that differ only in the lock time, and a copy
    // of the lent bytes at another address.
    tx.set_lock_time(tx.lock_time() ^ 1);
    let other = tx.to_binary();
    let copy = raw.clone();
    assert_eq!(raw.len(), other.len());
    assert_ne!(raw, other);
    let lock = Script::from_binary(&[0x51]).unwrap();
    let parsed_other = SigningContext::new(&other, 0, 1_000, &lock);
    let parsed_raw = SigningContext::new(&copy, 0, 1_000, &lock);
    let all = crate::script::template::compute_sighash_scope(SignOutputs::All, false);
    let expected: Vec<_> = scopes()
        .into_iter()
        .map(|scope| {
            (
                parsed_other.compute_sighash(scope),
                parsed_raw.compute_sighash(scope),
            )
        })
        .collect();
    assert_ne!(
        parsed_other.compute_sighash(all),
        parsed_raw.compute_sighash(all),
        "the two transactions sign apart"
    );
    let cache = cache_of(&raw);
    let before = PARSES.with(std::cell::Cell::get);
    with_lent_sighash(&raw, cache, || {
        for (scope, (other_answer, raw_answer)) in scopes().into_iter().zip(&expected) {
            assert_eq!(&parsed_other.compute_sighash(scope), other_answer);
            assert_eq!(&parsed_raw.compute_sighash(scope), raw_answer);
        }
        // Both contexts parsed: neither is over the lent slice itself.
        let parsed = PARSES.with(std::cell::Cell::get) - before;
        assert_eq!(parsed, 2 * scopes().len());
        // A context over the lent slice reads the midstates and parses nothing.
        let on_lent = SigningContext::new(&raw, 0, 1_000, &lock);
        assert_eq!(
            on_lent.compute_sighash(all),
            parsed_raw.compute_sighash(all)
        );
        assert_eq!(PARSES.with(std::cell::Cell::get) - before, parsed + 1);
    });
}

#[test]
fn a_template_that_panics_leaves_nothing_lent_92() {
    let key = PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();
    let mut source = Transaction::new();
    source.inputs_mut().push(TransactionInput::new(
        Txid::from_hex(&"bb".repeat(32)).unwrap(),
        0,
    ));
    source
        .outputs_mut()
        .push(TransactionOutput::new(1_000, lock));
    let mut tx = Transaction::new();
    tx.inputs_mut()
        .push(TransactionInput::with_source_transaction(source, 0));
    if let Some(input) = tx.inputs_mut().last_mut() {
        input.unlocking_script_template = Some(Box::new(crate::script::ScriptTemplateUnlock::new(
            |context| {
                assert!(any_lent(), "lent while the template signs");
                let _ = context.compute_sighash(0x41);
                panic!("a template that panics while it signs")
            },
            || 1,
        )));
    }
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        futures::executor::block_on(tx.sign())
    }));
    assert!(unwound.is_err(), "the template panicked");
    assert!(!any_lent(), "the unwind ended the lend");
}

/// A transaction of `count` P2PKH inputs that spend the outputs of one
/// source, each output `1_000 + index` satoshis under `lock`, and one output.
fn p2pkh_spend(tag: &str, count: u32, lock: &LockingScript, output: u64) -> Transaction {
    let mut source = Transaction::new();
    source.inputs_mut().push(TransactionInput::new(
        Txid::from_hex(&tag.repeat(32)).unwrap(),
        0,
    ));
    *source.outputs_mut() = (0..count)
        .map(|index| TransactionOutput::new(1_000 + u64::from(index), lock.clone()))
        .collect();
    let mut tx = Transaction::new();
    for index in 0..count {
        tx.inputs_mut()
            .push(TransactionInput::with_source_transaction(
                source.clone(),
                index,
            ));
    }
    tx.outputs_mut().push(TransactionOutput::new(
        output,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    tx
}

#[test]
fn a_template_that_signs_another_transaction_leaves_the_outer_midstates_lent_92() {
    let key = PrivateKey::from_bytes(&[11u8; 32]).unwrap();
    let lock = P2PKH::new().lock(&key.public_key().hash160()).unwrap();
    let all = crate::script::template::compute_sighash_scope(SignOutputs::All, false);
    let p2pkh = |key: &PrivateKey| P2PKH::unlock(key, SignOutputs::All, false);

    // The inner transaction the template signs, and the digest a context
    // over its bytes answers, read before any lend.
    let inner_unsigned = p2pkh_spend("ee", 2, &lock, 1_500);
    let inner_raw = inner_unsigned.to_binary();
    let inner_digest = SigningContext::new(&inner_raw, 1, 1_001, lock.as_script())
        .compute_sighash(all)
        .unwrap();

    let mut outer = p2pkh_spend("dd", 4, &lock, 3_000);
    let outer_raw = outer.to_binary();
    assert_ne!(outer_raw.len(), 0);
    for (index, input) in outer.inputs_mut().iter_mut().enumerate() {
        input.unlocking_script_template = Some(Box::new(if index == 1 {
            let key = key.clone();
            let lock = lock.clone();
            let inner_unsigned = inner_unsigned.clone();
            let inner_raw = inner_raw.clone();
            ScriptTemplateUnlock::new(
                move |context: &SigningContext| {
                    let parses = || PARSES.with(std::cell::Cell::get);
                    let start = parses();
                    let own = context.compute_sighash(all)?;
                    assert_eq!(parses(), start, "the outer midstates are lent");

                    // Another transaction signed on this thread, inside this start.
                    let mut inner = inner_unsigned.clone();
                    for input in inner.inputs_mut().iter_mut() {
                        input.unlocking_script_template = Some(Box::new(p2pkh(&key)));
                    }
                    futures::FutureExt::now_or_never(inner.sign())
                        .expect("a P2PKH signing finishes at once")?;
                    for (index, input) in inner.inputs().iter().enumerate() {
                        let inner_context = SigningContext::new(
                            &inner_raw,
                            index,
                            1_000 + index as u64,
                            lock.as_script(),
                        );
                        assert_eq!(
                            input.unlocking_script.as_ref(),
                            Some(&p2pkh(&key).sign(&inner_context)?),
                            "inner input {index}"
                        );
                    }
                    // A digest over other bytes answers for those bytes.
                    let other = SigningContext::new(&inner_raw, 1, 1_001, lock.as_script());
                    assert_eq!(other.compute_sighash(all)?, inner_digest);

                    // The outer midstates are lent again, and answer as before.
                    let after = parses();
                    assert_eq!(context.compute_sighash(all)?, own);
                    assert_eq!(
                        parses(),
                        after,
                        "after the inner signing the outer midstates are lent again"
                    );
                    let unlocking: UnlockingScript = p2pkh(&key).sign(context)?;
                    Ok(unlocking)
                },
                || 108,
            )
        } else {
            p2pkh(&key)
        }));
    }
    futures::executor::block_on(outer.sign()).unwrap();
    assert!(!any_lent(), "the signings leave nothing lent");
    for (index, input) in outer.inputs().iter().enumerate() {
        let parsed = SigningContext::new(&outer_raw, index, 1_000 + index as u64, lock.as_script());
        assert_eq!(
            input.unlocking_script.as_ref(),
            Some(&p2pkh(&key).sign(&parsed).unwrap()),
            "outer input {index}"
        );
    }
}

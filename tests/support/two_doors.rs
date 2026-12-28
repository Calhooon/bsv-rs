//! One input under a flag word at `verify_input` and at `Spend::validate`, the
//! scripts given as bytes and as chunks (#1850): one answer, or a panic.

use std::sync::Arc;

use bsv_rs::primitives::bsv::sighash::{parse_transaction, TxSighashCache};
use bsv_rs::script::{LockingScript, Script, ScriptFlags, Spend, TxSpendParams, UnlockingScript};
use bsv_rs::transaction::{verify_input, InputRefusal, InputRules, InputVerified};

/// The script of `bytes`, or one built from the chunks parsed out of them.
pub(crate) fn script(bytes: &[u8], from_chunks: bool) -> Script {
    let script = Script::from_binary(bytes).unwrap();
    if from_chunks {
        Script::from_chunks(script.chunks().to_vec())
    } else {
        script
    }
}

/// The door's answer: a pass, or the words of a verdict that refuses.
pub(crate) fn verdict(answer: Result<InputVerified, InputRefusal>) -> Result<(), String> {
    match answer {
        Ok(_) => Ok(()),
        Err(InputRefusal::Invalid(e)) => Err(e.message.clone()),
        Err(other) => panic!("not a verdict: {other:?}"),
    }
}

/// The answer on input `input` of the transaction `raw`, whose coin is `lock`
/// and `value`: asked of a `Spend`, then again of the same one.
pub(crate) fn answer(
    lock: &[u8],
    value: u64,
    raw: &[u8],
    input: usize,
    word: ScriptFlags,
) -> Result<(), String> {
    let rules = InputRules::under(word).unwrap();
    let ours = verdict(verify_input(lock, value, raw, input, &rules));
    let tx = parse_transaction(raw).unwrap();
    let unlock = tx.inputs[input].script.clone();
    let cache = TxSighashCache::new(tx.version, tx.inputs, tx.outputs, tx.locktime);
    let transaction = Arc::new(cache);
    for from_chunks in [false, true] {
        let mut spend = Spend::with_transaction(TxSpendParams {
            transaction: Arc::clone(&transaction),
            input_index: input,
            source_satoshis: value,
            locking_script: LockingScript::from_script(script(lock, from_chunks)),
            unlocking_script: UnlockingScript::from_script(script(&unlock, from_chunks)),
            memory_limit: None,
            work_limit: None,
        })
        .unwrap();
        spend.set_flags(word);
        let mut ask = |again: &str| {
            let answer = spend.validate().map(|_| ()).map_err(|e| e.message);
            assert_eq!(answer, ours, "from chunks {from_chunks}{again}");
        };
        ask("");
        if ours.is_ok() {
            ask(", asked where it stands");
        }
        spend.reset();
        let answer = spend.validate().map(|_| ()).map_err(|e| e.message);
        assert_eq!(answer, ours, "from chunks {from_chunks}, after a reset");
    }
    ours
}

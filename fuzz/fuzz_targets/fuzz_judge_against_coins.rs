#![no_main]
//! The entry that judges a transaction against the coins its caller supplies (#1848),
//! `SpendingTransaction::from_plain_or_extended` and `judge_against_coins`, on arbitrary bytes
//! and coins.
//!
//! The input: byte 0 the context (bit 0 the block word, else the standard one; bits 1 to 3 the
//! spend's height, of `HEIGHTS`), byte 1 the number of coins (its low 4 bits), then each coin:
//! a byte of facts (bits 0 and 1 the origin: mined, of the spend's block, in no block, not
//! known; bit 2 a coinbase's, bit 3 a confiscation transaction's; bits 4 to 6 the height it was
//! mined at, of `HEIGHTS`), its amount (8 bytes, little-endian), its locking script's length (a
//! byte) and the script; the rest is the transaction, plain or extended. Every evaluation runs
//! under 50,000 units of work for the whole transaction and 1 MiB of memory for each input.
//!
//! The assertions: nothing panics; bytes `SpendingTransaction::from_bytes` reads are read as
//! plain, with the same bytes back; extended bytes give a transaction `from_bytes` reads from
//! its plain bytes, with one txid; outputs outside the money range are `Outputs` with the node's
//! refusal, a verdict, whatever the coins and the scripts are, and are never answered by the
//! coins' rules; with the outputs in range, another number of coins than inputs is `CoinCount`,
//! whatever else is wrong; a fee is answered only where no coin's origin is unknown, each coin and their
//! sum are within the money limit and the fee is their sum less the outputs'; a refusal that is
//! not judged is never a script's verdict, and a decline carries its budget; extended bytes
//! answer what their plain bytes answer, or that a carried coin differs, and they answer that
//! exactly where one does.
use bsv_rs::block::ChainParams;
use bsv_rs::script::Word;
use bsv_rs::transaction::{
    CoinFacts, CoinOrigin, CoinsRefusal, InputRefusal, JudgeRefusal, SpendContext,
    SpendingTransaction, Transaction, TransactionRefusal, TxFormat,
};
use libfuzzer_sys::fuzz_target;

const WORK_LIMIT: u64 = 50_000;
const MEMORY_LIMIT: usize = 1 << 20;
const MAX_MONEY: u64 = 2_100_000_000_000_000;
/// Regtest's Genesis is at 10,000 and its Chronicle at 15,000.
const HEIGHTS: [u32; 8] = [0, 9_999, 10_000, 14_999, 15_000, 15_950, 16_000, u32::MAX];

type Coin<'a> = (CoinFacts, &'a [u8]);

/// The coins at the front of `data`, and what follows them.
fn coins(count: usize, mut data: &[u8]) -> Option<(Vec<Coin<'_>>, &[u8])> {
    let mut coins = Vec::with_capacity(count);
    for _ in 0..count {
        let (head, rest) = data.split_at_checked(10)?;
        let facts = head[0];
        let origin = match facts & 3 {
            0 => CoinOrigin::MinedAt(HEIGHTS[usize::from(facts >> 4 & 7)]),
            1 => CoinOrigin::SameBlock,
            2 => CoinOrigin::Unmined,
            _ => CoinOrigin::Unknown,
        };
        let mut amount = [0u8; 8];
        amount.copy_from_slice(&head[1..9]);
        let coin = CoinFacts::new(u64::from_le_bytes(amount), origin)
            .with_coinbase(facts & 4 != 0)
            .with_confiscation(facts & 8 != 0);
        let (script, rest) = rest.split_at_checked(usize::from(head[9]))?;
        coins.push((coin, script));
        data = rest;
    }
    Some((coins, data))
}

/// The node's refusal of the outputs' amounts, by hand (`src/validation.cpp:540-557`): the
/// first amount it reads as negative or above the limit, or that takes the sum above it.
fn outputs_refusal(amounts: &[u64]) -> Option<TransactionRefusal> {
    let mut total: u128 = 0;
    for (output, &amount) in amounts.iter().enumerate() {
        if amount >= 1 << 63 {
            return Some(TransactionRefusal::AmountNegative { output });
        }
        if amount > MAX_MONEY {
            return Some(TransactionRefusal::AmountTooLarge { output });
        }
        total += u128::from(amount);
        if total > u128::from(MAX_MONEY) {
            return Some(TransactionRefusal::TotalTooLarge { output });
        }
    }
    None
}

fuzz_target!(|data: &[u8]| {
    let Some((head, rest)) = data.split_at_checked(2) else {
        return;
    };
    let word = if head[0] & 1 == 1 {
        Word::Block
    } else {
        Word::Standard
    };
    let spend_height = HEIGHTS[usize::from(head[0] >> 1 & 7)];
    let Some((coins, tx)) = coins(usize::from(head[1] & 15), rest) else {
        return;
    };
    let context = SpendContext::new(ChainParams::regtest(), spend_height, word)
        .with_work_limit(WORK_LIMIT)
        .with_memory_limit(MEMORY_LIMIT);

    let read = SpendingTransaction::from_plain_or_extended(tx);
    let plain = SpendingTransaction::from_bytes(tx);
    let Ok((prepared, format)) = read else {
        assert!(plain.is_err(), "bytes from_bytes reads were refused");
        return;
    };
    let plain_bytes = prepared.plain_bytes();
    match format {
        TxFormat::Plain => {
            assert!(plain.is_ok(), "read as plain what from_bytes refuses");
            assert_eq!(plain_bytes, tx);
        }
        TxFormat::Extended => {
            assert_ne!(tx.len(), 10);
            assert_eq!(tx.get(4..10), Some(&[0, 0, 0, 0, 0, 0xEF][..]));
        }
    }
    let again = SpendingTransaction::from_bytes(&plain_bytes).expect("the plain bytes are read");
    assert_eq!(again.txid(), prepared.txid());
    assert_eq!(again.input_count(), prepared.input_count());

    let answer = prepared.judge_against_coins(&coins, &context);
    // any amount is read: the outputs' amounts, from the plain bytes' own reader
    let outputs = Transaction::parse_script_offsets(&plain_bytes).expect("offsets");
    let amounts: Vec<u64> = outputs
        .outputs
        .iter()
        .map(|script| {
            let varint = match script.length {
                0..=0xfc => 1,
                0xfd..=0xffff => 3,
                0x1_0000..=0xffff_ffff => 5,
                _ => 9,
            };
            let at = script.offset - varint - 8;
            let mut amount = [0u8; 8];
            amount.copy_from_slice(&plain_bytes[at..at + 8]);
            u64::from_le_bytes(amount)
        })
        .collect();
    // outputs outside the money range are the node's refusal, a verdict, before anything else:
    // whatever the coins are, however many, and whatever the scripts do
    if let Some(refusal) = outputs_refusal(&amounts) {
        let refused = Err(JudgeRefusal::Outputs(refusal));
        assert_eq!(answer, refused);
        assert!(!answer.as_ref().unwrap_err().not_judged());
        assert_eq!(again.judge_against_coins(&coins, &context), refused);
        return;
    }
    assert!(!matches!(answer, Err(JudgeRefusal::Outputs(_))));
    let of_the_sum = |refusal: &JudgeRefusal| {
        matches!(
            refusal,
            JudgeRefusal::Coins(CoinsRefusal::OutputsOutOfRange { .. })
        )
    };
    assert!(!answer.as_ref().is_err_and(of_the_sum), "outputs in range");
    if coins.len() != prepared.input_count() {
        let count = JudgeRefusal::CoinCount {
            coins: coins.len(),
            inputs: prepared.input_count(),
        };
        assert_eq!(answer, Err(count));
        return;
    }
    match &answer {
        Ok(judged) => {
            let unknown = |(coin, _): &Coin<'_>| coin.origin == CoinOrigin::Unknown;
            assert!(!coins.iter().any(unknown), "an unknown origin was judged");
            let value_in: u128 = coins
                .iter()
                .map(|(coin, _)| u128::from(coin.satoshis))
                .sum();
            assert!(value_in <= u128::from(MAX_MONEY));
            let value_out: u128 = amounts.iter().map(|&amount| u128::from(amount)).sum();
            assert_eq!(u128::from(judged.fee), value_in - value_out);
            assert!(judged.work_spent <= WORK_LIMIT);
        }
        Err(JudgeRefusal::Script { input, refusal }) => {
            assert!(*input < coins.len());
            match refusal {
                InputRefusal::Invalid(error) => {
                    assert!(error.resource_limit.is_none());
                    assert!(!answer.as_ref().unwrap_err().not_judged());
                }
                InputRefusal::Declined(error) => {
                    assert!(error.resource_limit.is_some());
                    assert!(answer.as_ref().unwrap_err().not_judged());
                }
                other => panic!("a refusal before evaluation under a word: {other:?}"),
            }
        }
        Err(JudgeRefusal::OriginUnknown { input }) => {
            assert_eq!(coins[*input].0.origin, CoinOrigin::Unknown);
        }
        Err(JudgeRefusal::UnminedInBlock { input }) => {
            assert_eq!(
                (coins[*input].0.origin, word),
                (CoinOrigin::Unmined, Word::Block)
            );
        }
        Err(JudgeRefusal::CarriedCoinDiffers { .. }) => assert_eq!(format, TxFormat::Extended),
        Err(_) => {}
    }
    if format == TxFormat::Extended {
        // the caller's coins decide: the plain bytes answer the same, save a carried coin that
        // differs, which is answered exactly where the bytes carry another coin
        let carried = Transaction::from_ef(tx).ok().map(|tx| {
            let same =
                |(input, (coin, script)): (&bsv_rs::transaction::TransactionInput, &Coin<'_>)| {
                    input.source_satoshis() == Some(coin.satoshis)
                        && input
                            .source_locking_script()
                            .map(|lock| lock.to_binary())
                            .as_deref()
                            == Some(*script)
                };
            tx.inputs().iter().zip(&coins).all(same)
        });
        let differs = matches!(answer, Err(JudgeRefusal::CarriedCoinDiffers { .. }));
        if let Some(same) = carried {
            assert_eq!(
                differs, !same,
                "a carried coin that differs, and the answer"
            );
        }
        if !differs {
            assert_eq!(answer, again.judge_against_coins(&coins, &context));
        }
    }
});

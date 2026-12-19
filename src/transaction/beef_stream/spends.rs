//! Script checks shared by in-order and deferred transactions. The index
//! retains only the requested outputs; one sighash cache serves all inputs.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::Arc;

use crate::primitives::bsv::sighash::{TxInput, TxOutput, TxSighashCache};
use crate::script::{NotJudgedCause, Spend};
use crate::transaction::spending::{judge_input, InputRefusal, InputRules, InputVerified};

use super::budget::WorkSpent;
use super::deferred::HeldInput;
use super::door::slots;
use super::index_bound::declined;
use super::{
    BeefIndex, ChainTip, Evaluation, Hash32, MiningCheck, Retained, SpendRefusal, Stop, TxFields,
    MAX_MONEY,
};

struct InputCheck<'a, T> {
    txid: &'a Hash32,
    body: &'a T,
    evaluation: &'a Evaluation,
    tip: Option<ChainTip>,
}

impl BeefIndex {
    #[allow(
        clippy::too_many_arguments,
        reason = "the existing fold's resumption and mining context"
    )]
    pub(super) fn check_spends_of<T: TxFields>(
        &mut self,
        offset: u64,
        txid: &Hash32,
        body: &T,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Option<u32>, Stop> {
        let check = InputCheck {
            txid,
            body,
            evaluation,
            tip,
        };
        // The copy the scripts are judged on (`shared_sighash`), its scripts
        // the transaction's: charged before it is made and given back when
        // the check ends (#91).
        let charge = (self.ledger.charge(sighash_bytes(body))).map_err(|o| declined(offset, o))?;
        let mut work = self.script_work;
        let result = check.check(self, offset, from, spent, &mut work);
        self.script_work = work;
        charge.give_back(&mut self.ledger);
        result
    }
}

impl<T: TxFields> InputCheck<'_, T> {
    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn check(
        &self,
        index: &BeefIndex,
        offset: u64,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        work: &mut WorkSpent,
    ) -> Result<Option<u32>, Stop> {
        let input_total = self.sources(index)?;
        let body = self.body;
        let output_total: u64 = (0..body.output_count()).map(|v| body.output(v).1).sum();
        // check_transaction bounded every output prefix before this check.
        debug_assert!(output_total <= MAX_MONEY);
        let shared = shared_sighash(body);
        let from = work.start(
            *self.txid,
            from,
            self.evaluation.work.input_limit().is_some(),
        );
        for vin in (from as usize)..body.input_count() {
            if vin > from as usize && spent() {
                return Ok(Some(vin as u32));
            }
            let (_, source) = self.source(index, vin)?;
            self.execute(index, vin, source, &shared, work)?;
        }
        if output_total > input_total {
            return Err(self.refuse(offset, None, SpendRefusal::CreatesValue));
        }
        Ok(None)
    }
}

impl<T: TxFields> InputCheck<'_, T> {
    fn refuse(&self, offset: u64, input: Option<u32>, why: SpendRefusal) -> Stop {
        Stop::Spend {
            offset,
            txid: *self.txid,
            input,
            why,
        }
    }

    /// The refusal of input `vin`, written at `offset`.
    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn refuse_input(&self, offset: u64, vin: usize, why: SpendRefusal) -> Stop {
        self.refuse(offset, Some(vin as u32), why)
    }

    /// The output input `vin` spends, read from its parent's entry: no list
    /// of them is made (#91), each read again where it is judged.
    fn source<'a>(
        &self,
        index: &'a BeefIndex,
        vin: usize,
    ) -> Result<(&'a super::TxEntry, &'a Retained), Stop> {
        let input = self.body.input(vin);
        let refuse = |why| self.refuse_input(input.at, vin, why);
        let parent = index.txs.get(&input.prev).ok_or_else(|| {
            super::Refusal::new(
                input.at,
                super::Reason::InputNamesNoElement { txid: input.prev },
            )
        })?;
        if !parent.raw {
            return Err(refuse(SpendRefusal::ParentIsTxidOnly));
        }
        let source = parent
            .outputs
            .as_ref()
            .and_then(|o| o.get(input.vout as usize))
            .and_then(Option::as_ref)
            .ok_or_else(|| refuse(SpendRefusal::OutputNotAvailable { vout: input.vout }))?;
        Ok((parent, source))
    }

    /// Every input's source judged in input order before any script runs,
    /// and their total.
    fn sources(&self, index: &BeefIndex) -> Result<u64, Stop> {
        let mut total = 0;
        for vin in 0..self.body.input_count() {
            let (parent, source) = self.source(index, vin)?;
            let input = self.body.input(vin);
            if let Some(height) = parent.coinbase_height {
                self.check_maturity(&input, vin, height)?;
            }
            if source.satoshis > MAX_MONEY || source.satoshis > MAX_MONEY - total {
                return Err(self.refuse_input(input.at, vin, SpendRefusal::InputValueOutOfRange));
            }
            total += source.satoshis;
        }
        Ok(total)
    }

    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn check_maturity(&self, input: &HeldInput, vin: usize, height: u64) -> Result<(), Stop> {
        // sibling BLOCK-CONSENSUS.md:68; node consensus/consensus.h:75.
        let context = self.tip.ok_or(Stop::Unverifiable {
            offset: input.at,
            txid: *self.txid,
            input: Some(vin as u32),
            check: MiningCheck::CoinbaseMaturity,
        })?;
        if (u64::from(context.height) + 1)
            .checked_sub(height)
            .is_none_or(|depth| depth < 100)
        {
            return Err(self.refuse(
                input.at,
                Some(vin as u32),
                SpendRefusal::PrematureCoinbase { height },
            ));
        }
        Ok(())
    }

    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn execute(
        &self,
        index: &BeefIndex,
        vin: usize,
        source: &Retained,
        shared: &Arc<TxSighashCache>,
        work: &mut WorkSpent,
    ) -> Result<(), Stop> {
        let input = self.body.input(vin);
        let refuse = |why| self.refuse(input.at, Some(vin as u32), why);
        // A set-aside 64-byte source (CVE-2017-12842) gives no era height: its
        // path proves nothing, so a spend of it is judged as an unproven
        // source's, as the gathering reader judges it. Its txid still sits in
        // `proven`, so only this read consults the set-aside mark.
        let source_height = if index.source_set_aside(&input.prev) {
            None
        } else {
            index
                .proven
                .get(&input.prev)
                .and_then(|i| crate::primitives::to_index(*i).ok())
                .and_then(|i| index.bumps.get(i))
                .map(|b| b.0)
        };
        let flags = self
            .evaluation
            .flags(self.tip, source_height)
            .map_err(|cause| {
                refuse(SpendRefusal::NotJudged {
                    input: vin as u32,
                    cause,
                })
            })?;
        let rules = InputRules::for_verifier(
            flags,
            self.evaluation.memory,
            self.evaluation.work.input_limit(),
        );
        let judged = judge_input(
            shared,
            vin,
            &source.script,
            self.body.unlocking(vin),
            source.satoshis,
            &rules,
        );
        let charged = work.charge(self.evaluation.work, vin as u32, judged.work_spent);
        let mut result = judged.result;
        if result.is_ok() && self.before_genesis(source_height) {
            let refused = Spend::pre_genesis_refusal(
                shared,
                vin,
                &source.script,
                self.body.unlocking(vin),
                source.satoshis,
                self.evaluation.memory,
            );
            if let Some(error) = refused {
                result = Err(InputRefusal::Invalid(Box::new(error)));
            }
        }
        self.execution_result(vin, result, charged)
    }

    /// GHSA-h4m7-c6p8-725m: in the default mode a coin the BUMP of its parent
    /// proves below the tip's Genesis height (mainnet's without a tip) is
    /// judged again as one created before Genesis; chain parameters judge the
    /// era themselves.
    fn before_genesis(&self, coin_height: Option<u64>) -> bool {
        let genesis = self.tip.map_or_else(
            || crate::block::ChainParams::mainnet().genesis_height,
            |t| t.genesis_height,
        );
        self.evaluation.chain.is_none()
            && coin_height.is_some_and(|height| height < u64::from(genesis))
    }

    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn execution_result(
        &self,
        vin: usize,
        result: Result<InputVerified, InputRefusal>,
        charged: Result<(), NotJudgedCause>,
    ) -> Result<(), Stop> {
        let input = vin as u32;
        let refuse = |why| self.refuse(self.body.input(vin).at, Some(input), why);
        let e = match result.map_err(InputRefusal::before_evaluation) {
            Ok(_) => {
                return charged.map_err(|cause| refuse(SpendRefusal::NotJudged { input, cause }))
            }
            Err(Err(error)) => return Err(refuse(SpendRefusal::Script(error.to_string()))),
            Err(Ok(e)) => e,
        };
        let cause = e
            .resource_limit
            .and_then(|limit| super::super::verify_refusal::work_budget_cause(input, limit));
        Err(match (cause, e.resource_limit) {
            (Some(cause), _) => refuse(SpendRefusal::NotJudged { input, cause }),
            (_, Some(limit)) => refuse(SpendRefusal::Resource(limit)),
            (_, None) => refuse(SpendRefusal::Script(e.message)),
        })
    }
}

/// The bytes [`shared_sighash`] makes for `body`: its shared box, a slot per
/// input and per output, and a copy of every locking script.
pub(super) fn sighash_bytes(body: &impl TxFields) -> u64 {
    let scripts: u64 = (0..body.output_count())
        .map(|vout| body.output(vout).2.len() as u64)
        .sum();
    let shared = 2 * size_of::<usize>() + size_of::<TxSighashCache>();
    (shared as u64)
        .saturating_add(slots::<TxInput>(body.input_count()))
        .saturating_add(slots::<TxOutput>(body.output_count()))
        .saturating_add(scripts)
}

fn shared_sighash(body: &impl TxFields) -> Arc<TxSighashCache> {
    let outputs = (0..body.output_count())
        .map(|vout| {
            let (_, satoshis, script) = body.output(vout);
            TxOutput {
                satoshis,
                script: script.to_vec(),
            }
        })
        .collect();
    let inputs = (0..body.input_count())
        .map(|i| {
            let input = body.input(i);
            TxInput {
                txid: input.prev,
                output_index: input.vout,
                script: Vec::new(),
                sequence: input.sequence,
            }
        })
        .collect();
    Arc::new(TxSighashCache::new(
        body.version().cast_signed(),
        inputs,
        outputs,
        body.lock_time(),
    ))
}

/// The P2SH output rule of an unproven transaction: an output of the P2SH
/// form is refused from the Genesis height on.
pub(super) fn refuse_p2sh_output<T: TxFields>(
    txid: &Hash32,
    body: &T,
    evaluation: &Evaluation,
    tip: Option<ChainTip>,
) -> Result<(), Stop> {
    // [SRC] sibling@87f0461 Properties/P2SH.lean:198-204. Without
    // chain parameters the default path reads the tip's Genesis
    // height, mainnet's without a tip; the spend's height is #1720's.
    let genesis_height = evaluation.chain.as_ref().map_or_else(
        || {
            tip.map_or_else(
                || crate::block::ChainParams::mainnet().genesis_height,
                |t| t.genesis_height,
            )
        },
        |chain| chain.genesis_height,
    );
    let spend_height = evaluation.spend_height(tip);
    if spend_height.is_none_or(|height| height >= u64::from(genesis_height)) {
        for vout in 0..body.output_count() {
            let (at, _, script) = body.output(vout);
            if matches!(script, [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20) {
                return Err(Stop::Spend {
                    offset: at,
                    txid: *txid,
                    input: None,
                    why: SpendRefusal::P2shOutput {
                        vout: u32::try_from(vout).unwrap_or(u32::MAX),
                    },
                });
            }
        }
    }
    Ok(())
}

/// The finality rule of an unproven transaction: a lock time the next block
/// does not meet is refused, and one no chain tip can judge is unverifiable.
pub(super) fn refuse_non_final<T: TxFields>(
    offset: u64,
    txid: &Hash32,
    n_inputs: usize,
    body: &T,
    tip: Option<ChainTip>,
) -> Result<(), Stop> {
    // [SRC] sibling@87f0461 BLOCK-CONSENSUS.md:83-88,
    // node@879fc8b42 validation.cpp:228-248 as cited there.
    let lock_time = body.lock_time();
    if lock_time != 0 && (0..n_inputs).any(|i| body.input(i).sequence != u32::MAX) {
        let unavailable = || Stop::Unverifiable {
            offset,
            txid: *txid,
            input: None,
            check: MiningCheck::Finality,
        };
        let context = tip.ok_or_else(unavailable)?;
        let next_height = u64::from(context.height) + 1;
        let limit = if lock_time < 500_000_000 {
            next_height
        } else if next_height >= u64::from(context.csv_height) {
            u64::from(context.median_time_past)
        } else {
            u64::from(context.next_block_time.ok_or_else(unavailable)?)
        };
        if u64::from(lock_time) >= limit {
            return Err(Stop::Spend {
                offset,
                txid: *txid,
                input: None,
                why: SpendRefusal::NonFinal { lock_time },
            });
        }
    }
    Ok(())
}

//! Script checks shared by in-order and deferred transactions. The index
//! retains only the requested outputs; one sighash cache serves all inputs.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::Arc;

use crate::primitives::bsv::sighash::{TxInput, TxOutput, TxSighashCache};
use crate::script::{NotJudgedCause, Spend};
use crate::transaction::spending::{judge_input, InputRefusal, InputRules, InputVerified};

use super::budget::WorkSpent;
use super::deferred::HeldInput;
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
        let mut work = self.script_work;
        let result = check.check(self, offset, from, spent, &mut work);
        self.script_work = work;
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
        let (sources, input_total) = self.sources(index)?;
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
        for (vin, source) in sources.into_iter().enumerate().skip(from as usize) {
            if vin > from as usize && spent() {
                return Ok(Some(vin as u32));
            }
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

    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn sources<'a>(&self, index: &'a BeefIndex) -> Result<(Vec<&'a Retained>, u64), Stop> {
        let mut sources = Vec::with_capacity(self.body.input_count());
        let mut total = 0;
        for vin in 0..self.body.input_count() {
            let input = self.body.input(vin);
            let refuse = |why| self.refuse(input.at, Some(vin as u32), why);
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
            if let Some(height) = parent.coinbase_height {
                self.check_maturity(&input, vin, height)?;
            }
            if source.satoshis > MAX_MONEY || source.satoshis > MAX_MONEY - total {
                return Err(refuse(SpendRefusal::InputValueOutOfRange));
            }
            total += source.satoshis;
            sources.push(source);
        }
        Ok((sources, total))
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
        let charged = self
            .evaluation
            .work
            .charge(&mut work.total, vin as u32, judged.work_spent);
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

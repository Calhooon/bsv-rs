//! Script checks shared by in-order and deferred transactions. The index
//! retains only the requested outputs; one sighash cache serves all inputs.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::Arc;

use crate::primitives::bsv::sighash::{TxInput, TxOutput, TxSighashCache};
use crate::primitives::SeededHashSet;
use crate::script::{NotJudgedCause, ScriptFlags, Spend};
use crate::transaction::spending::{judge_input, InputRefusal, InputRules, InputVerified};
use crate::transaction::verification_flags::{
    coin_era_straddle, judge_across_eras, AcrossEras, CoinEraStraddle,
};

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

    /// Refuse input `vin` with `why`, at the input's wire offset, naming the
    /// index `input` (#1793): the one place a stream input refusal is built, so
    /// the offset read lives once and the index is cast to `u32` by the caller.
    fn refuse_input(&self, vin: usize, input: u32, why: SpendRefusal) -> Stop {
        self.refuse(self.body.input(vin).at, Some(input), why)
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
        let prev = self.body.input(vin).prev;
        let input = vin as u32;
        // A set-aside 64-byte source gives no era height, so its spend is judged
        // as an unproven source's (the gathering reader's reading).
        let source_height = index.proven_source_height(&prev);
        let flags = self
            .evaluation
            .flags(self.tip, source_height)
            .map_err(|cause| {
                self.refuse_input(vin, input, SpendRefusal::NotJudged { input, cause })
            })?;
        // An unproven coin under chain parameters can sit in more than one
        // protocol era; judge it under each era its proven-floor interval
        // touches, taking it only when every era agrees it spends (#1793).
        if let Some(era) = self.across_eras(index, &prev, vin, input, source_height, flags)? {
            return self.judge_interval(vin, input, source, shared, work, era);
        }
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
        let charged = work.charge(self.evaluation.work, input, judged.work_spent);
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
        self.execution_result(vin, input, result, charged)
    }

    /// The straddle and spend-era word, when an unproven coin under chain
    /// parameters could sit in more than one protocol era (#1793); `None` when
    /// the era is settled or in the default mode. `Err` on an unsupported chain
    /// fact (a tip overflow), named like the other scope refusals.
    fn across_eras(
        &self,
        index: &BeefIndex,
        prev: &Hash32,
        vin: usize,
        input: u32,
        source_height: Option<u64>,
        flags: Option<ScriptFlags>,
    ) -> Result<Option<(ScriptFlags, CoinEraStraddle)>, Stop> {
        let (None, Some(chain), Some(spend_word)) =
            (source_height, self.evaluation.chain.as_ref(), flags)
        else {
            return Ok(None);
        };
        let straddle = coin_era_straddle(chain, self.tip.map(|t| t.height), spend_word, || {
            index.proven_floor(prev)
        })
        .map_err(|cause| self.refuse_input(vin, input, SpendRefusal::NotJudged { input, cause }))?;
        Ok(straddle.map(|s| (spend_word, s)))
    }

    /// Judges one unproven straddling input under the spend-era and floor-era
    /// words and charges the sum of the runs (#1793). A resolved result takes
    /// the single path's reporting (an agreed verdict, or a decline); a verdict
    /// disagreement refuses with [`NotJudgedCause::CoinEraUnsettled`], never a
    /// take, reported over a crossed budget as a script refusal is.
    fn judge_interval(
        &self,
        vin: usize,
        input: u32,
        source: &Retained,
        shared: &Arc<TxSighashCache>,
        work: &mut WorkSpent,
        era: (ScriptFlags, CoinEraStraddle),
    ) -> Result<(), Stop> {
        let (spend_word, straddle) = era;
        let run = |word: ScriptFlags| {
            let rules = InputRules::for_verifier(
                Some(word),
                self.evaluation.memory,
                self.evaluation.work.input_limit(),
            );
            judge_input(
                shared,
                vin,
                &source.script,
                self.body.unlocking(vin),
                source.satoshis,
                &rules,
            )
        };
        match judge_across_eras(spend_word, straddle.floor_word, run) {
            AcrossEras::Resolved { result, work_spent } => {
                let charged = work.charge(self.evaluation.work, input, work_spent);
                self.execution_result(vin, input, result, charged)
            }
            AcrossEras::Unsettled { work_spent } => {
                let _ = work.charge(self.evaluation.work, input, work_spent);
                Err(self.refuse_input(
                    vin,
                    input,
                    SpendRefusal::NotJudged {
                        input,
                        cause: NotJudgedCause::CoinEraUnsettled {
                            floor: straddle.floor,
                            spend_height: straddle.spend_height,
                        },
                    },
                ))
            }
        }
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

    fn execution_result(
        &self,
        vin: usize,
        input: u32,
        result: Result<InputVerified, InputRefusal>,
        charged: Result<(), NotJudgedCause>,
    ) -> Result<(), Stop> {
        let e = match result.map_err(InputRefusal::before_evaluation) {
            Ok(_) => {
                return charged.map_err(|cause| {
                    self.refuse_input(vin, input, SpendRefusal::NotJudged { input, cause })
                })
            }
            Err(Err(error)) => {
                return Err(self.refuse_input(vin, input, SpendRefusal::Script(error.to_string())))
            }
            Err(Ok(e)) => e,
        };
        let cause = e
            .resource_limit
            .and_then(|limit| super::super::verify_refusal::work_budget_cause(input, limit));
        Err(match (cause, e.resource_limit) {
            (Some(cause), _) => {
                self.refuse_input(vin, input, SpendRefusal::NotJudged { input, cause })
            }
            (_, Some(limit)) => self.refuse_input(vin, input, SpendRefusal::Resource(limit)),
            (_, None) => self.refuse_input(vin, input, SpendRefusal::Script(e.message)),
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

impl BeefIndex {
    /// The highest proven ancestor height of the unproven source `source`
    /// (#1793): a lower bound on the protocol era its creator could sit in,
    /// since a transaction is mined after each coin it spends. Walks the atomic
    /// `prevs` edges, reading a proven ancestor's BUMP height and descending
    /// through unproven ones; a set-aside 64-byte path proves no height. In a
    /// non-atomic stream `prevs` is empty, so this is `None` and the caller
    /// takes the conservative Genesis floor. Bounded by the parsed index: each
    /// entry is visited once.
    pub(super) fn proven_floor(&self, source: &Hash32) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut stack = vec![*source];
        let mut seen = SeededHashSet::default();
        while let Some(txid) = stack.pop() {
            if !seen.insert(txid) {
                continue;
            }
            let Some(entry) = self.txs.get(&txid) else {
                continue;
            };
            for prev in &*entry.prevs {
                match self.proven_source_height(prev) {
                    Some(height) => best = Some(best.map_or(height, |b| b.max(height))),
                    None => stack.push(*prev),
                }
            }
        }
        best
    }

    /// A proven source's BUMP height, or `None` when it is unproven or its
    /// 64-byte path was set aside (CVE-2017-12842): its path proves nothing, so
    /// a spend of it is judged as an unproven source's, as the gathering reader
    /// judges it. Its txid still sits in `proven`, so only this read consults
    /// the set-aside mark. Shared by the proven-floor walk and the spend era.
    pub(super) fn proven_source_height(&self, txid: &Hash32) -> Option<u64> {
        if self.source_set_aside(txid) {
            return None;
        }
        self.proven
            .get(txid)
            .and_then(|i| crate::primitives::to_index(*i).ok())
            .and_then(|i| self.bumps.get(i))
            .map(|b| b.0)
    }
}

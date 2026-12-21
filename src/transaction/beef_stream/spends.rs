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
    /// since a transaction is mined after each coin it spends. Read from the
    /// floor its entry keeps ([`TxEntry::floor`](super::TxEntry), found once
    /// when it was written), so each spend of an unproven coin costs a
    /// constant read and a chain of unproven links is read in linear time. A
    /// set-aside 64-byte path proves no height. In a non-atomic stream `prevs`
    /// is empty, so this is `None` and the caller takes the conservative
    /// Genesis floor.
    pub(super) fn proven_floor(&self, source: &Hash32) -> Option<u64> {
        let entry = self.txs.get(source)?;
        let position = match entry.floor {
            0 => None,
            super::FLOOR_UNKEPT => self.floor_over(&entry.prevs),
            k => Some(u64::from(k - 1)),
        }?;
        self.bump_height(position)
    }

    /// The floor of the raw entry `txid` just written, kept on it when spends
    /// are checked and it is unproven (the only entries whose floor a spend
    /// reads); every other entry keeps `0`. Its parents were written before
    /// it, so their floors are final and this costs its inputs alone.
    pub(super) fn keep_floor(&mut self, txid: &Hash32) {
        if !self.check_spends || self.proven_source_height(txid).is_some() {
            return;
        }
        let Some(entry) = self.txs.get(txid) else {
            return;
        };
        let floor = kept_floor(self.floor_over(&entry.prevs));
        if let Some(entry) = self.txs.get_mut(txid) {
            entry.floor = floor;
        }
    }

    /// Every kept floor found again after a cursor is read (its bytes carry
    /// none), by the rule [`keep_floor`](Self::keep_floor) keeps them: each
    /// entry once, its unproven parents before it, on an explicit stack. On a
    /// cycle of edges (no writer produces one) the parent still being found
    /// is walked with a seen set, so the floor kept is the walk's.
    pub(super) fn rebuild_floors(&mut self) {
        let wanted: Vec<Hash32> = self
            .txs
            .iter()
            .filter(|(txid, e)| {
                e.raw && self.check_spends && self.proven_source_height(txid).is_none()
            })
            .map(|(txid, _)| *txid)
            .collect();
        for txid in &wanted {
            if let Some(e) = self.txs.get_mut(txid) {
                e.floor = FLOOR_PENDING;
            }
        }
        let mut stack: Vec<(Hash32, bool)> = Vec::new();
        for root in wanted {
            stack.push((root, false));
            while let Some((txid, expanded)) = stack.pop() {
                let Some(entry) = self.txs.get(&txid) else {
                    continue;
                };
                if !expanded {
                    if entry.floor != FLOOR_PENDING {
                        continue;
                    }
                    let prevs = entry.prevs.clone();
                    if let Some(e) = self.txs.get_mut(&txid) {
                        e.floor = FLOOR_VISITING;
                    }
                    stack.push((txid, true));
                    let pending =
                        |p: &Hash32| self.txs.get(p).is_some_and(|e| e.floor == FLOOR_PENDING);
                    stack.extend(prevs.iter().filter(|p| pending(p)).map(|p| (*p, false)));
                    continue;
                }
                // Every parent is found, save one still being found on the
                // path here (a cycle), which the read walks with a seen set.
                let floor = kept_floor(self.floor_over(&entry.prevs));
                if let Some(e) = self.txs.get_mut(&txid) {
                    e.floor = floor;
                }
            }
        }
    }

    /// The BUMP position of the highest proven height over `prevs`: a proven
    /// parent's own position, an unproven parent's kept floor, and below an
    /// unkept floor a walk with a seen set (the walk this replaced, taking each
    /// kept floor it meets). One count of [`floor_reads`] a call.
    fn floor_over(&self, prevs: &[Hash32]) -> Option<u64> {
        note_floor_read();
        let mut best: Option<u64> = None;
        let mut deeper: Vec<Hash32> = Vec::new();
        let mut seen = SeededHashSet::default();
        let step = |prev: &Hash32, best: &mut Option<u64>, deeper: &mut Vec<Hash32>| {
            let found = match self.proven_source_position(prev) {
                Some(position) => Some(position),
                None => match self.txs.get(prev).map(|e| e.floor) {
                    None | Some(0) => None,
                    Some(super::FLOOR_UNKEPT | FLOOR_PENDING | FLOOR_VISITING) => {
                        deeper.push(*prev);
                        None
                    }
                    Some(k) => Some(u64::from(k - 1)),
                },
            };
            if let Some(position) = found {
                let higher = best.is_none_or(|b| self.bump_height(position) > self.bump_height(b));
                if higher {
                    *best = Some(position);
                }
            }
        };
        for prev in prevs {
            step(prev, &mut best, &mut deeper);
        }
        while let Some(txid) = deeper.pop() {
            if !seen.insert(txid) {
                continue;
            }
            if let Some(entry) = self.txs.get(&txid) {
                for prev in &*entry.prevs {
                    step(prev, &mut best, &mut deeper);
                }
            }
        }
        best
    }

    /// The height of the BUMP at `position`.
    fn bump_height(&self, position: u64) -> Option<u64> {
        crate::primitives::to_index(position)
            .ok()
            .and_then(|i| self.bumps.get(i))
            .map(|b| b.0)
    }

    /// The position of the BUMP that proves `txid`, under the rule of
    /// [`proven_source_height`](Self::proven_source_height).
    fn proven_source_position(&self, txid: &Hash32) -> Option<u64> {
        if self.source_set_aside(txid) {
            return None;
        }
        self.proven
            .get(txid)
            .copied()
            .filter(|p| self.bump_height(*p).is_some())
    }

    /// A proven source's BUMP height, or `None` when it is unproven or its
    /// 64-byte path was set aside (CVE-2017-12842): its path proves nothing, so
    /// a spend of it is judged as an unproven source's, as the gathering reader
    /// judges it. Its txid still sits in `proven`, so only this read consults
    /// the set-aside mark. Shared by the proven-floor walk and the spend era.
    pub(super) fn proven_source_height(&self, txid: &Hash32) -> Option<u64> {
        self.proven_source_position(txid)
            .and_then(|position| self.bump_height(position))
    }
}

/// A rebuild's mark on an entry whose floor is still to be found.
const FLOOR_PENDING: u32 = u32::MAX - 1;
/// A rebuild's mark on an entry whose parents are being found.
const FLOOR_VISITING: u32 = u32::MAX - 2;

/// A found floor as [`TxEntry::floor`](super::TxEntry) keeps it: `0` for none,
/// the position + 1, or [`FLOOR_UNKEPT`](super::FLOOR_UNKEPT) when that does
/// not fit below the marks.
fn kept_floor(position: Option<u64>) -> u32 {
    position.map_or(0, |p| {
        u32::try_from(p.saturating_add(1))
            .ok()
            .filter(|k| *k < FLOOR_VISITING)
            .unwrap_or(super::FLOOR_UNKEPT)
    })
}

// A `#[cfg(test)]` count of the floor reads ([`BeefIndex::floor_over`]): one
// a transaction in a straight or resumed reading, so a test pins that no
// floor is found twice. Off `cfg(test)` the count is not kept.
#[cfg(test)]
thread_local! {
    static FLOOR_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The floor reads since the thread began; a test reads it before and after.
#[cfg(test)]
pub(super) fn floor_reads() -> u64 {
    FLOOR_READS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_floor_read() {
    FLOOR_READS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(not(test))]
fn note_floor_read() {}

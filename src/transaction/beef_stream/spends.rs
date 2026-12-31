//! Script checks shared by in-order and deferred transactions. The index
//! retains only the requested outputs; one sighash cache serves all inputs.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::bsv::sighash::{BorrowedSighashCache, SighashTx, SighashView};
use crate::primitives::SeededHashSet;
use crate::script::{NotJudgedCause, ScriptFlags, Spend};
use crate::transaction::spending::{judge_input, InputRefusal, InputRules, InputVerified};
use crate::transaction::verification_flags::{
    coin_era_straddle, judge_across_eras, AcrossEras, CoinEraStraddle,
};

use super::budget::WorkSpent;
use super::deferred::HeldInput;
use super::door::Over;
use super::{
    BeefIndex, ChainTip, Evaluation, Hash32, Matured, MiningCheck, Retained, SpendRefusal, Stop,
    TxFields, MAX_MONEY,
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
        let shared = BorrowedSighashCache::new(StreamTx(body));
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
            if let Some(matured) = parent.matured {
                self.check_maturity(&input, vin, matured)?;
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
    fn check_maturity(&self, input: &HeldInput, vin: usize, matured: Matured) -> Result<(), Stop> {
        // A coinbase matures 100 blocks on, a confiscation transaction 1000
        // (sibling BLOCK-CONSENSUS.md:68; node consensus/consensus.h:75,79;
        // premature confiscation spend node validation.cpp REJECT_INVALID).
        let (threshold, height, check, why): (u64, u64, MiningCheck, SpendRefusal) = match matured {
            Matured::Coinbase(h) => (
                100,
                h,
                MiningCheck::CoinbaseMaturity,
                SpendRefusal::PrematureCoinbase { height: h },
            ),
            Matured::Confiscation(h) => (
                1_000,
                h,
                MiningCheck::ConfiscationMaturity,
                SpendRefusal::PrematureConfiscation { height: h },
            ),
        };
        let context = self.tip.ok_or(Stop::Unverifiable {
            offset: input.at,
            txid: *self.txid,
            input: Some(vin as u32),
            check,
        })?;
        if (u64::from(context.height) + 1)
            .checked_sub(height)
            .is_none_or(|depth| depth < threshold)
        {
            return Err(self.refuse(input.at, Some(vin as u32), why));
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
        shared: &dyn SighashView,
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
        // In the default mode a coin a BUMP proves below the chain's Genesis
        // height is judged by its era: the first evaluation allows any number
        // of OP_ELSE for one OP_IF, which the pre-Genesis re-check keeps.
        let rules = InputRules::for_verifier(
            flags,
            self.evaluation.memory,
            self.evaluation.work.input_limit(),
        )
        .with_coin_before_genesis(self.before_genesis(source_height));
        let judged = judge_input(
            shared,
            vin,
            &source.script,
            self.body.unlocking(vin),
            source.satoshis,
            &rules,
        );
        let mut result = judged.result;
        let mut total_work = judged.work_spent;
        if result.is_ok() && self.before_genesis(source_height) {
            // The second evaluation runs under the input budget left after the
            // first and its work is added to the input's, so the configured
            // budget holds both (#1899); a budget it exhausts is a decline
            // (its error carries a resource limit), never a verdict.
            let remaining = self
                .evaluation
                .work
                .input_limit()
                .map(|limit| limit.saturating_sub(judged.work_spent));
            let (refused, extra) = Spend::pre_genesis_refusal(
                shared,
                vin,
                &source.script,
                self.body.unlocking(vin),
                source.satoshis,
                self.evaluation.memory,
                remaining,
            );
            total_work = total_work.saturating_add(extra);
            if let Some(error) = refused {
                result = Err(if error.resource_limit.is_some() {
                    InputRefusal::Declined(Box::new(error))
                } else {
                    InputRefusal::Invalid(Box::new(error))
                });
            }
        }
        let charged = work.charge(self.evaluation.work, input, total_work);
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
        shared: &dyn SighashView,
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

/// A streamed body's own fields read by reference for the sighash midstates,
/// each output's locking script taken as borrowed bytes so no output script is
/// cloned into the cache: the streaming reader holds each script about once.
struct StreamTx<'a, T: TxFields>(&'a T);

impl<T: TxFields> SighashTx for StreamTx<'_, T> {
    fn version(&self) -> i32 {
        self.0.version().cast_signed()
    }
    fn locktime(&self) -> u32 {
        self.0.lock_time()
    }
    fn input_count(&self) -> usize {
        self.0.input_count()
    }
    fn input_txid(&self, i: usize) -> [u8; 32] {
        self.0.input(i).prev
    }
    fn input_output_index(&self, i: usize) -> u32 {
        self.0.input(i).vout
    }
    fn input_sequence(&self, i: usize) -> u32 {
        self.0.input(i).sequence
    }
    fn input_script(&self, i: usize) -> &[u8] {
        self.0.unlocking(i)
    }
    fn output_count(&self) -> usize {
        self.0.output_count()
    }
    fn output_satoshis(&self, i: usize) -> u64 {
        self.0.output(i).1
    }
    fn output_script(&self, i: usize) -> &[u8] {
        self.0.output(i).2
    }
}

/// The P2SH output rule of an unproven transaction: an output of the P2SH
/// form is refused from the Genesis height on. The rule reads the next block's
/// height even when every proven ancestor of the transaction lies below the
/// Genesis height. A transaction mined below that height is presented with its
/// proof.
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

/// The confiscation form of an unproven transaction: a transaction whose
/// first locking script begins with the bytes `00 6a 04 63 66 74 78` is a
/// confiscation transaction (bitcoin-sv v1.2.3 `src/frozentxo_db.cpp:614-636`,
/// the head of `CheckTxInputs` at `src/validation.cpp:2562-2587`). The node
/// takes one only when it is on its confiscation whitelist; no library holds
/// that list, so the reader declines the transaction (never refuses it as
/// invalid: a node that holds the list may take it). A caller that holds the
/// whitelist judges it through [`crate::transaction::check_inputs`]. The
/// maturity that belongs to this form, where an unproven ancestor in the same
/// bundle makes a spent coin, is subsumed by this decline: that ancestor is
/// itself a confiscation transaction and is declined here when it is folded.
pub(super) fn refuse_confiscation<T: TxFields>(txid: &Hash32, body: &T) -> Result<(), Stop> {
    if body.output_count() >= 1 {
        let (at, _, script) = body.output(0);
        if crate::transaction::checks::is_confiscation_script(script) {
            return Err(Stop::Spend {
                offset: at,
                txid: *txid,
                input: None,
                why: SpendRefusal::NotJudged {
                    input: 0,
                    cause: NotJudgedCause::Confiscation,
                },
            });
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

impl BeefIndex {
    /// The highest proven ancestor height of the unproven source `source`
    /// (#1793): a lower bound on the protocol era its creator could sit in,
    /// since a transaction is mined after each coin it spends. The walk
    /// ([`proven_floor_walk`](Self::proven_floor_walk)) is the truth; while
    /// the index keeps its floors ([`BeefIndex::floors_kept`](super::BeefIndex))
    /// the floor its entry keeps ([`TxEntry::floor`](super::TxEntry), found
    /// once when it was written) is read in its place, in constant time. A
    /// set-aside 64-byte path proves no height. In a non-atomic stream `prevs`
    /// is empty, so this is `None` and the caller takes the conservative
    /// Genesis floor.
    pub(super) fn proven_floor(&self, source: &Hash32) -> Option<u64> {
        if !self.floors_kept {
            return self.proven_floor_walk(source);
        }
        let entry = self.txs.get(source)?;
        let position = match entry.floor {
            0 => None,
            FLOOR_UNKEPT => self.floor_over(&entry.prevs),
            k => Some(u64::from(k - 1)),
        }?;
        self.bump_height(position)
    }

    /// The walk: every unproven ancestor of `source` visited with a seen set,
    /// nothing kept, reading a proven ancestor's BUMP height and descending
    /// through unproven ones. Each entry is visited once.
    pub(super) fn proven_floor_walk(&self, source: &Hash32) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut stack = vec![*source];
        let mut seen = SeededHashSet::default();
        while let Some(txid) = stack.pop() {
            note_floor_step();
            if !seen.insert(txid) {
                continue;
            }
            let Some(entry) = self.txs.get(&txid) else {
                continue;
            };
            for prev in &*entry.prevs {
                note_floor_step();
                match self.proven_source_height(prev) {
                    Some(height) => best = Some(best.map_or(height, |b| b.max(height))),
                    None => stack.push(*prev),
                }
            }
        }
        best
    }

    /// The floor of the raw entry `txid` just written, kept on it while the
    /// index keeps floors and it is unproven (the only entries whose floor a
    /// spend reads); every other entry keeps `0`. A kept floor stays the
    /// walk's only while every parent it was found from is raw (a raw entry
    /// stays as read): under spend checks `sources` refuses an entry whose
    /// parent is absent or txid-only before it is written. The guard below,
    /// turning the floors off at such a parent, is a defence no door reaches.
    pub(super) fn keep_floor(&mut self, txid: &Hash32) {
        if !self.floors_kept || self.proven_source_position(txid).is_some() {
            return;
        }
        let Some(entry) = self.txs.get(txid) else {
            return;
        };
        if !entry.prevs.iter().all(|p| self.is_raw(p)) {
            self.floors_off();
            return;
        }
        let floor = kept_floor(self.floor_over(&entry.prevs));
        if let Some(entry) = self.txs.get_mut(txid) {
            entry.floor = floor;
        }
    }

    /// The floors stop being kept (the flag [`BeefIndex::floors_kept`](super::BeefIndex),
    /// on from a spend-checking start): every kept floor cleared, and from now on
    /// each floor is the walk's. Taken when the index reaches a state no
    /// straight reading reaches: a BUMP folded while an entry stands, or a
    /// cursor that draws a cycle of edges or an edge to a parent that is not
    /// raw (and the defence of [`keep_floor`](Self::keep_floor)).
    pub(super) fn floors_off(&mut self) {
        if !self.floors_kept {
            return;
        }
        self.floors_kept = false;
        for (_, entry) in self.txs.iter_mut() {
            entry.floor = 0;
        }
    }

    /// Every kept floor found again after a cursor is read (its bytes carry
    /// none), when the index read is one a straight reading reaches: one
    /// linear pass, a post-order walk on an explicit stack of the path (each
    /// entry expanded once, each edge read twice), the marks in the entry's
    /// own floor. An edge of an unproven raw entry to a parent that is absent
    /// or txid-only, or one that closes a cycle, turns the floors off
    /// ([`floors_off`](Self::floors_off)): each floor is then the walk's.
    pub(super) fn rebuild_floors(&mut self) {
        self.floors_kept = self.check_spends;
        let wanted: Vec<Hash32> = self
            .txs
            .iter()
            .filter(|(txid, e)| e.raw && self.proven_source_position(txid).is_none())
            .map(|(txid, _)| *txid)
            .collect();
        for (_, entry) in self.txs.iter_mut() {
            entry.floor = 0;
        }
        if !self.floors_kept {
            return;
        }
        for txid in &wanted {
            self.set_floor(txid, FLOOR_PENDING);
        }
        let mut path: Vec<(Hash32, usize)> = Vec::new();
        for root in wanted {
            if self.txs.get(&root).map(|e| e.floor) != Some(FLOOR_PENDING) {
                continue;
            }
            self.set_floor(&root, FLOOR_VISITING);
            path.push((root, 0));
            while let Some((txid, next)) = path.last().copied() {
                note_floor_step();
                let Some(entry) = self.txs.get(&txid) else {
                    self.floors_off();
                    return;
                };
                let Some(prev) = entry.prevs.get(next).copied() else {
                    // Every parent is final: the floor is found from them.
                    path.pop();
                    let floor = kept_floor(self.floor_over(&entry.prevs));
                    self.set_floor(&txid, floor);
                    continue;
                };
                if let Some(top) = path.last_mut() {
                    top.1 = next + 1;
                }
                match self.txs.get(&prev) {
                    Some(p) if p.raw => match p.floor {
                        FLOOR_PENDING => {
                            self.set_floor(&prev, FLOOR_VISITING);
                            path.push((prev, 0));
                        }
                        FLOOR_VISITING => {
                            self.floors_off();
                            return;
                        }
                        _ => {}
                    },
                    _ => {
                        self.floors_off();
                        return;
                    }
                }
            }
        }
    }

    /// `txid`'s entry keeps `floor`.
    fn set_floor(&mut self, txid: &Hash32, floor: u32) {
        if let Some(entry) = self.txs.get_mut(txid) {
            entry.floor = floor;
        }
    }

    /// `txid` is a raw entry of the index.
    pub(super) fn is_raw(&self, txid: &Hash32) -> bool {
        self.txs.get(txid).is_some_and(|e| e.raw)
    }

    /// The BUMP position of the highest proven height over `prevs`, every
    /// parent's floor final: a proven parent's own position, an unproven
    /// parent's kept floor, and below an unkept floor a walk with a seen set
    /// taking each kept floor it meets. One count of `floor_reads` a call.
    fn floor_over(&self, prevs: &[Hash32]) -> Option<u64> {
        note_floor_read();
        let mut best: Option<u64> = None;
        let mut deeper: Vec<Hash32> = Vec::new();
        let mut seen = SeededHashSet::default();
        let step = |prev: &Hash32, best: &mut Option<u64>, deeper: &mut Vec<Hash32>| {
            note_floor_step();
            let found = match self.proven_source_position(prev) {
                Some(position) => Some(position),
                None => match self.txs.get(prev).map(|e| e.floor) {
                    None | Some(0) => None,
                    Some(FLOOR_UNKEPT) => {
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
            note_floor_step();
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
    /// [`proven_source_height`](Self::proven_source_height): the LAST BUMP that
    /// carries `txid` at level 0 (its greatest written position), as
    /// `Beef::find_bump` and the in-memory `Transaction::verify` take it, so
    /// that this crate's by-txid proof reads all pick one path the same way
    /// (`docs/CONTRACTS.md`). `proven` holds the earliest carrier; the greater
    /// later position, when one exists, is read in O(1) from
    /// [`proven_last`](Self::proven_last), never a scan of `proven_again`. A
    /// body carrying two BUMPs for one txid is unreachable honestly (a txid
    /// confirms in at most one main-chain block) and is refused on the stale
    /// BUMP's uncarried root whichever height this picks, so the choice cannot
    /// flip an honest verdict.
    fn proven_source_position(&self, txid: &Hash32) -> Option<u64> {
        if self.source_set_aside(txid) {
            return None;
        }
        let earliest = self.proven.get(txid).copied()?;
        // A `proven_last` entry is always a real later carrier of `txid`, so a
        // missing or stale one only reverts toward the earliest carrier and
        // never names a BUMP that does not carry `txid`; `bump_height` below
        // validates the position regardless.
        let last = self
            .proven_last
            .get(txid)
            .map_or(earliest, |later| earliest.max(*later));
        Some(last).filter(|p| self.bump_height(*p).is_some())
    }

    /// Records `position` as a later carrier of `txid` for the O(1)
    /// last-carrier read of
    /// [`proven_source_position`](Self::proven_source_position). Called
    /// wherever a pair enters [`proven_again`](Self::proven_again) — the fold
    /// ([`fold_bump_bounded`](Self::fold_bump_bounded)) and a cursor load
    /// (`read_index_proofs`). Kept only when the index checks spends (the
    /// read's only caller), so the structure reader holds no such table; the
    /// entry is grown through the ledger (`held_bytes` counts it) and keeps
    /// the greatest position whatever the order a pair arrives in. The fold
    /// judges its cost as one with the other tables' before any is grown.
    pub(super) fn note_later_carrier(&mut self, txid: Hash32, position: u64) -> Result<(), Over> {
        if !self.check_spends {
            return Ok(());
        }
        if self
            .proven_last
            .get(&txid)
            .is_none_or(|held| position > *held)
        {
            let Self {
                ledger,
                proven_last,
                ..
            } = self;
            proven_last.put(ledger, txid, position)?;
        }
        Ok(())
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

/// A [`TxEntry::floor`](super::TxEntry) not kept, a position too large for
/// the field: its read walks the ancestry, taking each kept floor it meets.
pub(super) const FLOOR_UNKEPT: u32 = u32::MAX;

/// A rebuild's mark on an entry whose floor is still to be found.
const FLOOR_PENDING: u32 = u32::MAX - 1;
/// A rebuild's mark on an entry whose parents are being found.
const FLOOR_VISITING: u32 = u32::MAX - 2;

/// A found floor as [`TxEntry::floor`](super::TxEntry) keeps it: `0` for none,
/// the position + 1, or [`FLOOR_UNKEPT`] when that does
/// not fit below the marks.
fn kept_floor(position: Option<u64>) -> u32 {
    position.map_or(0, |p| {
        u32::try_from(p.saturating_add(1))
            .ok()
            .filter(|k| *k < FLOOR_VISITING)
            .unwrap_or(FLOOR_UNKEPT)
    })
}

// `#[cfg(test)]` counts of the floor code: the floor reads
// ([`BeefIndex::floor_over`]), one a transaction in a straight or resumed
// reading, and the steps (every entry visited and every edge read by the
// floor code, its inner loops and the walk included), so a test bounds the
// work by the entries and edges. Off `cfg(test)` neither is kept.
#[cfg(test)]
thread_local! {
    static FLOOR_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FLOOR_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The floor reads since the thread began; a test reads it before and after.
#[cfg(test)]
pub(super) fn floor_reads() -> u64 {
    FLOOR_READS.with(std::cell::Cell::get)
}

/// The floor code's steps since the thread began.
#[cfg(test)]
pub(super) fn floor_steps() -> u64 {
    FLOOR_STEPS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_floor_read() {
    FLOOR_READS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(test)]
fn note_floor_step() {
    FLOOR_STEPS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(not(test))]
fn note_floor_read() {}

#[cfg(not(test))]
fn note_floor_step() {}

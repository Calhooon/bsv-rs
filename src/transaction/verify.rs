//! The whole-transaction SPV walk, with an optional chain-derived script word.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Arc;

use crate::block::ChainParams;
use crate::primitives::bsv::sighash::TxSighashCache;
use crate::script::{NotJudgedCause, ScriptFlags, Spend};
use crate::{Error, Result};

use super::amount::{add_amount, require_satoshi_amount};
use super::merkle_path_verify::ProofRead;
use super::proof_ambiguity::is_ambiguous_merkle_leaf;
use super::source_link::source_named_otherwise;
use super::spending::{judge_input, sighash_of, InputRules};
use super::transaction::refuse_no_transaction;
use super::verification_flags::{
    coin_era_straddle, judge_across_eras, AcrossEras, CoinEraStraddle,
};
use super::{ChainTracker, FeeModel, Transaction, TransactionOutput, WorkBudget};
use crate::primitives::{SeededHashMap, SeededHashSet};

impl Transaction {
    /// SPV verification with the node's standard word derived per input from
    /// `chain`, the tracker's tip + 1 and the source's BUMP height. With no tip,
    /// the latest era in `chain` applies. An unproven source is judged under
    /// every protocol era its proven-floor interval touches, taken only when
    /// every era agrees it spends; a verdict disagreement is
    /// [`Error::TransactionNotJudged`] with [`NotJudgedCause::CoinEraUnsettled`]
    /// (#1793), never a take. Unsupported chain facts return
    /// [`Error::TransactionNotJudged`].
    ///
    /// The graph, proof, value, fee and resource behavior is [`Self::verify`]'s.
    /// Proven transactions still use their verified proof without executing
    /// their scripts. The original method retains SDK default evaluation. As
    /// [`Self::verify`], this door does not apply the node's mining checks
    /// (coinbase maturity, the confiscation maturity of a proven in-bundle
    /// confiscation maker's coin, finality, the pay-to-script-hash output rule,
    /// the confiscation form); those are the streaming reader's, applied
    /// against a chain tip ([`super::verify_stream`]).
    ///
    /// # Errors
    /// Propagates tracker and proof failures, unavailable source data and fee
    /// errors. Script failures are transaction errors; unsupported chain facts
    /// are [`Error::TransactionNotJudged`], and a local memory limit remains
    /// [`Error::ScriptEvaluationDeclined`].
    pub async fn verify_with_chain_params(
        &self,
        chain_tracker: &dyn ChainTracker,
        fee_model: Option<&dyn FeeModel>,
        memory_limit: Option<usize>,
        chain: &ChainParams,
    ) -> Result<bool> {
        self.verify_with_chain_params_and_work_budget(
            chain_tracker,
            fee_model,
            memory_limit,
            None,
            chain,
        )
        .await
    }

    /// SPV verification with an optional local work budget per input.
    ///
    /// Uses SDK default evaluation, as [`Self::verify`], with `work_limit` in
    /// [`crate::script::SpendParams::work_limit`] units: reached opcodes plus
    /// bytes hashed, charged before the work. `None` is the default and keeps
    /// the reference's unbounded behavior; the reference's `verify` has no
    /// work bound. This is a door's policy, not a clock or consensus rule:
    /// it cannot interrupt an arithmetic opcode already running.
    ///
    /// # Errors
    /// As [`Self::verify`]. Work exhaustion returns
    /// [`Error::TransactionNotJudged`] with
    /// [`crate::script::NotJudgedCause::WorkBudgetExceeded`], naming the input,
    /// budget and work already charged. Memory declines keep their class.
    pub async fn verify_with_work_budget(
        &self,
        chain_tracker: &dyn ChainTracker,
        fee_model: Option<&dyn FeeModel>,
        memory_limit: Option<usize>,
        work_limit: Option<u64>,
    ) -> Result<bool> {
        verify(
            self,
            chain_tracker,
            fee_model,
            memory_limit,
            WorkBudget::NONE.with_per_input(work_limit),
            None,
        )
        .await
    }

    /// Chain-parameter SPV verification with an optional local work budget per input.
    ///
    /// The word selection is [`Self::verify_with_chain_params`]'s; the budget,
    /// default `None`, accounting and resource refusal are
    /// [`Self::verify_with_work_budget`]'s. The reference's `verify` has no
    /// work bound; callers set this local policy at each service door.
    ///
    /// # Errors
    /// As [`Self::verify_with_chain_params`], with work exhaustion returned as
    /// [`Error::TransactionNotJudged`] carrying
    /// [`crate::script::NotJudgedCause::WorkBudgetExceeded`].
    pub async fn verify_with_chain_params_and_work_budget(
        &self,
        chain_tracker: &dyn ChainTracker,
        fee_model: Option<&dyn FeeModel>,
        memory_limit: Option<usize>,
        work_limit: Option<u64>,
        chain: &ChainParams,
    ) -> Result<bool> {
        verify(
            self,
            chain_tracker,
            fee_model,
            memory_limit,
            WorkBudget::NONE.with_per_input(work_limit),
            Some(chain),
        )
        .await
    }

    /// SPV verification with per-input and per-transaction local work bounds.
    ///
    /// The defaults and accounting are [`Self::verify_with_work_budget`]'s.
    /// Each unproven transaction gets a fresh total, charged after each input
    /// in verification order. A proof does not execute or charge its scripts.
    /// `work.per_stream` bounds the total across every unproven transaction
    /// of this walk (this transaction and its unproven ancestry), charged in
    /// the walk's order (#1724).
    ///
    /// # Errors
    /// As [`Self::verify_with_work_budget`]. Crossing `work.per_transaction`
    /// returns [`Error::TransactionNotJudged`] with
    /// [`crate::script::NotJudgedCause::TransactionWorkBudgetExceeded`], naming
    /// the crossing input, the limit and the total including that input;
    /// crossing `work.per_stream` returns it with
    /// [`crate::script::NotJudgedCause::StreamWorkBudgetExceeded`].
    pub async fn verify_with_work_budgets(
        &self,
        chain_tracker: &dyn ChainTracker,
        fee_model: Option<&dyn FeeModel>,
        memory_limit: Option<usize>,
        work: WorkBudget,
    ) -> Result<bool> {
        verify(self, chain_tracker, fee_model, memory_limit, work, None).await
    }

    /// Chain-parameter verification with both local work bounds.
    ///
    /// The word selection is [`Self::verify_with_chain_params`]'s; accounting
    /// and per-transaction totals are [`Self::verify_with_work_budgets`]'s.
    ///
    /// # Errors
    /// As [`Self::verify_with_chain_params_and_work_budget`], with
    /// [`crate::script::NotJudgedCause::TransactionWorkBudgetExceeded`] when
    /// the transaction total crosses its bound.
    pub async fn verify_with_chain_params_and_work_budgets(
        &self,
        chain_tracker: &dyn ChainTracker,
        fee_model: Option<&dyn FeeModel>,
        memory_limit: Option<usize>,
        work: WorkBudget,
        chain: &ChainParams,
    ) -> Result<bool> {
        verify(
            self,
            chain_tracker,
            fee_model,
            memory_limit,
            work,
            Some(chain),
        )
        .await
    }
}

struct Evaluation<'a> {
    chain: Option<&'a ChainParams>,
    tip_height: Option<u32>,
    genesis_height: u64,
    memory_limit: Option<usize>,
    work: WorkBudget,
    fee_model: Option<&'a dyn FeeModel>,
}

struct Source<'a> {
    txid: String,
    output: &'a TransactionOutput,
    satoshis: u64,
    height: Option<u32>,
}

/// One input of the transaction under verification, with its source and the
/// resolved script bytes: the context the default-mode pre-Genesis re-check and
/// the across-era judging share (#1793).
struct InputCtx<'a, 'b> {
    tx: &'a Transaction,
    vin: usize,
    source: &'a Source<'b>,
    shared: &'a Arc<TxSighashCache>,
    lock: &'a [u8],
    unlock: &'a [u8],
}

pub(super) async fn verify(
    root: &Transaction,
    tracker: &dyn ChainTracker,
    fee_model: Option<&dyn FeeModel>,
    memory_limit: Option<usize>,
    work: WorkBudget,
    chain: Option<&ChainParams>,
) -> Result<bool> {
    // One reading of the tracker's tip for the whole walk (#817), and of the
    // pairs its proofs hash and the roots it answers valid (#93).
    let mut read = ProofRead::default();
    let evaluation = Evaluation {
        chain,
        tip_height: if chain.is_some() {
            tracker.mining_tip().await?.map(|t| t.height)
        } else {
            None
        },
        genesis_height: 0,
        memory_limit,
        work,
        fee_model,
    };
    let by_txid = root.reachable_by_txid();
    let evaluation = Evaluation {
        genesis_height: genesis_height(chain, tracker, &by_txid).await,
        ..evaluation
    };
    let mut verified = SeededHashSet::default();
    // A queue, read from its front, as the reference's walk is
    // (`txQueue[queueIndex++]`, `Transaction.ts:1747-1749` at
    // `ts-stack@edf6e03`, each source pushed at its input, `:1385-1387`):
    // of two refusals in two transactions of one graph the one named is the
    // reference's (inside one transaction every source and amount is read
    // before any script, the #848 row's stated order) (#817; a stack until
    // then, the later input's branch judged ahead).
    let mut queue = VecDeque::from([root.id()]);
    // The walk's stream total (#1724): every unproven transaction's charges.
    let mut stream_total = 0;
    let floors = Floors::new(&by_txid);
    while let Some(txid) = queue.pop_front() {
        if !verified.insert(txid.clone()) {
            continue;
        }
        let Some(tx) = by_txid.get(&txid).copied() else {
            continue;
        };
        refuse_no_transaction(tx, &txid)?;
        if proven(tx, &txid, tracker, &mut read).await? {
            continue;
        }
        if !evaluation.unproven(tx, &floors, &verified, &mut queue, &mut stream_total)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The chain's Genesis height for the default mode (GHSA-h4m7-c6p8-725m):
/// the tracker's tip's when its `mining_tip` names one, mainnet's otherwise
/// (also when it fails). Asked once, and only when no chain parameters are
/// given and a reachable transaction carries a merkle path.
async fn genesis_height(
    chain: Option<&ChainParams>,
    tracker: &dyn ChainTracker,
    reachable: &SeededHashMap<String, &Transaction>,
) -> u64 {
    let mainnet = u64::from(ChainParams::mainnet().genesis_height);
    // Only a path the ambiguous-length rule does not set aside gives a height:
    // a 64-byte transaction's path proves nothing (CVE-2017-12842,
    // `is_ambiguous_merkle_leaf`), so a spend that follows such a source is
    // judged as an unproven source's, and the tracker's tip is not asked for it.
    if chain.is_some()
        || !reachable
            .values()
            .any(|tx| tx.merkle_path.is_some() && !is_ambiguous_merkle_leaf(tx.wire_len()))
    {
        return mainnet;
    }
    match tracker.mining_tip().await {
        Ok(Some(tip)) => u64::from(tip.genesis_height),
        _ => mainnet,
    }
}

async fn proven(
    tx: &Transaction,
    txid: &str,
    tracker: &dyn ChainTracker,
    read: &mut ProofRead,
) -> Result<bool> {
    let Some(path) = &tx.merkle_path else {
        return Ok(false);
    };
    // CVE-2017-12842 (the fourth way): a transaction whose serialized length
    // equals a merkle inner node's (two concatenated child hashes) has a txid
    // that cannot be told from one, so its merkle path is NOT used as proof
    // (`proof_ambiguity::is_ambiguous_merkle_leaf`, the shared rule). It is not
    // proven by that path; the walk judges it as an unproven transaction, its
    // inputs' sources required the way any unproven transaction's are. The
    // claim's consistency is still judged first: a path that does not bind this
    // txid is a false claim, refused in the words every version used (the
    // `compute_root` refusal) before the entry is set aside.
    if is_ambiguous_merkle_leaf(tx.wire_len()) {
        path.compute_root(Some(tx.txid()))?;
        return Ok(false);
    }
    // The reference's `MerklePath.verify` (`MerklePath.ts:476-500`, #734): an
    // offset-0 proof under 100 blocks deep is not proven.
    if path.verify_at(tx.txid(), tracker, read).await? {
        Ok(true)
    } else {
        Err(Error::TransactionError(format!(
            "Invalid merkle path for transaction {txid}"
        )))
    }
}

/// An input's source amount, refused when absent or past 21e14 and summed
/// into the input total, refused past 21e14, as the reference's
/// `#verifyTransactionInputs` reads it (`requireSatoshiAmount` and
/// `addSatoshiAmount`, `ts-stack@edf6e03` `Transaction.ts:1414-1418`); an
/// absent amount was read as 0 and the total bounded by `u64` until #848's
/// fold.
fn source_amount(output: &TransactionOutput, vin: usize, total: &mut u64) -> Result<u64> {
    let satoshis = require_satoshi_amount(output.satoshis, &format!("Input {vin} source amount"))?;
    *total = add_amount(*total, satoshis, "Transaction input total")?;
    Ok(satoshis)
}

/// The output total, each amount refused when absent or past 21e14 and the
/// total past 21e14, read before any input as the reference's
/// `#validateUnminedTransactionStructure` reads it (`#totalVerifiedOutputs`,
/// `Transaction.ts:1367`, `:1464-1474`); an absent amount was read as 0 and
/// the outputs read after the inputs until #848's fold.
fn output_total(tx: &Transaction) -> Result<u64> {
    tx.outputs()
        .iter()
        .enumerate()
        .try_fold(0u64, |total, (index, output)| {
            let amount =
                require_satoshi_amount(output.satoshis, &format!("Output {index} amount"))?;
            add_amount(total, amount, "Transaction output total")
        })
}

/// An input that links no source (#848's fold): refused in the reference's
/// words (`Transaction.ts:1401-1404`), whether or not the txid it names is
/// another input's source; until the fold it was judged against that source
/// when one was reachable.
fn refuse_unlinked_input(
    tx: &Transaction,
    input: &super::TransactionInput,
    vin: usize,
) -> Result<()> {
    if input.source_transaction.is_none() {
        return Err(Error::TransactionError(format!(
            "Verification failed because the input at index {vin} of transaction {} is \
             missing an associated source transaction. This source transaction is required \
             for transaction verification because there is no merkle proof for the \
             transaction spending a UTXO it contains.",
            tx.id()
        )));
    }
    Ok(())
}

/// The reference's unmined-transaction structure check for a repeated input
/// outpoint, ported: refused in the reference's words, before the fee and the
/// scripts, as `ts-stack@edf6e03` `Transaction.ts:1358-1364`
/// (`#validateUnminedTransactionStructure`, run at `:1654`) and the Go SDK do
/// (`go-sdk@2ca481c` `spv/verify.go:475-482`), and as the node
/// (SV Node `src/validation.cpp:632-635`), the crate's own
/// [`super::check_regular_transaction`] and the streaming reader's
/// `check_transaction` already do. The outpoint is the input's named source
/// txid (`get_source_txid`, the reference's `sourceTXID ?? sourceTransaction.id()`)
/// and its output index; an input that names neither a txid nor a source is left
/// to [`refuse_unlinked_input`] and the #848 check in [`sources`], which name it.
fn refuse_duplicate_outpoint(tx: &Transaction) -> Result<()> {
    let mut seen = SeededHashSet::default();
    for input in tx.inputs() {
        let Ok(txid) = input.get_source_txid() else {
            continue;
        };
        if !seen.insert((txid, input.source_output_index)) {
            return Err(Error::TransactionError(format!(
                "Verification failed because transaction {} spends outpoint {}:{} more than once.",
                tx.id(),
                txid,
                input.source_output_index
            )));
        }
    }
    Ok(())
}

fn sources<'a>(
    tx: &Transaction,
    by_txid: &SeededHashMap<String, &'a Transaction>,
) -> Result<(Vec<Source<'a>>, u64)> {
    let mut sources = Vec::with_capacity(tx.inputs().len());
    let mut total = 0u64;
    for (vin, input) in tx.inputs().iter().enumerate() {
        let missing = || Error::TransactionError(format!("Input {vin} has no source transaction"));
        let out_of_bounds =
            || Error::TransactionError(format!("Input {vin} source output index out of bounds"));
        refuse_unlinked_input(tx, input, vin)?;
        // A linked source under another txid (#848): refused where the
        // reference refuses it (`Transaction.ts:1410-1432`), after the linked
        // source's output is found and its amount checked and summed,
        // whatever the source holds (no exemption for a descriptor without
        // inputs) and whether or not the named txid is another reachable
        // transaction's.
        if let Some(linked) = source_named_otherwise(input) {
            let output = linked
                .outputs()
                .get(input.source_output_index as usize)
                .ok_or_else(out_of_bounds)?;
            source_amount(output, vin, &mut total)?;
            return Err(Error::TransactionError(format!(
                "Verification failed because input {vin} of transaction {} does not reference \
                 its supplied source transaction.",
                tx.id()
            )));
        }
        // The walk is by txid text; `get_source_txid` answers a `Txid` since
        // #843, written here as its 64 lower-case digits (a source's own id
        // is lower case too).
        let txid = input.get_source_txid().map_err(|_| missing())?.to_string();
        let source = by_txid.get(&txid).copied().ok_or_else(missing)?;
        refuse_no_transaction(source, &txid)?;
        let output = source
            .outputs()
            .get(input.source_output_index as usize)
            .ok_or_else(out_of_bounds)?;
        let satoshis = source_amount(output, vin, &mut total)?;
        sources.push(Source {
            txid,
            output,
            satoshis,
            // A set-aside 64-byte path (CVE-2017-12842,
            // `is_ambiguous_merkle_leaf`) proves nothing, so it gives no height
            // and the coin is judged as an unproven source's, exactly as the
            // streaming reader judges it.
            height: source
                .merkle_path
                .as_ref()
                .filter(|_| !is_ambiguous_merkle_leaf(source.wire_len()))
                .map(|p| p.block_height),
        });
    }
    Ok((sources, total))
}

impl Evaluation<'_> {
    #[allow(clippy::cast_possible_truncation, reason = "input index fits u32")]
    fn unproven(
        &self,
        tx: &Transaction,
        floors: &Floors<'_>,
        verified: &SeededHashSet<String>,
        queue: &mut VecDeque<String>,
        stream_total: &mut u64,
    ) -> Result<bool> {
        refuse_duplicate_outpoint(tx)?;
        let output_total = output_total(tx)?;
        let (sources, input_total) = sources(tx, floors.by_txid)?;
        if let Some(model) = self.fee_model {
            if input_total.saturating_sub(output_total) < model.compute_fee(tx)? {
                return Err(Error::TransactionError("Fee is too low".to_string()));
            }
        }
        let shared = sighash_of(tx)?;
        let mut work_spent = 0;
        for (vin, source) in sources.into_iter().enumerate() {
            let work = self.input(tx, vin, &source, &shared, floors)?;
            self.work
                .charge_stream(&mut work_spent, stream_total, vin as u32, work)
                .map_err(|cause| Error::TransactionNotJudged {
                    txid: Box::new(tx.txid()),
                    input_index: vin,
                    cause,
                })?;
            if !verified.contains(&source.txid) {
                queue.push_back(source.txid);
            }
        }
        Ok(output_total <= input_total)
    }

    fn input(
        &self,
        tx: &Transaction,
        vin: usize,
        source: &Source<'_>,
        shared: &Arc<TxSighashCache>,
        floors: &Floors<'_>,
    ) -> Result<u64> {
        let flags = self
            .chain
            .map(|chain| {
                super::verification_flags::verification_flags(chain, self.tip_height, source.height)
                    .map_err(|cause| Error::TransactionNotJudged {
                        txid: Box::new(tx.txid()),
                        input_index: vin,
                        cause,
                    })
            })
            .transpose()?;
        let input = tx.inputs().get(vin);
        let unlocking = input
            .and_then(|i| i.unlocking_script.as_ref())
            .ok_or_else(|| {
                Error::TransactionError(format!("Input {vin} is missing unlocking script"))
            })?;
        let (lock, unlock) = (
            source.output.locking_script.to_binary(),
            unlocking.to_binary(),
        );
        let ctx = InputCtx {
            tx,
            vin,
            source,
            shared,
            lock: &lock,
            unlock: &unlock,
        };
        // An unproven coin under chain parameters can sit in more than one
        // protocol era; judge it under each era its proven-floor interval
        // touches, taking it only when every era agrees it spends (#1793).
        if let Some((spend_word, straddle)) = self.across_eras(tx, vin, source, flags, floors)? {
            return self.input_across_eras(&ctx, spend_word, straddle);
        }
        // In the default mode a coin a BUMP proves below the chain's Genesis
        // height is judged by its era: the first evaluation allows any number
        // of OP_ELSE for one OP_IF, which the pre-Genesis re-check keeps
        // (`default_mode_pre_genesis`).
        let before_genesis = self.chain.is_none()
            && source
                .height
                .is_some_and(|height| u64::from(height) < self.genesis_height);
        let rules = InputRules::for_verifier(flags, self.memory_limit, self.work.input_limit())
            .with_coin_before_genesis(before_genesis);
        let judged = judge_input(
            shared.as_ref(),
            vin,
            &lock,
            &unlock,
            source.satoshis,
            &rules,
        );
        let verified = match judged.result {
            Ok(verified) => verified,
            Err(refusal) => {
                let error = refusal.before_evaluation()?;
                return Err(super::verify_refusal::script_refusal(
                    tx.txid(),
                    vin,
                    &error,
                ));
            }
        };
        let extra = self.default_mode_pre_genesis(&ctx, verified.work_spent)?;
        Ok(verified.work_spent.saturating_add(extra))
    }

    /// In the default mode (no chain parameters) a coin a
    /// BUMP proves below the chain's Genesis height is judged again by the rules
    /// of a coin created before Genesis, so only refusals are added. Under chain
    /// parameters the era selection judges this itself, so the re-check is off.
    fn default_mode_pre_genesis(&self, ctx: &InputCtx<'_, '_>, first_work: u64) -> Result<u64> {
        let before_genesis = self.chain.is_none()
            && ctx
                .source
                .height
                .is_some_and(|height| u64::from(height) < self.genesis_height);
        if before_genesis {
            // The second evaluation runs under the input budget left after the
            // first, so the configured budget holds both (#1899); its work is
            // returned and added to the input's.
            let remaining = self
                .work
                .input_limit()
                .map(|limit| limit.saturating_sub(first_work));
            let (refusal, extra) = Spend::pre_genesis_refusal(
                ctx.shared,
                ctx.vin,
                ctx.lock,
                ctx.unlock,
                ctx.source.satoshis,
                self.memory_limit,
                remaining,
            );
            if let Some(error) = refusal {
                return Err(super::verify_refusal::script_refusal(
                    ctx.tx.txid(),
                    ctx.vin,
                    &error,
                ));
            }
            return Ok(extra);
        }
        Ok(0)
    }

    /// The straddle and spend-era word, when an unproven coin under chain
    /// parameters could sit in more than one protocol era (#1793); `None` when
    /// the era is settled or in the default mode. `Err` on an unsupported chain
    /// fact (a tip overflow), named like the other scope refusals.
    fn across_eras(
        &self,
        tx: &Transaction,
        vin: usize,
        source: &Source<'_>,
        flags: Option<ScriptFlags>,
        floors: &Floors<'_>,
    ) -> Result<Option<(ScriptFlags, CoinEraStraddle)>> {
        let (None, Some(chain), Some(spend_word)) = (source.height, self.chain, flags) else {
            return Ok(None);
        };
        let straddle = coin_era_straddle(chain, self.tip_height, spend_word, || {
            floors.of(&source.txid)
        })
        .map_err(|cause| Error::TransactionNotJudged {
            txid: Box::new(tx.txid()),
            input_index: vin,
            cause,
        })?;
        Ok(straddle.map(|s| (spend_word, s)))
    }

    /// Judges one unproven straddling input under the spend-era and floor-era
    /// words and returns the sum of the runs' work (#1793). An agreed verdict
    /// or a decline is reported as the single path reports it; a verdict
    /// disagreement is [`NotJudgedCause::CoinEraUnsettled`], never a take. The
    /// pre-Genesis re-check does not apply here (it runs only in the default
    /// mode, where `chain` is `None`).
    fn input_across_eras(
        &self,
        ctx: &InputCtx<'_, '_>,
        spend_word: ScriptFlags,
        straddle: CoinEraStraddle,
    ) -> Result<u64> {
        let run = |word: ScriptFlags| {
            let rules =
                InputRules::for_verifier(Some(word), self.memory_limit, self.work.input_limit());
            judge_input(
                ctx.shared.as_ref(),
                ctx.vin,
                ctx.lock,
                ctx.unlock,
                ctx.source.satoshis,
                &rules,
            )
        };
        match judge_across_eras(spend_word, straddle.floor_word, run) {
            AcrossEras::Resolved { result, work_spent } => match result {
                Ok(_) => Ok(work_spent),
                Err(refusal) => {
                    let error = refusal.before_evaluation()?;
                    Err(super::verify_refusal::script_refusal(
                        ctx.tx.txid(),
                        ctx.vin,
                        &error,
                    ))
                }
            },
            AcrossEras::Unsettled { .. } => Err(Error::TransactionNotJudged {
                txid: Box::new(ctx.tx.txid()),
                input_index: ctx.vin,
                cause: NotJudgedCause::CoinEraUnsettled {
                    floor: straddle.floor,
                    spend_height: straddle.spend_height,
                },
            }),
        }
    }
}

/// The proven floors of one verification (#1793): the highest proven
/// ancestor height of an unproven source, a lower bound on the protocol era
/// its creator could sit in, read from the reachable graph. Each transaction's
/// floor is found once, from its inputs (a proven input's merkle-path height,
/// an unproven input's own floor, found before it on an explicit stack) and kept
/// for the rest of the walk, so a chain of unproven links is judged in linear
/// time. A set-aside 64-byte path proves no height, as [`sources`] reads it.
struct Floors<'g> {
    by_txid: &'g SeededHashMap<String, &'g Transaction>,
    kept: RefCell<SeededHashMap<&'g str, Option<u64>>>,
    /// Each source's proven height (its length read walks the source), found
    /// once a source. No entry here or in `kept` goes stale: the graph is
    /// borrowed shared for the whole verification (`'g`), unchanged under it.
    heights: RefCell<SeededHashMap<&'g str, Option<u64>>>,
}

impl<'g> Floors<'g> {
    fn new(by_txid: &'g SeededHashMap<String, &'g Transaction>) -> Self {
        Self {
            by_txid,
            kept: RefCell::default(),
            heights: RefCell::default(),
        }
    }

    /// `txid`'s proven height, read once a verification; `None` when the
    /// graph does not hold it, as [`proven_source_height`] answers.
    fn height(&self, txid: &str) -> Option<u64> {
        let key = self.key(txid)?;
        if let Some(height) = self.heights.borrow().get(key) {
            return *height;
        }
        let height = proven_source_height(key, self.by_txid);
        self.heights.borrow_mut().insert(key, height);
        height
    }

    /// The floor of `txid`: kept, or found now with every unproven
    /// ancestor's below it. A cycle of txids (no hash allows one) is read by
    /// [`proven_floor_walk`], keeping nothing.
    fn of(&self, source: &str) -> Option<u64> {
        if let Some(floor) = self.kept.borrow().get(source) {
            return *floor;
        }
        let mut visiting = SeededHashSet::default();
        let mut stack: Vec<(&'g str, bool)> = Vec::new();
        stack.extend(self.key(source).map(|k| (k, false)));
        while let Some((txid, expanded)) = stack.pop() {
            let Some(tx) = self.by_txid.get(txid).copied() else {
                continue;
            };
            if expanded {
                let floor = self.over_inputs(tx);
                visiting.remove(txid);
                self.kept.borrow_mut().insert(txid, floor);
                continue;
            }
            if self.kept.borrow().contains_key(txid) {
                continue;
            }
            // No graph of owned transactions reaches this: a key is its
            // transaction's hash and an edge the txid its input serializes
            // (`get_source_txid` answers the named txid before a linked source's), so a cycle is
            // a SHA-256d cycle. Kept as a defence: without it a cycle would
            // never empty the stack.
            if !visiting.insert(txid) {
                return proven_floor_walk(source, self.by_txid);
            }
            stack.push((txid, true));
            for prev in input_txids(tx) {
                if self.height(&prev).is_none() {
                    stack.extend(self.key(&prev).map(|k| (k, false)));
                }
            }
        }
        self.kept.borrow().get(source).copied().flatten()
    }

    /// The highest of `tx`'s proven inputs' heights and its unproven inputs'
    /// kept floors: one count of `floor_reads` a call.
    fn over_inputs(&self, tx: &Transaction) -> Option<u64> {
        note(1, 0);
        let kept = self.kept.borrow();
        input_txids(tx)
            .filter_map(|prev| {
                self.height(&prev)
                    .or_else(|| kept.get(prev.as_str()).copied().flatten())
            })
            .max()
    }

    /// The graph's own key for `txid`, when the graph holds it.
    fn key(&self, txid: &str) -> Option<&'g str> {
        self.by_txid.get_key_value(txid).map(|(k, _)| k.as_str())
    }
}

/// The txids `tx`'s inputs name, as the walk's text; an input whose txid does
/// not parse names none.
fn input_txids(tx: &Transaction) -> impl Iterator<Item = String> + '_ {
    tx.inputs()
        .iter()
        .inspect(|_| note(0, 1))
        .filter_map(|input| input.get_source_txid().ok().map(|t| t.to_string()))
}

/// The walk [`Floors`] replaced (#1793): every unproven ancestor of
/// `source_txid` visited with a seen set and nothing kept. Read only where the
/// graph draws a cycle, and by the tests as the oracle of [`Floors::of`].
fn proven_floor_walk(
    source_txid: &str,
    by_txid: &SeededHashMap<String, &Transaction>,
) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut stack = vec![source_txid.to_string()];
    let mut seen = SeededHashSet::default();
    while let Some(txid) = stack.pop() {
        if !seen.insert(txid.clone()) {
            continue;
        }
        let Some(tx) = by_txid.get(&txid).copied() else {
            continue;
        };
        for prev in input_txids(tx) {
            match proven_source_height(&prev, by_txid) {
                Some(height) => best = Some(best.map_or(height, |b| b.max(height))),
                None => stack.push(prev),
            }
        }
    }
    best
}

// `#[cfg(test)]` counts of the floor code, read by its tests before and after:
// the floor reads ([`Floors::over_inputs`]), one a transaction a verification,
// and the steps (every input it reads and every input and output a length read
// walks, the walk included). Off `cfg(test)` neither is kept.
#[cfg(test)]
thread_local! {
    static FLOOR_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static FLOOR_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
#[cfg(test)]
fn note(reads: u64, steps: usize) {
    let steps = u64::try_from(steps).unwrap_or(u64::MAX);
    FLOOR_READS.with(|c| c.set(c.get().saturating_add(reads)));
    FLOOR_STEPS.with(|c| c.set(c.get().saturating_add(steps)));
}
#[cfg(not(test))]
fn note(_: u64, _: usize) {}
/// A proven ancestor's merkle-path height, or `None` when it is unproven or its
/// 64-byte path was set aside (it proves no height), as [`sources`] resolves it.
fn proven_source_height(txid: &str, by_txid: &SeededHashMap<String, &Transaction>) -> Option<u64> {
    let tx = by_txid.get(txid).copied()?;
    tx.merkle_path
        .as_ref()
        .filter(|_| {
            note(0, tx.inputs().len().saturating_add(tx.outputs().len()));
            !is_ambiguous_merkle_leaf(tx.wire_len())
        })
        .map(|p| u64::from(p.block_height))
}

#[cfg(test)]
#[path = "verify_floor_1793_tests.rs"]
mod verify_floor_1793_tests;

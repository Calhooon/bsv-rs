//! Per-outpoint PushDrop signers for the stores' owned action boundary (#343).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
use super::bound::{complete_action, complete_with_signers};
use crate::primitives::bsv::sighash::{
    parse_transaction, SighashParams, SIGHASH_ALL, SIGHASH_FORKID,
};
use crate::primitives::SeededHashMap;
use crate::primitives::SeededHashSet;
use crate::transaction::{Beef, Transaction};
use crate::wallet::types::SpendsByInput;
use crate::wallet::{
    Counterparty, CreateActionArgs, CreateActionInput, CreateActionResult, Outpoint, Protocol,
    SignActionSpend, WalletInterface,
};
use crate::{Error, Result};

#[derive(Clone)]
pub(super) struct SigningProtocol {
    pub(super) protocol: Protocol,
    pub(super) key_id: String,
    pub(super) counterparty: Counterparty,
}

pub(super) enum InputSigner {
    Bytes(Vec<u8>),
    Token(SigningProtocol),
}

pub(super) async fn complete_token_action<W: WalletInterface>(
    wallet: &W,
    args: CreateActionArgs,
    protocol: SigningProtocol,
    originator: Option<&str>,
) -> Result<CreateActionResult> {
    complete_token_action_with_transaction(wallet, args, protocol, originator)
        .await
        .map(|(result, _)| result)
}

pub(super) async fn complete_token_action_with_transaction<W: WalletInterface>(
    wallet: &W,
    args: CreateActionArgs,
    protocol: SigningProtocol,
    originator: Option<&str>,
) -> Result<(CreateActionResult, Transaction)> {
    if args.inputs.iter().flatten().next().is_none() {
        return complete_action(wallet, args, originator).await;
    }
    let signers = args
        .inputs
        .iter()
        .flatten()
        .map(|input| (input.outpoint.clone(), InputSigner::Token(protocol.clone())))
        .collect();
    complete_with_signers(wallet, args, signers, originator).await
}

pub(super) fn inputs(
    outpoints: impl IntoIterator<Item = String>,
    description: &str,
) -> Result<Vec<CreateActionInput>> {
    let mut seen = SeededHashSet::default();
    let mut inputs = Vec::new();
    for outpoint in outpoints {
        let outpoint = Outpoint::from_string(&outpoint)?;
        if seen.insert(outpoint.clone()) {
            inputs.push(CreateActionInput {
                outpoint,
                input_description: description.into(),
                unlocking_script: None,
                unlocking_script_length: Some(74),
                sequence_number: None,
            });
        }
    }
    Ok(inputs)
}

pub(super) fn merge_beef<'a>(beefs: impl IntoIterator<Item = &'a [u8]>) -> Result<Vec<u8>> {
    // The answer of a loop that reads a source and merges it with
    // `merge_beef`, in order: the sources read before the first that does not
    // read are merged as that loop merges them (`Beef::merge_beefs`, which
    // folds a block's proofs across the tokens in one pass where that writes
    // the loop's bytes), then the read error returned. A BEEF
    // `Beef::from_binary` returns passes `merge_beef`'s verdict, so a refusal
    // of `merge_beefs` ahead of a read error is not reached from bytes.
    let mut sources: Vec<Beef> = Vec::new();
    let mut unread = None;
    for bytes in beefs {
        match Beef::from_binary(bytes) {
            Ok(beef) => sources.push(beef),
            Err(refusal) => {
                unread = Some(refusal);
                break;
            }
        }
    }
    let mut merged = Beef::new();
    merged.merge_beefs(&sources)?;
    if let Some(refusal) = unread {
        return Err(refusal);
    }
    merged.to_binary()
}

pub(super) async fn sign_bound_inputs<W: WalletInterface>(
    wallet: &W,
    tx: &Transaction,
    bound: SeededHashMap<u32, &InputSigner>,
    originator: Option<&str>,
) -> Result<SpendsByInput> {
    let mut spends = SpendsByInput::new();
    let mut bound: Vec<_> = bound.into_iter().collect();
    bound.sort_unstable_by_key(|(index, _)| *index);
    for (index, signer) in bound {
        let unlocking_script = match signer {
            InputSigner::Bytes(bytes) => bytes.clone(),
            InputSigner::Token(protocol) => {
                protocol
                    .sign(wallet, tx, index as usize, originator)
                    .await?
            }
        };
        spends.insert(
            index,
            SignActionSpend {
                unlocking_script,
                sequence_number: None,
            },
        );
    }
    Ok(spends)
}

impl SigningProtocol {
    async fn sign<W: WalletInterface>(
        &self,
        wallet: &W,
        tx: &Transaction,
        index: usize,
        originator: Option<&str>,
    ) -> Result<Vec<u8>> {
        let source = tx
            .inputs()
            .get(index)
            .and_then(|input| input.spent_output())
            .ok_or_else(|| {
                Error::KvStoreError(
                    "Wallet signable transaction omitted an input source output".into(),
                )
            })?;
        let parsed = parse_transaction(&tx.to_binary())?;
        let scope = SIGHASH_ALL | SIGHASH_FORKID;
        crate::wallet::pushdrop::sign(
            wallet,
            &SighashParams {
                version: parsed.version,
                inputs: &parsed.inputs,
                outputs: &parsed.outputs,
                locktime: parsed.locktime,
                input_index: index,
                subscript: &source.locking_script.to_binary(),
                satoshis: source.satoshis.unwrap_or_default(),
                scope,
            },
            self.protocol.clone(),
            self.key_id.clone(),
            self.counterparty.clone(),
            originator,
        )
        .await
    }
}

#[cfg(test)]
#[path = "token_spends_held_output_1180_tests.rs"]
mod held_output_tests;

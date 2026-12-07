//! Unit tests: the iterative walks against their recursive 0.3.34 forms, kept as the reference.
#![cfg(test)]

use super::*;
use crate::transaction::Transaction;
use crate::Result;

/// The walks made iterative in 0.3.35 (bsv-stack-lean #57) against their
/// 0.3.34 recursive and rescanning forms, kept here as the reference, on
/// seeded random BEEFs: a DAG of spends with proven roots, inputs missing
/// from the BEEF, txid-only entries, repeated entries and a shuffled wire
/// order. Same link shape, same order (the collected order held since
/// 0.8.8, `hold_order` carried into the recursive form alike), same bytes.
#[cfg(test)]
pub(super) mod iterative_equivalence_tests {
    use super::*;
    use crate::primitives::to_hex;
    use crate::script::{LockingScript, UnlockingScript};
    use crate::transaction::{TransactionInput, TransactionOutput};
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;
    use rand::{RngExt, SeedableRng};

    // ---- the 0.3.34 forms, verbatim but for being free functions ----

    fn legacy_attach_proof_memoized(
        beef: &Beef,
        tx: &mut Transaction,
        stubs: &mut SeededHashMap<String, Transaction>,
    ) {
        let txid = tx.id();
        if tx.merkle_path.is_none() {
            if let Some(mp) = beef.find_bump(txid.parse().unwrap()) {
                tx.merkle_path = Some(mp.clone());
            }
        }
        if tx.merkle_path.is_some() {
            return; // proven: no ancestry needed
        }
        for input in tx.inputs_mut().iter_mut() {
            let Some(src_txid) = input.source_txid.map(|t| t.to_string()) else {
                continue;
            };
            if let Some(stub) = stubs.get(&src_txid) {
                input.source_transaction = Some(Box::new(stub.clone()));
                continue;
            }
            let mut src = match input.source_transaction.take() {
                Some(own) => *own,
                // An entry read as the linker reads it since #817, a raw one
                // parsed for the call: the oracle is the recursive shape,
                // over the same reading of an entry.
                None => match beef
                    .find_txid(src_txid.parse().unwrap())
                    .and_then(BeefTx::parsed)
                    .map(std::borrow::Cow::into_owned)
                {
                    Some(found) => found,
                    None => continue,
                },
            };
            let stub = Beef::bare_stub(&src, beef.find_bump(src_txid.parse().unwrap()));
            stubs.insert(src_txid, stub);
            legacy_attach_proof_memoized(beef, &mut src, stubs);
            input.source_transaction = Some(Box::new(src));
        }
    }

    fn legacy_find_atomic_transaction(beef: &Beef, txid: &str) -> Option<Transaction> {
        let mut tx = beef
            .find_txid(txid.parse().unwrap())?
            .parsed()?
            .into_owned();
        let mut stubs: SeededHashMap<String, Transaction> = SeededHashMap::default();
        legacy_attach_proof_memoized(beef, &mut tx, &mut stubs);
        Some(tx)
    }

    fn legacy_sort_txs(beef: &mut Beef) -> SortResult {
        let mut result = SortResult::default();
        let mut valid_txids: SeededHashMap<Txid, bool> = SeededHashMap::default();
        let mut txid_to_idx: SeededHashMap<Txid, usize> = SeededHashMap::default();

        for (i, tx) in beef.txs().iter().enumerate() {
            txid_to_idx.insert(tx.txid(), i);
        }

        let mut with_proof: Vec<usize> = Vec::new();
        let mut txid_only: Vec<usize> = Vec::new();
        let mut queue: Vec<usize> = Vec::new();

        for (i, tx) in beef.rows_mut().0.iter_mut().enumerate() {
            tx.set_valid(Some(tx.has_proof()));
            if tx.has_proof() {
                valid_txids.insert(tx.txid(), true);
                with_proof.push(i);
            } else if tx.is_txid_only() && tx.input_txids().is_empty() {
                valid_txids.insert(tx.txid(), true);
                txid_only.push(i);
                result.txid_only.push(tx.txid());
            } else {
                queue.push(i);
            }
        }

        let mut with_missing: Vec<usize> = Vec::new();
        let mut pending: Vec<usize> = Vec::new();

        for &i in &queue {
            let mut has_missing = false;
            for input_txid in beef.txs()[i].input_txids() {
                if !txid_to_idx.contains_key(input_txid) {
                    result.missing_inputs.push(*input_txid);
                    has_missing = true;
                }
            }
            if has_missing {
                with_missing.push(i);
                result.with_missing_inputs.push(beef.txs()[i].txid());
            } else {
                pending.push(i);
            }
        }

        let mut sorted_pending: Vec<usize> = Vec::new();
        while !pending.is_empty() {
            let old_len = pending.len();
            pending.retain(|&i| {
                let all_inputs_valid = beef.txs()[i]
                    .input_txids()
                    .iter()
                    .all(|txid| valid_txids.contains_key(txid));
                if all_inputs_valid {
                    valid_txids.insert(beef.txs()[i].txid(), true);
                    sorted_pending.push(i);
                    false
                } else {
                    true
                }
            });
            if pending.len() == old_len {
                break;
            }
        }

        for &i in &pending {
            result.not_valid.push(beef.txs()[i].txid());
        }

        result.valid = valid_txids.keys().copied().collect();

        let mut new_order: Vec<usize> = Vec::new();
        new_order.extend(&with_missing);
        new_order.extend(&pending);
        new_order.extend(&txid_only);
        new_order.extend(&with_proof);
        new_order.extend(&sorted_pending);

        // Through the rows' general door (#843b: the fields by hand until
        // then), the order held as the sort leaves it.
        let (txs, _) = beef.rows_mut();
        let old_vec: Vec<BeefTx> = std::mem::take(txs);
        let old_len = old_vec.len();
        for &i in &new_order {
            if i < old_len {
                txs.push(old_vec[i].clone());
            }
        }
        if txs.len() < old_len {
            for (i, tx) in old_vec.into_iter().enumerate() {
                if !new_order.contains(&i) {
                    txs.push(tx);
                }
            }
        }

        beef.hold_order();

        result
    }

    fn legacy_collect_ancestors(
        tx: &Transaction,
        allow_partial: bool,
        seen_txids: &mut SeededHashSet<String>,
        ancestors: &mut Vec<Transaction>,
        bumps: &mut Vec<MerklePath>,
        bump_index_by_root: &mut SeededHashMap<String, usize>,
    ) -> Result<()> {
        let txid = tx.id();
        if seen_txids.contains(&txid) {
            return Ok(());
        }
        if let Some(ref merkle_path) = tx.merkle_path {
            let root = merkle_path
                .compute_root(Some(tx.txid()))
                .map(|root| root.to_string())
                .unwrap_or_default();
            let key = format!("{}:{}", merkle_path.block_height, root);
            if let Some(&existing_idx) = bump_index_by_root.get(&key) {
                if bumps[existing_idx].combine(merkle_path).is_err() {
                    let new_idx = bumps.len();
                    bumps.push(merkle_path.clone());
                    bump_index_by_root.insert(key, new_idx);
                }
            } else {
                let new_idx = bumps.len();
                bumps.push(merkle_path.clone());
                bump_index_by_root.insert(key, new_idx);
            }
            seen_txids.insert(txid);
            ancestors.push(tx.clone());
            return Ok(());
        }
        for i in (0..tx.inputs().len()).rev() {
            let input = &tx.inputs()[i];
            if let Some(ref source_tx) = input.source_transaction {
                legacy_collect_ancestors(
                    source_tx,
                    allow_partial,
                    seen_txids,
                    ancestors,
                    bumps,
                    bump_index_by_root,
                )?;
            } else if !allow_partial {
                let source_txid = input
                    .get_source_txid()
                    .map_or_else(|_| "unknown".into(), |txid| txid.to_string());
                return Err(crate::Error::TransactionError(format!(
                    "Missing source transaction for input {} (txid: {}). \
                     Set allow_partial=true to skip missing source transactions.",
                    i, source_txid
                )));
            }
        }
        seen_txids.insert(txid);
        ancestors.push(tx.clone());
        Ok(())
    }

    /// 0.3.34's `to_beef` (V2) and `to_atomic_beef`, over the recursive walk,
    /// with 0.8.8's order hold carried into it: the recursive door writes the
    /// collected order like the iterative one does — its atomic leg through
    /// the transaction door's form (`to_binary_atomic_subject_last`), the
    /// closure sorted and its subject moved last.
    pub(crate) fn legacy_to_beef(
        tx: &Transaction,
        allow_partial: bool,
        atomic: bool,
    ) -> Result<Vec<u8>> {
        let mut beef = Beef::with_version(BEEF_V2);
        let mut seen_txids: SeededHashSet<String> = SeededHashSet::default();
        let mut ancestors: Vec<Transaction> = Vec::new();
        let mut bumps: Vec<MerklePath> = Vec::new();
        let mut bump_index_by_root: SeededHashMap<String, usize> = SeededHashMap::default();
        legacy_collect_ancestors(
            tx,
            allow_partial,
            &mut seen_txids,
            &mut ancestors,
            &mut bumps,
            &mut bump_index_by_root,
        )?;
        for bump in bumps {
            beef.merge_bump(bump);
        }
        for ancestor in ancestors {
            // 0.3.34's merge: the entry alone, no path or source walk (#764).
            beef.push_transaction(ancestor.txid(), ancestor, None);
        }
        beef.hold_order();
        if atomic {
            beef.to_binary_atomic_subject_last(tx.txid())
        } else {
            beef.to_binary()
        }
    }

    // ---- the random BEEFs ----

    fn random_txid(rng: &mut StdRng) -> String {
        let bytes: [u8; 32] = rng.random();
        to_hex(&bytes)
    }

    /// A random BEEF of `n` transactions: each spends one to three outputs
    /// of earlier ones (or, one time in ten, a txid not in the BEEF); one in
    /// five is proven; one in twenty is a txid-only entry; then a few entries
    /// are repeated and the wire order is shuffled.
    fn random_beef(rng: &mut StdRng, n: usize) -> Beef {
        let lock = LockingScript::from_binary(&[0x51]).unwrap();
        let mut beef = Beef::new();
        let mut made: Vec<(String, u32)> = Vec::new();
        for _ in 0..n {
            let mut tx = Transaction::new();
            let inputs = rng.random_range(1..=3);
            for _ in 0..inputs {
                let (txid, vout) = if made.is_empty() || rng.random_bool(0.1) {
                    (random_txid(rng), 0)
                } else {
                    let (txid, outputs) = &made[rng.random_range(0..made.len())];
                    (txid.clone(), rng.random_range(0..*outputs))
                };
                let mut input = TransactionInput::new(txid.parse().unwrap(), vout);
                input.unlocking_script = Some(UnlockingScript::new());
                tx.inputs_mut().push(input);
            }
            let outputs = rng.random_range(1..=3);
            for _ in 0..outputs {
                tx.outputs_mut().push(TransactionOutput::new(
                    rng.random_range(1..10_000),
                    lock.clone(),
                ));
            }
            let txid = tx.id();
            if rng.random_bool(0.05) {
                beef.merge_txid_only(txid.parse().unwrap());
            } else if rng.random_bool(0.2) {
                let height = rng.random_range(800_000..800_003);
                let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
                    txid.parse().unwrap(),
                    height,
                ));
                beef.merge_raw_tx(tx.to_binary(), Some(bump))
                    .expect("the bytes are one transaction");
            } else {
                beef.merge_raw_tx(tx.to_binary(), None)
                    .expect("the bytes are one transaction");
            }
            made.push((txid, outputs as u32));
        }
        for _ in 0..rng.random_range(0..3) {
            let repeat = beef.txs()[rng.random_range(0..beef.txs().len())].clone();
            beef.rows_mut().0.push(repeat);
        }
        beef.rows_mut().0.shuffle(rng);
        beef
    }

    /// The linked shape, node by node in preorder: txid, proven or not, and
    /// for each input whether it carries a source.
    fn shape(tx: &Transaction) -> Vec<(String, bool, Vec<bool>)> {
        let mut out = Vec::new();
        let mut stack = vec![tx];
        while let Some(t) = stack.pop() {
            out.push((
                t.id(),
                t.merkle_path.is_some(),
                t.inputs()
                    .iter()
                    .map(|i| i.source_transaction.is_some())
                    .collect(),
            ));
            for input in t.inputs().iter().rev() {
                if let Some(src) = input.source_transaction.as_deref() {
                    stack.push(src);
                }
            }
        }
        out
    }

    fn txids(beef: &Beef) -> Vec<String> {
        beef.txs().iter().map(|t| t.id()).collect()
    }

    fn sorted(v: Vec<Txid>) -> Vec<String> {
        let mut v: Vec<String> = v.iter().map(Txid::to_string).collect();
        v.sort();
        v
    }

    /// Strips every `source_txid` that has a linked source: the shape
    /// `add_input_from_tx` builds.
    fn strip_source_txids(tx: &mut Transaction) {
        for input in tx.inputs_mut().iter_mut() {
            if let Some(src) = input.source_transaction.as_deref_mut() {
                strip_source_txids(src);
                input.source_txid = None;
            }
        }
    }

    #[test]
    fn the_iterative_sort_orders_exactly_as_the_rescan_did() {
        let mut rng = StdRng::seed_from_u64(57);
        for round in 0..300 {
            let n = rng.random_range(1..40);
            let beef = random_beef(&mut rng, n);
            let mut new = beef.clone();
            let mut old = beef.clone();
            let a = new.sort_txs();
            let b = legacy_sort_txs(&mut old);
            assert_eq!(txids(&new), txids(&old), "round {round}: the order");
            assert_eq!(a.missing_inputs, b.missing_inputs, "round {round}");
            assert_eq!(a.not_valid, b.not_valid, "round {round}");
            assert_eq!(
                a.with_missing_inputs, b.with_missing_inputs,
                "round {round}"
            );
            assert_eq!(a.txid_only, b.txid_only, "round {round}");
            assert_eq!(sorted(a.valid), sorted(b.valid), "round {round}");
            assert_eq!(new.to_binary(), old.to_binary(), "round {round}: the bytes");
        }
    }

    #[test]
    fn the_iterative_link_has_exactly_the_recursive_shape() {
        let mut rng = StdRng::seed_from_u64(35);
        let mut linked = 0;
        for round in 0..300 {
            let n = rng.random_range(1..40);
            let mut beef = random_beef(&mut rng, n);
            if rng.random_bool(0.5) {
                beef.sort_txs();
            }
            for txid in txids(&beef) {
                let new = beef.find_atomic_transaction(txid.parse().unwrap()).unwrap();
                let old = legacy_find_atomic_transaction(&beef, &txid);
                assert_eq!(
                    new.as_ref().map(shape),
                    old.as_ref().map(shape),
                    "round {round}, subject {txid}"
                );
                linked += usize::from(new.is_some());
            }
        }
        assert!(linked > 1_000, "the rounds exercised {linked} subjects");
    }

    #[test]
    fn the_iterative_serializers_write_exactly_the_recursive_bytes() {
        let mut rng = StdRng::seed_from_u64(2026);
        let mut compared = 0;
        for round in 0..200 {
            let n = rng.random_range(1..30);
            let beef = random_beef(&mut rng, n);
            for txid in txids(&beef) {
                let Ok(Some(mut tx)) = beef.find_atomic_transaction(txid.parse().unwrap()) else {
                    continue;
                };
                if rng.random_bool(0.3) {
                    strip_source_txids(&mut tx);
                }
                for allow_partial in [false, true] {
                    for atomic in [false, true] {
                        let new = if atomic {
                            tx.to_atomic_beef(allow_partial)
                        } else {
                            tx.to_beef(allow_partial)
                        };
                        let old = legacy_to_beef(&tx, allow_partial, atomic);
                        assert_eq!(
                            new.map_err(|e| e.to_string()),
                            old.map_err(|e| e.to_string()),
                            "round {round}, subject {txid}, partial {allow_partial}, atomic {atomic}"
                        );
                        compared += 1;
                    }
                }
            }
        }
        assert!(
            compared > 1_000,
            "the rounds compared {compared} serializations"
        );
    }

    #[test]
    fn the_iterative_clone_copies_exactly_what_the_derived_clone_did() {
        let mut rng = StdRng::seed_from_u64(5);
        for _ in 0..100 {
            let n = rng.random_range(1..30);
            let beef = random_beef(&mut rng, n);
            for txid in txids(&beef) {
                let Ok(Some(tx)) = beef.find_atomic_transaction(txid.parse().unwrap()) else {
                    continue;
                };
                let copy = tx.clone();
                assert_eq!(shape(&copy), shape(&tx));
                assert_eq!(copy.to_beef(true).ok(), tx.to_beef(true).ok());
            }
        }
    }
}

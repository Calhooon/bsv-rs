//! `authenticate.rs`'s unit tests: the one bound the listing and the record's step share (#1164).
#![cfg(test)]

use super::*;

#[test]
fn the_shared_bound_takes_a_beef_of_exactly_256_mib_1164() {
    let held = registry_beef(Some(vec![0u8; MAX_REGISTRY_BEEF_BYTES])).unwrap();
    assert_eq!(held.len(), 256 * 1024 * 1024);
}

#[test]
fn the_shared_bound_refuses_a_beef_one_byte_past_256_mib_1164() {
    let refusal = registry_beef(Some(vec![0u8; MAX_REGISTRY_BEEF_BYTES + 1])).unwrap_err();
    assert_eq!(
        refusal,
        Error::RegistryError("Registry BEEF is empty or oversized".to_string())
    );
}

#[test]
fn the_shared_bound_refuses_an_empty_or_absent_beef_1164() {
    let refusal = Error::RegistryError("Registry BEEF is empty or oversized".to_string());
    assert_eq!(registry_beef(Some(Vec::<u8>::new())).unwrap_err(), refusal);
    assert_eq!(
        registry_beef(Some(Arc::<[u8]>::from(Vec::new()))).unwrap_err(),
        refusal
    );
    assert_eq!(registry_beef(None::<Vec<u8>>).unwrap_err(), refusal);
}

/// `authenticate_record` reads the record's BEEF under the configured parse
/// budget (bsv-rs#1244): a record over a disproportionate BEEF is parsed under
/// an unbounded budget (and then refused for its metadata, a registry error)
/// and declined under a budget below the BEEF's per-element overhead, a
/// resource decline before the metadata is judged. RED without the budget (the
/// parse through the plain `Beef::from_binary`).
#[test]
fn authenticate_record_reads_under_its_parse_budget_1390() {
    use crate::registry::types::{BasketDefinitionData, RegistryRecord, TokenData};
    use crate::script::LockingScript;
    use crate::transaction::{Transaction, TransactionInput, TransactionOutput};

    // A disproportionate BEEF: one transaction with 4000 further empty outputs.
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(
        2,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    for _ in 0..4000 {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let txid: Txid = tx.id().parse().unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    let bytes = beef.to_binary().unwrap();

    let record = |beef: &[u8]| {
        let definition = crate::registry::types::DefinitionData::Basket(BasketDefinitionData::new(
            "b".to_string(),
            "n".to_string(),
        ));
        let token = TokenData::with_beef(txid, 0, 1, "51".to_string(), beef.to_vec().into());
        RegistryRecord::new(definition, token)
    };
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));

    let under_low = authenticate_record(&record(&bytes), &low).unwrap_err();
    assert!(
        matches!(under_low, Error::BeefResourceLimit(_)),
        "a budget below the BEEF's per-element overhead declines before the metadata: {under_low:?}"
    );
    let under_unbounded =
        authenticate_record(&record(&bytes), &BeefParseBudget::unbounded()).unwrap_err();
    assert!(
        !matches!(under_unbounded, Error::BeefResourceLimit(_)),
        "an unbounded budget parses the BEEF, then refuses for the metadata: {under_unbounded:?}"
    );
}

/// `ListedBeef::read`, the listed-record authentication's per-output BEEF read,
/// drops an output it cannot parse within the configured parse budget
/// (bsv-rs#1390): a disproportionate listed BEEF is read under an unbounded
/// budget and dropped (the skip the listing's contract makes) under a budget
/// below its per-element overhead; an honest BEEF is read under either. RED
/// without the budget at the read (the plain `Beef::from_binary`, which reads
/// it whatever the budget).
#[test]
fn listed_beef_read_drops_an_output_over_its_parse_budget_1390() {
    use crate::script::LockingScript;
    use crate::transaction::{Transaction, TransactionInput, TransactionOutput};

    fn beef(extra: u32) -> Vec<u8> {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
            .unwrap();
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
        for _ in 0..extra {
            tx.add_output(TransactionOutput::new(1, LockingScript::new()))
                .unwrap();
        }
        let mut beef = Beef::new();
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
        beef.to_binary().unwrap()
    }
    let low = BeefParseBudget::per_parse_bytes(Some(4 * 1024));
    assert!(
        ListedBeef::read(Some(beef(4000)), &BeefParseBudget::unbounded()).is_some(),
        "an unbounded budget reads the disproportionate listed BEEF"
    );
    assert!(
        ListedBeef::read(Some(beef(4000)), &low).is_none(),
        "a budget below the BEEF's per-element overhead drops the listed output"
    );
    assert!(
        ListedBeef::read(Some(beef(0)), &low).is_some(),
        "an honest listed BEEF is read under the low budget too"
    );
}

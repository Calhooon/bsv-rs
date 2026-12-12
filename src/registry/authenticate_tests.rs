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

/// `ListedBeef::read` reads the one aggregated BEEF shared by every record
/// the listing yields, so a parse-budget decline reading it is the listing's
/// error, surfaced, never read as an empty listing (bsv-rs#1390,
/// `Error::surface_decline`): a disproportionate listed BEEF is read under an
/// unbounded budget, and under a budget below its overhead the decline is
/// surfaced for a per-parse (`Error::BeefResourceLimit`) and a per-element
/// (`Error::BeefElementResourceLimit`) budget both; an honest BEEF is read
/// under either. RED without the surfacing (the read dropped the decline to
/// `None`, which the listing read as the whole answer missing).
#[test]
fn listed_beef_read_surfaces_a_parse_budget_decline_1390() {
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
    assert!(
        matches!(
            ListedBeef::read(Some(beef(4000)), &BeefParseBudget::unbounded()),
            Ok(Some(_))
        ),
        "an unbounded budget reads the disproportionate listed BEEF"
    );
    for low in [
        BeefParseBudget::per_parse_bytes(Some(4 * 1024)),
        BeefParseBudget::per_element_overhead_multiple(0),
    ] {
        let surfaced = ListedBeef::read(Some(beef(4000)), &low);
        assert!(
            matches!(&surfaced, Err(e) if e.is_decline()),
            "a budget below the BEEF's overhead surfaces the decline, never an empty listing: {:?}",
            surfaced.as_ref().err()
        );
    }
    assert!(
        matches!(
            ListedBeef::read(
                Some(beef(0)),
                &BeefParseBudget::per_parse_bytes(Some(4 * 1024))
            ),
            Ok(Some(_))
        ),
        "an honest listed BEEF is read under the low budget too"
    );
}

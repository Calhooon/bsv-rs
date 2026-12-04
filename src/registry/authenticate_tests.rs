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

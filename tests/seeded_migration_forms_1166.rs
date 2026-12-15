//! #1166: every migration form of the CHANGELOG entry and the pull request,
//! written as a caller writes it, compiles and does what its line says. A form
//! that stopped compiling, or one that never did, fails this file's build.
#![cfg(all(feature = "auth", feature = "overlay", feature = "identity"))]

use bsv_rs::auth::{Certificate, VerifiableCertificate};
use bsv_rs::identity::IdentityQuery;
use bsv_rs::overlay::LookupResolverConfig;
use bsv_rs::primitives::PrivateKey;
use bsv_rs::SeededIndexMap;
use indexmap::IndexMap;
use std::collections::HashMap;

fn certificate() -> Certificate {
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key();
    Certificate::new([1u8; 32], [2u8; 32], key.clone(), key)
}

fn my_index_map() -> IndexMap<String, String> {
    IndexMap::from([
        ("zeta".to_string(), "QQ==".to_string()),
        ("alpha".to_string(), "Qg==".to_string()),
    ])
}

fn my_hosts() -> HashMap<String, Vec<String>> {
    HashMap::from([("ls_x".to_string(), vec!["https://a.example".to_string()])])
}

// (a) A caller passing its own map to a door is unchanged.
#[test]
fn a_callers_own_map_passes_to_a_door_unchanged_1166() {
    let cert = certificate().with_fields(my_index_map());
    assert_eq!(cert.fields.keys().collect::<Vec<_>>(), ["zeta", "alpha"]);
    let verifiable = VerifiableCertificate::new(cert, my_index_map());
    assert_eq!(verifiable.keyring.len(), 2);
    let config = LookupResolverConfig::default().with_host_overrides(Some(my_hosts()));
    assert_eq!(config.host_overrides.map(|m| m.len()), Some(1));
}

// (a) A config's host map handed on from another config: the setter takes the
// standard map, the field holds the alias, so the hand-over collects.
#[test]
fn a_host_map_read_from_one_config_is_handed_to_another_by_collect_1166() {
    let other = LookupResolverConfig::default().with_host_overrides(Some(my_hosts()));
    let config = LookupResolverConfig::default()
        .with_host_overrides(other.host_overrides.map(|m| m.into_iter().collect()));
    assert_eq!(config.host_overrides.map(|m| m.len()), Some(1));
}

// (b) A caller setting a public field collects into the alias.
#[test]
fn a_caller_setting_a_public_field_collects_into_the_alias_1166() {
    let mut config = LookupResolverConfig::default();
    config.host_overrides = Some(my_hosts().into_iter().collect());
    assert_eq!(config.host_overrides.map(|m| m.len()), Some(1));

    let mut cert = certificate();
    cert.fields = my_index_map().into_iter().collect();
    assert_eq!(cert.fields.keys().collect::<Vec<_>>(), ["zeta", "alpha"]);
}

// (c) A caller naming a field's or a return's type writes the alias.
#[test]
fn a_caller_naming_a_fields_type_writes_the_alias_1166() {
    let cert = certificate().with_fields(my_index_map());
    let k: SeededIndexMap<String, String> = cert.fields.clone();
    assert_eq!(k, cert.fields);
}

// (d) A door taking `impl IntoIterator` infers no target for `.into()`: the
// caller names the collection, or hands the array itself.
#[test]
fn a_value_handed_through_into_names_its_collection_1166() {
    let pair = ("email".to_string(), "alice@example.com".to_string());
    let by_name = IdentityQuery::by_attributes(IndexMap::from([pair.clone()]));
    let by_array = IdentityQuery::by_attributes([pair]);
    assert_eq!(by_name.attributes, by_array.attributes);
    let cert = certificate().with_fields([("a".to_string(), "QQ==".to_string())]);
    assert_eq!(cert.fields.len(), 1);
}

// (e) A value of a changed type is built by the hasher-generic constructors:
// the alias's hasher is not `RandomState`, so it has no `new`, `with_capacity`
// or `From<[_; N]>`.
#[test]
fn a_public_alias_is_built_by_the_hasher_generic_constructors_1166() {
    use bsv_rs::auth::RequestedCertificateTypes;
    let types = RequestedCertificateTypes::from_iter([("t".to_string(), vec![])]);
    let sized =
        RequestedCertificateTypes::with_capacity_and_hasher(4, bsv_rs::SeededState::default());
    let steak = bsv_rs::overlay::Steak::default();
    assert_eq!((types.len(), sized.len(), steak.len()), (1, 0, 0));

    let mut fields: SeededIndexMap<String, String> = SeededIndexMap::default();
    fields.insert("a".to_string(), "QQ==".to_string());
    let mut hosts: bsv_rs::SeededHashMap<String, Vec<String>> = bsv_rs::SeededHashMap::default();
    hosts.insert("ls_x".to_string(), vec![]);
    let mut cert = certificate();
    cert.fields = fields;
    let mut config = LookupResolverConfig::default();
    config.host_overrides = Some(hosts);
    assert_eq!(cert.fields.len(), 1);
    assert_eq!(config.host_overrides.map(|m| m.len()), Some(1));
}

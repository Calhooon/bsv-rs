//! The two key arguments of the contacts manager's by-key doors (#959, its
//! two residues after #998).
//!
//! `ContactsManager::get_contact` judges the asked text as the reference's
//! `getContacts(identityKey)` does before it reads a contact
//! (`ts-stack@edf6e03` `packages/sdk/src/identity/ContactsManager.ts:316-317`,
//! `validateIdentityKey` at `:83-94`): a text that is no canonical compressed
//! key is refused in its words, before any wallet call, where it answered
//! `Ok(None)`. The cells are the key cells of
//! `vectors/identity_door_args_818b.json`, whose `resolve_with_contacts`
//! column records the reference's `getContacts(identityKey)` through its
//! identity client (`IdentityClient.ts:575`): a refused cell's words, an
//! accepted cell one `listOutputs` (the load over a cold cache).
//!
//! `ContactsManager::update_contact(key, contact)` is this crate's own door
//! (the reference has `saveContact(contact)` alone, keyed by the contact's
//! own `identityKey`, `:527-534`): a contact whose key is not the key named
//! is refused before any wallet call, where the door checked the named key
//! and then saved the contact under its own key. The key named is judged
//! by `validateIdentityKey`'s rule before anything else, as `get_contact`
//! judges it, so a text that is no key is refused in its words before any
//! wallet call, cold and warm alike.
//!
//! Hermetic: the counting wallet of #318 answering an empty contacts
//! listing (`support/identity_reveal_wallet.rs`), no network.

#![cfg(feature = "identity")]

#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;

use bsv_rs::identity::{Contact, ContactsManager, ContactsManagerConfig};
use bsv_rs::Error;
use identity_reveal_wallet::Counting;
use serde_json::Value;

// Canonical compressed keys (1G, 2G).
const ALICE: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const BOB: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

fn key_cells() -> Vec<Value> {
    let vector: Value =
        serde_json::from_str(include_str!("vectors/identity_door_args_818b.json")).unwrap();
    vector["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["name"].as_str().unwrap().starts_with("key_"))
        .cloned()
        .collect()
}

fn fresh() -> (ContactsManager<Counting>, Counting) {
    let wallet = Counting::answering_contacts(9);
    let manager = ContactsManager::new(wallet.clone(), ContactsManagerConfig::default());
    (manager, wallet)
}

#[tokio::test]
async fn get_contact_refuses_a_text_that_is_no_contact_key_in_the_reference_words_959() {
    let cells = key_cells();
    let (mut refused, mut accepted, mut differ) = (0, 0, Vec::new());
    for cell in &cells {
        let name = cell["name"].as_str().unwrap();
        let subject = cell["subject"].as_str().unwrap();
        let recorded = &cell["resolve_with_contacts"];
        let (manager, wallet) = fresh();
        let got = manager.get_contact(subject).await;
        let wallet_calls = wallet.calls();
        match (&recorded["refused"], &got) {
            (Value::Object(words), Err(Error::IdentityError(message))) => {
                refused += 1;
                if words["message"] != message.as_str() || !wallet_calls.is_empty() {
                    differ.push(format!("{name}: {message:?} after {wallet_calls:?}"));
                }
            }
            (Value::Null, Ok(None)) => {
                accepted += 1;
                let listed = recorded["calls"]["listOutputs"].as_u64().unwrap_or(0);
                if wallet_calls != vec!["list_outputs"; listed as usize] {
                    differ.push(format!(
                        "{name}: {wallet_calls:?}, recorded {listed} listOutputs"
                    ));
                }
            }
            (recorded, got) => differ.push(format!("{name}: {got:?}, recorded {recorded}")),
        }
    }
    assert!(differ.is_empty(), "{differ:#?}");
    assert_eq!(refused + accepted, cells.len());
    assert!(
        refused > 0 && accepted > 0,
        "{refused} refused, {accepted} accepted"
    );
}

#[tokio::test]
async fn update_contact_refuses_a_contact_whose_key_is_not_the_key_named_959() {
    // Cold: refused before the load, no wallet call.
    let (manager, wallet) = fresh();
    let got = manager
        .update_contact(ALICE, Contact::new("Bob", BOB))
        .await;
    assert_eq!(
        got,
        Err(Error::IdentityError(
            "Invalid contact update: the contact's identityKey is not the identity key named"
                .to_string()
        ))
    );
    assert!(wallet.calls().is_empty(), "{:?}", wallet.calls());

    // Warm, both contacts held: refused before any wallet call, both kept.
    let (manager, wallet) = fresh();
    manager
        .add_contact(Contact::new("Alice", ALICE))
        .await
        .unwrap();
    manager.add_contact(Contact::new("Bob", BOB)).await.unwrap();
    let before = wallet.calls().len();
    let got = manager
        .update_contact(ALICE, Contact::new("Mallory", BOB))
        .await;
    assert!(matches!(got, Err(Error::IdentityError(_))), "{got:?}");
    assert_eq!(wallet.calls().len(), before);
    let names: Vec<String> = manager
        .list_contacts()
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.name)
        .collect();
    assert_eq!(names, ["Alice", "Bob"]);

    // The control: a contact of the key named is updated.
    manager
        .update_contact(ALICE, Contact::new("Alice v2", ALICE))
        .await
        .unwrap();
    assert_eq!(
        manager.get_contact(ALICE).await.unwrap().unwrap().name,
        "Alice v2"
    );
}

#[tokio::test]
async fn update_contact_refuses_a_named_text_that_is_no_key_cold_and_warm_959() {
    // The key named is judged by `validateIdentityKey`'s rule before any
    // wallet call, as `get_contact` judges it: cold and warm alike.
    let refusal = Err(Error::IdentityError(
        "Invalid contact: identityKey must be a canonical compressed public key".to_string(),
    ));

    let (manager, wallet) = fresh();
    let got = manager.update_contact("zz", Contact::new("X", "zz")).await;
    assert_eq!(got, refusal, "cold");
    assert!(wallet.calls().is_empty(), "{:?}", wallet.calls());

    let (manager, wallet) = fresh();
    manager
        .add_contact(Contact::new("Alice", ALICE))
        .await
        .unwrap();
    let before = wallet.calls().len();
    let got = manager.update_contact("zz", Contact::new("X", "zz")).await;
    assert_eq!(got, refusal, "warm");
    assert_eq!(wallet.calls().len(), before);
}

/// `update_contact` for a key the loaded contacts lack is refused
/// `ContactNotFound` in words that carry nothing of the key text (#1671).
#[tokio::test]
async fn update_contact_for_a_key_not_held_names_no_key_text_1671() {
    let (manager, _wallet) = fresh();
    let got = manager
        .update_contact(ALICE, Contact::new("Alice", ALICE))
        .await;
    let Err(error @ Error::ContactNotFound(_)) = got else {
        panic!("{got:?}");
    };
    for out in [error.to_string(), format!("{error:?}")] {
        assert!(!out.contains(&ALICE[..8]), "{out}");
        assert!(
            out.contains("no contact for the identity key given"),
            "{out}"
        );
    }
}

//! bsv-rs#1390: a parse-budget decline at the contacts manager's listed reads
//! is an answer of its own. The lookup that finds a contact's stored output
//! (`add_contact` over a held contact), the removal of a contact stored in
//! the reference's form and the removal of a contact stored in the 0.8 form
//! each read a listing's BEEF under the manager's configured budget; a
//! budget below that BEEF's per-element overhead answers
//! `Error::BeefResourceLimit` at each, and every other failure of those reads
//! keeps the reference's words. Each test runs over the contacts replay's
//! basket wallet (`support/contacts_replay_wallet.rs`), a contact written
//! into it by a manager under an unbounded budget, then read by a fresh
//! manager. No network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(feature = "identity")]

#[path = "support/contacts_legacy_writer_1096.rs"]
mod contacts_legacy_writer_1096;
#[path = "support/contacts_replay_wallet.rs"]
mod contacts_replay_wallet;

use bsv_rs::identity::{Contact, ContactsManager, ContactsManagerConfig};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::transaction::BeefParseBudget;
use bsv_rs::Error;
use contacts_legacy_writer_1096::{write_old_contact, OldContact};
use contacts_replay_wallet::{Basket, Fault};

fn key(n: u8) -> String {
    PrivateKey::from_bytes(&[n; 32])
        .unwrap()
        .public_key()
        .to_hex()
}

/// A budget below the per-element overhead of any listing's BEEF.
fn low() -> BeefParseBudget {
    BeefParseBudget::per_parse_bytes(Some(1))
}

fn manager(wallet: &Basket, budget: BeefParseBudget) -> ContactsManager<Basket> {
    ContactsManager::new(
        wallet.clone(),
        ContactsManagerConfig::default().with_beef_parse_budget(budget),
    )
}

/// A basket holding the contact of `n` in the reference's form.
async fn holding(n: u8) -> Basket {
    let wallet = Basket::new();
    manager(&wallet, BeefParseBudget::unbounded())
        .add_contact(Contact::new("Alice", key(n)))
        .await
        .unwrap();
    wallet
}

fn throw(call: &str) -> Fault {
    Fault {
        call: call.to_string(),
        turn: 1,
        mode: "throw".to_string(),
    }
}

/// `find_existing` over a held contact: the listed BEEF declined is the
/// decline, and a lookup output that does not open keeps the reference's
/// words.
#[tokio::test]
async fn the_contacts_lookup_answers_a_budget_decline_as_the_decline_1390() {
    let wallet = holding(21).await;
    let declined = manager(&wallet, low())
        .add_contact(Contact::new("Alice B", key(21)))
        .await;
    assert!(
        matches!(declined, Err(Error::BeefResourceLimit(_))),
        "a budget below the BEEF's overhead is the decline: {declined:?}"
    );

    let warm = manager(&wallet, BeefParseBudget::unbounded());
    warm.list_contacts_with_refresh(true).await.unwrap();
    wallet.begin(vec![throw("decrypt")]);
    let refused = warm.add_contact(Contact::new("Alice B", key(21))).await;
    wallet.end();
    assert_eq!(
        refused,
        Err(Error::IdentityError(
            "Unable to authenticate a contact lookup result".into()
        )),
        "an output that does not open keeps the lookup's words"
    );
}

/// The removal of a contact held in the reference's form: the listed BEEF
/// declined is the decline, and a spend that fails keeps the removal's
/// words.
#[tokio::test]
async fn the_contacts_removal_answers_a_budget_decline_as_the_decline_1390() {
    let wallet = holding(22).await;
    let declined = manager(&wallet, low()).remove_contact(&key(22)).await;
    assert!(
        matches!(declined, Err(Error::BeefResourceLimit(_))),
        "a budget below the BEEF's overhead is the decline: {declined:?}"
    );

    wallet.begin(vec![throw("createAction")]);
    let refused = manager(&wallet, BeefParseBudget::unbounded())
        .remove_contact(&key(22))
        .await;
    wallet.end();
    assert_eq!(
        refused,
        Err(Error::IdentityError(
            "Unable to authenticate or remove a contact output".into()
        )),
        "a failed spend keeps the removal's words"
    );
}

/// The removal of a contact held in the 0.8 form: the listed BEEF declined
/// is the decline, and a spend that fails keeps the removal's words.
#[tokio::test]
async fn the_removal_of_an_08_contact_answers_a_budget_decline_as_the_decline_1390() {
    let old = OldContact {
        identity_key: key(23),
        name: "carol".to_string(),
        avatar_url: None,
        added_at: 1_700_000_000_023,
        notes: None,
        tags: Vec::new(),
        metadata: None,
    };
    let wallet = Basket::new();
    write_old_contact(&wallet, &old).await;
    let declined = manager(&wallet, low()).remove_contact(&key(23)).await;
    assert!(
        matches!(declined, Err(Error::BeefResourceLimit(_))),
        "a budget below the BEEF's overhead is the decline: {declined:?}"
    );

    wallet.begin(vec![throw("createAction")]);
    let refused = manager(&wallet, BeefParseBudget::unbounded())
        .remove_contact(&key(23))
        .await;
    wallet.end();
    assert_eq!(
        refused,
        Err(Error::IdentityError(
            "Unable to authenticate or remove a contact output".into()
        )),
        "a failed spend keeps the removal's words"
    );
}

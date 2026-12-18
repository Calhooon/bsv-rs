//! #1096: contacts a 0.8 wallet stored are found by the 0.9 manager and
//! re-written once in the 0.9 form.
//!
//! The 0.8 line stored a contact as a one-field token under `[1, 'contact']`
//! (`support/contacts_legacy_writer_1096.rs`, its writer kept for this test);
//! the 0.9 load reads the reference's form alone and dropped every such
//! token. Each test runs over the contacts replay's basket wallet
//! (`support/contacts_replay_wallet.rs`, the `ProtoWallet` of the scalar 9 over
//! a basket it keeps), the 0.8 tokens written into it by the kept writer, a
//! fresh `ContactsManager` over it standing for the upgraded wallet. No
//! network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(feature = "identity")]

#[path = "support/contacts_legacy_writer_1096.rs"]
mod contacts_legacy_writer_1096;
#[path = "support/contacts_replay_wallet.rs"]
mod contacts_replay_wallet;

use bsv_rs::identity::{Contact, ContactsManager, ContactsManagerConfig};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::LockingScript;
use bsv_rs::wallet::{ListOutputsArgs, OutputInclude, WalletInterface};
use contacts_legacy_writer_1096::{
    old_lock, old_tag, write_old_contact, write_old_contact_with_tag, OldContact,
};
use contacts_replay_wallet::{Basket, Fault};

fn key(n: u8) -> String {
    PrivateKey::from_bytes(&[n; 32])
        .unwrap()
        .public_key()
        .to_hex()
}

fn old(n: u8, name: &str) -> OldContact {
    OldContact {
        identity_key: key(n),
        name: name.to_string(),
        avatar_url: Some(format!("https://example.com/{name}.png")),
        added_at: 1_700_000_000_000 + u64::from(n),
        notes: Some(format!("met {name} at the conference")),
        tags: vec!["friends".to_string(), format!("tag-{n}")],
        metadata: None,
    }
}

fn manager(wallet: &Basket) -> ContactsManager<Basket> {
    ContactsManager::new(wallet.clone(), ContactsManagerConfig::default())
}

/// Every output of the basket: its locking script's PushDrop field count.
async fn field_counts(wallet: &Basket) -> Vec<usize> {
    let listed = wallet
        .list_outputs(
            ListOutputsArgs {
                basket: "contacts".into(),
                tags: None,
                tag_query_mode: None,
                include: Some(OutputInclude::LockingScripts),
                include_custom_instructions: Some(true),
                include_tags: None,
                include_labels: None,
                limit: Some(1000),
                offset: None,
                seek_permission: None,
            },
            None,
        )
        .await
        .unwrap();
    listed
        .outputs
        .iter()
        .map(|o| {
            let script = LockingScript::from_binary(o.locking_script.as_ref().unwrap()).unwrap();
            PushDrop::decode(&script).unwrap().fields.len()
        })
        .collect()
}

fn count(calls: &[&str], name: &str) -> usize {
    calls.iter().filter(|c| **c == name).count()
}

/// The issue's done: three contacts stored by the 0.8 writer are found by
/// the 0.9 manager with every member the 0.8 record carried, each re-written
/// once (one update spending its token), the basket then holding the 0.9
/// form alone; a fresh manager finds each by its 0.9 tag (a read by key, an
/// update) and a second load re-writes nothing.
#[tokio::test]
async fn contacts_a_08_wallet_stored_are_found_and_rewritten_once_1096() {
    let wallet = Basket::new();
    let stored = [old(3, "alice"), old(4, "bob"), old(5, "carol")];
    for contact in &stored {
        write_old_contact(&wallet, contact).await;
    }
    assert_eq!(field_counts(&wallet).await, vec![1, 1, 1]);

    wallet.begin(Vec::new());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    let mut names: Vec<&str> = found.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["alice", "bob", "carol"]);
    for want in &stored {
        let got = found
            .iter()
            .find(|c| c.identity_key == want.identity_key)
            .unwrap();
        assert_eq!(got.name, want.name);
        assert_eq!(got.avatar_url, want.avatar_url);
        assert_eq!(got.notes, want.notes);
        assert_eq!(got.tags, want.tags);
        assert_eq!(got.added_at, want.added_at);
    }
    assert_eq!(count(&calls, "createAction"), 3, "{calls:?}");
    assert_eq!(count(&calls, "signAction"), 3, "{calls:?}");
    assert_eq!(count(&calls, "abortAction"), 0, "{calls:?}");
    assert_eq!(field_counts(&wallet).await, vec![2, 2, 2]);

    // The 0.9 tag finds each, on a manager that never loaded.
    let fresh = manager(&wallet);
    let bob = fresh.get_contact(&key(4)).await.unwrap().unwrap();
    assert_eq!(bob.name, "bob");
    let fresh = manager(&wallet);
    fresh
        .update_contact(&key(5), Contact::new("carol c.", key(5)))
        .await
        .unwrap();

    // A second load re-writes nothing.
    wallet.begin(Vec::new());
    let again = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    assert_eq!(again.len(), 3);
    assert!(again.iter().any(|c| c.name == "carol c."));
    assert_eq!(count(&calls, "createAction"), 0, "{calls:?}");
    assert_eq!(count(&calls, "signAction"), 0, "{calls:?}");
    assert_eq!(count(&calls, "decrypt"), 3, "{calls:?}");
}

/// The old tag is never read: a 0.8 token under a tag the 0.9 wallet would
/// not derive (the other HMAC key form of a wallet whose key has a leading
/// zero octet, or any other text) is found and re-written as well.
#[tokio::test]
async fn a_08_contact_under_either_tag_form_is_found_1096() {
    let wallet = Basket::new();
    let contact = old(6, "dave");
    write_old_contact_with_tag(
        &wallet,
        &contact,
        format!("identityKey {}", "00".repeat(32)),
    )
    .await;
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "dave");
    assert_eq!(field_counts(&wallet).await, vec![2]);
    let fresh = manager(&wallet);
    assert_eq!(
        fresh.get_contact(&key(6)).await.unwrap().unwrap().name,
        "dave"
    );
}

/// A 0.8 token of an identity the basket already holds in the 0.9 form is
/// left as it is and not shown: the 0.9 contact is the one shown, nothing is
/// spent.
#[tokio::test]
async fn an_08_token_of_a_contact_held_in_the_09_form_is_left_untouched_1096() {
    let wallet = Basket::new();
    manager(&wallet)
        .add_contact(Contact::new("erin (new)", key(7)))
        .await
        .unwrap();
    write_old_contact(&wallet, &old(7, "erin (old)")).await;
    wallet.begin(Vec::new());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "erin (new)");
    assert_eq!(count(&calls, "createAction"), 0, "{calls:?}");
    assert_eq!(field_counts(&wallet).await, vec![2, 1]);
}

/// A one-field token whose key is not this wallet's own 0.8 key is never
/// decrypted, shown or spent; a 0.8 token whose record no longer validates
/// (an empty name) is left as it is.
#[tokio::test]
async fn a_token_this_wallet_did_not_write_in_the_08_form_is_never_spent_1096() {
    let wallet = Basket::new();
    // The 0.8 form, locked by a key that is not this wallet's.
    let script = {
        let lock = old_lock(&wallet, &old(8, "frank"), "AAAA").await;
        let token = PushDrop::decode(&LockingScript::from_binary(&lock).unwrap()).unwrap();
        let other = PrivateKey::from_bytes(&[2; 32]).unwrap().public_key();
        PushDrop::new(other, token.fields).lock().to_binary()
    };
    let key_id = contacts_legacy_writer_1096::old_key_id();
    wallet
        .create_action(
            bsv_rs::wallet::CreateActionArgs {
                description: "Add Contact: frank".into(),
                outputs: Some(vec![bsv_rs::wallet::CreateActionOutput {
                    locking_script: script,
                    satoshis: 1,
                    output_description: "Contact".into(),
                    basket: Some("contacts".into()),
                    custom_instructions: Some(serde_json::json!({ "keyID": key_id }).to_string()),
                    tags: Some(vec![old_tag(&wallet, &key(8)).await]),
                }]),
                input_beef: None,
                inputs: None,
                lock_time: None,
                version: None,
                labels: None,
                options: None,
            },
            None,
        )
        .await
        .unwrap();
    let mut nameless = old(9, "");
    nameless.name.clear();
    write_old_contact(&wallet, &nameless).await;

    wallet.begin(Vec::new());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    assert!(found.is_empty());
    assert_eq!(count(&calls, "createAction"), 0, "{calls:?}");
    // The stranger's token is refused at its key, before any decryption.
    assert_eq!(count(&calls, "decrypt"), 1, "{calls:?}");
    assert_eq!(field_counts(&wallet).await, vec![1, 1]);
}

/// A re-write the wallet refuses leaves the 0.8 token unspent: the contact is
/// shown from it, and the next load re-writes it.
#[tokio::test]
async fn a_refused_rewrite_leaves_the_08_token_and_the_next_load_rewrites_it_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(10, "grace")).await;
    wallet.begin(vec![Fault {
        call: "createAction".into(),
        turn: 1,
        mode: "throw".into(),
    }]);
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    wallet.end();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "grace");
    assert_eq!(field_counts(&wallet).await, vec![1]);

    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(field_counts(&wallet).await, vec![2]);
}

/// A re-written contact removed through the 0.9 manager stays removed: its
/// 0.8 token was spent by the re-write, so no later load finds it.
#[tokio::test]
async fn a_rewritten_contact_removed_stays_removed_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(11, "heidi")).await;
    let manager_ = manager(&wallet);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    manager_.remove_contact(&key(11)).await.unwrap();
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    assert!(found.is_empty());
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
}

fn listing(include: OutputInclude) -> ListOutputsArgs {
    ListOutputsArgs {
        basket: "contacts".into(),
        tags: None,
        tag_query_mode: None,
        include: Some(include),
        include_custom_instructions: Some(true),
        include_tags: None,
        include_labels: None,
        limit: Some(1000),
        offset: None,
        seek_permission: None,
    }
}

/// The re-write's spend unlocks the 0.8 token it spends: the input of the
/// re-written token's transaction that spends the 0.8 token verifies against
/// that token's script (the old token signed under the 0.8 derivation).
#[tokio::test]
async fn the_rewrite_unlocks_the_08_token_it_spends_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(12, "ivan")).await;
    let before = wallet
        .list_outputs(listing(OutputInclude::LockingScripts), None)
        .await
        .unwrap();
    let old_out = before.outputs[0].clone();
    let old_lock = old_out.locking_script.clone().unwrap();
    manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let after = wallet
        .list_outputs(listing(OutputInclude::EntireTransactions), None)
        .await
        .unwrap();
    let beef = after.beef.unwrap();
    let txid = after.outputs[0].outpoint.txid;
    let tx = bsv_rs::transaction::Transaction::from_beef(&beef, Some(txid)).unwrap();
    let old_txid = old_out.outpoint.txid.to_string();
    let index = tx
        .inputs()
        .iter()
        .position(|i| {
            i.get_source_txid().unwrap() == old_txid
                && i.source_output_index == old_out.outpoint.vout
        })
        .unwrap();
    bsv_rs::transaction::verify_input(
        &old_lock,
        1,
        &tx.to_binary(),
        index,
        &bsv_rs::transaction::InputRules::reference_default(),
    )
    .unwrap();
}

/// Only a one-field token is the 0.8 form: a two-field token under this
/// wallet's own 0.8 key, its field 0 a 0.8 ciphertext, is never
/// decrypted, shown or spent.
#[tokio::test]
async fn a_two_field_token_under_the_08_key_is_not_the_08_form_1096() {
    let wallet = Basket::new();
    let key_id = contacts_legacy_writer_1096::old_key_id();
    let script = {
        let lock = old_lock(&wallet, &old(13, "judy"), &key_id).await;
        let token = PushDrop::decode(&LockingScript::from_binary(&lock).unwrap()).unwrap();
        let mut fields = token.fields;
        fields.push(vec![1, 2, 3]);
        PushDrop::new(token.locking_public_key, fields)
            .lock()
            .to_binary()
    };
    wallet
        .create_action(
            bsv_rs::wallet::CreateActionArgs {
                description: "Add Contact: judy".into(),
                outputs: Some(vec![bsv_rs::wallet::CreateActionOutput {
                    locking_script: script,
                    satoshis: 1,
                    output_description: "Contact".into(),
                    basket: Some("contacts".into()),
                    custom_instructions: Some(serde_json::json!({ "keyID": key_id }).to_string()),
                    tags: Some(vec![old_tag(&wallet, &key(13)).await]),
                }]),
                input_beef: None,
                inputs: None,
                lock_time: None,
                version: None,
                labels: None,
                options: None,
            },
            None,
        )
        .await
        .unwrap();
    wallet.begin(Vec::new());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    assert!(found.is_empty());
    assert_eq!(count(&calls, "decrypt"), 0, "{calls:?}");
    assert_eq!(count(&calls, "createAction"), 0, "{calls:?}");
    assert_eq!(field_counts(&wallet).await, vec![2]);
}

/// The 0.8 save validated no key: a contact stored with its key in upper
/// case is the same key, found and re-written in the lower case the 0.9
/// record requires.
#[tokio::test]
async fn a_08_contact_stored_with_an_upper_case_key_is_found_1096() {
    let wallet = Basket::new();
    let mut contact = old(14, "kim");
    contact.identity_key = contact.identity_key.to_ascii_uppercase();
    write_old_contact(&wallet, &contact).await;
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].identity_key, key(14));
    assert_eq!(field_counts(&wallet).await, vec![2]);
}

/// Two 0.8 tokens of one identity: one is re-written, the other left as
/// stored and not shown.
#[tokio::test]
async fn two_08_tokens_of_one_identity_are_rewritten_once_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(15, "leo")).await;
    write_old_contact(&wallet, &old(15, "leo")).await;
    wallet.begin(Vec::new());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    assert_eq!(found.len(), 1);
    assert_eq!(count(&calls, "createAction"), 1, "{calls:?}");
    let mut counts = field_counts(&wallet).await;
    counts.sort_unstable();
    assert_eq!(counts, vec![1, 2]);
}

/// A removal removes a contact the 0.8 line stored, over a cold cache: the
/// 0.9 tag finds nothing, so its 0.8 token is spent with no replacement,
/// nothing re-written, and a later load does not find it.
#[tokio::test]
async fn a_cold_removal_of_a_08_contact_removes_it_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(16, "mia")).await;
    wallet.begin(Vec::new());
    manager(&wallet).remove_contact(&key(16)).await.unwrap();
    let (calls, _) = wallet.end();
    assert_eq!(count(&calls, "createAction"), 1, "{calls:?}");
    assert_eq!(count(&calls, "encrypt"), 0, "nothing re-written: {calls:?}");
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    assert!(found.is_empty());
}

/// A removal over a loaded cache of a contact shown from a 0.8 token whose
/// re-write the wallet refused removes it.
#[tokio::test]
async fn a_warm_removal_of_a_contact_shown_from_its_08_token_removes_it_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(17, "nina")).await;
    let manager_ = manager(&wallet);
    wallet.begin(vec![Fault {
        call: "createAction".into(),
        turn: 1,
        mode: "throw".into(),
    }]);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    wallet.end();
    assert_eq!(field_counts(&wallet).await, vec![1]);
    manager_.remove_contact(&key(17)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// A removal of a contact held in the 0.9 form beside a 0.8 token of it,
/// after a load, spends both: a later load does not bring it back.
#[tokio::test]
async fn a_removal_spends_a_08_token_left_beside_the_09_form_1096() {
    let wallet = Basket::new();
    manager(&wallet)
        .add_contact(Contact::new("olga (new)", key(18)))
        .await
        .unwrap();
    write_old_contact(&wallet, &old(18, "olga (old)")).await;
    let manager_ = manager(&wallet);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    manager_.remove_contact(&key(18)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// A removal right after a load that re-wrote one of two 0.8 tokens of an
/// identity spends the other too: a later load does not bring it back.
#[tokio::test]
async fn a_removal_after_two_08_tokens_of_one_identity_leaves_nothing_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(19, "pia")).await;
    write_old_contact(&wallet, &old(19, "pia")).await;
    let manager_ = manager(&wallet);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    manager_.remove_contact(&key(19)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// A contact shown from its 0.8 token after a refused re-write, then saved
/// (a 0.9 token written beside it), then removed: nothing is left.
#[tokio::test]
async fn a_removal_after_a_save_over_a_refused_rewrite_leaves_nothing_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(20, "quin")).await;
    let manager_ = manager(&wallet);
    wallet.begin(vec![Fault {
        call: "createAction".into(),
        turn: 1,
        mode: "throw".into(),
    }]);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    wallet.end();
    manager_
        .add_contact(Contact::new("quin", key(20)))
        .await
        .unwrap();
    manager_.remove_contact(&key(20)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// A removal over a cold cache of a contact held in the 0.9 form beside a
/// 0.8 token of it spends both: no load has said what the basket holds, so
/// the removal asks for the 0.8 form too, and a later load finds nothing.
#[tokio::test]
async fn a_cold_removal_spends_a_08_token_left_beside_the_09_form_1096() {
    let wallet = Basket::new();
    manager(&wallet)
        .add_contact(Contact::new("rosa (new)", key(21)))
        .await
        .unwrap();
    write_old_contact(&wallet, &old(21, "rosa (old)")).await;
    manager(&wallet).remove_contact(&key(21)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// The reader of the 0.8 form applies the 0.9 read's size rule before it
/// decodes a token: an output whose script passes it is dropped as the 0.9
/// read drops it, with no wallet call, never decrypted, shown or spent.
#[tokio::test]
async fn an_08_token_past_the_09_size_rule_is_dropped_before_any_wallet_call_1096() {
    let wallet = Basket::new();
    let mut big = old(22, "sven");
    big.notes = Some("n".repeat(70_000));
    write_old_contact(&wallet, &big).await;
    let scripts = wallet
        .list_outputs(listing(OutputInclude::LockingScripts), None)
        .await
        .unwrap();
    // Past the bound the 0.9 read drops at: 64 KiB, 1 KiB and 2048 bytes.
    assert!(scripts.outputs[0].locking_script.as_ref().unwrap().len() > 64 * 1024 + 1024 + 2048);
    wallet.begin(Vec::new());
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    let (calls, _) = wallet.end();
    assert!(found.is_empty());
    assert_eq!(count(&calls, "getPublicKey"), 0, "{calls:?}");
    assert_eq!(count(&calls, "decrypt"), 0, "{calls:?}");
    assert_eq!(count(&calls, "createAction"), 0, "{calls:?}");
    assert_eq!(field_counts(&wallet).await, vec![1]);
}

/// A removal whose 0.9 spend went through and whose listing for the 0.8
/// form then failed answers that failure, and the contact it spent is gone
/// from the cache: a read from the cache does not show a contact the basket
/// no longer holds in the 0.9 form. The identity stays noted, so the
/// removal tried again spends the 0.8 token the failure left.
#[tokio::test]
async fn a_failed_08_listing_after_the_09_spend_still_drops_the_cached_contact_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(23, "tara")).await;
    write_old_contact(&wallet, &old(23, "tara")).await;
    let manager_ = manager(&wallet);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    // The removal's listings: the tag's, then the one for the 0.8 form.
    wallet.begin(vec![Fault {
        call: "listOutputs".into(),
        turn: 2,
        mode: "throw".into(),
    }]);
    let err = manager_.remove_contact(&key(23)).await.unwrap_err();
    let (calls, _) = wallet.end();
    assert_eq!(count(&calls, "signAction"), 1, "{calls:?}");
    assert_eq!(err.to_string(), "wallet error: listOutputs failed");
    assert!(manager_.list_contacts().await.unwrap().is_empty());
    assert_eq!(field_counts(&wallet).await, vec![1]);
    // The removal tried again spends the 0.8 token that failure left, and a
    // later load does not bring the contact back.
    manager_.remove_contact(&key(23)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// A load whose listing with the transactions fails leaves the 0.8 token
/// unspent and the re-write unattempted; the identity is noted, so a save
/// and then a removal of the contact leave nothing in the basket.
#[tokio::test]
async fn a_removal_after_an_unattempted_rewrite_leaves_nothing_1096() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(24, "uma")).await;
    let manager_ = manager(&wallet);
    // The load's listings: the scripts', then the one the re-write needs.
    wallet.begin(vec![Fault {
        call: "listOutputs".into(),
        turn: 2,
        mode: "throw".into(),
    }]);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        1
    );
    let (calls, _) = wallet.end();
    assert_eq!(count(&calls, "createAction"), 0, "{calls:?}");
    manager_
        .add_contact(Contact::new("uma", key(24)))
        .await
        .unwrap();
    manager_.remove_contact(&key(24)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
}

/// A removal over a loaded cache of a contact held in the 0.9 form alone
/// makes the reference's calls alone: one listing, by the tag, and no
/// listing for the 0.8 form.
#[tokio::test]
async fn a_warm_removal_of_a_09_contact_makes_no_08_listing_1096() {
    let wallet = Basket::new();
    let manager_ = manager(&wallet);
    manager_
        .add_contact(Contact::new("vic", key(25)))
        .await
        .unwrap();
    wallet.begin(Vec::new());
    manager_.remove_contact(&key(25)).await.unwrap();
    let (calls, _) = wallet.end();
    assert_eq!(count(&calls, "listOutputs"), 1, "{calls:?}");
    assert_eq!(count(&calls, "signAction"), 1, "{calls:?}");
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
}

/// Two identities each held in the 0.9 form beside a 0.8 token of it, after
/// a load: the removal of one keeps the other noted, so its removal spends
/// its 0.8 token too and the basket is left empty (#705: the note's
/// `retain` written to keep the removed identity alone passed every test
/// until then, a later removal of the other identity leaving its 0.8 token).
#[tokio::test]
async fn removing_one_of_two_identities_beside_08_tokens_keeps_the_other_noted_705() {
    let wallet = Basket::new();
    for (n, name) in [(26, "wes"), (27, "xia")] {
        manager(&wallet)
            .add_contact(Contact::new(format!("{name} (new)"), key(n)))
            .await
            .unwrap();
        write_old_contact(&wallet, &old(n, &format!("{name} (old)"))).await;
    }
    let manager_ = manager(&wallet);
    assert_eq!(
        manager_
            .list_contacts_with_refresh(false)
            .await
            .unwrap()
            .len(),
        2
    );
    manager_.remove_contact(&key(26)).await.unwrap();
    manager_.remove_contact(&key(27)).await.unwrap();
    assert_eq!(field_counts(&wallet).await, <[usize; 0]>::default());
    assert!(manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap()
        .is_empty());
}

/// The reader of the 0.8 form asks the wallet's key and its decryption
/// under the 0.8 derivation as the 0.8 writer wrote them: counterparty self,
/// the key for self (#705: each of the three members dropped from its
/// request passed every test, the `ProtoWallet` answering the same key and
/// plaintext for an absent counterparty and for self).
#[tokio::test]
async fn the_08_reader_asks_its_key_and_decryption_for_self_705() {
    let wallet = Basket::new();
    write_old_contact(&wallet, &old(28, "yan")).await;
    let before = wallet.key_calls().len();
    let found = manager(&wallet)
        .list_contacts_with_refresh(false)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    let old_protocol = serde_json::json!([1, "contact"]);
    let read: Vec<_> = wallet.key_calls()[before..]
        .iter()
        .filter(|c| c["protocol_id"] == old_protocol)
        .cloned()
        .collect();
    let named = |call: &str| read.iter().filter(|c| c["call"] == call).count();
    assert_eq!(
        (named("getPublicKey"), named("decrypt")),
        (1, 1),
        "{read:?}"
    );
    for call in &read {
        assert_eq!(call["counterparty"], "self", "{call}");
        if call["call"] == "getPublicKey" {
            assert_eq!(call["for_self"], true, "{call}");
        }
    }
}

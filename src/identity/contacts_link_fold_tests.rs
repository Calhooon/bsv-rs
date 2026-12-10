#![cfg(test)]
//! The contacts manager reads a listed output's own id and output through the
//! subject door, never its input ancestry, so a listed source whose ancestry is
//! a pathological shared-parent fan-in (outside the fields the manager reads) no
//! longer re-materialises that ancestry: `listed_source` answers from the
//! subject alone where the former whole-BEEF link was refused by the #749 heap
//! bound (bsv-rs #749).

use super::*;
use crate::script::LockingScript;
use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput, Txid};
use crate::wallet::{ListOutputsResult, Outpoint, ProtoWallet, WalletOutput};

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A BEEF whose subject (the listed output's transaction) spends a shared
/// parent of 700 one-byte outputs 700 ways: linking its ancestry
/// re-materialises ~699 stubs of that parent, over the default #749 heap bound,
/// which the subject door never pays because it reads the subject alone. (The
/// fan-in that `tests/beef_link_heap_749c.rs` pins as refused under the default.)
fn listed_with_fanin_ancestry() -> (Vec<u8>, Txid) {
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..700 {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    let pid = parent.id();
    let mut child = Transaction::new();
    for k in 0..700 {
        child
            .add_input(TransactionInput::new(pid.parse().unwrap(), k))
            .unwrap();
    }
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let cid = child.id();
    let mut beef = Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let txid = Txid::from_hex(&cid).unwrap();
    (beef.to_binary().unwrap(), txid)
}

#[test]
fn listed_source_reads_the_subject_alone_over_a_pathological_ancestry_749() {
    let (beef, txid) = listed_with_fanin_ancestry();
    let output = WalletOutput {
        satoshis: 1,
        locking_script: None,
        spendable: true,
        custom_instructions: None,
        tags: None,
        outpoint: Outpoint { txid, vout: 0 },
        labels: None,
    };
    let existing = ListOutputsResult {
        total_outputs: 1,
        beef: Some(beef),
        outputs: vec![output.clone()],
    };
    // The subject door reads the listed output without linking its ancestry, so
    // the pathological fan-in never trips the #749 heap bound. With the former
    // from_beef door, linking the fan-in is refused and this is an Err.
    let source = ContactsManager::<ProtoWallet>::listed_source(
        &existing,
        &output,
        &crate::transaction::BeefParseBudget::unbounded(),
    )
    .expect("the subject door reads the listed output over any ancestry");
    assert_eq!(source.satoshis, 1);
}

/// A listed output whose BEEF carries a small token at output 0 and 4000
/// further empty outputs: a large per-element struct overhead for a small
/// wire.
fn listed_with_big_output() -> (Vec<u8>, Txid) {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, op_true())).unwrap();
    for _ in 0..4000 {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let txid = Txid::from_hex(&tx.id()).unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    (beef.to_binary().unwrap(), txid)
}

/// The contacts manager forwards its configured parse budget to the listed
/// source read (bsv-rs #1390): `delete_listed` reads
/// `self.config.beef_parse_budget` at the `listed_source` call, so a budget
/// below a disproportionate output's per-element overhead declines the subject
/// read where an unbounded budget reads past it (the spend then failing, not
/// the budget). Wrong wiring (passing the wrong budget) would read the output
/// under the low budget too.
#[tokio::test]
async fn the_contacts_spend_door_reads_under_its_configured_budget_1390() {
    let (beef, txid) = listed_with_big_output();
    let output = WalletOutput {
        satoshis: 1,
        locking_script: None,
        spendable: true,
        custom_instructions: None,
        tags: None,
        outpoint: Outpoint { txid, vout: 0 },
        labels: None,
    };
    let existing = ListOutputsResult {
        total_outputs: 1,
        beef: Some(beef),
        outputs: vec![output.clone()],
    };
    let signing = crate::wallet::Protocol::new(crate::wallet::SecurityLevel::App, "contact");

    let bounded = ContactsManager::new(
        ProtoWallet::new(None),
        crate::identity::ContactsManagerConfig::default().with_beef_parse_budget(
            crate::transaction::BeefParseBudget::per_parse_bytes(Some(4 * 1024)),
        ),
    );
    let declined = bounded
        .delete_listed(&existing, &output, "1".to_string(), signing.clone())
        .await;
    assert!(
        matches!(declined, Err(crate::Error::BeefResourceLimit(_))),
        "a budget below the overhead declines the listed source read: {declined:?}"
    );

    let open = ContactsManager::new(
        ProtoWallet::new(None),
        crate::identity::ContactsManagerConfig::default()
            .with_beef_parse_budget(crate::transaction::BeefParseBudget::unbounded()),
    );
    let read = open
        .delete_listed(&existing, &output, "1".to_string(), signing)
        .await;
    assert!(
        !matches!(read, Err(crate::Error::BeefResourceLimit(_))),
        "an unbounded budget reads past the parse, never a resource decline: {read:?}"
    );
}

/// The update spend forwards the manager's configured parse budget to the
/// listed source read (bsv-rs#1390): `update_contact_on_chain` reads
/// `self.config.beef_parse_budget` at its `listed_source` call, so a budget
/// below a disproportionate output's per-element overhead declines the
/// subject read where an unbounded budget reads past it (the spend then
/// failing at the wallet, not the budget). RED if the door passes an
/// unbounded budget instead.
#[tokio::test]
async fn the_contacts_update_door_reads_under_its_configured_budget_1390() {
    use crate::transaction::BeefParseBudget;
    let (beef, txid) = listed_with_big_output();
    let output = WalletOutput {
        satoshis: 1,
        locking_script: None,
        spendable: true,
        custom_instructions: None,
        tags: None,
        outpoint: Outpoint { txid, vout: 0 },
        labels: None,
    };
    let existing = ListOutputsResult {
        total_outputs: 1,
        beef: Some(beef),
        outputs: vec![output],
    };
    let signing = crate::wallet::Protocol::new(crate::wallet::SecurityLevel::App, "contact");
    let contact = Contact::new(
        "Alice",
        crate::primitives::PrivateKey::from_hex(&"07".repeat(32))
            .unwrap()
            .public_key()
            .to_hex(),
    );
    let update = |budget: BeefParseBudget| {
        let (existing, contact, signing) = (existing.clone(), contact.clone(), signing.clone());
        async move {
            ContactsManager::new(
                ProtoWallet::new(None),
                crate::identity::ContactsManagerConfig::default().with_beef_parse_budget(budget),
            )
            .update_contact_on_chain(
                &existing,
                (0, "1".to_string()),
                &contact,
                &op_true(),
                "tag",
                signing,
            )
            .await
        }
    };
    let declined = update(BeefParseBudget::per_parse_bytes(Some(4 * 1024))).await;
    assert!(
        matches!(declined, Err(crate::Error::BeefResourceLimit(_))),
        "a budget below the overhead declines the listed source read: {declined:?}"
    );
    let read = update(BeefParseBudget::unbounded()).await;
    assert!(
        !matches!(read, Err(crate::Error::BeefResourceLimit(_))),
        "an unbounded budget reads past the parse, never a resource decline: {read:?}"
    );
}

/// The lookup that finds a contact's stored output forwards the manager's
/// configured parse budget to the listed source read (bsv-rs#1390):
/// `find_existing` opens each listed output through `open_listed`, which
/// reads `self.config.beef_parse_budget`. A contact token this manager's own
/// writer locked, at output 0 of a disproportionate BEEF, is found under an
/// unbounded budget and not opened under a budget below the BEEF's
/// per-element overhead: the decline its own answer, `BeefResourceLimit`.
/// RED if `open_listed` passes an unbounded budget, or if `find_existing`
/// maps the decline into its authentication refusal.
#[tokio::test]
async fn the_contacts_lookup_opens_under_its_configured_budget_1390() {
    use crate::primitives::PrivateKey;
    use crate::transaction::BeefParseBudget;
    let holder = PrivateKey::from_hex(&"09".repeat(32)).unwrap();
    let identity_key = PrivateKey::from_hex(&"07".repeat(32))
        .unwrap()
        .public_key()
        .to_hex();
    let manager = |budget: BeefParseBudget| {
        ContactsManager::new(
            ProtoWallet::new(Some(holder.clone())),
            crate::identity::ContactsManagerConfig::default().with_beef_parse_budget(budget),
        )
    };
    let key_id = crate::primitives::to_base64(&[0x13; 32]);
    let contact = Contact::new("Alice", identity_key.clone());
    let record = record::record_of(&contact).unwrap();
    let lock = manager(BeefParseBudget::unbounded())
        .contact_lock(&record, &key_id)
        .await
        .unwrap();
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(1, lock)).unwrap();
    for _ in 0..4000 {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    let txid = Txid::from_hex(&tx.id()).unwrap();
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    let existing = ListOutputsResult {
        total_outputs: 1,
        beef: Some(beef.to_binary().unwrap()),
        outputs: vec![WalletOutput {
            satoshis: 1,
            locking_script: None,
            spendable: true,
            custom_instructions: Some(serde_json::json!({ "keyID": key_id }).to_string()),
            tags: None,
            outpoint: Outpoint { txid, vout: 0 },
            labels: None,
        }],
    };
    let found = manager(BeefParseBudget::unbounded())
        .find_existing(&existing, &identity_key)
        .await;
    assert_eq!(
        found,
        Ok(Some((0, key_id.clone()))),
        "an unbounded budget opens the listed contact"
    );
    let refused = manager(BeefParseBudget::per_parse_bytes(Some(4 * 1024)))
        .find_existing(&existing, &identity_key)
        .await;
    assert!(
        matches!(refused, Err(crate::Error::BeefResourceLimit(_))),
        "a budget below the BEEF's overhead is the decline, never an authentication refusal: {refused:?}"
    );
}

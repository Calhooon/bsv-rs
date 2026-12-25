//! #843, the setter rule (a public field's setter is a chainable `self`
//! method): the seven `#[non_exhaustive]` structs that had a public field no
//! setter set each have one per field now, 31 setters (26, and the five of
//! `ChainParams` that #1845 adds), and none is excused. Each setter takes
//! its field's own type, what converts into it, or (for `AbortAcceptance`'s
//! `txid`, `status` and `accepting_word`) the value it sets as `Some`, sets
//! its field and no other, and answers what an assignment to the public field
//! answers.
//!
//! No vector, no network.
#![cfg(all(feature = "auth", feature = "overlay"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::sync::Arc;

use bsv_rs::auth::Certificate;
use bsv_rs::block::ChainParams;
use bsv_rs::error::WalletRefusalClass;
use bsv_rs::overlay::{
    AdmittanceInstructions, HostResponse, LookupByteBudget, LookupLimits, LookupRequestOptions,
    Steak,
};
use bsv_rs::primitives::{PrivateKey, U256};
use bsv_rs::transaction::{verify_input, InputRules, Transaction, TransactionInput};
use bsv_rs::{AbortAcceptance, AbortKind};

/// The count of setters this file has run, held to 31.
struct Tally(usize);

impl Tally {
    /// `after` differs from `before` in the text of exactly the field at
    /// `index` of `fields` (each field as a text that tells two values
    /// apart).
    fn one<const N: usize>(&mut self, before: &[String; N], after: &[String; N], index: usize) {
        for at in 0..N {
            if at == index {
                assert_ne!(before[at], after[at], "field {at}: the setter set nothing");
            } else {
                assert_eq!(before[at], after[at], "field {at} moved with field {index}");
            }
        }
        self.0 += 1;
    }
}

fn chain(p: &ChainParams) -> [String; 13] {
    [
        format!("{:?}", p.pow_limit),
        p.pow_target_spacing.to_string(),
        p.pow_target_timespan.to_string(),
        p.allow_min_difficulty_blocks.to_string(),
        p.no_retargeting.to_string(),
        p.daa_height.to_string(),
        p.genesis_height.to_string(),
        p.chronicle_height.to_string(),
        p.bip34_height.to_string(),
        p.bip65_height.to_string(),
        p.bip66_height.to_string(),
        p.csv_height.to_string(),
        p.subsidy_halving_interval.to_string(),
    ]
}

fn abort(r: &AbortAcceptance) -> [String; 7] {
    [
        r.reference.clone(),
        format!("{:?}", r.txid),
        format!("{:?}", r.status),
        format!("{:?}", r.accepting_word),
        format!("{:?}", r.kind),
        format!("{:?}", r.class),
        r.message.clone(),
    ]
}

fn limits(l: &LookupLimits) -> [String; 5] {
    [
        l.max_hosts.to_string(),
        l.max_hosts_per_tracker.to_string(),
        l.max_response_bytes.to_string(),
        l.max_total_bytes.to_string(),
        l.max_outputs.to_string(),
    ]
}

fn request(o: &LookupRequestOptions) -> [String; 4] {
    [
        o.max_response_bytes.to_string(),
        o.max_outputs.to_string(),
        format!("{:?}", o.budget.as_ref().map(Arc::as_ptr)),
        o.whole_beef.to_string(),
    ]
}

fn host(r: &HostResponse) -> [String; 4] {
    [
        r.host.clone(),
        r.success.to_string(),
        format!("{:?}", r.steak),
        format!("{:?}", r.error),
    ]
}

fn certificate(c: &Certificate) -> [String; 8] {
    [
        format!("{:?}", c.cert_type),
        format!("{:?}", c.serial_number),
        c.subject.to_hex(),
        c.certifier.to_hex(),
        format!("{:?}", c.revocation_outpoint),
        format!("{:?}", c.fields),
        format!("{:?}", c.signature),
        format!("{:?}", c.received_unsigned),
    ]
}

#[test]
fn every_new_setter_sets_its_field_and_no_other_843() {
    let mut tally = Tally(0);

    // ChainParams: thirteen, from mainnet's parameters.
    let base = ChainParams::main();
    let before = chain(&base);
    tally.one(&before, &chain(&base.clone().with_pow_limit(U256::ONE)), 0);
    tally.one(&before, &chain(&base.clone().with_pow_target_spacing(1)), 1);
    tally.one(
        &before,
        &chain(&base.clone().with_pow_target_timespan(2)),
        2,
    );
    tally.one(
        &before,
        &chain(&base.clone().with_allow_min_difficulty_blocks(true)),
        3,
    );
    tally.one(&before, &chain(&base.clone().with_no_retargeting(true)), 4);
    tally.one(&before, &chain(&base.clone().with_daa_height(7)), 5);
    tally.one(&before, &chain(&base.clone().with_genesis_height(8)), 6);
    tally.one(&before, &chain(&base.clone().with_chronicle_height(9)), 7);
    tally.one(&before, &chain(&base.clone().with_bip34_height(10)), 8);
    tally.one(&before, &chain(&base.clone().with_bip65_height(11)), 9);
    tally.one(&before, &chain(&base.clone().with_bip66_height(12)), 10);
    tally.one(&before, &chain(&base.clone().with_csv_height(13)), 11);
    let halved = base.with_subsidy_halving_interval(14);
    tally.one(&before, &chain(&halved), 12);
    // A setter is the assignment.
    let mut assigned = ChainParams::main();
    assigned.daa_height = 7;
    assert_eq!(ChainParams::main().with_daa_height(7), assigned);

    // AbortAcceptance: four.
    let base = AbortAcceptance::new("ref", WalletRefusalClass::InvalidOperation, "words");
    let before = abort(&base);
    // The id is a `Txid` since #843's broadcast answer (text until then).
    let aa: bsv_rs::transaction::Txid = "aa".repeat(32).parse().unwrap();
    tally.one(&before, &abort(&base.clone().with_txid(aa)), 1);
    tally.one(&before, &abort(&base.clone().with_status("unproven")), 2);
    tally.one(
        &before,
        &abort(&base.clone().with_accepting_word(String::from("accepted"))),
        3,
    );
    tally.one(
        &before,
        &abort(&base.clone().with_kind(AbortKind::OnChain)),
        4,
    );
    let mut assigned = base.clone();
    assigned.txid = Some(aa);
    assigned.kind = AbortKind::OnChain;
    assert_eq!(base.with_txid(aa).with_kind(AbortKind::OnChain), assigned);

    // LookupLimits: five.
    let base = LookupLimits::default();
    let before = limits(&base);
    tally.one(&before, &limits(&base.with_max_hosts(1)), 0);
    tally.one(&before, &limits(&base.with_max_hosts_per_tracker(2)), 1);
    tally.one(&before, &limits(&base.with_max_response_bytes(3)), 2);
    tally.one(&before, &limits(&base.with_max_total_bytes(4)), 3);
    tally.one(&before, &limits(&base.with_max_outputs(5)), 4);
    let mut assigned = LookupLimits::default();
    assigned.max_outputs = 5;
    assert_eq!(LookupLimits::default().with_max_outputs(5), assigned);

    // LookupRequestOptions: three (`with_whole_beef` stood already).
    let base = LookupRequestOptions::default();
    let before = request(&base);
    tally.one(
        &before,
        &request(&base.clone().with_max_response_bytes(3)),
        0,
    );
    tally.one(&before, &request(&base.clone().with_max_outputs(5)), 1);
    let budget = LookupByteBudget::new(64);
    let with = base.with_budget(Some(Arc::clone(&budget)));
    assert!(with
        .budget
        .as_ref()
        .is_some_and(|b| Arc::ptr_eq(b, &budget)));
    tally.one(&before, &request(&with), 2);
    assert!(with.with_budget(None).budget.is_none());

    // HostResponse: four.
    let mut steak = Steak::default();
    steak.insert("tm_a".into(), AdmittanceInstructions::default());
    let base = HostResponse::failure("https://a.invalid".into(), "refused".into());
    let before = host(&base);
    tally.one(
        &before,
        &host(&base.clone().with_host("https://b.invalid")),
        0,
    );
    tally.one(&before, &host(&base.clone().with_success(true)), 1);
    tally.one(&before, &host(&base.clone().with_steak(Some(steak))), 2);
    tally.one(&before, &host(&base.with_error(None)), 3);

    // Certificate: one. The prefix is used only while it reads back to the
    // certificate's values, so a prefix that is no certificate changes no
    // signed byte.
    let subject = PrivateKey::from_hex(&format!("{:064x}", 9))
        .unwrap()
        .public_key();
    let certifier = PrivateKey::from_hex(&format!("{:064x}", 7))
        .unwrap()
        .public_key();
    let base = Certificate::new([1; 32], [2; 32], subject, certifier);
    let before = certificate(&base);
    let with = base.clone().with_received_unsigned(Some(vec![0xff; 3]));
    tally.one(&before, &certificate(&with), 7);
    assert_eq!(
        with.to_binary(false).unwrap(),
        base.to_binary(false).unwrap()
    );
    assert_eq!(with.with_received_unsigned(None).received_unsigned, None);

    // InputVerified: one. An answer comes from the door alone.
    let mut input = TransactionInput::new("00".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(bsv_rs::script::UnlockingScript::from_binary(&[0x51]).unwrap());
    let bytes = Transaction::with_params(2, vec![input], vec![], 0).to_binary();
    let verified = verify_input(&[0x51], 1, &bytes, 0, &InputRules::reference_default()).unwrap();
    assert!(verified.work_spent >= 1);
    let restated = verified.with_work_spent(verified.work_spent + 40);
    assert_eq!(restated.work_spent, verified.work_spent + 40);
    assert_ne!(restated, verified);
    tally.0 += 1;

    assert_eq!(tally.0, 31, "the setters this file holds");
}
